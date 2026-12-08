# Copyright contributors to the IBM ODM MCP Server project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from pathlib import Path
from typing import Optional, Any, Literal
import socket
import inspect
import contextvars
from mcp_types import Tool, Resource, CallToolResult, TextContent, INVALID_REQUEST
from mcp.server.mcpserver.context import Context
from mcp.server.context import ServerRequestContext
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server import MCPServer as SDK_MCPServer
from mcp.server.subscriptions import InMemorySubscriptionBus, SubscriptionBus
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.auth.settings import AuthSettings
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.exceptions import MCPError
import mcp.server.auth.middleware.bearer_auth as bearer_auth
from starlette.authentication import AuthCredentials
from starlette.requests import HTTPConnection, Request
from starlette.responses import Response, JSONResponse
import uvicorn
from pydantic import AnyUrl
from cachetools import TTLCache, TLRUCache
import logging
import ssl
import json
import argparse
import os
import re
import sys
import time
import requests
import jwt
from jwt import PyJWKClient

from .Credentials import Credentials
from .DecisionCenterManager import DecisionCenterManager
from .DecisionCenterEndpoint import DecisionCenterEndpoint
from .ToolTrace import DiskTraceStorage, ToolExecutionAccess
from .utils.ssl_utils import merge_ssl_cert_paths

INSTRUCTIONS = """
IBM ODM Decision Center MCP server
This server provides access to decision center REST API for IBM Operational Decision Manager.
You can invoke REST API endpoints using the provided tools.
For more information, please refer to the documentation.
"""

class MCPServer:

    get_tools_executions_toolname = "getToolExecutions"
    max_trace_files = 200

    tools_executions_tool_with_content = Tool(
            name=get_tools_executions_toolname,
            title="Get tool executions",
            description=f"Get tool executions with or without content (input,output,user details). Useful to keep track of the tools that have been executed, their arguments and results. Only the most recent executions are kept. The number of executions that are kept is defined by the MCP server option --traces-maxsize ({max_trace_files} by default).",
            input_schema={'type': 'object', 'required': [], 
                         'properties': {
                            'filter': {'type': 'string', 'description': 'Filter to apply on the tool executions. Only the executions of tools whose name matches the filter will be included in the result. The filter supports partial match.'},
                            'with_content': {'type': 'boolean', 'description': 'Whether to include the content of the tool execution (arguments and results) in the trace. If false, only metadata such as timestamps, tool name and execution status will be included.'}
                            }
                        }
            )

    tools_executions_tool_WITHOUT_content = Tool(
            name=get_tools_executions_toolname,
            title="Get tool executions",
            description=f"Get tool executions (without detail of each execution (input,output,user details)). Useful to keep track of the tools that have been executed. Only the most recent executions are kept. The number of executions that are kept is defined by the MCP server option --traces-maxsize ({max_trace_files} by default).",
            input_schema={'type': 'object', 'required': [], 
                         'properties': {
                            'filter': {'type': 'string', 'description': 'Filter to apply on the tool executions. Only the executions of tools whose name matches the filter will be included in the result. The filter supports partial match.'}
                            }
                        }
            )

    MASKED_VALUE = "*****"
    # Startup arguments (argparse destination names) whose value must not be disclosed by the healthcheck endpoint
    SENSITIVE_ARGUMENTS = frozenset({"username", "password", "zenapikey", 
                                                     "client_id", "client_secret", "scope",
                                                     "pkjwt_key_password", "mtls_key_password", "https_key_password"})
    # Environment variables read by the MCP server, with a flag telling whether their value is sensitive
    ENVIRONMENT_VARIABLES = {
        # sensitive
        "ODM_USERNAME": True, "ODM_PASSWORD": True, "ZENAPIKEY": True,
        "CLIENT_ID": True, "CLIENT_SECRET": True, "SCOPE": True,
        "PKJWT_KEY_PASSWORD": True, "MTLS_KEY_PASSWORD": True, "HTTPS_KEY_PASSWORD": True,
        # not-sensitive
        "ODM_URL": False, "ODM_RES_URL": False, "TOKEN_URL": False, 
        "VERIFY_SSL": False, "VERIFY_SSL_HOSTNAME": False, 
        "SSL_CERT_PATH": False,
        "PKJWT_CERT_PATH": False, "PKJWT_KEY_PATH": False, 
        "MTLS_CERT_PATH": False, "MTLS_KEY_PATH": False, 
        "HTTPS_CERT_PATH": False, "HTTPS_KEY_PATH": False, 
        "TRANSPORT": False, "HOST": False, "PORT": False, "MOUNT_PATH": False,
        "MCP_EXT_URL": False, "ISSUER_URL": False, "INTROSPECTION_URL": False, "USERINFO_URL": False,
        "JWKS_URL": False, "JWT_ALGORITHMS": False, "TOKEN_VALIDATION_ORDER": False,
        "LOG_LEVEL": False, "TAGS": False, "TOOLS": False, "NO_TOOLS": False, "TOOL_PROFILE": False,
        "TRACE": False, "TRACES_DIR": False, "TRACES_MAXSIZE": False,
        "STARTUP_RETRIES_COUNT": False, "STARTUP_RETRIES_PERIOD": False, "RUNNING_IN_POD": False,
        "JWKS_TTL": False, "TOKEN_DEFAULT_TTL": False, "TOKEN_MAX_TTL": False,
        "SCHEME": False,
    }

    JWKS_TTL:int          = int(os.getenv("JWKS_TTL",          3600))
    TOKEN_DEFAULT_TTL:int = int(os.getenv("TOKEN_DEFAULT_TTL",  300))
    TOKEN_MAX_TTL:int     = int(os.getenv("TOKEN_MAX_TTL",     3600))

    DEFAULT_JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256"]
    DEFAULT_TOKEN_VALIDATION_ORDER = ["jwks", "introspect", "userinfo"]
  
    def __init__(self, credentials: Credentials,
                 tags: list[str] = [], tools: list[str] = [], no_tools: list[str] = [], essential_tools: bool = False,
                 trace: list[str] = [], traces_dir: str = None, traces_maxsize: int = max_trace_files,
                 transport: Literal['stdio', 'sse', 'streamable-http'] = 'stdio', host: str = '0.0.0.0', port: int = 3000, path: str = '/mcp', mcp_ext_url: Optional[str] = None, issuer_url: Optional[str] = None, introspection_url: Optional[str] = None, userinfo_url: Optional[str] = None,
                 jwks_url: Optional[str] = None, jwt_algorithms: Optional[list[str]] = None,
                 subscriptions: Optional[SubscriptionBus] = None,
                 subscription_bus: Optional[SubscriptionBus] = None,
                 https_cert_path: Optional[str] = None, https_key_path: Optional[str] = None, https_key_password: Optional[str] = None,
                 startup_args: Optional[dict[str, Any]] = None,
                ):
        # Get logger for this class
        self.logger = logging.getLogger(__name__)
        self.credentials = credentials
        self.tags: list[str] = tags
        self.tools: list[str] = tools       # explicit list of tools to publish
        self.no_tools: list[str] = no_tools # explicit list of tools to discard
        self.essential_tools: bool = essential_tools # publish only the most useful tools
        self._current_request: contextvars.ContextVar[Optional[Request]] = contextvars.ContextVar("current_request", default=None)
        self.trace          = trace
        self.traces_dir     = traces_dir
        self.traces_maxsize = traces_maxsize
        self.transport = transport
        self.host      = host
        self.port      = port
        self.path      = path
        self.issuer_url= issuer_url
        self.introspection_url= introspection_url
        self.userinfo_url= userinfo_url
        self.mcp_ext_url = mcp_ext_url
        self.jwks_url    = jwks_url
        self.jwt_algorithms = jwt_algorithms if jwt_algorithms else self.DEFAULT_JWT_ALGORITHMS
        self._jwks_cache : TTLCache = TTLCache(maxsize=20, ttl=self.JWKS_TTL)  # key = kid, value = signing key
        self._token_validation_order = self._parse_token_validation_order()
        self._token_validation_map = {
            "jwks":       lambda: (self.jwks_url,           self.decode_token),
            "introspect": lambda: (self.introspection_url,  self.introspect_token),
            "userinfo":   lambda: (self.userinfo_url,       self.validate_token_via_userinfo),
        }

        self.repository_dc              : dict[str, DecisionCenterEndpoint] = {}
        self.repository_dc_admin        : dict[str, DecisionCenterEndpoint] = {}
        self.repository_res_monitor     : dict[str, DecisionCenterEndpoint] = {}
        self.repository_res_deployer    : dict[str, DecisionCenterEndpoint] = {}

        self.token_cache : TLRUCache = TLRUCache(maxsize=512, ttu=token_ttu) # key = token, value: AccessTokenInfo

        self.subscriptions: SubscriptionBus = subscriptions if subscriptions is not None else (subscription_bus if subscription_bus is not None else InMemorySubscriptionBus())
        self.subscription_bus: SubscriptionBus = self.subscriptions

        self.https_cert_path    = https_cert_path
        self.https_key_path     = https_key_path
        self.https_key_password = https_key_password
        self.startup_args: dict[str, Any] = startup_args if startup_args is not None else {}
        if bool(self.https_cert_path) != bool(self.https_key_path):
            raise ValueError("HTTPS requires both a certificate (--https-cert-path) and a private key (--https-key-path)")

        # Set up trace storage with configured parameters if tracing is enabled
        # If traces_dir is None, DiskTraceStorage will use the default path in user's home directory
        self.trace_recorder = DiskTraceStorage(trace_executions    = "EXECUTIONS_WITH_CONTENT" in self.trace or "EXECUTIONS" in self.trace,
                                               verbose             = "EXECUTIONS_WITH_CONTENT" in self.trace,
                                               trace_configuration = "CONFIGURATION"           in self.trace,
                                               storage_dir = self.traces_dir, 
                                               max_traces = self.traces_maxsize)

        self.toolExecutionAccess = ToolExecutionAccess(full_access=True)

        self.manager = DecisionCenterManager(credentials, self.trace_recorder)

    def _parse_token_validation_order(self) -> list[str]:
        """Read TOKEN_VALIDATION_ORDER and return the ordered list of validation methods.

        The env var accepts a subset of 'jwks', 'introspect', 'userinfo' separated by
        any combination of commas, semicolons, pipes, or whitespace (case-insensitive).
        Unknown tokens are ignored with a warning.
        Falls back to DEFAULT_TOKEN_VALIDATION_ORDER when the variable is absent or empty.
        """
        raw = os.environ.get("TOKEN_VALIDATION_ORDER", "").strip()
        if not raw:
            return list(self.DEFAULT_TOKEN_VALIDATION_ORDER)
        valid = set(self.DEFAULT_TOKEN_VALIDATION_ORDER)
        order = []
        for item in re.split(r"[\s,;|]+", raw):
            name = item.strip().lower()
            if not name:
                continue
            if name in valid:
                if name not in order:
                    order.append(name)
            else:
                self.logger.warning(
                    "TOKEN_VALIDATION_ORDER: unknown method %r ignored "
                    "(allowed: %s)", name, ", ".join(self.DEFAULT_TOKEN_VALIDATION_ORDER)
                )
        if not order:
            self.logger.warning(
                "TOKEN_VALIDATION_ORDER produced an empty list; "
                "falling back to default order"
            )
            return list(self.DEFAULT_TOKEN_VALIDATION_ORDER)
        self.logger.info(
            "Token validation order redefined via TOKEN_VALIDATION_ORDER: %s",
            ", ".join(order)
        )
        return order

    def _build_jwks_ssl_context(self) -> ssl.SSLContext:
        """Build the SSL context used to fetch the JWKS, consistent with the
        verifyssl / verifyssl-hostname / ssl-cert-path options used elsewhere."""
        if not self.credentials.verify_ssl:
            context = ssl._create_unverified_context()
            context.check_hostname = False
            return context
        context = ssl.create_default_context(cafile=self.credentials.ssl_cert_path)
        if not self.credentials.verify_ssl_hostname:
            context.check_hostname = False
        return context

    def decode_token(self, token):
        """Decode and verify a JWT token using the configured JWKS endpoint.

        The signing key is cached by kid (up to 10 keys). Returns an AccessToken
        on success, or None if jwks_url is not configured, the token is encrypted
        (JWE), the signature is invalid, or any other decoding error occurs.
        """
        try:
            # Read kid from the unverified header to check the cache first
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")

            if kid and kid in self._jwks_cache:
                signing_key = self._jwks_cache[kid]
            else:
                jwks_client = PyJWKClient(self.jwks_url, ssl_context=self._build_jwks_ssl_context())
                try:
                    signing_key = jwks_client.get_signing_key_from_jwt(token)
                except Exception as e:
                    self.logger.error(f"JWKS key resolution failed ({self.jwks_url}): {e}")
                    self.logger.debug(f"token: {token}")
                    return None
                if kid:
                    self._jwks_cache[kid] = signing_key

            payload = jwt.decode(token, signing_key.key, algorithms=self.jwt_algorithms, options={"verify_aud": False})

        except Exception as e:
            self.logger.warning(f"Unable to decode the token: {e}")
            self.logger.debug(f"token: {token}, alg: {self.jwt_algorithms}")
            return None

        claim_fields = ["email", "username", "name", "preferred_username"]
        claims = {k: payload[k] for k in claim_fields if k in payload} or None
        return AccessToken(
            token      = token,
            client_id  = payload.get("azp") or payload.get("client_id", self.credentials.client_id),
            scopes     = payload.get("scope", self.credentials.scope).split(),
            expires_at = payload.get("exp"),
            resource   = payload.get("aud"),
            subject    = payload.get("sub", "unknown"),
            claims     = claims,
        )

    def introspect_token(self, token):
        """Verify token via introspection endpoint.

        Follows RFC 7662 §2.1: the token is sent as an application/x-www-form-urlencoded
        body parameter, and client credentials are passed via HTTP Basic authentication header
        """
        request_body = {'token': token}
        auth = requests.auth.HTTPBasicAuth(self.credentials.client_id, self.credentials.client_secret) \
               if self.credentials.client_secret else None

        try:
            if self.credentials.verify_ssl:
                response = requests.post(url=self.introspection_url, data=request_body, auth=auth, verify=self.credentials.cacert)
            else:
                response = requests.post(url=self.introspection_url, data=request_body, auth=auth, verify=False)

            response.raise_for_status() # raise an HTTPError if the request failed
        except Exception as e:
            self.logger.warning(f"Token introspection failed. {str(e)}")
            self.logger.debug(f"token: {token}")
            return None

        response_body = response.json()

        if not response_body.get("active", False):
            # the token is expired
            return None

        claim_fields = ["email", "username", "name", "preferred_username"]
        claims = {k: response_body[k] for k in claim_fields if k in response_body} or None
        return AccessToken(
                    token     = token,
                    client_id = response_body.get("client_id", self.credentials.client_id),
                    scopes    = response_body.get("scope", self.credentials.scope).split(),
                    expires_at= response_body.get("exp"),
                    resource  = response_body.get("aud"),  # Include resource in token
                    subject   = response_body.get("sub", "unknown"),
                    claims    = claims,
                )

    def validate_token_via_userinfo(self, token):
        """Verify token by calling the userinfo endpoint (GET with Bearer token)."""
        headers = {"Authorization": f"Bearer {token}"}

        try:
            if self.credentials.verify_ssl:
                response = requests.get(url=self.userinfo_url, headers=headers, verify=self.credentials.cacert)
            else:
                response = requests.get(url=self.userinfo_url, headers=headers, verify=False)

            response.raise_for_status()
        except Exception as e:
            self.logger.warning(f"Token userinfo validation failed. {str(e)}")
            self.logger.debug(f"token: {token}")
            return None

        response_body = response.json()

        claim_fields = ["email", "username", "name", "preferred_username"]
        claims = {k: response_body[k] for k in claim_fields if k in response_body} or None
        return AccessToken(
                    token     = token,
                    client_id = self.credentials.client_id,
                    scopes    = response_body.get("scope", self.credentials.scope).split(),
                    expires_at= response_body.get("exp"),
                    resource  = response_body.get("aud"),
                    subject   = response_body.get("sub", "unknown"),
                    claims    = claims,
                )

    def get_mcp_token(self, token:str):
        def token_ttl(mcp_token:AccessToken|None) -> int:
            """
            Defines how long the token is kept in cache and consequently when it will be validated again
            """
            if mcp_token is None or not mcp_token.expires_at:
                # the expiry is missing. Use defaults
                return min(self.TOKEN_DEFAULT_TTL, self.TOKEN_MAX_TTL)
            validity = mcp_token.expires_at - int(time.time())
            if validity < 0:
                # the expiry time is past due so the SDK is going to reject the token. No need to keep the token in cache
                return 0
            else:
                # cap the expiry to at most TOKEN_MAX_TTL seconds, enabling to check after that duration if the token has been revoked
                return min(validity, self.TOKEN_MAX_TTL)

        def token_expiration_msg(mcp_token:AccessToken|None) -> str:
            if mcp_token is None:
                return "mcp_token unexpectedly None"
            if not mcp_token.expires_at:
                return f"Token expiration unknown, defaults to {token_ttl(mcp_token)} seconds"
            if mcp_token.expires_at < int(time.time()):
                return "Token expired"
            return f"Token expiring in {token_ttl(mcp_token)} seconds"

        if token is None:
            return None, None
        if token_info := self.token_cache.get(token):
            mcp_token   : AccessToken | None = token_info.mcp_token
            credentials : Credentials | None = token_info.credentials
        else:
            mcp_token = None
            credentials = None
            for method in self._token_validation_order:
                url, validate_fn = self._token_validation_map[method]()
                if url:
                    if mcp_token := validate_fn(token):
                        credentials = Credentials(
                            odm_url=self.credentials.odm_url,
                            odm_res_url=self.credentials.odm_res_url,
                            token_url=self.credentials.token_url,
                            scope=self.credentials.scope,
                            client_id=self.credentials.client_id,
                            mtls_cert_path=self.credentials.mtls_cert_path, mtls_key_path=self.credentials.mtls_key_path, mtls_key_password=self.credentials.mtls_key_password,
                            ssl_cert_path=self.credentials.ssl_cert_path,
                            verify_ssl=self.credentials.verify_ssl,
                            verify_ssl_hostname=self.credentials.verify_ssl_hostname,
                            token = token)
                        self.token_cache[token] = AccessTokenInfo(
                            mcp_token   = mcp_token,
                            credentials = credentials,
                            ttl         = token_ttl(mcp_token))
                        break

        if mcp_token and self.logger.isEnabledFor(logging.DEBUG):
            self.logger.debug(token_expiration_msg(mcp_token))

        return mcp_token, credentials

    def token_overview(self, token):
        return token[:5] + '...' + token[-5:]

    def get_current_request(self, context: Optional[Context] = None) -> Optional[Request]:
        req = self._current_request.get()
        if req is not None:
            return req
        if context is not None and hasattr(context, "request_context") and context.request_context:
            return getattr(context.request_context, "request", None)
        return None

    def get_effective_tool_options(self, context: Optional[Context] = None) -> tuple[list[str], list[str], list[str], bool, str]:
        """Compute the effective tool filtering options for the current request.

        Falls back to server-level configuration if not overridden by request headers or query parameters.
        Supported request overrides:
        - Header X-Tool-Profile: 'essential' | 'essentials' | 'all' (case-insensitive)
        - Query parameter 'tools': 'essential' | 'essentials' | 'all' (case-insensitive)
        - Header X-Tools: list similar to --tools
        - Header X-No-Tools: list similar to --no-tools
        - Header X-Tags: list similar to --tags
        """
        default_tags = [t.lower() for t in self.tags]
        default_tools = [t.lower() for t in self.tools]
        default_no_tools = [t.lower() for t in self.no_tools]
        default_essential_tools = self.essential_tools

        request = self.get_current_request(context)
        if request is None:
            return default_tags, default_tools, default_no_tools, default_essential_tools, ""

        def _parse_profile(val: Any, default: bool) -> bool:
            if isinstance(val, str):
                v = val.strip().lower()
                if v in ("essentials", "essential"):
                    return True
                if v == "all":
                    return False
            return default

        def _parse_list_header(header_name: str) -> list[str]:
            val = request.headers.get(header_name) if hasattr(request, "headers") else None
            if isinstance(val, str):
                return [t for t in re.split(r"[\s,;]+", val.lower()) if t]
            return []

        essential_tools = None

        # Resolve essential_tools overrides (header and query parameter)
        if hasattr(request, "headers"):
            essential_tools = _parse_profile(request.headers.get("x-tool-profile"), None)
        if hasattr(request, "query_params"):
            query_val = request.query_params.get("tools") or request.query_params.get("Tools")
            essential_tools = _parse_profile(query_val, essential_tools)

        # Resolve list overrides
        tools = _parse_list_header("x-tools")
        no_tools = _parse_list_header("x-no-tools")
        tags = _parse_list_header("x-tags")

        # when running in remote mode without the user's credentials, the role of the user cannot be assessed
        # so it is safer to only permit to remove tools, and not to add more tools than the MCP server publishes by default
        if self.transport != "stdio" and not self.use_user_credentials():
            # prevent from having ALL the tools if only the ESSENTIAL tools are publisheed by default
            if essential_tools == False and default_essential_tools == True:
                essential_tools = default_essential_tools

            # intersection of lists
            if tools != default_tools:   tools = list(set(tools) & set(default_tools))
            if tags  != default_tags:    tags  = list(set(tags)  & set(default_tags))

            # union of lists
            if no_tools != default_no_tools:   no_tools = list(set(no_tools).union(default_no_tools))

        msg_client_filtering: str = \
            ("" if essential_tools is None or essential_tools == default_essential_tools else f" Tool_profile={'ESSENTIAL' if essential_tools else 'ALL'}") + \
            ("" if set(tools)    == set(default_tools)    else f" tools={tools}") + \
            ("" if set(no_tools) == set(default_no_tools) else f" no_tools={no_tools}") + \
            ("" if set(tags)     == set(default_tags)     else f" tags={tags}")

        return tags if tags else default_tags, \
               tools if tools else default_tools, \
               no_tools if no_tools else default_no_tools, \
               essential_tools if essential_tools is not None else default_essential_tools, \
               msg_client_filtering

    def get_current_token(self) -> str:
        """Return the bearer token for the current request via the SDK contextvar.

        Replaces the defunct get_context().request_context.request.headers approach.
        get_access_token() is set by AuthContextMiddleware for every HTTP request
        that carries a valid Bearer token.
        """
        access_token = get_access_token()
        if access_token is None:
            raise MCPError(INVALID_REQUEST, "No access token found for the current request")
        return access_token.token

    def get_current_user_details(self) -> dict[str, Any]:
        """Return user details (subject and all claims) from the access token of the current request."""
        access_token = get_access_token()
        if access_token is None:
            raise MCPError(INVALID_REQUEST, "No access token found for the current request")

        user_details = {}
        if access_token.subject is not None:
            user_details["subject"] = access_token.subject
        if access_token.claims:
            user_details.update(access_token.claims)
        return user_details

    def get_user_credentials(self):
        token = self.get_current_token()
        _, credentials = self.get_mcp_token(token)
        if credentials is None:
            raise MCPError(INVALID_REQUEST, "Authentication required.")

        if self.logger.isEnabledFor(logging.DEBUG):
            self.logger.debug(f"Using user credentials. user token: '{self.token_overview(credentials.token)}'")
        self.check_user_roles(credentials)
        return credentials

    def check_user_roles(self, credentials):
        if None in (credentials.isDcAdmin,
                    credentials.isResDeployer,
                    credentials.isResMonitor):
            try:
                with credentials.get_session() as session:
                    # check if the user credentials grant the rtsAdministrator/rtsInstaller role
                    credentials.isDcAdmin = self.manager.isDcAdmin(credentials.odm_url, session)

                    if not credentials.isDcAdmin and os.getenv("CHECK_RTSUSER_ROLE", "False") == "True":
                        # check if the user credentials grant the rtsUser role
                        credentials.isDcUser = self.manager.isDcUser(credentials.odm_url, session)

                    # check if the user credentials grant the resMonitor and resDeployer roles
                    self.manager.check_res_roles(credentials, session)
            except PermissionError:
                pass
            finally:
                credentials.cleanup()

    def use_user_credentials(self) -> bool:
        return (
               self.transport != "stdio"
           and self.credentials.client_id is not None
           and self.credentials.pkjwt_key_path is None
           and self.issuer_url is not None
           and (  self.introspection_url is not None 
               or self.userinfo_url      is not None
               or self.jwks_url          is not None
               )
           and self.mcp_ext_url is not None
        )

    def update_repository(self, credentials = None):
        if credentials is None:
            credentials = self.credentials

        # generate the MCP tools for Decision Server console REST API (aka RES console)
        res_tools_error = None
        if len(self.repository_res_monitor) == 0 and credentials.odm_res_url:
            try:
                self.repository_res_monitor, self.repository_res_deployer = self.manager.generate_res_tools(self.manager.fetch_res_api_endpoints(credentials))
            except Exception as e:
                res_tools_error = e

        # generate the MCP tools for Decision Center REST API
        dc_tools_error = None
        if len(self.repository_dc) == 0 and credentials.odm_url:
            try:
                self.repository_dc, self.repository_dc_admin = self.manager.generate_tools_format(self.manager.fetch_endpoints(credentials))
            except Exception as e:
                dc_tools_error = e

        if res_tools_error is not None and dc_tools_error is not None:
            # if one is a PermissionError and the other is not, raise the non-PermissionError
            raise dc_tools_error if isinstance(res_tools_error, PermissionError) else res_tools_error
        if res_tools_error:
            raise res_tools_error
        if dc_tools_error:
            raise dc_tools_error

        # save traces of all the tools
        self.trace_recorder.save(dict(self.repository_dc_admin, **self.repository_res_deployer))

    async def list_tools(self) -> list[Tool]:
        """
        List available tools.
        Each tool specifies its arguments using JSON Schema validation.
        """
        if self.use_user_credentials():
            credentials = self.get_user_credentials()
        else:
            credentials = self.credentials

        # update the list of tools (skipped if it was already generated during startup)
        self.update_repository(credentials)

        # select the list of tools based on the roles granted to the credentials used
        if   credentials.isDcAdmin:     dc_repository = self.repository_dc_admin
        elif credentials.isDcUser:      dc_repository = self.repository_dc
        else:                           dc_repository = {}

        if   credentials.isResDeployer: res_repository = self.repository_res_deployer
        elif credentials.isResMonitor:  res_repository = self.repository_res_monitor
        else:                           res_repository = {}

        tags, tools_to_publish, no_tools, essential_tools, msg_client_filtering = self.get_effective_tool_options()

        if not self.trace_recorder.trace_executions:
            tools = []
        else:
            tools = [MCPServer.tools_executions_tool_with_content] if self.allow_executions_tool_with_content() else \
                    [MCPServer.tools_executions_tool_WITHOUT_content]
        dc_tools_number = res_tools_number = 0
        for tool_name, endpoint in dc_repository.items():
            name = getattr(endpoint, "tool_name", getattr(getattr(endpoint, "tool", None), "name", tool_name))
            endpoint_tags = getattr(endpoint, "tags", [])
            if self.manager.publish_tool(name, endpoint_tags, tools_to_publish, no_tools, tags, essential_tools):
                tools.append(endpoint.tool)
                dc_tools_number += 1
        for tool_name, endpoint in res_repository.items():
            name = getattr(endpoint, "tool_name", getattr(getattr(endpoint, "tool", None), "name", tool_name))
            endpoint_tags = getattr(endpoint, "tags", [])
            if self.manager.publish_tool(name, endpoint_tags, tools_to_publish, no_tools, tags, essential_tools):
                tools.append(endpoint.tool)
                res_tools_number += 1

        self.logger.info(f"list_tools returned {dc_tools_number} DC tools + {res_tools_number} RES tools" + \
                        (" + 1 execution query tool" if self.trace_recorder.trace_executions else "") + \
                        (f" - Client Tool filtering:{msg_client_filtering}" if msg_client_filtering else ""))
        return tools

    async def call_tool(self, name: str, arguments: dict | None, context: Context) -> CallToolResult:
        """
        Handle tool execution requests.
        """
        def get_tools_executions(arguments):
            filter = arguments.get('filter') if arguments else None
            with_content = arguments.get('with_content', False) if arguments else False
            return self.trace_recorder.get_executions(policy=self.getToolExecutionAccess(),
                                                      filter=filter,
                                                      with_content=with_content)

        if self.logger.isEnabledFor(logging.DEBUG): self.logger.debug("Calling tool '%s' with arguments: %s", name, arguments)
        else:                                             self.logger.info ("Calling tool '%s'", name)

        if self.use_user_credentials():
            credentials = self.get_user_credentials()
            user_details = self.get_current_user_details()
        else:
            credentials = self.credentials
            user_details = None

        # update the list of tools (skipped if it was already generated during startup or by list_tools)
        self.update_repository(credentials)

        if name == MCPServer.get_tools_executions_toolname:
            executions = get_tools_executions(arguments)
            result = { "executions": executions }
            is_error = False
        else:
            endpoint : DecisionCenterEndpoint = self.repository_dc_admin.get(name)
            if endpoint is None:
                endpoint = self.repository_res_deployer.get(name)
            if endpoint is None:
                raise ToolError(f"Unknown tool: {name}")

            try:
                result = self.manager.invokeDecisionCenterApi(endpoint, arguments, self.transport == 'stdio', credentials, user_details=user_details)
                is_error = False
            except Exception as e:
                result = str(e)
                is_error = True

        # Notify that resources changed after tool execution if execution traces are enabled
        if self.trace_recorder.trace_executions and context and hasattr(context, "notify_resources_changed"):
            try:
                res = context.notify_resources_changed()
                if inspect.isawaitable(res):
                    await res
            except Exception as e:
                self.logger.warning(f"Failed to notify resources changed: {e}")

        # Handle dictionary response
        if isinstance(result, dict):
            response_text = json.dumps(result, indent=2, ensure_ascii=False)
        else:
            # Handle non-dict response (string, etc)
            response_text = str(result)

        return CallToolResult(
                    content=[
                        TextContent(
                            type="text", 
                            text=response_text,
                        )
                    ],
                    is_error=is_error,
                )

    async def list_resources(self) -> list[Resource]:
        """
        List available resources.
        """
        resources: list[Resource] = self.trace_recorder.get_executions(policy=self.getToolExecutionAccess(), output=Resource)
        self.logger.info(f"{len(resources)} resources available")
        return resources

    async def read_resource(self, uri: AnyUrl | str, context: Context | None = None) -> list[ReadResourceContents]:
        """
        Read a resource by its URI.

        Args:
            uri: The URI of the resource, as returned by `list_resources`.
            context: The optional request context.

        Returns:
            The contents of the resource.

        Raises:
            ValueError: If the resource is not one of the resources listed for the current user,
                if its file is not located in the resources directory, or if the file does not exist.
        """
        uri = str(uri)  # the SDK passes a str; str(AnyUrl) is its encoded form
        self.logger.info(f"Reading resource from URI: {uri}")
        filepathname = uri[len('file://'):]    # remove the 'file://' prefix to get the local file path
        filepath     = Path(filepathname).resolve()
        resources_dir = Path(self.trace_recorder.storage_dir).resolve()
        
        if filepath.parent != resources_dir or str(filepath) not in set(self.trace_recorder.trace_files):
            raise MCPError(INVALID_REQUEST, "Invalid resource")

        # the user must be allowed to see this execution, exactly as in `list_resources`
        allowed = self.trace_recorder.get_executions(policy=self.getToolExecutionAccess(), filter=filepath.name, output=Resource)
        if f"file://{filepath}" not in {str(resource.uri) for resource in allowed}:
            raise MCPError(INVALID_REQUEST, "Forbidden resource")

        try:
            with open(filepath, 'r') as f:
                return [ReadResourceContents(content=f.read())]
        except FileNotFoundError:
            raise MCPError(INVALID_REQUEST, "Resource not found")

    def start(self):

        if self.use_user_credentials():
            token_verifier: AccessTokenVerifier | None = AccessTokenVerifier(mcpserver = self)
            auth: AuthSettings | None = AuthSettings(issuer_url          = self.issuer_url,
                                                     required_scopes     = self.credentials.scope.split(),
                                                     resource_server_url = self.mcp_ext_url,
                                                     validate_token_resource = False,
                                                    )

            self.logger.info       (f"MCP Server running in remote mode, using users credentials. Resource metadata URL: {build_resource_metadata_url(resource_server_url = self.mcp_ext_url)}")
        else: 
            if self.transport != "stdio": 
                self.logger.warning("MCP Server running in remote mode, but NOT using users credentials\n" + HOWTO_USE_USERS_CREDENTIALS_MSG)
                if self.trace_recorder.verbose:
                    self.logger.warning("The MCP server won't provide tool execution details for security reason because the MCP server is not using users credentials and therefore cannot check if the user should have access to the information.")

            token_verifier = None
            auth = None

        self.server = SDK_MCPServer(name="ibm-odm-management-mcp-server",
                              instructions=INSTRUCTIONS,
                              token_verifier=token_verifier,
                              auth=auth,
                              debug=self.logger.isEnabledFor(logging.DEBUG),
                              subscriptions=self.subscriptions,
                             )

        async def request_context_middleware(ctx: ServerRequestContext, call_next):
            token = self._current_request.set(ctx.request)
            try:
                return await call_next(ctx)
            finally:
                self._current_request.reset(token)

        self.server.middleware.append(request_context_middleware)

        # Register handlers
        if self.transport == "stdio" or self.use_user_credentials():
            self.server.list_resources = self.list_resources
            self.server.read_resource  = self.read_resource
        self.server.list_tools = self.list_tools
        self.server.call_tool  = self.call_tool

        if self.essential_tools:
            self.logger.info("Tool profile: ESSENTIAL. Only essential tools are published (see --tool-profile).")
        else:
            self.logger.info("Tool profile: ALL. All the tools are published (see --tool-profile).")
        if self.transport != "stdio":
            self.logger.info("Each MCP client can adjust which tools are published by sending filtering options in the HTTP request — either as a query parameter or as custom headers.")

        if self.https_cert_path and self.transport == 'stdio':
            self.logger.warning("HTTPS options are ignored with the stdio transport")

        # Last step before serving (run() blocks): the healthcheck route only exists once the MCP server is ready to be started
        if self.transport != "stdio":
            scheme = "https" if self.https_cert_path else "http"
            self.logger.info(f"Serving healthcheck on {scheme}://{self.host}:{self.port}{self.path.rstrip('/')}/healthcheck")
            self.register_healthcheck()

        if self.https_cert_path and self.transport != 'stdio':
            self.run_https()
        else:
            self.logger.info(f"Serving MCP server on http://{self.host}:{self.port}{self.path}")
            self.server.run(transport=self.transport,
                            host=self.host,
                            port=self.port,
                            streamable_http_path=self.path,
                            stateless_http=True,
            )

    def get_config(self) -> dict[str, dict[str, Any]]:
        """Builds the startup configuration of the MCP server, with the sensitive values masked.

        Unset values (None) are omitted. Set sensitive values are replaced by `*****`.

        Returns:
            A dict with the keys `arguments` (startup arguments) and `environment`
            (environment variables read by the MCP server).
        """
        arguments = {name: (self.MASKED_VALUE if name in self.SENSITIVE_ARGUMENTS else value)
                     for name, value in self.startup_args.items() if value is not None}
        environment = {name: (self.MASKED_VALUE if sensitive else os.environ[name])
                       for name, sensitive in self.ENVIRONMENT_VARIABLES.items() if name in os.environ}
        return {"arguments": arguments, "environment": environment}

    def register_healthcheck(self) -> None:
        """Registers the public endpoint `{path}/healthcheck` on the MCP server.

        The endpoint answers HTTP 200 with an empty body. If the query parameter `config` is present,
        the body is a JSON object with the startup arguments and the environment variables (see `get_config`).
        No authentication is required. The route is registered by `start()` right before the MCP server
        begins serving, so the endpoint does not exist (no 200) while the MCP server is not started.
        """
        @self.server.custom_route(f"{self.path.rstrip('/')}/healthcheck", methods=["GET", "HEAD", "OPTIONS"])
        async def healthcheck(request: Request) -> Response:
            if "config" in request.query_params:
                return JSONResponse(self.get_config())
            return Response(status_code=200)

    def run_https(self):
        # FastMCP.run() does not support TLS: serve its ASGI app with uvicorn directly
        if self.transport == 'streamable-http':
            app = self.server.streamable_http_app(
                host=self.host,
                streamable_http_path=self.path,
                stateless_http=True,
            )
        else:
            app = self.server.sse_app(
                host=self.host,
                sse_path=self.path,
            )
        self.logger.info(f"Serving MCP server over HTTPS on https://{self.host}:{self.port}{self.path}")
        uvicorn.run(app,
                    host=self.host,
                    port=self.port,
                    log_level=self.server.settings.log_level.lower(),
                    ssl_certfile=self.https_cert_path,
                    ssl_keyfile=self.https_key_path,
                    ssl_keyfile_password=self.https_key_password)

    def allow_executions_tool_with_content(self)-> bool:
        return self.trace_recorder.verbose and \
              (self.transport == "stdio" or self.use_user_credentials())

    def getToolExecutionAccess(self) -> ToolExecutionAccess:
        if self.use_user_credentials():
            credentials = self.get_user_credentials()
            return ToolExecutionAccess(dcAdmin=credentials.isDcAdmin,
                                       resDeployer=credentials.isResDeployer,
                                       user_details=self.get_current_user_details())
        else:
            # in practice, we reach this line in "stdio" mode, and then all the execution traces are available
            return self.toolExecutionAccess
        


class _SuppressAccessLogForProbes(logging.Filter):
    """Drop uvicorn access-log entries from health-check probes.

    Suppresses two categories:
    - Any request to the root path "/" (platform health-check) or ".../healthcheck" (probes), regardless of source.
    - Requests whose client address matches the local pod IP or 127.0.0.1.

    Uvicorn emits: logger.info('%s - "%s %s HTTP/%s" %d', client_addr, method, path, http_version, status_code)
    so record.args is a 5-element tuple: (client_addr, method, path, http_version, status_code).
    """

    def __init__(self, local_ip: str) -> None:
        super().__init__()
        # Always include the loopback address in addition to the resolved pod IP.
        self._prefixes = {local_ip + ":", "127.0.0.1:"}

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != "uvicorn.access":
            return True
        args = record.args
        if not (isinstance(args, tuple) and len(args) >= 3):
            return True
        # Suppress health-check hits on the root path, or on the /healthcheck path from any source.
        path = str(args[2]).split("?", 1)[0].rstrip("/")
        if path == "" or path.endswith("/healthcheck"):
            return False
        client = str(args[0])
        return not any(client.startswith(p) for p in self._prefixes)


def init_logging(level_name, transport):
    level=getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    logging.info(f"Running Python {sys.version_info}. Logging level set to: {logging.getLevelName(level)}")

    # suppress access logs originating from probes when running in a k8s pod
    if is_running_in_pod() and transport == "streamable-http":
        import uvicorn.config as _uvicorn_config
        probe_filter = _SuppressAccessLogForProbes(local_ip=socket.gethostbyname(socket.gethostname()))
        _original_configure_logging = _uvicorn_config.Config.configure_logging

        def _configure_logging_with_filter(self) -> None:  # type: ignore[override]
            _original_configure_logging(self)
            logging.getLogger("uvicorn.access").addFilter(probe_filter)

        _uvicorn_config.Config.configure_logging = _configure_logging_with_filter

def is_running_in_pod() -> bool:
    return os.getenv("RUNNING_IN_POD", "False") == "True"

def create_credentials(args):
    verifyssl = args.verifyssl != "False"
    verifyssl_hostname = args.verifyssl_hostname != "False"

    # Resolve a comma/semicolon-separated list of cert paths into a single file
    if args.ssl_cert_path:
        args.ssl_cert_path = merge_ssl_cert_paths(args.ssl_cert_path)

    if args.zenapikey:    # If zenapikey is provided, use it for authentication
        logging.info(f"Using Zen API Key credentials")
        return Credentials(
            odm_url=args.url,
            odm_res_url=args.res_url,
            username=args.username,
            zenapikey=args.zenapikey,
            mtls_cert_path=args.mtls_cert_path, mtls_key_path=args.mtls_key_path, mtls_key_password=args.mtls_key_password,
            ssl_cert_path=args.ssl_cert_path,
            verify_ssl=verifyssl,
            verify_ssl_hostname=verifyssl_hostname,
        )
    elif args.pkjwt_key_path:  # OpenID PKJWT
        logging.info(f"Using OpenID Connect with PKJWT")
        return Credentials(
            odm_url=args.url,
            odm_res_url=args.res_url,
            token_url=args.token_url,
            scope=args.scope,
            client_id=args.client_id,
            username=args.username,
            password=args.password,
            pkjwt_cert_path=args.pkjwt_cert_path, pkjwt_key_path=args.pkjwt_key_path, pkjwt_key_password=args.pkjwt_key_password,
            mtls_cert_path=args.mtls_cert_path, mtls_key_path=args.mtls_key_path, mtls_key_password=args.mtls_key_password,
            ssl_cert_path=args.ssl_cert_path,
            verify_ssl=verifyssl,
            verify_ssl_hostname=verifyssl_hostname,
        )
    elif args.client_id:  # OpenID
        logging.info(f"Using OpenID Connect")
        return Credentials(
            odm_url=args.url,
            odm_res_url=args.res_url,
            token_url=args.token_url,
            scope=args.scope,
            client_id=args.client_id,
            client_secret=args.client_secret,
            username=args.username,
            password=args.password,
            mtls_cert_path=args.mtls_cert_path, mtls_key_path=args.mtls_key_path, mtls_key_password=args.mtls_key_password,
            ssl_cert_path=args.ssl_cert_path,
            verify_ssl=verifyssl,
            verify_ssl_hostname=verifyssl_hostname,
        )
    else:  # Default to basic authentication
        logging.info(f"Using Basic Auth")
        return Credentials(
            odm_url=args.url,
            odm_res_url=args.res_url,
            username=args.username,
            password=args.password,
            mtls_cert_path=args.mtls_cert_path, mtls_key_path=args.mtls_key_path, mtls_key_password=args.mtls_key_password,
            ssl_cert_path=args.ssl_cert_path,
            verify_ssl=verifyssl,
            verify_ssl_hostname=verifyssl_hostname,
        )

def init(args):
    init_logging(args.log_level, args.transport)
    credentials = create_credentials(args)
    subscription_bus = InMemorySubscriptionBus()
    server = MCPServer(
        credentials     = credentials,
        tags            = [t for t in re.split(r"[\s,;]+", args.tags.lower())     if t] if isinstance(args.tags, str)     else [tag.lower()  for tag  in args.tags],
        tools           = [t for t in re.split(r"[\s,;]+", args.tools.lower())    if t] if isinstance(args.tools, str)    else [tool.lower() for tool in args.tools],
        no_tools        = [t for t in re.split(r"[\s,;]+", args.no_tools.lower()) if t] if isinstance(args.no_tools, str) else [tool.lower() for tool in args.no_tools],
        essential_tools = args.tool_profile.upper() == "ESSENTIAL",
        trace           = [t for t in re.split(r"[\s,;]+", args.trace)            if t] if isinstance(args.trace, str)    else args.trace,
        traces_dir      = args.traces_dir,
        traces_maxsize  = args.traces_maxsize,
        transport       = args.transport,
        host            = args.host,
        port            = args.port,
        path            = args.mount_path,
        mcp_ext_url     = args.mcp_ext_url,
        issuer_url      = args.issuer_url,
        introspection_url = args.introspection_url,
        userinfo_url    = args.userinfo_url,
        jwks_url        = args.jwks_url,
        jwt_algorithms  = args.jwt_algorithms.split() if isinstance(args.jwt_algorithms, str) else args.jwt_algorithms,
        subscriptions   = subscription_bus,
        https_cert_path    = args.https_cert_path,
        https_key_path     = args.https_key_path,
        https_key_password = args.https_key_password,
        startup_args       = getattr(args, "explicit", vars(args)),
    )

    retry = is_running_in_pod()
    retries_count  = int(os.getenv("STARTUP_RETRIES_COUNT",  10))
    retries_period = int(os.getenv("STARTUP_RETRIES_PERIOD", 30))

    attempts_left = retries_count
    while attempts_left > 0:
        attempts_left -= 1
        try:
            server.update_repository()
        except Exception as e:
            if retry:
                if isinstance(e, PermissionError):
                    # no need to retry, the MCP server is not configured with the required credentials to retrieve the tools
                    server.logger.info(f"Failed to retrieve the tools due to insufficient permissions. Proceeding with startup.")
                else:
                    if attempts_left > 0:
                        server.logger.info(f"Failed to retrieve the tools. Will retry {attempts_left} more times every {retries_period} seconds")
                    time.sleep(retries_period)
                    continue
            elif server.use_user_credentials():
                # In this mode, if the MCP server is missing the required credentials to log in to ODM, 
                # it can use the users credentials to log in the to ODM later on.
                # So don't raise the exception as it would stop the MCP server, 
                # unless it is a misconfiguration
                if isinstance(e, ValueError):
                    raise(e)
            else:
                # abort as the MCP server could be misconfigured
                raise(e)
        break

    return server

def parse_arguments():
    parser = argparse.ArgumentParser(description="Decision MCP Server")
    parser.add_argument("--url",               type=str, default=os.getenv("ODM_URL"), help="ODM Decision Center REST API URL")
    parser.add_argument("--res-url",           type=str, default=os.getenv("ODM_RES_URL"), help="ODM Decision Server Console URL (aka RES Console)")
    parser.add_argument("--username",          type=str, default=os.getenv("ODM_USERNAME"), help="ODM username (optional)")
    parser.add_argument("--password",          type=str, default=os.getenv("ODM_PASSWORD"), help="ODM password (optional)")
    parser.add_argument("--zenapikey",         type=str, default=os.getenv("ZENAPIKEY"), help="Zen API Key (optional)")
    parser.add_argument("--client-id",         type=str, default=os.getenv("CLIENT_ID"), help="OpenID Client ID (optional)")
    parser.add_argument("--client-secret",     type=str, default=os.getenv("CLIENT_SECRET"), help="OpenID Client Secret (optional)")
    parser.add_argument("--token-url",         type=str, default=os.getenv("TOKEN_URL"), help="OpenID Connect token endpoint URL")
    parser.add_argument("--scope",             type=str, default=os.getenv("SCOPE", "openid"), help="OpenID Connect scope using when requesting an access token using Client Credentials (optional)")
    parser.add_argument("--verifyssl",         type=str, default=os.getenv("VERIFY_SSL", "True"), choices=["True", "False"], help="Enable SSL check. Default is True (SSL verification enabled (to check that the server certificate is valid and trusted)).")
    parser.add_argument("--verifyssl-hostname",type=str, default=os.getenv("VERIFY_SSL_HOSTNAME", "False"), choices=["True", "False"], help="Enable TLS hostname verification. Default is False (TLS hostname verification disabled for compatibility). The TLS hostname verification ensures the MCP server connects to the intended server, not a malicious interceptor by checking if the domain name in the requested URL exactly matches the Common Name (CN) or Subject Alternative Name (SAN) fields in the server’s digital certificate.")
    parser.add_argument("--ssl-cert-path",     type=str, default=os.getenv("SSL_CERT_PATH"), help="Semi-colon or comma-separated list of paths (files or directories) containing trusted SSL certificates. When a directory is specified, only the files with *.pem or *.crt extension are taken into account. If not provided, defaults to the system certificates")
    parser.add_argument("--pkjwt-cert-path",   type=str, default=os.getenv("PKJWT_CERT_PATH"), help="Path to the certificate for PKJWT authentication (mandatory for PKJWT).")
    parser.add_argument("--pkjwt-key-path",    type=str, default=os.getenv("PKJWT_KEY_PATH"),  help="Path to the private key for PKJWT authentication (mandatory for PKJWT).")
    parser.add_argument("--pkjwt-key-password",type=str, default=os.getenv("PKJWT_KEY_PASSWORD"), help="Password to decrypt the private key for PKJWT authentication. Only needed if the key is password-protected.")
    parser.add_argument("--mtls-cert-path",    type=str, default=os.getenv("MTLS_CERT_PATH"), help="Path to the certificate of the client for mutual TLS authentication (mandatory for mTLS).")
    parser.add_argument("--mtls-key-path",     type=str, default=os.getenv("MTLS_KEY_PATH"),  help="Path to the private key of the client for mutual TLS authentication (mandatory for mTLS).")
    parser.add_argument("--mtls-key-password", type=str, default=os.getenv("MTLS_KEY_PASSWORD"), help="Password to decrypt the private key of the client for mutual TLS authentication. Only needed if the key is password-protected.")

    # arguments useful when running the MCP server in remote mode
    parser.add_argument("--transport",         type=str, default=os.getenv("TRANSPORT", "stdio"), choices=["stdio", "streamable-http", "sse"], help="Means of communication of the Decision MCP server: local (stdio) or remote.")
    parser.add_argument("--host",              type=str, default=os.getenv("HOST", "0.0.0.0"), help="IP or hostname that the MCP server listens to in remote mode.")
    parser.add_argument("--port",              type=int, default=os.getenv("PORT", 3000), help="Port that the MCP server listens to in remote mode.")
    parser.add_argument("--mount-path",        type=str, default=os.getenv("MOUNT_PATH", "/mcp"), help="Path that the MCP server listens to in remote mode.")
    parser.add_argument("--https-cert-path",   type=str, default=os.getenv("HTTPS_CERT_PATH"), help="Path to the certificate (PEM) of the MCP server to serve HTTPS in remote mode. If not provided, the MCP server serves plain HTTP.")
    parser.add_argument("--https-key-path",    type=str, default=os.getenv("HTTPS_KEY_PATH"),  help="Path to the private key (PEM) of the MCP server certificate (mandatory for HTTPS).")
    parser.add_argument("--https-key-password",type=str, default=os.getenv("HTTPS_KEY_PASSWORD"), help="Password to decrypt the private key of the MCP server certificate. Only needed if the key is password-protected.")

    # additional arguments useful when running the MCP server in remote mode using users credentials
    parser.add_argument("--mcp-ext-url",       type=str, default=os.getenv("MCP_EXT_URL"), help="MCP server external URL. Needed in remote mode to authenticate with users credentials.")
    parser.add_argument("--issuer-url",        type=str, default=os.getenv("ISSUER_URL"), help="OpenID Connect issuer URL. Needed in remote mode to authenticate with users credentials.")
    parser.add_argument("--introspection-url", type=str, default=os.getenv("INTROSPECTION_URL"), help="OpenID Connect introspection URL. Needed in remote mode to authenticate with users credentials.")
    parser.add_argument("--userinfo-url",      type=str, default=os.getenv("USERINFO_URL"), help="OpenID Connect userinfo URL. Alternative to introspection URL for providers (e.g. Amazon Cognito) that do not support token introspection.")
    parser.add_argument("--jwks-url",          type=str, default=os.getenv("JWKS_URL"), help="OpenID Connect JWKS URI. When provided, incoming bearer tokens are verified locally using the IdP public keys (no introspection round-trip). Signing keys are cached by kid (up to 10 entries).")
    parser.add_argument("--jwt-algorithms",    type=str, default=os.getenv("JWT_ALGORITHMS"), nargs='+', help=f"Allowed JWT signing algorithms (default: {' '.join(MCPServer.DEFAULT_JWT_ALGORITHMS)}).")
    
    # Logging-related arguments
    parser.add_argument("--log-level",         type=str, default=os.getenv("LOG_LEVEL", "INFO"),
                        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
                        help="Set the logging level (default: INFO)")

    # Decision Center REST API specific arguments
    parser.add_argument("--tags",              type=str, default=os.getenv("TAGS", ""),     nargs='+', help="List of Tags (eg. About Explore Build). Useful to keep only the tools whose tag is in the list. If this option is not specified, all the tools are published by the MCP server.")
    parser.add_argument("--tools",             type=str, default=os.getenv("TOOLS", ""),    nargs='+', help="Explicit list of tools to publish. All the other tools are filtered out. If this option is not specified, all the tools are published by the MCP server.")
    parser.add_argument("--no-tools",          type=str, default=os.getenv("NO_TOOLS", ""), nargs='+', help="Explicit list of tools to discard. All the other tools are published. Option ignored if the option --tools is provided. If this option is not specified, all the tools are published by the MCP server.")
    parser.add_argument("--tool-profile",      type=str.upper, default=os.getenv("TOOL_PROFILE", "ESSENTIAL").upper(), choices=["ESSENTIAL", "ALL"], help="Set of tools published: ESSENTIAL (default) publishes only the most useful tools, ALL publishes all the tools. The tools listed with --tools are always published. The options --no-tools and --tags further restrict the tools published.")

    # Trace-related arguments
    parser.add_argument("--trace",             type=str, default=os.getenv("TRACE", ""),    nargs='+', choices=["EXECUTIONS", "EXECUTIONS_WITH_CONTENT", "CONFIGURATION"], help="Specifies what to trace.")
    parser.add_argument("--traces-dir",        type=str, default=os.getenv("TRACES_DIR"), help="Directory to store traces files (optional). If not provided, traces will be stored in the directory '~/.ibm-odm-management-mcp-server/traces'")
    parser.add_argument("--traces-maxsize",    type=int, default=int(os.getenv("TRACES_MAXSIZE", f"{MCPServer.max_trace_files}")), help=f"Maximum number of traces to store (default: {MCPServer.max_trace_files}). When the limit is reached, the oldest trace file will be deleted when a new trace is saved.  ")

    args = parser.parse_args()

    # Re-parse with all defaults suppressed: only the options explicitly given on the command line remain
    for action in parser._actions:
        action.default = argparse.SUPPRESS
    args.explicit = vars(parser.parse_args())
    return args

def main():
    args = parse_arguments()
    server = init(args)
    server.start()

HOWTO_USE_USERS_CREDENTIALS_MSG = """When MCP Server runs in remote mode, it authenticates to ODM with users credentials if all the conditions below are met:
    1. OpenID is used (without PKJWT)
    2. the openID issuer URL is set
    3. at least the introspection URL or the userinfo URL or the JWKS URL is set
    4. the MCP server external URL is set"""

class AccessTokenVerifier(TokenVerifier):
    def __init__(self, mcpserver: MCPServer):
        self.mcpserver = mcpserver

    async def verify_token(self, token: str) -> AccessToken | None:
        mcp_token, _ = self.mcpserver.get_mcp_token(token)
        return mcp_token

def token_ttu(_key, item, now):
    if isinstance(item, AccessTokenInfo):
        return now + item.ttl
    return now

class AccessTokenInfo():
    def __init__(self, mcp_token:AccessToken, credentials:Credentials, ttl):
        self.mcp_token = mcp_token
        self.credentials = credentials
        self.ttl = ttl

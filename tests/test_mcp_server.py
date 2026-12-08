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

import pytest
from unittest.mock import Mock, patch
import os
import argparse
import logging
from mcp_types import Tool, TextContent
from mcp.server import MCPServer as SDK_MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
import json
from decisioncenter_mcp_server.MCPServer   import MCPServer, parse_arguments, create_credentials, init, init_logging
from decisioncenter_mcp_server.Credentials import Credentials

# Test fixtures
@pytest.fixture
def mock_credentials():
    return Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test_user",
        password="test_pass"
    )

@pytest.fixture
def mock_server():
    return Mock(spec=SDK_MCPServer)

@pytest.fixture
def mcp_server(mock_credentials, mock_server):
    mcp_server = MCPServer(credentials=mock_credentials)
    mcp_server.server = mock_server
    mcp_server.manager = Mock()
    mcp_server.repository = {}
    return mcp_server

# Test DecisionMCPServer initialization
def test_server_initialization(mcp_server):
    assert isinstance(mcp_server.repository, dict)
    assert mcp_server.server is not None
    assert mcp_server.credentials is not None

# Test argument parsing
@pytest.mark.parametrize("args, expected", [
    (
        ["--url", "http://test-odm:9060/decisioncenter-api"],
          {"url": "http://test-odm:9060/decisioncenter-api"}
    ),
    (
        ["--username", "testuser", "--password", "testpass"],
          {"username": "testuser",   "password": "testpass"}
    ),
    (
        ["--zenapikey", "test-key"],
          {"zenapikey": "test-key"}
    ),
    (
        ["--client-id", "test-client", "--client-secret", "test-secret", "--issuer-url", "http://op", "--introspection-url", "http://op/token/introspect",  "--token-url", "http://op/token", "--scope", "openid"],
          {"client_id": "test-client",   "client_secret": "test-secret",   "issuer_url": "http://op",   "introspection_url": "http://op/token/introspect",    "token_url": "http://op/token",   "scope": "openid"}
    ),
    (
        ["--pkjwt-cert-path", "/custom/cert/file", "--pkjwt-key-path", "/custom/key/file", "--pkjwt-key-password", "xyz-password"],
          {"pkjwt_cert_path": "/custom/cert/file",   "pkjwt_key_path": "/custom/key/file",   "pkjwt_key_password": "xyz-password"}
    ),
    (
        ["--mtls-cert-path", "/custom/cert/file", "--mtls-key-path", "/custom/key/file", "--mtls-key-password", "xyz-password"],
          {"mtls_cert_path": "/custom/cert/file",   "mtls_key_path": "/custom/key/file",   "mtls_key_password": "xyz-password"}
    ),
    (
        ["--verifyssl", "False"],
          {"verifyssl": "False"}
    ),
    (
        ["--ssl-cert-path", "/custom/cert/file"],
          {"ssl_cert_path": "/custom/cert/file"}
    ),
    (
        ["--log-level", "DEBUG"],
          {"log_level": "DEBUG"}  # Test log level argument
    ),
    (
        ["--trace",  "EXECUTIONS", "CONFIGURATION", "--traces-dir", "/custom/trace/dir", "--traces-maxsize", "10000"],
          {"trace": ["EXECUTIONS", "CONFIGURATION"],  "traces_dir": "/custom/trace/dir",   "traces_maxsize":  10000}
    ),
    (
        ["--transport", "streamable-http", "--host", "127.0.0.1", "--port", "3001", "--mount-path", "/decision-mcp"],
          {"transport": "streamable-http",   "host": "127.0.0.1",   "port":  3001,    "mount_path": "/decision-mcp"}  # Test remote arguments
    ),
    (
        ["--transport", "streamable-http"],
          {"transport": "streamable-http", "host": "0.0.0.0", "port": 3000, "mount_path": "/mcp"}  # Test remote arguments with default values
    ),
    (
        ["--tags",  "Manage", "--tools",  "Tool1", "--no-tools",  "Tool2"],
          {"tags": ["Manage"],  "tools": ["Tool1"],  "no_tools": ["Tool2"]}
    ),
    (
        ["--tool-profile", "ALL"],
          {"tool_profile": "ALL"}
    ),
    (
        ["--tool-profile", "essential"],  # case-insensitive
          {"tool_profile": "ESSENTIAL"}
    ),
    (
        [],  # No arguments
        {"scope": "openid", "verifyssl": "True", "log_level": "INFO", "transport":"stdio"}  # Default values
    ),
])
def test_parse_arguments(args, expected):  # Added 'expected' parameter
    with patch('sys.argv', ['script'] + args), \
         patch.dict('os.environ', {}, clear=False) as env:
        env.pop('PORT', None)
        env.pop('HOST', None)
        env.pop('TRANSPORT', None)
        env.pop('MOUNT_PATH', None)
        parsed_args = parse_arguments()
        for key, value in expected.items():
            assert getattr(parsed_args, key) == value

# Test credentials creation
def test_create_credentials_basic_auth():
    args = argparse.Namespace(
        url="http://test:9060/decisioncenter-api",
        res_url=None,
        username="test_user",
        password="test_pass",
        zenapikey=None,
        client_id=None,
        client_secret=None,
        issuer_url=None,
        introspection_url=None,
        token_url=None,
        mcp_ext_url=None,
        scope="openid",
        verifyssl="True",
        verifyssl_hostname="True",
        ssl_cert_path=None,
        pkjwt_cert_path=None,
        pkjwt_key_path=None,
        pkjwt_key_password=None,
        mtls_cert_path=None,
        mtls_key_path=None,
        mtls_key_password=None,
        console_auth_type=None,
        runtime_auth_type=None,
        log_level="INFO",
        trace = None, traces_dir = None, traces_maxsize = 200,
    )
    credentials = create_credentials(args)
    assert credentials.odm_url == "http://test:9060/decisioncenter-api"
    assert credentials.username == "test_user"
    assert credentials.password == "test_pass"

# Test SSL verification
@pytest.mark.parametrize("verify_ssl, expected", [
    ("True",  True),
    ("False", False)
])
def test_ssl_verification(verify_ssl, expected):
    args = argparse.Namespace(
        url="http://test:9060/decisioncenter-api",
        res_url=None,
        username="test_user",
        password="test_pass",
        zenapikey=None,
        client_id=None,
        client_secret=None,
        issuer_url=None,
        introspection_url=None,
        token_url=None,
        mcp_ext_url=None,
        scope="openid",
        verifyssl=verify_ssl,
        verifyssl_hostname="True",
        ssl_cert_path=None,
        pkjwt_cert_path=None,
        pkjwt_key_path=None,
        pkjwt_key_password=None,
        mtls_cert_path=None,
        mtls_key_path=None,
        mtls_key_password=None,
        console_auth_type=None,
        runtime_auth_type=None,
        log_level="INFO",
        trace = None, traces_dir = None, traces_maxsize = 200,
    )
    credentials = create_credentials(args)
    assert credentials.verify_ssl == expected

# Test tags,tool,no-tools verification
@pytest.mark.parametrize("tags, expected_tags", [
    (["Admin", "Build", "DBAdmin"], ["admin", "build", "dbadmin"]),
    (["Explore"],                   ["explore"])
])
@pytest.mark.parametrize("tools, expected_tools", [
    (["Tool1", "Tool2", "TOOL3"], ["tool1", "tool2", "tool3"]),
    (["tool4"],                   ["tool4"])
])
@pytest.mark.parametrize("notools, expected_notools", [
    (["Tool1", "Tool2", "TOOL3"], ["tool1", "tool2", "tool3"]),
    (["tool4"],                   ["tool4"])
])
def test_tags_verification(tags, expected_tags, tools, expected_tools, notools, expected_notools):
    args = argparse.Namespace(
        url="http://test:9060/decisioncenter-api",
        res_url=None,
        username="test_user",
        password="test_pass",
        zenapikey=None,
        client_id=None,
        client_secret=None,
        issuer_url=None,
        introspection_url=None,
        userinfo_url=None,
        token_url=None,
        mcp_ext_url=None,
        scope="openid",
        verifyssl="True",
        verifyssl_hostname="True",
        ssl_cert_path=None,
        pkjwt_cert_path=None,
        pkjwt_key_path=None,
        pkjwt_key_password=None,
        mtls_cert_path=None,
        mtls_key_path=None,
        mtls_key_password=None,
        console_auth_type=None,
        runtime_auth_type=None,
        log_level="INFO",
        trace = [], traces_dir = None, traces_maxsize = 200,
        tags=tags,
        tools=tools,
        no_tools=notools,
        tool_profile="ALL",
        transport=None,
        host=None,
        port=None,
        mount_path=None,
        jwks_url=None,
        jwt_algorithms=None,
        https_cert_path=None,
        https_key_path=None,
        https_key_password=None,
    )
    MCPServer.update_repository = Mock(return_value = {})
    server = init(args)
    assert server.tags == expected_tags
    assert server.tools == expected_tools
    assert server.no_tools == expected_notools


# Test that string values (as coming from env variables) accept whitespace, comma and semicolon separators
def _make_init_args(**overrides):
    values = dict(
        url="http://test:9060/decisioncenter-api", res_url=None,
        username="test_user", password="test_pass", zenapikey=None,
        client_id=None, client_secret=None, issuer_url=None,
        introspection_url=None, userinfo_url=None, token_url=None, mcp_ext_url=None,
        scope="openid", verifyssl="True", verifyssl_hostname="True", ssl_cert_path=None,
        pkjwt_cert_path=None, pkjwt_key_path=None, pkjwt_key_password=None,
        mtls_cert_path=None, mtls_key_path=None, mtls_key_password=None,
        console_auth_type=None, runtime_auth_type=None, log_level="INFO",
        trace="", traces_dir=None, traces_maxsize=200,
        tags="", tools="", no_tools="", tool_profile="ALL",
        transport=None, host=None, port=None, mount_path=None,
        jwks_url=None, jwt_algorithms=None,
        https_cert_path=None, https_key_path=None, https_key_password=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)

@pytest.mark.parametrize("raw", [
    "Admin Build DBAdmin",
    "Admin,Build,DBAdmin",
    "Admin;Build;DBAdmin",
    "Admin, Build;  DBAdmin",
    " Admin,Build;DBAdmin; ",
])
def test_tags_tools_no_tools_string_separators(raw):
    expected = ["admin", "build", "dbadmin"]
    MCPServer.update_repository = Mock(return_value = {})
    server = init(_make_init_args(tags=raw, tools=raw, no_tools=raw))
    assert server.tags == expected
    assert server.tools == expected
    assert server.no_tools == expected

@pytest.mark.parametrize("raw, expected", [
    ("EXECUTIONS CONFIGURATION",    ["EXECUTIONS", "CONFIGURATION"]),
    ("EXECUTIONS,CONFIGURATION",    ["EXECUTIONS", "CONFIGURATION"]),
    ("EXECUTIONS;CONFIGURATION",    ["EXECUTIONS", "CONFIGURATION"]),
    ("EXECUTIONS, CONFIGURATION; ", ["EXECUTIONS", "CONFIGURATION"]),
    ("",                            []),
])
def test_trace_string_separators(raw, expected):
    MCPServer.update_repository = Mock(return_value = {})
    server = init(_make_init_args(trace=raw))
    assert server.trace == expected
def test_tool_profile_passed_to_server():
    MCPServer.update_repository = Mock(return_value = {})
    assert init(_make_init_args(tool_profile="ESSENTIAL")).essential_tools is True
    assert init(_make_init_args(tool_profile="essential")).essential_tools is True
    assert init(_make_init_args(tool_profile="ALL")).essential_tools is False

def test_tool_profile_default_is_essential():
    with patch('sys.argv', ['script']), patch.dict('os.environ', {}, clear=False) as env:
        env.pop('TOOL_PROFILE', None)
        assert parse_arguments().tool_profile == "ESSENTIAL"

def test_tool_profile_from_env():
    with patch('sys.argv', ['script']), patch.dict('os.environ', {'TOOL_PROFILE': 'all'}):
        assert parse_arguments().tool_profile == "ALL"

def test_tool_profile_invalid_value_exits():
    with patch('sys.argv', ['script', '--tool-profile', 'SOME']), pytest.raises(SystemExit):
        parse_arguments()

def test_essential_tools_flag_removed():
    with patch('sys.argv', ['script', '--essential-tools']), pytest.raises(SystemExit):
        parse_arguments()

def test_start_logs_tool_profile(caplog):
    MCPServer.update_repository = Mock(return_value = {})
    for profile, label in (("ESSENTIAL", "Tool profile: ESSENTIAL"), ("ALL", "Tool profile: ALL")):
        server = init(_make_init_args(tool_profile=profile, transport="stdio"))
        with patch("decisioncenter_mcp_server.MCPServer.SDK_MCPServer") as sdk, caplog.at_level(logging.INFO):
            caplog.clear()
            server.start()
        assert any(label in r.getMessage() for r in caplog.records)

def test_init_passes_https_arguments():
    with patch('sys.argv', ['script', '--url', 'http://test:9060/decisioncenter-api', '--transport', 'streamable-http',
                            '--https-cert-path', 'cert.pem', '--https-key-path', 'key.pem', '--https-key-password', 'secret']):
        args = parse_arguments()
    MCPServer.update_repository = Mock(return_value = {})
    server = init(args)
    assert server.https_cert_path == 'cert.pem'
    assert server.https_key_path == 'key.pem'
    assert server.https_key_password == 'secret'

# Test environment variables
def test_environment_variables():
    with patch.dict(os.environ, {
        'ODM_URL': 'http://env-test:9060/decisioncenter-api',
        'ODM_USERNAME': 'env_user',
        'ODM_PASSWORD': 'env_pass',
        'LOG_LEVEL': 'DEBUG'
    }), patch('sys.argv', ['script']):  # Added sys.argv patch
        args = parse_arguments()
        assert args.url == 'http://env-test:9060/decisioncenter-api'
        assert args.username == 'env_user'
        assert args.password == 'env_pass'
        assert args.log_level == 'DEBUG'

class DummyTool:
    def __init__(self, name, description, input_schema):
        self.name = name
        self.description = description
        self.inputSchema = input_schema

# Mock the types module
@pytest.fixture
def mock_types():
    mock = Mock()
    mock.Tool = DummyTool
    return mock

@pytest.fixture
def mock_manager():
    manager = Mock()
    # Setup mock rulesets
    manager.fetch_endpoints.return_value = [
        {"url": "/v1/endpoint1",
         "operations": {
            "method":       {"name": "GET"},
            "operation_id": "endpoint1",
            "summary":      "summary1",
            "parameters": [
                {"name": "param1.1", "schema": {"type": {"value": "number"}}, "description": "description1", "required": True},
                {"name": "param1.2"}]
            }
        },
        {"url": "/v1/endpoint2",
         "operations": {
            "method":       {"name":"POST"},
            "operation_id": "endpoint2",
            "summary":      "summary2",
            "description":  "description2",
            "request_body": {
                "content": {
                    "type": {"value": "application/json"},
                    "schema": {
                        "properties": [
                            {"name": "param2.1", "schema": {"type": {"value": "number"}}, "description": "description1"},
                            {"name": "param2.2"}],
                        "required": ["param2.1"]
                        }
                    }
                }
            }
        }
    ]
    # Setup mock tools
    repo = {
        "endpoint1": Mock(
            method="GET",
            url="http://test:9060/decisioncenter-api/v1/endpoint1",
            parameters={
                "param1": {"in": "query"},
                "param2": {"in": "query"}
            },
            tool=Tool(
                name="endpoint1",
                title="summary1",
                description="summary1",
                input_schema={
                    "type": "object",
                    "properties": {
                        "param1.1": {
                            "type":        "number",
                            "description": "description1.1"
                        },
                        "param1.2": {
                            "type": "string"
                        }
                    },
                    "required": ["param1.1"]
                }
            )
        ),
        "endpoint2": Mock(
            method="GET",
            url="http://test:9060/decisioncenter-api/v1/endpoint2",
            parameters={
                "param1": {"in": "body/json"},
                "param2": {"in": "body/json"}
            },
            tool=Tool(
                name="endpoint2",
                title="summary2",
                description="description2",
                input_schema={
                    "type": "object",
                    "properties": {
                        "param2.1": {
                            "type":        "number",
                            "description": "description2.1"
                        },
                        "param2.2": {
                            "type": "string"
                        }
                    },
                    "required": ["param2.2"]
                }
            )
        )
    }
    manager.generate_tools_format.return_value = repo, repo
    return manager

@pytest.fixture
def server(mock_manager):
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    server = MCPServer(credentials=credentials)
    server.manager = mock_manager
    server.repository_dc, server.repository_dc_admin = mock_manager.generate_tools_format()
    return server

@pytest.mark.asyncio
async def test_list_tools(server, mock_manager):
    # Execute
    tools = await server.list_tools()

    # Verify
    assert len(tools) == 2
    # assert mock_manager.fetch_endpoints.called
    # assert mock_manager.generate_tools_format.called
    
    # Verify tool properties
    assert tools[0].name == "endpoint1", f"{repr(tools[0])}"
    assert tools[0].title == "summary1"
    assert tools[0].description == "summary1"
    
    assert tools[1].name == "endpoint2", f"{repr(tools[1])}"
    assert tools[1].title == "summary2"
    assert tools[1].description == "description2"

    # Verify repository updates
    assert len(server.repository_dc) == 2
    assert "endpoint1" in server.repository_dc
    assert "endpoint2" in server.repository_dc


@pytest.mark.asyncio
async def test_list_tools_empty(server, mock_manager):
    # Setup empty response
    mock_manager.fetch_endpoints.return_value = []
    mock_manager.generate_tools_format.return_value = {}, {}
    server.repository_dc, server.repository_dc_admin = mock_manager.generate_tools_format()

    # Execute
    tools = await server.list_tools()

    # Verify
    assert len(tools) == 0
    assert len(server.repository_dc) == 0

@pytest.mark.asyncio
async def test_call_tool_success(server, mock_manager):
    # Setup mock response
    mock_manager.invokeDecisionCenterApi.return_value = {
        "result": "endpoint_result"
    }

    # Setup test data
    tool_name = "endpoint1"
    arguments = {"input": "test_value"}
    
    # Add tool to repository
    server.repository_dc[tool_name] = Mock(name="endpoint1")

    # Execute
    result = await server.call_tool(tool_name, arguments, {})

    # Verify
    assert mock_manager.invokeDecisionCenterApi.called

    # Verify response format
    assert len(result.content) == 1
    assert isinstance(result.content[0], TextContent)
    assert result.content[0].type == "text"
    
    # Verify response content
    response_data = json.loads(result.content[0].text)
    assert response_data["result"] == "endpoint_result"

@pytest.mark.asyncio
async def test_call_tool_unknown_tool(server):
    # Try to call non-existent tool
    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("unknown_tool", {}, {})
    assert str(exc_info.value) == "Unknown tool: unknown_tool"

@pytest.mark.asyncio
async def test_call_tool_non_dict_response(server, mock_manager):
    # Setup mock response as string
    mock_manager.invokeDecisionCenterApi.return_value = "string_response"
    tool_name = "tool1"
    server.repository_dc[tool_name] = Mock()

    # Execute
    result = await server.call_tool(tool_name, {}, {})

    # Verify string handling
    assert len(result.content) == 1
    assert isinstance(result.content[0], TextContent)
    assert result.content[0].text == "string_response"

# Test transport configuration
def test_server_initialization_with_streamable_http_transport():
    """Test MCPServer initialization with streamable-http transport."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    
    # Create server with streamable-http transport
    server = MCPServer(
        credentials=credentials,
        transport="streamable-http",
        host="127.0.0.1",
        port=3001,
        path="/decision-mcp"
    )
    
    # Verify transport configuration
    assert server.transport == "streamable-http"
    assert server.host == "127.0.0.1"
    assert server.port == 3001
    assert server.path == "/decision-mcp"

def test_server_start_with_streamable_http_transport():
    """Test that server.start() correctly configures SDK_MCPServer with streamable-http transport."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test",
        client_id="clientid",
    )
    
    # Create server with streamable-http transport
    server = MCPServer(
        credentials=credentials,
        transport="streamable-http",
        host="127.0.0.1",
        port=3001,
        path="/custom-path",
        issuer_url="https://openid-provider",
    )
    
    # Mock the SDK_MCPServer and its run method
    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_fastmcp_class, \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager') as mock_manager_class:
        
        # Setup mocks
        mock_fastmcp = mock_fastmcp_class.return_value
        mock_fastmcp._mcp_server = Mock()
        mock_fastmcp._mcp_server.list_resources = Mock()
        mock_fastmcp._mcp_server.read_resource = Mock()
        mock_fastmcp._mcp_server.list_tools = Mock()
        mock_fastmcp._mcp_server.call_tool = Mock()
        mock_fastmcp.run = Mock()
        
        mock_manager = mock_manager_class.return_value
        
        # Call start
        server.start()
        
        # Verify run was called with streamable-http transport
        mock_fastmcp.run.assert_called_once_with(transport="streamable-http", host='127.0.0.1', port=3001, streamable_http_path='/custom-path', stateless_http=True)
        
        # Verify manager was initialized
        assert server.manager is not None

@pytest.mark.parametrize("transport, app_factory", [
    ("streamable-http", "streamable_http_app"),
    ("sse",             "sse_app"),
])
def test_server_start_with_https(transport, app_factory):
    """Test that server.start() serves the FastMCP app over HTTPS with uvicorn when a certificate is provided."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    server = MCPServer(
        credentials=credentials,
        transport=transport,
        host="127.0.0.1",
        port=3443,
        https_cert_path="cert.pem",
        https_key_path="key.pem",
        https_key_password="secret",
    )

    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_fastmcp_class, \
         patch('decisioncenter_mcp_server.MCPServer.uvicorn') as mock_uvicorn:
        mock_fastmcp = mock_fastmcp_class.return_value
        mock_fastmcp.settings.log_level = "INFO"

        server.start()

        if transport == "streamable-http":
            mock_fastmcp.streamable_http_app.assert_called_once_with(
                host="127.0.0.1",
                streamable_http_path="/mcp",
                stateless_http=True,
            )
        else:
            mock_fastmcp.sse_app.assert_called_once_with(
                host="127.0.0.1",
                sse_path="/mcp",
            )

        app = getattr(mock_fastmcp, app_factory).return_value
        mock_uvicorn.run.assert_called_once_with(app,
                                                 host="127.0.0.1",
                                                 port=3443,
                                                 log_level="info",
                                                 ssl_certfile="cert.pem",
                                                 ssl_keyfile="key.pem",
                                                 ssl_keyfile_password="secret")
        mock_fastmcp.run.assert_not_called()

@pytest.mark.parametrize("cert, key", [
    ("cert.pem", None),
    (None,       "key.pem"),
])
def test_server_https_requires_cert_and_key(cert, key):
    """Test that a certificate without a private key (or the reverse) is rejected."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    with pytest.raises(ValueError):
        MCPServer(credentials=credentials, transport="streamable-http", https_cert_path=cert, https_key_path=key)

def test_server_initialization_with_default_transport():
    """Test MCPServer initialization with default stdio transport."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    
    # Create server with default transport
    server = MCPServer(
        credentials=credentials,
        issuer_url="https://openid-provider",
    )
    
    # Verify default transport configuration
    assert server.transport == "stdio"
    assert server.host == "0.0.0.0"
    assert server.port == 3000
    assert server.path == "/mcp"

def test_server_start_with_sse_transport():
    """Test that server.start() correctly configures SDK_MCPServer with sse transport."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test"
    )
    
    # Create server with streamable-http transport
    server = MCPServer(
        credentials=credentials,
        transport="sse",
        host="127.0.0.1",
        port=3001,
        path="/custom-path",
        issuer_url="https://openid-provider",
    )
    
    # Mock the SDK_MCPServer and its run method
    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_fastmcp_class, \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager') as mock_manager_class:
        
        # Setup mocks
        mock_fastmcp = mock_fastmcp_class.return_value
        mock_fastmcp._mcp_server = Mock()
        mock_fastmcp._mcp_server.list_resources = Mock()
        mock_fastmcp._mcp_server.read_resource = Mock()
        mock_fastmcp._mcp_server.list_tools = Mock()
        mock_fastmcp._mcp_server.call_tool = Mock()
        mock_fastmcp.run = Mock()
        
        mock_manager = mock_manager_class.return_value
        
        # Call start
        server.start()
        
        # Verify run was called with streamable-http transport
        mock_fastmcp.run.assert_called_once_with(transport="sse", host='127.0.0.1', port=3001, streamable_http_path='/custom-path', stateless_http=True)
        
        # Verify manager was initialized
        assert server.manager is not None


# ---------------------------------------------------------------------------
# Tests for the access-log suppression filter used when probes are enabled
# ---------------------------------------------------------------------------

import logging as _logging
from decisioncenter_mcp_server.MCPServer import _SuppressAccessLogForProbes


def _make_record(client_addr: str, method: str = "GET", path: str = "/", status_code: int = 200) -> _logging.LogRecord:
    """Build a uvicorn-style access log record matching the real 5-element args tuple.

    Uvicorn emits: logger.info('%s - "%s %s HTTP/%s" %d', client_addr, method, path, http_version, status_code)
    so record.args is (client_addr, method, path, http_version, status_code).
    """
    record = _logging.LogRecord(
        "uvicorn.access", _logging.INFO, "", 0,
        '%s - "%s %s HTTP/%s" %d',
        (),
        None,
    )
    record.args = (client_addr, method, path, "1.1", status_code)
    return record


def test_probes_enabled_same_host_is_suppressed():
    """A request from the local IP must be filtered out (filter returns False)."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("10.0.0.1:12345")) is False


def test_probes_enabled_different_host_non_root_path_is_not_suppressed():
    """A request from a different IP to a non-root path must pass through (filter returns True)."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("10.0.0.2:12345", path="/mcp")) is True


def test_probes_enabled_root_path_from_any_host_is_suppressed():
    """A GET / request from any external IP must be suppressed (health-check route)."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("192.168.53.112:8151",  path="/")) is False
    assert f.filter(_make_record("192.168.92.152:58576", path="/")) is False
    assert f.filter(_make_record("10.0.0.2:12345",       path="/")) is False


def test_probes_enabled_root_path_from_local_host_is_suppressed():
    """A GET / request from the local pod IP is also suppressed."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("10.0.0.1:12345", path="/")) is False


def test_probes_enabled_logging_filter_passes_when_not_suppressed():
    """A record with no args tuple passes through (non-access-log record)."""
    f = _SuppressAccessLogForProbes("10.0.0.1")
    record = _logging.LogRecord("uvicorn.access", _logging.INFO, "", 0, "plain message", (), None)
    assert f.filter(record) is True


def test_probes_enabled_logging_filter_drops_when_suppressed():
    """IP prefix match is exact: 10.0.0.10 must not match local_ip 10.0.0.1."""
    f = _SuppressAccessLogForProbes("10.0.0.1")
    # 10.0.0.10 starts with "10.0.0.1" but not "10.0.0.1:" — must NOT be suppressed
    assert f.filter(_make_record("10.0.0.10:12345", path="/mcp")) is True


def test_probes_enabled_401_post_from_same_pod_ip_is_suppressed():
    """A 401 POST /mcp from the pod's own IP (probe auth failure) must be suppressed."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("10.0.0.1:41008", method="POST", path="/mcp", status_code=401)) is False


def test_probes_enabled_401_post_from_loopback_is_suppressed():
    """A 401 POST /mcp arriving via 127.0.0.1 must be suppressed even when the
    resolved pod IP is different — loopback is always treated as local."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("127.0.0.1:41008", method="POST", path="/mcp", status_code=401)) is False


def test_probes_enabled_401_post_from_different_host_is_not_suppressed():
    """A 401 POST /mcp from a different IP must still pass through."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    assert f.filter(_make_record("192.168.1.1:41008", method="POST", path="/mcp", status_code=401)) is True


def test_probes_enabled_filter_on_root_handler_suppresses_propagated_record():
    """When the filter is attached to a root handler (to intercept propagated records),
    it must still suppress uvicorn.access records from the local IP."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    record = _make_record("10.0.0.1:41008", method="POST", path="/mcp", status_code=401)
    # Simulate propagation: the record arrives at a root handler with logger name still "uvicorn.access"
    assert f.filter(record) is False


def test_probes_enabled_filter_on_root_handler_suppresses_loopback_propagated_record():
    """Filter on a root handler must also suppress loopback records propagated from uvicorn.access."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    record = _make_record("127.0.0.1:41008", method="POST", path="/mcp", status_code=401)
    assert f.filter(record) is False


def test_probes_enabled_filter_on_root_handler_passes_non_uvicorn_records():
    """When the filter is attached to a root handler, records from other loggers
    (e.g. application code) must never be suppressed, even if their args happen
    to start with the local IP."""
    local_ip = "10.0.0.1"
    f = _SuppressAccessLogForProbes(local_ip)
    # A record from a different logger — must always pass through
    record = _logging.LogRecord("myapp", _logging.INFO, "", 0, "some message", (), None)
    record.args = ("10.0.0.1:9999", "extra", "data")
    assert f.filter(record) is True


def test_probes_enabled_configure_logging_is_patched_on_start():
    """When RUNNING_IN_POD=True and transport is streamable-http, start() must
    patch uvicorn.Config.configure_logging so the access-log filter survives dictConfig."""
    import uvicorn.config as _uvicorn_config

    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test",
    )
    server = MCPServer(
        credentials=credentials,
        transport="streamable-http",
        host="127.0.0.1",
        port=3001,
        path="/mcp",
    )

    original_configure_logging = _uvicorn_config.Config.configure_logging

    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_cls, \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager'), \
         patch.dict(os.environ, {"RUNNING_IN_POD": "True"}), \
         patch('socket.gethostbyname', return_value="10.0.0.1"):

        mock_fastmcp = mock_cls.return_value
        mock_fastmcp.run = Mock()

        init_logging("INFO", "streamable-http")
        server.start()

        # configure_logging must have been replaced with the wrapper
        assert _uvicorn_config.Config.configure_logging is not original_configure_logging

    # Restore so other tests are not affected
    _uvicorn_config.Config.configure_logging = original_configure_logging


def test_probes_not_enabled_configure_logging_is_not_patched():
    """When RUNNING_IN_POD is not set, configure_logging must not be touched."""
    import uvicorn.config as _uvicorn_config

    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        username="test",
        password="test",
    )
    server = MCPServer(
        credentials=credentials,
        transport="streamable-http",
        host="127.0.0.1",
        port=3001,
        path="/mcp",
    )

    original_configure_logging = _uvicorn_config.Config.configure_logging

    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_cls, \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager'), \
         patch.dict(os.environ, {}, clear=False):

        os.environ.pop("RUNNING_IN_POD", None)
        mock_fastmcp = mock_cls.return_value
        mock_fastmcp.run = Mock()

        server.start()

        assert _uvicorn_config.Config.configure_logging is original_configure_logging


# ---------------------------------------------------------------------------
# Tests for userinfo-based token validation
# ---------------------------------------------------------------------------

def _make_server_with_userinfo(userinfo_url, introspection_url=None):
    """Helper: build an MCPServer configured with the given URL(s)."""
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        client_id="test-client",
        client_secret="test-secret",
        token_url="https://idp.example.com/token",
        username=None,
        password=None,
    )
    return MCPServer(
        credentials=credentials,
        transport="streamable-http",
        issuer_url="https://idp.example.com",
        introspection_url=introspection_url,
        userinfo_url=userinfo_url,
        mcp_ext_url="https://mcp.example.com",
    )


def test_use_user_credentials_with_userinfo_url_only():
    """use_user_credentials() must return True when only userinfo_url is set (no introspection_url)."""
    server = _make_server_with_userinfo("https://idp.example.com/oauth2/userInfo")
    assert server.use_user_credentials() is True


def test_use_user_credentials_requires_at_least_one_validation_url():
    """use_user_credentials() must return False when neither introspection_url nor userinfo_url is set."""
    server = _make_server_with_userinfo(userinfo_url=None, introspection_url=None)
    assert server.use_user_credentials() is False


def test_parse_arguments_userinfo_url():
    """--userinfo-url must be parsed into args.userinfo_url."""
    with patch('sys.argv', ['script', '--userinfo-url', 'https://idp.example.com/oauth2/userInfo']), \
         patch.dict('os.environ', {}, clear=False) as env:
        env.pop('USERINFO_URL', None)
        args = parse_arguments()
        assert args.userinfo_url == 'https://idp.example.com/oauth2/userInfo'


def test_parse_arguments_userinfo_url_from_env():
    """USERINFO_URL env var must populate args.userinfo_url."""
    with patch('sys.argv', ['script']), \
         patch.dict('os.environ', {'USERINFO_URL': 'https://idp.example.com/userinfo'}, clear=False):
        args = parse_arguments()
        assert args.userinfo_url == 'https://idp.example.com/userinfo'


def test_validate_token_via_userinfo_success():
    """validate_token_via_userinfo() must return an AccessToken when the userinfo endpoint responds 200."""
    server = _make_server_with_userinfo("https://idp.example.com/oauth2/userInfo")

    userinfo_response = {
        "sub": "user-123",
        "email": "user@example.com",
        "scope": "openid email",
    }
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = userinfo_response
    mock_response.raise_for_status = Mock()

    with patch('requests.get', return_value=mock_response) as mock_get:
        token = "eyJmake.token.here"
        result = server.validate_token_via_userinfo(token)

    mock_get.assert_called_once()
    call_kwargs = mock_get.call_args
    assert call_kwargs.kwargs.get("url") == "https://idp.example.com/oauth2/userInfo"
    assert call_kwargs.kwargs["headers"]["Authorization"] == f"Bearer {token}"

    from mcp.server.auth.provider import AccessToken
    assert isinstance(result, AccessToken)
    assert result.token == token
    assert result.subject == "user-123"
    assert "openid" in result.scopes


def test_validate_token_via_userinfo_failure():
    """validate_token_via_userinfo() must return None when the endpoint rejects the token."""
    server = _make_server_with_userinfo("https://idp.example.com/oauth2/userInfo")

    mock_response = Mock()
    mock_response.raise_for_status.side_effect = Exception("401 Unauthorized")

    with patch('requests.get', return_value=mock_response):
        result = server.validate_token_via_userinfo("bad-token")

    assert result is None


def test_get_mcp_token_uses_userinfo_when_no_introspection():
    """get_mcp_token() must call validate_token_via_userinfo when only userinfo_url is set."""
    server = _make_server_with_userinfo("https://idp.example.com/oauth2/userInfo")

    from mcp.server.auth.provider import AccessToken
    fake_token = AccessToken(token="t", client_id="c", scopes=[], expires_at=9999999999)

    with patch.object(server, 'validate_token_via_userinfo', return_value=fake_token) as mock_userinfo, \
         patch.object(server, 'introspect_token') as mock_introspect:
        result, _ = server.get_mcp_token("t")

    mock_userinfo.assert_called_once_with("t")
    mock_introspect.assert_not_called()
    assert result == fake_token


def test_get_mcp_token_uses_introspection_when_both_urls_set():
    """get_mcp_token() must prefer introspect_token when introspection_url is also set."""
    server = _make_server_with_userinfo(
        userinfo_url="https://idp.example.com/oauth2/userInfo",
        introspection_url="https://idp.example.com/oauth2/introspect",
    )

    from mcp.server.auth.provider import AccessToken
    fake_token = AccessToken(token="t", client_id="c", scopes=[], expires_at=9999999999)

    with patch.object(server, 'introspect_token', return_value=fake_token) as mock_introspect, \
         patch.object(server, 'validate_token_via_userinfo') as mock_userinfo:
        result, _ = server.get_mcp_token("t")

    mock_introspect.assert_called_once_with("t")
    mock_userinfo.assert_not_called()
    assert result == fake_token


def test_get_current_user_details():
    """get_current_user_details() returns a dict containing subject and all claims from the access token."""
    from mcp.server.auth.provider import AccessToken
    from decisioncenter_mcp_server.Credentials import Credentials
    from decisioncenter_mcp_server.MCPServer import MCPServer

    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", username="test", password="pwd")
    server = MCPServer(credentials=cred)

    mock_token = AccessToken(
        token="test-token",
        client_id="client123",
        scopes=["openid"],
        expires_at=9999999999,
        subject="user-sub-123",
        claims={"username": "jdoe", "email": "jdoe@example.com", "name": "John Doe", "preferred_username": "john"}
    )

    with patch("decisioncenter_mcp_server.MCPServer.get_access_token", return_value=mock_token):
        details = server.get_current_user_details()
        assert details == {
            "subject": "user-sub-123",
            "username": "jdoe",
            "email": "jdoe@example.com",
            "name": "John Doe",
            "preferred_username": "john"
        }

    # When no access token is found, an exception is raised
    with patch("decisioncenter_mcp_server.MCPServer.get_access_token", return_value=None):
        with pytest.raises(Exception, match="No access token found for the current request"):
            server.get_current_user_details()


@pytest.mark.asyncio
async def test_call_tool_records_user_details_when_using_user_credentials(mock_manager):
    """When use_user_credentials() is True, call_tool passes user_details to invokeDecisionCenterApi."""
    from mcp.server.auth.provider import AccessToken
    from decisioncenter_mcp_server.Credentials import Credentials
    from decisioncenter_mcp_server.MCPServer import MCPServer

    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", client_id="my-client")
    server = MCPServer(
        credentials=cred,
        transport="sse",
        mcp_ext_url="https://mcp.example.com",
        issuer_url="https://idp.example.com",
        introspection_url="https://idp.example.com/introspect",
    )
    server.manager = mock_manager

    tool_name = "endpoint1"
    server.repository_dc_admin[tool_name] = Mock(name="endpoint1")
    mock_manager.invokeDecisionCenterApi.return_value = {"status": "ok"}

    mock_token = AccessToken(
        token="user-bearer-token",
        client_id="my-client",
        scopes=["openid"],
        expires_at=9999999999,
        subject="john.doe@example.com",
        claims={"username": "johndoe", "name": "John Doe"}
    )

    with patch.object(server, 'use_user_credentials', return_value=True), \
         patch.object(server, 'get_user_credentials', return_value=cred), \
         patch("decisioncenter_mcp_server.MCPServer.get_access_token", return_value=mock_token):
        result = await server.call_tool(tool_name, {"arg1": "val1"}, {})

    mock_manager.invokeDecisionCenterApi.assert_called_once_with(
        server.repository_dc_admin[tool_name],
        {"arg1": "val1"},
        False,
        cred,
        user_details={"subject": "john.doe@example.com", "username": "johndoe", "name": "John Doe"}
    )


# ---------------------------------------------------------------------------
# decode_token / JWKS tests
# ---------------------------------------------------------------------------

def _make_rsa_key_pair():
    """Generate a fresh RSA key pair and return (private_key, public_key)."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )
    return private_key, private_key.public_key()


def _make_signed_jwt(private_key, payload: dict, kid: str = "key-1") -> str:
    """Sign *payload* with *private_key* using RS256 and embed *kid* in the header."""
    import jwt as pyjwt
    return pyjwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


def _make_server_with_jwks(jwks_url: str, jwt_algorithms=None):
    credentials = Credentials(
        odm_url="http://test:9060/decisioncenter-api",
        client_id="test-client",
        client_secret="test-secret",
        token_url="https://idp.example.com/token",
        username=None,
        password=None,
        scope="openid",
    )
    kwargs = dict(
        credentials=credentials,
        transport="streamable-http",
        issuer_url="https://idp.example.com",
        mcp_ext_url="https://mcp.example.com",
        jwks_url=jwks_url,
    )
    if jwt_algorithms is not None:
        kwargs["jwt_algorithms"] = jwt_algorithms
    return MCPServer(**kwargs)


def _make_jwk_set(public_key, kid: str = "key-1") -> dict:
    """Return a minimal JWKS dict for the given RSA public key."""
    from jwt import PyJWKSet
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    import base64, struct

    pub = public_key.public_numbers()

    def _int_to_base64url(n):
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()

    return {
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": _int_to_base64url(pub.n),
            "e": _int_to_base64url(pub.e),
        }]
    }


# -- argument parsing --------------------------------------------------------

def test_parse_arguments_jwks_url():
    """--jwks-url must be parsed into args.jwks_url."""
    with patch('sys.argv', ['script', '--jwks-url', 'https://idp.example.com/jwks']), \
         patch.dict('os.environ', {}, clear=False) as env:
        env.pop('JWKS_URL', None)
        args = parse_arguments()
        assert args.jwks_url == 'https://idp.example.com/jwks'


def test_parse_arguments_jwks_url_from_env():
    """JWKS_URL env var must populate args.jwks_url."""
    with patch('sys.argv', ['script']), \
         patch.dict('os.environ', {'JWKS_URL': 'https://idp.example.com/jwks'}, clear=False):
        args = parse_arguments()
        assert args.jwks_url == 'https://idp.example.com/jwks'


def test_parse_arguments_jwt_algorithms():
    """--jwt-algorithms must be parsed as a list of strings."""
    with patch('sys.argv', ['script', '--jwt-algorithms', 'RS256', 'ES256']), \
         patch.dict('os.environ', {}, clear=False) as env:
        env.pop('JWT_ALGORITHMS', None)
        args = parse_arguments()
        assert args.jwt_algorithms == ['RS256', 'ES256']


def test_parse_arguments_jwt_algorithms_default():
    """When --jwt-algorithms is omitted, args.jwt_algorithms must be None (default applied by MCPServer)."""
    with patch('sys.argv', ['script']), \
         patch.dict('os.environ', {}, clear=False) as env:
        env.pop('JWT_ALGORITHMS', None)
        args = parse_arguments()
        assert args.jwt_algorithms is None


# -- MCPServer constructor ---------------------------------------------------

def test_server_default_jwt_algorithms():
    """When jwt_algorithms is not passed, MCPServer uses DEFAULT_JWT_ALGORITHMS."""
    server = _make_server_with_jwks("https://idp.example.com/jwks")
    assert server.jwt_algorithms == MCPServer.DEFAULT_JWT_ALGORITHMS


def test_server_custom_jwt_algorithms():
    """When jwt_algorithms is passed, MCPServer uses it."""
    server = _make_server_with_jwks("https://idp.example.com/jwks", jwt_algorithms=["RS256"])
    assert server.jwt_algorithms == ["RS256"]


def test_jwt_algorithms_from_env_space_separated():
    """JWT_ALGORITHMS env var with space-separated values is split into a list by init()."""
    with patch('sys.argv', ['script']), \
         patch.dict('os.environ', {'JWT_ALGORITHMS': 'RS256 ES384 RS512'}, clear=False):
        args = parse_arguments()
        # argparse passes the env-var default through as a plain string (nargs='+' only applies to CLI tokens)
        assert args.jwt_algorithms == 'RS256 ES384 RS512'
        # init() splits it — replicate the same logic here
        jwt_algorithms = args.jwt_algorithms.split() if isinstance(args.jwt_algorithms, str) else args.jwt_algorithms
        assert jwt_algorithms == ['RS256', 'ES384', 'RS512']


# -- Subscription bus and resource notification tests -------------------------

from mcp.server.subscriptions import InMemorySubscriptionBus, ResourcesListChanged
from unittest.mock import AsyncMock

def test_mcpserver_subscriptions_default():
    """MCPServer initializes an InMemorySubscriptionBus by default."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="test", password="test")
    server = MCPServer(credentials=credentials)
    assert isinstance(server.subscriptions, InMemorySubscriptionBus)
    assert server.subscription_bus is server.subscriptions


def test_mcpserver_subscriptions_custom():
    """MCPServer uses the provided SubscriptionBus."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="test", password="test")
    bus = InMemorySubscriptionBus()
    server = MCPServer(credentials=credentials, subscriptions=bus)
    assert server.subscriptions is bus
    assert server.subscription_bus is bus


def test_init_passes_inmemory_subscription_bus():
    """init() creates an InMemorySubscriptionBus and passes it to MCPServer."""
    with patch('sys.argv', ['script', '--url', 'http://test:9060/decisioncenter-api']), \
         patch('decisioncenter_mcp_server.MCPServer.MCPServer.update_repository'):
        args = parse_arguments()
        server = init(args)
        assert isinstance(server.subscriptions, InMemorySubscriptionBus)


def test_server_start_passes_subscriptions_to_sdk():
    """server.start() passes the subscription bus to SDK_MCPServer."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="test", password="test")
    bus = InMemorySubscriptionBus()
    server = MCPServer(credentials=credentials, subscriptions=bus)

    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer') as mock_cls, \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager'):
        mock_fastmcp = mock_cls.return_value
        mock_fastmcp.run = Mock()
        server.start()

        mock_cls.assert_called_once()
        _, kwargs = mock_cls.call_args
        assert kwargs.get("subscriptions") is bus


@pytest.mark.asyncio
async def test_call_tool_notifies_resources_changed_when_trace_executions_enabled(server, mock_manager):
    """call_tool invokes context.notify_resources_changed() when trace_executions is True."""
    server.trace_recorder.trace_executions = True
    mock_manager.invokeDecisionCenterApi.return_value = {"result": "ok"}
    tool_name = "endpoint1"
    server.repository_dc[tool_name] = Mock(name="endpoint1")

    mock_context = Mock()
    mock_context.notify_resources_changed = AsyncMock()

    result = await server.call_tool(tool_name, {"param": "val"}, mock_context)
    assert not result.is_error
    mock_context.notify_resources_changed.assert_awaited_once()


@pytest.mark.asyncio
async def test_call_tool_does_not_notify_resources_changed_when_trace_executions_disabled(server, mock_manager):
    """call_tool does not invoke context.notify_resources_changed() when trace_executions is False."""
    server.trace_recorder.trace_executions = False
    mock_manager.invokeDecisionCenterApi.return_value = {"result": "ok"}
    tool_name = "endpoint1"
    server.repository_dc[tool_name] = Mock(name="endpoint1")

    mock_context = Mock()
    mock_context.notify_resources_changed = AsyncMock()

    result = await server.call_tool(tool_name, {"param": "val"}, mock_context)
    assert not result.is_error
    mock_context.notify_resources_changed.assert_not_called()


def test_jwt_algorithms_from_env_single_value():
    """JWT_ALGORITHMS env var with a single value is preserved as a one-element list by init()."""
    with patch('sys.argv', ['script']), \
         patch.dict('os.environ', {'JWT_ALGORITHMS': 'RS256'}, clear=False):
        args = parse_arguments()
        assert args.jwt_algorithms == 'RS256'
        jwt_algorithms = args.jwt_algorithms.split() if isinstance(args.jwt_algorithms, str) else args.jwt_algorithms
        assert jwt_algorithms == ['RS256']


# -- decode_token ------------------------------------------------------------

def test_decode_token_success():
    """decode_token() must return an AccessToken for a valid RS256-signed JWT."""
    import time
    from mcp.server.auth.provider import AccessToken

    private_key, public_key = _make_rsa_key_pair()
    kid = "key-1"
    exp = int(time.time()) + 3600
    payload = {
        "sub": "user-42",
        "azp": "my-client",
        "scope": "openid email",
        "exp": exp,
        "aud": "my-resource",
        "email": "user@example.com",
        "preferred_username": "u42",
    }
    token = _make_signed_jwt(private_key, payload, kid=kid)
    jwks = _make_jwk_set(public_key, kid=kid)

    server = _make_server_with_jwks("https://idp.example.com/jwks")

    with patch("jwt.PyJWKClient.get_signing_key_from_jwt") as mock_get_key:
        from jwt import PyJWK
        mock_get_key.return_value = PyJWK.from_dict(jwks["keys"][0])
        result = server.decode_token(token)

    assert isinstance(result, AccessToken)
    assert result.token == token
    assert result.subject == "user-42"
    assert result.client_id == "my-client"
    assert result.expires_at == exp
    assert result.resource == "my-resource"
    assert "openid" in result.scopes
    assert result.claims == {"email": "user@example.com", "preferred_username": "u42"}


def test_decode_token_uses_cache_on_second_call():
    """decode_token() must not hit the JWKS endpoint on the second call for the same kid."""
    import time

    private_key, public_key = _make_rsa_key_pair()
    kid = "key-1"
    payload = {"sub": "u1", "scope": "openid", "exp": int(time.time()) + 3600}
    token = _make_signed_jwt(private_key, payload, kid=kid)
    jwks = _make_jwk_set(public_key, kid=kid)

    server = _make_server_with_jwks("https://idp.example.com/jwks")

    from jwt import PyJWK
    signing_key = PyJWK.from_dict(jwks["keys"][0])

    with patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=signing_key) as mock_get_key:
        server.decode_token(token)  # first call — populates cache
        server.decode_token(token)  # second call — must use cache
        assert mock_get_key.call_count == 1  # JWKS endpoint called only once


def test_decode_token_logs_jwks_failure(caplog):
    """decode_token() must log at DEBUG level when the JWKS key resolution fails."""
    import jwt as pyjwt
    import logging

    # Build a token with a kid that the JWKS endpoint won't recognise
    private_key, _ = _make_rsa_key_pair()
    token = _make_signed_jwt(private_key, {"sub": "u", "exp": 9999999999, "scope": "openid"}, kid="unknown-kid")

    server = _make_server_with_jwks("https://idp.example.com/jwks")

    with patch("jwt.PyJWKClient.get_signing_key_from_jwt", side_effect=Exception("No key found for kid")), \
         caplog.at_level(logging.DEBUG):
        result = server.decode_token(token)

    assert result is None
    assert any("JWKS key resolution failed" in r.message for r in caplog.records)
    assert any("https://idp.example.com/jwks" in r.message for r in caplog.records)


def test_decode_token_returns_none_for_jwe():
    """decode_token() must return None for an encrypted (JWE) token."""
    # A JWE has 5 dot-separated parts; jwt.get_unverified_header raises on it
    jwe_token = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.abc.def.ghi.jkl"
    server = _make_server_with_jwks("https://idp.example.com/jwks")
    result = server.decode_token(jwe_token)
    assert result is None


def test_decode_token_returns_none_for_bad_signature():
    """decode_token() must return None when the token signature does not match the key."""
    import time

    private_key_a, public_key_a = _make_rsa_key_pair()
    private_key_b, _            = _make_rsa_key_pair()

    kid = "key-1"
    # Sign with key B, but verify against key A
    token = _make_signed_jwt(private_key_b, {"sub": "u", "exp": int(time.time()) + 3600, "scope": "openid"}, kid=kid)
    jwks = _make_jwk_set(public_key_a, kid=kid)  # key A

    server = _make_server_with_jwks("https://idp.example.com/jwks")

    from jwt import PyJWK
    with patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=PyJWK.from_dict(jwks["keys"][0])):
        result = server.decode_token(token)

    assert result is None


# -- get_mcp_token with jwks_url --------------------------------------------

def test_get_mcp_token_skips_decode_when_no_jwks_url():
    """get_mcp_token() must not call decode_token when jwks_url is not set."""
    server = _make_server_with_userinfo("https://idp.example.com/userinfo")

    from mcp.server.auth.provider import AccessToken
    fake = AccessToken(token="t", client_id="c", scopes=[], expires_at=9999999999)

    with patch.object(server, 'decode_token') as mock_decode, \
         patch.object(server, 'validate_token_via_userinfo', return_value=fake):
        server.get_mcp_token("t")

    mock_decode.assert_not_called()


def test_get_mcp_token_uses_decode_when_jwks_url_set():
    """get_mcp_token() must call decode_token first when jwks_url is set."""
    server = _make_server_with_jwks("https://idp.example.com/jwks")

    from mcp.server.auth.provider import AccessToken
    fake = AccessToken(token="t", client_id="c", scopes=[], expires_at=9999999999)

    with patch.object(server, 'decode_token', return_value=fake) as mock_decode:
        result, _ = server.get_mcp_token("t")

    mock_decode.assert_called_once_with("t")
    assert result == fake


def test_get_mcp_token_falls_back_to_introspection_when_decode_fails():
    """get_mcp_token() must fall back to introspect_token when decode_token returns None."""
    server = _make_server_with_jwks("https://idp.example.com/jwks")
    server.introspection_url = "https://idp.example.com/introspect"

    from mcp.server.auth.provider import AccessToken
    fake = AccessToken(token="t", client_id="c", scopes=[], expires_at=9999999999)

    with patch.object(server, 'decode_token', return_value=None), \
         patch.object(server, 'introspect_token', return_value=fake) as mock_introspect:
        result, _ = server.get_mcp_token("t")

    mock_introspect.assert_called_once_with("t")
    assert result == fake


# -- token / JWKS cache TTL --------------------------------------------------

class _FakeClock:
    """Controllable timer for cachetools caches (replaces time.monotonic)."""
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _use_fake_clock_caches(server, clock):
    """Rebuild the server caches so that their expiry is driven by *clock*."""
    from cachetools import TTLCache, TLRUCache
    from decisioncenter_mcp_server.MCPServer import token_ttu
    server.token_cache = TLRUCache(maxsize=512, ttu=token_ttu, timer=clock)
    server._jwks_cache = TTLCache(maxsize=20, ttl=server.JWKS_TTL, timer=clock)


def _introspection_response(body: dict) -> Mock:
    response = Mock()
    response.raise_for_status = Mock()
    response.json.return_value = body
    return response


def test_token_becoming_inactive_after_ttl_is_rejected():
    """A cached token must be re-introspected after its TTL and rejected once active is false."""
    import time

    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)

    ttl = 100
    active = _introspection_response({"active": True, "sub": "u1", "scope": "openid", "exp": int(time.time()) + ttl})
    inactive = _introspection_response({"active": False})

    with patch("requests.post", side_effect=[active, inactive]) as mock_post:
        mcp_token, _ = server.get_mcp_token("tok")
        assert mcp_token is not None
        clock.advance(min(ttl, server.TOKEN_MAX_TTL) + 1)
        mcp_token, _ = server.get_mcp_token("tok")
        assert mcp_token is None

    assert mock_post.call_count == 2


def test_token_without_exp_is_revalidated_after_ttl():
    """A token with no exp claim is cached for TOKEN_DEFAULT_TTL, then re-validated."""

    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)

    body = {"active": True, "sub": "u1", "scope": "openid"}  # no exp
    with patch("requests.post", side_effect=lambda **kw: _introspection_response(body)) as mock_post:
        first, _ = server.get_mcp_token("tok")
        assert first is not None
        assert first.expires_at is None  # no exp: the SDK does not check expiry, the cache TTL bounds validity

        clock.advance(server.TOKEN_DEFAULT_TTL - 1)
        server.get_mcp_token("tok")
        assert mock_post.call_count == 1  # still cached

        clock.advance(2)
        mcp_token, _ = server.get_mcp_token("tok")
        assert mcp_token is not None
        assert mock_post.call_count == 2  # re-validated after the TTL


def test_token_with_past_exp_is_not_cached():
    """A token whose exp is already past is returned as is (the SDK rejects it) but never cached."""
    import time

    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)

    body = {"active": True, "sub": "u1", "scope": "openid", "exp": int(time.time()) - 60}
    with patch("requests.post", side_effect=lambda **kw: _introspection_response(body)) as mock_post:
        first, _ = server.get_mcp_token("tok")
        assert first is not None
        assert first.expires_at is not None
        assert first.expires_at < int(time.time())  # the SDK bearer check rejects it

        server.get_mcp_token("tok")
        assert mock_post.call_count == 2  # not cached, validated again
    assert "tok" not in server.token_cache


def test_token_exp_beyond_max_ttl_is_revalidated_after_max_ttl():
    """A token valid longer than TOKEN_MAX_TTL is cached for TOKEN_MAX_TTL only, to detect revocation."""
    import time

    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)

    custom_max_ttl = 60
    body = {"active": True, "sub": "u1", "scope": "openid", "exp": int(time.time()) + 10 * custom_max_ttl}
    with patch.object(MCPServer, "TOKEN_MAX_TTL", custom_max_ttl), \
         patch("requests.post", side_effect=lambda **kw: _introspection_response(body)) as mock_post:
        server.get_mcp_token("tok")
        clock.advance(custom_max_ttl - 1)
        server.get_mcp_token("tok")
        assert mock_post.call_count == 1  # still cached

        clock.advance(2)
        mcp_token, _ = server.get_mcp_token("tok")
        assert mcp_token is not None
        assert mock_post.call_count == 2  # re-validated after TOKEN_MAX_TTL


def test_token_without_exp_ttl_is_capped_by_max_ttl():
    """When TOKEN_DEFAULT_TTL exceeds TOKEN_MAX_TTL, a token without exp is still cached for TOKEN_MAX_TTL."""

    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)

    body = {"active": True, "sub": "u1", "scope": "openid"}  # no exp
    with patch.object(MCPServer, "TOKEN_DEFAULT_TTL", 2 * server.TOKEN_MAX_TTL), \
         patch("requests.post", side_effect=lambda **kw: _introspection_response(body)) as mock_post:
        server.get_mcp_token("tok")
        clock.advance(server.TOKEN_MAX_TTL - 1)
        server.get_mcp_token("tok")
        assert mock_post.call_count == 1  # still cached

        clock.advance(2)
        server.get_mcp_token("tok")
        assert mock_post.call_count == 2  # capped by TOKEN_MAX_TTL, not TOKEN_DEFAULT_TTL


def test_kid_removed_from_jwks_is_rejected_after_ttl():
    """Once the JWKS cache entry expires, a kid no longer published by the IdP is rejected."""
    import time
    from jwt import PyJWK

    private_key, public_key = _make_rsa_key_pair()
    kid = "key-1"
    token = _make_signed_jwt(private_key, {"sub": "u1", "scope": "openid", "exp": int(time.time()) + 3600}, kid=kid)
    signing_key = PyJWK.from_dict(_make_jwk_set(public_key, kid=kid)["keys"][0])

    custom_jwks_ttl = 60
    server = _make_server_with_jwks("https://idp.example.com/jwks")
    clock = _FakeClock()
    with patch.object(MCPServer, "JWKS_TTL", custom_jwks_ttl):
        _use_fake_clock_caches(server, clock)

        with patch("jwt.PyJWKClient.get_signing_key_from_jwt",
                   side_effect=[signing_key, Exception("Unable to find a signing key that matches")]) as mock_get_key:
            assert server.decode_token(token) is not None   # key fetched and cached
            clock.advance(custom_jwks_ttl + 1)              # cached key expires
            assert server.decode_token(token) is None       # IdP no longer publishes the kid

        assert mock_get_key.call_count == 2


def test_cache_avoids_idp_calls_within_ttl():
    """Within the TTL neither the introspection endpoint nor the JWKS endpoint is called again."""
    import time
    from jwt import PyJWK

    # token cache: introspection
    server = _make_server_with_userinfo(
        userinfo_url=None, introspection_url="https://idp.example.com/oauth2/introspect")
    clock = _FakeClock()
    _use_fake_clock_caches(server, clock)
    body = {"active": True, "sub": "u1", "scope": "openid", "exp": int(time.time()) + 3600}
    with patch("requests.post", return_value=_introspection_response(body)) as mock_post:
        for _ in range(3):
            mcp_token, _ = server.get_mcp_token("tok")
            assert mcp_token is not None
            clock.advance(10)
    assert mock_post.call_count == 1

    # JWKS cache
    private_key, public_key = _make_rsa_key_pair()
    kid = "key-1"
    token = _make_signed_jwt(private_key, {"sub": "u1", "scope": "openid", "exp": int(time.time()) + 3600}, kid=kid)
    signing_key = PyJWK.from_dict(_make_jwk_set(public_key, kid=kid)["keys"][0])
    jwks_server = _make_server_with_jwks("https://idp.example.com/jwks")
    jwks_clock = _FakeClock()
    _use_fake_clock_caches(jwks_server, jwks_clock)
    with patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=signing_key) as mock_get_key:
        for _ in range(3):
            assert jwks_server.decode_token(token) is not None
            jwks_clock.advance(server.JWKS_TTL // 10)
    assert mock_get_key.call_count == 1


# -- Tool Filtering via Headers and Query Parameters (X-Tool-Profile, X-Tools, X-No-Tools, X-Tags, ?tools=) --

from starlette.requests import Request
from decisioncenter_mcp_server.DecisionCenterManager import DecisionCenterManager
from decisioncenter_mcp_server.DecisionCenterEndpoint import DecisionCenterEndpoint

def _make_dummy_request(headers: dict = None, query_params: dict = None) -> Request:
    raw_headers = []
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    query_string = ""
    if query_params:
        query_string = "&".join(f"{k}={v}" for k, v in query_params.items())
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": raw_headers,
        "query_string": query_string.encode("latin-1"),
    }
    return Request(scope)


def test_get_effective_tool_options_defaults(server):
    """When no request context is present, options match server defaults."""
    tags, tools, no_tools, essential, _ = server.get_effective_tool_options()
    assert tags == []
    assert tools == []
    assert no_tools == []
    assert essential is False


def test_get_effective_tool_options_headers(server):
    """Headers X-Tool-Profile, X-Tools, X-No-Tools, X-Tags configure effective options."""
    req = _make_dummy_request(
        headers={
            "X-Tool-Profile": "essentials",
            "X-Tools": "toolA, toolB; toolC",
            "X-No-Tools": "toolD toolE",
            "X-Tags": "Explore, Govern",
        }
    )
    token = server._current_request.set(req)
    try:
        tags, tools, no_tools, essential, _ = server.get_effective_tool_options()
        assert essential is True
        assert tools == ["toola", "toolb", "toolc"]
        assert no_tools == ["toold", "toole"]
        assert tags == ["explore", "govern"]
    finally:
        server._current_request.reset(token)


def test_get_effective_tool_options_tool_profile_all_does_not_override_server_default(server):
    """X-Tool-Profile: all does not override server default essential_tools=True if the server is not using users credentials"""
    MCPServer.use_user_credentials = Mock(return_value=False)
    server.transport = "streamable-http"
    server.essential_tools = True

    req = _make_dummy_request(headers={"X-Tool-Profile": "all"})
    token = server._current_request.set(req)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is True
    finally:
        server._current_request.reset(token)

def test_get_effective_tool_options_tool_profile_all_overrides_server_default(server):
    """X-Tool-Profile: all overrides server default essential_tools=True."""
    MCPServer.use_user_credentials = Mock(return_value=True)
    server.transport = "streamable-http"
    server.essential_tools = True

    req = _make_dummy_request(headers={"X-Tool-Profile": "all"})
    token = server._current_request.set(req)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is False
    finally:
        server._current_request.reset(token)


def test_get_effective_tool_options_query_param_tools(server):
    """Query parameter ?tools=essentials and ?tools=all configure essential_tools."""
    MCPServer.use_user_credentials = Mock(return_value=True)
    server.transport = "streamable-http"
    server.essential_tools = True

    req_essentials = _make_dummy_request(query_params={"tools": "essentials"})
    token = server._current_request.set(req_essentials)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is True
    finally:
        server._current_request.reset(token)

    req_all = _make_dummy_request(query_params={"tools": "all"})
    token = server._current_request.set(req_all)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is False
    finally:
        server._current_request.reset(token)


def test_get_effective_tool_options_using_users_credentials(server):
    """Query parameter ?tools=essentials and ?tools=all configure essential_tools."""
    server.transport = "streamable-http"
    server.tools = ["toola", "toolb"]
    server.no_tools = ["toold"]

    req = _make_dummy_request(headers={"X-Tools":    "toolb, toolc",
                                                       "X-No-Tools": "toole, toolf"})

    MCPServer.use_user_credentials = Mock(return_value=True)
    token = server._current_request.set(req)
    try:
        _, tools, no_tools, _, _ = server.get_effective_tool_options()
        # the requested tools and no_tools are effective
        assert set(tools)    == {"toolb", "toolc"}
        assert set(no_tools) == {"toole", "toolf"}
    finally:
        server._current_request.reset(token)


def test_get_effective_tool_options_NOT_using_users_credentials(server):
    """Query parameter ?tools=essentials and ?tools=all configure essential_tools."""
    server.transport = "streamable-http"
    server.tools = ["toola", "toolb"]
    server.no_tools = ["toold"]

    req = _make_dummy_request(headers={"X-Tools":    "toolb, toolc",
                                                       "X-No-Tools": "toole, toolf"})

    MCPServer.use_user_credentials = Mock(return_value=False)
    token = server._current_request.set(req)
    try:
        _, tools, no_tools, _, _ = server.get_effective_tool_options()
        # tools is the intersection of the requested tools and the default tools
        assert set(tools)    == {"toolb"}
        # no_tools is the union of the requested no_tools and the default no_tools
        assert set(no_tools) == {"toold", "toole", "toolf"}
    finally:
        server._current_request.reset(token)


@pytest.mark.asyncio
async def test_list_tools_filtered_by_x_tool_profile_essentials(server, mock_manager):
    """list_tools() filters out non-essential tools when X-Tool-Profile: essentials is set."""
    server.manager = DecisionCenterManager(credentials=server.credentials)
    # create endpoints: 'decisionservices' (essential) and 'wipe' (non-essential)
    endpoint_essential = DecisionCenterEndpoint(
        tool_name="decisionservices", summary="Get DS", description="desc",
        method="GET", url="http://test/ds", parameters={}, input_schema={"type": "object"}, tags=["explore"]
    )
    endpoint_non_essential = DecisionCenterEndpoint(
        tool_name="wipe", summary="Wipe DB", description="desc",
        method="POST", url="http://test/wipe", parameters={}, input_schema={"type": "object"}, tags=["admin"]
    )
    server.repository_dc_admin = {
        "decisionservices": endpoint_essential,
        "wipe": endpoint_non_essential,
    }
    server.repository_dc = dict(server.repository_dc_admin)

    # Without header: all 2 tools returned
    tools_all = await server.list_tools()
    assert {t.name for t in tools_all} == {"decisionservices", "wipe"}

    # With X-Tool-Profile: essentials header
    req = _make_dummy_request(headers={"X-Tool-Profile": "essentials"})
    token = server._current_request.set(req)
    try:
        tools_ess = await server.list_tools()
        assert {t.name for t in tools_ess} == {"decisionservices"}
    finally:
        server._current_request.reset(token)


@pytest.mark.asyncio
async def test_list_tools_filtered_by_query_param_tools_essentials(server):
    """list_tools() filters out non-essential tools when ?tools=essentials is set."""
    server.manager = DecisionCenterManager(credentials=server.credentials)
    server.repository_dc_admin = {
        "decisionservices": DecisionCenterEndpoint(
            tool_name="decisionservices", summary="Get DS", description="desc",
            method="GET", url="http://test/ds", parameters={}, input_schema={"type": "object"}, tags=["explore"]
        ),
        "wipe": DecisionCenterEndpoint(
            tool_name="wipe", summary="Wipe DB", description="desc",
            method="POST", url="http://test/wipe", parameters={}, input_schema={"type": "object"}, tags=["admin"]
        ),
    }
    server.repository_dc = dict(server.repository_dc_admin)

    req = _make_dummy_request(query_params={"tools": "essentials"})
    token = server._current_request.set(req)
    try:
        tools_ess = await server.list_tools()
        assert {t.name for t in tools_ess} == {"decisionservices"}
    finally:
        server._current_request.reset(token)


@pytest.mark.asyncio
async def test_list_tools_filtered_by_x_tools_and_x_no_tools_and_x_tags(server):
    """list_tools() respects X-Tools, X-No-Tools, and X-Tags headers."""
    server.manager = DecisionCenterManager(credentials=server.credentials)
    ep1 = DecisionCenterEndpoint(tool_name="tool1", summary="t1", description="d1", method="GET", url="http://t/1", parameters={}, input_schema={"type": "object"}, tags=["explore"])
    ep2 = DecisionCenterEndpoint(tool_name="tool2", summary="t2", description="d2", method="GET", url="http://t/2", parameters={}, input_schema={"type": "object"}, tags=["explore"])
    ep3 = DecisionCenterEndpoint(tool_name="tool3", summary="t3", description="d3", method="GET", url="http://t/3", parameters={}, input_schema={"type": "object"}, tags=["admin"])
    server.repository_dc_admin = {"tool1": ep1, "tool2": ep2, "tool3": ep3}
    server.repository_dc = dict(server.repository_dc_admin)

    # Filter with X-Tools
    req_tools = _make_dummy_request(headers={"X-Tools": "tool1, tool3"})
    token = server._current_request.set(req_tools)
    try:
        tools = await server.list_tools()
        assert {t.name for t in tools} == {"tool1", "tool3"}
    finally:
        server._current_request.reset(token)

    # Filter with X-No-Tools
    req_no_tools = _make_dummy_request(headers={"X-No-Tools": "tool2"})
    token = server._current_request.set(req_no_tools)
    try:
        tools = await server.list_tools()
        assert {t.name for t in tools} == {"tool1", "tool3"}
    finally:
        server._current_request.reset(token)

    # Filter with X-Tags
    req_tags = _make_dummy_request(headers={"X-Tags": "explore"})
    token = server._current_request.set(req_tags)
    try:
        tools = await server.list_tools()
        assert {t.name for t in tools} == {"tool1", "tool2"}
    finally:
        server._current_request.reset(token)

def test_http_transport_headers_and_query_param_integration(server):
    """Starlette TestClient with HTTP transport propagates headers and query params for tools/list."""
    from starlette.testclient import TestClient
    from unittest.mock import patch

    server.manager = DecisionCenterManager(credentials=server.credentials)
    server.repository_dc_admin = {
        "decisionservices": DecisionCenterEndpoint(
            tool_name="decisionservices", summary="Get DS", description="desc",
            method="GET", url="http://test/ds", parameters={}, input_schema={"type": "object"}, tags=["explore"]
        ),
        "wipe": DecisionCenterEndpoint(
            tool_name="wipe", summary="Wipe DB", description="desc",
            method="POST", url="http://test/wipe", parameters={}, input_schema={"type": "object"}, tags=["admin"]
        ),
    }
    server.repository_dc = dict(server.repository_dc_admin)

    with patch.object(SDK_MCPServer, "run"):
        server.start()

    app = server.server.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, host="127.0.0.1")
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 1. Without header: all 2 tools
        res_all = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert res_all.status_code == 200
        assert "decisionservices" in res_all.text
        assert "wipe" in res_all.text

        # 2. With X-Tool-Profile: essentials header
        res_ess = client.post(
            "/mcp",
            headers={"X-Tool-Profile": "essentials", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert res_ess.status_code == 200
        assert "decisionservices" in res_ess.text
        assert "wipe" not in res_ess.text

        # 3. With ?tools=essentials query param
        res_query = client.post(
            "/mcp?tools=essentials",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        )
        assert res_query.status_code == 200
        assert "decisionservices" in res_query.text
        assert "wipe" not in res_query.text

        # 4. With X-Tools: wipe header
        res_tools = client.post(
            "/mcp",
            headers={"X-Tools": "wipe", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
        )
        assert res_tools.status_code == 200
        assert "wipe" in res_tools.text
        assert "decisionservices" not in res_tools.text

def test_query_param_precedence_over_header(server):
    """Query parameter ?tools= overrides X-Tool-Profile header when both are provided."""
    # Header says all, query param says essentials
    req = _make_dummy_request(headers={"X-Tool-Profile": "all"}, query_params={"tools": "essentials"})
    token = server._current_request.set(req)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is True
    finally:
        server._current_request.reset(token)

    # Header says essentials, query param says all
    req2 = _make_dummy_request(headers={"X-Tool-Profile": "essentials"}, query_params={"tools": "all"})
    token2 = server._current_request.set(req2)
    try:
        _, _, _, essential, _ = server.get_effective_tool_options()
        assert essential is False
    finally:
        server._current_request.reset(token2)


def test_headers_case_insensitivity(server):
    """Headers and their values are parsed in a case-insensitive manner."""
    req = _make_dummy_request(
        headers={
            "x-TOOL-profile": "ESSENTIALS",
            "x-TOOLS": "ToolA, ToolB",
            "x-NO-tools": "ToolC",
            "x-TAGS": "Explore",
        }
    )
    token = server._current_request.set(req)
    try:
        tags, tools, no_tools, essential, _ = server.get_effective_tool_options()
        assert essential is True
        assert tools == ["toola", "toolb"]
        assert no_tools == ["toolc"]
        assert tags == ["explore"]
    finally:
        server._current_request.reset(token)


@pytest.mark.asyncio
async def test_call_tool_allowed_via_x_tools_when_essential_tools_only(server, mock_manager):
    """call_tool succeeds for a non-essential tool if explicitly whitelisted via X-Tools."""
    server.manager = DecisionCenterManager(credentials=server.credentials)
    server.manager.invokeDecisionCenterApi = Mock(return_value={"result": "wiped"})
    ep = DecisionCenterEndpoint(
        tool_name="wipe", summary="Wipe", description="desc",
        method="POST", url="http://test/wipe", parameters={}, input_schema={"type": "object"}, tags=["admin"]
    )
    server.repository_dc_admin = {"wipe": ep}
    server.repository_dc = dict(server.repository_dc_admin)

    # X-Tool-Profile: essentials + X-Tools: wipe
    req = _make_dummy_request(headers={"X-Tool-Profile": "essentials", "X-Tools": "wipe"})
    token = server._current_request.set(req)
    try:
        result = await server.call_tool("wipe", {}, {})
        assert not result.is_error
        assert json.loads(result.content[0].text) == {"result": "wiped"}
    finally:
        server._current_request.reset(token)


# Healthcheck endpoint
def _start_remote_server(transport="streamable-http", path="/mcp", startup_args=None):
    from unittest.mock import patch
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=credentials, transport=transport, path=path, startup_args=startup_args)
    with patch.object(SDK_MCPServer, "run"):
        server.start()
    return server

@pytest.mark.parametrize("transport, app_factory, path", [
    ("streamable-http", "streamable_http_app", "/mcp"),
    ("sse",             "sse_app",             "/sse"),
])
def test_healthcheck_empty_body_without_config(transport, app_factory, path):
    """{path}/healthcheck answers 200 with an empty body, without authentication."""
    from starlette.testclient import TestClient
    server = _start_remote_server(transport=transport, path=path)
    app_kwargs = {"streamable_http_path": path} if transport == "streamable-http" else {"sse_path": path}
    app = getattr(server.server, app_factory)(host="127.0.0.1", **app_kwargs)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        for method in ("GET", "HEAD", "OPTIONS"):
            res = client.request(method, f"{path}/healthcheck")
            assert res.status_code == 200
            assert res.content == b""

def test_healthcheck_config_masks_sensitive_values(monkeypatch):
    """?config returns the startup arguments and env variables, sensitive ones masked, unset ones omitted."""
    from starlette.testclient import TestClient
    monkeypatch.setenv("ODM_URL", "http://odm")
    monkeypatch.setenv("ODM_PASSWORD", "secret-env")
    monkeypatch.setenv("CLIENT_ID", "client-env")
    monkeypatch.delenv("CLIENT_SECRET", raising=False)
    monkeypatch.setenv("UNRELATED_SECRET", "must-not-leak")
    startup_args = {"url": "http://odm", "username": "user", "password": "secret", "zenapikey": None,
                    "client_id": "cid", "client_secret": "csecret", "pkjwt_key_password": "pk",
                    "mtls_key_password": "mk", "https_key_password": "hk", "transport": "streamable-http"}
    server = _start_remote_server(startup_args=startup_args)
    app = server.server.streamable_http_app(host="127.0.0.1", streamable_http_path="/mcp")
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        res = client.get("/mcp/healthcheck?config")
    assert res.status_code == 200
    body = res.json()
    assert body["arguments"] == {"url": "http://odm", "username": "*****", "password": "*****",
                                 "client_id": "*****", "client_secret": "*****", "pkjwt_key_password": "*****",
                                 "mtls_key_password": "*****", "https_key_password": "*****",
                                 "transport": "streamable-http"}
    assert body["environment"]["ODM_URL"] == "http://odm"
    assert body["environment"]["ODM_PASSWORD"] == "*****"
    assert body["environment"]["CLIENT_ID"] == "*****"
    assert "CLIENT_SECRET" not in body["environment"]
    assert "UNRELATED_SECRET" not in body["environment"]
    for leaked in ("secret-env", "csecret", "client-env", "must-not-leak", '"user"', '"pk"', '"mk"', '"hk"'):
        assert leaked not in res.text

def test_healthcheck_not_registered_with_stdio():
    """No healthcheck route is registered with the stdio transport."""
    from unittest.mock import patch
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=credentials)
    with patch.object(SDK_MCPServer, "run"):
        server.start()
    assert server.server._custom_starlette_routes == []

def test_init_passes_startup_args():
    """init() hands the parsed arguments to the MCP server."""
    args = argparse.Namespace(**{**vars(parse_arguments_defaults()), "transport": "streamable-http"})
    del args.explicit
    with patch("decisioncenter_mcp_server.MCPServer.create_credentials"), \
         patch.object(MCPServer, "update_repository"):
        server = init(args)
    assert server.startup_args["transport"] == "streamable-http"

def test_parse_arguments_explicit_only():
    """parse_arguments() records only the options given on the command line, not the defaults."""
    with patch("sys.argv", ["prog", "--url", "http://odm", "--port", "4000"]), \
         patch.dict(os.environ, {"ODM_USERNAME": "from-env"}):
        args = parse_arguments()
    assert args.explicit == {"url": "http://odm", "port": 4000}
    assert args.username == "from-env"
    assert args.transport == "stdio"

def test_init_passes_only_explicit_startup_args():
    """init() hands only the explicitly passed arguments to the MCP server."""
    with patch("sys.argv", ["prog", "--transport", "streamable-http"]):
        args = parse_arguments()
    with patch("decisioncenter_mcp_server.MCPServer.create_credentials"), \
         patch.object(MCPServer, "update_repository"):
        server = init(args)
    assert server.startup_args == {"transport": "streamable-http"}

def parse_arguments_defaults():
    with patch("sys.argv", ["prog"]):
        return parse_arguments()

# -- Resources registration in start() --------------------------------------

def test_start_registers_resources_handlers_with_stdio():
    """start() registers list_resources and read_resource handlers when using stdio transport."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=credentials, transport="stdio")
    with patch.object(SDK_MCPServer, "run"):
        server.start()
    assert server.server.list_resources == server.list_resources
    assert server.server.read_resource == server.read_resource


def test_start_does_not_register_resources_handlers_remote_without_user_credentials():
    """start() does not register list_resources and read_resource handlers when running remotely without user credentials."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=credentials, transport="streamable-http")
    with patch.object(server, "use_user_credentials", return_value=False), \
         patch.object(SDK_MCPServer, "run"):
        server.start()
    assert server.server.list_resources != server.list_resources
    assert server.server.read_resource != server.read_resource


def test_start_registers_resources_handlers_remote_with_user_credentials():
    """start() registers list_resources and read_resource handlers when running remotely with user credentials."""
    credentials = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(
        credentials=credentials,
        transport="streamable-http",
        issuer_url="https://idp.example.com",
        userinfo_url="https://idp.example.com/userinfo",
        mcp_ext_url="https://mcp.example.com",
    )
    with patch.object(server, "use_user_credentials", return_value=True), \
         patch.object(SDK_MCPServer, "run"):
        server.start()
    assert server.server.list_resources == server.list_resources
    assert server.server.read_resource == server.read_resource


@pytest.mark.asyncio
async def test_list_resources_returns_trace_files(server, tmp_path):
    """list_resources() returns Resource objects for trace files in trace_recorder."""
    trace_file = tmp_path / "tool-200-6a7dd9cc.json"
    trace_file.touch()
    ignored_trace_file = tmp_path / "not-a-trace-file.json"
    ignored_trace_file.touch()
    server.trace_recorder.trace_files = [str(trace_file), str(ignored_trace_file)]

    resources = await server.list_resources()
    assert len(resources) == 1
    assert resources[0].name == trace_file.name
    assert resources[0].uri == f"file://{trace_file}"

def _server_with_user_traces(tmp_path):
    """Build a server whose trace storage holds one `branches` trace for user u1 and one for user u2."""
    from decisioncenter_mcp_server.ToolTrace import DiskTraceStorage, ToolExecutionTrace
    storage = DiskTraceStorage(trace_executions=True, verbose=True, trace_configuration=False,
                               storage_dir=str(tmp_path))
    for subject in ("u1", "u2"):
        endpoint = Mock()
        endpoint.tool.name = "branches"
        storage.save(ToolExecutionTrace(endpoint=endpoint, inputs={}, http_code="200",
                                        results={"owner": subject}, user={"subject": subject}))
    cred = Credentials(odm_url="http://test:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=cred)
    server.trace_recorder = storage
    return server


def _non_admin_policy(subject):
    from decisioncenter_mcp_server.ToolTrace import ToolExecutionAccess
    return ToolExecutionAccess(dcAdmin=False, resDeployer=False, user_details={"subject": subject})


@pytest.mark.asyncio
async def test_list_resources_non_admin_sees_only_own_traces(tmp_path):
    """With user credentials, a non-admin only gets the resources of their own tool executions."""
    server = _server_with_user_traces(tmp_path)
    with patch.object(server, "getToolExecutionAccess", return_value=_non_admin_policy("u1")):
        resources = await server.list_resources()
    assert len(resources) == 1
    assert resources[0].name.endswith("-u1.json")


@pytest.mark.asyncio
async def test_read_resource_non_admin_can_read_own_trace(tmp_path):
    """With user credentials, a non-admin can read the resource of their own tool execution."""
    server = _server_with_user_traces(tmp_path)
    with patch.object(server, "getToolExecutionAccess", return_value=_non_admin_policy("u1")):
        own = (await server.list_resources())[0]
        contents = await server.read_resource(own.uri)
    assert json.loads(contents[0].content)["results"] == {"owner": "u1"}


@pytest.mark.asyncio
async def test_read_resource_non_admin_cannot_read_other_users_trace(tmp_path):
    """With user credentials, a non-admin cannot read another user's trace even if they know its URI."""
    server = _server_with_user_traces(tmp_path)
    other = next(f for f in server.trace_recorder.trace_files if f.endswith("-u2.json"))
    with patch.object(server, "getToolExecutionAccess", return_value=_non_admin_policy("u1")):
        with pytest.raises(MCPError, match="Forbidden resource"):
            await server.read_resource(f"file://{other}")




# ---------------------------------------------------------------------------
# Tool execution access (allow_executions_tool_with_content / getToolExecutionAccess)
# ---------------------------------------------------------------------------

def _remote_server():
    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", client_id="my-client")
    return MCPServer(
        credentials=cred,
        transport="sse",
        mcp_ext_url="https://mcp.example.com",
        issuer_url="https://idp.example.com",
        introspection_url="https://idp.example.com/introspect",
    )


def test_allow_executions_tool_with_content_stdio():
    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=cred)
    server.trace_recorder.verbose = True
    assert server.allow_executions_tool_with_content()
    server.trace_recorder.verbose = False
    assert not server.allow_executions_tool_with_content()


def test_allow_executions_tool_with_content_remote_requires_user_credentials():
    server = _remote_server()
    server.trace_recorder.verbose = True
    with patch.object(server, 'use_user_credentials', return_value=True):
        assert server.allow_executions_tool_with_content()
    with patch.object(server, 'use_user_credentials', return_value=False):
        assert not server.allow_executions_tool_with_content()
    server.trace_recorder.verbose = False
    with patch.object(server, 'use_user_credentials', return_value=True):
        assert not server.allow_executions_tool_with_content()


def test_get_tool_execution_access_stdio_is_full_access():
    from decisioncenter_mcp_server.ToolTrace import ToolExecutionAccess
    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", username="u", password="p")
    server = MCPServer(credentials=cred)
    with patch('decisioncenter_mcp_server.MCPServer.SDK_MCPServer'), \
         patch('decisioncenter_mcp_server.MCPServer.DecisionCenterManager'):
        server.start()
    access = server.getToolExecutionAccess()
    assert isinstance(access, ToolExecutionAccess)
    assert access.full_access
    assert access.toolExecutionAccess("branches").granted()


def test_get_tool_execution_access_user_credentials():
    server = _remote_server()
    cred = Credentials(odm_url="http://localhost:9060/decisioncenter-api", client_id="my-client")
    cred.isDcAdmin = True
    cred.isResDeployer = False
    details = {"subject": "john"}
    with patch.object(server, 'use_user_credentials', return_value=True), \
         patch.object(server, 'get_user_credentials', return_value=cred), \
         patch.object(server, 'get_current_user_details', return_value=details):
        access = server.getToolExecutionAccess()
    assert access.dcAdmin is True
    assert access.resDeployer is False
    assert access.user_details == details
    assert not access.full_access


@pytest.mark.asyncio
async def test_call_tool_get_tool_executions_passes_policy(server):
    from decisioncenter_mcp_server.ToolTrace import ToolExecutionAccess
    policy = ToolExecutionAccess(full_access=True)
    server.trace_recorder = Mock()
    server.trace_recorder.trace_executions = False
    server.trace_recorder.get_executions.return_value = [{"tool": "branches"}]

    with patch.object(server, 'getToolExecutionAccess', return_value=policy):
        result = await server.call_tool(MCPServer.get_tools_executions_toolname, {"filter": "branches", "with_content": True}, Mock())

    assert not result.is_error
    server.trace_recorder.get_executions.assert_called_once_with(policy=policy, filter="branches", with_content=True)


@pytest.mark.asyncio
async def test_list_tools_includes_executions_tool_only_when_published(server):
    server.trace_recorder.trace_executions = True
    tools = await server.list_tools()
    assert MCPServer.get_tools_executions_toolname in [t.name for t in tools]

    server.trace_recorder.trace_executions = False
    tools = await server.list_tools()
    assert MCPServer.get_tools_executions_toolname not in [t.name for t in tools]


@pytest.mark.asyncio
async def test_list_tools_executions_tool_variant_depends_on_content_access(server):
    server.trace_recorder.trace_executions = True
    with patch.object(server, 'allow_executions_tool_with_content', return_value=True):
        tools = await server.list_tools()
    tool = next(t for t in tools if t.name == MCPServer.get_tools_executions_toolname)
    assert "with_content" in tool.input_schema["properties"]

    with patch.object(server, 'allow_executions_tool_with_content', return_value=False):
        tools = await server.list_tools()
    tool = next(t for t in tools if t.name == MCPServer.get_tools_executions_toolname)
    assert "with_content" not in tool.input_schema["properties"]

import json
import os
from unittest.mock import MagicMock, patch
from veracode_mcp.server import TOOLS, handle_rpc_request


def test_veracode_mocked():
    assert len(TOOLS) == 4
    os.environ["VERACODE_API_ID"] = "00112233"
    os.environ["VERACODE_API_KEY"] = "00112233445566778899aabbccddeeff"
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps({"_embedded": {"applications": [{"guid": "app1"}]}}).encode("utf-8")
    with patch("veracode_mcp.server.urllib.request.urlopen", return_value=mock_resp):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "veracode_appsec", "arguments": {"action": "list_applications"}}})
        assert json.loads(res["result"]["content"][0]["text"])["_embedded"]["applications"][0]["guid"] == "app1"

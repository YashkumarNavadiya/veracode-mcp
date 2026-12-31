import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

from veracode_mcp.oauth_pkce import TokenStore, generate_pkce_pair, is_token_expired
from veracode_mcp.server import handle_rpc_request


def test_pkce_pair_and_token_store(tmp_path: Path):
    v, c = generate_pkce_pair()
    assert 43 <= len(v) <= 128 and "=" not in c
    tf = tmp_path / "oauth.json"
    s = TokenStore(tf)
    s.save({"access_token": "tok", "expires_in": 3600})
    assert stat.S_IMODE(tf.stat().st_mode) == 0o600
    assert not is_token_expired(s.load())


def test_oauth_status_tool(tmp_path: Path):
    tf = tmp_path / "oauth.json"
    TokenStore(tf).save({"access_token": "abc", "expires_in": 3600})
    with patch.dict(os.environ, {"VERACODE_OAUTH_TOKEN_FILE": str(tf)}, clear=False):
        resp = handle_rpc_request({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "veracode_oauth", "arguments": {"action": "status"}}})
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["has_cached_token"] is True

from __future__ import annotations

import hashlib
import hmac
import argparse
import json
import logging
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from veracode_mcp.http_transport import serve_http

from veracode_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

logger = logging.getLogger("veracode_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "veracode_status",
        "description": "Check Veracode API connectivity and HMAC auth",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "veracode_appsec",
        "description": "AppSec ops: list_applications, get_application, list_findings, list_sandboxes, list_scans, list_policies, get_summary_report",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_applications",
                        "get_application",
                        "list_findings",
                        "list_sandboxes",
                        "list_scans",
                        "list_policies",
                        "get_summary_report"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "veracode_sca",
        "description": "Agent-based SCA ops: list_workspaces, list_projects, list_sca_issues",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_workspaces",
                        "list_projects",
                        "list_sca_issues"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "veracode_batch",
        "description": "Execute multiple veracode_appsec or veracode_sca steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    },
    {
        "name": "veracode_oauth",
        "description": "Manage optional OAuth 2.1 + PKCE SSO authentication for veracode-mcp (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "login",
                        "logout"
                    ],
                    "description": "OAuth action to perform"
                },
                "scope": {
                    "type": "string",
                    "description": "Optional OAuth scopes (defaults to openid profile email)"
                }
            },
            "required": [
                "action"
            ]
        }
    }
]

def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("VERACODE_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "veracode-mcp" / "oauth_token.json"
    return TokenStore(path)


def _hmac_header(host: str, path_and_query: str, method: str, api_id: str, api_key_hex: str) -> str:
    nonce = secrets.token_bytes(16)
    ts = str(int(time.time() * 1000))
    data = f"id={api_id}&host={host}&url={path_and_query}&method={method}".encode("utf-8")
    k_nonce = hmac.new(bytes.fromhex(api_key_hex), nonce, hashlib.sha256).digest()
    k_date = hmac.new(k_nonce, ts.encode("utf-8"), hashlib.sha256).digest()
    k_sig = hmac.new(k_date, b"vcode_request_version_1", hashlib.sha256).digest()
    sig = hmac.new(k_sig, data, hashlib.sha256).hexdigest()
    return f"VERACODE-HMAC-SHA-256 id={api_id},ts={ts},nonce={nonce.hex()},sig={sig}"


def _veracode_request(path_and_query: str, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
    base_url = os.environ.get("VERACODE_API_URL", "https://api.veracode.com").strip().rstrip("/")
    if not base_url.startswith("https://"):
        raise ValueError("VERACODE_API_URL must start with https://")
    api_id = os.environ.get("VERACODE_API_ID", "").strip()
    api_key = os.environ.get("VERACODE_API_KEY", "").strip()
    if not api_id or not api_key:
        raise RuntimeError("VERACODE_API_ID and VERACODE_API_KEY must be set")
    parsed = urllib.parse.urlparse(base_url)
    auth = _hmac_header(parsed.netloc, path_and_query, method.upper(), api_id, api_key)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(  # nosec B310 - validated https scheme
        f"{base_url}{path_and_query}",
        data=data,
        headers={"Accept": "application/json", "Content-Type": "application/json", "Authorization": auth},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=60) as resp:  # nosec B310
            raw = resp.read().decode("utf-8").strip()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Veracode HTTP {exc.code}: {body}") from exc


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "veracode_status":
        data = _veracode_request("/appsec/v1/applications?size=1")
        return {"connected": True, "page": data.get("page")}
    if name == "veracode_appsec":
        act = args["action"]
        p = args.get("params", {})
        size = int(p.get("size", 25))
        if act == "list_applications":
            return _veracode_request(f"/appsec/v1/applications?size={size}")
        if act == "get_application":
            guid = urllib.parse.quote(str(p["app_guid"]), safe="")
            return _veracode_request(f"/appsec/v1/applications/{guid}")
        if act == "list_findings":
            guid = urllib.parse.quote(str(p["app_guid"]), safe="")
            qs = urllib.parse.urlencode({k: v for k, v in p.items() if k in ("scan_type", "severity", "cwe", "size")})
            return _veracode_request(f"/appsec/v2/applications/{guid}/findings?{qs}")
        if act == "list_sandboxes":
            guid = urllib.parse.quote(str(p["app_guid"]), safe="")
            return _veracode_request(f"/appsec/v1/applications/{guid}/sandboxes?size={size}")
        if act == "list_scans":
            guid = urllib.parse.quote(str(p["app_guid"]), safe="")
            return _veracode_request(f"/appsec/v1/applications/{guid}/scans?size={size}")
        if act == "list_policies":
            return _veracode_request(f"/appsec/v1/policies?size={size}")
        if act == "get_summary_report":
            guid = urllib.parse.quote(str(p["app_guid"]), safe="")
            return _veracode_request(f"/appsec/v2/applications/{guid}/summary_report")
        raise ValueError(f"Unknown AppSec action: {act}")
    if name == "veracode_sca":
        act = args["action"]
        p = args.get("params", {})
        size = int(p.get("size", 25))
        if act == "list_workspaces":
            return _veracode_request(f"/srcclr/v3/workspaces?size={size}")
        if act == "list_projects":
            wid = urllib.parse.quote(str(p["workspace_guid"]), safe="")
            return _veracode_request(f"/srcclr/v3/workspaces/{wid}/projects?size={size}")
        if act == "list_sca_issues":
            wid = urllib.parse.quote(str(p["workspace_guid"]), safe="")
            return _veracode_request(f"/srcclr/v3/workspaces/{wid}/issues?size={size}")
        raise ValueError(f"Unknown SCA action: {act}")
    if name == "veracode_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {
                "has_cached_token": bool(tok and tok.get("access_token")),
                "expired": is_token_expired(tok) if tok else True,
                "oauth_configured": bool(os.environ.get("VERACODE_OAUTH_CLIENT_ID") and os.environ.get("VERACODE_OAUTH_AUTH_URL") and os.environ.get("VERACODE_OAUTH_TOKEN_URL")),
                "token_file": str(store.path),
            }
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            cid = os.environ.get("VERACODE_OAUTH_CLIENT_ID", "").strip()
            aurl = os.environ.get("VERACODE_OAUTH_AUTH_URL", "").strip()
            turl = os.environ.get("VERACODE_OAUTH_TOKEN_URL", "").strip()
            if not (cid and aurl and turl):
                raise RuntimeError("Set VERACODE_OAUTH_CLIENT_ID, VERACODE_OAUTH_AUTH_URL, and VERACODE_OAUTH_TOKEN_URL")
            scope = str(args.get("scope") or os.environ.get("VERACODE_OAUTH_SCOPE") or "openid profile email")
            tok = login_with_pkce(auth_url=aurl, token_url=turl, client_id=cid, scope=scope, store=store)
            return {"logged_in": True, "has_refresh_token": bool(tok.get("refresh_token")), "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")

    if name == "veracode_batch":
        results = []
        for idx, step in enumerate(args.get("steps", [])):
            tname = step.get("tool", "")
            if tname == "veracode_batch":
                raise ValueError("Nested veracode_batch not allowed")
            results.append({"step": idx, "tool": tname, "result": _dispatch_tool(tname, step.get("args", {}))})
        return {"completed": len(results), "results": results}
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "veracode-mcp", "version": "0.2.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "triage_appsec", "description": "List Veracode applications and summary findings", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "veracode://capabilities", "name": "Veracode MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "veracode://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="veracode-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

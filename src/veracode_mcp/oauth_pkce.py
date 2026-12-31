"""Zero-dependency OAuth 2.1 + PKCE (RFC 7636) helper for MCP servers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a (code_verifier, code_challenge) pair using S256."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _validate_https_url(url: str, label: str, allow_http_local: bool = False) -> str:
    clean = url.strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme == "https":
        return clean
    if allow_http_local and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return clean
    raise ValueError(f"{label} must use https://")


class TokenStore:
    """File-backed OAuth token store with 0o600 permissions."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, Any] | None:
        if not self.path.is_file():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def save(self, token_data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(token_data)
        if "expires_in" in payload and "expires_at" not in payload:
            try:
                payload["expires_at"] = time.time() + float(payload["expires_in"])
            except (TypeError, ValueError):
                pass
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)

    def clear(self) -> None:
        if self.path.is_file():
            self.path.unlink()


def is_token_expired(token_data: dict[str, Any], leeway_sec: int = 60) -> bool:
    expires_at = token_data.get("expires_at")
    if expires_at is None:
        return False
    try:
        return time.time() >= float(expires_at) - leeway_sec
    except (TypeError, ValueError):
        return False


def _post_token_form(token_url: str, form: dict[str, str], ctx: ssl.SSLContext | None = None) -> dict[str, Any]:
    validated = _validate_https_url(token_url, "token_url", allow_http_local=True)
    body = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        validated,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )  # nosec B310 - scheme validated above
    with urllib.request.urlopen(req, context=ctx or ssl.create_default_context(), timeout=30) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def refresh_access_token(
    store: TokenStore,
    token_url: str,
    client_id: str,
    ctx: ssl.SSLContext | None = None,
) -> dict[str, Any] | None:
    current = store.load()
    if not current:
        return None
    if not is_token_expired(current):
        return current
    refresh_tok = str(current.get("refresh_token") or "").strip()
    if not refresh_tok:
        return None
    try:
        new_tok = _post_token_form(
            token_url,
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
            },
            ctx=ctx,
        )
        if "refresh_token" not in new_tok:
            new_tok["refresh_token"] = refresh_tok
        store.save(new_tok)
        return new_tok
    except Exception:
        return None


def login_with_pkce(
    *,
    auth_url: str,
    token_url: str,
    client_id: str,
    scope: str = "openid profile email",
    store: TokenStore,
    timeout_sec: int = 120,
    open_browser: bool = True,
    ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Run an interactive localhost OAuth 2.1 + PKCE authorization code flow."""
    clean_auth = _validate_https_url(auth_url, "auth_url", allow_http_local=True)
    clean_token = _validate_https_url(token_url, "token_url", allow_http_local=True)
    verifier, challenge = generate_pkce_pair()
    expected_state = secrets.token_urlsafe(24)

    result_box: dict[str, Any] = {}
    done_event = threading.Event()

    class _CallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if "error" in qs:
                result_box["error"] = qs["error"][0]
            else:
                result_box["code"] = (qs.get("code") or [""])[0]
                result_box["state"] = (qs.get("state") or [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><h3>SSO login received. You may close this tab.</h3></body></html>")
            done_event.set()

    server = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"

    params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": expected_state,
        }
    )
    full_auth_url = f"{clean_auth}{'&' if '?' in clean_auth else '?'}{params}"

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        if open_browser:
            webbrowser.open(full_auth_url)
        if not done_event.wait(timeout=max(5, timeout_sec)):
            raise TimeoutError("Timed out waiting for OAuth PKCE callback")
    finally:
        server.shutdown()
        server.server_close()

    if "error" in result_box:
        raise RuntimeError(f"OAuth authorization failed: {result_box['error']}")
    received_state = str(result_box.get("state") or "")
    if not hmac.compare_digest(received_state, expected_state):
        raise PermissionError("OAuth state mismatch (CSRF protection)")
    code = str(result_box.get("code") or "").strip()
    if not code:
        raise RuntimeError("Missing authorization code in callback")

    token_data = _post_token_form(
        clean_token,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        },
        ctx=ctx,
    )
    store.save(token_data)
    return token_data

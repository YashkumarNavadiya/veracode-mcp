# veracode-mcp

[![Veracode MCP server](https://mcprush.com/badge/veracode-mcp/card.svg)](https://mcprush.com/to/veracode-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/veracode-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/veracode-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for Veracode AppSec** — SAST/DAST findings, applications, sandboxes, policies, summary reports, and Agent-based SCA with built-in `VERACODE-HMAC-SHA-256` signing.

## Installation
```json
{
  "mcpServers": {
    "veracode": {
      "command": "uvx",
      "args": ["veracode-mcp"],
      "env": {
        "VERACODE_API_ID": "your-api-id",
        "VERACODE_API_KEY": "your-hex-api-key"
      }
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

---

*Independent community MCP server; not affiliated with Veracode Inc.*

<!-- mcp-name: io.github.YashkumarNavadiya/veracode-mcp -->

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you already set your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export VERACODE_OAUTH_CLIENT_ID="your-public-client-id"
export VERACODE_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export VERACODE_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export VERACODE_OAUTH_SCOPE="openid profile email"  # optional
```

Then run the `veracode_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are stored locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token directly via `VERACODE_OAUTH_TOKEN`.

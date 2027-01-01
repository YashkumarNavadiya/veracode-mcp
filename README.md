# veracode-mcp

[![Veracode MCP server](https://mcprush.com/badge/veracode-mcp/card.svg)](https://mcprush.com/to/veracode-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/veracode-mcp.svg)](https://pypi.org/project/veracode-mcp/) [![CI](https://github.com/YashkumarNavadiya/veracode-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/veracode-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for Veracode AppSec REST API (SAST, DAST, SCA, HMAC auth)

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "veracode": {
      "command": "uvx",
      "args": [
        "veracode-mcp"
      ],
      "env": {
        "VERACODE_API_KEY": "your-veracode-api-key",
        "VERACODE_API_URL": "your-veracode-api-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install veracode-mcp
veracode-mcp           # stdio (default)
veracode-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (5)

| Tool | Description | Parameters |
|---|---|---|
| `veracode_status` | Check Veracode API connectivity and HMAC auth | — |
| `veracode_appsec` | AppSec ops: list_applications, get_application, list_findings, list_sandboxes, list_scans, list_policies, get_summary_report | `action`*, `params` |
| `veracode_sca` | Agent-based SCA ops: list_workspaces, list_projects, list_sca_issues | `action`*, `params` |
| `veracode_batch` | Execute multiple veracode_appsec or veracode_sca steps in one MCP call | `steps`* |
| `veracode_oauth` | Manage optional OAuth 2.1 + PKCE SSO authentication for veracode-mcp (status, login, logout) | `action`*, `scope` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `VERACODE_API_ID` | No | No | Configuration value for VERACODE_API_ID |
| `VERACODE_API_KEY` | No | Yes | Configuration value for VERACODE_API_KEY |
| `VERACODE_API_URL` | No | No | Configuration value for VERACODE_API_URL |
| `VERACODE_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for optional SSO login |
| `VERACODE_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `VERACODE_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `VERACODE_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export VERACODE_OAUTH_CLIENT_ID="your-public-client-id"
export VERACODE_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export VERACODE_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export VERACODE_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `veracode_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `VERACODE_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/veracode-mcp -->

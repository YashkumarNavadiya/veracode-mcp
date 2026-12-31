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

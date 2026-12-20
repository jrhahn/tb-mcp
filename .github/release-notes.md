First release of tb-mcp: a multi-user MCP server for ThingsBoard PE (built against 4.4.x).

- Remote MCP server (Streamable HTTP) for Claude Desktop / claude.ai, Claude Code and Codex.
- Built-in OAuth 2.1 server: users log in with their own ThingsBoard API key, which is only carried inside encrypted tokens. Read-only or read+write chosen at login.
- 12 tools: read devices, assets, telemetry, attributes, dashboards and widget catalog; save dashboards as drafts in an `AI Drafts` group and custom widget types in an `AI generated` bundle.
- JavaScript/HTML tripwire for LLM-written widget code (a tripwire, not a sandbox — see the security model in the README).

Not yet verified against a live ThingsBoard 4.4.2 instance; tests run against an in-process mock.

**Install**

- Binary (Linux x86_64, glibc): `tb-mcp-v0.1.0-x86_64-linux-gnu.tar.gz`
- Docker: `docker pull ghcr.io/jrhahn/tb-mcp:v0.1.0`
- Nix: `nix run github:jrhahn/tb-mcp/v0.1.0`

**Verify**

```sh
cosign verify-blob tb-mcp-v0.1.0-x86_64-linux-gnu.tar.gz \
  --bundle tb-mcp-v0.1.0-x86_64-linux-gnu.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/jrhahn/tb-mcp/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify ghcr.io/jrhahn/tb-mcp:v0.1.0 \
  --certificate-identity "https://github.com/jrhahn/tb-mcp/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

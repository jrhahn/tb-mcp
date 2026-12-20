# tb-mcp

[![ci](https://github.com/jrhahn/tb-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/jrhahn/tb-mcp/actions/workflows/ci.yml)
[![coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/jrhahn/tb-mcp/badges/coverage.json)](https://github.com/jrhahn/tb-mcp/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jrhahn/tb-mcp/badge)](https://scorecard.dev/viewer/?uri=github.com/jrhahn/tb-mcp)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Multi-user MCP server for **ThingsBoard PE** (built against 4.4.x). Users connect from Claude Desktop / claude.ai, Claude Code or Codex as a remote MCP server, log in with **their own ThingsBoard API key**, and let the model read telemetry and build **native ThingsBoard dashboards and custom widgets** — including HTML/JS.

- Streamable HTTP, stateless, single binary.
- OAuth 2.1 authorization server built in (PKCE S256, dynamic client registration, refresh-token rotation, revocation).
- Every ThingsBoard call runs with the user's API key: ThingsBoard permissions apply, the server holds no rights of its own.
- Dashboards are saved as drafts in an `AI Drafts` group; custom widget types go into an `AI generated` bundle. Publishing/sharing is a human action in ThingsBoard.

## Structure

| Crate | Content |
|---|---|
| `crates/tb-mcp` | Binary: MCP endpoint, the 12 tools, HTTP router |
| `crates/tb-oauth` | OAuth 2.1 authorization server, sealed tokens, grant table |
| `crates/tb-client` | ThingsBoard REST client (runs every call with the user's API key) |
| `crates/tb-guard` | JavaScript/HTML tripwire |

## Tools

| Tool | Scope |
|---|---|
| `whoami`, `list_entities`, `get_keys`, `get_latest`, `get_attributes`, `get_timeseries` | read |
| `list_dashboards`, `get_dashboard`, `list_widget_types`, `get_widget_type` | read |
| `save_dashboard` (create draft / update own draft) | write |
| `save_widget_type` (tenant admins; `AI generated` bundle only) | write |

The user picks read-only or read+write on the login page.

## Configuration

| Env | Required | Meaning |
|---|---|---|
| `PUBLIC_URL` | yes | External URL of this server, e.g. `https://mcp.example.com`. MCP endpoint is `$PUBLIC_URL/mcp`. |
| `TB_URL` | yes | ThingsBoard base URL, e.g. `https://tb.example.com`. Fixed; never taken from requests. |
| `TOKEN_KEYS` | yes | Comma-separated base64 32-byte keys. First encrypts, all decrypt (rotation). `openssl rand -base64 32` |
| `REDIRECT_URIS` | no | OAuth redirect allowlist. Default: Claude's callbacks `https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback`. Loopback redirects of local clients (`http://127.0.0.1`, `http://[::1]`, `http://localhost`, any port) are always allowed (RFC 8252); PKCE makes an intercepted code useless. |
| `BIND` | no | Default `0.0.0.0:8080` |
| `RUST_LOG` | no | Default `info` |

https is enforced for `PUBLIC_URL` and `TB_URL` except on localhost.

## Run

```sh
cargo build --release
PUBLIC_URL=https://mcp.example.com TB_URL=https://tb.example.com TOKEN_KEYS=$(openssl rand -base64 32) ./target/release/tb-mcp
```

or `docker build -t tb-mcp .`, or with Nix:

```sh
nix run github:jrhahn/tb-mcp        # needs PUBLIC_URL, TB_URL, TOKEN_KEYS as above
nix develop                         # toolchain incl. clippy, rustfmt, cargo-deny, cargo-llvm-cov
```

Put it behind a TLS reverse proxy that also rate-limits `/authorize`, `/token` and `/register`.

Connect a client, then log in with a ThingsBoard API key in the browser window that opens (profile → API keys; use a dedicated key with an expiry date):

- **Claude Desktop / claude.ai:** *Settings → Connectors → Add custom connector* → `https://mcp.example.com/mcp`
- **Claude Code:** `claude mcp add --transport http thingsboard https://mcp.example.com/mcp`, then `/mcp` → authenticate
- **Codex:** add `[mcp_servers.thingsboard]` with `url = "https://mcp.example.com/mcp"` to `~/.codex/config.toml`, then `codex mcp login thingsboard`

## Security model — read before going public

Custom HTML/JS in dashboards is the point of this server, and also its main risk: JS in a dashboard runs in the browser of **everyone who opens it**, including tenant admins. A prompt-injected model (e.g. through device names or attributes controlled by a third party) could write code that steals the viewer's session or calls the ThingsBoard API as that viewer.

Defense layers, strongest first:

1. **CSP on the ThingsBoard frontend** (your reverse proxy, not this server). Stops exfiltration to foreign hosts even if JS runs. See [`deploy/thingsboard-csp.conf`](deploy/thingsboard-csp.conf). **Do not run this server publicly without it.**
2. **Draft + review.** The server can only create dashboards in `AI Drafts` and only change dashboards in that group. It cannot share or assign them. Review the code before you move a draft anywhere others can see it. Consider ThingsBoard PE version control for diffs.
3. **ThingsBoard permissions.** Calls run with the user's key. Give customer roles `DASHBOARD` create/write only where intended; only tenant admins can create widget types.
4. **Tripwire** (`crates/tb-guard`). Rejects obvious patterns: storage/cookie/token access, `$injector`, `ctx.http`, `fetch`/XHR/WebSocket/beacon, `eval`/`Function`/`constructor`, string-decoding tricks, `<script>`/`<iframe>` etc. It is a tripwire, **not a sandbox** — obfuscated code can pass it. Layers 1–3 are the boundary.

OAuth side:

- PKCE S256 only; redirect URIs must be on the allowlist (blocks phishing via open client registration); exact match on redirect_uri.
- Login form: CSRF cookie (`__Host-`, `SameSite=Strict`), CSP, `frame-ancestors 'none'`, shows the redirect target.
- The API key is checked against ThingsBoard, then stored only inside AES-256-GCM sealed tokens (purpose-bound). Access tokens live 30 min, grants 30 days.
- Single-use codes; refresh-token rotation with reuse detection (reuse revokes the grant); `/revoke` endpoint.
- Grants are kept in memory: **a restart signs everyone out**, and only one instance is supported. Move the grant table to a shared store before scaling out.
- Tool inputs: UUIDs and enums only in URL paths, capped page sizes and timeseries limits, no redirects followed to ThingsBoard, API keys never logged.

Before launch: external pentest, monitoring on `grant revoked` / `refresh token reuse` log lines, and a disclosure process (see `SECURITY.md`).

## Tests

```sh
cargo test        # 72 tests: unit, OAuth/security, tools, real binary
```

- `crates/tb-mcp/tests/oauth_security.rs`: discovery, client registration, PKCE, CSRF, token expiry/audience/purpose binding, code replay, refresh reuse detection, revocation, Host-header check, body limit, user isolation, no secrets in logs.
- `crates/tb-mcp/tests/tools.rs`: every tool against an in-process ThingsBoard mock (`crates/tb-mcp/tests/common`), input limits, write rules (drafts/bundle only), tripwire, failure at every step, tools refusing to run without a session.
- `crates/tb-mcp/tests/binary.rs`: configuration checks, startup, graceful shutdown.
- `crates/tb-guard/tests/corpus.rs`: tripwire against all ThingsBoard system widgets (needs `TB_WIDGET_TYPES_DIR`, CI fetches a pinned commit).

Fuzzing (`cargo +nightly fuzz run <target>` in `fuzz/`, CI runs each for 2 minutes per push):
- `token_open`: arbitrary bearer tokens never open, sealed claims roundtrip, any one-byte change invalidates a token.
- `guard_scan`: the tripwire never panics and keeps detecting a forbidden pattern embedded in arbitrary text.

Coverage (`cargo llvm-cov -- --include-ignored`, rustc 1.100): 99.7 % lines, 98.7 % regions, 99.5 % functions. CI fails below 99 % lines, 98 % regions, 99 % functions. The uncovered rest are compiler instrumentation artifacts (`tracing` macros, closures, test-helper ends) and one unreachable I/O error path; the exact numbers shift slightly between rustc versions.

Security mutation check: 24 deliberately injected security bugs (PKCE off, CSRF off, audience/expiry/revocation unchecked, replay allowed, escaping broken, redirects followed, scope bypass, tripwire off, foreign dashboards editable, …) are all caught by the suite.

## Not verified yet

Tested against a ThingsBoard mock only. Check against a real PE 4.4.2 instance: `/api/user/*` list endpoints, entity-group lookup by name, widget-type create (fqn handling) and bundle assignment, and the dashboard URL format returned by `save_dashboard`.

## License

MIT, see [LICENSE](LICENSE).

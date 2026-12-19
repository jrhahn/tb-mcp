# Security policy

tb-mcp is meant to run as a public, internet-facing service that handles ThingsBoard API keys. Security reports are very welcome.

## Supported versions

Only the latest commit on `main` (and the latest release, once there are releases) receives security fixes.

## Reporting a vulnerability

Report privately via [GitHub Security Advisories](https://github.com/jrhahn/tb-mcp/security/advisories/new) ("Report a vulnerability" on the Security tab). **Do not open a public issue, pull request or discussion for a security problem.**

Please include:

- affected commit or version and configuration (environment variables, reverse proxy, ThingsBoard version),
- steps to reproduce or a proof of concept,
- the impact you see (e.g. token forgery, key disclosure, cross-user access, write outside the draft group).

## What happens next

| Step | Target |
|---|---|
| Acknowledgement | within 5 working days |
| First assessment (accepted / not a vulnerability) | within 14 days |
| Fix or mitigation for confirmed issues | within 90 days, faster for critical issues |
| Public disclosure | coordinated with you, after a fix is available, at the latest 90 days after the report |

Fixed issues are published as GitHub Security Advisories with a CVE where applicable. Reporters are credited unless they prefer otherwise. This is a free-time project: there is no bug bounty.

## Scope

In scope: the OAuth server (token sealing, PKCE, redirect handling, grant revocation), API-key handling and logging, Host/request validation, the MCP tools and their write restrictions (draft group, widget bundle), and the Docker image.

Out of scope: vulnerabilities in ThingsBoard itself (report those to ThingsBoard), missing rate limiting (delegated to the reverse proxy, see README), and missing hardening of a deployment that ignores the README's security model.

The JavaScript tripwire (`crates/tb-guard`) is a tripwire, **not a sandbox**: bypasses are welcome as regular issues, not as vulnerabilities, unless they combine with another flaw. Read the "Security model" section of the README for what the server does and does not protect against.

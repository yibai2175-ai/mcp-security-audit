# AGENTS.md — mcp-security-audit

Repository rules for AI coding agents working on this MCP security auditor CLI, ESM library, and GitHub Action.

## 1. Architecture & Key Paths
- `src/index.mjs`: Zero-dependency Node 22 ESM library (`auditMcpPayload`) implementing 10 deterministic `.mcp.json` / `tools/list` security checks plus the additive `BURIED_NORMATIVE_CONSTRAINT` advisory check.
- `bin/mcp-security-audit.mjs`: CLI entrypoint (`--self-test`, `--list-checks`, `--fail-on`, JSON/Markdown output).
- `test/selftest.mjs` & `examples/`: Offline tests plus `clean-pack06-tools.json`, `insecure-mcp-json.json`, and `poisoned-tools.json` fixtures.
- `action.yml`, `package.json`, `.github/workflows/ci.yml`: GitHub Action definition, ESM/bin exports, and Node 22 CI.

## 2. Verification Commands
- Syntax check: `npm run check`
- Unit & integration tests: `npm test`
- Self-test & fixture smoke: `npm run self-test && node bin/mcp-security-audit.mjs examples/clean-pack06-tools.json > /dev/null` (and `examples/poisoned-tools.json` must exit `1`)

## 3. Non-Negotiable Invariants
- **Zero npm dependencies & deterministic offline audits**: Use only Node 22 built-ins; never make network calls during audits or tests.
- **Stable 10-check contract & secret redaction**: Keep `CHECKS`, `checksPassed`/`checksTotal`, and `--list-checks` unchanged (new signals belong in `advisoryChecks`); always redact detected secret values in reports.
- **SSRF & security precision**: Preserve IPv4/IPv6/CGNAT/NAT64/IMDS host detection without false-positiving public IPs or breaking `--fail-on` exit codes.
- **Public OPSEC & pricing hygiene**: Never introduce retired monthly subscription wording, internal Drive IDs, private emails/drafts, local filesystem paths, secrets, or personal identifying info.

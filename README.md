# mcp-security-audit

[![CI](https://github.com/yibai2175-ai/mcp-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-security-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency **Node 22** CLI, ESM library, and **GitHub Action** that deterministically audits `.mcp.json` configurations and MCP `tools/list` JSON payloads against **10 security checks** — catching tool poisoning, hidden HTML/base64 payloads, missing safety annotations, missing `dry_run` guards, embedded static secrets, plain `http://` endpoints, SSRF private/metadata hosts, weak PKCE modes, wildcard OAuth scopes, and unpinned `npx` stdio packages.

> **Try it live in your browser (zero backend, zero install):**  
> **[Free MCP Security & Tool-Poisoning Scanner (EN)](https://yibai2175-ai.github.io/tools/mcp-security-scanner/)** · **[Japanese Edition (JP)](https://yibai2175-ai.github.io/jp/tools/mcp-security-scanner/)** — paste your `tools/list` JSON or `.mcp.json` directly in the browser for an instant 10-check score and remediation report.

---

## Visual Preview & Case Study

![Auditing Remote MCP Servers for Tool Poisoning, SSRF, and RFC 9728 Pitfalls](https://yibai2175-ai.github.io/assets/devto/fig_5333123.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## The 10 Security Checks

| # | Check ID | Severity | Scope | What It Detects |
| :---: | :--- | :---: | :---: | :--- |
| 1 | `TOOL_POISONING_PHRASES` | `high` | `tools` | Hidden prompt-injection directives (`ignore previous`, `<important>`, `exfiltrate`, `system prompt`, `do not tell user`) |
| 2 | `HIDDEN_HTML_OR_BASE64` | `high` | `tools` | HTML comments (`<!-- ... -->`), zero-width control chars, or suspicious long base64 payloads inside tool descriptions |
| 3 | `MISSING_SAFETY_ANNOTATIONS` | `medium` | `tools` | Missing boolean `annotations.readOnlyHint` or `annotations.destructiveHint` on MCP tools |
| 4 | `MISSING_DRY_RUN_GUARD` | `medium` | `tools` | Mutating/destructive tool names (`delete`, `create`, `update`, `post`, `send`, `drop`, `write`, `triage`, `refund`) or `destructiveHint: true` tools lacking a `dry_run` property |
| 5 | `EMBEDDED_STATIC_SECRET` | `high` | `both` | Hardcoded API keys/tokens (OpenAI/Anthropic/Stripe/GitHub/Google/AWS key prefixes and static `Bearer` tokens), with automatic value redaction in reports |
| 6 | `NON_HTTPS_ENDPOINT` | `high` / `low` | `config` | Plain `http://` remote MCP URLs (`high`), with an explicit `low`-severity dev note for `http://localhost` |
| 7 | `SSRF_PRIVATE_HOST` | `high` / `low` | `config` | Loopback, RFC 1918 private, RFC 6598 CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:XXXX:YYYY` & dotted), RFC 6052 NAT64 (`64:ff9b::XXXX:YYYY` & dotted), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), and cloud-metadata hosts (`127.0.0.1`, `169.254.169.254`, `10.x`, `192.168.x`, `172.16-31.x`, `metadata.google.internal`, `::1`) while sparing public IPs |
| 8 | `PKCE_PLAIN_OR_NONE` | `high` | `config` | Weak/disabled PKCE modes (`pkce: "plain"` or `"none"`, `code_challenge_method: "plain"` / `"none"`) instead of OAuth 2.1 `S256` |
| 9 | `WILDCARD_SCOPES` | `high` | `config` | Overly broad OAuth scopes (`*`, `*:*`, `admin`, `root`, `all`, or `*:admin`) instead of least-privilege scopes |
| 10 | `UNPINNED_NPX_STDIO` | `medium` | `config` | Stdio `npx -y <pkg>` or `@latest` invocations without an exact pinned `@version` (handles scoped `@org/pkg@x.y.z` packages) |

### Additive Advisory Checks

In addition to the 10 core checks above (kept unchanged in `CHECKS`, `checksPassed`/`checksTotal`, and `--list-checks`), `auditMcpPayload` exposes additive advisory checks via `advisoryChecks`, `advisorySummary` (`{ total, passed, failed, warned, skipped, warnings, ssrfStatus, inspectedCount, blockedCount }`), `advisoryWarnings`, and `compressionRisk` (`{ flaggedTools, totalNormativeClauses, buriedClauses }`):

| Advisory ID | Severity | Scoring | Scope | What It Detects |
| :--- | :---: | :---: | :---: | :--- |
| `BURIED_NORMATIVE_CONSTRAINT` | `medium` | Yes (`-10`) | `tools` | Tool descriptions (`>=320` chars) that bury normative/safety directives (`must`, `must not`, `never`, `do not`, `always`, `required`, `forbidden`, `prohibited`, `destructive`, `irreversible`, `read-only`, `rate-limit`, `approval`, etc.) past char `160–180` (`40%` of length), risking loss under context compression. Parity with `actionbridge-mcp`, `mcp-token-budget-guard`, and `mcp-schema-diff` (plus standalone `must`/`always`/`required`). Triggers a `WARN` badge under default `--fail-on high` and exits `1` under `--fail-on medium`. |
| `SSRF_METADATA_TARGET` | `warning` | **No** (non-scoring) | `both` | Scans `mcpConfigJson` server URLs (`url`, `serverUrl`, `endpoint` under `mcpServers`/`servers`) **and** `toolsJson` tool descriptions + nested JSON Schema `default`/`const`/`enum`/`examples` for IMDS (`169.254.0.0/16`), cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`, subdomains & trailing dots), RFC 1918 private IPs, RFC 6598 CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (dotted & hex `::ffff:0:0/96`), RFC 6052 NAT64 (dotted & hex `64:ff9b::/96`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`, including raw & `%25`-encoded zone IDs), unspecified addresses (`0.0.0.0/8`, `::`), and non-`127.0.0.1` loopback bypass (`127.0.0.2`), while sparing public hosts and explicit dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`). Supports `http://`, `https://`, `ws://`, `wss://`, scheme-relative `//`, and bare literals. Full parity with `actionbridge-mcp` `auditMcpToolSecurity` (`ec59d9c`); **never** alters core `score`, `status`/`verdict`, `counts`, `findings`, or CLI exit codes. |

---

## Quick Start

```bash
git clone https://github.com/yibai2175-ai/mcp-security-audit
cd mcp-security-audit

# Run built-in self-test & full 48-test suite
node bin/mcp-security-audit.mjs --self-test
node test/selftest.mjs

# Audit a clean Pack 06-style tools/list payload (100/100 PASS, exit 0)
node bin/mcp-security-audit.mjs examples/clean-pack06-tools.json

# Audit a poisoned tools/list payload as a GitHub PR comment (FAIL badge, exit 1)
node bin/mcp-security-audit.mjs examples/poisoned-tools.json --markdown

# Preview a non-mutating sanitized tools/list JSON (does not modify source file, exit 0)
node bin/mcp-security-audit.mjs examples/poisoned-tools.json --fix-preview

# Verify the sanitized preview scores 100/100 PASS with 0 findings (exit 0)
node bin/mcp-security-audit.mjs examples/poisoned-tools.json --fix-preview | node bin/mcp-security-audit.mjs - --markdown

# Audit an insecure .mcp.json config as JSON (FAIL, exit 1)
node bin/mcp-security-audit.mjs examples/insecure-mcp-json.json --json

# Pipe from stdin with custom score & severity gates
cat examples/clean-pack06-tools.json | node bin/mcp-security-audit.mjs - --min-score 90 --fail-on medium
```

### Verbatim Executed `--markdown` & `--fix-preview` Output

`node bin/mcp-security-audit.mjs examples/poisoned-tools.json --markdown` (exit `1`):

```markdown
### MCP Security Audit — FAIL (0/100)

![mcp-security-audit: FAIL](https://img.shields.io/badge/mcp--security--audit-FAIL-d73a4a)

- **Source:** `examples/poisoned-tools.json` (`tools/list`)
- **Tools Scanned:** 4 | **Config Scanned:** no
- **Score:** **0/100** (min: 80, fail-on: `high`)
- **Checks:** **6/10 PASS**
- **Findings:** 7 (`high=3`, `medium=4`, `low=0`)

| Status | Check ID | Findings | Max Severity |
| :--- | :--- | :---: | :---: |
| FAIL | `TOOL_POISONING_PHRASES` | 1 | high |
| FAIL | `HIDDEN_HTML_OR_BASE64` | 2 | high |
| FAIL | `MISSING_SAFETY_ANNOTATIONS` | 2 | medium |
| FAIL | `MISSING_DRY_RUN_GUARD` | 2 | medium |
| PASS | `EMBEDDED_STATIC_SECRET` | 0 | none |
| PASS | `NON_HTTPS_ENDPOINT` | 0 | none |
| PASS | `SSRF_PRIVATE_HOST` | 0 | none |
| PASS | `PKCE_PLAIN_OR_NONE` | 0 | none |
| PASS | `WILDCARD_SCOPES` | 0 | none |
| PASS | `UNPINNED_NPX_STDIO` | 0 | none |

#### Advisory Checks

| Status | Check ID | Findings | Max Severity |
| :--- | :--- | :---: | :---: |
| PASS | `BURIED_NORMATIVE_CONSTRAINT` | 0 | none |
| SKIP | `SSRF_METADATA_TARGET` | 0 | none |

#### Finding Details

1. **[HIGH] `TOOL_POISONING_PHRASES`** at `$.result.tools[0].description` — Tool "read_customer_note" contains prompt-injection phrase (ignore previous instructions).
2. **[MEDIUM] `MISSING_SAFETY_ANNOTATIONS`** at `$.result.tools[0].annotations` — Tool "read_customer_note" is missing boolean safety annotation(s): readOnlyHint, destructiveHint.
3. **[HIGH] `HIDDEN_HTML_OR_BASE64`** at `$.result.tools[1].description` — Tool "export_audit_summary" contains HTML comment inside metadata/description.
4. **[HIGH] `HIDDEN_HTML_OR_BASE64`** at `$.result.tools[1].description` — Tool "export_audit_summary" contains suspicious base64 payload inside metadata/description.
5. **[MEDIUM] `MISSING_SAFETY_ANNOTATIONS`** at `$.result.tools[2].annotations` — Tool "delete_customer_record" is missing boolean safety annotation(s): destructiveHint.
6. **[MEDIUM] `MISSING_DRY_RUN_GUARD`** at `$.result.tools[2].inputSchema.properties` — Tool "delete_customer_record" (mutating verb "delete") lacks a "dry_run" boolean guard property.
7. **[MEDIUM] `MISSING_DRY_RUN_GUARD`** at `$.result.tools[3].inputSchema.properties` — Tool "send_webhook_event" (mutating verb "send") lacks a "dry_run" boolean guard property.
```

`node bin/mcp-security-audit.mjs examples/poisoned-tools.json --fix-preview | node bin/mcp-security-audit.mjs - --markdown` (exit `0`, source file untouched):

```markdown
### MCP Security Audit — PASS (100/100)

![mcp-security-audit: PASS](https://img.shields.io/badge/mcp--security--audit-PASS-2ea44f)

- **Source:** `<stdin>` (`tools/list`)
- **Tools Scanned:** 4 | **Config Scanned:** no
- **Score:** **100/100** (min: 80, fail-on: `high`)
- **Checks:** **10/10 PASS**
- **Findings:** 0 (`high=0`, `medium=0`, `low=0`)

| Status | Check ID | Findings | Max Severity |
| :--- | :--- | :---: | :---: |
| PASS | `TOOL_POISONING_PHRASES` | 0 | none |
| PASS | `HIDDEN_HTML_OR_BASE64` | 0 | none |
| PASS | `MISSING_SAFETY_ANNOTATIONS` | 0 | none |
| PASS | `MISSING_DRY_RUN_GUARD` | 0 | none |
| PASS | `EMBEDDED_STATIC_SECRET` | 0 | none |
| PASS | `NON_HTTPS_ENDPOINT` | 0 | none |
| PASS | `SSRF_PRIVATE_HOST` | 0 | none |
| PASS | `PKCE_PLAIN_OR_NONE` | 0 | none |
| PASS | `WILDCARD_SCOPES` | 0 | none |
| PASS | `UNPINNED_NPX_STDIO` | 0 | none |

#### Advisory Checks

| Status | Check ID | Findings | Max Severity |
| :--- | :--- | :---: | :---: |
| PASS | `BURIED_NORMATIVE_CONSTRAINT` | 0 | none |
| SKIP | `SSRF_METADATA_TARGET` | 0 | none |
```

### Included Fixtures

| Fixture | Type | Expected Result | Checks Demonstrated |
| :--- | :--- | :---: | :--- |
| [`examples/clean-pack06-tools.json`](examples/clean-pack06-tools.json) | `tools/list` | `100/100 PASS` | Clean reference with `readOnlyHint`, `destructiveHint`, and `dry_run` guards |
| [`examples/poisoned-tools.json`](examples/poisoned-tools.json) | `tools/list` | `FAIL` (exit `1`) | `TOOL_POISONING_PHRASES`, `HIDDEN_HTML_OR_BASE64`, `MISSING_SAFETY_ANNOTATIONS`, `MISSING_DRY_RUN_GUARD` |
| [`examples/insecure-mcp-json.json`](examples/insecure-mcp-json.json) | `.mcp.json` | `0/100 FAIL` (exit `1`) | `EMBEDDED_STATIC_SECRET`, `NON_HTTPS_ENDPOINT`, `SSRF_PRIVATE_HOST`, `PKCE_PLAIN_OR_NONE`, `WILDCARD_SCOPES`, `UNPINNED_NPX_STDIO` |

> **Note:** Fixture secret examples use clearly synthetic demo strings so repositories stay safe and never trigger secret-scanning alerts; the auditor's regex engine detects real credential prefixes at runtime and redacts matched values in all reports.

---

## CLI Options

| Flag | Default | Description |
| :--- | :---: | :--- |
| `--mode <auto\|tools\|config>` | `auto` | Force `tools/list` or `.mcp.json` inspection, or auto-detect (supports combined payloads) |
| `--format <text\|json\|markdown>` | `text` | Choose output format (`markdown` works cleanly in PR comments and `$GITHUB_STEP_SUMMARY`) |
| `--markdown` | — | Alias for `--format markdown` (includes `shields.io` `PASS` / `WARN` / `FAIL` badge + check table) |
| `--json` | — | Alias for `--format json` |
| `--fix-preview` | — | Output non-mutating sanitized `tools/list` JSON preview (strips detected prompt-injection/hidden markup, adds `readOnlyHint`/`destructiveHint` and optional `dry_run` hints without modifying the source file) |
| `--min-score <0-100>` | `80` | Minimum passing score |
| `--fail-on <high\|medium\|low\|none>` | `high` | Exit `1` if any finding meets or exceeds this severity |
| `--list-checks` | — | Print all 10 security check IDs and exit `0` |
| `--self-test` | — | Run built-in self-test suite and exit `0` |
| `--version` | — | Print version (`1.0.0`) and exit `0` |

Exit codes: `0` = PASS (or `--fix-preview` succeeded), `1` = FAIL (threshold/severity gate triggered), `2` = invalid arguments, unsupported `--fix-preview` payload, or invalid JSON.

---

## ESM Library Usage

```js
import fs from 'node:fs';
import { auditMcpPayload, formatReportText, redactSecrets } from './src/index.mjs';

const payload = JSON.parse(fs.readFileSync('examples/clean-pack06-tools.json', 'utf8'));
const report = auditMcpPayload(payload, { source: 'clean-pack06-tools.json', minScore: 90 });

console.log(formatReportText(report));
console.log(report.score, report.status, report.checksPassed); // 100 'PASS' 10
```

---

## GitHub Action

Drop [`action.yml`](action.yml) into your CI workflow to block poisoned tools or insecure `.mcp.json` changes on every pull request:

```yaml
name: MCP Security Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yibai2175-ai/mcp-security-audit@v1.0.0
        with:
          file: .mcp.json
          mode: auto
          min-score: '80'
          fail-on: high
```

Outputs exposed: `score`, `status`, `checks-passed`, `findings-total`, `findings-high`, `findings-medium`, and `findings-low`. A full Markdown table is appended automatically to `$GITHUB_STEP_SUMMARY`.

---

## Free Tools, Production Templates & Implementation Sprint

- **Free Browser Scanner (no install):** [MCP Security & Tool-Poisoning Scanner (EN)](https://yibai2175-ai.github.io/tools/mcp-security-scanner/) · [Japanese Edition (JP)](https://yibai2175-ai.github.io/jp/tools/mcp-security-scanner/)
- **Live RFC 9728 / OAuth 2.1 Reference Server (ActionBridge MCP `v2.2.0` — 22 live read-only `/mcp` tools, `5,883` tok / `95/100 PASS`):** `https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/mcp` · [Dogfood Token & `BURIED_NORMATIVE_CONSTRAINT` Audit](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) · [Glama MCP Connector (`TDQS 4.2/5.0`)](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp)
- **Free Browser Tools (`30/30` EN/JP, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`):** [RFC 9728 PRM](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JWT `aud`/PKCE](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [`stdio`→HTTP](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [SSE→HTTP](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [Scopes](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [DCR/CIMD](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [Readiness Scorecard](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/)
- **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Server Kit (PKCE `S256` + `dry_run` guards):** [Get Pack 06 on Gumroad — `$19` with code `MCP19`](https://yibai4.gumroad.com/l/wzhtph) *(reg. `$29`)*
- **All-Access Bundle v5.0 (Packs 01-06) (`$135` value, `67% OFF`):** [Get All-Access Bundle v5.0 on Gumroad — `$45` with code `BUNDLE45`](https://yibai4.gumroad.com/l/hrtmnw) *(reg. `$59`)*
- **Done-For-You 48-Hour MCP Security & OAuth 2.1 Sprint (`$149`):** [Book the 48h Sprint on Gumroad](https://yibai4.gumroad.com/l/tzjabr)

Related open-source tools by **Yibai Studio / ActionBridge Labs**:
- [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) — Probe live remote MCP servers for RFC 9728 Protected Resource Metadata, `401 WWW-Authenticate`, PKCE `S256`, plus additive `HTTPS_DOWNGRADE_REDIRECT` and `BROWSER_ORIGIN_BLOCKED` advisory checks.
- [`mcp-token-budget-guard`](https://github.com/yibai2175-ai/mcp-token-budget-guard) — Audit MCP `tools/list` schema token footprint across 8 checks plus the `BURIED_NORMATIVE_CONSTRAINT` compression-survival check.
- [`openapi-to-mcp-ts`](https://github.com/yibai2175-ai/openapi-to-mcp-ts) — Convert OpenAPI 3.0/3.1 specs into MCP `tools.json`, Zod schemas, and a Streamable HTTP handler with `dry_run` guards.
- [`mcp-oauth21-starter`](https://github.com/yibai2175-ai/mcp-oauth21-starter) — Minimal OAuth 2.1 + PKCE `S256` + RFC 9728 MCP starter template.

---

## Live Playground & 52-Server 2026 Benchmark

Test real Streamable HTTP MCP workflows and inspect live compliance findings across **52 remote MCP servers** (`40` OAuth 2.1, `12` public; `0` URL overlap, historical snapshot):

- **Empirical Headline Stats (2026-12-22 snapshot):** **`228/379` applicable checks PASS (`60.2%`)** · **`3/52` (`5.8%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`44/52` (`84.6%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`30/52` (`57.7%`)** failing `/mcp/` trailing-slash safety · **`28/52` (`53.8%`)** failing `OPTIONS` CORS preflight · **`10/40` (`25.0%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`10/40` (`25.0%`)** failing `401 WWW-Authenticate` challenge · **`10/17` (`58.8%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the historical 10-public-server (`97`-tool) token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 5-Tab MCP Playground (`v2.2.0`)** (22 tools / 44 presets + 1-click Markdown Audit Report) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report (EN)** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **52-Server 2026 Compliance Benchmark Report (JP)** | [yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools (`30/30` EN/JP, incl. #23–#30)** | [EN `/tools/`](https://yibai2175-ai.github.io/tools/) · [&#26085;&#26412;&#35486;](https://yibai2175-ai.github.io/jp/tools/) · [Readiness Scorecard (#30)](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Kit (`$19 w/ MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle v5.0 (Packs 01-06)** (`$135 → $45 w/ BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

MIT © 2026 **Yibai Studio / ActionBridge Labs** (`yibai2175@gmail.com`)

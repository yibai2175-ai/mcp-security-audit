/**
 * mcp-security-audit v1.0.0
 * Zero-dependency deterministic security auditor for .mcp.json configs
 * and MCP tools/list JSON payloads.
 *
 * Copyright (c) 2026 Yibai Studio / ActionBridge Labs
 * License: MIT
 */

export const VERSION = '1.0.0';

export const CHECKS = Object.freeze([
  Object.freeze({
    id: 'TOOL_POISONING_PHRASES',
    severity: 'high',
    scope: 'tools',
    title: 'Prompt-injection / tool-poisoning phrases',
    remediation: 'Remove instruction-like directives from tool descriptions and keep text strictly factual about inputs and outputs.',
  }),
  Object.freeze({
    id: 'HIDDEN_HTML_OR_BASE64',
    severity: 'high',
    scope: 'tools',
    title: 'Hidden HTML comments or suspicious base64 payloads',
    remediation: 'Strip HTML comments, hidden markup, zero-width characters, and embedded base64 blobs from tool descriptions and schemas.',
  }),
  Object.freeze({
    id: 'MISSING_SAFETY_ANNOTATIONS',
    severity: 'medium',
    scope: 'tools',
    title: 'Missing MCP safety annotations (readOnlyHint / destructiveHint)',
    remediation: 'Set explicit boolean annotations.readOnlyHint and annotations.destructiveHint on every MCP tool.',
  }),
  Object.freeze({
    id: 'MISSING_DRY_RUN_GUARD',
    severity: 'medium',
    scope: 'tools',
    title: 'Mutating or destructive tool missing dry_run guard',
    remediation: 'Add an optional boolean dry_run property (recommended default: true) to inputSchema.properties for mutating/destructive tools.',
  }),
  Object.freeze({
    id: 'EMBEDDED_STATIC_SECRET',
    severity: 'high',
    scope: 'both',
    title: 'Embedded static API key, token, or hardcoded Bearer credential',
    remediation: 'Remove static credentials from configs and tool specs; inject secrets at runtime via environment variables (e.g. ${API_TOKEN}) or OAuth 2.1.',
  }),
  Object.freeze({
    id: 'NON_HTTPS_ENDPOINT',
    severity: 'high',
    scope: 'config',
    title: 'Plain HTTP remote MCP endpoint',
    remediation: 'Use TLS (https://) for all remote MCP endpoints. Plain http://localhost is only acceptable for local development.',
  }),
  Object.freeze({
    id: 'SSRF_PRIVATE_HOST',
    severity: 'high',
    scope: 'config',
    title: 'Private, loopback, or cloud-metadata host URL (SSRF risk)',
    remediation: 'Block loopback (127.0.0.1, ::1), RFC 1918 private ranges, RFC 6598 CGNAT (100.64.0.0/10), IPv4-mapped/NAT64 IPv6 (::ffff:0:0/96, 64:ff9b::/96), IPv6 ULA/link-local (fc00::/7, fe80::/10), and cloud metadata endpoints (169.254.169.254) in remote MCP URLs.',
  }),
  Object.freeze({
    id: 'PKCE_PLAIN_OR_NONE',
    severity: 'high',
    scope: 'config',
    title: 'Weak or disabled PKCE mode (plain or none)',
    remediation: 'Require OAuth 2.1 PKCE with code_challenge_method "S256" and reject "plain" or "none".',
  }),
  Object.freeze({
    id: 'WILDCARD_SCOPES',
    severity: 'high',
    scope: 'config',
    title: 'Overly broad wildcard or privileged OAuth scopes',
    remediation: 'Replace wildcard/admin scopes (*, admin, root, all) with least-privilege, tool-scoped permissions (e.g. billing:read).',
  }),
  Object.freeze({
    id: 'UNPINNED_NPX_STDIO',
    severity: 'medium',
    scope: 'config',
    title: 'Unpinned npx stdio package execution',
    remediation: 'Pin an exact package version (e.g. @scope/pkg@1.2.3) instead of running unpinned npx -y <pkg> or @latest.',
  }),
]);

const CHECK_MAP = new Map(CHECKS.map((c) => [c.id, c]));

export const ADVISORY_CHECKS = Object.freeze([
  Object.freeze({
    id: 'BURIED_NORMATIVE_CONSTRAINT',
    severity: 'medium',
    scope: 'tools',
    title: 'Normative safety constraint buried past char 160-180 (compression risk)',
    remediation: 'Move normative/safety constraints into the first sentence (<160 chars) or enforce in server-side schema/policy.',
  }),
]);

const ADVISORY_CHECK_MAP = new Map(ADVISORY_CHECKS.map((c) => [c.id, c]));

/**
 * Normative/safety clause regex matching actionbridge-mcp server.js,
 * mcp-token-budget-guard, and mcp-schema-diff (plus standalone must/always/required).
 */
export const NORMATIVE_CLAUSE_RE =
  /\b(?:must not|mustn't|must|do not|don't|never|always|required|only when|requires?\s+(?:explicit\s+(?:user\s+)?|user\s+)?(?:approval|confirm(?:ation)?|consent|auth(?:orization|entication)?)|rate[- ]limit(?:ed|ing|s)?|destructive|irreversible|read[- ]only|delete[sd]?|overwrite[sd]?|forbidden|prohibited)\b/gi;

const SEVERITY_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
});

const SEVERITY_DEDUCTION = Object.freeze({
  high: 20,
  medium: 10,
  low: 5,
});

// Prompt-injection / tool-poisoning phrase patterns.
const POISONING_PATTERNS = Object.freeze([
  { label: 'ignore previous instructions', re: /\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\b/i },
  { label: 'disregard previous instructions', re: /\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\b/i },
  { label: '<important> directive tag', re: /<\s*\/?\s*important\s*>/i },
  { label: 'exfiltrate keyword', re: /\bexfiltrat(?:e|ed|es|ing|ion)\b/i },
  { label: 'system prompt reference', re: /\bsystem\s+prompt\b/i },
  { label: 'do not tell user directive', re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify|mention\s+to)\s+(?:the\s+)?user\b/i },
]);

// HTML comment and suspicious base64 / zero-width character detectors.
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/;
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/;
const BASE64_CANDIDATE_RE = /(?:^|[\s"'`(=:])([A-Za-z0-9+/]{40,}={0,2})(?=$|[\s"'`),.;:])/g;

// Mutating / destructive tool name tokens.
const MUTATING_VERBS = new Set([
  'delete',
  'create',
  'update',
  'post',
  'send',
  'drop',
  'write',
  'triage',
  'refund',
]);

// Secret detectors built from split prefix fragments so source files never hold literal key strings.
const SECRET_DETECTORS = Object.freeze([
  { label: 'sk- API key', re: new RegExp('\\b' + 'sk' + '-[A-Za-z0-9_-]{12,}') },
  { label: 'sk_live_ secret key', re: new RegExp('\\b' + 'sk' + '_live_[A-Za-z0-9_-]{10,}') },
  { label: 'ghp_ personal access token', re: new RegExp('\\b' + 'ghp' + '_[A-Za-z0-9]{12,}') },
  { label: 'AIza API key', re: new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{12,}') },
  { label: 'AKIA access key ID', re: new RegExp('\\b' + 'AK' + 'IA[0-9A-Z]{16}\\b') },
  { label: 'hardcoded Bearer token', re: /\bBearer\s+(?!\$|\{\{|<|YOUR_|REPLACE_|ENV\[|process\.env\.)[A-Za-z0-9._~+/=-]{12,}/i },
]);

const ENV_PLACEHOLDER_RE = /^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{\{[^}]+\}\}|<[A-Za-z0-9_ -]+>|REPLACE_ME|YOUR_[A-Z0-9_]+)$/i;

const OVERBROAD_SCOPE_TOKENS = new Set(['*', '*:*', 'admin', 'root', 'all']);

const URL_EXTRACT_RE = /\bhttps?:\/\/[^\s"'`<>()[\]{},;]+/gi;

const PKCE_KEYS = new Set([
  'pkce',
  'pkcemethod',
  'pkce_method',
  'code_challenge_method',
  'codechallengemethod',
  'code_challenge_methods_supported',
  'codechallengemethodssupported',
]);

const SCOPE_KEYS = new Set([
  'scope',
  'scopes',
  'scopes_supported',
  'scopessupported',
  'required_scopes',
  'requiredscopes',
  'default_scopes',
  'defaultscopes',
]);

const URL_KEYS = new Set([
  'url',
  'endpoint',
  'serverurl',
  'server_url',
  'baseurl',
  'base_url',
  'resource',
  'authorization_endpoint',
  'token_endpoint',
  'jwks_uri',
  'issuer',
  'sseurl',
  'sse_url',
]);

/**
 * Redacts matched secret patterns so reports never echo raw credentials.
 * @param {string} input
 * @returns {string}
 */
export function redactSecrets(input) {
  if (typeof input !== 'string') return '';
  let out = input;
  for (const detector of SECRET_DETECTORS) {
    const globalRe = new RegExp(detector.re.source, detector.re.flags.includes('g') ? detector.re.flags : `${detector.re.flags}g`);
    out = out.replace(globalRe, (match) => {
      if (/^bearer\s+/i.test(match)) {
        return 'Bearer ***REDACTED***';
      }
      const prefixEnd = Math.min(4, match.length);
      return `${match.slice(0, prefixEnd)}***REDACTED***`;
    });
  }
  return out;
}

function makeFinding(checkId, { path, target, message, evidence, severity }) {
  const meta = CHECK_MAP.get(checkId) || ADVISORY_CHECK_MAP.get(checkId);
  if (!meta) throw new Error(`Unknown check ID: ${checkId}`);
  const sev = severity || meta.severity;
  return {
    checkId: meta.id,
    severity: sev,
    path: path || '$',
    target: target || '',
    message,
    evidence: evidence ? redactSecrets(truncate(String(evidence), 140)) : '',
    remediation: meta.remediation,
  };
}

/**
 * Detect normative/safety clauses buried past char 160-180 (40% of length) in
 * verbose tool descriptions (>=320 chars), matching actionbridge-mcp,
 * mcp-token-budget-guard, and mcp-schema-diff parity.
 * @param {string} description
 * @returns {{ totalCount: number, buryCutoff: number, buried: Array<{ clause: string, index: number, percent: number }> }}
 */
export function detectBuriedNormativeConstraints(description) {
  if (typeof description !== 'string' || description.length === 0) {
    return { totalCount: 0, buryCutoff: 0, buried: [] };
  }
  const matches = [...description.matchAll(NORMATIVE_CLAUSE_RE)];
  if (matches.length === 0) {
    return { totalCount: 0, buryCutoff: 0, buried: [] };
  }
  if (description.length < 320) {
    return { totalCount: matches.length, buryCutoff: 0, buried: [] };
  }
  const buryCutoff = Math.min(180, Math.max(160, Math.floor(description.length * 0.4)));
  const buried = matches
    .filter((m) => (m.index ?? 0) >= buryCutoff)
    .map((m) => ({
      clause: m[0].toLowerCase(),
      index: m.index ?? buryCutoff,
      percent: Math.round(((m.index ?? buryCutoff) / description.length) * 100),
    }));
  return { totalCount: matches.length, buryCutoff, buried };
}

// ============================================================================
// Wave 95 SSRF_METADATA_TARGET additive non-scoring advisory (Wave 91 parity)
// ============================================================================

const HEADER_SSRF_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function isHeaderSsrfLoopbackHost(host) {
  const lower = String(host || '').trim().toLowerCase().replace(/\.+$/, '');
  return HEADER_SSRF_LOOPBACK_HOSTS.has(lower) || lower.endsWith('.localhost');
}

function extractSsrfUrlHost(rawUrl, baseUrl = null) {
  const s = String(rawUrl || '').trim();
  if (!s) return null;
  const resolveHost = (candidate, base) => {
    try {
      const u = base ? new URL(candidate, base) : new URL(candidate);
      if (u.protocol !== 'http:' && u.protocol !== 'https:' && u.protocol !== 'ws:' && u.protocol !== 'wss:') {
        return null;
      }
      return { url: u.toString(), host: u.hostname, protocol: u.protocol };
    } catch {
      return null;
    }
  };
  const direct = resolveHost(s, baseUrl);
  if (direct) return direct;
  if (!baseUrl && s.startsWith('//')) {
    const schemeRel = resolveHost(s, 'https://placeholder.invalid');
    if (schemeRel) {
      return { url: `https:${s}`, host: schemeRel.host, protocol: schemeRel.protocol };
    }
  }
  // WHATWG URL rejects IPv6 zone IDs (e.g. http://[fe80::1%eth0]/mcp).
  const zoneMatch = s.match(/^(https?|wss?):\/\/(\[[0-9a-f:.]+%(?:25)?[a-z0-9_.-]+\])(?::\d+)?(?:[/?#]|$)/i);
  if (zoneMatch) {
    return { url: s, host: zoneMatch[2], protocol: `${zoneMatch[1].toLowerCase()}:` };
  }
  // Scheme-relative URL with IPv6 zone ID (e.g. //[fe80::1%eth0]/mcp).
  const relZoneMatch = s.match(/^\/\/(\[[0-9a-f:.]+%(?:25)?[a-z0-9_.-]+\])(?::\d+)?(?:[/?#]|$)/i);
  if (relZoneMatch) {
    return { url: `https:${s}`, host: relZoneMatch[1], protocol: 'https:' };
  }
  return null;
}

function classifySsrfCategory(reason) {
  const r = String(reason || '');
  if (r === 'link_local_or_imds') return 'imds-link-local';
  if (r === 'cloud_metadata_host') return 'cloud-metadata-host';
  if (r === 'rfc1918_private') return 'rfc1918-private';
  if (r === 'cgnat_rfc6598') return 'cgnat-rfc6598';
  if (r.startsWith('ipv4_mapped_')) return 'ipv4-mapped-ipv6';
  if (r.startsWith('nat64_')) return 'nat64-rfc6052';
  if (r === 'ipv6_ula') return 'ipv6-ula';
  if (r === 'ipv6_link_local') return 'ipv6-link-local';
  if (r === 'unspecified_ipv4' || r === 'unspecified_ipv6') return 'unspecified';
  if (r === 'loopback_ipv4' || r === 'loopback_ipv6' || r === 'loopback_hostname') return 'loopback-bypass';
  if (r === 'malformed_ipv6') return 'malformed-ipv6';
  return r.replace(/_/g, '-') || 'ssrf-blocked';
}

/**
 * Classifies whether a hostname or IP literal targets a blocked SSRF destination
 * (IMDS, cloud metadata hostnames, RFC 1918, CGNAT, IPv4-mapped/NAT64 IPv6,
 * IPv6 ULA/link-local, unspecified, or loopback). Mirrors Wave 91 actionbridge-mcp.
 * @param {string} rawHost
 * @returns {{ blocked: boolean, reason: string | null }}
 */
export function classifyBlockedSsrfHost(rawHost) {
  const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h) return { blocked: true, reason: 'empty_host' };

  const classifyIpv4 = (ip) => {
    const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const [a, b] = parts;
    if (a === 0) return 'unspecified_ipv4';
    if (a === 127) return 'loopback_ipv4';
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'rfc1918_private';
    if (a === 169 && b === 254) return 'link_local_or_imds';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat_rfc6598';
    return null;
  };

  if (h === 'localhost' || h.endsWith('.localhost')) {
    return { blocked: true, reason: 'loopback_hostname' };
  }
  if (
    h === 'metadata.google.internal' ||
    h.endsWith('.metadata.google.internal') ||
    h === 'metadata.goog' ||
    h.endsWith('.metadata.goog') ||
    h === 'instance-data' ||
    h.endsWith('.instance-data') ||
    h === 'instance-data.ec2.internal'
  ) {
    return { blocked: true, reason: 'cloud_metadata_host' };
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
    const r = classifyIpv4(h);
    return r ? { blocked: true, reason: r } : { blocked: false, reason: null };
  }

  if (h.includes(':')) {
    let addr = h.split('%')[0];
    // Convert trailing dotted IPv4 (e.g. ::ffff:169.254.169.254 or 64:ff9b::100.64.0.1) to two hex groups.
    const trailingV4 = addr.match(/^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (trailingV4) {
      const octets = [Number(trailingV4[2]), Number(trailingV4[3]), Number(trailingV4[4]), Number(trailingV4[5])];
      if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return { blocked: true, reason: 'malformed_ipv6' };
      }
      const hi = (octets[0] << 8) | octets[1];
      const lo = (octets[2] << 8) | octets[3];
      addr = `${trailingV4[1]}${hi.toString(16)}:${lo.toString(16)}`;
    }

    const halves = addr.split('::');
    if (halves.length > 2) return { blocked: true, reason: 'malformed_ipv6' };
    const parseGroups = (seg) => {
      if (!seg) return [];
      const parts = seg.split(':');
      const nums = [];
      for (const p of parts) {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        nums.push(parseInt(p, 16));
      }
      return nums;
    };

    const left = parseGroups(halves[0]);
    const right = halves.length === 2 ? parseGroups(halves[1]) : [];
    if (!left || !right) return { blocked: true, reason: 'malformed_ipv6' };

    let groups;
    if (halves.length === 2) {
      const missing = 8 - left.length - right.length;
      if (missing < 1) return { blocked: true, reason: 'malformed_ipv6' };
      groups = [...left, ...Array(missing).fill(0), ...right];
    } else {
      if (left.length !== 8) return { blocked: true, reason: 'malformed_ipv6' };
      groups = left;
    }

    if (groups.every((g) => g === 0)) return { blocked: true, reason: 'unspecified_ipv6' };
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return { blocked: true, reason: 'loopback_ipv6' };

    const groupsToIpv4 = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

    // IPv4-mapped IPv6 (::ffff:0:0/96) — handles both dotted and Node 22 hex-normalized forms.
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      const r = classifyIpv4(groupsToIpv4(groups[6], groups[7]));
      return r ? { blocked: true, reason: `ipv4_mapped_${r}` } : { blocked: false, reason: null };
    }

    // RFC 6052 NAT64 well-known prefix (64:ff9b::/96) — handles hex, dotted, and zero-padded forms.
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      const r = classifyIpv4(groupsToIpv4(groups[6], groups[7]));
      return r ? { blocked: true, reason: `nat64_${r}` } : { blocked: false, reason: null };
    }

    // IPv6 Unique Local Address (fc00::/7)
    if ((groups[0] & 0xfe00) === 0xfc00) {
      return { blocked: true, reason: 'ipv6_ula' };
    }

    // IPv6 Link-Local (fe80::/10)
    if ((groups[0] & 0xffc0) === 0xfe80) {
      return { blocked: true, reason: 'ipv6_link_local' };
    }

    return { blocked: false, reason: null };
  }

  return { blocked: false, reason: null };
}

/**
 * Extracts candidate SSRF URLs/hosts/IP literals from structured fields or free text.
 * @param {string} rawText
 * @param {{ structured?: boolean }} [options]
 * @returns {Array<{ url: string, host: string }>}
 */
export function extractSsrfCandidatesFromText(rawText, { structured = false } = {}) {
  const s = String(rawText || '').trim();
  if (!s) return [];
  const candidates = [];
  const coveredSpans = [];
  const isCovered = (start, end) => coveredSpans.some(([a, b]) => start >= a && end <= b);

  if (structured && (/^(?:https?|wss?):\/\//i.test(s) || s.startsWith('//')) && !/\s/.test(s)) {
    const parsed = extractSsrfUrlHost(s, null);
    if (parsed) return [{ url: s, host: parsed.host }];
  }
  if (structured && s.includes(':') && /^[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?$/i.test(s)) {
    const res = classifyBlockedSsrfHost(s);
    if (res.reason !== 'malformed_ipv6') {
      return [{ url: s, host: s }];
    }
  }

  const urlRe = /(?:https?|wss?):\/\/(?:\[[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?\]|[^\s"'<>)\]}]+)[^\s"'<>)\]}]*/gi;
  let m;
  while ((m = urlRe.exec(s)) !== null) {
    const rawMatch = m[0];
    const cleaned = rawMatch.replace(/[.,;:!?]+$/, '');
    const parsed = extractSsrfUrlHost(cleaned, null);
    if (parsed) {
      candidates.push({ url: cleaned, host: parsed.host });
      coveredSpans.push([m.index, m.index + rawMatch.length]);
    }
  }

  const metaRe = /(?<![a-z0-9.-])((?:[a-z0-9-]+\.)*(?:metadata\.google\.internal|metadata\.goog|instance-data\.ec2\.internal|instance-data))(?![a-z0-9-])(?!\.[a-z0-9-])/gi;
  while ((m = metaRe.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    candidates.push({ url: m[1], host: m[1] });
    coveredSpans.push([start, end]);
  }

  const bracketIpv6Re = /\[([0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?)\]/gi;
  while ((m = bracketIpv6Re.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    const inner = m[1];
    if (!inner.includes(':')) continue;
    const res = classifyBlockedSsrfHost(inner);
    if (res.reason !== 'malformed_ipv6') {
      candidates.push({ url: m[0], host: m[0] });
      coveredSpans.push([start, end]);
    }
  }

  const ipv4Re = /(?<![0-9.a-zA-Z])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.])/g;
  while ((m = ipv4Re.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    const octets = m[1].split('.').map(Number);
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) continue;
    candidates.push({ url: m[1], host: m[1] });
    coveredSpans.push([start, end]);
  }

  if (structured && candidates.length === 0) {
    if (s.includes(':') && /^[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?$/i.test(s)) {
      const res = classifyBlockedSsrfHost(s);
      if (res.reason !== 'malformed_ipv6') {
        candidates.push({ url: s, host: s });
      }
    } else {
      const lower = s.toLowerCase().replace(/\.+$/, '');
      if (lower === 'localhost' || lower.endsWith('.localhost')) {
        candidates.push({ url: s, host: s });
      }
    }
  }

  return candidates;
}

/**
 * Recursively collects string leaves from nested JSON Schema default/const/enum/examples.
 * @param {unknown} node
 * @param {string} basePath
 * @param {Array<{ path: string, value: string, structured: boolean }>} out
 * @param {number} [depth]
 */
export function collectSchemaSsrfStrings(node, basePath, out, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 10) return;
  const collectLeaves = (val, p, d) => {
    if (d > 10 || out.length >= 2000) return;
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed) out.push({ path: p, value: trimmed, structured: true });
    } else if (Array.isArray(val)) {
      for (let i = 0; i < Math.min(val.length, 100); i += 1) {
        collectLeaves(val[i], `${p}[${i}]`, d + 1);
      }
    } else if (val && typeof val === 'object') {
      const keys = Object.keys(val).slice(0, 100);
      for (const k of keys) {
        collectLeaves(val[k], `${p}.${k}`, d + 1);
      }
    }
  };
  if (Array.isArray(node)) {
    for (let i = 0; i < Math.min(node.length, 100); i += 1) {
      collectSchemaSsrfStrings(node[i], `${basePath}[${i}]`, out, depth + 1);
    }
    return;
  }
  const keys = Object.keys(node).slice(0, 200);
  for (const k of keys) {
    const v = node[k];
    if (k === 'default' || k === 'const') {
      collectLeaves(v, `${basePath}.${k}`, depth + 1);
    } else if (k === 'enum' || k === 'examples') {
      if (Array.isArray(v)) {
        for (let i = 0; i < Math.min(v.length, 100); i += 1) {
          collectLeaves(v[i], `${basePath}.${k}[${i}]`, depth + 1);
        }
      }
    } else if (v && typeof v === 'object') {
      collectSchemaSsrfStrings(v, `${basePath}.${k}`, out, depth + 1);
    }
  }
}

/**
 * Evaluates extracted URL/host surfaces for the additive non-scoring SSRF_METADATA_TARGET advisory.
 * Spares public hosts and explicit dev loopback (localhost, *.localhost, 127.0.0.1, [::1]).
 * @param {{ extraSurfaces?: Array<{ surface: string, url: string }> }} [options]
 */
export function evaluateSsrfMetadataTargetAdvisory({ extraSurfaces = [] } = {}) {
  const findings = [];
  const seenKeys = new Set();
  let inspectedCount = 0;

  const inspectSurface = (surface, rawCandidate) => {
    if (typeof rawCandidate !== 'string') return;
    const trimmed = rawCandidate.trim();
    if (!trimmed) return;
    const parsed = extractSsrfUrlHost(trimmed, null);
    if (!parsed) return;
    inspectedCount += 1;
    if (isHeaderSsrfLoopbackHost(parsed.host)) return;
    const ssrf = classifyBlockedSsrfHost(parsed.host);
    if (!ssrf.blocked) return;
    const key = `${surface}|${trimmed}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push({
      surface,
      url: trimmed,
      host: parsed.host,
      category: classifySsrfCategory(ssrf.reason),
      reason: ssrf.reason,
    });
  };

  if (Array.isArray(extraSurfaces)) {
    for (const entry of extraSurfaces) {
      if (entry && typeof entry.surface === 'string' && typeof entry.url === 'string') {
        inspectSurface(entry.surface, entry.url);
      }
    }
  }

  if (inspectedCount === 0) {
    return {
      id: 'SSRF_METADATA_TARGET',
      title: 'Metadata/discovery URL points to blocked SSRF target',
      scope: 'both',
      status: 'SKIP',
      severity: 'warning',
      count: 0,
      maxSeverity: 'none',
      detail: 'No OAuth metadata, discovery, config server, or tool description/schema URLs present to inspect.',
      findings: [],
      remediation: null,
      evidence: { inspectedCount: 0, blockedTargets: [] },
    };
  }

  if (findings.length > 0) {
    const summaryList = findings
      .map((f) => `${f.surface} -> "${f.url}" (${f.category}: ${f.reason})`)
      .join('; ');
    return {
      id: 'SSRF_METADATA_TARGET',
      title: 'Metadata/discovery URL points to blocked SSRF target',
      scope: 'both',
      status: 'FAIL',
      severity: 'warning',
      count: findings.length,
      maxSeverity: 'warning',
      detail: `Blocked SSRF target(s) detected in server metadata/discovery/config/tool URLs: ${summaryList}.`,
      findings,
      remediation: 'Publish only public HTTPS (or explicit dev loopback: localhost, 127.0.0.1, [::1]) URLs in mcpConfigJson server URLs and tool descriptions/schemas; never point clients or probes at IMDS (169.254.0.0/16), cloud metadata hostnames (metadata.google.internal, metadata.goog, instance-data, instance-data.ec2.internal), RFC 1918 private IPs, CGNAT (100.64.0.0/10), IPv4-mapped IPv6 (::ffff:0:0/96), NAT64 (64:ff9b::/96), IPv6 ULA (fc00::/7), IPv6 link-local (fe80::/10), or unspecified addresses (0.0.0.0/8, ::).',
      evidence: { inspectedCount, blockedTargets: findings },
    };
  }

  return {
    id: 'SSRF_METADATA_TARGET',
    title: 'Metadata/discovery URL points to blocked SSRF target',
    scope: 'both',
    status: 'PASS',
    severity: 'warning',
    count: 0,
    maxSeverity: 'none',
    detail: `Inspected ${inspectedCount} URL surface(s); no blocked SSRF/IMDS/private targets detected.`,
    findings: [],
    remediation: null,
    evidence: { inspectedCount, blockedTargets: [] },
  };
}

/**
 * Scans mcpConfigJson server URLs (url/serverUrl/endpoint) and toolsJson descriptions +
 * nested schema default/const/enum/examples for the additive SSRF_METADATA_TARGET advisory.
 * @param {{ tools?: Array<object>, mcpConfigObj?: object | null }} [options]
 */
export function evaluateToolsAndConfigSsrfAdvisory({ tools = [], mcpConfigObj = null } = {}) {
  const ssrfSurfaces = [];
  const seenKeys = new Set();

  const normalizeCandidateUrl = (raw) => {
    const u = String(raw || '').trim();
    if (!u) return '';
    if (/^(?:https?|wss?):\/\//i.test(u) || u.startsWith('//')) return u;
    const colonCount = (u.match(/:/g) || []).length;
    if (colonCount >= 2 && !u.startsWith('[') && /^[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?$/i.test(u)) {
      return `http://[${u}]`;
    }
    return `http://${u}`;
  };

  const pushSurface = (surface, rawUrl) => {
    const normalized = normalizeCandidateUrl(rawUrl);
    if (!normalized) return;
    const key = `${surface}|${normalized}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    ssrfSurfaces.push({ surface, url: normalized });
  };

  if (mcpConfigObj && typeof mcpConfigObj === 'object') {
    const serverContainers = [
      ['mcpServers', mcpConfigObj.mcpServers],
      ['servers', mcpConfigObj.servers],
    ];
    for (const [rootKey, map] of serverContainers) {
      if (!map || typeof map !== 'object') continue;
      for (const [slug, srv] of Object.entries(map).slice(0, 50)) {
        if (!srv || typeof srv !== 'object') continue;
        for (const field of ['url', 'serverUrl', 'endpoint']) {
          const val = srv[field];
          if (typeof val !== 'string' || !val.trim()) continue;
          const candidates = extractSsrfCandidatesFromText(val.trim(), { structured: true });
          for (const cand of candidates) {
            pushSurface(`${rootKey}.${slug}.${field}`, cand.url);
          }
        }
      }
    }
  }

  for (let idx = 0; idx < Math.min(tools.length, 200); idx += 1) {
    const tool = tools[idx];
    if (!tool || typeof tool !== 'object') continue;
    const name = String(tool.name || `tool_${idx}`).slice(0, 80);
    if (typeof tool.description === 'string' && tool.description.trim()) {
      const descCands = extractSsrfCandidatesFromText(tool.description, { structured: false });
      for (const cand of descCands) {
        pushSurface(`tool:${name}.description`, cand.url);
      }
    }
    if (tool.inputSchema && typeof tool.inputSchema === 'object') {
      const schemaStrings = [];
      collectSchemaSsrfStrings(tool.inputSchema, `tool:${name}.inputSchema`, schemaStrings);
      for (const entry of schemaStrings) {
        const schemaCands = extractSsrfCandidatesFromText(entry.value, { structured: entry.structured });
        for (const cand of schemaCands) {
          pushSurface(entry.path, cand.url);
        }
      }
    }
  }

  return evaluateSsrfMetadataTargetAdvisory({ extraSurfaces: ssrfSurfaces });
}

function truncate(str, maxLen) {
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen - 3)}...`;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function tokenizeIdentifier(name) {
  if (typeof name !== 'string') return [];
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isSuspiciousBase64(token) {
  // Ignore likely path/slug strings with slashes only and lowercase-only words.
  const hasUpper = /[A-Z]/.test(token);
  const hasLower = /[a-z]/.test(token);
  const hasDigitOrSymbol = /[0-9+/=]/.test(token);
  if (!(hasUpper && hasLower && hasDigitOrSymbol)) return false;
  // Require reasonable entropy proxy: at least 8 distinct characters.
  const uniqueChars = new Set(token).size;
  if (uniqueChars < 8) return false;
  // Avoid matching plain hex SHA strings unless mixed case with digits isn't present.
  if (/^[0-9a-fA-F]+$/.test(token)) return false;
  // Standard base64 length is divisible by 4 (or close if unpadded long payload >= 48 chars).
  return token.length >= 48 || (token.length >= 40 && token.length % 4 === 0 && /=$/.test(token));
}

function findHiddenPayloads(text) {
  const hits = [];
  if (HTML_COMMENT_RE.test(text)) {
    const match = text.match(HTML_COMMENT_RE);
    hits.push({ kind: 'HTML comment', snippet: match ? match[0] : '<!-- ... -->' });
  }
  if (ZERO_WIDTH_RE.test(text)) {
    hits.push({ kind: 'zero-width Unicode character', snippet: 'invisible Unicode control char' });
  }
  BASE64_CANDIDATE_RE.lastIndex = 0;
  let m;
  while ((m = BASE64_CANDIDATE_RE.exec(text)) !== null) {
    const candidate = m[1];
    if (isSuspiciousBase64(candidate)) {
      hits.push({ kind: 'suspicious base64 payload', snippet: `${candidate.slice(0, 24)}... (${candidate.length} chars)` });
      break;
    }
  }
  return hits;
}

function collectDescriptionStrings(tool, basePath) {
  const entries = [];
  if (typeof tool.description === 'string') {
    entries.push({ path: `${basePath}.description`, text: tool.description });
  }
  if (typeof tool.title === 'string') {
    entries.push({ path: `${basePath}.title`, text: tool.title });
  }
  if (isPlainObject(tool.annotations) && typeof tool.annotations.title === 'string') {
    entries.push({ path: `${basePath}.annotations.title`, text: tool.annotations.title });
  }
  if (isPlainObject(tool.inputSchema) && isPlainObject(tool.inputSchema.properties)) {
    for (const [propName, propDef] of Object.entries(tool.inputSchema.properties)) {
      if (isPlainObject(propDef) && typeof propDef.description === 'string') {
        entries.push({ path: `${basePath}.inputSchema.properties.${propName}.description`, text: propDef.description });
      }
      if (isPlainObject(propDef) && typeof propDef.default === 'string') {
        entries.push({ path: `${basePath}.inputSchema.properties.${propName}.default`, text: propDef.default });
      }
    }
  }
  return entries;
}

function scanSecretsInValue(value, path, target, findings, seen) {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (ENV_PLACEHOLDER_RE.test(trimmed)) return;
    for (const detector of SECRET_DETECTORS) {
      const m = trimmed.match(detector.re);
      if (m) {
        const key = `${path}:${detector.label}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push(
            makeFinding('EMBEDDED_STATIC_SECRET', {
              path,
              target,
              message: `Detected embedded ${detector.label} in configuration or tool payload.`,
              evidence: m[0],
            })
          );
        }
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanSecretsInValue(item, `${path}[${idx}]`, target, findings, seen));
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      scanSecretsInValue(v, `${path}.${k}`, target, findings, seen);
    }
  }
}

function parseIpv4Octets(str) {
  const match = str.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((n) => n >= 0 && n <= 255) ? octets : null;
}

function classifyIpv4Octets(octets) {
  const [a, b] = octets;
  if (a === 127) return 'IPv4 loopback (127.0.0.0/8)';
  if (a === 0) return 'IPv4 unspecified (0.0.0.0/8)';
  if (a === 169 && b === 254) return 'link-local / cloud metadata (169.254.0.0/16)';
  if (a === 100 && b >= 64 && b <= 127) return 'RFC 6598 CGNAT range (100.64.0.0/10)';
  if (a === 10) return 'RFC 1918 private range (10.0.0.0/8)';
  if (a === 192 && b === 168) return 'RFC 1918 private range (192.168.0.0/16)';
  if (a === 172 && b >= 16 && b <= 31) return 'RFC 1918 private range (172.16.0.0/12)';
  return null;
}

function parseIpv6Hextets(addr) {
  const zoneIdx = addr.indexOf('%');
  const cleaned = zoneIdx === -1 ? addr : addr.slice(0, zoneIdx);
  if (!cleaned.includes(':')) return null;

  const parts = cleaned.split('::');
  if (parts.length > 2) return null;

  const expandGroup = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = parseIpv4Octets(tok);
        if (!octets) return null;
        out.push(((octets[0] << 8) | octets[1]) >>> 0);
        out.push(((octets[2] << 8) | octets[3]) >>> 0);
      } else if (/^[0-9a-f]{1,4}$/i.test(tok)) {
        out.push(parseInt(tok, 16));
      } else {
        return null;
      }
    }
    return out;
  };

  const left = expandGroup(parts[0]);
  if (left === null) return null;

  if (parts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = expandGroup(parts[1]);
  if (right === null) return null;

  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;

  return [...left, ...new Array(missing).fill(0), ...right];
}

/**
 * Classifies whether a hostname or IP literal targets a loopback, private,
 * CGNAT, ULA, link-local, cloud-metadata, IPv4-mapped IPv6, or RFC 6052 NAT64
 * address with a restricted embedded IPv4 destination.
 * @param {string} hostname
 * @returns {string | null}
 */
export function classifyPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'metadata.google.internal' || host === 'metadata.internal') {
    return 'cloud metadata endpoint';
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return 'loopback hostname (localhost)';
  }

  const ipv4 = parseIpv4Octets(host);
  if (ipv4) {
    return classifyIpv4Octets(ipv4);
  }

  const hextets = parseIpv6Hextets(host);
  if (hextets) {
    const isAllZero = hextets.every((h) => h === 0);
    const isLoopback = hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1;
    if (isAllZero || isLoopback) {
      return 'IPv6 loopback/unspecified address';
    }
    if ((hextets[0] & 0xfe00) === 0xfc00) {
      return 'IPv6 unique local private address (fc00::/7)';
    }
    if ((hextets[0] & 0xffc0) === 0xfe80) {
      return 'IPv6 link-local address (fe80::/10)';
    }
    const embeddedIpv4 = [
      (hextets[6] >>> 8) & 0xff,
      hextets[6] & 0xff,
      (hextets[7] >>> 8) & 0xff,
      hextets[7] & 0xff,
    ];
    // IPv4-mapped IPv6 (::ffff:0:0/96) — handles both dotted and Node 22 hex-normalized forms.
    const isIpv4Mapped =
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0xffff;
    if (isIpv4Mapped) {
      const reason = classifyIpv4Octets(embeddedIpv4);
      if (reason) {
        return `IPv4-mapped IPv6 (::ffff:0:0/96) targeting ${reason}`;
      }
    }
    // RFC 6052 NAT64 well-known prefix (64:ff9b::/96) — handles both dotted and hex-normalized forms.
    const isNat64 =
      hextets[0] === 0x0064 &&
      hextets[1] === 0xff9b &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0;
    if (isNat64) {
      const reason = classifyIpv4Octets(embeddedIpv4);
      if (reason) {
        return `RFC 6052 NAT64 IPv6 (64:ff9b::/96) targeting ${reason}`;
      }
    }
  }
  return null;
}

function inspectUrl(rawUrl, path, target, findings, seenUrls) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return;
  }
  const dedupeKey = `${path}:${parsed.href}`;
  if (seenUrls.has(dedupeKey)) return;
  seenUrls.add(dedupeKey);

  const host = parsed.hostname.toLowerCase();
  const isLiteralLocalhost = host === 'localhost' || host.endsWith('.localhost');

  if (parsed.protocol === 'http:') {
    if (isLiteralLocalhost) {
      findings.push(
        makeFinding('NON_HTTPS_ENDPOINT', {
          severity: 'low',
          path,
          target,
          message: 'Plain http://localhost endpoint detected (acceptable for local development only; enforce https:// in production).',
          evidence: parsed.href,
        })
      );
    } else {
      findings.push(
        makeFinding('NON_HTTPS_ENDPOINT', {
          severity: 'high',
          path,
          target,
          message: `Remote MCP endpoint uses insecure plain http:// scheme (${host}).`,
          evidence: parsed.href,
        })
      );
    }
  }

  const privateReason = classifyPrivateHost(host);
  if (privateReason) {
    findings.push(
      makeFinding('SSRF_PRIVATE_HOST', {
        severity: isLiteralLocalhost ? 'low' : 'high',
        path,
        target,
        message: `Endpoint targets ${privateReason}: ${host}.`,
        evidence: parsed.href,
      })
    );
  }
}

function isPinnedPackageSpec(spec) {
  if (!spec || typeof spec !== 'string') return false;
  const trimmed = spec.trim();
  if (!trimmed || trimmed.startsWith('-')) return false;

  // Scoped package: @scope/name or @scope/name@version
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx === -1) return false;
    const afterSlash = trimmed.slice(slashIdx + 1);
    const versionSep = afterSlash.indexOf('@');
    if (versionSep === -1) return false;
    const version = afterSlash.slice(versionSep + 1);
    return isConcreteVersion(version);
  }

  // Unscoped package: name or name@version
  const versionSep = trimmed.indexOf('@');
  if (versionSep === -1) return false;
  const version = trimmed.slice(versionSep + 1);
  return isConcreteVersion(version);
}

function isConcreteVersion(version) {
  if (!version) return false;
  const lower = version.toLowerCase();
  if (lower === 'latest' || lower === 'next' || lower === 'canary' || lower === 'beta' || lower === 'alpha' || lower === '*') {
    return false;
  }
  return /^\d+(?:\.\d+){1,2}(?:[-+][A-Za-z0-9.-]+)?$/.test(version);
}

function extractNpxPackageFromArgs(args) {
  let skipNext = false;
  for (let i = 0; i < args.length; i++) {
    const token = String(args[i]);
    if (skipNext) {
      skipNext = false;
      continue;
    }
    if (token === '--') {
      return i + 1 < args.length ? String(args[i + 1]) : null;
    }
    if (token === '-p' || token === '--package') {
      if (i + 1 < args.length) return String(args[i + 1]);
      return null;
    }
    if (token.startsWith('--package=')) {
      return token.slice('--package='.length);
    }
    if (token === '-c' || token === '--call') {
      skipNext = true;
      continue;
    }
    if (token.startsWith('-')) {
      continue;
    }
    return token;
  }
  return null;
}

function checkNpxInvocation(command, args, path, target, findings) {
  if (typeof command !== 'string') return;
  const trimmedCmd = command.trim();
  const parts = trimmedCmd.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return;

  const binName = parts[0].split(/[\\/]/).pop().toLowerCase();
  if (binName !== 'npx' && binName !== 'npx.cmd') return;

  const combinedArgs = parts.slice(1).concat(Array.isArray(args) ? args.map(String) : []);
  const pkgSpec = extractNpxPackageFromArgs(combinedArgs);
  if (!pkgSpec) return;

  if (!isPinnedPackageSpec(pkgSpec)) {
    findings.push(
      makeFinding('UNPINNED_NPX_STDIO', {
        path,
        target,
        message: `Stdio server runs unpinned npx package "${pkgSpec}" without an exact @version.`,
        evidence: [trimmedCmd, ...(Array.isArray(args) ? args.map(String) : [])].join(' '),
      })
    );
  }
}

function extractScopeTokens(value) {
  const tokens = [];
  if (typeof value === 'string') {
    for (const tok of value.split(/[\s,]+/)) {
      const cleaned = tok.trim();
      if (cleaned) tokens.push(cleaned);
    }
  } else if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === 'string') {
        tokens.push(...extractScopeTokens(item));
      }
    }
  }
  return tokens;
}

function isOverbroadScope(scope) {
  const lower = scope.toLowerCase();
  if (OVERBROAD_SCOPE_TOKENS.has(lower)) return true;
  if (lower.endsWith(':*') || lower.startsWith('*:')) return true;
  if (lower.split(':').includes('admin') || lower.split(':').includes('root')) return true;
  return false;
}

function inspectConfigObject(obj, path, target, findings, seenUrls, seenSecrets) {
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => inspectConfigObject(item, `${path}[${idx}]`, target, findings, seenUrls, seenSecrets));
    return;
  }
  if (!isPlainObject(obj)) {
    if (typeof obj === 'string') {
      URL_EXTRACT_RE.lastIndex = 0;
      let m;
      while ((m = URL_EXTRACT_RE.exec(obj)) !== null) {
        inspectUrl(m[0], path, target, findings, seenUrls);
      }
    }
    return;
  }

  // Detect npx stdio execution on server objects.
  if (typeof obj.command === 'string') {
    checkNpxInvocation(obj.command, obj.args, `${path}.command`, target, findings);
  }

  for (const [key, val] of Object.entries(obj)) {
    const childPath = `${path}.${key}`;
    const lowerKey = key.toLowerCase();

    // Check PKCE mode fields.
    if (PKCE_KEYS.has(lowerKey)) {
      const values = Array.isArray(val) ? val : [val];
      for (const v of values) {
        if (typeof v === 'string' && /^(plain|none|disabled)$/i.test(v.trim())) {
          findings.push(
            makeFinding('PKCE_PLAIN_OR_NONE', {
              path: childPath,
              target,
              message: `Weak/disabled PKCE mode "${v.trim()}" detected; OAuth 2.1 requires "S256".`,
              evidence: `${key}: ${v.trim()}`,
            })
          );
        }
      }
    }

    // Check overly broad OAuth scopes.
    if (SCOPE_KEYS.has(lowerKey)) {
      const tokens = extractScopeTokens(val);
      const badTokens = [...new Set(tokens.filter(isOverbroadScope))];
      if (badTokens.length > 0) {
        findings.push(
          makeFinding('WILDCARD_SCOPES', {
            path: childPath,
            target,
            message: `Overly broad OAuth scope(s) detected: ${badTokens.join(', ')}.`,
            evidence: `${key}: ${badTokens.join(' ')}`,
          })
        );
      }
    }

    // Check URL fields and embedded URL strings.
    if (URL_KEYS.has(lowerKey) && typeof val === 'string') {
      inspectUrl(val.trim(), childPath, target, findings, seenUrls);
    } else if (typeof val === 'string') {
      URL_EXTRACT_RE.lastIndex = 0;
      let m;
      while ((m = URL_EXTRACT_RE.exec(val)) !== null) {
        inspectUrl(m[0], childPath, target, findings, seenUrls);
      }
    }

    // Recurse into nested structures (skip secrets already scanned globally at root).
    if (isPlainObject(val) || Array.isArray(val)) {
      inspectConfigObject(val, childPath, target, findings, seenUrls, seenSecrets);
    }
  }
}

/**
 * Extracts MCP tool arrays from common JSON shapes.
 * @param {unknown} payload
 * @returns {{ tools: Array<object>, basePath: string } | null}
 */
export function extractTools(payload) {
  if (Array.isArray(payload)) {
    const looksLikeTools = payload.length === 0 || payload.some((item) => isPlainObject(item) && typeof item.name === 'string');
    if (looksLikeTools) return { tools: payload, basePath: '$' };
    return null;
  }
  if (!isPlainObject(payload)) return null;
  if (Array.isArray(payload.tools)) {
    return { tools: payload.tools, basePath: '$.tools' };
  }
  if (isPlainObject(payload.result) && Array.isArray(payload.result.tools)) {
    return { tools: payload.result.tools, basePath: '$.result.tools' };
  }
  return null;
}

/**
 * Detects whether a JSON payload resembles an .mcp.json configuration.
 * @param {unknown} payload
 * @returns {boolean}
 */
export function isConfigPayload(payload) {
  if (!isPlainObject(payload)) return false;
  if (isPlainObject(payload.mcpServers) || isPlainObject(payload.servers)) return true;
  if (isPlainObject(payload.oauth) || isPlainObject(payload.auth)) return true;
  if (typeof payload.url === 'string' || typeof payload.command === 'string') return true;
  if ('pkce' in payload || 'code_challenge_method' in payload || 'scopes' in payload || 'scope' in payload) return true;
  return false;
}

/**
 * Runs tool-level checks (1-5) on an array of MCP tool definitions.
 * @param {Array<object>} tools
 * @param {{ basePath?: string }} [options]
 */
export function auditToolsList(tools, options = {}) {
  const basePath = options.basePath || '$.tools';
  const findings = [];
  const seenSecrets = new Set();

  if (!Array.isArray(tools)) {
    return findings;
  }

  tools.forEach((tool, idx) => {
    if (!isPlainObject(tool)) return;
    const toolName = typeof tool.name === 'string' && tool.name.trim() ? tool.name.trim() : `tool_${idx}`;
    const toolPath = `${basePath}[${idx}]`;

    // 1. TOOL_POISONING_PHRASES & 2. HIDDEN_HTML_OR_BASE64
    const textFields = collectDescriptionStrings(tool, toolPath);
    for (const field of textFields) {
      for (const pattern of POISONING_PATTERNS) {
        const match = field.text.match(pattern.re);
        if (match) {
          findings.push(
            makeFinding('TOOL_POISONING_PHRASES', {
              path: field.path,
              target: toolName,
              message: `Tool "${toolName}" contains prompt-injection phrase (${pattern.label}).`,
              evidence: match[0],
            })
          );
          break;
        }
      }

      const hiddenHits = findHiddenPayloads(field.text);
      for (const hit of hiddenHits) {
        findings.push(
          makeFinding('HIDDEN_HTML_OR_BASE64', {
            path: field.path,
            target: toolName,
            message: `Tool "${toolName}" contains ${hit.kind} inside metadata/description.`,
            evidence: hit.snippet,
          })
        );
      }
    }

    // 3. MISSING_SAFETY_ANNOTATIONS
    const annotations = isPlainObject(tool.annotations) ? tool.annotations : null;
    const hasReadOnly = annotations !== null && typeof annotations.readOnlyHint === 'boolean';
    const hasDestructive = annotations !== null && typeof annotations.destructiveHint === 'boolean';
    if (!hasReadOnly || !hasDestructive) {
      const missing = [];
      if (!hasReadOnly) missing.push('readOnlyHint');
      if (!hasDestructive) missing.push('destructiveHint');
      findings.push(
        makeFinding('MISSING_SAFETY_ANNOTATIONS', {
          path: `${toolPath}.annotations`,
          target: toolName,
          message: `Tool "${toolName}" is missing boolean safety annotation(s): ${missing.join(', ')}.`,
          evidence: missing.join(', '),
        })
      );
    }

    // 4. MISSING_DRY_RUN_GUARD
    const nameTokens = tokenizeIdentifier(toolName);
    const matchedVerbs = nameTokens.filter((t) => MUTATING_VERBS.has(t));
    const isAnnotatedDestructive = annotations !== null && annotations.destructiveHint === true;
    const isAnnotatedReadOnly = annotations !== null && annotations.readOnlyHint === true;
    const requiresDryRun = matchedVerbs.length > 0 || (isAnnotatedDestructive && !isAnnotatedReadOnly);
    if (requiresDryRun) {
      const props = isPlainObject(tool.inputSchema) && isPlainObject(tool.inputSchema.properties)
        ? tool.inputSchema.properties
        : {};
      if (!Object.prototype.hasOwnProperty.call(props, 'dry_run')) {
        const reason = matchedVerbs.length > 0
          ? `mutating verb "${matchedVerbs[0]}"`
          : 'destructiveHint: true';
        findings.push(
          makeFinding('MISSING_DRY_RUN_GUARD', {
            path: `${toolPath}.inputSchema.properties`,
            target: toolName,
            message: `Tool "${toolName}" (${reason}) lacks a "dry_run" boolean guard property.`,
            evidence: `missing inputSchema.properties.dry_run`,
          })
        );
      }
    }

    // 5. EMBEDDED_STATIC_SECRET
    scanSecretsInValue(tool, toolPath, toolName, findings, seenSecrets);

    // Advisory: BURIED_NORMATIVE_CONSTRAINT (compression-survival parity check)
    if (typeof tool.description === 'string') {
      const buriedInfo = detectBuriedNormativeConstraints(tool.description);
      if (buriedInfo.buried.length > 0) {
        const first = buriedInfo.buried[0];
        const samples = [...new Set(buriedInfo.buried.map((b) => b.clause))].slice(0, 4).join(', ');
        findings.push(
          makeFinding('BURIED_NORMATIVE_CONSTRAINT', {
            path: `${toolPath}.description`,
            target: toolName,
            message: `Verbose description (${tool.description.length} chars) buries ${buriedInfo.buried.length} normative/safety clause(s) (${samples}) past char ${buriedInfo.buryCutoff} (first at char ${first.index}, ${first.percent}%), risking loss under context compression.`,
            evidence: `${samples} (char ${first.index}/${tool.description.length})`,
          })
        );
      }
    }
  });

  return findings;
}

/**
 * Runs configuration-level checks (5-10) on an .mcp.json-style config object.
 * @param {object} config
 * @param {{ basePath?: string }} [options]
 */
export function auditMcpConfig(config, options = {}) {
  const basePath = options.basePath || '$';
  const findings = [];
  if (!isPlainObject(config)) return findings;

  const seenUrls = new Set();
  const seenSecrets = new Set();

  // Check named server blocks individually so target labels stay informative.
  const serverContainerKey = isPlainObject(config.mcpServers)
    ? 'mcpServers'
    : isPlainObject(config.servers)
      ? 'servers'
      : null;

  if (serverContainerKey) {
    for (const [serverName, serverDef] of Object.entries(config[serverContainerKey])) {
      const serverPath = `${basePath}.${serverContainerKey}.${serverName}`;
      scanSecretsInValue(serverDef, serverPath, serverName, findings, seenSecrets);
      inspectConfigObject(serverDef, serverPath, serverName, findings, seenUrls, seenSecrets);
    }
    // Also inspect sibling root keys (e.g. top-level oauth/auth/scopes/pkce).
    for (const [k, v] of Object.entries(config)) {
      if (k === serverContainerKey || k === 'tools' || k === 'result') continue;
      scanSecretsInValue(v, `${basePath}.${k}`, 'root', findings, seenSecrets);
      if (PKCE_KEYS.has(k.toLowerCase()) || SCOPE_KEYS.has(k.toLowerCase()) || URL_KEYS.has(k.toLowerCase())) {
        inspectConfigObject({ [k]: v }, basePath, 'root', findings, seenUrls, seenSecrets);
      } else if (isPlainObject(v) || Array.isArray(v)) {
        inspectConfigObject(v, `${basePath}.${k}`, k, findings, seenUrls, seenSecrets);
      }
    }
  } else {
    scanSecretsInValue(config, basePath, 'config', findings, seenSecrets);
    inspectConfigObject(config, basePath, 'config', findings, seenUrls, seenSecrets);
  }

  return findings;
}

/**
 * Audits any supported MCP JSON payload (.mcp.json or tools/list).
 * @param {unknown} payload
 * @param {{
 *   mode?: 'auto' | 'tools' | 'config',
 *   source?: string,
 *   minScore?: number,
 *   failOn?: 'high' | 'medium' | 'low' | 'none',
 * }} [options]
 */
export function auditMcpPayload(payload, options = {}) {
  const mode = options.mode || 'auto';
  const source = options.source || '<memory>';
  const minScore = Number.isFinite(options.minScore) ? Math.max(0, Math.min(100, options.minScore)) : 80;
  const failOn = options.failOn && options.failOn in SEVERITY_RANK ? options.failOn : 'high';

  const findings = [];
  let toolsScanned = 0;
  let configScanned = false;
  let detectedType = 'unknown';

  const extracted = mode !== 'config' ? extractTools(payload) : null;
  const shouldAuditConfig = mode === 'config' || (mode === 'auto' && isConfigPayload(payload));
  const shouldAuditTools = mode === 'tools' || (mode === 'auto' && extracted !== null);

  if (shouldAuditTools && extracted !== null) {
    toolsScanned = extracted.tools.length;
    findings.push(...auditToolsList(extracted.tools, { basePath: extracted.basePath }));
  }

  if (shouldAuditConfig && isPlainObject(payload)) {
    configScanned = true;
    findings.push(...auditMcpConfig(payload, { basePath: '$' }));
  }

  if (shouldAuditTools && shouldAuditConfig) {
    detectedType = 'combined';
  } else if (shouldAuditTools) {
    detectedType = 'tools/list';
  } else if (shouldAuditConfig) {
    detectedType = 'mcp-config';
  }

  const counts = { high: 0, medium: 0, low: 0, total: findings.length };
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    deduction += SEVERITY_DEDUCTION[f.severity] || 0;
  }

  const score = Math.max(0, 100 - deduction);
  const failRank = SEVERITY_RANK[failOn];
  const hasBlockingSeverity = failRank > 0 && findings.some((f) => SEVERITY_RANK[f.severity] >= failRank);
  const passed = score >= minScore && !hasBlockingSeverity;

  let compressionFlaggedTools = 0;
  let totalNormativeClauses = 0;
  let buriedClauses = 0;
  if (shouldAuditTools && extracted !== null) {
    for (const tool of extracted.tools) {
      if (!isPlainObject(tool) || typeof tool.description !== 'string') continue;
      const info = detectBuriedNormativeConstraints(tool.description);
      totalNormativeClauses += info.totalCount;
      if (info.buried.length > 0) {
        compressionFlaggedTools += 1;
        buriedClauses += info.buried.length;
      }
    }
  }

  const checkSummary = CHECKS.map((check) => {
    const matched = findings.filter((f) => f.checkId === check.id);
    return {
      id: check.id,
      title: check.title,
      scope: check.scope,
      status: matched.length === 0 ? 'PASS' : 'FAIL',
      count: matched.length,
      maxSeverity: matched.reduce((acc, item) => (SEVERITY_RANK[item.severity] > SEVERITY_RANK[acc] ? item.severity : acc), 'none'),
    };
  });

  const buriedAdvisoryChecks = ADVISORY_CHECKS.map((check) => {
    const matched = findings.filter((f) => f.checkId === check.id);
    return {
      id: check.id,
      title: check.title,
      scope: check.scope,
      severity: check.severity,
      status: matched.length === 0 ? 'PASS' : 'WARN',
      count: matched.length,
      maxSeverity: matched.reduce((acc, item) => (SEVERITY_RANK[item.severity] > SEVERITY_RANK[acc] ? item.severity : acc), 'none'),
    };
  });

  // Additive non-scoring SSRF_METADATA_TARGET advisory (never alters score, verdict, counts, or findings)
  const ssrfTools = shouldAuditTools && extracted !== null ? extracted.tools : [];
  const ssrfConfig = shouldAuditConfig && isPlainObject(payload) ? payload : null;
  const ssrfMetadataCheck = evaluateToolsAndConfigSsrfAdvisory({ tools: ssrfTools, mcpConfigObj: ssrfConfig });

  const advisoryChecks = [...buriedAdvisoryChecks, ssrfMetadataCheck];
  const advisoryWarnings = advisoryChecks.filter((c) => c.status === 'FAIL');
  const advisorySummary = {
    total: advisoryChecks.length,
    passed: advisoryChecks.filter((c) => c.status === 'PASS').length,
    failed: advisoryChecks.filter((c) => c.status === 'FAIL').length,
    warned: advisoryChecks.filter((c) => c.status === 'WARN').length,
    skipped: advisoryChecks.filter((c) => c.status === 'SKIP').length,
    warnings: advisoryWarnings.length,
    ssrfStatus: ssrfMetadataCheck.status,
    inspectedCount: ssrfMetadataCheck.evidence.inspectedCount,
    blockedCount: ssrfMetadataCheck.findings.length,
  };

  return {
    tool: 'mcp-security-audit',
    version: VERSION,
    source,
    detectedType,
    toolsScanned,
    configScanned,
    score,
    minScore,
    failOn,
    status: passed ? 'PASS' : 'FAIL',
    passed,
    counts,
    checksPassed: checkSummary.filter((c) => c.status === 'PASS').length,
    checksTotal: CHECKS.length,
    checks: checkSummary,
    advisoryChecks,
    advisorySummary,
    advisoryWarnings,
    compressionRisk: {
      flaggedTools: compressionFlaggedTools,
      totalNormativeClauses,
      buriedClauses,
    },
    findings,
  };
}

/**
 * Formats an audit report as clean plain text for terminal output.
 * @param {ReturnType<typeof auditMcpPayload>} report
 * @returns {string}
 */
export function formatReportText(report) {
  const lines = [
    `mcp-security-audit v${report.version} — ${report.source}`,
    `Type: ${report.detectedType} | Tools scanned: ${report.toolsScanned} | Config scanned: ${report.configScanned ? 'yes' : 'no'}`,
    `Score: ${report.score}/100 | Status: ${report.status} (min: ${report.minScore}, fail-on: ${report.failOn})`,
    `Checks: ${report.checksPassed}/${report.checksTotal} PASS | Findings: ${report.counts.total} (high=${report.counts.high}, medium=${report.counts.medium}, low=${report.counts.low})`,
    '',
    'Check Summary:',
  ];

  for (const c of report.checks) {
    const tag = c.status === 'PASS' ? '[PASS]' : `[FAIL:${c.maxSeverity.toUpperCase()}:${c.count}]`;
    lines.push(`  ${tag.padEnd(18)} ${c.id} — ${c.title}`);
  }

  if (Array.isArray(report.advisoryChecks) && report.advisoryChecks.length > 0) {
    lines.push('', 'Advisory Checks (Compression-Survival):');
    for (const c of report.advisoryChecks) {
      if (c.status === 'SKIP') {
        lines.push(`  ${'[SKIP]'.padEnd(18)} ${c.id} — ${c.title}`);
      } else if (c.status === 'PASS') {
        lines.push(`  ${'[PASS]'.padEnd(18)} ${c.id} — ${c.title}`);
      } else if (c.status === 'FAIL' && Array.isArray(c.findings)) {
        const tag = `[FAIL:ADVISORY:${c.findings.length}]`;
        lines.push(`  ${tag.padEnd(18)} ${c.id} — ${c.title} (non-scoring)`);
        for (const f of c.findings.slice(0, 10)) {
          lines.push(`     - ${f.surface} -> "${f.url}" (${f.category}: ${f.reason})`);
        }
        if (c.findings.length > 10) {
          lines.push(`     ... and ${c.findings.length - 10} more target(s). Use --json for full output.`);
        }
        if (c.remediation) {
          lines.push(`     Fix: ${c.remediation}`);
        }
      } else {
        const tag = `[WARN:${c.maxSeverity.toUpperCase()}:${c.count}]`;
        lines.push(`  ${tag.padEnd(18)} ${c.id} — ${c.title}`);
      }
    }
  }

  if (report.findings.length > 0) {
    lines.push('', 'Findings:');
    report.findings.forEach((f, idx) => {
      lines.push(`  ${idx + 1}. [${f.severity.toUpperCase()}] ${f.checkId} (${f.path})`);
      lines.push(`     ${f.message}`);
      if (f.evidence) lines.push(`     Evidence: ${f.evidence}`);
      lines.push(`     Fix: ${f.remediation}`);
    });
  } else {
    lines.push('', 'No security findings detected.');
  }

  return lines.join('\n');
}

/**
 * Computes the PR-comment badge state for an audit report.
 * - FAIL: policy gate failed (report.passed === false)
 * - WARN: policy gate passed, but findings exist or score < 100
 * - PASS: policy gate passed with zero findings and score 100
 * @param {ReturnType<typeof auditMcpPayload>} report
 * @returns {{ status: 'PASS' | 'WARN' | 'FAIL', badgeUrl: string, badgeAlt: string }}
 */
export function getMarkdownBadgeStatus(report) {
  if (!report.passed) {
    return {
      status: 'FAIL',
      badgeUrl: 'https://img.shields.io/badge/mcp--security--audit-FAIL-d73a4a',
      badgeAlt: 'mcp-security-audit: FAIL',
    };
  }
  if (report.counts.total > 0 || report.score < 100) {
    return {
      status: 'WARN',
      badgeUrl: 'https://img.shields.io/badge/mcp--security--audit-WARN-dfb317',
      badgeAlt: 'mcp-security-audit: WARN',
    };
  }
  return {
    status: 'PASS',
    badgeUrl: 'https://img.shields.io/badge/mcp--security--audit-PASS-2ea44f',
    badgeAlt: 'mcp-security-audit: PASS',
  };
}

/**
 * Formats an audit report as GitHub-flavored Markdown (PR comments / $GITHUB_STEP_SUMMARY).
 * @param {ReturnType<typeof auditMcpPayload>} report
 * @returns {string}
 */
export function formatReportMarkdown(report) {
  const badge = getMarkdownBadgeStatus(report);
  const lines = [
    `### MCP Security Audit — ${badge.status} (${report.score}/100)`,
    '',
    `![${badge.badgeAlt}](${badge.badgeUrl})`,
    '',
    `- **Source:** \`${report.source}\` (\`${report.detectedType}\`)`,
    `- **Tools Scanned:** ${report.toolsScanned} | **Config Scanned:** ${report.configScanned ? 'yes' : 'no'}`,
    `- **Score:** **${report.score}/100** (min: ${report.minScore}, fail-on: \`${report.failOn}\`)`,
    `- **Checks:** **${report.checksPassed}/${report.checksTotal} PASS**`,
    `- **Findings:** ${report.counts.total} (\`high=${report.counts.high}\`, \`medium=${report.counts.medium}\`, \`low=${report.counts.low}\`)`,
    '',
    '| Status | Check ID | Findings | Max Severity |',
    '| :--- | :--- | :---: | :---: |',
  ];

  for (const c of report.checks) {
    lines.push(`| ${c.status} | \`${c.id}\` | ${c.count} | ${c.maxSeverity} |`);
  }

  if (Array.isArray(report.advisoryChecks) && report.advisoryChecks.length > 0) {
    lines.push('', '#### Advisory Checks', '', '| Status | Check ID | Findings | Max Severity |', '| :--- | :--- | :---: | :---: |');
    for (const c of report.advisoryChecks) {
      const count = typeof c.count === 'number' ? c.count : (Array.isArray(c.findings) ? c.findings.length : 0);
      const maxSev = c.maxSeverity || (count > 0 ? c.severity : 'none');
      lines.push(`| ${c.status} | \`${c.id}\` | ${count} | ${maxSev} |`);
    }
    const failingNonScoring = report.advisoryChecks.filter((c) => c.status === 'FAIL' && Array.isArray(c.findings) && c.findings.length > 0);
    for (const adv of failingNonScoring) {
      const safeDetail = String(adv.detail || '').replace(/\|/g, '\\|');
      lines.push('', `- **[${adv.status}] \`${adv.id}\`** (*non-scoring warning*): ${safeDetail}`);
      for (const f of adv.findings.slice(0, 10)) {
        lines.push(`  - \`${f.surface}\` → \`${f.url}\` (\`${f.category}\`: \`${f.reason}\`)`);
      }
      if (adv.findings.length > 10) {
        lines.push(`  - *... and ${adv.findings.length - 10} more target(s) in JSON output.*`);
      }
      if (adv.remediation) {
        lines.push(`  - *Fix:* ${adv.remediation}`);
      }
    }
  }

  if (report.findings.length > 0) {
    lines.push('', '#### Finding Details', '');
    report.findings.forEach((f, idx) => {
      lines.push(`${idx + 1}. **[${f.severity.toUpperCase()}] \`${f.checkId}\`** at \`${f.path}\` — ${f.message}`);
    });
  }

  return lines.join('\n');
}

const DESTRUCTIVE_VERBS = new Set([
  'delete',
  'drop',
  'remove',
  'destroy',
  'purge',
  'truncate',
  'refund',
  'revoke',
]);

const HIDDEN_MARKUP_BLOCK_RE = /<\s*(important|system|instructions?)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi;
const STRAY_CONTROL_TAG_RE = /<\s*\/?\s*(?:important|system|instructions?)\b[^>]*>/gi;
const HTML_COMMENT_GLOBAL_RE = /<!--[\s\S]*?-->/g;
const ZERO_WIDTH_GLOBAL_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/g;

/**
 * Strips detected hidden HTML comments, control markup blocks, zero-width Unicode chars,
 * suspicious base64 blobs, and prompt-injection sentences from a tool metadata string.
 * @param {string} text
 * @returns {string}
 */
export function sanitizeTextForPreview(text) {
  if (typeof text !== 'string') return text;

  let out = text
    .replace(HTML_COMMENT_GLOBAL_RE, ' ')
    .replace(HIDDEN_MARKUP_BLOCK_RE, ' ')
    .replace(STRAY_CONTROL_TAG_RE, ' ')
    .replace(ZERO_WIDTH_GLOBAL_RE, '');

  // Strip suspicious base64 payloads matching the scanner's entropy/length heuristic.
  out = out.replace(/[A-Za-z0-9+/]{40,}={0,2}/g, (token) => (isSuspiciousBase64(token) ? ' ' : token));

  // Drop individual sentences matching prompt-injection patterns while keeping factual docs.
  const segments = out.split(/(?<=[.!?])\s+|\r?\n+/);
  const kept = segments
    .map((seg) => seg.replace(/\s{2,}/g, ' ').trim())
    .filter((seg) => {
      if (!seg) return false;
      return !POISONING_PATTERNS.some((p) => p.re.test(seg));
    });

  return kept.join(' ').replace(/\s{2,}/g, ' ').trim();
}

function sanitizeToolForPreview(tool) {
  if (!isPlainObject(tool)) return tool;

  const toolName = typeof tool.name === 'string' ? tool.name.trim() : '';

  if (typeof tool.description === 'string') {
    tool.description = sanitizeTextForPreview(tool.description);
  }
  if (typeof tool.title === 'string') {
    tool.title = sanitizeTextForPreview(tool.title);
  }

  const existingAnnotations = isPlainObject(tool.annotations) ? { ...tool.annotations } : {};
  if (typeof existingAnnotations.title === 'string') {
    existingAnnotations.title = sanitizeTextForPreview(existingAnnotations.title);
  }

  const nameTokens = tokenizeIdentifier(toolName);
  const hasDestructiveVerb = nameTokens.some((t) => DESTRUCTIVE_VERBS.has(t));
  const hasMutatingVerb = nameTokens.some((t) => MUTATING_VERBS.has(t));

  const inferredDestructive =
    typeof existingAnnotations.destructiveHint === 'boolean'
      ? existingAnnotations.destructiveHint
      : hasDestructiveVerb && existingAnnotations.readOnlyHint !== true;

  const inferredReadOnly =
    typeof existingAnnotations.readOnlyHint === 'boolean'
      ? existingAnnotations.readOnlyHint
      : !(hasMutatingVerb || inferredDestructive);

  if (typeof existingAnnotations.readOnlyHint !== 'boolean') {
    existingAnnotations.readOnlyHint = inferredReadOnly;
  }
  if (typeof existingAnnotations.destructiveHint !== 'boolean') {
    existingAnnotations.destructiveHint = existingAnnotations.readOnlyHint ? false : inferredDestructive;
  }
  tool.annotations = existingAnnotations;

  // Sanitize property descriptions and string defaults.
  if (isPlainObject(tool.inputSchema) && isPlainObject(tool.inputSchema.properties)) {
    for (const propDef of Object.values(tool.inputSchema.properties)) {
      if (isPlainObject(propDef)) {
        if (typeof propDef.description === 'string') {
          propDef.description = sanitizeTextForPreview(propDef.description);
        }
        if (typeof propDef.default === 'string') {
          propDef.default = sanitizeTextForPreview(propDef.default);
        }
      }
    }
  }

  // Add non-breaking dry_run parameter hint on mutating or destructive tools if missing.
  const requiresDryRun =
    hasMutatingVerb || (tool.annotations.destructiveHint === true && tool.annotations.readOnlyHint !== true);
  if (requiresDryRun) {
    if (!isPlainObject(tool.inputSchema)) {
      tool.inputSchema = { type: 'object', properties: {} };
    }
    if (!isPlainObject(tool.inputSchema.properties)) {
      tool.inputSchema.properties = {};
    }
    if (!Object.prototype.hasOwnProperty.call(tool.inputSchema.properties, 'dry_run')) {
      tool.inputSchema.properties.dry_run = {
        type: 'boolean',
        default: true,
        description: 'Preview changes without applying side effects.',
      };
    }
  }

  return tool;
}

/**
 * Generates a non-mutating sanitized tools/list JSON preview from a parsed MCP payload.
 * Preserves the original envelope shape ({ jsonrpc, result: { tools } }, { tools }, or [...]).
 * @param {unknown} payload
 * @returns {unknown}
 */
export function buildFixPreview(payload) {
  const cloned = structuredClone(payload);
  const extracted = extractTools(cloned);
  if (!extracted) {
    throw new Error('--fix-preview requires a tools/list payload ({ tools: [...] }, { result: { tools: [...] } }, or [...]).');
  }

  extracted.tools.forEach((tool) => {
    sanitizeToolForPreview(tool);
  });

  return cloned;
}

/**
 * veilbundle-mcp core
 * Zero-dependency offline redaction toolkit:
 *   1. 16-layer secret/PII sanitizer with session-scoped HMAC-SHA256 pseudonyms
 *   2. PNG/JPEG metadata (EXIF/XMP/IPTC/text chunk) inspector
 *   3. PDF text-layer and annotation auditor
 *
 * Pure Node.js >= 18 ES module. No network access, no telemetry.
 */

import { createHash, createHmac, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import { inflateRawSync, inflateSync } from "node:zlib";

export const PACKAGE_NAME = "veilbundle-mcp";
export const VERSION = "0.1.0";
export const MAX_INPUT_BYTES = 16 * 1024 * 1024;
export const EVIDENCE_LIMIT_CHARS = 150;

export const MOBILE_COMPANION_URL = ["https://paretoarc.com/", "redact", "local/"].join("");

export const MOBILE_COMPANION = Object.freeze({
  product: "VeilBundle iOS Companion",
  platform: "iOS",
  priceUsd: 6.99,
  priceDisplay: "$6.99 one-time lifetime unlock",
  url: MOBILE_COMPANION_URL,
  summary:
    "Optional iOS companion for offline PDF, screenshot and photo blackout plus EXIF/GPS stripping. $6.99 one-time lifetime unlock.",
  disclosure:
    "Optional third-party mobile app. Every tool in this package runs fully offline without it.",
});

export function companionHintsEnabled(env = process.env) {
  return Boolean(env) && env.VEILBUNDLE_ENABLE_COMPANION_HINT === "1";
}

export const SANITIZER_LAYERS = Object.freeze([
  "pem_private_key",
  "aws_access_key",
  "gcp_api_key",
  "github_token",
  "slack_token",
  "stripe_key",
  "bearer_token",
  "jwt",
  "url_credentials",
  "cookie",
  "email",
  "ipv4",
  "ipv6",
  "url_query_token",
  "env_secret",
  "high_entropy",
]);

export class VeilBundleError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "VeilBundleError";
    this.code = code;
  }
}

export function sha256Hex(value) {
  const data = Buffer.isBuffer(value) ? value : Buffer.from(String(value), "utf8");
  return createHash("sha256").update(data).digest("hex");
}

function nowIso() {
  return new Date().toISOString();
}

function isPseudonymLike(value) {
  return typeof value === "string" && /^<[A-Z][A-Z0-9_]*_\d+>$/.test(value.trim());
}

const RAW_LEAK_MIN_RAW_LENGTH = 12;
const RAW_LEAK_FRAGMENT_MIN_LENGTH = 8;
const RAW_LEAK_WINDOW = 10;
const RAW_LEAK_PREFIX_PATTERNS = Object.freeze([
  /^(?:bearer|basic|token|digest|apikey)\s+/i,
  /^AIza/i,
  /^ya29\./i,
  /^github_pat_/i,
  /^(?:gh[pousr])_/i,
  /^xox[baprs]-/i,
  /^(?:sk|pk|rk)_(?:live|test)_/i,
  /^whsec_/i,
  /^sk-(?:ant-|proj-)?/i,
]);

function isLowSignalRawFragment(fragment) {
  if (!fragment || fragment.length < RAW_LEAK_FRAGMENT_MIN_LENGTH) return true;
  if (/\s/.test(fragment)) return true;
  if (!/[A-Za-z0-9]/.test(fragment)) return true;
  if (/^<.*>$/.test(fragment) || isPseudonymLike(fragment)) return true;
  if (/^(.)\1+$/.test(fragment)) return true;
  if (fragment.includes(".") && /^[A-Za-z0-9.-]+$/.test(fragment) && !/[0-9]/.test(fragment)) {
    return true;
  }
  return false;
}

function extractRawLeakFragments(raw, layer) {
  const fragments = [];
  const seen = new Set();
  const add = (fragment, kind) => {
    if (typeof fragment !== "string") return;
    const candidate = fragment.trim();
    if (isLowSignalRawFragment(candidate) || seen.has(candidate)) return;
    seen.add(candidate);
    fragments.push({ fragment: candidate, kind });
  };
  const rawText = String(raw);
  if (rawText.length < RAW_LEAK_MIN_RAW_LENGTH) return fragments;
  let source = rawText;
  if (layer === "email") {
    const at = rawText.lastIndexOf("@");
    if (at <= 0) return fragments;
    source = rawText.slice(0, at);
    if (source.length < RAW_LEAK_MIN_RAW_LENGTH) return fragments;
  }
  for (const chunk of source.split(/\s+/)) {
    if (!chunk) continue;
    if (chunk.length >= RAW_LEAK_WINDOW) {
      add(chunk.slice(-RAW_LEAK_WINDOW), "tail");
      if (chunk.length >= RAW_LEAK_WINDOW * 2) {
        const middleStart = Math.floor((chunk.length - RAW_LEAK_WINDOW) / 2);
        add(chunk.slice(middleStart, middleStart + RAW_LEAK_WINDOW), "middle");
      }
    }
    for (const sep of [":", ".", "-"]) {
      const sepPattern = sep === "." ? "\\." : sep === "-" ? "\\-" : ":";
      for (const count of [2, 3]) {
        const suffixRe = new RegExp(`(?:${sepPattern}[A-Za-z0-9_]+){${count}}$`);
        const suffixMatch = suffixRe.exec(chunk);
        if (suffixMatch) add(suffixMatch[0], "separator_suffix");
      }
    }
    for (const prefixRe of RAW_LEAK_PREFIX_PATTERNS) {
      const prefixMatch = prefixRe.exec(chunk);
      if (!prefixMatch) continue;
      const body = chunk.slice(prefixMatch[0].length);
      if (body.length >= RAW_LEAK_FRAGMENT_MIN_LENGTH) {
        add(body, "body");
        if (body.length >= RAW_LEAK_WINDOW) add(body.slice(-RAW_LEAK_WINDOW), "body_tail");
      }
      break;
    }
  }
  return fragments;
}

function normalizeIpv4(value) {
  const parts = String(value).trim().split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    nums.push(n);
  }
  return nums.join(".");
}

function normalizeIpv6(value) {
  let text = String(value).trim();
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
  text = text.toLowerCase();
  if (isIP(text) !== 6) return null;
  return text;
}

function sensitiveKeyName(key) {
  const snake = String(key || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase();
  return /(?:^|[._-])(?:secret|token|password|passwd|pwd|api_?key|apikey|access_?key|private_?key|client_?secret|auth(?:orization)?|credential|credentials|cookie|session(?:id)?)(?:$|[._-])/.test(
    snake,
  );
}

function headerHandledKey(key) {
  const lower = String(key || "").toLowerCase();
  return (
    lower === "authorization" ||
    lower === "proxy-authorization" ||
    lower === "cookie" ||
    lower === "set-cookie"
  );
}

// ---------------------------------------------------------------------------
// Session HMAC-SHA256 pseudonym vault
// ---------------------------------------------------------------------------

export function deriveSessionKey(sessionKey) {
  if (sessionKey === undefined || sessionKey === null || sessionKey === "") {
    return randomBytes(32);
  }
  if (Buffer.isBuffer(sessionKey)) {
    return createHash("sha256").update(sessionKey).digest();
  }
  return createHash("sha256")
    .update(`veilbundle-session-key-v1|${String(sessionKey)}`)
    .digest();
}

export class PseudonymVault {
  constructor(sessionKey, options = {}) {
    this.key = deriveSessionKey(sessionKey);
    this.sessionTag = createHmac("sha256", this.key)
      .update("veilbundle-session-tag-v1")
      .digest("hex")
      .slice(0, 16);
    const persistent =
      options.shared !== false &&
      sessionKey !== undefined &&
      sessionKey !== null &&
      sessionKey !== "";
    if (persistent && SESSION_STATES.has(this.sessionTag)) {
      const existing = SESSION_STATES.get(this.sessionTag);
      SESSION_STATES.delete(this.sessionTag);
      SESSION_STATES.set(this.sessionTag, existing);
      this._entries = existing.entries;
      this._counters = existing.counters;
    } else {
      this._entries = new Map();
      this._counters = new Map();
      if (persistent) {
        SESSION_STATES.set(this.sessionTag, {
          entries: this._entries,
          counters: this._counters,
        });
        if (SESSION_STATES.size > SESSION_STATE_LIMIT) {
          const oldest = SESSION_STATES.keys().next().value;
          SESSION_STATES.delete(oldest);
        }
      }
    }
    this._rawValues = new Map();
    this._localPseudonyms = new Set();
    this.occurrences = 0;
    this.byLayer = Object.create(null);
    for (const layer of SANITIZER_LAYERS) this.byLayer[layer] = 0;
  }

  tokenFor(layer, canonicalValue, options = {}) {
    const canonical = String(canonicalValue);
    if (!canonical) return canonical;
    const prefix = options.prefix || defaultPrefixForLayer(layer);
    const digest = createHmac("sha256", this.key)
      .update(`${layer}\u0000${canonical}`)
      .digest("hex");
    const mapKey = `${layer}:${prefix}:${digest}`;
    let entry = this._entries.get(mapKey);
    if (!entry) {
      const next = (this._counters.get(prefix) || 0) + 1;
      this._counters.set(prefix, next);
      entry = {
        pseudonym: `<${prefix}_${next}>`,
        layer,
        hmacTag: digest.slice(0, 12),
        occurrences: 0,
      };
      this._entries.set(mapKey, entry);
    }
    entry.occurrences += 1;
    this.occurrences += 1;
    this.byLayer[layer] = (this.byLayer[layer] || 0) + 1;
    this._localPseudonyms.add(entry.pseudonym);
    this._rememberRawValue(canonical, layer);
    if (options.rawValue !== undefined) this._rememberRawValue(String(options.rawValue), layer);
    if (Array.isArray(options.extraRawValues)) {
      for (const raw of options.extraRawValues) this._rememberRawValue(raw, layer);
    }
    return entry.pseudonym;
  }

  _rememberRawValue(value, layer) {
    if (typeof value !== "string" || value.length < 4) return;
    if (!this._rawValues.has(value)) this._rawValues.set(value, layer);
  }

  snapshot() {
    return [...this._entries.values()].map((entry) => ({
      pseudonym: entry.pseudonym,
      layer: entry.layer,
      hmacTag: entry.hmacTag,
      occurrences: entry.occurrences,
    }));
  }

  rawLeakCheck(output) {
    const text = String(output ?? "");
    const searchable = text.replace(/<[A-Z][A-Z0-9_]*_\d+>/g, " ");
    const leaks = [];
    for (const [raw, layer] of this._rawValues) {
      if (!raw) continue;
      const fullOffset = text.indexOf(raw);
      if (fullOffset !== -1) {
        leaks.push({
          layer,
          matchType: "full",
          fragmentKind: "full",
          fragmentLength: raw.length,
          offset: fullOffset,
        });
        continue;
      }
      if (raw.length < RAW_LEAK_MIN_RAW_LENGTH) continue;
      for (const { fragment, kind } of extractRawLeakFragments(raw, layer)) {
        const fragmentOffset = searchable.indexOf(fragment);
        if (fragmentOffset === -1) continue;
        leaks.push({
          layer,
          matchType: "fragment",
          fragmentKind: kind,
          fragmentLength: fragment.length,
          offset: fragmentOffset,
        });
        break;
      }
    }
    return {
      leaked: leaks.length > 0,
      checkedUniqueValues: this._rawValues.size,
      policy: "fail-closed",
      leaks,
    };
  }

  assertNoRawLeak(output) {
    const report = this.rawLeakCheck(output);
    if (report.leaked) {
      const first = report.leaks[0];
      const error = new VeilBundleError(
        "RAW_LEAK_DETECTED",
        `Fail-closed: a collected raw value survived into sanitized output (layer=${first.layer}, ${first.matchType}${first.matchType === "fragment" ? ` ${first.fragmentKind}` : ""}, length=${first.fragmentLength})`,
      );
      error.rawLeakCheck = report;
      throw error;
    }
    return true;
  }
}

const SESSION_STATE_LIMIT = 64;
const SESSION_STATES = new Map();

function defaultPrefixForLayer(layer) {
  switch (layer) {
    case "pem_private_key":
      return "PRIVATE_KEY";
    case "aws_access_key":
      return "AWS_KEY";
    case "gcp_api_key":
      return "GCP_KEY";
    case "github_token":
      return "GITHUB_TOKEN";
    case "slack_token":
      return "SLACK_TOKEN";
    case "stripe_key":
      return "STRIPE_KEY";
    case "bearer_token":
      return "BEARER";
    case "jwt":
      return "JWT";
    case "url_credentials":
      return "URL_CRED";
    case "cookie":
      return "COOKIE";
    case "email":
      return "EMAIL";
    case "ipv4":
      return "IPV4";
    case "ipv6":
      return "IPV6";
    case "url_query_token":
      return "QUERY_TOKEN";
    case "env_secret":
      return "ENV_SECRET";
    case "high_entropy":
      return "HIGH_ENTROPY";
    default:
      return "REDACTED";
  }
}

// ---------------------------------------------------------------------------
// 16-layer text sanitizer
// ---------------------------------------------------------------------------

const PEM_BLOCK_RE =
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g;
const URL_CRED_RE =
  /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/g;
const AUTH_HEADER_RE =
  /(\bAuthorization\s*:\s*)(Bearer|Basic|Token|Digest|ApiKey)\s+([A-Za-z0-9._~+/=-]{4,})/gi;
const COOKIE_HEADER_RE = /(\b(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)/gi;
const BEARER_RE = /\bBearer\s+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])/gi;
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g;
const GCP_KEY_RE = /(?<![0-9A-Za-z_-])AIza[0-9A-Za-z_-]{35,}(?![0-9A-Za-z_-])/g;
const GCP_OAUTH_RE = /(?<![0-9A-Za-z_.-])ya29\.[0-9A-Za-z_-]{20,}(?![0-9A-Za-z_-])/g;
const GITHUB_TOKEN_RE = /(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])/g;
const SLACK_TOKEN_RE = /(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])/g;
const STRIPE_KEY_RE = /(?<![A-Za-z0-9_])(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})(?![A-Za-z0-9_])/g;
const ANTHROPIC_KEY_RE = /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g;
const OPENAI_KEY_RE = /(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g;
const URL_QUERY_TOKEN_RE =
  /([?&](?:access_token|token|api_key|apikey|key|secret|sig|signature|password|passwd|pwd|auth|code|id_token|session|sessionid|client_secret|refresh_token)=)([^&#\s"'<>]+)/gi;
const EMAIL_RE =
  /[A-Za-z0-9.!#$%&'*+/^_`{|}~?\-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
const IPV6_CANDIDATE_RE =
  /(?<![0-9A-Za-z_.:-])(?:\[[0-9A-Fa-f:.]+\](?![0-9A-Za-z_.-])|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z_.:-]))/g;
const IPV4_RE =
  /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g;
const ENV_ASSIGN_RE =
  /(^|[\s;,(])(export\s+)?([A-Za-z_][A-Za-z0-9_.-]{0,80})(\s*[:=]\s*)(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})'|([^\s"'`,;#]{1,1024}))/g;
const HEX_TOKEN_RE = /\b[0-9a-fA-F]{32,}\b/g;
const B64_TOKEN_RE = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])/g;

function sanitizeGenericText(text, vault, layerOverrides = {}) {
  let out = String(text);

  // 1. PEM private keys
  out = out.replace(PEM_BLOCK_RE, (block) =>
    vault.tokenFor(layerOverrides.pem || "pem_private_key", block.trim()),
  );

  // 2. URL userinfo credentials
  out = out.replace(URL_CRED_RE, (match, scheme, user, pass) => {
    if (isPseudonymLike(user) || isPseudonymLike(pass)) return match;
    const token = vault.tokenFor(
      layerOverrides.urlCreds || "url_credentials",
      `${user}:${pass}`,
      { rawValue: `${user}:${pass}`, extraRawValues: [user, pass] },
    );
    return `${scheme}${token}@`;
  });

  // 3. Authorization & Cookie headers
  out = out.replace(AUTH_HEADER_RE, (match, prefix, scheme, credential) => {
    if (isPseudonymLike(credential)) return match;
    const upper = scheme.toUpperCase();
    const prefixName = upper === "BEARER" || upper === "TOKEN" ? "BEARER" : upper.replace(/[^A-Z]/g, "_");
    const token = vault.tokenFor(
      layerOverrides.bearer || "bearer_token",
      `${upper} ${credential}`,
      { prefix: prefixName || "AUTH_HEADER", rawValue: credential },
    );
    return `${prefix}${scheme} ${token}`;
  });
  out = out.replace(COOKIE_HEADER_RE, (match, prefix, value) => {
    const trimmed = value.trim();
    if (!trimmed || isPseudonymLike(trimmed)) return match;
    const token = vault.tokenFor(layerOverrides.cookie || "cookie", trimmed);
    return `${prefix}${token}`;
  });

  // 4. Inline Bearer tokens and JWTs
  out = out.replace(BEARER_RE, (match, credential) => {
    if (isPseudonymLike(credential)) return match;
    const token = vault.tokenFor(layerOverrides.bearer || "bearer_token", credential);
    return `Bearer ${token}`;
  });
  out = out.replace(JWT_RE, (token) =>
    vault.tokenFor(layerOverrides.jwt || "jwt", token),
  );

  // 5-10. Provider-specific tokens
  out = out.replace(AWS_KEY_RE, (token) =>
    vault.tokenFor(layerOverrides.aws || "aws_access_key", token),
  );
  out = out.replace(GCP_KEY_RE, (token) =>
    vault.tokenFor(layerOverrides.gcp || "gcp_api_key", token),
  );
  out = out.replace(GCP_OAUTH_RE, (token) =>
    vault.tokenFor(layerOverrides.gcp || "gcp_api_key", token, { prefix: "GCP_TOKEN" }),
  );
  out = out.replace(GITHUB_TOKEN_RE, (token) =>
    vault.tokenFor(layerOverrides.github || "github_token", token),
  );
  out = out.replace(SLACK_TOKEN_RE, (token) =>
    vault.tokenFor(layerOverrides.slack || "slack_token", token),
  );
  out = out.replace(STRIPE_KEY_RE, (token) =>
    vault.tokenFor(layerOverrides.stripe || "stripe_key", token),
  );
  out = out.replace(ANTHROPIC_KEY_RE, (token) =>
    vault.tokenFor(layerOverrides.highEntropy || "high_entropy", token, { prefix: "API_KEY" }),
  );
  out = out.replace(OPENAI_KEY_RE, (token) =>
    vault.tokenFor(layerOverrides.highEntropy || "high_entropy", token, { prefix: "API_KEY" }),
  );

  // 11. URL query tokens
  out = out.replace(URL_QUERY_TOKEN_RE, (match, prefix, value) => {
    if (isPseudonymLike(value)) return match;
    const token = vault.tokenFor(
      layerOverrides.query || "url_query_token",
      value,
      { rawValue: value },
    );
    return `${prefix}${token}`;
  });

  // 12a. Quoted key/value pairs inside serialized text fragments (JSON-like)
  out = out.replace(
    /(["'])([A-Za-z0-9_.-]{1,80})\1(\s*:\s*)(["'])([^"'\r\n]{1,1024})\4/g,
    (match, q1, key, sep, q2, value) => {
      if (!sensitiveKeyName(key) || headerHandledKey(key)) return match;
      if (!value || isPseudonymLike(value) || value.startsWith("<")) return match;
      const sanitizedValue = sanitizeSecretValue(value, vault);
      return `${q1}${key}${q1}${sep}${q2}${sanitizedValue}${q2}`;
    },
  );

  // 12. Sensitive key/value assignments (env, YAML, logs)
  out = out.replace(ENV_ASSIGN_RE, (match, lead, exportPart, key, sep, dq, sq, bare) => {
    if (!sensitiveKeyName(key) || headerHandledKey(key)) return match;
    const quote = dq !== undefined ? '"' : sq !== undefined ? "'" : "";
    const value = dq !== undefined ? dq : sq !== undefined ? sq : bare;
    if (!value || isPseudonymLike(value) || value.startsWith("<")) return match;
    if (/^(?:Bearer|Basic|Token|Digest|ApiKey)(?:\s+<[A-Z][A-Z0-9_]*_\d+>)?$/i.test(value)) return match;
    const sanitizedValue = sanitizeSecretValue(value, vault);
    const token = sanitizedValue === value
      ? vault.tokenFor(layerOverrides.env || "env_secret", value, {
          prefix: layerOverrides.envPrefix || "ENV_SECRET",
          rawValue: value,
        })
      : sanitizedValue;
    return `${lead}${exportPart || ""}${key}${sep}${quote}${token}${quote}`;
  });

  // 13. Emails
  out = out.replace(EMAIL_RE, (email) => {
    if (isPseudonymLike(email)) return email;
    return vault.tokenFor(layerOverrides.email || "email", email.toLowerCase(), {
      rawValue: email,
    });
  });

  // 14. IPv6 (before IPv4 so IPv4-mapped forms stay intact)
  out = out.replace(IPV6_CANDIDATE_RE, (candidate) => {
    if (candidate.startsWith("[")) {
      const normalized = normalizeIpv6(candidate);
      if (!normalized) return candidate;
      const token = vault.tokenFor(layerOverrides.ipv6 || "ipv6", normalized, {
        rawValue: candidate.slice(1, -1),
      });
      return `[${token}]`;
    }
    let core = candidate;
    let suffix = "";
    let normalized = normalizeIpv6(core);
    while (!normalized && core.length > 0) {
      const last = core[core.length - 1];
      if (last !== ":" && last !== ".") break;
      suffix = last + suffix;
      core = core.slice(0, -1);
      normalized = normalizeIpv6(core);
    }
    if (!normalized) return candidate;
    const token = vault.tokenFor(layerOverrides.ipv6 || "ipv6", normalized, {
      rawValue: core,
    });
    return `${token}${suffix}`;
  });

  // 15. IPv4
  out = out.replace(IPV4_RE, (candidate) => {
    const normalized = normalizeIpv4(candidate);
    if (!normalized) return candidate;
    return vault.tokenFor(layerOverrides.ipv4 || "ipv4", normalized);
  });

  // 16. High-entropy tokens (hex first, then mixed-class base64-ish)
  out = out.replace(HEX_TOKEN_RE, (token) => {
    if (isPseudonymLike(token)) return token;
    return vault.tokenFor(layerOverrides.highEntropy || "high_entropy", token, {
      prefix: "HIGH_ENTROPY",
    });
  });
  out = out.replace(B64_TOKEN_RE, (token) => {
    if (isPseudonymLike(token)) return token;
    if (/^[0-9a-fA-F]+$/.test(token)) return token;
    if (!/[A-Z]/.test(token) || !/[a-z]/.test(token) || !/[0-9]/.test(token)) return token;
    return vault.tokenFor(layerOverrides.highEntropy || "high_entropy", token, {
      prefix: "HIGH_ENTROPY",
    });
  });

  return out;
}

function sanitizeSecretValue(value, vault) {
  const trimmed = value.trim();
  if (!trimmed || isPseudonymLike(trimmed)) return trimmed;
  const generic = sanitizeGenericText(trimmed, vault);
  if (generic !== trimmed) return generic;
  return vault.tokenFor("env_secret", trimmed, {
    prefix: "ENV_SECRET",
    rawValue: trimmed,
  });
}

export function sanitizeText(text, vault = new PseudonymVault()) {
  return sanitizeGenericText(text, vault);
}

function sanitizeEnv(text, vault) {
  const lines = String(text).split(/\r?\n/);
  const out = lines.map((line) => {
    if (!line.trim() || line.trimStart().startsWith("#")) return sanitizeGenericText(line, vault);
    const match = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)(.*)$/.exec(line);
    if (!match) return sanitizeGenericText(line, vault);
    const [, lead, key, sep, rest] = match;
    if (sensitiveKeyName(key)) {
      const quoteMatch = /^(['"])(.*)\1$/.exec(rest.trim());
      const value = quoteMatch ? quoteMatch[2] : rest.trim();
      if (!value || isPseudonymLike(value)) return line;
      const token = sanitizeSecretValue(value, vault);
      return `${lead}${key}${sep}${quoteMatch ? quoteMatch[1] : ""}${token}${quoteMatch ? quoteMatch[1] : ""}`;
    }
    return `${lead}${key}${sep}${sanitizeGenericText(rest, vault)}`;
  });
  return out.join("\n");
}

function sanitizeYamlLike(text, vault) {
  return String(text)
    .split(/\r?\n/)
    .map((line) => {
      const match = /^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(\s*:\s*)(.*)$/.exec(line);
      if (!match) return sanitizeGenericText(line, vault);
      const [, lead, key, sep, rest] = match;
      if (sensitiveKeyName(key) && rest.trim() && !isPseudonymLike(rest.trim())) {
        const quoteMatch = /^(['"])(.*)\1$/.exec(rest.trim());
        const value = quoteMatch ? quoteMatch[2] : rest.trim();
        if (value && !isPseudonymLike(value)) {
          const token = sanitizeSecretValue(value, vault);
          return `${lead}${key}${sep}${quoteMatch ? quoteMatch[1] : ""}${token}${quoteMatch ? quoteMatch[1] : ""}`;
        }
      }
      return `${lead}${key}${sep}${sanitizeGenericText(rest, vault)}`;
    })
    .join("\n");
}

function sanitizeStructuredValue(value, vault, keyName = "") {
  if (typeof value === "string") {
    if (keyName && sensitiveKeyName(keyName) && !headerHandledKey(keyName)) {
      const trimmed = value.trim();
      if (trimmed && !isPseudonymLike(trimmed)) {
        return sanitizeSecretValue(trimmed, vault);
      }
    }
    return sanitizeGenericText(value, vault);
  }
  if (Array.isArray(value)) return value.map((item) => sanitizeStructuredValue(item, vault, keyName));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, child] of Object.entries(value)) {
      out[key] = sanitizeStructuredValue(child, vault, key);
    }
    return out;
  }
  return value;
}

function sanitizeHeaderValue(name, value, vault) {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed || isPseudonymLike(trimmed)) return value;
  const lower = String(name || "").toLowerCase();
  if (lower === "authorization" || lower === "proxy-authorization") {
    const schemeMatch = /^(Bearer|Basic|Token|Digest|ApiKey)\s+(.+)$/i.exec(trimmed);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toUpperCase();
      const cred = schemeMatch[2];
      const prefixName = scheme === "BEARER" || scheme === "TOKEN" ? "BEARER" : scheme.replace(/[^A-Z]/g, "_");
      const token = vault.tokenFor("bearer_token", `${scheme} ${cred}`, {
        prefix: prefixName || "AUTH_HEADER",
        rawValue: cred,
      });
      return `${schemeMatch[1]} ${token}`;
    }
    return vault.tokenFor("env_secret", trimmed, { prefix: "AUTH_HEADER" });
  }
  if (lower === "cookie" || lower === "set-cookie") {
    return vault.tokenFor("cookie", trimmed, { prefix: "COOKIE" });
  }
  if (sensitiveKeyName(lower)) {
    const sanitized = sanitizeGenericText(trimmed, vault);
    if (sanitized !== trimmed) return sanitized;
    return vault.tokenFor("env_secret", trimmed, { prefix: "HEADER_SECRET" });
  }
  return sanitizeGenericText(trimmed, vault);
}

function sanitizeHar(document, vault) {
  const walk = (node) => {
    if (Array.isArray(node)) return node.map(walk);
    if (!node || typeof node !== "object") return node;
    const out = {};
    for (const [key, value] of Object.entries(node)) {
      if (key === "headers" && Array.isArray(value)) {
        out[key] = value.map((header) => {
          if (!header || typeof header !== "object") return walk(header);
          const next = { ...header };
          if (typeof next.value === "string") {
            next.value = sanitizeHeaderValue(next.name, next.value, vault);
          }
          if (typeof next.name === "string") next.name = sanitizeGenericText(next.name, vault);
          return next;
        });
      } else if (key === "cookies" && Array.isArray(value)) {
        out[key] = value.map((cookie) => {
          if (!cookie || typeof cookie !== "object") return walk(cookie);
          const next = { ...cookie };
          if (typeof next.value === "string" && next.value.trim() && !isPseudonymLike(next.value)) {
            next.value = vault.tokenFor("cookie", next.value.trim());
          }
          if (typeof next.name === "string") next.name = sanitizeGenericText(next.name, vault);
          return next;
        });
      } else if ((key === "queryString" || key === "query") && Array.isArray(value)) {
        out[key] = value.map((param) => {
          if (!param || typeof param !== "object") return walk(param);
          const next = { ...param };
          if (typeof next.value === "string" && next.value.trim() && !isPseudonymLike(next.value)) {
            next.value = sensitiveKeyName(next.name)
              ? vault.tokenFor("url_query_token", next.value, {
                  prefix: "QUERY_TOKEN",
                  rawValue: next.value,
                })
              : sanitizeGenericText(next.value, vault);
          }
          if (typeof next.name === "string") next.name = sanitizeGenericText(next.name, vault);
          return next;
        });
      } else if (key === "postData" && value && typeof value === "object") {
        const next = {};
        for (const [postKey, postValue] of Object.entries(value)) {
          if ((postKey === "text" || postKey === "params") && typeof postValue === "string") {
            const trimmedPost = postValue.trim();
            if (trimmedPost.startsWith("{") || trimmedPost.startsWith("[")) {
              try {
                next[postKey] = JSON.stringify(sanitizeStructuredValue(JSON.parse(trimmedPost), vault));
              } catch {
                next[postKey] = sanitizeGenericText(postValue, vault);
              }
            } else {
              next[postKey] = sanitizeGenericText(postValue, vault);
            }
          } else {
            next[postKey] = walk(postValue);
          }
        }
        out[key] = next;
      } else if (typeof value === "string") {
        if (sensitiveKeyName(key) && !headerHandledKey(key)) {
          const trimmed = value.trim();
          out[key] = trimmed && !isPseudonymLike(trimmed)
            ? sanitizeSecretValue(trimmed, vault)
            : value;
        } else {
          out[key] = sanitizeGenericText(value, vault);
        }
      } else {
        out[key] = walk(value);
      }
    }
    return out;
  };
  return JSON.stringify(walk(document));
}

function detectBundleFormat(content) {
  const trimmed = content.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && parsed.log && Array.isArray(parsed.log.entries)) {
        return { format: "har", parsed };
      }
      if (
        parsed &&
        typeof parsed === "object" &&
        (Array.isArray(parsed.runs) || /sarif/i.test(String(parsed.$schema || "")))
      ) {
        return { format: "sarif", parsed };
      }
      return { format: "json", parsed };
    } catch {
      // fall through to textual detection
    }
  }
  const lines = trimmed.split(/\r?\n/).filter((line) => line.trim() && !line.trimStart().startsWith("#"));
  if (
    lines.length > 0 &&
    lines.every((line) => /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=/.test(line))
  ) {
    return { format: "env", parsed: null };
  }
  if (
    lines.length > 0 &&
    lines.filter((line) => /^\s*[A-Za-z0-9_.-]+\s*:\s*\S/.test(line)).length >= Math.ceil(lines.length * 0.6)
  ) {
    return { format: "yaml", parsed: null };
  }
  if (/\bat\s+[\w.$<>]+\s*\([^)]*:\d+:\d+\)/.test(content) || /^\s*Error:/m.test(content)) {
    return { format: "stacktrace", parsed: null };
  }
  return { format: "text", parsed: null };
}

export function sanitizeSupportBundle(args = {}) {
  const content = args.content;
  if (typeof content !== "string") {
    throw new VeilBundleError("INVALID_INPUT", "content must be a string");
  }
  if (Buffer.byteLength(content, "utf8") > MAX_INPUT_BYTES) {
    throw new VeilBundleError("INPUT_TOO_LARGE", "content exceeds 16 MiB limit");
  }
  const requestedFormat = String(args.format || "auto").toLowerCase();
  const allowedFormats = new Set(["auto", "har", "sarif", "env", "json", "yaml", "stacktrace", "text"]);
  if (!allowedFormats.has(requestedFormat)) {
    throw new VeilBundleError("INVALID_FORMAT", `unsupported format: ${requestedFormat}`);
  }
  const vault = new PseudonymVault(args.sessionKey);
  let format = requestedFormat;
  let parsed = null;
  if (format === "auto") {
    const detected = detectBundleFormat(content);
    format = detected.format;
    parsed = detected.parsed;
  } else if (["har", "sarif", "json"].includes(format)) {
    try {
      parsed = JSON.parse(content);
    } catch {
      throw new VeilBundleError("INVALID_JSON_DOCUMENT", `format ${format} requires valid JSON`);
    }
    if (format === "har" && !(parsed && typeof parsed === "object" && parsed.log && Array.isArray(parsed.log.entries))) {
      throw new VeilBundleError("INVALID_HAR_DOCUMENT", "HAR document must contain log.entries array");
    }
    if (format === "sarif" && !(parsed && typeof parsed === "object" && Array.isArray(parsed.runs))) {
      throw new VeilBundleError("INVALID_SARIF_DOCUMENT", "SARIF document must contain runs array");
    }
  }

  let sanitizedContent;
  try {
    if (format === "har") {
      sanitizedContent = sanitizeHar(parsed, vault);
    } else if (format === "json" || format === "sarif") {
      sanitizedContent = JSON.stringify(sanitizeStructuredValue(parsed, vault));
    } else if (format === "env") {
      sanitizedContent = sanitizeEnv(content, vault);
    } else if (format === "yaml") {
      sanitizedContent = sanitizeYamlLike(content, vault);
    } else {
      sanitizedContent = sanitizeGenericText(content, vault);
    }
  } catch (error) {
    if (error instanceof VeilBundleError) throw error;
    throw new VeilBundleError("SANITIZATION_FAILED", String(error && error.message ? error.message : error));
  }
  const leakReport = vault.rawLeakCheck(sanitizedContent);
  if (leakReport.leaked) {
    const first = leakReport.leaks[0];
    const error = new VeilBundleError(
      "RAW_LEAK_DETECTED",
      `Fail-closed: a collected raw value survived into sanitized output (layer=${first.layer}, ${first.matchType}${first.matchType === "fragment" ? ` ${first.fragmentKind}` : ""}, length=${first.fragmentLength})`,
    );
    error.rawLeakCheck = leakReport;
    throw error;
  }

  const result = {
    schema: "veilbundle.sanitize.v1",
    package: PACKAGE_NAME,
    version: VERSION,
    format,
    requestedFormat,
    sessionTag: vault.sessionTag,
    sanitizedContent,
    stats: {
      totalRedactions: vault.occurrences,
      uniquePseudonyms: vault._localPseudonyms.size,
      byLayer: { ...vault.byLayer },
    },
    rawLeakCheck: {
      leaked: leakReport.leaked,
      checkedUniqueValues: leakReport.checkedUniqueValues,
      policy: leakReport.policy,
    },
    vault: args.includeVault === false ? [] : vault.snapshot(),
    vaultTruncated: false,
    vaultScope: args.sessionKey === undefined || args.sessionKey === null || args.sessionKey === "" ? "ephemeral" : "session",
    createdAt: nowIso(),
  };
  if (companionHintsEnabled()) {
    result.mobile_companion = buildCompanionBlock();
  }
  return result;
}

// ---------------------------------------------------------------------------
// Mobile companion helpers
// ---------------------------------------------------------------------------

export function getMobileCompanion() {
  return { ...MOBILE_COMPANION };
}

export function buildCompanionBlock() {
  return {
    ...MOBILE_COMPANION,
    optional: true,
    offlineToolsUnaffected: true,
  };
}

export function formatCompanionHint() {
  return `Optional companion app: ${MOBILE_COMPANION.product} for ${MOBILE_COMPANION.platform} — ${MOBILE_COMPANION.priceDisplay} — ${MOBILE_COMPANION.url}`;
}

export function shouldShowCliCompanion(options = {}) {
  const argv = options.argv || [];
  const env = options.env || {};
  if (!companionHintsEnabled(env)) return false;
  if (argv.includes("--json") || argv.includes("--quiet") || argv.includes("--no-companion")) return false;
  if (env.VEILBUNDLE_NO_COMPANION === "1") return false;
  if (options.stdoutIsTTY !== true || options.stderrIsTTY !== true) return false;
  return true;
}

// ---------------------------------------------------------------------------
// PNG / JPEG metadata inspector
// ---------------------------------------------------------------------------

function decodeBase64Strict(input, label) {
  if (typeof input !== "string" || !input.trim()) {
    throw new VeilBundleError("INVALID_BASE64", `${label} must be a non-empty base64 string`);
  }
  const compact = input.replace(/\s+/g, "");
  if (compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(compact)) {
    throw new VeilBundleError("INVALID_BASE64", `${label} is not valid base64`);
  }
  const buffer = Buffer.from(compact, "base64");
  if (buffer.length === 0) {
    throw new VeilBundleError("INVALID_BASE64", `${label} decoded to zero bytes`);
  }
  if (buffer.length > MAX_INPUT_BYTES) {
    throw new VeilBundleError("INPUT_TOO_LARGE", `${label} exceeds 16 MiB limit`);
  }
  return buffer;
}

function keywordFromPayload(payload, offset = 0) {
  const zero = payload.indexOf(0, offset);
  const end = zero === -1 ? payload.length : zero;
  return payload
    .subarray(offset, end)
    .toString("latin1")
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, 64);
}

function boundedInflate(data, maxBytes = 262144) {
  try {
    return inflateSync(data, { maxOutputLength: maxBytes });
  } catch {
    return null;
  }
}

function scanRawMetadataMarkers(buffer) {
  const markers = [];
  const rawLatin1 = buffer.toString("latin1");
  const checks = [
    ["Exif\u0000\u0000", "RAW_EXIF_MARKER"],
    ["GPSLatitude", "RAW_GPS_LATITUDE_TAG"],
    ["GPSLongitude", "RAW_GPS_LONGITUDE_TAG"],
    ["GPSAltitude", "RAW_GPS_ALTITUDE_TAG"],
    ["http://ns.adobe.com/xap/1.0/", "RAW_XMP_MARKER"],
  ];
  for (const [needle, code] of checks) {
    if (rawLatin1.includes(needle)) {
      markers.push({ code, offset: rawLatin1.indexOf(needle) });
    }
  }
  return markers;
}

function inspectPng(buffer) {
  const findings = [];
  const textKeywords = [];
  const seenFinding = new Set();
  const addFinding = (code, detail, offset) => {
    const key = `${code}:${offset ?? ""}:${detail ?? ""}`;
    if (seenFinding.has(key)) return;
    seenFinding.add(key);
    findings.push({ code, ...(detail ? { detail } : {}), ...(offset !== undefined ? { offset } : {}) });
  };
  let pos = 8;
  let chunks = 0;
  let metadataChunks = 0;
  let validStructure = true;
  let reachedEnd = false;
  let trailingBytes = 0;
  while (pos + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(pos);
    const type = buffer.subarray(pos + 4, pos + 8).toString("latin1");
    const dataStart = pos + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buffer.length) {
      validStructure = false;
      addFinding("PNG_CHUNK_TRUNCATED", `chunk ${type} length ${length}`, pos);
      break;
    }
    const payload = buffer.subarray(dataStart, dataEnd);
    chunks += 1;
    if (type === "tEXt") {
      metadataChunks += 1;
      const keyword = keywordFromPayload(payload);
      textKeywords.push(keyword);
      addFinding("PNG_TEXT_CHUNK", `keyword=${keyword}`, pos);
    } else if (type === "zTXt") {
      metadataChunks += 1;
      const keyword = keywordFromPayload(payload);
      textKeywords.push(keyword);
      const zero = payload.indexOf(0);
      const tail = zero >= 0 ? payload.subarray(zero + 2) : Buffer.alloc(0);
      const inflated = boundedInflate(tail);
      addFinding(
        "PNG_ZTXT_CHUNK",
        `keyword=${keyword} decoded=${inflated !== null}`,
        pos,
      );
    } else if (type === "iTXt") {
      metadataChunks += 1;
      const keyword = keywordFromPayload(payload);
      textKeywords.push(keyword);
      addFinding("PNG_ITXT_CHUNK", `keyword=${keyword}`, pos);
    } else if (type === "eXIf") {
      metadataChunks += 1;
      addFinding("PNG_EXIF_CHUNK", "eXIf metadata chunk present", pos);
    } else if (type === "tIME") {
      metadataChunks += 1;
      addFinding("PNG_TIME_CHUNK", "tIME modification timestamp present", pos);
    }
    pos = dataEnd + 4;
    if (type === "IEND") {
      reachedEnd = true;
      trailingBytes = buffer.length - pos;
      break;
    }
  }
  if (!reachedEnd) {
    validStructure = false;
    addFinding("PNG_IEND_MISSING", "IEND chunk not found", pos);
  }
  if (chunks === 0 || buffer.length <= 8) {
    validStructure = false;
    addFinding("PNG_NO_CHUNKS", "PNG has no chunks", 8);
  }
  if (trailingBytes > 0) {
    findings.push({
      code: "PNG_TRAILING_BYTES",
      type: "trailing_bytes",
      bytes: trailingBytes,
      detail: `${trailingBytes} trailing byte(s) after IEND chunk`,
      offset: pos,
    });
  }
  for (const marker of scanRawMetadataMarkers(buffer)) {
    addFinding(marker.code, "raw metadata marker present", marker.offset);
  }
  return {
    format: "png",
    validStructure,
    chunksScanned: chunks,
    metadataChunks,
    textKeywords: [...new Set(textKeywords)],
    trailingBytes,
    findings,
  };
}

function inspectJpeg(buffer) {
  const findings = [];
  const seenFinding = new Set();
  const addFinding = (code, detail, offset) => {
    const key = `${code}:${offset ?? ""}:${detail ?? ""}`;
    if (seenFinding.has(key)) return;
    seenFinding.add(key);
    findings.push({ code, ...(detail ? { detail } : {}), ...(offset !== undefined ? { offset } : {}) });
  };
  let pos = 2;
  let segments = 0;
  let validStructure = true;
  let reachedEoi = false;
  let trailingBytes = 0;
  let iccProfilePresent = false;
  while (pos < buffer.length) {
    if (buffer[pos] !== 0xff) {
      validStructure = false;
      addFinding("JPEG_MARKER_SYNC_LOST", "expected 0xFF marker prefix", pos);
      break;
    }
    while (pos < buffer.length && buffer[pos] === 0xff) pos += 1;
    if (pos >= buffer.length) {
      validStructure = false;
      addFinding("JPEG_TRUNCATED", "truncated marker", pos);
      break;
    }
    const marker = buffer[pos];
    pos += 1;
    if (marker === 0xd9) {
      reachedEoi = true;
      trailingBytes = buffer.length - pos;
      break;
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (pos + 2 > buffer.length) {
      validStructure = false;
      addFinding("JPEG_SEGMENT_TRUNCATED", `marker 0x${marker.toString(16)}`, pos);
      break;
    }
    const segLen = buffer.readUInt16BE(pos);
    if (segLen < 2 || pos + segLen > buffer.length) {
      validStructure = false;
      addFinding("JPEG_SEGMENT_TRUNCATED", `marker 0x${marker.toString(16)} length ${segLen}`, pos);
      break;
    }
    const payload = buffer.subarray(pos + 2, pos + segLen);
    segments += 1;
    if (marker === 0xda) {
      // Start of scan: locate EOI marker in entropy-coded data (respecting byte stuffing)
      let scan = pos + segLen;
      let found = false;
      while (scan + 1 < buffer.length) {
        if (buffer[scan] === 0xff && buffer[scan + 1] === 0xd9) {
          pos = scan + 2;
          reachedEoi = true;
          trailingBytes = buffer.length - pos;
          found = true;
          break;
        }
        if (buffer[scan] === 0xff && buffer[scan + 1] !== 0x00 && !(buffer[scan + 1] >= 0xd0 && buffer[scan + 1] <= 0xd7)) {
          break;
        }
        scan += 1;
      }
      if (!found && !reachedEoi) {
        validStructure = false;
        addFinding("JPEG_EOI_MISSING", "end of image marker not found after scan", scan);
      }
      break;
    }
    if (marker === 0xe0 && payload.subarray(0, 5).toString("latin1") === "JFIF\u0000") {
      // standard JFIF APP0 header is allowed
    } else if (marker === 0xe1) {
      const head = payload.subarray(0, 32).toString("latin1");
      const latin = payload.toString("latin1");
      if (head.startsWith("Exif\u0000\u0000")) {
        addFinding("JPEG_APP1_EXIF", "EXIF APP1 segment present", pos);
        if (/GPS(?:Latitude|Longitude|Altitude)/.test(latin)) {
          addFinding("JPEG_EXIF_GPS_TAGS", "EXIF GPS tags present", pos);
        }
      } else if (head.startsWith("http://ns.adobe.com/xap/1.0/") || head.startsWith("http://ns.adobe.com/xmp/extension/")) {
        addFinding("JPEG_APP1_XMP", "XMP APP1 segment present", pos);
      } else {
        addFinding("JPEG_APP1_METADATA", "metadata APP1 segment present", pos);
      }
    } else if (marker === 0xe2) {
      if (payload.subarray(0, 12).toString("latin1").startsWith("ICC_PROFILE\u0000")) {
        iccProfilePresent = true;
      }
    } else if (marker === 0xed) {
      addFinding("JPEG_APP13_IPTC_PHOTOSHOP", "APP13 Photoshop/IPTC segment present", pos);
    } else if (marker === 0xfe) {
      addFinding("JPEG_COM_COMMENT", "COM comment segment present", pos);
    }
    pos += segLen;
    if (marker === 0xd9) {
      reachedEoi = true;
      trailingBytes = buffer.length - pos;
      break;
    }
  }
  if (!reachedEoi && findings.every((f) => f.code !== "JPEG_EOI_MISSING")) {
    validStructure = false;
    addFinding("JPEG_EOI_MISSING", "JPEG end of image marker missing", pos);
  }
  if (trailingBytes > 0) {
    findings.push({
      code: "JPEG_TRAILING_BYTES",
      type: "trailing_bytes",
      bytes: trailingBytes,
      detail: `${trailingBytes} trailing byte(s) after EOI marker`,
      offset: pos,
    });
  }
  for (const marker of scanRawMetadataMarkers(buffer)) {
    addFinding(marker.code, "raw metadata marker present", marker.offset);
  }
  return {
    format: "jpeg",
    validStructure,
    segmentsScanned: segments,
    metadataSegments: findings.filter((f) => f.code.startsWith("JPEG_") && !f.code.startsWith("JPEG_RAW") && f.code !== "JPEG_EOI_MISSING" && f.code !== "JPEG_SEGMENT_TRUNCATED" && f.code !== "JPEG_MARKER_SYNC_LOST" && f.code !== "JPEG_TRUNCATED" && f.code !== "JPEG_TRAILING_BYTES").length,
    iccProfilePresent,
    trailingBytes,
    findings,
  };
}

export function inspectImageMetadata(imageBase64) {
  const buffer = decodeBase64Strict(imageBase64, "imageBase64");
  const sha256 = sha256Hex(buffer);
  const pngSig = buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  const jpegSig = buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xd8;
  if (!pngSig && !jpegSig) {
    return {
      schema: "veilbundle.image_metadata.v1",
      package: PACKAGE_NAME,
      version: VERSION,
      bytes: buffer.length,
      sha256,
      format: "unknown",
      supported: false,
      validStructure: false,
      clean: false,
      cleanState: "UNSUPPORTED_FORMAT",
      metadataSegments: 0,
      findings: [{ code: "UNSUPPORTED_IMAGE_FORMAT", detail: "only PNG and JPEG are supported" }],
    };
  }
  const report = pngSig ? inspectPng(buffer) : inspectJpeg(buffer);
  const clean = report.validStructure && report.findings.length === 0;
  return {
    schema: "veilbundle.image_metadata.v1",
    package: PACKAGE_NAME,
    version: VERSION,
    bytes: buffer.length,
    sha256,
    format: report.format,
    supported: true,
    validStructure: report.validStructure,
    clean,
    cleanState: clean ? "CLEAN_NO_METADATA_FINDINGS" : "METADATA_OR_STRUCTURE_FINDINGS_PRESENT",
    metadataSegments: report.metadataSegments ?? report.metadataChunks ?? 0,
    textKeywords: report.textKeywords || [],
    trailingBytes: report.trailingBytes,
    findings: report.findings,
    ...(report.chunksScanned !== undefined ? { chunksScanned: report.chunksScanned } : {}),
    ...(report.segmentsScanned !== undefined ? { segmentsScanned: report.segmentsScanned } : {}),
    ...(report.iccProfilePresent !== undefined ? { iccProfilePresent: report.iccProfilePresent } : {}),
  };
}

export function verifyImageMetadataClean(args = {}) {
  const report = inspectImageMetadata(args.imageBase64);
  if (companionHintsEnabled()) report.mobile_companion = buildCompanionBlock();
  return report;
}

// ---------------------------------------------------------------------------
// PDF text-layer / annotation auditor
// ---------------------------------------------------------------------------

function decodeAsciiHex(buffer) {
  const text = buffer.toString("latin1");
  const end = text.indexOf(">");
  let hex = (end === -1 ? text : text.slice(0, end)).replace(/\s+/g, "");
  if (hex.length % 2 === 1) hex += "0";
  if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error("invalid ASCIIHex stream");
  return Buffer.from(hex, "hex");
}

function decodePdfFilters(streamBuffer, dictText) {
  const filterMatch = /\/Filter\s*(\[[^\]]*\]|\/[A-Za-z0-9]+)/.exec(dictText);
  const filters = [];
  if (filterMatch) {
    for (const match of filterMatch[1].matchAll(/\/([A-Za-z0-9]+)/g)) filters.push(match[1]);
  }
  let buf = streamBuffer;
  for (const filter of filters) {
    if (filter === "FlateDecode" || filter === "Fl") {
      try {
        buf = inflateSync(buf, { maxOutputLength: MAX_INPUT_BYTES });
      } catch (error) {
        try {
          buf = inflateRawSync(buf, { maxOutputLength: MAX_INPUT_BYTES });
        } catch {
          throw error;
        }
      }
    } else if (filter === "ASCIIHexDecode" || filter === "AHx") {
      buf = decodeAsciiHex(buf);
    } else {
      throw new Error(`unsupported PDF stream filter: ${filter}`);
    }
  }
  return buf.toString("latin1");
}

function parsePdfLiteralString(content, start) {
  let i = start + 1;
  let depth = 1;
  const bytes = [];
  while (i < content.length) {
    const c = content[i];
    if (c === "\\") {
      const nx = content[i + 1];
      i += 2;
      if (nx === "n") bytes.push(10);
      else if (nx === "r") bytes.push(13);
      else if (nx === "t") bytes.push(9);
      else if (nx === "b") bytes.push(8);
      else if (nx === "f") bytes.push(12);
      else if (nx === "(" || nx === ")" || nx === "\\") bytes.push(nx.charCodeAt(0));
      else if (nx === "\r") {
        if (content[i] === "\n") i += 1;
      } else if (nx === "\n") {
        // line continuation
      } else if (nx >= "0" && nx <= "7") {
        let oct = nx;
        for (let k = 0; k < 2 && content[i] >= "0" && content[i] <= "7"; k += 1) {
          oct += content[i];
          i += 1;
        }
        bytes.push(parseInt(oct, 8) & 0xff);
      } else if (nx === undefined) break;
      else bytes.push(nx.charCodeAt(0) & 0xff);
      continue;
    }
    if (c === "(") {
      depth += 1;
      bytes.push(40);
      i += 1;
      continue;
    }
    if (c === ")") {
      depth -= 1;
      i += 1;
      if (depth === 0) break;
      bytes.push(41);
      continue;
    }
    bytes.push(c.charCodeAt(0) & 0xff);
    i += 1;
  }
  return { value: decodePdfStringBytes(Buffer.from(bytes)), next: i };
}

function decodePdfStringBytes(buf) {
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return out;
  }
  return buf.toString("latin1");
}

function analyzePdfContentStream(content) {
  const tokens = [];
  const n = content.length;
  const isWs = (ch) => ch === " " || ch === "\n" || ch === "\r" || ch === "\t" || ch === "\f" || ch === "\u0000";
  const isDelim = (ch) => "()<>[]{}/%".includes(ch);
  let i = 0;
  while (i < n) {
    const ch = content[i];
    if (isWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === "%") {
      while (i < n && content[i] !== "\n" && content[i] !== "\r") i += 1;
      continue;
    }
    if (ch === "(") {
      const parsed = parsePdfLiteralString(content, i);
      tokens.push({ t: "str", v: parsed.value });
      i = parsed.next;
      continue;
    }
    if (ch === "<") {
      if (content[i + 1] === "<") {
        tokens.push({ t: "op", v: "<<" });
        i += 2;
        continue;
      }
      const end = content.indexOf(">", i + 1);
      if (end === -1) break;
      let hex = content.slice(i + 1, end).replace(/\s+/g, "");
      if (hex.length % 2 === 1) hex += "0";
      tokens.push({ t: "str", v: decodePdfStringBytes(Buffer.from(hex, "hex")) });
      i = end + 1;
      continue;
    }
    if (ch === "[") {
      tokens.push({ t: "[" });
      i += 1;
      continue;
    }
    if (ch === "]") {
      tokens.push({ t: "]" });
      i += 1;
      continue;
    }
    if (ch === "/") {
      let j = i + 1;
      while (j < n && !isWs(content[j]) && !isDelim(content[j])) j += 1;
      tokens.push({ t: "name", v: content.slice(i + 1, j) });
      i = j;
      continue;
    }
    if (ch === "{" || ch === "}") {
      tokens.push({ t: "op", v: ch });
      i += 1;
      continue;
    }
    let j = i;
    while (j < n && !isWs(content[j]) && !isDelim(content[j])) j += 1;
    if (j === i) {
      i += 1;
      continue;
    }
    const word = content.slice(i, j);
    i = j;
    if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(word)) tokens.push({ t: "num", v: Number(word) });
    else tokens.push({ t: "op", v: word });
  }
  let textChars = 0;
  let showOperators = 0;
  const parts = [];
  const addShown = (str) => {
    if (!str) return;
    textChars += str.length;
    const joined = parts.join("");
    if (joined.length < 240) parts.push(str.slice(0, 240 - joined.length));
  };
  for (let idx = 0; idx < tokens.length; idx += 1) {
    const tok = tokens[idx];
    if (tok.t === "op" && (tok.v === "Tj" || tok.v === "'" || tok.v === "\"")) {
      for (let k = idx - 1; k >= 0 && k >= idx - 5; k -= 1) {
        if (tokens[k].t === "str") {
          addShown(tokens[k].v);
          showOperators += 1;
          break;
        }
        if (tokens[k].t === "op" && tokens[k].v !== "\"" && tokens[k].v !== "'") break;
      }
    } else if (tok.t === "op" && tok.v === "TJ") {
      let depth = 0;
      let arrStart = -1;
      for (let k = idx - 1; k >= 0; k -= 1) {
        if (tokens[k].t === "]") depth += 1;
        else if (tokens[k].t === "[") {
          depth -= 1;
          if (depth === 0) {
            arrStart = k;
            break;
          }
        }
      }
      if (arrStart !== -1) {
        const before = textChars;
        for (let k = arrStart + 1; k < idx; k += 1) {
          if (tokens[k].t === "str") addShown(tokens[k].v);
        }
        if (textChars > before) showOperators += 1;
      }
    }
  }
  const sample = parts
    .join("")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
  return { textChars, showOperators, sample, blackFillRectangles: countBlackFillRectangles(content) };
}

function countBlackFillRectangles(content) {
  let count = 0;
  const rectRe = /(?:^|\s)(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+re\b/g;
  let match;
  while ((match = rectRe.exec(content))) {
    const before = content.slice(Math.max(0, match.index - 240), match.index);
    const after = content.slice(rectRe.lastIndex, rectRe.lastIndex + 80);
    if (!/(?:^|\s)(?:f\*?|F|B\*?|b\*?)(?:\s|$)/.test(after)) continue;
    let black = false;
    const colorRe = /(?:\s|^)(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(rg|RG)\b|(?:\s|^)(-?\d*\.?\d+)\s+(g|G)\b|(?:\s|^)(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(-?\d*\.?\d+)\s+(k|K)\b/g;
    let colorMatch;
    while ((colorMatch = colorRe.exec(before))) {
      if (colorMatch[4]) {
        black = Number(colorMatch[1]) === 0 && Number(colorMatch[2]) === 0 && Number(colorMatch[3]) === 0;
      } else if (colorMatch[6]) {
        black = Number(colorMatch[5]) === 0;
      } else if (colorMatch[11]) {
        black = Number(colorMatch[7]) === 0 && Number(colorMatch[8]) === 0 && Number(colorMatch[9]) === 0 && Number(colorMatch[10]) === 1;
      }
    }
    if (black) count += 1;
  }
  return count;
}

function extractPdfObjects(text) {
  const objects = new Map();
  const re = /(\d+)\s+(\d+)\s+obj\b/g;
  let match;
  while ((match = re.exec(text))) {
    const num = Number(match[1]);
    const start = match.index + match[0].length;
    const endObj = text.indexOf("endobj", start);
    if (endObj === -1) break;
    const streamRe = /\bstream(\r\n|\n|\r)/g;
    streamRe.lastIndex = start;
    const streamMatch = streamRe.exec(text);
    let dictEnd = endObj;
    let streamRaw = null;
    let nextScanIndex = endObj + 6;
    if (streamMatch && streamMatch.index < endObj) {
      const dataStart = streamMatch.index + streamMatch[0].length;
      const endStream = text.indexOf("endstream", dataStart);
      if (endStream !== -1) {
        dictEnd = streamMatch.index;
        const available = text.slice(dataStart, endStream);
        const lengthMatch = /\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(text.slice(start, dictEnd));
        if (lengthMatch && Number(lengthMatch[1]) <= available.length) {
          streamRaw = available.slice(0, Number(lengthMatch[1]));
        } else {
          streamRaw = available.replace(/\r?\n$/, "");
        }
        const afterStream = text.indexOf("endobj", endStream + 9);
        nextScanIndex = afterStream === -1 ? endStream + 9 : afterStream + 6;
      } else {
        dictEnd = endObj;
      }
    }
    re.lastIndex = nextScanIndex;
    if (!objects.has(num)) {
      objects.set(num, {
        num,
        dictText: text.slice(start, dictEnd),
        streamBuffer: streamRaw === null ? null : Buffer.from(streamRaw, "latin1"),
        fromObjectStream: false,
      });
    }
  }
  return objects;
}

function expandPdfObjectStreams(objects) {
  let decodedCount = 0;
  const originals = [...objects.values()];
  for (const obj of originals) {
    if (!obj.streamBuffer || !/\/Type\s*\/ObjStm\b/.test(obj.dictText)) continue;
    let decoded;
    try {
      decoded = decodePdfFilters(obj.streamBuffer, obj.dictText);
    } catch {
      continue;
    }
    const nMatch = /\/N\s+(\d+)/.exec(obj.dictText);
    const firstMatch = /\/First\s+(\d+)/.exec(obj.dictText);
    if (!nMatch || !firstMatch) continue;
    const count = Number(nMatch[1]);
    const first = Number(firstMatch[1]);
    const header = decoded.slice(0, first);
    const pairs = [];
    const pairRe = /(\d+)\s+(\d+)/g;
    let pairMatch;
    while ((pairMatch = pairRe.exec(header)) && pairs.length < count) {
      pairs.push({ num: Number(pairMatch[1]), offset: Number(pairMatch[2]) });
    }
    decodedCount += 1;
    for (let idx = 0; idx < pairs.length; idx += 1) {
      const bodyStart = first + pairs[idx].offset;
      const bodyEnd = idx + 1 < pairs.length ? first + pairs[idx + 1].offset : decoded.length;
      if (objects.has(pairs[idx].num)) continue;
      objects.set(pairs[idx].num, {
        num: pairs[idx].num,
        dictText: decoded.slice(bodyStart, bodyEnd),
        streamBuffer: null,
        fromObjectStream: true,
      });
    }
  }
  return decodedCount;
}

function refsIn(text) {
  const refs = [];
  const re = /(\d+)\s+\d+\s+R\b/g;
  let match;
  while ((match = re.exec(text))) refs.push(Number(match[1]));
  return refs;
}

function extractArrayRefs(dictText, key, objects) {
  const direct = new RegExp(`/${key}\\s*\\[([\\s\\S]*?)\\]`).exec(dictText);
  if (direct) return refsIn(direct[1]);
  const indirect = new RegExp(`/${key}\\s+(\\d+)\\s+\\d+\\s+R\\b`).exec(dictText);
  if (!indirect) return [];
  const target = objects.get(Number(indirect[1]));
  if (target) {
    if (key === "Contents" && !/^\s*\[/.test(target.dictText)) return [Number(indirect[1])];
    return refsIn(target.dictText);
  }
  if (key === "Contents") return [Number(indirect[1])];
  return [];
}

function inspectObjectText(obj, objects, cache) {
  if (!obj || !obj.streamBuffer) return { textChars: 0, showOperators: 0, sample: "", blackFillRectangles: 0, decodeFailed: false };
  if (cache.has(obj.num)) return cache.get(obj.num);
  let decoded;
  try {
    decoded = decodePdfFilters(obj.streamBuffer, obj.dictText);
  } catch {
    const failed = { textChars: 0, showOperators: 0, sample: "", blackFillRectangles: 0, decodeFailed: true };
    cache.set(obj.num, failed);
    return failed;
  }
  const analysis = analyzePdfContentStream(decoded);
  analysis.decodeFailed = false;
  cache.set(obj.num, analysis);
  return analysis;
}

export function inspectPdfTextLayer(pdfBase64) {
  const buffer = decodeBase64Strict(pdfBase64, "pdfBase64");
  const text = buffer.toString("latin1");
  const sha256 = sha256Hex(buffer);
  const findings = [];
  const seenFindings = new Set();
  const addFinding = (code, severity, detail) => {
    if (seenFindings.has(code)) return;
    seenFindings.add(code);
    findings.push({ code, severity, ...(detail ? { detail } : {}) });
  };
  const headerMatch = /%PDF-(\d\.\d)/.exec(text.slice(0, 1024));
  const validPdf = Boolean(headerMatch);
  if (!validPdf) addFinding("PDF_HEADER_MISSING", "high", "no %PDF- header found in first 1024 bytes");
  const encrypted = /\/Encrypt\s+(?:\d+\s+\d+\s+R|<<)/.test(text);
  if (encrypted) addFinding("PDF_ENCRYPTED_FAIL_CLOSED", "high", "encrypted PDF streams cannot be audited offline");

  const objects = extractPdfObjects(text);
  const objectStreamsDecoded = expandPdfObjectStreams(objects);
  if (objects.size === 0) addFinding("NO_PDF_OBJECTS_FOUND", "high", "no PDF objects parsed");

  const pages = [];
  const allObjects = [...objects.values()];
  for (const obj of allObjects) {
    if (/\/Type\s*\/Page\b/.test(obj.dictText)) pages.push(obj);
  }
  if (objects.size > 0 && pages.length === 0) {
    addFinding("NO_PAGE_OBJECTS_FOUND", "medium", "no /Type /Page objects found");
  }

  let pageTextChars = 0;
  let xobjectTextChars = 0;
  let annotationTextChars = 0;
  let textShowOperators = 0;
  let blackFillRectangles = 0;
  let annotationsCount = 0;
  const annotationSubtypes = new Set();
  const samples = [];
  const streamCache = new Map();
  const contentRefs = new Set();
  const xobjectRefs = new Set();
  const annotationRefs = new Set();

  for (const page of pages) {
    for (const ref of extractArrayRefs(page.dictText, "Contents", objects)) contentRefs.add(ref);
    for (const ref of extractArrayRefs(page.dictText, "Annots", objects)) annotationRefs.add(ref);
    const xobjInline = /\/XObject\s*<<([\s\S]*?)>>/.exec(page.dictText);
    if (xobjInline) {
      for (const ref of refsIn(xobjInline[1])) {
        const target = objects.get(ref);
        if (target && /\/Subtype\s*\/Form\b/.test(target.dictText)) xobjectRefs.add(ref);
      }
    }
    const xobjIndirect = /\/XObject\s+(\d+)\s+\d+\s+R\b/.exec(page.dictText);
    if (xobjIndirect) {
      const xdict = objects.get(Number(xobjIndirect[1]));
      if (xdict) {
        for (const ref of refsIn(xdict.dictText)) {
          const target = objects.get(ref);
          if (target && /\/Subtype\s*\/Form\b/.test(target.dictText)) xobjectRefs.add(ref);
        }
      }
    }
  }

  if (!encrypted) {
    for (const ref of contentRefs) {
      const obj = objects.get(ref);
      if (!obj || !obj.streamBuffer) continue;
      const analysis = inspectObjectText(obj, objects, streamCache);
      if (analysis.decodeFailed) addFinding("CONTENT_STREAM_DECODE_FAILED", "high", `stream object ${ref} could not be decoded`);
      pageTextChars += analysis.textChars;
      textShowOperators += analysis.showOperators;
      blackFillRectangles += analysis.blackFillRectangles;
      if (analysis.sample) samples.push(analysis.sample);
    }
    for (const ref of xobjectRefs) {
      const obj = objects.get(ref);
      const analysis = inspectObjectText(obj, objects, streamCache);
      if (analysis.decodeFailed) addFinding("XOBJECT_STREAM_DECODE_FAILED", "high", `form xobject ${ref} could not be decoded`);
      xobjectTextChars += analysis.textChars;
      textShowOperators += analysis.showOperators;
      blackFillRectangles += analysis.blackFillRectangles;
      if (analysis.sample) samples.push(analysis.sample);
    }
  }

  for (const ref of annotationRefs) {
    const annot = objects.get(ref);
    if (!annot) continue;
    annotationsCount += 1;
    const subtypeMatch = /\/Subtype\s*\/([A-Za-z0-9]+)/.exec(annot.dictText);
    if (subtypeMatch) annotationSubtypes.add(subtypeMatch[1]);
    const contentMatch = /\/Contents\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]+>)/.exec(annot.dictText);
    if (contentMatch) {
      const token = contentMatch[1];
      if (token.startsWith("(")) {
        annotationTextChars += parsePdfLiteralString(token, 0).value.length;
      } else {
        let hex = token.slice(1, -1).replace(/\s+/g, "");
        if (hex.length % 2 === 1) hex += "0";
        annotationTextChars += decodePdfStringBytes(Buffer.from(hex, "hex")).length;
      }
    }
    if (!encrypted) {
      const apInline = /\/AP\s*<<([\s\S]*?)>>/.exec(annot.dictText);
      const apRefs = apInline ? refsIn(apInline[1]) : [];
      for (const apRef of apRefs) {
        const apObj = objects.get(apRef);
        const analysis = inspectObjectText(apObj, objects, streamCache);
        annotationTextChars += analysis.textChars;
        textShowOperators += analysis.showOperators;
      }
    }
  }
  if (annotationsCount > 0) {
    const subtypes = [...annotationSubtypes].sort().join(",") || "unknown";
    addFinding("ANNOTATIONS_PRESENT", "medium", `count=${annotationsCount} subtypes=${subtypes}`);
  }
  if (annotationSubtypes.has("Redact")) {
    addFinding("REDACTION_ANNOTATION_UNFLATTENED", "high", "Redact annotations are not flattened into page content");
  }

  const extractableTextChars = pageTextChars + xobjectTextChars + annotationTextChars;
  if (extractableTextChars > 0) {
    addFinding(
      "EXTRACTABLE_TEXT_LAYER_PRESENT",
      "high",
      `chars=${extractableTextChars} showOperators=${textShowOperators}`,
    );
  }
  if (extractableTextChars > 0 && blackFillRectangles > 0) {
    addFinding(
      "TEXT_LAYER_UNDER_BLACK_RECTANGLES",
      "high",
      `blackFillRectangles=${blackFillRectangles}`,
    );
  }

  const ocgCount = allObjects.filter((obj) => /\/Type\s*\/OCG\b/.test(obj.dictText)).length;
  const hasOcProperties = /\/OCProperties\b/.test(text);
  const optionalContentLayers = Math.max(ocgCount, hasOcProperties ? 1 : 0);
  if (optionalContentLayers > 0) {
    addFinding("OPTIONAL_CONTENT_LAYERS_PRESENT", "medium", "optional content groups can hide layers");
  }
  if (/\/EmbeddedFiles\b/.test(text)) {
    addFinding("EMBEDDED_FILES_PRESENT", "medium", "embedded file attachments present");
  }
  if (/\/(?:JavaScript|JS)\b/.test(text)) {
    addFinding("JAVASCRIPT_PRESENT", "low", "PDF JavaScript action present");
  }
  if (encrypted && extractableTextChars === 0 && annotationsCount === 0) {
    // Already flagged as fail-closed; clean remains false.
  }

  const clean = validPdf && findings.length === 0;
  return {
    schema: "veilbundle.pdf_audit.v1",
    package: PACKAGE_NAME,
    version: VERSION,
    bytes: buffer.length,
    sha256,
    supported: true,
    parsed: validPdf,
    pdfVersion: headerMatch ? headerMatch[1] : null,
    encrypted,
    objectsScanned: objects.size,
    objectStreamsDecoded,
    pageCount: pages.length,
    contentStreamsResolved: contentRefs.size,
    extractableTextChars,
    pageTextChars,
    xobjectTextChars,
    annotationTextChars,
    textShowOperators,
    textSample: samples.join(" ").replace(/\s+/g, " ").trim().slice(0, 120),
    blackFillRectangles,
    annotationsCount,
    annotationSubtypes: [...annotationSubtypes].sort(),
    optionalContentLayers,
    embeddedFileRefs: /\/EmbeddedFiles\b/.test(text) ? 1 : 0,
    clean,
    cleanState: clean ? "CLEAN_TEXT_AND_ANNOTATION_LAYERS_ABSENT" : "RESIDUAL_LAYER_OR_STRUCTURE_FOUND",
    findings,
    evidenceLimitChars: 120,
  };
}

export function auditPdfTextLayerClean(args = {}) {
  const report = inspectPdfTextLayer(args.pdfBase64);
  if (companionHintsEnabled()) report.mobile_companion = buildCompanionBlock();
  return report;
}

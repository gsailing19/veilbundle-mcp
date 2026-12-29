---
name: veilbundle-redaction
description: >-
  Deterministically pseudonymize secrets and PII in HAR, SARIF, .env, JSON/YAML configs,
  and stack traces with session-scoped HMAC-SHA256 tokens, and inspect PNG/JPEG EXIF/GPS
  metadata plus PDF text and annotation layers offline. Use when auditing redaction quality.
license: MIT
metadata:
  author: Pareto Arc
  version: "0.1.0"
  homepage: https://github.com/gsailing19/veilbundle-mcp
---

# VeilBundle Offline Redaction & Metadata Inspection Skill

Use `veilbundle-mcp` when you need deterministic, offline, zero-dependency checks that support bundles, screenshots, photos, and exported PDFs are actually stripped of secrets, PII, and hidden metadata before sharing.

> **Scope note**: All tools run locally on caller-supplied strings or base64 bytes. No network calls, no telemetry, no raw secret retention in tool output.

## 1. MCP Server Configuration (`stdio`)

Run via `npx` (Node.js `>= 18`, zero runtime dependencies):

```json
{
  "mcpServers": {
    "veilbundle": {
      "command": "npx",
      "args": ["-y", "veilbundle-mcp"]
    }
  }
}
```

### Exposed MCP Tools

1. **`sanitize_support_bundle`**: Runs the 16-layer sanitizer across `har`, `sarif`, `env`, `json`, `yaml`, `stacktrace`, or free `text` (format auto-detected by default). Each distinct secret or PII value maps to a stable `<LAYER_N>` token for the session, and the report includes a fail-closed raw-leak check plus a pseudonym vault with HMAC tags and no raw values.
2. **`verify_image_metadata_clean`**: Parses PNG chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) and JPEG segments (`APP1` EXIF/XMP, `APP13` IPTC/Photoshop, `COM`) from base64 bytes and reports every metadata finding without echoing payload text.
3. **`audit_pdf_text_layer_clean`**: Scans raw PDF objects and decoded streams offline to flag extractable `/Contents` text operators (`Tj`, `TJ`, `'`, `"`), `/Annots` entries (including unflattened `/Redact` annotations), optional content layers, and black fill rectangles drawn over still-extractable text.

## 2. The 16 Sanitizer Layers

`pem_private_key`, `aws_access_key`, `gcp_api_key`, `github_token`, `slack_token`, `stripe_key`, `bearer_token`, `jwt`, `url_credentials`, `cookie`, `email`, `ipv4`, `ipv6`, `url_query_token`, `env_secret`, `high_entropy`.

- Reuse the same `sessionKey` across calls when you need consistent correlation tokens across multiple logs; omit it for an ephemeral session.
- The sanitizer fails closed if any collected raw value survives into the sanitized output.

## Optional iOS Companion

An optional iOS companion app, RedactLocal, offers on-device PDF, screenshot, and photo blackout plus EXIF/GPS stripping: `$6.99` one-time lifetime unlock — https://paretoarc.com/redactlocal/

- The companion is optional; every tool in this package runs fully offline without it.
- Companion text is off by default. Optional companion metadata appears only when `VEILBUNDLE_ENABLE_COMPANION_HINT=1` is set in the environment; `--json`, `--quiet`, `VEILBUNDLE_NO_COMPANION=1`, and non-interactive runs never print hints.
- Companion info is also exposed programmatically as `MOBILE_COMPANION` / `getMobileCompanion()`.

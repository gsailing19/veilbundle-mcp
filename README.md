# veilbundle-mcp

Zero-dependency, MIT-licensed ESM library and stdio MCP server for offline redaction audits:

- **16-layer deterministic sanitizer** for `.har`, `.sarif`, `.env`, JSON/YAML configs, stack traces, and logs.
- **PNG/JPEG metadata inspector** for EXIF, XMP, IPTC, and text chunks.
- **PDF text/annotation layer auditor** for exported redactions.

Node.js `>= 18`, pure JavaScript, no native modules, no runtime dependencies, no network access.

## Quick Start (MCP)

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

## Quick Start (Library)

```js
import { sanitizeSupportBundle, verifyImageMetadataClean, auditPdfTextLayerClean } from "veilbundle-mcp";

const report = sanitizeSupportBundle({
  format: "env",
  sessionKey: "repeatable-session",
  content: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nSUPPORT_EMAIL=analyst@example.com\n",
});
console.log(report.sanitizedContent);
// AWS_ACCESS_KEY_ID=<AWS_KEY_1>
// SUPPORT_EMAIL=<EMAIL_1>
```

## CLI

```bash
veilbundle-mcp --cli sanitize_support_bundle '{"format":"text","content":"Bearer abcdefghijklmnop"}'
veilbundle-mcp --cli verify_image_metadata_clean '{"imageBase64":"..."}' --json
veilbundle-mcp --cli audit_pdf_text_layer_clean '{"pdfBase64":"..."}' --quiet
veilbundle-mcp --list-tools
```

Optional companion info is off by default. Set `VEILBUNDLE_ENABLE_COMPANION_HINT=1` to opt in; `--json`, `--quiet`, and non-interactive pipes never print companion hints.

## Tool Reference

### `sanitize_support_bundle`

Inputs: `content` (string), `format` (`auto|har|sarif|env|json|yaml|stacktrace|text`, default `auto`), `sessionKey` (optional string), `includeVault` (default `true`).

Outputs: `sanitizedContent`, `format`, `sessionTag`, `stats.byLayer`, `rawLeakCheck.leaked === false`, and a pseudonym `vault` containing tokens, layer names, HMAC tags, and occurrence counts (never raw values).

### `verify_image_metadata_clean`

Inputs: `imageBase64` (PNG or JPEG). Outputs `format`, `supported`, `validStructure`, `clean`, `findings`, and keyword names only.

### `audit_pdf_text_layer_clean`

Inputs: `pdfBase64`. Outputs `clean`, `pageCount`, `extractableTextChars`, `textSample` (up to 120 characters of extractable text echoed as an audit sample to confirm whether a hidden text layer remains under redactions), `annotationsCount`, `blackFillRectangles`, `optionalContentLayers`, and `findings`.

## Optional iOS Companion

RedactLocal for iOS is an optional companion app for on-device PDF, screenshot, and photo blackout plus EXIF/GPS stripping: **$6.99 one-time lifetime unlock**. Link: https://paretoarc.com/redactlocal/

Every tool here runs fully offline without the companion, and companion text is off by default. Optional companion metadata appears only when `VEILBUNDLE_ENABLE_COMPANION_HINT=1` is set in the environment; `--json`, `--quiet`, `VEILBUNDLE_NO_COMPANION=1`, and non-interactive runs stay free of companion hints.

## License

MIT © 2026 Pareto Arc

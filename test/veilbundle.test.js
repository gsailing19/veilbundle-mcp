import test from "node:test";
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import {
  MAX_INPUT_BYTES,
  MOBILE_COMPANION,
  MOBILE_COMPANION_URL,
  SANITIZER_LAYERS,
  VeilBundleError,
  PseudonymVault,
  companionHintsEnabled,
  formatCompanionHint,
  getMobileCompanion,
  inspectImageMetadata,
  inspectPdfTextLayer,
  sanitizeSupportBundle,
  shouldShowCliCompanion,
  sha256Hex,
} from "../index.js";

// ---------------------------------------------------------------------------
// Synthetic fixtures (no real secrets or PII)
// ---------------------------------------------------------------------------

const SYNTHETIC_AWS_KEY = ["AK", "IA", "IOSFODNN7EXAMPLE"].join("");
const SYNTHETIC_GITHUB_TOKEN = ["gh", "p_", "a1b2c3d4e5".repeat(4)].join("");
const SYNTHETIC_STRIPE_KEY = ["sk", "live", "0123456789abcdef01234567"].join("_");
const SYNTHETIC_SLACK_TOKEN = ["xox", "b-", "123456789012-abcdefghijklmnop"].join("");
const SYNTHETIC_JWT = [
  "eyJhbGciOiJIUzI1NiJ9",
  "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");
const COMPANION_URL = ["https://paretoarc.com/", "redact", "local/"].join("");
const SYNTHETIC_PEM = [
  "-----BEGIN RSA PRIVATE KEY-----",
  "MIIEowIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
  "-----END RSA PRIVATE KEY-----",
].join("\n");

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc ^= buffer[i];
    for (let k = 0; k < 8; k += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "latin1");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([length, typeBuf, data, crcBuf]);
}

function makePng(extraChunks = []) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]);
  const idat = deflateSync(Buffer.from([0, 0, 0, 0, 0]));
  return Buffer.concat([
    signature,
    pngChunk("IHDR", ihdr),
    ...extraChunks,
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function jpegSegment(marker, payload) {
  const len = Buffer.alloc(2);
  len.writeUInt16BE(payload.length + 2, 0);
  return Buffer.concat([Buffer.from([0xff, marker]), len, payload]);
}

function makeJpeg(extraSegments = []) {
  const app0 = jpegSegment(0xe0, Buffer.from("JFIF\u0000\u0001\u0001\u0000\u0000\u0001\u0000\u0001\u0000\u0000", "latin1"));
  const sos = jpegSegment(0xda, Buffer.from([1, 1, 0, 0, 0x3f, 0]));
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    app0,
    ...extraSegments,
    sos,
    Buffer.from([0x00, 0x11, 0x22]),
    Buffer.from([0xff, 0xd9]),
  ]);
}

function pdfWithContents(content, extraPage = "", extraObjects = "") {
  const stream = content;
  const length = Buffer.byteLength(stream, "latin1");
  return Buffer.from(
    [
      "%PDF-1.4",
      "1 0 obj",
      "<< /Type /Catalog /Pages 2 0 R >>",
      "endobj",
      "2 0 obj",
      "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      "endobj",
      "3 0 obj",
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> ${extraPage} >>`,
      "endobj",
      "4 0 obj",
      `<< /Length ${length} >>`,
      "stream",
      stream,
      "endstream",
      "endobj",
      "5 0 obj",
      "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
      "endobj",
      extraObjects,
      "trailer",
      "<< /Root 1 0 R >>",
      "%%EOF",
      "",
    ].join("\n"),
    "latin1",
  );
}

// ---------------------------------------------------------------------------
// 16-layer sanitizer
// ---------------------------------------------------------------------------

test("layer catalog has exactly 16 distinct layers", () => {
  assert.equal(SANITIZER_LAYERS.length, 16);
  assert.equal(new Set(SANITIZER_LAYERS).size, 16);
});

test("sanitize env bundle masks secrets and PII with stable pseudonyms", () => {
  const content = [
    `AWS_ACCESS_KEY_ID=${SYNTHETIC_AWS_KEY}`,
    "SUPPORT_EMAIL=Analyst@Example.com",
    "DATABASE_URL=postgres://svc_user:s3cr3tPassValue@db.internal.example:5432/app",
    `GITHUB_TOKEN=${SYNTHETIC_GITHUB_TOKEN}`,
    `STRIPE_SECRET=${SYNTHETIC_STRIPE_KEY}`,
    `SLACK_TOKEN=${SYNTHETIC_SLACK_TOKEN}`,
    "SESSION_SECRET=plainSessionSecretValue",
    "CLIENT_IP=203.0.113.42",
    "CLIENT_IPV6=2001:db8:85a3::8a2e:370:7334",
    "CALLBACK=https://hooks.example.com/cb?token=queryTokenValue123&mode=test",
    "REQUEST_LOG=Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
  ].join("\n");
  const report = sanitizeSupportBundle({ content, format: "env", sessionKey: "test-session-env-1" });
  assert.equal(report.schema, "veilbundle.sanitize.v1");
  assert.equal(report.format, "env");
  assert.equal(report.rawLeakCheck.leaked, false);
  assert.match(report.sanitizedContent, /<AWS_KEY_1>/);
  assert.match(report.sanitizedContent, /<EMAIL_1>/);
  assert.match(report.sanitizedContent, /<URL_CRED_1>/);
  assert.match(report.sanitizedContent, /<GITHUB_TOKEN_1>/);
  assert.match(report.sanitizedContent, /<STRIPE_KEY_1>/);
  assert.match(report.sanitizedContent, /<SLACK_TOKEN_1>/);
  assert.match(report.sanitizedContent, /<ENV_SECRET_1>/);
  assert.match(report.sanitizedContent, /<IPV4_1>/);
  assert.match(report.sanitizedContent, /<IPV6_1>/);
  assert.match(report.sanitizedContent, /<QUERY_TOKEN_1>/);
  assert.match(report.sanitizedContent, /<BEARER_1>/);
  for (const raw of [
    SYNTHETIC_AWS_KEY,
    SYNTHETIC_GITHUB_TOKEN,
    SYNTHETIC_STRIPE_KEY,
    SYNTHETIC_SLACK_TOKEN,
    "s3cr3tPassValue",
    "plainSessionSecretValue",
    "queryTokenValue123",
    "Analyst@Example.com",
    "203.0.113.42",
    "2001:db8:85a3::8a2e:370:7334",
    "abcdefghijklmnopqrstuvwxyz012345",
  ]) {
    assert.equal(report.sanitizedContent.includes(raw), false, `raw value leaked: ${raw}`);
  }
  assert.equal(report.stats.byLayer.aws_access_key, 1);
  assert.equal(report.stats.byLayer.email, 1);
  assert.equal(report.stats.byLayer.url_credentials, 1);
  assert.equal(report.stats.byLayer.high_entropy, 0);
  for (const entry of report.vault) {
    assert.match(entry.pseudonym, /^<[A-Z0-9_]+_\d+>$/);
    assert.match(entry.hmacTag, /^[0-9a-f]{12}$/);
    assert.equal("value" in entry, false);
    assert.equal("raw" in entry, false);
  }
  assert.equal(report.vaultScope, "session");
  assert.equal("mobile_companion" in report, false);
});

test("same raw value maps to one pseudonym inside a call and correlates via session key", () => {
  const content = "email=dup@example.com owner=dup@example.com again=dup@example.com";
  const report = sanitizeSupportBundle({ content, format: "text", sessionKey: "test-session-dup-1" });
  assert.equal((report.sanitizedContent.match(/<EMAIL_1>/g) || []).length, 3);
  assert.equal(report.sanitizedContent.includes("<EMAIL_2>"), false);
  assert.equal(report.stats.uniquePseudonyms, 1);
  const second = sanitizeSupportBundle({ content: "other=dup@example.com", format: "text", sessionKey: "test-session-dup-1" });
  assert.match(second.sanitizedContent, /<EMAIL_1>/);
  const tagFirst = report.vault.find((entry) => entry.pseudonym === "<EMAIL_1>").hmacTag;
  const tagSecond = second.vault.find((entry) => entry.pseudonym === "<EMAIL_1>").hmacTag;
  assert.equal(tagFirst, tagSecond);
  const otherSession = sanitizeSupportBundle({ content, format: "text", sessionKey: "test-session-dup-2" });
  const tagOther = otherSession.vault.find((entry) => entry.pseudonym === "<EMAIL_1>").hmacTag;
  assert.notEqual(tagFirst, tagOther);
});

test("sanitizer handles PEM blocks, JWTs, cookies, IPv6, and high-entropy hex", () => {
  const content = [
    SYNTHETIC_PEM,
    `jwt=${SYNTHETIC_JWT}`,
    "Cookie: sid=abcdef0123456789; theme=dark",
    "host=2001:db8::1",
    "digest=0123456789abcdef0123456789abcdef01234567",
  ].join("\n");
  const report = sanitizeSupportBundle({ content, format: "text", sessionKey: "test-session-misc-1" });
  assert.match(report.sanitizedContent, /<PRIVATE_KEY_1>/);
  assert.match(report.sanitizedContent, /<JWT_1>/);
  assert.match(report.sanitizedContent, /<COOKIE_1>/);
  assert.match(report.sanitizedContent, /<IPV6_1>/);
  assert.match(report.sanitizedContent, /<HIGH_ENTROPY_1>/);
  assert.equal(report.sanitizedContent.includes("PRIVATE KEY"), false);
  assert.equal(report.sanitizedContent.includes("sid=abcdef0123456789"), false);
  assert.equal(report.sanitizedContent.includes("0123456789abcdef0123456789abcdef01234567"), false);
  assert.ok(report.stats.byLayer.pem_private_key >= 1);
  assert.ok(report.stats.byLayer.jwt >= 1);
  assert.ok(report.stats.byLayer.cookie >= 1);
  assert.ok(report.stats.byLayer.high_entropy >= 1);
});

test("B1: trailing token characters are fully redacted without suffix leaks", () => {
  const gcpKey = ["AI", "za", "AbCdEfGhIjKlMnOpQrStUvWxYz01234567", "-"].join("");
  const gcpReport = sanitizeSupportBundle({
    content: `GCP_KEY_VALUE=${gcpKey}`,
    format: "text",
    sessionKey: "b1-gcp-trailing-dash",
  });
  assert.equal(gcpReport.sanitizedContent, "GCP_KEY_VALUE=<GCP_KEY_1>");
  assert.equal(gcpReport.sanitizedContent.includes(gcpKey), false);
  assert.equal(gcpReport.sanitizedContent.includes("-"), false);
  assert.equal(gcpReport.sanitizedContent.endsWith(">"), true);
  assert.equal(gcpReport.rawLeakCheck.leaked, false);
  assert.ok(gcpReport.rawLeakCheck.checkedUniqueValues >= 1);

  const bearerCredential = "abcdefghijklmnopqrstuvwxyz012345==";
  const bearerReport = sanitizeSupportBundle({
    content: `Authorization: Bearer ${bearerCredential}`,
    format: "text",
    sessionKey: "b1-bearer-padding",
  });
  assert.equal(bearerReport.sanitizedContent, "Authorization: Bearer <BEARER_1>");
  assert.equal(bearerReport.sanitizedContent.includes("=="), false);
  assert.equal(bearerReport.sanitizedContent.includes(bearerCredential), false);
  assert.equal(bearerReport.rawLeakCheck.leaked, false);

  const jwtToken = `${SYNTHETIC_JWT}-`;
  const jwtReport = sanitizeSupportBundle({
    content: `jwt=${jwtToken}`,
    format: "text",
    sessionKey: "b1-jwt-trailing-dash",
  });
  assert.equal(jwtReport.sanitizedContent, "jwt=<JWT_1>");
  assert.equal(jwtReport.sanitizedContent.includes(jwtToken), false);
  assert.equal(jwtReport.sanitizedContent.includes("-"), false);
  assert.equal(jwtReport.rawLeakCheck.leaked, false);

  const slackToken = `${SYNTHETIC_SLACK_TOKEN}--`;
  const slackReport = sanitizeSupportBundle({
    content: `slack=${slackToken}`,
    format: "text",
    sessionKey: "b1-slack-trailing-dashes",
  });
  assert.equal(slackReport.sanitizedContent, "slack=<SLACK_TOKEN_1>");
  assert.equal(slackReport.sanitizedContent.includes("--"), false);
  assert.equal(slackReport.sanitizedContent.includes(slackToken), false);
  assert.equal(slackReport.rawLeakCheck.leaked, false);

  const gcpOauthToken = ["ya", "29.", "a".repeat(24), "-"].join("");
  const gcpOauthReport = sanitizeSupportBundle({
    content: `oauth=${gcpOauthToken}`,
    format: "text",
    sessionKey: "b1-oauth-trailing-dash",
  });
  assert.equal(gcpOauthReport.sanitizedContent, "oauth=<GCP_TOKEN_1>");
  assert.equal(gcpOauthReport.sanitizedContent.includes(gcpOauthToken), false);
  assert.equal(gcpOauthReport.sanitizedContent.includes("-"), false);
  assert.equal(gcpOauthReport.rawLeakCheck.leaked, false);

  const b64Body = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
  const b64SlashPad = `${b64Body}+/=`;
  const b64Dash = `${b64Body}+-`;
  const b64Report = sanitizeSupportBundle({
    content: `b64a=${b64SlashPad}\nb64b=${b64Dash}`,
    format: "text",
    sessionKey: "b1-base64-suffixes",
  });
  const b64Lines = b64Report.sanitizedContent.split("\n");
  assert.match(b64Lines[0], /^b64a=<HIGH_ENTROPY_\d+>$/);
  assert.match(b64Lines[1], /^b64b=<HIGH_ENTROPY_\d+>$/);
  for (const suffix of ["+/=", "+-", b64SlashPad, b64Dash]) {
    assert.equal(b64Report.sanitizedContent.includes(suffix), false, `residual base64 suffix: ${suffix}`);
  }
  assert.equal(b64Report.rawLeakCheck.leaked, false);
  assert.ok(b64Report.rawLeakCheck.checkedUniqueValues >= 2);
});

test("B1: compressed, IPv4-mapped, and bracketed URL IPv6 addresses redact completely", () => {
  const compressed = sanitizeSupportBundle({
    content: "ip=2001:db8:85a3::8a2e:370:7334",
    format: "text",
    sessionKey: "b1-ipv6-compressed",
  });
  assert.equal(compressed.sanitizedContent, "ip=<IPV6_1>");
  assert.equal(compressed.sanitizedContent.includes(":370:7334"), false);
  assert.equal(compressed.sanitizedContent.includes("7334"), false);
  assert.equal(compressed.rawLeakCheck.leaked, false);
  assert.ok(compressed.rawLeakCheck.checkedUniqueValues >= 1);

  const mapped = sanitizeSupportBundle({
    content: "ip=::ffff:192.0.2.128",
    format: "text",
    sessionKey: "b1-ipv6-mapped",
  });
  assert.equal(mapped.sanitizedContent, "ip=<IPV6_1>");
  assert.equal(mapped.sanitizedContent.includes(".0.2.128"), false);
  assert.equal(mapped.sanitizedContent.includes("192.0.2.128"), false);
  assert.equal(mapped.rawLeakCheck.leaked, false);

  const bracketedUrl = sanitizeSupportBundle({
    content: "url=http://[2001:db8:85a3::8a2e:370:7334]:8080/path",
    format: "text",
    sessionKey: "b1-ipv6-bracketed-url",
  });
  assert.equal(bracketedUrl.sanitizedContent, "url=http://[<IPV6_1>]:8080/path");
  assert.equal(bracketedUrl.sanitizedContent.includes("370"), false);
  assert.equal(bracketedUrl.sanitizedContent.includes("7334"), false);
  assert.equal(bracketedUrl.sanitizedContent.includes("2001:db8"), false);
  assert.equal(bracketedUrl.rawLeakCheck.leaked, false);
});

test("B1: rawLeakCheck detects full and fragment residual leaks without false positives", () => {
  const ipv6Vault = new PseudonymVault();
  ipv6Vault.tokenFor("ipv6", "2001:db8:85a3::8a2e:370:7334");
  assert.equal(ipv6Vault.rawLeakCheck("<IPV6_1>").leaked, false);
  const suffixCheck = ipv6Vault.rawLeakCheck("residual :370:7334 found");
  assert.equal(suffixCheck.leaked, true);
  assert.equal(suffixCheck.checkedUniqueValues, 1);
  assert.ok(suffixCheck.leaks.length >= 1);
  assert.equal(suffixCheck.leaks[0].matchType, "fragment");
  assert.throws(
    () => ipv6Vault.assertNoRawLeak("residual :370:7334"),
    (error) => error.code === "RAW_LEAK_DETECTED" && error.rawLeakCheck && error.rawLeakCheck.leaked === true,
  );
  assert.throws(
    () => ipv6Vault.assertNoRawLeak("full 2001:db8:85a3::8a2e:370:7334"),
    (error) => error.code === "RAW_LEAK_DETECTED",
  );

  const mappedVault = new PseudonymVault();
  mappedVault.tokenFor("ipv6", "::ffff:192.0.2.128");
  assert.equal(mappedVault.rawLeakCheck("<IPV6_1>").leaked, false);
  const mappedLeak = mappedVault.rawLeakCheck("leftover .0.2.128 here");
  assert.equal(mappedLeak.leaked, true);
  assert.ok(mappedLeak.leaks.some((leak) => leak.fragmentLength >= 8));

  const b64Vault = new PseudonymVault();
  const b64Raw = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=";
  b64Vault.tokenFor("high_entropy", b64Raw);
  assert.equal(b64Vault.rawLeakCheck("<HIGH_ENTROPY_1>").leaked, false);
  const b64Leak = b64Vault.rawLeakCheck("leftover 3456789+/= here");
  assert.equal(b64Leak.leaked, true);
  assert.ok(b64Leak.leaks[0].fragmentLength >= 10);

  const emailVault = new PseudonymVault();
  emailVault.tokenFor("email", "dev@example.com");
  assert.equal(emailVault.rawLeakCheck("see https://ci.example.com/run and <EMAIL_1>").leaked, false);
});

test("sanitize HAR structure-aware headers, cookies, query strings, and postData", () => {
  const har = {
    log: {
      version: "1.2",
      creator: { name: "synthetic-browser", version: "1.0" },
      entries: [
        {
          startedDateTime: "2026-12-01T00:00:00Z",
          request: {
            method: "POST",
            url: "https://api.example.com/v1/items?access_token=querySecretValue&page=2",
            headers: [
              { name: "Authorization", value: "Bearer harBearerSecretValue123" },
              { name: "Cookie", value: "session=harCookieSecretValue" },
              { name: "Accept", value: "application/json" },
            ],
            cookies: [{ name: "session", value: "cookieJarSecretValue" }],
            queryString: [
              { name: "access_token", value: "querySecretValue" },
              { name: "page", value: "2" },
            ],
            postData: {
              mimeType: "application/json",
              text: '{"email":"har@example.com","password":"harPasswordSecret"}',
            },
          },
          response: {
            status: 200,
            headers: [{ name: "Set-Cookie", value: "sid=responseCookieSecret; HttpOnly" }],
            content: { text: `contact har@example.com from 198.51.100.7 key ${SYNTHETIC_AWS_KEY}` },
          },
        },
      ],
    },
  };
  const report = sanitizeSupportBundle({
    content: JSON.stringify(har),
    format: "auto",
    sessionKey: "test-session-har-1",
  });
  assert.equal(report.format, "har");
  for (const raw of [
    "querySecretValue",
    "harBearerSecretValue123",
    "harCookieSecretValue",
    "cookieJarSecretValue",
    "harPasswordSecret",
    "responseCookieSecret",
    "har@example.com",
    "198.51.100.7",
    SYNTHETIC_AWS_KEY,
  ]) {
    assert.equal(report.sanitizedContent.includes(raw), false, `HAR leaked ${raw}`);
  }
  const parsed = JSON.parse(report.sanitizedContent);
  assert.match(parsed.log.entries[0].request.headers[0].value, /^Bearer <BEARER_\d+>$/);
  assert.match(parsed.log.entries[0].request.headers[1].value, /^<COOKIE_\d+>$/);
  assert.equal(parsed.log.entries[0].request.queryString[1].value, "2");
  assert.ok(report.stats.byLayer.bearer_token >= 1);
  assert.ok(report.stats.byLayer.cookie >= 2);
  assert.ok(report.stats.byLayer.url_query_token >= 1);
});

test("sanitize SARIF and YAML/stacktrace auto detection", () => {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "synthetic-scanner" } },
        results: [
          {
            ruleId: "SECRET",
            message: { text: `found ${SYNTHETIC_AWS_KEY} in build by dev@example.com from 192.0.2.55` },
            locations: [{ physicalLocation: { artifactLocation: { uri: "https://ci.example.com/run?token=uriSecretValue" } } }],
          },
        ],
      },
    ],
  };
  const sarifReport = sanitizeSupportBundle({ content: JSON.stringify(sarif), format: "auto", sessionKey: "test-session-sarif-1" });
  assert.equal(sarifReport.format, "sarif");
  assert.equal(sarifReport.sanitizedContent.includes(SYNTHETIC_AWS_KEY), false);
  assert.equal(sarifReport.sanitizedContent.includes("dev@example.com"), false);
  assert.equal(sarifReport.sanitizedContent.includes("uriSecretValue"), false);
  assert.match(sarifReport.sanitizedContent, /<AWS_KEY_1>/);

  const yaml = "service: billing\npassword: yamlPasswordSecret\nregion: us-east-1\n";
  const yamlReport = sanitizeSupportBundle({ content: yaml, sessionKey: "test-session-yaml-1" });
  assert.equal(yamlReport.format, "yaml");
  assert.equal(yamlReport.sanitizedContent.includes("yamlPasswordSecret"), false);
  assert.match(yamlReport.sanitizedContent, /password: <ENV_SECRET_1>/);

  const stack = "Error: auth failed for user@example.com\n    at handler (/app/src/auth.js:42:13)";
  const stackReport = sanitizeSupportBundle({ content: stack, sessionKey: "test-session-stack-1" });
  assert.equal(stackReport.format, "stacktrace");
  assert.equal(stackReport.sanitizedContent.includes("user@example.com"), false);
  assert.match(stackReport.sanitizedContent, /<EMAIL_1>/);
});

test("invalid inputs fail closed", () => {
  assert.throws(() => sanitizeSupportBundle({ content: 42 }), (error) => error instanceof VeilBundleError && error.code === "INVALID_INPUT");
  assert.throws(() => sanitizeSupportBundle({ content: "x", format: "har" }), (error) => error.code === "INVALID_JSON_DOCUMENT");
  assert.throws(() => sanitizeSupportBundle({ content: "{}", format: "sarif" }), (error) => error.code === "INVALID_SARIF_DOCUMENT");
  assert.throws(() => sanitizeSupportBundle({ content: "{}", format: "har" }), (error) => error.code === "INVALID_HAR_DOCUMENT");
  assert.throws(
    () => sanitizeSupportBundle({ content: "a".repeat(MAX_INPUT_BYTES + 1) }),
    (error) => error instanceof VeilBundleError && error.code === "INPUT_TOO_LARGE",
  );
  const vault = new PseudonymVault();
  const token = vault.tokenFor("email", "fail@example.com");
  assert.equal(vault.assertNoRawLeak(`value ${token}`), true);
  assert.throws(() => vault.assertNoRawLeak("leak fail@example.com"), (error) => error.code === "RAW_LEAK_DETECTED");
});

// ---------------------------------------------------------------------------
// Image metadata inspector
// ---------------------------------------------------------------------------

test("PNG without metadata chunks is clean", () => {
  const png = makePng();
  const report = inspectImageMetadata(png.toString("base64"));
  assert.equal(report.format, "png");
  assert.equal(report.supported, true);
  assert.equal(report.validStructure, true);
  assert.equal(report.clean, true);
  assert.equal(report.metadataSegments, 0);
  assert.deepEqual(report.findings, []);
  assert.equal(report.sha256, sha256Hex(png));
});

test("PNG tEXt, zTXt, iTXt, eXIf and tIME chunks are flagged without echoing values", () => {
  const chunks = [
    pngChunk("tEXt", Buffer.from("Author\u0000Hidden Author Value", "latin1")),
    pngChunk("zTXt", Buffer.concat([Buffer.from("Comment\u0000", "latin1"), Buffer.from([0]), deflateSync(Buffer.from("secret ztxt content"))])),
    pngChunk("iTXt", Buffer.from("Description\u0000\u0000\u0000en\u0000\u0000Hello iTXt", "latin1")),
    pngChunk("eXIf", Buffer.from("Exif\u0000\u0000MM\u0000*\u0000\u0000\u0000\u0008GPSLatitude", "latin1")),
    pngChunk("tIME", Buffer.from([0x07, 0xea, 12, 26, 3, 0, 0])),
  ];
  const report = inspectImageMetadata(makePng(chunks).toString("base64"));
  assert.equal(report.format, "png");
  assert.equal(report.clean, false);
  assert.equal(report.validStructure, true);
  const codes = report.findings.map((finding) => finding.code);
  assert.ok(codes.includes("PNG_TEXT_CHUNK"));
  assert.ok(codes.includes("PNG_ZTXT_CHUNK"));
  assert.ok(codes.includes("PNG_ITXT_CHUNK"));
  assert.ok(codes.includes("PNG_EXIF_CHUNK"));
  assert.ok(codes.includes("PNG_TIME_CHUNK"));
  assert.ok(codes.includes("RAW_EXIF_MARKER"));
  assert.ok(codes.includes("RAW_GPS_LATITUDE_TAG"));
  assert.deepEqual(report.textKeywords.sort(), ["Author", "Comment", "Description"]);
  const json = JSON.stringify(report);
  assert.equal(json.includes("Hidden Author Value"), false);
  assert.equal(json.includes("secret ztxt content"), false);
});

test("JPEG without EXIF/XMP/IPTC/COM is clean; APP1 metadata is flagged", () => {
  const clean = makeJpeg();
  const cleanReport = inspectImageMetadata(clean.toString("base64"));
  assert.equal(cleanReport.format, "jpeg");
  assert.equal(cleanReport.clean, true);
  assert.equal(cleanReport.validStructure, true);
  assert.deepEqual(cleanReport.findings, []);

  const exifPayload = Buffer.concat([
    Buffer.from("Exif\u0000\u0000", "latin1"),
    Buffer.from("MM\u0000*\u0000\u0000\u0000\u0008GPSLatitude=48.8584", "latin1"),
  ]);
  const exifReport = inspectImageMetadata(makeJpeg([jpegSegment(0xe1, exifPayload)]).toString("base64"));
  assert.equal(exifReport.clean, false);
  const exifCodes = exifReport.findings.map((finding) => finding.code);
  assert.ok(exifCodes.includes("JPEG_APP1_EXIF"));
  assert.ok(exifCodes.includes("JPEG_EXIF_GPS_TAGS"));
  assert.ok(exifCodes.includes("RAW_EXIF_MARKER"));

  const xmpPayload = Buffer.from("http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta/>", "latin1");
  const xmpReport = inspectImageMetadata(makeJpeg([jpegSegment(0xe1, xmpPayload)]).toString("base64"));
  assert.ok(xmpReport.findings.some((finding) => finding.code === "JPEG_APP1_XMP"));

  const iptcReport = inspectImageMetadata(makeJpeg([jpegSegment(0xed, Buffer.from("Photoshop 3.0\u00008BIM", "latin1"))]).toString("base64"));
  assert.ok(iptcReport.findings.some((finding) => finding.code === "JPEG_APP13_IPTC_PHOTOSHOP"));

  const comReport = inspectImageMetadata(makeJpeg([jpegSegment(0xfe, Buffer.from("taken by someone", "latin1"))]).toString("base64"));
  assert.ok(comReport.findings.some((finding) => finding.code === "JPEG_COM_COMMENT"));
});

test("PNG and JPEG trailing bytes after end markers are flagged as findings", () => {
  const pngTrailingData = Buffer.from("TRAILING-PNG-DATA", "latin1");
  const pngReport = inspectImageMetadata(Buffer.concat([makePng(), pngTrailingData]).toString("base64"));
  assert.equal(pngReport.format, "png");
  assert.ok(pngReport.trailingBytes > 0);
  assert.equal(pngReport.trailingBytes, pngTrailingData.length);
  assert.ok(pngReport.findings.length > 0);
  assert.equal(pngReport.clean, false);
  const pngTrailing = pngReport.findings.find(
    (finding) => finding.type === "trailing_bytes" || finding.code.includes("TRAILING"),
  );
  assert.ok(pngTrailing);
  assert.equal(pngTrailing.bytes, pngTrailingData.length);
  assert.equal(pngReport.metadataSegments, 0);

  const jpegTrailingData = Buffer.from("TRAILING-JPEG-DATA", "latin1");
  const jpegReport = inspectImageMetadata(Buffer.concat([makeJpeg(), jpegTrailingData]).toString("base64"));
  assert.equal(jpegReport.format, "jpeg");
  assert.ok(jpegReport.trailingBytes > 0);
  assert.equal(jpegReport.trailingBytes, jpegTrailingData.length);
  assert.ok(jpegReport.findings.length > 0);
  assert.equal(jpegReport.clean, false);
  const jpegTrailing = jpegReport.findings.find(
    (finding) => finding.type === "trailing_bytes" || finding.code.includes("TRAILING"),
  );
  assert.ok(jpegTrailing);
  assert.equal(jpegTrailing.bytes, jpegTrailingData.length);
  assert.equal(jpegReport.metadataSegments, 0);
});

test("image inspector handles unsupported, truncated, and invalid base64 inputs", () => {
  const gif = Buffer.from("GIF89a\u0001\u0000\u0001\u0000", "latin1");
  const unsupported = inspectImageMetadata(gif.toString("base64"));
  assert.equal(unsupported.supported, false);
  assert.equal(unsupported.clean, false);
  assert.equal(unsupported.cleanState, "UNSUPPORTED_FORMAT");

  const truncated = inspectImageMetadata(makePng().subarray(0, 20).toString("base64"));
  assert.equal(truncated.validStructure, false);
  assert.equal(truncated.clean, false);

  const truncatedJpeg = inspectImageMetadata(makeJpeg().subarray(0, 12).toString("base64"));
  assert.equal(truncatedJpeg.validStructure, false);
  assert.equal(truncatedJpeg.clean, false);

  assert.throws(() => inspectImageMetadata("not base64!!"), (error) => error.code === "INVALID_BASE64");
  assert.throws(() => inspectImageMetadata(""), (error) => error.code === "INVALID_BASE64");
});

// ---------------------------------------------------------------------------
// PDF text-layer auditor
// ---------------------------------------------------------------------------

test("minimal PDF with empty contents is clean", () => {
  const pdf = Buffer.from(
    [
      "%PDF-1.4",
      "1 0 obj",
      "<< /Type /Catalog /Pages 2 0 R >>",
      "endobj",
      "2 0 obj",
      "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      "endobj",
      "3 0 obj",
      "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
      "endobj",
      "4 0 obj",
      "<< /Length 0 >>",
      "stream",
      "",
      "endstream",
      "endobj",
      "5 0 obj",
      "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
      "endobj",
      "trailer",
      "<< /Root 1 0 R >>",
      "%%EOF",
      "",
    ].join("\n"),
    "latin1",
  );
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.schema, "veilbundle.pdf_audit.v1");
  assert.equal(report.parsed, true);
  assert.equal(report.pageCount, 1);
  assert.equal(report.extractableTextChars, 0);
  assert.equal(report.annotationsCount, 0);
  assert.equal(report.clean, true);
  assert.deepEqual(report.findings, []);
});

test("PDF with extractable Tj text is flagged with a bounded text sample", () => {
  const pdf = pdfWithContents("BT /F1 12 Tf 72 720 Td (Top Secret Claim Text) Tj ET");
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.clean, false);
  assert.equal(report.extractableTextChars, "Top Secret Claim Text".length);
  assert.equal(report.textShowOperators, 1);
  assert.equal(report.textSample, "Top Secret Claim Text");
  assert.ok(report.findings.some((finding) => finding.code === "EXTRACTABLE_TEXT_LAYER_PRESENT"));
});

test("PDF TJ arrays and hex strings are counted as extractable text", () => {
  const hex = Buffer.from("HexSecret", "latin1").toString("hex");
  const pdf = pdfWithContents(`BT [(Array) -120 (Text)] TJ <${hex}> Tj ET`);
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.extractableTextChars, "Array".length + "Text".length + "HexSecret".length);
  assert.equal(report.textShowOperators, 2);
  assert.equal(report.clean, false);
});

test("PDF FlateDecode content stream text is detected", () => {
  const content = "BT (Compressed Secret Text) Tj ET";
  const compressed = deflateSync(Buffer.from(content, "latin1")).toString("latin1");
  const pdf = Buffer.from(
    [
      "%PDF-1.5",
      "1 0 obj",
      "<< /Type /Catalog /Pages 2 0 R >>",
      "endobj",
      "2 0 obj",
      "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      "endobj",
      "3 0 obj",
      "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
      "endobj",
      "4 0 obj",
      `<< /Length ${compressed.length} /Filter /FlateDecode >>`,
      "stream",
      compressed,
      "endstream",
      "endobj",
      "trailer",
      "<< /Root 1 0 R >>",
      "%%EOF",
      "",
    ].join("\n"),
    "latin1",
  );
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.clean, false);
  assert.equal(report.extractableTextChars, content.length - "BT () Tj ET".length);
  assert.equal(report.textSample, "Compressed Secret Text");
});

test("PDF annotations, redaction annotations, and optional content layers are flagged", () => {
  const annots = [
    "6 0 obj",
    "<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Contents (Reviewer Note) >>",
    "endobj",
    "7 0 obj",
    "<< /Type /Annot /Subtype /Redact /Rect [0 0 20 20] >>",
    "endobj",
  ].join("\n");
  const pdf = pdfWithContents("0 0 100 100 re f", "/Annots [6 0 R 7 0 R]", annots);
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.annotationsCount, 2);
  assert.equal(report.annotationTextChars, "Reviewer Note".length);
  assert.equal(report.clean, false);
  const codes = report.findings.map((finding) => finding.code);
  assert.ok(codes.includes("ANNOTATIONS_PRESENT"));
  assert.ok(codes.includes("REDACTION_ANNOTATION_UNFLATTENED"));
  assert.ok(codes.includes("EXTRACTABLE_TEXT_LAYER_PRESENT"));
  assert.deepEqual(report.annotationSubtypes, ["Redact", "Text"]);
});

test("PDF black rectangle under extractable text raises the specific finding", () => {
  const content = "0 0 0 rg 10 10 80 40 re f BT /F1 9 Tf 12 12 Td (Visible Behind Black Box) Tj ET";
  const pdf = pdfWithContents(content);
  const report = inspectPdfTextLayer(pdf.toString("base64"));
  assert.equal(report.blackFillRectangles, 1);
  assert.equal(report.extractableTextChars, "Visible Behind Black Box".length);
  const codes = report.findings.map((finding) => finding.code);
  assert.ok(codes.includes("TEXT_LAYER_UNDER_BLACK_RECTANGLES"));
  assert.ok(codes.includes("EXTRACTABLE_TEXT_LAYER_PRESENT"));
  assert.equal(report.clean, false);
});

test("PDF encrypted, optional content and non-PDF inputs fail closed", () => {
  const base = pdfWithContents("BT (X) Tj ET");
  const withEncrypt = Buffer.concat([base, Buffer.from("\ntrailer\n<< /Encrypt 9 0 R >>\n%%EOF\n", "latin1")]);
  const encrypted = inspectPdfTextLayer(withEncrypt.toString("base64"));
  assert.equal(encrypted.encrypted, true);
  assert.equal(encrypted.clean, false);
  assert.ok(encrypted.findings.some((finding) => finding.code === "PDF_ENCRYPTED_FAIL_CLOSED"));

  const withOcg = pdfWithContents("", "", "9 0 obj\n<< /Type /OCG /Name (Hidden Layer) >>\nendobj\n");
  const ocg = inspectPdfTextLayer(withOcg.toString("base64"));
  assert.ok(ocg.findings.some((finding) => finding.code === "OPTIONAL_CONTENT_LAYERS_PRESENT"));
  assert.equal(ocg.optionalContentLayers >= 1, true);

  const notPdf = inspectPdfTextLayer(Buffer.from("plain notes, not a PDF").toString("base64"));
  assert.equal(notPdf.parsed, false);
  assert.equal(notPdf.clean, false);
  assert.ok(notPdf.findings.some((finding) => finding.code === "PDF_HEADER_MISSING"));
  assert.throws(() => inspectPdfTextLayer("***"), (error) => error.code === "INVALID_BASE64");
});

// ---------------------------------------------------------------------------
// Optional companion metadata contract
// ---------------------------------------------------------------------------

test("mobile companion metadata is env-var opt-in, single-price one-time, and link-only", () => {
  const companion = getMobileCompanion();
  assert.equal(companion.product, "VeilBundle iOS Companion");
  assert.equal("appStoreId" in companion, false);
  assert.equal(companion.priceUsd, 6.99);
  assert.equal(companion.priceDisplay, "$6.99 one-time lifetime unlock");
  assert.equal(companion.url, COMPANION_URL);
  assert.equal(MOBILE_COMPANION_URL, companion.url);
  assert.equal(companion.url.includes("?pp" + "id="), false);
  const serialized = JSON.stringify(MOBILE_COMPANION).toLowerCase();
  const bannedTerms = [
    "14" + ".99",
    "month" + "ly",
    "year" + "ly",
    "3 " + "free",
    "pp" + "id",
    "veri" + "fied",
    "certi" + "fied",
    "guaran" + "teed",
    "utm_" + "source",
  ];
  for (const banned of bannedTerms) {
    assert.equal(serialized.includes(banned), false, `companion contains banned term ${banned}`);
  }
  assert.equal(new RegExp("[?&]" + "pp" + "id=").test(serialized), false);
  const hint = formatCompanionHint();
  assert.match(hint, /\$6\.99 one-time lifetime unlock/);
  assert.match(hint, new RegExp(COMPANION_URL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  const urls = hint.match(/https?:\/\/[^\s]+/g) || [];
  assert.deepEqual(urls, [COMPANION_URL]);
  assert.equal(hint.includes("?pp" + "id="), false);
  assert.equal(companionHintsEnabled({}), false);
  assert.equal(companionHintsEnabled({ VEILBUNDLE_ENABLE_COMPANION_HINT: "0" }), false);
  assert.equal(companionHintsEnabled({ VEILBUNDLE_ENABLE_COMPANION_HINT: "1" }), true);
  const enabledEnv = { VEILBUNDLE_ENABLE_COMPANION_HINT: "1" };
  assert.equal(shouldShowCliCompanion({ argv: [], env: {}, stdoutIsTTY: true, stderrIsTTY: true }), false);
  assert.equal(shouldShowCliCompanion({ argv: [], env: enabledEnv, stdoutIsTTY: true, stderrIsTTY: true }), true);
  assert.equal(shouldShowCliCompanion({ argv: ["--json"], env: enabledEnv, stdoutIsTTY: true, stderrIsTTY: true }), false);
  assert.equal(shouldShowCliCompanion({ argv: ["--quiet"], env: enabledEnv, stdoutIsTTY: true, stderrIsTTY: true }), false);
  assert.equal(
    shouldShowCliCompanion({
      argv: [],
      env: { ...enabledEnv, VEILBUNDLE_NO_COMPANION: "1" },
      stdoutIsTTY: true,
      stderrIsTTY: true,
    }),
    false,
  );
  assert.equal(shouldShowCliCompanion({ argv: [], env: enabledEnv, stdoutIsTTY: false, stderrIsTTY: false }), false);
  assert.equal(shouldShowCliCompanion({ argv: ["--json"], env: {}, stdoutIsTTY: true, stderrIsTTY: true }), false);
  assert.equal(shouldShowCliCompanion({ argv: ["--quiet"], env: {}, stdoutIsTTY: true, stderrIsTTY: true }), false);
  assert.equal(
    shouldShowCliCompanion({ argv: [], env: { VEILBUNDLE_NO_COMPANION: "1" }, stdoutIsTTY: true, stderrIsTTY: true }),
    false,
  );
  assert.equal(shouldShowCliCompanion({ argv: [], env: {}, stdoutIsTTY: false, stderrIsTTY: false }), false);
  assert.equal(shouldShowCliCompanion({ argv: [], env: {}, stdoutIsTTY: true, stderrIsTTY: true }), false);
  const previous = process.env.VEILBUNDLE_ENABLE_COMPANION_HINT;
  try {
    delete process.env.VEILBUNDLE_ENABLE_COMPANION_HINT;
    const withoutEnv = sanitizeSupportBundle({
      content: "email=<already>",
      format: "text",
      include_mobile_companion: true,
    });
    assert.equal("mobile_companion" in withoutEnv, false);
    process.env.VEILBUNDLE_ENABLE_COMPANION_HINT = "1";
    const withCompanion = sanitizeSupportBundle({
      content: "email=<already>",
      format: "text",
    });
    assert.equal("appStoreId" in withCompanion.mobile_companion, false);
    assert.equal(withCompanion.mobile_companion.priceUsd, 6.99);
    assert.equal(withCompanion.mobile_companion.url, COMPANION_URL);
  } finally {
    if (previous === undefined) delete process.env.VEILBUNDLE_ENABLE_COMPANION_HINT;
    else process.env.VEILBUNDLE_ENABLE_COMPANION_HINT = previous;
  }
});

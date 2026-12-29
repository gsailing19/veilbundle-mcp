import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, "..", "bin", "veilbundle-mcp.js");
const MAX_FRAME_BYTES = 4 * 1024 * 1024;

function runProcess(args, { input = "", env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        VEILBUNDLE_ENABLE_COMPANION_HINT: "",
        VEILBUNDLE_NO_COMPANION: "",
        ...env,
      },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
    child.stdin.end(input);
  });
}

function rpcExchange(messages, options = {}) {
  return runProcess([], { input: `${messages.map((m) => JSON.stringify(m)).join("\n")}\n`, ...options });
}

function parseLines(stdout) {
  return stdout
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function frame(payload) {
  const body = Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload), "utf8");
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii"), body]);
}

const LEGACY_APP_STORE_HOST = ["apps", "apple", "com"].join(".");
const LEGACY_APP_STORE_ID = ["6848", "962181"].join("");
const COMPANION_URL = ["https://paretoarc.com/", "redact", "local/"].join("");
const PROMO_TERMS = ["$6.99", "lifetime unlock", LEGACY_APP_STORE_HOST, LEGACY_APP_STORE_ID];
const SCHEMA_LEGACY_ARG = "include_mobile_companion";

function assertNoPromo(text, label) {
  const lower = text.toLowerCase();
  for (const term of PROMO_TERMS) {
    assert.equal(lower.includes(term), false, `${label} leaked promotional term ${term}: ${text}`);
  }
}

test("MCP stdio server completes initialize, notifications/initialized, tools/list, and tool calls", async () => {
  const messages = [
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test-client", version: "1.0" } },
    },
    { jsonrpc: "2.0", method: "notifications/initialized", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "sanitize_support_bundle",
        arguments: { content: "EMAIL=stdio@example.com", format: "env", sessionKey: "stdio-test-1" },
      },
    },
    { jsonrpc: "2.0", id: 4, method: "ping", params: {} },
  ];
  const result = await rpcExchange(messages);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, "");
  const responses = parseLines(result.stdout);
  assert.equal(responses.length, 4);
  const byId = new Map(responses.map((response) => [response.id, response]));
  assert.equal(byId.get(1).result.protocolVersion, "2024-11-05");
  assert.equal(byId.get(1).result.serverInfo.name, "veilbundle-mcp");
  assert.equal(byId.get(1).result.serverInfo.version, "0.1.0");
  const tools = byId.get(2).result.tools;
  assert.equal(tools.length, 3);
  assert.deepEqual(
    tools.map((tool) => tool.name),
    ["sanitize_support_bundle", "verify_image_metadata_clean", "audit_pdf_text_layer_clean"],
  );
  for (const tool of tools) {
    assert.equal(
      Object.prototype.hasOwnProperty.call(tool.inputSchema.properties || {}, SCHEMA_LEGACY_ARG),
      false,
      `${tool.name} must not expose ${SCHEMA_LEGACY_ARG}`,
    );
  }
  const call = byId.get(3).result;
  assert.equal(call.isError, false);
  const payload = JSON.parse(call.content[0].text);
  assert.equal(payload.sanitizedContent, "EMAIL=<EMAIL_1>");
  assert.equal("mobile_companion" in payload, false);
  assertNoPromo(call.content[0].text, "default MCP tool result");
  assert.deepEqual(byId.get(4).result, {});
});

test("MCP initialize negotiates all supported protocol versions and falls back to latest", async () => {
  const supportedVersions = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"];
  const messages = supportedVersions.map((protocolVersion, index) => ({
    jsonrpc: "2.0",
    id: 300 + index,
    method: "initialize",
    params: { protocolVersion, capabilities: {}, clientInfo: { name: "version-test", version: "1.0" } },
  }));
  messages.push({
    jsonrpc: "2.0",
    id: 350,
    method: "initialize",
    params: { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: { name: "future-test", version: "1.0" } },
  });
  messages.push({
    jsonrpc: "2.0",
    id: 351,
    method: "initialize",
    params: { capabilities: {}, clientInfo: { name: "missing-version-test", version: "1.0" } },
  });
  const result = await rpcExchange(messages);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, "");
  const byId = new Map(parseLines(result.stdout).map((response) => [response.id, response]));
  supportedVersions.forEach((protocolVersion, index) => {
    assert.equal(byId.get(300 + index).result.protocolVersion, protocolVersion);
  });
  assert.equal(byId.get(350).result.protocolVersion, "2026-07-28");
  assert.equal(byId.get(351).result.protocolVersion, "2026-07-28");
  assert.equal(byId.get(350).result.serverInfo.name, "veilbundle-mcp");
  assert.equal(byId.get(350).result.serverInfo.version, "0.1.0");
});

test("server/discover returns latest protocol metadata, capabilities, and tools", async () => {
  const result = await rpcExchange([
    { jsonrpc: "2.0", id: 401, method: "server/discover", params: {} },
    { jsonrpc: "2.0", id: 402, method: "tools/list", params: {} },
  ]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, "");
  const byId = new Map(parseLines(result.stdout).map((response) => [response.id, response]));
  const discover = byId.get(401).result;
  const toolsList = byId.get(402).result;
  assert.equal(discover.protocolVersion, "2026-07-28");
  assert.deepEqual(discover.supportedProtocolVersions, [
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
    "2026-07-28",
  ]);
  assert.deepEqual(discover.serverInfo, { name: "veilbundle-mcp", version: "0.1.0" });
  assert.deepEqual(discover.capabilities, { tools: { listChanged: false } });
  assert.deepEqual(discover.tools, toolsList.tools);
  assert.deepEqual(
    discover.tools.map((tool) => tool.name),
    ["sanitize_support_bundle", "verify_image_metadata_clean", "audit_pdf_text_layer_clean"],
  );
});

test("MCP stdio server supports Content-Length framing and errors", async () => {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list", params: {} });
  const framed = `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
  const result = await runProcess([], { input: framed });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, "");
  const response = JSON.parse(result.stdout.trim());
  assert.equal(response.id, 7);
  assert.equal(response.result.tools.length, 3);

  const errorResult = await rpcExchange([
    { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "missing_tool", arguments: {} } },
    { jsonrpc: "2.0", id: 9, method: "unknown/method", params: {} },
  ]);
  assert.equal(errorResult.code, 0, errorResult.stderr);
  assert.equal(errorResult.stderr, "");
  const errorResponses = parseLines(errorResult.stdout);
  assert.equal(errorResponses.find((r) => r.id === 8).error.code, -32602);
  assert.equal(errorResponses.find((r) => r.id === 9).error.code, -32601);
});

test("Content-Length framing slices UTF-8 byte lengths for CJK and emoji payloads", async () => {
  const multiByteText = "日志🔒✈️🧪 EMAIL=multi@example.com";
  assert.ok(Buffer.byteLength(JSON.stringify({ text: multiByteText }), "utf8") > JSON.stringify({ text: multiByteText }).length);
  const input = Buffer.concat([
    frame({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "客户端🔒✈️🧪", version: "1.0" },
      },
    }),
    frame({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "sanitize_support_bundle",
        arguments: { content: multiByteText, format: "text", sessionKey: "utf8-session" },
      },
    }),
    frame({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }),
  ]);
  const result = await runProcess([], { input });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, "");
  const responses = parseLines(result.stdout);
  assert.equal(responses.length, 3);
  const byId = new Map(responses.map((r) => [r.id, r]));
  assert.equal(byId.get(1).result.protocolVersion, "2024-11-05");
  const call = byId.get(2).result;
  assert.equal(call.isError, false);
  const payload = JSON.parse(call.content[0].text);
  assert.equal(payload.sanitizedContent.includes("日志🔒✈️🧪"), true);
  assert.equal(payload.sanitizedContent.includes("<EMAIL_1>"), true);
  assert.equal(payload.sanitizedContent.includes("multi@example.com"), false);
  assert.equal(byId.get(3).result.tools.length, 3);
});

test("oversized frames, long headers, and malformed JSON-RPC stay structured and recover", async () => {
  const ping = JSON.stringify({ jsonrpc: "2.0", id: 91, method: "ping", params: {} });
  const oversizedInput = Buffer.concat([
    Buffer.from(`Content-Length: ${MAX_FRAME_BYTES + 1}\r\n\r\n`, "ascii"),
    Buffer.alloc(MAX_FRAME_BYTES + 1, 0x20),
    Buffer.from(`${ping}\n`, "utf8"),
  ]);
  const oversized = await runProcess([], { input: oversizedInput });
  assert.equal(oversized.code, 0, oversized.stderr);
  assert.equal(oversized.stderr, "");
  const oversizedResponses = parseLines(oversized.stdout);
  assert.ok(oversizedResponses.some((r) => r.error && r.error.code === -32603), oversized.stdout);
  assert.deepEqual(oversizedResponses.find((r) => r.id === 91).result, {});

  const longHeader = Buffer.from(
    `Content-Length: 2\r\nX-Pad: ${"a".repeat(9000)}\r\n\r\n{}${ping}\n`,
    "utf8",
  );
  const longResult = await runProcess([], { input: longHeader });
  assert.equal(longResult.code, 0, longResult.stderr);
  assert.equal(longResult.stderr, "");
  const longResponses = parseLines(longResult.stdout);
  assert.ok(longResponses.some((r) => r.error && r.error.code === -32603), longResult.stdout);
  assert.deepEqual(longResponses.find((r) => r.id === 91).result, {});

  const malformedInput = [
    "{not valid json\n",
    "null\n",
    "[]\n",
    `${JSON.stringify({ jsonrpc: "2.0", id: 21, method: "tools/call", params: "not-an-object" })}\n`,
    `${JSON.stringify({ jsonrpc: "2.0", id: 22, method: "tools/call", params: { name: "sanitize_support_bundle", arguments: {} } })}\n`,
    `${JSON.stringify({ jsonrpc: "2.0", id: 23, method: "tools/call", params: { name: "sanitize_support_bundle", arguments: { content: 42 } } })}\n`,
  ].join("");
  const malformed = await runProcess([], { input: malformedInput });
  assert.equal(malformed.code, 0, malformed.stderr);
  assert.equal(malformed.stderr, "");
  const responses = parseLines(malformed.stdout);
  for (const response of responses) {
    if ("error" in response) {
      assert.ok([-32700, -32600, -32602, -32603].includes(response.error.code), JSON.stringify(response));
    } else {
      assert.equal(response.result.isError, true, JSON.stringify(response));
    }
  }
  const byId = new Map(responses.filter((r) => r.id !== null && r.id !== undefined).map((r) => [r.id, r]));
  assert.equal(byId.get(21).error.code, -32602);
  assert.equal(byId.get(22).result.isError, true);
  assert.equal(byId.get(23).result.isError, true);
  const nullErrors = responses.filter((r) => r.id === null && r.error);
  assert.ok(nullErrors.some((r) => r.error.code === -32700));
  assert.ok(nullErrors.some((r) => r.error.code === -32600));
});

test("MCP tool calls include companion metadata only with VEILBUNDLE_ENABLE_COMPANION_HINT=1", async () => {
  const call = {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: "sanitize_support_bundle",
      arguments: { content: "EMAIL=flag@example.com", format: "text", include_mobile_companion: true },
    },
  };
  const off = await rpcExchange([call]);
  assert.equal(off.code, 0, off.stderr);
  assert.equal(off.stderr, "");
  const offResponse = parseLines(off.stdout)[0];
  const offPayload = JSON.parse(offResponse.result.content[0].text);
  assert.equal("mobile_companion" in offPayload, false);
  assertNoPromo(offResponse.result.content[0].text, "env-off MCP tool result");

  const on = await rpcExchange([call], { env: { VEILBUNDLE_ENABLE_COMPANION_HINT: "1" } });
  assert.equal(on.code, 0, on.stderr);
  assert.equal(on.stderr, "");
  const onResponse = parseLines(on.stdout)[0];
  const onPayload = JSON.parse(onResponse.result.content[0].text);
  assert.equal("appStoreId" in onPayload.mobile_companion, false);
  assert.equal("url" in onPayload.mobile_companion, false);
  assert.equal(onPayload.mobile_companion.priceUsd, 6.99);
  assert.equal(onPayload.mobile_companion.priceDisplay, "$6.99 one-time lifetime unlock");
  const serialized = JSON.stringify(onPayload.mobile_companion).toLowerCase();
  assert.equal(serialized.includes(LEGACY_APP_STORE_HOST), false);
  assert.equal(serialized.includes(LEGACY_APP_STORE_ID), false);
  for (const banned of [
    "14" + ".99",
    "month" + "ly",
    "year" + "ly",
    "veri" + "fied",
    "certi" + "fied",
    "guaran" + "teed",
    "utm_" + "source",
    "redact" + "local",
    "pp" + "id",
  ]) {
    assert.equal(serialized.includes(banned), false, `companion metadata leaked banned term ${banned}`);
  }
});

test("CLI --json/--quiet/env suppression keeps stdout JSON and stderr clean", async () => {
  const argsJson = JSON.stringify({ content: "EMAIL=cli@example.com", format: "text", sessionKey: "cli-test-1" });
  for (const [flags, env] of [
    [["--cli", "sanitize_support_bundle", "--args", argsJson, "--json"], {}],
    [["--cli", "sanitize_support_bundle", "--args", argsJson, "--quiet"], {}],
    [["--cli", "sanitize_support_bundle", "--args", argsJson, "--json"], { VEILBUNDLE_NO_COMPANION: "1" }],
    [["--cli", "sanitize_support_bundle", "--args", argsJson], {}],
    [["--cli", "sanitize_support_bundle", "--args", argsJson, "--include-companion", "--json"], {}],
  ]) {
    const result = await runProcess(flags, { env });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stderr, "");
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.sanitizedContent, "EMAIL=<EMAIL_1>");
    assertNoPromo(result.stdout, "CLI stdout");
    assertNoPromo(result.stderr, "CLI stderr");
    assert.equal("mobile_companion" in payload, false);
  }

  for (const flags of [
    ["--cli", "sanitize_support_bundle", "--args", argsJson, "--json"],
    ["--cli", "sanitize_support_bundle", "--args", argsJson, "--quiet"],
    ["--cli", "sanitize_support_bundle", "--args", argsJson],
  ]) {
    const result = await runProcess(flags, { env: { VEILBUNDLE_ENABLE_COMPANION_HINT: "1" } });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stderr, "");
    const payload = JSON.parse(result.stdout);
    assert.equal("mobile_companion" in payload, false);
    assertNoPromo(result.stdout, "env-on machine CLI stdout");
  }

  for (const flags of [
    ["--cli", "sanitize_support_bundle", "--args", argsJson, "--include-companion", "--json"],
    ["--cli", "sanitize_support_bundle", "--args", argsJson, "--include-companion", "--quiet"],
  ]) {
    const explicit = await runProcess(flags, { env: { VEILBUNDLE_ENABLE_COMPANION_HINT: "1" } });
    assert.equal(explicit.code, 0, explicit.stderr);
    assert.equal(explicit.stderr, "");
    const payload = JSON.parse(explicit.stdout);
    assert.equal(payload.mobile_companion.priceUsd, 6.99);
    assert.equal(payload.mobile_companion.url, COMPANION_URL);
    assert.equal(payload.mobile_companion.url.includes("?pp" + "id="), false);
    assert.equal("appStoreId" in payload.mobile_companion, false);
    assert.equal(JSON.stringify(payload).includes(LEGACY_APP_STORE_HOST), false);
    assert.equal(JSON.stringify(payload).includes(LEGACY_APP_STORE_ID), false);
  }
});

test("CLI --list-tools and --version are clean JSON/text", async () => {
  const list = await runProcess(["--list-tools"]);
  assert.equal(list.code, 0, list.stderr);
  assert.equal(list.stderr, "");
  const payload = JSON.parse(list.stdout);
  assert.equal(payload.package, "veilbundle-mcp");
  assert.equal(payload.tools.length, 3);
  assertNoPromo(list.stdout, "--list-tools stdout");
  for (const tool of payload.tools) {
    assert.equal(
      Object.prototype.hasOwnProperty.call(tool.inputSchema.properties || {}, SCHEMA_LEGACY_ARG),
      false,
    );
  }

  const version = await runProcess(["--version"]);
  assert.equal(version.code, 0);
  assert.equal(version.stdout.trim(), "0.1.0");
  assert.equal(version.stderr, "");
});

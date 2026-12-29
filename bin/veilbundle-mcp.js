#!/usr/bin/env node
/**
 * veilbundle-mcp — stdio MCP server + one-shot CLI.
 * Zero runtime dependencies. Node.js >= 18 ES module.
 */

import {
  PACKAGE_NAME,
  VERSION,
  companionHintsEnabled,
  formatCompanionHint,
  shouldShowCliCompanion,
  sanitizeSupportBundle,
  verifyImageMetadataClean,
  auditPdfTextLayerClean,
} from "../index.js";

const SERVER_NAME = "veilbundle-mcp";
const LATEST_PROTOCOL_VERSION = "2026-07-28";
const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  "2024-11-05",
  "2025-03-26",
  "2025-06-18",
  "2025-11-25",
  "2026-07-28",
]);
const SUPPORTED_PROTOCOL_VERSION_SET = new Set(SUPPORTED_PROTOCOL_VERSIONS);

const TOOLS = [
  {
    name: "sanitize_support_bundle",
    description:
      "Deterministic 16-layer offline secret and PII pseudonymizer for HAR, SARIF, .env, JSON/YAML configs, stack traces, and logs. Emits session-scoped HMAC-SHA256 pseudonyms such as <AWS_KEY_1> and <EMAIL_1> with a fail-closed raw-leak check.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "Raw text or serialized document to sanitize." },
        format: {
          type: "string",
          enum: ["auto", "har", "sarif", "env", "json", "yaml", "stacktrace", "text"],
          default: "auto",
        },
        sessionKey: { type: "string", description: "Optional repeatable session key for stable correlation tokens." },
        includeVault: { type: "boolean", default: true },
      },
      required: ["content"],
      additionalProperties: false,
    },
  },
  {
    name: "verify_image_metadata_clean",
    description:
      "Offline binary PNG and JPEG metadata inspector. Reports tEXt/iTXt/zTXt/eXIf/tIME chunks, APP1 EXIF/XMP, APP13 IPTC/Photoshop, and COM comments without echoing payload values.",
    inputSchema: {
      type: "object",
      properties: {
        imageBase64: { type: "string", description: "Base64-encoded PNG or JPEG bytes." },
      },
      required: ["imageBase64"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_pdf_text_layer_clean",
    description:
      "Offline PDF byte/stream auditor for extractable /Contents text operators (Tj, TJ, ', \"), /Annots entries, unflattened /Redact annotations, optional content layers, and black fill rectangles over text.",
    inputSchema: {
      type: "object",
      properties: {
        pdfBase64: { type: "string", description: "Base64-encoded PDF bytes." },
      },
      required: ["pdfBase64"],
      additionalProperties: false,
    },
  },
];

const TOOL_HANDLERS = {
  sanitize_support_bundle: (args) => sanitizeSupportBundle(args),
  verify_image_metadata_clean: (args) => verifyImageMetadataClean(args),
  audit_pdf_text_layer_clean: (args) => auditPdfTextLayerClean(args),
};

function toolError(code, message) {
  return { error: code, message };
}

function toMcpToolResult(result) {
  if (!result || typeof result !== "object" || Array.isArray(result)) return result;
  const companion = result.mobile_companion;
  if (!companion || typeof companion !== "object" || Array.isArray(companion)) return result;
  const { url: _omittedUrl, ...serializableCompanion } = companion;
  return { ...result, mobile_companion: serializableCompanion };
}

async function dispatchTool(name, args) {
  const handler = TOOL_HANDLERS[name];
  if (!handler) throw Object.assign(new Error(`Unknown tool: ${name}`), { code: "UNKNOWN_TOOL" });
  return handler(args && typeof args === "object" && !Array.isArray(args) ? args : {});
}

async function handleSingle(message) {
  if (message && message.__parseError) {
    return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } };
  }
  if (message && message.__protocolError) {
    return { jsonrpc: "2.0", id: null, error: message.__protocolError };
  }
  if (
    !message ||
    typeof message !== "object" ||
    Array.isArray(message) ||
    message.jsonrpc !== "2.0" ||
    typeof message.method !== "string"
  ) {
    return {
      jsonrpc: "2.0",
      id: message && typeof message === "object" && "id" in message ? message.id : null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  const isNotification = !("id" in message) || message.id === undefined;
  const { id, method, params } = message;
  if (params !== undefined && (params === null || typeof params !== "object" || Array.isArray(params))) {
    if (isNotification) return null;
    return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: params must be an object" } };
  }
  if (method === "initialize") {
    if (isNotification) return null;
    const requested = params && typeof params === "object" ? params.protocolVersion : undefined;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: SUPPORTED_PROTOCOL_VERSION_SET.has(requested) ? requested : LATEST_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: VERSION },
        instructions:
          "Offline redaction and metadata audit tools. All operations are local and deterministic; no network calls.",
      },
    };
  }
  if (method.startsWith("notifications/")) return null;
  if (method === "ping") {
    return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "server/discover") {
    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: LATEST_PROTOCOL_VERSION,
        supportedProtocolVersions: [...SUPPORTED_PROTOCOL_VERSIONS],
        serverInfo: { name: SERVER_NAME, version: VERSION },
        capabilities: { tools: { listChanged: false } },
        tools: TOOLS,
      },
    };
  }
  if (method === "tools/list") {
    if (isNotification) return null;
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }
  if (method === "tools/call") {
    if (isNotification) return null;
    const toolName = params && typeof params === "object" ? params.name : undefined;
    const args = params && typeof params === "object" ? params.arguments : undefined;
    if (typeof toolName !== "string" || !Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, toolName)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
      };
    }
    if (args !== undefined && (args === null || typeof args !== "object" || Array.isArray(args))) {
      return { jsonrpc: "2.0", id, error: { code: -32602, message: "arguments must be an object" } };
    }
    try {
      const result = await dispatchTool(toolName, args || {});
      const serializableResult = toMcpToolResult(result);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(serializableResult) }],
          structuredContent: serializableResult,
          isError: false,
        },
      };
    } catch (error) {
      const payload = toolError(error && error.code ? error.code : "TOOL_ERROR", error && error.message ? error.message : String(error));
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          isError: true,
        },
      };
    }
  }
  if (isNotification) return null;
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

async function handleMessage(message) {
  if (Array.isArray(message)) {
    if (message.length === 0) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: empty batch" } };
    }
    const responses = [];
    for (const item of message) {
      const response = await handleSingle(item);
      if (response) responses.push(response);
    }
    return responses.length ? responses : null;
  }
  return handleSingle(message);
}

function runMcpServer() {
  const MAX_FRAME_BYTES = 4 * 1024 * 1024;
  const MAX_HEADER_BYTES = 16 * 1024;
  const MAX_HEADER_LINE_BYTES = 8 * 1024;
  const MAX_HEADER_LINES = 32;
  const HEADER_TERMINATOR_CRLF = Buffer.from("\r\n\r\n", "ascii");
  const HEADER_TERMINATOR_LF = Buffer.from("\n\n", "ascii");
  let buffer = Buffer.alloc(0);
  let skipBytes = 0;
  let droppingHeader = false;
  let dropCarry = Buffer.alloc(0);
  let chain = Promise.resolve();
  const writeResponse = (response) => {
    if (response === null || response === undefined) return;
    if (Array.isArray(response)) {
      if (response.length) process.stdout.write(`${response.map((item) => JSON.stringify(item)).join("\n")}\n`);
      return;
    }
    process.stdout.write(`${JSON.stringify(response)}\n`);
  };
  const enqueue = (message) => {
    chain = chain
      .then(async () => {
        const response = await handleMessage(message);
        writeResponse(response);
      })
      .catch((error) => {
        writeResponse({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32603, message: error && error.message ? error.message : "Internal error" },
        });
      });
  };
  const protocolError = (code, message) => enqueue({ __protocolError: { code, message } });
  const findHeaderTerminator = (buf) => {
    const crlf = buf.indexOf(HEADER_TERMINATOR_CRLF);
    const lf = buf.indexOf(HEADER_TERMINATOR_LF);
    if (crlf !== -1 && (lf === -1 || crlf < lf)) return { start: crlf, end: crlf + 4 };
    if (lf !== -1) return { start: lf, end: lf + 2 };
    return null;
  };
  const lookLikeHeader = (buf) => {
    for (const prefix of ["content-length:", "content-type:"]) {
      const take = Math.min(buf.length, prefix.length);
      const head = buf.subarray(0, take).toString("latin1").toLowerCase();
      if (head === prefix.slice(0, take)) {
        return buf.length >= prefix.length ? "yes" : "maybe";
      }
    }
    return "no";
  };
  const skipDiscarded = (rest, skipCount) => {
    if (skipCount > 0 && rest.length <= skipCount) {
      skipBytes = skipCount - rest.length;
      buffer = Buffer.alloc(0);
    } else if (skipCount > 0) {
      buffer = rest.subarray(skipCount);
    } else {
      buffer = rest;
    }
  };
  const consumeHeader = () => {
    const term = findHeaderTerminator(buffer);
    if (!term) {
      if (buffer.length > MAX_HEADER_BYTES) {
        protocolError(-32603, `Header block exceeds ${MAX_HEADER_BYTES} bytes`);
        droppingHeader = true;
        dropCarry = buffer.subarray(Math.max(0, buffer.length - 3));
        buffer = Buffer.alloc(0);
      }
      return "break";
    }
    const headerLines = buffer.subarray(0, term.start).toString("latin1").split(/\r?\n/);
    const bodyStart = term.end;
    const headerTooLarge = bodyStart > MAX_HEADER_BYTES;
    const lineTooLong = headerLines.some((line) => line.length > MAX_HEADER_LINE_BYTES);
    const tooManyLines = headerLines.length > MAX_HEADER_LINES;
    let contentLength = null;
    let lengthMalformed = false;
    for (const line of headerLines) {
      const match = /^content-length\s*:\s*(.*)$/i.exec(line.trim());
      if (!match) continue;
      const value = match[1].trim();
      if (/^\d+$/.test(value)) contentLength = Number(value);
      else lengthMalformed = true;
    }
    const lengthInvalid = contentLength !== null && (!Number.isSafeInteger(contentLength) || contentLength < 0);
    if (lineTooLong || tooManyLines || headerTooLarge) {
      const reason = headerTooLarge
        ? `Header block exceeds ${MAX_HEADER_BYTES} bytes`
        : lineTooLong
          ? `Header line exceeds ${MAX_HEADER_LINE_BYTES} bytes`
          : `Header count exceeds ${MAX_HEADER_LINES} lines`;
      protocolError(-32603, reason);
      const skip = contentLength !== null && !lengthInvalid && contentLength <= MAX_FRAME_BYTES ? contentLength : 0;
      skipDiscarded(buffer.subarray(bodyStart), skip);
      return "continue";
    }
    if (lengthMalformed || lengthInvalid) {
      protocolError(-32700, "Invalid Content-Length header");
      skipDiscarded(buffer.subarray(bodyStart), 0);
      return "continue";
    }
    if (contentLength === null) {
      buffer = buffer.subarray(bodyStart);
      return "continue";
    }
    if (contentLength > MAX_FRAME_BYTES) {
      protocolError(-32603, `Frame exceeds ${MAX_FRAME_BYTES} bytes (Content-Length: ${contentLength})`);
      skipDiscarded(buffer.subarray(bodyStart), contentLength);
      return "continue";
    }
    if (buffer.length < bodyStart + contentLength) return "break";
    const body = buffer.subarray(bodyStart, bodyStart + contentLength);
    buffer = buffer.subarray(bodyStart + contentLength);
    try {
      enqueue(JSON.parse(body.toString("utf8")));
    } catch {
      enqueue({ __parseError: true });
    }
    return "continue";
  };
  const consume = () => {
    let progressed = true;
    while (progressed) {
      progressed = false;
      let start = 0;
      while (start < buffer.length && (buffer[start] === 0x0d || buffer[start] === 0x0a)) start += 1;
      if (start > 0) buffer = buffer.subarray(start);
      if (buffer.length === 0) break;
      const headerStatus = lookLikeHeader(buffer);
      if (headerStatus === "maybe") break;
      if (headerStatus === "yes") {
        if (consumeHeader() === "continue") {
          progressed = true;
          continue;
        }
        break;
      }
      const newline = buffer.indexOf(0x0a);
      if (newline === -1) {
        if (buffer.length > MAX_FRAME_BYTES) {
          protocolError(-32603, `Frame exceeds ${MAX_FRAME_BYTES} bytes`);
          buffer = Buffer.alloc(0);
        }
        break;
      }
      let lineBuf = buffer.subarray(0, newline);
      if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
        lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
      }
      buffer = buffer.subarray(newline + 1);
      progressed = true;
      if (lineBuf.length > MAX_FRAME_BYTES) {
        protocolError(-32603, `Frame exceeds ${MAX_FRAME_BYTES} bytes`);
        continue;
      }
      const line = lineBuf.toString("utf8");
      if (!line.trim()) continue;
      try {
        enqueue(JSON.parse(line));
      } catch {
        enqueue({ __parseError: true });
      }
    }
  };
  const appendChunk = (chunk) => {
    let data = chunk;
    if (skipBytes > 0) {
      if (data.length <= skipBytes) {
        skipBytes -= data.length;
        return;
      }
      data = data.subarray(skipBytes);
      skipBytes = 0;
    }
    if (droppingHeader) {
      const combined = dropCarry.length ? Buffer.concat([dropCarry, data]) : data;
      const term = findHeaderTerminator(combined);
      if (!term) {
        dropCarry = combined.subarray(Math.max(0, combined.length - 3));
        return;
      }
      droppingHeader = false;
      dropCarry = Buffer.alloc(0);
      data = combined.subarray(term.end);
      if (data.length === 0) return;
    }
    if (data.length === 0) return;
    buffer = buffer.length ? Buffer.concat([buffer, data]) : data;
    consume();
  };
  process.stdin.on("data", (chunk) => {
    appendChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  });
  process.stdin.on("end", () => {
    chain.then(() => {
      // Allow stdout to flush before natural exit.
      process.exitCode = 0;
    });
  });
  process.stdin.resume();
}

function printHelp() {
  process.stdout.write(
    [
      `${PACKAGE_NAME} ${VERSION} — offline redaction and metadata audit MCP server`,
      "",
      "Usage:",
      "  veilbundle-mcp                          Run MCP JSON-RPC 2.0 server over stdio",
      "  veilbundle-mcp --cli <tool> [json]      Invoke one tool and print JSON",
      "  veilbundle-mcp --list-tools             Print registered MCP tools as JSON",
      "  veilbundle-mcp --version                Print version",
      "",
      "Options:",
      "  --args <json>       Tool arguments when using --cli",
      "  --json              Machine-readable compact JSON output (suppresses companion hints)",
      "  --quiet             Suppress optional companion hint",
      "  --include-companion Include optional companion metadata when VEILBUNDLE_ENABLE_COMPANION_HINT=1",
      "",
      "Environment: companion info is off by default; set VEILBUNDLE_ENABLE_COMPANION_HINT=1 to opt in.",
      "",
    ].join("\n"),
  );
}

function parseCli(argv) {
  const opts = {
    cli: false,
    tool: null,
    argsJson: null,
    json: false,
    quiet: false,
    listTools: false,
    help: false,
    version: false,
    includeCompanion: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--cli") {
      opts.cli = true;
      if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) throw new Error("--cli requires a tool name");
      opts.tool = argv[(i += 1)];
    } else if (arg.startsWith("--cli=")) {
      opts.cli = true;
      opts.tool = arg.slice("--cli=".length);
    } else if (arg === "--args") {
      if (i + 1 >= argv.length) throw new Error("--args requires a JSON string");
      opts.argsJson = argv[(i += 1)];
    } else if (arg.startsWith("--args=")) {
      opts.argsJson = arg.slice("--args=".length);
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--quiet") {
      opts.quiet = true;
    } else if (arg === "--list-tools") {
      opts.listTools = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--version" || arg === "-v") {
      opts.version = true;
    } else if (arg === "--include-companion" || arg === "--companion") {
      opts.includeCompanion = true;
    } else if (opts.cli && opts.tool && opts.argsJson === null && arg.trimStart().startsWith("{")) {
      opts.argsJson = arg;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

async function runCli(opts) {
  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (opts.listTools) {
    process.stdout.write(
      `${JSON.stringify(
        {
          package: PACKAGE_NAME,
          version: VERSION,
          tools: TOOLS.map((tool) => ({ name: tool.name, description: tool.description, inputSchema: tool.inputSchema })),
        },
        null,
        2,
      )}\n`,
    );
    return;
  }
  if (!opts.cli || !opts.tool) {
    printHelp();
    throw new Error("CLI mode requires --cli <tool>");
  }
  if (!Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, opts.tool)) {
    throw Object.assign(new Error(`Unknown tool: ${opts.tool}`), { code: "UNKNOWN_TOOL" });
  }
  let args = {};
  if (opts.argsJson !== null) {
    try {
      args = JSON.parse(opts.argsJson);
    } catch {
      throw Object.assign(new Error("--args is not valid JSON"), { code: "INVALID_JSON_ARGS" });
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      throw Object.assign(new Error("--args must be a JSON object"), { code: "INVALID_JSON_ARGS" });
    }
  }
  const result = await dispatchTool(opts.tool, args);
  const showHint = shouldShowCliCompanion({
    argv: process.argv.slice(2),
    env: process.env,
    stdoutIsTTY: Boolean(process.stdout.isTTY),
    stderrIsTTY: Boolean(process.stderr.isTTY),
  });
  const payload = result && typeof result === "object" && !Array.isArray(result) ? { ...result } : result;
  if (payload && typeof payload === "object" && "mobile_companion" in payload) {
    const explicitPayloadOptIn = companionHintsEnabled(process.env) && opts.includeCompanion;
    if (!showHint && !explicitPayloadOptIn) delete payload.mobile_companion;
  }
  process.stdout.write(`${JSON.stringify(payload, null, opts.json ? 0 : 2)}\n`);
  if (showHint && !opts.json && !opts.quiet) {
    process.stderr.write(`${formatCompanionHint()}\n`);
  }
}

async function main() {
  const argv = process.argv.slice(2);
  const mcpMode = !argv.some(
    (arg) =>
      arg === "--cli" ||
      arg.startsWith("--cli=") ||
      arg === "--list-tools" ||
      arg === "--help" ||
      arg === "-h" ||
      arg === "--version" ||
      arg === "-v",
  );
  if (mcpMode) {
    runMcpServer();
    return;
  }
  let opts;
  try {
    opts = parseCli(argv);
  } catch (error) {
    process.stderr.write(`Error [CLI_ARGS]: ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  try {
    await runCli(opts);
  } catch (error) {
    process.stderr.write(`Error [${error && error.code ? error.code : "CLI_ERROR"}]: ${error && error.message ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}

main();

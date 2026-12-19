/**
 * Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
 * Invoked via `stackdiff --mcp` for Claude Desktop, Cursor, and Antigravity GTM workflows.
 * All protocol traffic is newline-delimited JSON on stdin/stdout; diagnostics go to stderr only.
 */
import readline from 'node:readline';
import { xrayDomain } from './doh.mjs';
import { fetchHostedDiffs } from './hosted.mjs';

const PROTOCOL_VERSION = '2024-11-05';
const MAX_LINE_BYTES = 65536;
const MAX_IN_FLIGHT = 4;

export const MCP_TOOLS = Object.freeze([
  {
    name: 'stackdiff_xray_domain',
    description:
      'Run a live RFC 8484 DNS-over-HTTPS root TXT and DMARC technographic X-Ray on any public company domain to detect OpenAI, Anthropic Claude, Perplexity, Okta, Snowflake, Vanta, Salesforce, HubSpot, and more.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Public company domain (e.g. brex.com, stripe.com, wiz.io)',
        },
      },
      required: ['domain'],
      additionalProperties: false,
    },
  },
  {
    name: 'stackdiff_hosted_feed',
    description:
      'Query the hosted StackDiffDNS Clay HTTP API (https://stackdiffdns.io/api/stackdiff/clay-feed) for Clay-ready JSON or (when STACKDIFF_LICENSE_KEY is set) Pro weekly stack-change diffs.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Optional public company domain for single-domain Clay JSON lookup',
        },
        vendor: {
          type: 'string',
          description: 'Optional vendor ID filter for Pro segment diff feeds (e.g. openai_enterprise)',
        },
      },
      additionalProperties: false,
    },
  },
]);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

/**
 * Pure JSON-RPC 2.0 message handler for MCP requests (unit-testable without stdio).
 */
export async function handleMcpMessage(msg, deps = {}) {
  if (!isPlainObject(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  const { id, method, params } = msg;
  const isNotification = !Object.prototype.hasOwnProperty.call(msg, 'id') || id === undefined;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }
  if (isNotification) {
    return null;
  }
  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }
  if (method === 'initialize') {
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: {
        name: 'stackdiff-cli',
        version: deps.version || '1.1.0',
      },
    });
  }
  if (method === 'tools/list') {
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }
  if (method === 'tools/call') {
    if (!isPlainObject(params)) {
      return jsonRpcError(id, -32602, 'Invalid params: expected object');
    }
    const toolName = params.name;
    const rawArgs = params.arguments === undefined ? {} : params.arguments;
    if (!isPlainObject(rawArgs)) {
      return jsonRpcError(id, -32602, 'Invalid params: arguments must be a JSON object');
    }

    const xrayFn = deps.xrayDomain || xrayDomain;
    const hostedFn = deps.fetchHostedDiffs || fetchHostedDiffs;
    const licenseKey = deps.licenseKey ?? process.env.STACKDIFF_LICENSE_KEY ?? '';

    if (toolName === 'stackdiff_xray_domain') {
      if (typeof rawArgs.domain !== 'string' || !rawArgs.domain.trim()) {
        return jsonRpcError(id, -32602, 'Invalid params: "domain" must be a non-empty string');
      }
      const res = await xrayFn(rawArgs.domain);
      return jsonRpcResult(id, {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      });
    }
    if (toolName === 'stackdiff_hosted_feed') {
      if (rawArgs.domain !== undefined && typeof rawArgs.domain !== 'string') {
        return jsonRpcError(id, -32602, 'Invalid params: "domain" must be a string');
      }
      if (rawArgs.vendor !== undefined && typeof rawArgs.vendor !== 'string') {
        return jsonRpcError(id, -32602, 'Invalid params: "vendor" must be a string');
      }
      const res = await hostedFn({
        domain: rawArgs.domain,
        vendor: rawArgs.vendor,
        licenseKey,
      });
      return jsonRpcResult(id, {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      });
    }
    return jsonRpcError(id, -32602, `Unknown tool: ${String(toolName || '')}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

/**
 * Start the MCP stdio server loop with bounded concurrency and line-size cap.
 */
export function startMcpServer(version = '1.1.0') {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  let inFlight = 0;

  rl.on('line', (line) => {
    if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
      process.stdout.write(`${JSON.stringify(jsonRpcError(null, -32600, 'Request line too large'))}\n`);
      return;
    }
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${JSON.stringify(jsonRpcError(null, -32700, 'Parse error'))}\n`);
      return;
    }

    inFlight += 1;
    if (inFlight >= MAX_IN_FLIGHT) rl.pause();

    handleMcpMessage(parsed, { version })
      .then((response) => {
        if (response) {
          process.stdout.write(`${JSON.stringify(response)}\n`);
        }
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        process.stdout.write(`${JSON.stringify(jsonRpcError(parsed?.id ?? null, -32603, msg))}\n`);
      })
      .finally(() => {
        inFlight -= 1;
        if (inFlight < MAX_IN_FLIGHT) rl.resume();
      });
  });
}

// Minimal MCP server over Streamable HTTP, stateless (no sessions), JSON responses only.
// Hand-written on purpose: a few dozen lines we can read and test instead of a large dependency.
// It answers: initialize, notifications/initialized, ping, tools/list, tools/call. Nothing else.

export const SUPPORTED_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'];
const LATEST = SUPPORTED_VERSIONS[0];
const MAX_BODY_BYTES = 100_000;

const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
const rpcResult = (id, result) => ({ jsonrpc: '2.0', id, result });

/**
 * Handle one MCP HTTP request.
 * @param {Request} request
 * @param {{ name: string, version: string, instructions: string,
 *           tools: Array<{name:string}>, callTool: (name: string, args: object) => Promise<object> }} server
 * @param {object} headers  security headers added to every response
 */
export async function handleMcp(request, server, headers) {
  const reply = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: body === undefined ? headers : { ...headers, 'content-type': 'application/json; charset=utf-8' },
  });

  // Stateless server: no event stream to open (GET) and no session to end (DELETE).
  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { ...headers, allow: 'POST' } });
  }
  if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) {
    return reply(415, rpcError(null, -32700, 'Content-Type must be application/json'));
  }
  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) {
    return reply(413, rpcError(null, -32600, 'Request too large'));
  }
  let msg;
  try { msg = JSON.parse(raw); } catch { return reply(400, rpcError(null, -32700, 'Parse error')); }
  if (Array.isArray(msg) || !msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return reply(400, rpcError(msg && msg.id, -32600, 'Invalid request (one JSON-RPC 2.0 message, no batches)'));
  }

  // Notifications and responses from the client: acknowledge, nothing to send back.
  if (msg.id === undefined || msg.id === null) return reply(202);

  const { id, method } = msg;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  switch (method) {
    case 'initialize': {
      const asked = params.protocolVersion;
      return reply(200, rpcResult(id, {
        protocolVersion: SUPPORTED_VERSIONS.includes(asked) ? asked : LATEST,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: server.name, version: server.version },
        instructions: server.instructions,
      }));
    }
    case 'ping':
      return reply(200, rpcResult(id, {}));
    case 'tools/list':
      return reply(200, rpcResult(id, { tools: server.tools }));
    case 'tools/call': {
      const name = params.name;
      if (typeof name !== 'string' || !server.tools.some((t) => t.name === name)) {
        return reply(200, rpcError(id, -32602, `Unknown tool: ${String(name).slice(0, 50)}`));
      }
      const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? params.arguments : {};
      const result = await server.callTool(name, args);
      return reply(200, rpcResult(id, result));
    }
    default:
      return reply(200, rpcError(id, -32601, `Method not found: ${method.slice(0, 50)}`));
  }
}

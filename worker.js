import { connect } from "cloudflare:sockets";

const UUID = "91cb15f9-4b09-45df-886e-f4baca6d39f8";
const PORTS = [443, 2053, 2083, 2087, 2096, 8443];
const PATH = `/api/v1/stream/main/v/${UUID}`;
const SERVICE = "new-tunneling";
// Test-branch build trigger: VLESS TCP stream hardening checkpoint.

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({
        success: true,
        service: SERVICE,
        status: "online",
        runtime: "cloudflare-workers",
        connectionEngine: "serialized-tcp-stream",
        transport: "websocket"
      });
    }

    if (url.pathname === "/sub") {
      const host = url.hostname;
      const lines = PORTS.map(port =>
        `vless://${UUID}@${host}:${port}?encryption=none&security=tls&sni=${host}&type=ws&host=${host}&path=${encodeURIComponent(PATH)}#new-tunneling-${port}`
      );
      return new Response(btoa(lines.join("\n")), {
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }

    if (url.pathname === "/" && request.headers.get("Upgrade") !== "websocket") {
      return new Response(PAGE, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }
      });
    }

    if (url.pathname !== PATH) return new Response("Not found", { status: 404 });
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("WebSocket upgrade required", { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    ctx.waitUntil(handleVless(server));
    return new Response(null, { status: 101, webSocket: client });
  }
};

const PAGE = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nimaei Test Tunnel</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e8edf8;font:16px system-ui}
main{width:min(92%,560px);padding:32px;border:1px solid #27324b;border-radius:20px;background:#121a2d;box-shadow:0 20px 70px #0005}
h1{margin:0 0 10px;font-size:27px}p{color:#aab6cc;line-height:1.9}.status{display:inline-flex;gap:8px;align-items:center;padding:8px 12px;border-radius:99px;background:#15372e;color:#8ce4b9}
.dot{width:8px;height:8px;border-radius:50%;background:#48d597}a{color:#9ec5ff}
</style></head><body><main><h1>Nimaei Test Tunnel</h1><div class="status"><i class="dot"></i> سرویس آنلاین</div><p>پنل و سرویس تونل فعال است.</p><p>وضعیت سرویس: <a href="/api/health">API Health</a></p><p>دریافت اشتراک: <a href="/sub">Subscription</a></p></main></body></html>`;

async function handleVless(ws) {
  let socket;
  let writer;
  let reader;
  let headerBuffer = new Uint8Array(0);
  let connected = false;
  let closed = false;
  let writeQueue = Promise.resolve();

  const closeTunnel = async (code = 1000, reason = "Tunnel closed") => {
    if (closed) return;
    closed = true;
    try { if (writer) await writer.close(); } catch {}
    try { await socket?.close(); } catch {}
    try { if (ws.readyState === WebSocket.OPEN) ws.close(code, reason); } catch {}
  };

  const enqueueWrite = chunk => {
    writeQueue = writeQueue.then(async () => {
      if (closed || !writer) return;
      await writer.write(chunk);
    });
    return writeQueue;
  };

  const startTcpReader = async () => {
    reader = socket.readable.getReader();
    try {
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (ws.readyState !== WebSocket.OPEN) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        if (ws.bufferedAmount > 1024 * 1024) {
          await closeTunnel(1013, "Client is too slow");
          return;
        }
        ws.send(chunk);
      }
      await closeTunnel(1000, "Remote TCP closed");
    } catch {
      await closeTunnel(1011, "TCP read failed");
    } finally {
      try { reader.releaseLock(); } catch {}
    }
  };

  const processMessage = async event => {
    if (closed) return;
    let chunk;
    try {
      if (event.data instanceof ArrayBuffer) chunk = new Uint8Array(event.data);
      else if (ArrayBuffer.isView(event.data)) chunk = new Uint8Array(event.data.buffer, event.data.byteOffset, event.data.byteLength);
      else if (event.data instanceof Blob) chunk = new Uint8Array(await event.data.arrayBuffer());
      else return;
    } catch {
      await closeTunnel(1003, "Unsupported message");
      return;
    }

    if (!connected) {
      if (headerBuffer.length + chunk.length > 8192) {
        await closeTunnel(1009, "VLESS header too large");
        return;
      }
      headerBuffer = concatBytes(headerBuffer, chunk);
      const parsed = parseVlessHeader(headerBuffer);
      if (parsed === "incomplete") return;
      if (!parsed) {
        await closeTunnel(1008, "Invalid VLESS header");
        return;
      }

      try {
        socket = connect({ hostname: parsed.host, port: parsed.port });
        await socket.opened;
        writer = socket.writable.getWriter();
        connected = true;

        // Send the VLESS response header as soon as the TCP socket is ready.
        ws.send(new Uint8Array([parsed.version, 0]));

        if (parsed.payload.length) await enqueueWrite(parsed.payload);
        headerBuffer = new Uint8Array(0);
        startTcpReader();
      } catch {
        await closeTunnel(1011, "TCP connect failed");
      }
      return;
    }

    try {
      await enqueueWrite(chunk);
    } catch {
      await closeTunnel(1011, "TCP write failed");
    }
  };

  let incoming = Promise.resolve();
  ws.addEventListener("message", event => {
    incoming = incoming.then(() => processMessage(event)).catch(() => closeTunnel(1011, "Message processing failed"));
  });
  ws.addEventListener("close", () => closeTunnel(1000, "Client disconnected"));
  ws.addEventListener("error", () => closeTunnel(1011, "WebSocket error"));
}

function parseVlessHeader(data) {
  // version + UUID + addons length + command + port + address type
  if (data.length < 19) return "incomplete";

  const version = data[0];
  const expectedId = UUID.replaceAll("-", "");
  let id = "";
  for (let i = 1; i < 17; i++) id += data[i].toString(16).padStart(2, "0");
  if (id !== expectedId) return null;

  const addonLength = data[17];
  const commandIndex = 18 + addonLength;
  if (data.length <= commandIndex + 3) return "incomplete";
  if (data[commandIndex] !== 1) return null; // TCP only; UDP is not supported by this Worker.

  const port = (data[commandIndex + 1] << 8) | data[commandIndex + 2];
  const addressType = data[commandIndex + 3];
  let host;
  let offset = commandIndex + 4;

  if (addressType === 1) {
    if (data.length < offset + 4) return "incomplete";
    host = Array.from(data.subarray(offset, offset + 4)).join(".");
    offset += 4;
  } else if (addressType === 2) {
    if (data.length < offset + 1) return "incomplete";
    const length = data[offset++];
    if (length === 0) return null;
    if (data.length < offset + length) return "incomplete";
    host = new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(offset, offset + length));
    offset += length;
  } else if (addressType === 3) {
    if (data.length < offset + 16) return "incomplete";
    const groups = [];
    for (let i = 0; i < 8; i++) {
      groups.push(((data[offset + i * 2] << 8) | data[offset + i * 2 + 1]).toString(16));
    }
    host = groups.join(":");
    offset += 16;
  } else {
    return null;
  }

  if (!port || !host) return null;
  return { version, host, port, payload: data.slice(offset) };
}

function concatBytes(left, right) {
  if (!left.length) return right.slice();
  if (!right.length) return left.slice();
  const merged = new Uint8Array(left.length + right.length);
  merged.set(left, 0);
  merged.set(right, left.length);
  return merged;
}

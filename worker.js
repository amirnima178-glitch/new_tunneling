import { connect } from "cloudflare:sockets";

const UUID = "91cb15f9-4b09-45df-886e-f4baca6d39f8";
const PORTS = [443, 2053, 2083, 2087, 2096, 8443];
const PATH = `/api/v1/stream/main/v/${UUID}`;
const SERVICE = "new-tunneling";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      const tcpEgress = await checkTcpEgress();
      return json({
        success: true,
        service: SERVICE,
        status: "online",
        runtime: "cloudflare-workers",
        api: "responsive",
        tcpEgress,
        connectionEngine: "concurrent-tcp-dial",
        engineStatus: "implemented; end-to-end client test required",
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
<title>Nimaei Tunnel</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e8edf8;font:16px system-ui}
main{width:min(92%,560px);padding:32px;border:1px solid #27324b;border-radius:20px;background:#121a2d;box-shadow:0 20px 70px #0005}
h1{margin:0 0 10px;font-size:27px}p{color:#aab6cc;line-height:1.9}.status{display:inline-flex;gap:8px;align-items:center;padding:8px 12px;border-radius:99px;background:#15372e;color:#8ce4b9}
.dot{width:8px;height:8px;border-radius:50%;background:#48d597}a{color:#9ec5ff}
</style></head><body><main><h1>Nimaei Tunnel</h1><div class="status"><i class="dot"></i> سرویس آنلاین</div><p>پنل و سرویس تونل فعال است.</p><p>وضعیت سرویس: <a href="/api/health">API Health</a></p><p>دریافت اشتراک: <a href="/sub">Subscription</a></p></main></body></html>`;

async function handleVless(ws) {
  let tcpSocket;
  let writer;
  let headerParsed = false;
  let responseHeader = null;
  let targetHost = "";
  let targetPort = 0;

  try {
    ws.addEventListener("message", async event => {
      try {
        const data = event.data instanceof ArrayBuffer ? new Uint8Array(event.data) :
          event.data instanceof Blob ? new Uint8Array(await event.data.arrayBuffer()) : null;
        if (!data) return;

        if (!headerParsed) {
          const parsed = parseVlessHeader(data);
          if (!parsed) throw new Error("Invalid VLESS header");
          headerParsed = true;
          targetHost = parsed.host;
          targetPort = parsed.port;
          responseHeader = new Uint8Array([parsed.version, 0]);
          tcpSocket = connect({ hostname: targetHost, port: targetPort });
          writer = tcpSocket.writable.getWriter();
          if (parsed.payload.length) await writer.write(parsed.payload);
          pumpTcpToWebSocket(tcpSocket, ws, responseHeader).catch(() => ws.close(1011, "TCP stream failed"));
        } else if (writer) {
          await writer.write(data);
        }
      } catch {
        try { ws.close(1008, "VLESS request failed"); } catch {}
      }
    });
    ws.addEventListener("close", () => { try { writer?.close(); } catch {} try { tcpSocket?.close(); } catch {} });
    ws.addEventListener("error", () => { try { tcpSocket?.close(); } catch {} });
  } catch {
    try { ws.close(1011, "Tunnel error"); } catch {}
  }
}

function parseVlessHeader(data) {
  if (data.length < 24) return null;
  const version = data[0];
  if (version !== 0) return null;
  const id = [...data.slice(1, 17)].map(v => v.toString(16).padStart(2, "0")).join("");
  if (id !== UUID.replaceAll("-", "")) return null;
  const addonLength = data[17];
  const commandIndex = 18 + addonLength;
  if (data.length <= commandIndex + 4) return null;
  const command = data[commandIndex];
  if (command !== 1) return null;
  const port = (data[commandIndex + 1] << 8) | data[commandIndex + 2];
  const addressType = data[commandIndex + 3];
  let host, offset = commandIndex + 4;
  if (addressType === 1) {
    if (data.length < offset + 4) return null;
    host = [...data.slice(offset, offset + 4)].join(".");
    offset += 4;
  } else if (addressType === 2) {
    const length = data[offset++];
    if (!length || data.length < offset + length) return null;
    host = new TextDecoder().decode(data.slice(offset, offset + length));
    offset += length;
  } else if (addressType === 3) {
    if (data.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(((data[offset + i*2] << 8) | data[offset + i*2 + 1]).toString(16));
    host = parts.join(":");
    offset += 16;
  } else return null;
  if (!port || !host) return null;
  return { version, host, port, payload: data.slice(offset) };
}

async function pumpTcpToWebSocket(socket, ws, header) {
  const reader = socket.readable.getReader();
  let first = true;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (ws.readyState !== WebSocket.OPEN) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (first) {
        const out = new Uint8Array(header.length + chunk.length);
        out.set(header); out.set(chunk, header.length);
        ws.send(out); first = false;
      } else ws.send(chunk);
    }
  } finally {
    reader.releaseLock();
    try { ws.close(1000, "TCP closed"); } catch {}
  }
}

async function checkTcpEgress() {
  let socket;
  let timeoutId;
  try {
    socket = connect({ hostname: "www.google.com", port: 80 });
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => {
        timeoutId = setTimeout(() => reject(new Error("TCP check timeout")), 4000);
      })
    ]);
    return true;
  } catch {
    return false;
  } finally {
    clearTimeout(timeoutId);
    try { await socket?.close(); } catch {}
  }
}

function json(value, status = 200) {
  return new Response(JSON.stringify(value, null, 2), {
    status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}

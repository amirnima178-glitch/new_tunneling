import { connect } from "cloudflare:sockets";

const UUID = "91cb15f9-4b09-45df-886e-f4baca6d39f8";
const PORTS = [443, 2053, 2083, 2087, 2096, 8443];
const PATHS = [`/api/v1/stream/main/v/${UUID}`, `/api/v1/stream/edge/v/${UUID}`, `/api/v1/stream/auto/v/${UUID}`, `/ws/vless/${UUID}`, `/vless/${UUID}`, `/tunnel/${UUID}`];
const PATH = PATHS[0];
const TROJAN_PATH = `/api/v1/trojan/${UUID}`;
const SERVICE = "new-tunneling-test";
// Test-branch build trigger: VLESS TCP stream hardening checkpoint.

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      const tcpEgress = await checkTcpEgress();
      return json({
        success: true, service: SERVICE, status: "online",
        runtime: "cloudflare-workers", api: "responsive", tcpEgress,
        connectionEngine: "vless-tcp-websocket",
        engineStatus: "implemented; end-to-end client test required",
        transport: "websocket", commands: ["TCP"],
        udp: "DNS-over-HTTPS relay (port 53 only; not raw UDP)",
        xhttp: false, grpc: false
      });
    }

    if (url.pathname === "/sub") {
      const host = url.hostname;
      // Use the tested pattern for every entry: Cloudflare IP as address,
      // Worker hostname as TLS SNI and WebSocket Host.
      const cloudflareIps = ["104.24.0.1", "104.19.0.1", "104.16.0.1", "104.17.0.1", "104.18.0.1", "104.20.0.1", "104.21.0.1", "104.22.0.1", "104.23.0.1", "104.25.0.1", "188.114.96.1", "188.114.97.1"];
      const hourlySlot = Math.floor(Date.now() / 3600000);
      const configs = cloudflareIps.flatMap((ip, ipIndex) =>
        PORTS.flatMap(port => PATHS.map((path, pathIndex) => ({ ip, ipIndex, port, path, pathIndex })))
      );
      const offset = (hourlySlot * 37) % configs.length;
      const ordered = configs.slice(offset).concat(configs.slice(0, offset));
      const lines = ordered.map(({ ip, ipIndex, port, path, pathIndex }) =>
        `vless://${UUID}@${ip}:${port}?path=${encodeURIComponent(path)}&security=tls&encryption=none&insecure=0&host=${host}&type=ws&allowInsecure=0&sni=${host}#Nimaei-${port}-IP${ipIndex + 1}-P${pathIndex + 1}`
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

    if (![...PATHS, TROJAN_PATH].includes(url.pathname)) return new Response("Not found", { status: 404 });
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("WebSocket upgrade required", { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    if (url.pathname === TROJAN_PATH) ctx.waitUntil(handleTrojan(server, env.TROJAN_PASSWORD_HASH));
    else ctx.waitUntil(handleVless(server));
    return new Response(null, { status: 101, webSocket: client });
  }
};

const PAGE = "<!doctype html>\n<html lang=\"fa\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Nimaei Test Tunnel</title>\n<style>\n:root{color-scheme:light;--blue:#3263bb;--ink:#202b3d;--muted:#788393;--line:#dfe5ec;--green:#25835e;--red:#b84a5b}\n*{box-sizing:border-box}body{margin:0;background:#eaf1ff;color:var(--ink);font:15px system-ui,-apple-system,sans-serif}\nheader{display:flex;align-items:center;justify-content:space-between;padding:18px max(18px,calc((100% - 900px)/2));background:#fff;position:sticky;top:0;z-index:2;box-shadow:0 2px 12px #1b355510}\n.brand{font-size:22px;font-weight:800}.pill{border-radius:30px;padding:8px 13px;background:#e7f6ef;color:var(--green);font-size:13px}\nmain{width:min(94%,900px);margin:22px auto 50px}.intro{text-align:center;padding:22px 8px 28px}.intro h1{font-size:30px;margin:8px}.intro p,.muted{color:var(--muted);line-height:2}\n.card{background:#fff;border:1px solid #e4e9ef;border-radius:22px;padding:22px;margin:16px 0;box-shadow:0 5px 20px #243b5a08}\nh2{font-size:21px;margin:0 0 10px}.desc{color:var(--muted);line-height:1.9;margin:6px 0 18px}\nbutton,.btn{border:0;border-radius:14px;padding:15px 18px;background:var(--blue);color:white;font:inherit;font-weight:700;width:100%;cursor:pointer;margin-top:10px}\nbutton.secondary{background:#e9f0ff;color:#31558e;border:1px solid #cbd8ed}\nbutton:disabled{opacity:.55;cursor:wait}\n.status{font-weight:700;margin-top:14px;color:var(--green)}.error{color:var(--red)}\n.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}\n.port{border:1px solid var(--line);border-radius:15px;padding:15px;display:flex;align-items:center;justify-content:space-between;gap:10px}\n.port strong{font-size:19px}.port small{display:block;color:var(--muted);margin-top:4px}.port input{width:20px;height:20px;accent-color:var(--blue)}\n.results{border:1px solid var(--line);border-radius:15px;overflow:hidden;margin-top:15px}\n.result{padding:13px 15px;display:flex;justify-content:space-between;gap:10px;border-bottom:1px solid var(--line);direction:rtl}.result:last-child{border:0}.ok{color:var(--green)}.bad{color:var(--red)}\nlabel{display:block;color:var(--muted);font-size:13px;margin:12px 0 5px}input[type=text],input[type=number],select{width:100%;padding:12px;border:1px solid var(--line);border-radius:11px;background:white;color:var(--ink);font:inherit;direction:ltr}\npre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fb;padding:13px;border-radius:12px;direction:ltr;text-align:left;font-size:12px}\n#candidateOutput{height:40px;max-height:40px;overflow-y:auto;overflow-x:hidden;}\n@media(max-width:520px){.card{padding:17px}.intro h1{font-size:25px}.grid{gap:8px}.port{padding:12px}.port strong{font-size:17px}}\n.preset-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:10px 0 18px}.preset-list .check{display:flex;align-items:center;gap:8px;padding:10px;border:1px solid #d9dfeb;border-radius:10px;font-size:14px}.preset-list input{width:auto}.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}\n/* UI/UX refinement */\n:root{color-scheme:light;--blue:#2859a8;--blue-strong:#1e478d;--ink:#17263d;--muted:#68778d;--line:#e3e9f2;--surface:#fff;--canvas:#f4f7fc;--green:#16845b;--red:#c13d52;--radius:20px}\nhtml{scroll-behavior:smooth;scroll-padding-top:88px}\nbody{background:radial-gradient(ellipse at 50% -180px,#dce9ff 0,transparent 620px),var(--canvas);color:var(--ink);font-size:14px;line-height:1.65}\nheader{padding:13px max(18px,calc((100% - 960px)/2));min-height:68px;border-bottom:1px solid #e9eef6;box-shadow:0 8px 24px #1b355508;backdrop-filter:blur(12px)}\n.brand{font-size:19px;letter-spacing:-.3px}\n.pill{display:inline-flex;align-items:center;gap:7px;padding:6px 11px;font-weight:700}\n.pill:before{content:\"\";width:7px;height:7px;border-radius:50%;background:#21a46f;box-shadow:0 0 0 4px #21a46f1c}\nmain{width:min(94%,960px);margin:24px auto 64px}\n.intro{padding:24px 12px 20px}\n.intro h1{font-size:clamp(25px,4vw,34px);letter-spacing:-.7px;color:#142747;margin:5px 0 8px}\n.intro p{max-width:690px;margin:0 auto;color:#65758c;font-size:14px}\n.card{position:relative;background:var(--surface);border:1px solid #e5ebf3;border-radius:var(--radius);padding:22px 24px;margin:15px 0;box-shadow:0 8px 26px #1c35500a;transition:border-color .2s,box-shadow .2s}\n.card:hover{border-color:#d4deec;box-shadow:0 12px 32px #1c355012}\nh2{display:flex;align-items:center;gap:10px;font-size:18px;letter-spacing:-.2px;color:#1b3152;margin:0 0 5px}\nh2:before{content:\"\";width:4px;height:21px;border-radius:5px;background:linear-gradient(180deg,#4c80d2,#2859a8);flex:0 0 4px}\nh3{font-size:15px;color:#263c5d;margin:22px 0 4px}\n.desc{font-size:13px;color:#718096;line-height:1.9;margin:5px 0 15px}\n.muted{font-size:12px;color:#7b899d;line-height:1.8}\nbutton,.btn{min-height:44px;border-radius:12px;padding:11px 16px;margin-top:9px;background:linear-gradient(135deg,#3269bd,#2855a0);box-shadow:0 4px 10px #2859a81c;font-size:13px;transition:transform .16s,box-shadow .16s,filter .16s}\nbutton:hover,.btn:hover{filter:brightness(1.04);box-shadow:0 6px 14px #2859a82b}\nbutton:active,.btn:active{transform:translateY(1px)}\nbutton.secondary{background:#f1f5fb;color:#31588f;border:1px solid #dce5f1;box-shadow:none}\nbutton.secondary:hover{background:#eaf1fb;border-color:#cbd9ec}\nbutton:disabled{opacity:.6;box-shadow:none}\n.status{font-size:13px;line-height:1.8;padding-top:4px}\n.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}\n.port{background:#fbfcfe;border-color:#e4eaf2;border-radius:13px;padding:12px 14px;min-height:66px;transition:background .15s,border-color .15s}\n.port:hover{background:#f4f8ff;border-color:#cbdaf0}\n.port strong{font-size:17px;color:#203b63;font-variant-numeric:tabular-nums}\n.port small{font-size:11px}\n.port input,.preset-list input{accent-color:var(--blue);width:18px;height:18px;cursor:pointer}\n.preset-list{gap:9px;margin:12px 0 16px}\n.preset-list .check{margin:0;min-height:44px;background:#fbfcfe;border-color:#e3e9f1;border-radius:12px;color:#344762;font-size:12px;line-height:1.5;transition:background .15s,border-color .15s}\n.preset-list .check:has(input:checked){background:#f0f5ff;border-color:#b9ccec;color:#234d89}\n.results{border-color:#e4eaf2;border-radius:13px;background:#fff}\n.result{align-items:flex-start;padding:12px 14px;font-size:12px;line-height:1.7}\n.result b{flex:0 0 auto;color:#2d405e}\n.result span{min-width:0;text-align:left;overflow-wrap:anywhere}\nlabel{font-size:12px;font-weight:650;color:#53657f;margin:13px 0 6px}\ninput[type=text],input[type=number],select,textarea{min-height:43px;padding:10px 12px;border:1px solid #dce4ef;border-radius:11px;background:#fcfdff;font:inherit;font-size:13px;transition:border-color .15s,box-shadow .15s}\ntextarea{width:100%;resize:vertical;min-height:86px;direction:ltr}\ninput[type=text]:focus,input[type=number]:focus,select:focus,textarea:focus{outline:0;border-color:#7ea5dc;box-shadow:0 0 0 3px #3e75bd18;background:#fff}\npre{margin:12px 0;background:#f5f7fb;border:1px solid #e7edf5;border-radius:12px;padding:15px;font:12px/1.7 ui-monospace,SFMono-Regular,Consolas,monospace}\n#candidateOutput{height:auto;max-height:280px;min-height:100px;overflow:auto}\na{font-size:13px;text-decoration:none}\na:hover{text-decoration:underline}\n.card>button+button{margin-inline-start:4px}\n@media(max-width:620px){\n header{min-height:60px;padding:11px 4%;gap:10px}\n .brand{font-size:16px}\n .pill{font-size:11px;padding:5px 9px}\n main{width:92%;margin:15px auto 42px}\n .intro{padding:19px 5px 15px}\n .intro p{font-size:12px}\n .card{padding:17px 15px;margin:11px 0;border-radius:16px}\n h2{font-size:16px}\n .desc{font-size:12px;margin-bottom:12px}\n .grid,.preset-list{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}\n .port{padding:10px;min-height:60px}\n .port strong{font-size:15px}\n .port small{font-size:10px}\n .preset-list .check{padding:9px 7px;font-size:11px}\n button,.btn{font-size:12px;padding:10px 12px}\n .result{flex-direction:column;gap:3px}\n .result span{text-align:right}\n .card>button+button{margin-inline-start:0}\n}\n@media(max-width:360px){.grid,.preset-list{grid-template-columns:1fr}.card{padding:15px 12px}}\n@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important}}\n\n[hidden]{display:none!important}\n.environment-tabs{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:0 0 18px;position:sticky;top:66px;z-index:1;background:#eaf1ff;padding:8px 0}\n.environment-tabs button{min-height:48px;font-weight:800;border:1px solid var(--line);background:#fff;color:var(--ink)}\n.environment-tabs button.active{background:var(--blue);color:#fff;border-color:var(--blue)}\n.proxy-note{border:1px solid #e6d8a8;background:#fff9e8;border-radius:14px;padding:14px;line-height:1.9}\n.proxy-placeholder{min-height:230px}\n@media(max-width:520px){.environment-tabs{top:58px}}\n</style></head>\n<body>\n<header><span class=\"brand\">Nimaei Test Tunnel</span><span class=\"pill\">Worker آنلاین</span></header>\n<main>\n<section class=\"intro\"><h1>مدیریت اتصال و اشتراک</h1><p>پنل آزمایشی بررسی وضعیت، تست واقعی مسیر VLESS روی WebSocket/TLS، سنجش دانلود و ساخت کانفیگ.</p></section>\n<nav class=\"environment-tabs\" id=\"environmentTabs\" aria-label=\"انتخاب محیط\">\n<button type=\"button\" id=\"configTab\" class=\"active\" aria-pressed=\"true\">محیط کانفیگ</button>\n<button type=\"button\" id=\"proxyTab\" aria-pressed=\"false\">محیط پروکسی تلگرام</button>\n</nav>\n<div id=\"configEnvironment\">\n<section class=\"card\"><h2>تست انتخابی پروتکل‌ها</h2><p class=\"desc\">موارد دلخواه را انتخاب کن و نتیجه را جداگانه ببین. فقط تست‌هایی که واقعاً از داخل پنل قابل اجرا هستند، به‌عنوان تست اتصال اجرا می‌شوند.</p><div class=\"preset-list\"><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"vless-ws\" checked> VLESS روی WS/WSS</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"tcp\" checked> TCP خروجی</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"trojan\"> Trojan روی WebSocket (نیازمند تست کلاینت)</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"dns\"> UDP DNS / DoH relay</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"udp\"> UDP عمومی / XUDP / mKCP</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"quic\"> QUIC</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"xhttp\"> XHTTP</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"grpc\"> gRPC</label><label class=\"check\"><input type=\"checkbox\" name=\"protocolTest\" value=\"reality\"> REALITY</label></div><button id=\"runProtocolTests\">اجرای تست‌های انتخاب‌شده</button><div id=\"protocolTestSummary\" class=\"status\"></div><div id=\"protocolTestResults\" class=\"results\" hidden></div></section>\n<section class=\"card\"><h2>تست واقعی VLESS روی پورت‌ها</h2><p class=\"desc\">برای هر پورت یک اتصال WebSocket/TLS به همین Worker برقرار می‌شود و درخواست TCP به Google روی پورت 80 ارسال می‌شود. فقط پاسخ معتبر VLESS و HTTP موفق محسوب می‌شود.</p>\n<div class=\"grid\" id=\"ports\"></div><button id=\"testBtn\">شروع تست پورت‌های انتخاب‌شده</button><button class=\"secondary\" id=\"selectBtn\">انتخاب پورت‌های موفق</button><div id=\"portResults\" class=\"results\" hidden></div><div id=\"testSummary\" class=\"status\"></div>\n</section>\n<section class=\"card\"><h2>سنجش سرعت دانلود</h2><p class=\"desc\">پورت‌های موردنظر را در بخش تست پورت‌ها انتخاب کن. سرعت هر پورت جداگانه سنجیده می‌شود و نتیجه‌ها به‌صورت فهرست کنار هم نمایش داده می‌شوند.</p><button id=\"speedBtn\">سنجش سرعت پورت‌های انتخاب‌شده</button><div id=\"speed\" class=\"status\"></div></section>\n<section class=\"card\"><h2>وضعیت Worker</h2><p class=\"desc\">بررسی پاسخ API و آماده‌بودن مسیر Worker.</p><button class=\"secondary\" id=\"healthBtn\">بررسی مجدد وضعیت</button><div id=\"health\" class=\"status\">در انتظار بررسی…</div></section>\n<section class=\"card\"><h2>مدیریت IPهای جایگزین</h2><p class=\"desc\">برای هر آدرس، لینک VLESS جداگانه می‌سازیم و SNI و Host را مستقل نگه می‌داریم. IPهای Cloudflare باید به دامنه Worker برسند. IP سایت داخلی فقط وقتی قابل استفاده است که آن سرور یا CDN درخواست را به Worker هدایت کند.</p>\n<h3>IPهای Cloudflare برای انتخاب</h3><p class=\"muted\">نمونه آدرس از رنج‌های رسمی Cloudflare؛ تمیز بودن روی اپراتور شما باید جداگانه آزمایش شود.</p><div id=\"cfPresetList\" class=\"preset-list\"></div>\n<h3>دامنه‌های داخلی پیشنهادی</h3><p class=\"muted\">این‌ها دامنه‌اند، نه IP ثابت. فقط در صورت داشتن مسیر TLS معتبر و هدایت واقعی به Worker قابل استفاده‌اند.</p><div id=\"localPresetList\" class=\"preset-list\"></div>\n<label>IP یا دامنه دلخواه (هر مورد در یک خط)</label><textarea id=\"customCandidates\" rows=\"3\" placeholder=\"IP یا دامنه دلخواه\"></textarea>\n<div class=\"grid\"><button id=\"selectAllBtn\" class=\"secondary\">انتخاب همه</button><button id=\"clearAllBtn\" class=\"secondary\">پاک کردن انتخاب‌ها</button></div>\n<button id=\"candidateBtn\">ساخت کانفیگ گزینه‌های انتخاب‌شده</button><button id=\"candidateTestBtn\" class=\"secondary\">تست واقعی دامنه‌های انتخاب‌شده</button><div id=\"candidateStatus\" class=\"status\"></div><div id=\"candidateTestResults\" class=\"results\" hidden></div><pre id=\"candidateOutput\">هنوز کانفیگی ساخته نشده است.</pre><button class=\"secondary\" id=\"copyCandidatesBtn\">کپی همه کانفیگ‌ها</button>\n<p class=\"muted\">این بخش کانفیگ می‌سازد، نه تأیید اتصال. SNI و Host باید با دامنه‌ای هماهنگ باشند که گواهی TLS معتبر دارد و واقعاً به Worker هدایت می‌شود. تست نهایی را با کلاینت VLESS انجام بده.</p></section>\n<section class=\"card\"><h2>سازنده مسیرهای جایگزین</h2><p class=\"desc\">این بخش مقادیر Address، SNI و Host را جدا نگه می‌دارد. تغییر این مقادیر به‌تنهایی مسیر شبکه یا IP را تضمین نمی‌کند؛ مقصد باید واقعاً به Worker هدایت شود.</p>\n<label>Address / دامنه اتصال</label><input id=\"address\" type=\"text\">\n<label>Port</label><input id=\"cfgPort\" type=\"number\" value=\"443\">\n<label>SNI</label><input id=\"sni\" type=\"text\">\n<label>Host</label><input id=\"host\" type=\"text\">\n<label>Path</label><input id=\"path\" type=\"text\">\n<pre id=\"config\">کانفیگ هنوز ساخته نشده است.</pre><button id=\"makeBtn\">ساخت لینک VLESS</button><button class=\"secondary\" id=\"copyBtn\">کپی لینک</button><a href=\"/sub\" style=\"display:block;text-align:center;margin-top:18px;color:#315eaa\">دریافت اشتراک پیش‌فرض</a></section>\n</div>\n<section id=\"proxyEnvironment\" class=\"card proxy-placeholder\" hidden>\n<h2>محیط پروکسی تلگرام · MTProto</h2>\n<p class=\"desc\">این بخش برای مدیریت پروکسی اختصاصی تلگرام در نظر گرفته شده است.</p>\n<div class=\"proxy-note\"><strong>وضعیت پیاده‌سازی: هنوز آماده نیست</strong><br>پروکسی MTProto به موتور و ارتباط شبکه مخصوص خودش نیاز دارد. فعلاً هیچ لینک یا تنظیمات ساختگی نمایش داده نمی‌شود و این بخش تا آماده‌شدن موتور، صرفاً پوسته محیط پروکسی است.</div>\n</section>\n</main>\n<script>\nconst UUID=\"91cb15f9-4b09-45df-886e-f4baca6d39f8\";\nconst PATHS=[\"/api/v1/stream/main/v/\"+UUID,\"/api/v1/stream/edge/v/\"+UUID,\"/api/v1/stream/auto/v/\"+UUID,\"/ws/vless/\"+UUID,\"/vless/\"+UUID,\"/tunnel/\"+UUID];\nconst PATH=PATHS[0];\nconst PORTS=[443,2053,2083,2087,2096,8443];\nconst portList=PORTS;\nconst $=id=>document.getElementById(id);\nfunction showEnvironment(name){\n const config=name===\"config\";\n $(\"configEnvironment\").hidden=!config;\n $(\"proxyEnvironment\").hidden=config;\n $(\"configTab\").classList.toggle(\"active\",config);\n $(\"proxyTab\").classList.toggle(\"active\",!config);\n $(\"configTab\").setAttribute(\"aria-pressed\",String(config));\n $(\"proxyTab\").setAttribute(\"aria-pressed\",String(!config));\n}\n$(\"configTab\").addEventListener(\"click\",()=>showEnvironment(\"config\"));\n$(\"proxyTab\").addEventListener(\"click\",()=>showEnvironment(\"proxy\"));\nconst chosen=new Set(portList);\n$(\"address\").value=location.hostname;$(\"sni\").value=location.hostname;$(\"host\").value=location.hostname;$(\"path\").value=PATH;\n$(\"ports\").innerHTML=portList.map(p=>'<label class=\"port\"><span><strong>'+p+'</strong><small>VLESS · TLS · WebSocket</small></span><input type=\"checkbox\" value=\"'+p+'\" checked></label>').join(\"\");\nfunction selected(){return [...$(\"ports\").querySelectorAll(\"input:checked\")].map(x=>Number(x.value))}\nasync function health(){ $(\"health\").textContent=\"در حال بررسی API و خروجی TCP…\";$(\"health\").className=\"status\";try{const r=await fetch(\"/api/health\",{cache:\"no-store\"});const j=await r.json();if(!r.ok||!j.success)throw Error(\"API unavailable\");$(\"health\").textContent=\"API فعال است · خروجی TCP: \"+(j.tcpEgress?\"قابل اتصال\":\"ناموفق / محدود\")+\". موتور VLESS در کد پیاده‌سازی شده؛ تست کلاینت مستقل لازم است.\";$(\"health\").className=\"status \"+(j.tcpEgress?\"\":\"error\")}catch(e){$(\"health\").textContent=\"بررسی API ناموفق بود؛ پاسخ Worker دریافت نشد.\";$(\"health\").className=\"status error\"}}\n$(\"healthBtn\").onclick=health;health();\n$(\"runProtocolTests\").onclick=async()=>{const selected=[...document.querySelectorAll('input[name=\"protocolTest\"]:checked')].map(x=>x.value);const button=$(\"runProtocolTests\"),box=$(\"protocolTestResults\"),summary=$(\"protocolTestSummary\");if(!selected.length){summary.textContent=\"حداقل یک گزینه انتخاب کن.\";summary.className=\"status error\";return}button.disabled=true;box.hidden=false;box.innerHTML=\"\";summary.textContent=\"در حال اجرای تست‌ها…\";summary.className=\"status\";let passed=0,failed=0,unsupported=0,manual=0;try{for(const key of selected){let r;const labels={\"vless-ws\":\"VLESS روی WS/WSS\",\"tcp\":\"TCP خروجی\",\"trojan\":\"Trojan روی WebSocket\",\"dns\":\"UDP DNS / DoH\",\"udp\":\"UDP عمومی / XUDP / mKCP\",\"quic\":\"QUIC\",\"xhttp\":\"XHTTP\",\"grpc\":\"gRPC\",\"reality\":\"REALITY\"};if(key===\"vless-ws\"){r=await probe(443);r.state=r.ok?\"ok\":\"fail\"}else if(key===\"tcp\"){try{const response=await fetch(\"/api/health\",{cache:\"no-store\"});const data=await response.json();r={msg:data.tcpEgress?\"اتصال TCP خروجی برقرار شد\":\"اتصال TCP خروجی ناموفق بود\",state:response.ok&&data.tcpEgress?\"ok\":\"fail\"}}catch{r={msg:\"دریافت وضعیت TCP از Worker ناموفق بود\",state:\"fail\"}}}else if(key===\"trojan\"){r={msg:\"هندلر Trojan-over-WebSocket در کد Worker وجود دارد؛ برای استفاده باید Secret با نام TROJAN_PASSWORD_HASH (هش SHA-224 هگز ۵۶ کاراکتری رمز) تنظیم شود و اتصال با کلاینت واقعی Trojan آزمایش شود. پنل امکان تأیید Secret یا handshake کامل را ندارد.\",state:\"manual\"}}else if(key===\"dns\"){r={msg:\"موتور DoH Relay در Worker موجود است؛ تست مستقل DNS از پنل هنوز اضافه نشده و باید با کلاینت VLESS بررسی شود.\",state:\"manual\"}}else{const messages={udp:\"UDP عمومی، XUDP و mKCP در موتور فعلی پیاده‌سازی نشده‌اند.\",quic:\"تونل خام QUIC در موتور فعلی پیاده‌سازی نشده است.\",xhttp:\"ترنسپورت XHTTP هنوز پیاده‌سازی نشده است.\",grpc:\"ترنسپورت gRPC هنوز پیاده‌سازی نشده است.\",reality:\"REALITY با ترنسپورت WS فعلی سازگار نیست و پیاده‌سازی نشده است.\"};r={msg:messages[key],state:\"unsupported\"}}if(r.state===\"ok\")passed++;else if(r.state===\"fail\")failed++;else if(r.state===\"manual\")manual++;else unsupported++;const row=document.createElement(\"div\");row.className=\"result\";const name=document.createElement(\"b\");name.textContent=labels[key];const status=document.createElement(\"span\");status.className=r.state===\"ok\"?\"ok\":\"bad\";status.textContent=(r.state===\"ok\"?\"موفق · \":r.state===\"fail\"?\"ناموفق · \":r.state===\"manual\"?\"نیازمند تست کلاینت · \":\"پیاده‌سازی‌نشده · \")+r.msg;row.append(name,status);box.appendChild(row)}summary.textContent=\"پایان بررسی · موفق: \"+passed+\" · ناموفق: \"+failed+\" · نیازمند تست کلاینت: \"+manual+\" · پیاده‌سازی‌نشده: \"+unsupported;summary.className=\"status \"+(failed||unsupported?\"error\":\"\")}catch(e){summary.textContent=\"اجرای بررسی با خطا متوقف شد.\";summary.className=\"status error\"}finally{button.disabled=false}};\nfunction uuidBytes(s){return new Uint8Array(s.replace(/-/g,\"\").match(/../g).map(x=>parseInt(x,16)))}\nfunction vlessPacket(){const host=\"www.google.com\",h=new TextEncoder().encode(host),req=new TextEncoder().encode(\"GET /generate_204 HTTP/1.1\\r\\nHost: www.google.com\\r\\nConnection: close\\r\\n\\r\\n\");const head=new Uint8Array(1+16+1+1+2+1+1+h.length);let i=0;head[i++]=0;head.set(uuidBytes(UUID),i);i+=16;head[i++]=0;head[i++]=1;head[i++]=0;head[i++]=80;head[i++]=2;head[i++]=h.length;head.set(h,i);const out=new Uint8Array(head.length+req.length);out.set(head);out.set(req,head.length);return out}\nfunction probe(port){return new Promise(resolve=>{let done=false,ws,timer,gotHeader=false,responseText=\"\";const finish=(ok,msg)=>{if(done)return;done=true;clearTimeout(timer);try{ws&&ws.close()}catch{}resolve({port,ok,msg})};try{ws=new WebSocket(\"wss://\"+location.hostname+\":\"+port+PATH);ws.binaryType=\"arraybuffer\";timer=setTimeout(()=>finish(false,\"مهلت اتصال تمام شد\"),12000);ws.onopen=()=>ws.send(vlessPacket());ws.onerror=()=>finish(false,\"خطای WebSocket/TLS\");ws.onmessage=e=>{const bytes=e.data instanceof ArrayBuffer?new Uint8Array(e.data):new Uint8Array(e.data);let payload=bytes;if(!gotHeader){if(bytes.length<2){if(bytes.length===1&&bytes[0]!==0)finish(false,\"پاسخ VLESS نامعتبر\");return}if(bytes[0]!==0||bytes[1]!==0){finish(false,\"پاسخ VLESS نامعتبر\");return}gotHeader=true;payload=bytes.slice(2)}if(payload.length)responseText+=new TextDecoder().decode(payload);if(/HTTP\\/1\\.[01] 204\\b/.test(responseText))finish(true,\"پاسخ VLESS و TCP با HTTP 204 دریافت شد\");else if(/HTTP\\/1\\.[01] [45]\\d\\d\\b/.test(responseText))finish(false,\"TCP برقرار شد اما پاسخ HTTP خطا بود\")};ws.onclose=()=>{if(!done)finish(false,\"اتصال بسته شد قبل از پاسخ کامل\")}}catch(e){finish(false,\"خطای ساخت اتصال\")}})}\n$(\"testBtn\").onclick=async()=>{const ps=selected();if(!ps.length){$(\"testSummary\").textContent=\"حداقل یک پورت انتخاب کن.\";$(\"testSummary\").className=\"status error\";return}const button=$(\"testBtn\");button.disabled=true;$(\"testSummary\").textContent=\"تست در حال اجراست…\";$(\"testSummary\").className=\"status\";$(\"portResults\").hidden=false;$(\"portResults\").innerHTML=\"\";$(\"selectBtn\").dataset.good=\"\";$(\"selectBtn\").dataset.tested=\"no\";const results=[];try{for(const p of ps){let r;try{r=await probe(p)}catch(e){r={port:p,ok:false,msg:\"خطای غیرمنتظره در تست\"}}results.push(r);const row=document.createElement(\"div\");row.className=\"result\";const label=document.createElement(\"b\");label.textContent=String(p);const outcome=document.createElement(\"span\");outcome.className=r.ok?\"ok\":\"bad\";outcome.textContent=r.msg;row.append(label,outcome);$(\"portResults\").appendChild(row)}const good=results.filter(x=>x.ok).map(x=>x.port);$(\"selectBtn\").dataset.good=good.join(\",\");$(\"selectBtn\").dataset.tested=\"yes\";$(\"testSummary\").textContent=\"پورت‌های موفق: \"+(good.join(\"، \")||\"هیچ‌کدام\");$(\"testSummary\").className=\"status \"+(good.length?\"\":\"error\")}catch(e){$(\"testSummary\").textContent=\"تست با خطای غیرمنتظره متوقف شد.\";$(\"testSummary\").className=\"status error\"}finally{button.disabled=false}};\n$(\"selectBtn\").onclick=()=>{if($(\"selectBtn\").dataset.tested!==\"yes\"){$(\"testSummary\").textContent=\"ابتدا تست پورت‌ها را اجرا کن؛ هنوز نتیجه‌ای ثبت نشده است.\";$(\"testSummary\").className=\"status error\";return}const good=($(\"selectBtn\").dataset.good||\"\").split(\",\").filter(Boolean);$(\"ports\").querySelectorAll(\"input\").forEach(x=>x.checked=good.includes(x.value));$(\"testSummary\").textContent=good.length?\"پورت‌های موفق انتخاب شدند.\":\"هیچ پورتی موفق نبود؛ انتخاب‌ها تغییر نکردند.\";$(\"testSummary\").className=\"status \"+(good.length?\"\":\"error\")};\nfunction speedVlessPacket(){const host=\"speedtest.tele2.net\",h=new TextEncoder().encode(host),req=new TextEncoder().encode(\"GET /1MB.zip HTTP/1.1\\r\\nHost: speedtest.tele2.net\\r\\nAccept: */*\\r\\nAccept-Encoding: identity\\r\\nConnection: close\\r\\nUser-Agent: Nimaei-SpeedTest/1.0\\r\\n\\r\\n\");const head=new Uint8Array(1+16+1+1+2+1+1+h.length);let i=0;head[i++]=0;head.set(uuidBytes(UUID),i);i+=16;head[i++]=0;head[i++]=1;head[i++]=0;head[i++]=80;head[i++]=2;head[i++]=h.length;head.set(h,i);const out=new Uint8Array(head.length+req.length);out.set(head);out.set(req,head.length);return out}\nfunction speedProbe(port){return new Promise(resolve=>{let ws,done=false,timer,gotVless=false,headerBuffer=new Uint8Array(0),bodyBytes=0,contentLength=0,started=0;const finish=(ok,msg,mbps,bytes,seconds)=>{if(done)return;done=true;clearTimeout(timer);try{ws&&ws.close()}catch{}resolve({port,ok,msg,mbps,bytes,seconds})};try{ws=new WebSocket(\"wss://\"+location.hostname+\":\"+port+PATH);ws.binaryType=\"arraybuffer\";timer=setTimeout(()=>finish(false,\"مهلت دانلود تمام شد (۲۰ ثانیه)\",0,bodyBytes,started?(performance.now()-started)/1000:0),20000);ws.onopen=()=>{started=performance.now();ws.send(speedVlessPacket())};ws.onerror=()=>finish(false,\"اتصال TLS/WebSocket برقرار نشد\",0,0,0);ws.onmessage=e=>{const bytes=e.data instanceof ArrayBuffer?new Uint8Array(e.data):new Uint8Array(e.data);let data=bytes;if(!gotVless){if(bytes.length<2)return;if(bytes[0]!==0||bytes[1]!==0)return finish(false,\"پاسخ handshake مربوط به VLESS معتبر نیست\",0,0,0);gotVless=true;data=bytes.slice(2)}if(!data.length)return;if(!contentLength){const merged=new Uint8Array(headerBuffer.length+data.length);merged.set(headerBuffer);merged.set(data,headerBuffer.length);headerBuffer=merged;let split=-1;for(let i=0;i<=headerBuffer.length-4;i++){if(headerBuffer[i]===13&&headerBuffer[i+1]===10&&headerBuffer[i+2]===13&&headerBuffer[i+3]===10){split=i;break}}if(split<0){if(headerBuffer.length>16000)finish(false,\"هدر HTTP نامعتبر یا بیش از حد بزرگ است\",0,0,0);return}const rawHeader=new TextDecoder().decode(headerBuffer.slice(0,split));const status=rawHeader.match(/^HTTP\\/1\\.[01] (\\d+)/);const length=rawHeader.match(/(?:^|\\r\\n)content-length:\\s*(\\d+)/i);if(!status||Number(status[1])!==200)return finish(false,\"سرور دانلود پاسخ HTTP 200 نداد\",0,0,0);if(!length)return finish(false,\"سرور دانلود Content-Length ارسال نکرد\",0,0,0);contentLength=Number(length[1]);bodyBytes=headerBuffer.length-(split+4);headerBuffer=new Uint8Array(0)}else bodyBytes+=data.length;if(contentLength&&bodyBytes>=contentLength){const seconds=(performance.now()-started)/1000;finish(true,\"دانلود کامل شد\",contentLength*8/seconds/1000000,contentLength,seconds)}};ws.onclose=()=>{if(!done)finish(false,\"اتصال پیش از تکمیل دانلود بسته شد\",0,bodyBytes,started?(performance.now()-started)/1000:0)}}catch(e){finish(false,\"ساخت اتصال آزمایشی ناموفق بود\",0,0,0)}})}\n$(\"speedBtn\").onclick=async()=>{const b=$(\"speedBtn\"),ports=selected(),out=$(\"speed\");if(!ports.length){out.textContent=\"ابتدا حداقل یک پورت را در بخش تست پورت‌ها انتخاب کن.\" ;out.className=\"status error\";return}b.disabled=true;out.className=\"status\";out.innerHTML=\"\";const heading=document.createElement(\"div\");heading.className=\"result\";heading.textContent=\"در حال سنجش سرعت \"+ports.length+\" پورت انتخاب‌شده…\";out.appendChild(heading);const results=[];try{for(let i=0;i<ports.length;i+=2){const batch=await Promise.all(ports.slice(i,i+2).map(p=>speedProbe(p)));for(const r of batch){results.push(r);const row=document.createElement(\"div\");row.className=\"result\";const label=document.createElement(\"b\");label.textContent=\"پورت \"+r.port;const value=document.createElement(\"span\");value.className=r.ok?\"ok\":\"bad\";value.textContent=r.ok?r.mbps.toFixed(2)+\" Mbps · \"+(r.bytes/1048576).toFixed(2)+\" MiB · \"+r.seconds.toFixed(2)+\" ثانیه\":\"ناموفق · \"+r.msg+\" · \"+(r.bytes/1048576).toFixed(2)+\" MiB\";row.append(label,value);out.appendChild(row)}}const passed=results.filter(x=>x.ok).length;const summary=document.createElement(\"div\");summary.className=\"status \"+(passed?\"\":\"error\");summary.textContent=\"پایان سنجش · موفق: \"+passed+\" از \"+results.length+\" پورت · هر پورت جداگانه آزمایش شد.\";out.appendChild(summary);const details=document.createElement(\"div\");details.className=\"muted\";details.textContent=\"پروتکل: VLESS / WSS · SNI و Host: \"+location.hostname+\" · مسیر: \"+PATH+\" · مقصد: speedtest.tele2.net:80 · درخواست: GET /1MB.zip\";out.appendChild(details)}catch(e){const error=document.createElement(\"div\");error.className=\"status error\";error.textContent=\"سنجش سرعت با خطای غیرمنتظره متوقف شد.\";out.appendChild(error)}finally{b.disabled=false}};\n$(\"makeBtn\").onclick=()=>{const address=$(\"address\").value.trim(),sni=$(\"sni\").value.trim(),host=$(\"host\").value.trim(),path=$(\"path\").value.trim(),port=Number($(\"cfgPort\").value);const validHost=v=>{if(!v||/[\\s/?#@]/.test(v))return false;try{new URL(\"https://\"+(v.includes(\":\")&&!v.startsWith(\"[\")?\"[\"+v+\"]\":v));return true}catch{return false}};if(!validHost(address)||!validHost(sni)||!validHost(host)||!path.startsWith(\"/\")||/[\\r\\n]/.test(path)||!Number.isInteger(port)||port<1||port>65535){$(\"config\").textContent=\"مقادیر نامعتبر است: دامنه/IP، پورت ۱ تا ۶۵۵۳۵ و Path معتبر با / وارد کن.\";return}const link=\"vless://\"+UUID+\"@\"+(address.includes(\":\")&&!address.startsWith(\"[\")?\"[\"+address+\"]\":address)+\":\"+port+\"?encryption=none&security=tls&sni=\"+encodeURIComponent(sni)+\"&type=ws&host=\"+encodeURIComponent(host)+\"&path=\"+encodeURIComponent(path)+\"#Nimaei-Test-\"+port;$(\"config\").textContent=link};\nconst CF_PRESETS=[\"104.16.0.1\",\"104.17.0.1\",\"104.18.0.1\",\"104.19.0.1\",\"104.20.0.1\",\"104.21.0.1\",\"104.22.0.1\",\"104.23.0.1\",\"104.24.0.1\",\"104.25.0.1\",\"188.114.96.1\",\"188.114.97.1\"];\nconst LOCAL_PRESETS=[[\"دیوار\",\"divar.ir\"],[\"دیجی‌کالا\",\"digikala.com\"],[\"آپارات\",\"aparat.com\"],[\"کافه‌بازار\",\"cafebazaar.ir\"],[\"ایرنا\",\"irna.ir\"],[\"ایسنا\",\"isna.ir\"],[\"همراه اول\",\"mci.ir\"],[\"ایرانسل\",\"irancell.ir\"],[\"اسنپ\",\"snapp.ir\"],[\"روبیکا\",\"rubika.ir\"]];\nfunction renderPresets(){$(\"cfPresetList\").innerHTML=CF_PRESETS.map(ip=>'<label class=\"check\"><input type=\"checkbox\" name=\"cfPreset\" value=\"'+ip+'\"> '+ip+'</label>').join(\"\");$(\"localPresetList\").innerHTML=LOCAL_PRESETS.map(x=>'<label class=\"check\"><input type=\"checkbox\" name=\"localPreset\" value=\"'+x[1]+'\"> '+x[0]+' · '+x[1]+'</label>').join(\"\")}\nfunction selectedValues(name){return [...document.querySelectorAll('input[name=\"'+name+'\"]:checked')].map(x=>x.value)}\nfunction candidateList(raw){return raw.split(/[\\n,;]+/).map(x=>x.trim()).filter(Boolean)}\nfunction validAddress(value){if(!value||/[\\s/?#@]/.test(value))return false;try{const u=new URL(\"https://\"+(value.includes(\":\")&&!value.startsWith(\"[\")?\"[\"+value+\"]\":value));return !!u.hostname}catch{return false}}\nfunction buildCandidateLink(address,port,sni,host,path){const shownAddress=address.includes(\":\")&&!address.startsWith(\"[\")?\"[\"+address+\"]\":address;return \"vless://\"+UUID+\"@\"+shownAddress+\":\"+port+\"?encryption=none&security=tls&sni=\"+encodeURIComponent(sni)+\"&type=ws&host=\"+encodeURIComponent(host)+\"&path=\"+encodeURIComponent(path)+\"#Nimaei-\"+port}\nrenderPresets();\n$(\"selectAllBtn\").onclick=()=>document.querySelectorAll('#cfPresetList input,#localPresetList input').forEach(x=>x.checked=true);\n$(\"clearAllBtn\").onclick=()=>document.querySelectorAll('#cfPresetList input,#localPresetList input').forEach(x=>x.checked=false);\nfunction probeCandidateAddress(address,port){return new Promise(resolve=>{let done=false,ws,timer,gotHeader=false,responseText=\"\";const finish=(ok,msg,elapsed)=>{if(done)return;done=true;clearTimeout(timer);try{ws&&ws.close()}catch{}resolve({address,ok,msg,elapsed})};const started=performance.now();try{const target=address.includes(\":\")&&!address.startsWith(\"[\")?\"[\"+address+\"]\":address;ws=new WebSocket(\"wss://\"+target+\":\"+port+PATH);ws.binaryType=\"arraybuffer\";timer=setTimeout(()=>finish(false,\"مهلت اتصال تمام شد\",Math.round(performance.now()-started)),12000);ws.onopen=()=>ws.send(vlessPacket());ws.onerror=()=>finish(false,\"TLS یا WebSocket برقرار نشد\",Math.round(performance.now()-started));ws.onmessage=e=>{const bytes=e.data instanceof ArrayBuffer?new Uint8Array(e.data):new Uint8Array(e.data);let payload=bytes;if(!gotHeader){if(bytes.length<2)return;if(bytes[0]!==0||bytes[1]!==0)return finish(false,\"VLESS handshake ناموفق\",Math.round(performance.now()-started));gotHeader=true;payload=bytes.slice(2)}if(payload.length)responseText+=new TextDecoder().decode(payload);if(/HTTP\\/1\\.[01] 204\\b/.test(responseText))finish(true,\"TLS + WebSocket + VLESS + TCP موفق\",Math.round(performance.now()-started));else if(/HTTP\\/1\\.[01] [45]\\d\\d\\b/.test(responseText))finish(false,\"VLESS برقرار شد ولی پاسخ مقصد HTTP خطا بود\",Math.round(performance.now()-started))};ws.onclose=()=>{if(!done)finish(false,\"اتصال پیش از پاسخ کامل بسته شد\",Math.round(performance.now()-started))}}catch(e){finish(false,\"ساخت اتصال ناموفق بود\",Math.round(performance.now()-started))}})}\n$(\"candidateTestBtn\").onclick=async()=>{const custom=candidateList($(\"customCandidates\").value);const isIp=x=>/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(x)||x.includes(\":\");const domains=[...selectedValues(\"localPreset\"),...custom.filter(x=>!isIp(x))];const ips=[...selectedValues(\"cfPreset\"),...custom.filter(isIp)];const port=Number($(\"cfgPort\").value),box=$(\"candidateTestResults\"),button=$(\"candidateTestBtn\");box.hidden=false;box.innerHTML=\"\";button.disabled=true;try{if(!Number.isInteger(port)||port<1||port>65535)throw Error(\"پورت نامعتبر است\");const unique=[...new Set(domains)];if(!unique.length&&!ips.length){$(\"candidateStatus\").textContent=\"ابتدا دامنه یا IP انتخاب کن.\";$(\"candidateStatus\").className=\"status error\";return}for(const address of unique){const result=await probeCandidateAddress(address,port);const row=document.createElement(\"div\");row.className=\"result\";const name=document.createElement(\"b\");name.textContent=address;const status=document.createElement(\"span\");status.className=result.ok?\"ok\":\"bad\";status.textContent=result.msg+(result.elapsed?\" · \"+result.elapsed+\" ms\":\"\");row.append(name,status);box.appendChild(row)}for(const address of [...new Set(ips)]){const row=document.createElement(\"div\");row.className=\"result\";const name=document.createElement(\"b\");name.textContent=address;const status=document.createElement(\"span\");status.className=\"bad\";status.textContent=\"از مرورگر قابل تأیید نیست؛ تست با کلاینت VLESS و SNI جداگانه لازم است.\";row.append(name,status);box.appendChild(row)}$(\"candidateStatus\").textContent=\"تست دامنه‌ها تمام شد. نتیجه موفق یعنی همین دامنه روی همین پورت واقعاً به Worker رسیده و درخواست TCP آزمایشی پاسخ گرفته است؛ نتیجه IPها عمداً تأییدنشده باقی می‌ماند.\";$(\"candidateStatus\").className=\"status\"}catch(e){$(\"candidateStatus\").textContent=e.message||\"تست ناموفق بود.\";$(\"candidateStatus\").className=\"status error\"}finally{button.disabled=false}};\n$(\"candidateBtn\").onclick=()=>{const cf=selectedValues(\"cfPreset\"),local=selectedValues(\"localPreset\"),custom=candidateList($(\"customCandidates\").value),sni=$(\"sni\").value.trim(),host=$(\"host\").value.trim(),path=$(\"path\").value.trim(),port=Number($(\"cfgPort\").value);if(!Number.isInteger(port)||port<1||port>65535||!validAddress(sni)||!validAddress(host)||!path.startsWith(\"/\")||/[\\r\\n]/.test(path)){$(\"candidateStatus\").textContent=\"ابتدا Port، SNI، Host و Path معتبر را وارد کن.\";$(\"candidateStatus\").className=\"status error\";return}const all=[...cf.map(address=>({address,group:\"Cloudflare\"})),...local.map(address=>({address,group:\"دامنه داخلی\"})),...custom.map(address=>({address,group:\"دلخواه\"}))];const invalid=all.filter(x=>!validAddress(x.address));if(!all.length){$(\"candidateStatus\").textContent=\"حداقل یک گزینه انتخاب یا آدرس دلخواه وارد کن.\";$(\"candidateStatus\").className=\"status error\";return}if(invalid.length){$(\"candidateStatus\").textContent=\"آدرس نامعتبر: \"+invalid.map(x=>x.address).join(\"، \");$(\"candidateStatus\").className=\"status error\";return}const workerHost=location.hostname;const candidatePorts=[...new Set(PORTS.map(Number))];const candidatePaths=[...new Set(PATHS)];const expected=all.length*candidatePorts.length*candidatePaths.length;const lines=all.flatMap(x=>candidatePorts.flatMap(p=>candidatePaths.map((route,pathIndex)=>\"# \"+x.group+\" · \"+x.address+\" · Port \"+p+\" · Path \"+(pathIndex+1)+\"\\n\"+buildCandidateLink(x.address,p,sni,host,route))));const output=\"# Batch: \"+all.length+\" IP × \"+candidatePorts.length+\" ports × \"+candidatePaths.length+\" paths = \"+expected+\" configs\\n\\n\"+lines.join(\"\\n\\n\");const actual=(output.split(\"vless://\").length-1);if(actual!==expected){$(\"candidateOutput\").textContent=\"\";$(\"candidateStatus\").textContent=\"خطا در تولید: \"+actual+\" از \"+expected+\" کانفیگ ساخته شد؛ دوباره تلاش کن.\";$(\"candidateStatus\").className=\"status error\";return}$(\"candidateOutput\").textContent=output;$(\"candidateStatus\").textContent=actual+\" کانفیگ ساخته شد (\"+all.length+\" IP × \"+candidatePorts.length+\" پورت × \"+candidatePaths.length+\" مسیر)؛ اتصال همه IPها تضمین‌شده نیست.\";$(\"candidateStatus\").className=\"status\"};\n$(\"copyCandidatesBtn\").onclick=async()=>{const value=$(\"candidateOutput\").textContent;if(!value.startsWith(\"# \")){ $(\"candidateStatus\").textContent=\"ابتدا کانفیگ‌ها را بساز.\";$(\"candidateStatus\").className=\"status error\";return}try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(value)}else{const field=document.createElement(\"textarea\");field.value=value;field.style.position=\"fixed\";field.style.opacity=\"0\";document.body.appendChild(field);field.select();const ok=document.execCommand(\"copy\");field.remove();if(!ok)throw Error(\"copy failed\")} $(\"copyCandidatesBtn\").textContent=\"کپی شد\"}catch{$(\"candidateStatus\").textContent=\"کپی خودکار نشد؛ متن خروجی را دستی انتخاب کن.\";$(\"candidateStatus\").className=\"status error\"}};\n$(\"copyBtn\").onclick=async()=>{const value=$(\"config\").textContent;if(!value.startsWith(\"vless://\")){$(\"copyBtn\").textContent=\"اول لینک را بساز\";return}try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(value)}else{const field=document.createElement(\"textarea\");field.value=value;field.style.position=\"fixed\";field.style.opacity=\"0\";document.body.appendChild(field);field.select();const ok=document.execCommand(\"copy\");field.remove();if(!ok)throw Error(\"copy failed\")} $(\"copyBtn\").textContent=\"کپی شد\"}catch(e){$(\"copyBtn\").textContent=\"کپی نشد؛ لینک را دستی انتخاب کن\"}};\n</script></body></html>";

async function checkTcpEgress() {
  let socket, timer;
  try {
    socket = connect({ hostname: "www.google.com", port: 80 });
    await Promise.race([socket.opened,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("timeout")),4000)})]);
    return true;
  } catch { return false; }
  finally { clearTimeout(timer); try { await socket?.close(); } catch {} }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

async function handleVless(ws) {
  let socket, writer, reader;
  let headerBuffer = new Uint8Array(0);
  let dnsBuffer = new Uint8Array(0);
  let mode = "";
  let closed = false;
  let responseSent = false;
  let writeQueue = Promise.resolve();
  let incoming = Promise.resolve();

  const closeTunnel = async (code = 1000, reason = "Tunnel closed") => {
    if (closed) return;
    closed = true;
    try { if (writer) await writer.close(); } catch {}
    try { await socket?.close(); } catch {}
    try { if (ws.readyState === WebSocket.OPEN) ws.close(code, reason); } catch {}
  };
  const sendVlessResponse = version => {
    if (responseSent || ws.readyState !== WebSocket.OPEN) return;
    responseSent = true;
    ws.send(new Uint8Array([version, 0]));
  };
  const enqueueWrite = chunk => {
    writeQueue = writeQueue.then(async () => {
      if (!closed && writer) await writer.write(chunk);
    });
    return writeQueue;
  };
  const readTcp = async () => {
    reader = socket.readable.getReader();
    try {
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (ws.readyState !== WebSocket.OPEN) break;
        if (ws.bufferedAmount > 1024 * 1024) return closeTunnel(1013, "Client is too slow");
        ws.send(value instanceof Uint8Array ? value : new Uint8Array(value));
      }
      await closeTunnel(1000, "Remote TCP closed");
    } catch {
      await closeTunnel(1011, "TCP read failed");
    } finally {
      try { reader.releaseLock(); } catch {}
    }
  };
  const handleDnsFrames = async () => {
    while (!closed && dnsBuffer.length >= 2) {
      const size = (dnsBuffer[0] << 8) | dnsBuffer[1];
      if (!size || size > 4096) return closeTunnel(1009, "Invalid DNS datagram size");
      if (dnsBuffer.length < size + 2) return;
      const packet = dnsBuffer.slice(2, size + 2);
      dnsBuffer = dnsBuffer.slice(size + 2);
      try {
        const response = await fetch("https://cloudflare-dns.com/dns-query", {
          method: "POST",
          headers: { "content-type": "application/dns-message", "accept": "application/dns-message" },
          body: packet
        });
        if (!response.ok) throw new Error("DNS upstream failed");
        const answer = new Uint8Array(await response.arrayBuffer());
        if (answer.length > 4096) throw new Error("DNS answer too large");
        const framed = new Uint8Array(answer.length + 2);
        framed[0] = answer.length >> 8;
        framed[1] = answer.length & 255;
        framed.set(answer, 2);
        if (ws.readyState !== WebSocket.OPEN) return;
        if (ws.bufferedAmount > 1024 * 1024) return closeTunnel(1013, "Client is too slow");
        ws.send(framed);
      } catch {
        return closeTunnel(1011, "DNS-over-HTTPS failed");
      }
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
    } catch { return closeTunnel(1003, "Unsupported message"); }

    if (mode === "tcp") {
      try { await enqueueWrite(chunk); } catch { await closeTunnel(1011, "TCP write failed"); }
      return;
    }
    if (mode === "dns-udp") {
      if (dnsBuffer.length + chunk.length > 65536) return closeTunnel(1009, "DNS buffer too large");
      dnsBuffer = concatBytes(dnsBuffer, chunk);
      await handleDnsFrames();
      return;
    }

    if (headerBuffer.length + chunk.length > 8192) return closeTunnel(1009, "VLESS header too large");
    headerBuffer = concatBytes(headerBuffer, chunk);
    let parsed;
    try { parsed = parseVlessHeader(headerBuffer); } catch { parsed = null; }
    if (parsed === "incomplete") return;
    if (!parsed) return closeTunnel(1008, "Invalid VLESS request");

    if (parsed.command === 1) {
      try {
        socket = connect({ hostname: parsed.host, port: parsed.port });
        let connectTimer;
        try {
          await Promise.race([
            socket.opened,
            new Promise((_, reject) => {
              connectTimer = setTimeout(() => reject(new Error("TCP connect timeout")), 10000);
            })
          ]);
        } finally {
          clearTimeout(connectTimer);
        }
        writer = socket.writable.getWriter();
        mode = "tcp";
        sendVlessResponse(parsed.version);
        if (parsed.payload.length) await enqueueWrite(parsed.payload);
        headerBuffer = new Uint8Array(0);
        readTcp();
      } catch { await closeTunnel(1011, "TCP connect failed"); }
      return;
    }

    // Workers provide TCP sockets, not raw UDP sockets. DNS UDP is relayed through DoH.
    if (parsed.command === 2 && parsed.port === 53) {
      mode = "dns-udp";
      sendVlessResponse(parsed.version);
      dnsBuffer = parsed.payload;
      headerBuffer = new Uint8Array(0);
      await handleDnsFrames();
      return;
    }
    await closeTunnel(1008, "Only TCP and DNS UDP port 53 are supported");
  };

  let queuedIncomingBytes = 0;
  ws.addEventListener("message", event => {
    const data = event.data;
    const size = data instanceof ArrayBuffer ? data.byteLength :
      ArrayBuffer.isView(data) ? data.byteLength :
      data instanceof Blob ? data.size : 0;
    if (!size || size > 1024 * 1024 || queuedIncomingBytes + size > 1024 * 1024) {
      closeTunnel(1009, "Incoming queue limit exceeded");
      return;
    }
    queuedIncomingBytes += size;
    incoming = incoming
      .then(() => processMessage(event))
      .catch(() => closeTunnel(1011, "Message processing failed"))
      .finally(() => { queuedIncomingBytes = Math.max(0, queuedIncomingBytes - size); });
  });
  ws.addEventListener("close", () => closeTunnel(1000, "Client disconnected"));
  ws.addEventListener("error", () => closeTunnel(1011, "WebSocket error"));
}


/** Optional Trojan-over-WebSocket TCP adapter. Configure TROJAN_PASSWORD_HASH as hex(SHA-224(password)). */
async function handleTrojan(ws, passwordHash) {
  let socket, writer, reader, header = new Uint8Array(0);
  let writeQueue = Promise.resolve(), incoming = Promise.resolve(), queuedBytes = 0;
  let closed = false, mode = "handshake";
  const close = async (code = 1000, reason = "Tunnel closed") => {
    if (closed) return;
    closed = true;
    try { if (writer) await writer.close(); } catch {}
    try { await socket?.close(); } catch {}
    try { if (ws.readyState === WebSocket.OPEN) ws.close(code, reason); } catch {}
  };
  const enqueue = chunk => { writeQueue = writeQueue.then(async () => { if (!closed && writer) await writer.write(chunk); }); return writeQueue; };
  const readRemote = async () => {
    reader = socket.readable.getReader();
    try {
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (ws.readyState !== WebSocket.OPEN) break;
        if (ws.bufferedAmount > 1024 * 1024) return close(1013, "Client is too slow");
        ws.send(value instanceof Uint8Array ? value : new Uint8Array(value));
      }
      await close(1000, "Remote TCP closed");
    } catch { await close(1011, "TCP read failed"); }
    finally { try { reader.releaseLock(); } catch {} }
  };
  const process = async event => {
    if (closed) return;
    let chunk;
    try {
      if (event.data instanceof ArrayBuffer) chunk = new Uint8Array(event.data);
      else if (ArrayBuffer.isView(event.data)) chunk = new Uint8Array(event.data.buffer, event.data.byteOffset, event.data.byteLength);
      else if (event.data instanceof Blob) chunk = new Uint8Array(await event.data.arrayBuffer());
      else return;
    } catch { return close(1003, "Unsupported message"); }
    if (mode === "tcp") { try { await enqueue(chunk); } catch { await close(1011, "TCP write failed"); } return; }
    if (!/^[a-f0-9]{56}$/.test(passwordHash || "")) return close(1011, "Trojan password hash is not configured");
    if (header.length + chunk.length > 8192) return close(1009, "Trojan request too large");
    header = concatBytes(header, chunk);
    const parsed = parseTrojanRequest(header, passwordHash);
    if (parsed === "incomplete") return;
    if (!parsed) return close(1008, "Invalid Trojan request");
    try {
      socket = connect({ hostname: parsed.host, port: parsed.port });
      let timer;
      try { await Promise.race([socket.opened, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("TCP connect timeout")), 10000); })]); }
      finally { clearTimeout(timer); }
      writer = socket.writable.getWriter(); mode = "tcp";
      if (parsed.payload.length) await enqueue(parsed.payload);
      header = new Uint8Array(0); readRemote();
    } catch { await close(1011, "TCP connect failed"); }
  };
  ws.addEventListener("message", event => {
    const data = event.data;
    const size = data instanceof ArrayBuffer ? data.byteLength : ArrayBuffer.isView(data) ? data.byteLength : data instanceof Blob ? data.size : 0;
    if (!size || size > 1024 * 1024 || queuedBytes + size > 1024 * 1024) { close(1009, "Incoming queue limit exceeded"); return; }
    queuedBytes += size;
    incoming = incoming.then(() => process(event)).catch(() => close(1011, "Message processing failed"))
      .finally(() => { queuedBytes = Math.max(0, queuedBytes - size); });
  });
  ws.addEventListener("close", () => close(1000, "Client disconnected"));
  ws.addEventListener("error", () => close(1011, "WebSocket error"));
}
function parseTrojanRequest(data, expectedHash) {
  if (data.length < 60) return "incomplete";
  let hash = "";
  for (let i = 0; i < 56; i++) hash += String.fromCharCode(data[i]);
  if (hash !== expectedHash || data[56] !== 13 || data[57] !== 10 || data[58] !== 1) return null;
  const type = data[59]; let host, offset = 60;
  if (type === 1) {
    if (data.length < offset + 8) return "incomplete";
    host = Array.from(data.subarray(offset, offset + 4)).join("."); offset += 4;
  } else if (type === 3) {
    if (data.length < offset + 1) return "incomplete";
    const length = data[offset++]; if (!length) return null;
    if (data.length < offset + length + 4) return "incomplete";
    host = new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(offset, offset + length)); offset += length;
  } else if (type === 4) {
    if (data.length < offset + 20) return "incomplete";
    const groups = [];
    for (let i = 0; i < 8; i++) groups.push(((data[offset + i * 2] << 8) | data[offset + i * 2 + 1]).toString(16));
    host = groups.join(":"); offset += 16;
  } else return null;
  if (data.length < offset + 4) return "incomplete";
  const port = (data[offset] << 8) | data[offset + 1];
  if (data[offset + 2] !== 13 || data[offset + 3] !== 10 || !port || !host) return null;
  return { host, port, payload: data.slice(offset + 4) };
}

function parseVlessHeader(data) {
  if (data.length < 18) return "incomplete";
  const version = data[0];
  if (version !== 0) return null;
  const expected = UUID.replaceAll("-", "");
  let id = "";
  for (let i = 1; i < 17; i++) id += data[i].toString(16).padStart(2, "0");
  if (id !== expected) return null;

  const addonLength = data[17];
  const commandIndex = 18 + addonLength;
  if (data.length < commandIndex + 4) return "incomplete";
  const command = data[commandIndex];
  if (command !== 1 && command !== 2) return null;
  const port = (data[commandIndex + 1] << 8) | data[commandIndex + 2];
  const addressType = data[commandIndex + 3];
  let host, offset = commandIndex + 4;

  if (addressType === 1) {
    if (data.length < offset + 4) return "incomplete";
    host = Array.from(data.subarray(offset, offset + 4)).join(".");
    offset += 4;
  } else if (addressType === 2) {
    if (data.length < offset + 1) return "incomplete";
    const length = data[offset++];
    if (!length) return null;
    if (data.length < offset + length) return "incomplete";
    host = new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(offset, offset + length));
    offset += length;
  } else if (addressType === 3) {
    if (data.length < offset + 16) return "incomplete";
    const groups = [];
    for (let i = 0; i < 8; i++) groups.push(((data[offset + i * 2] << 8) | data[offset + i * 2 + 1]).toString(16));
    host = groups.join(":");
    offset += 16;
  } else return null;

  if (!port || !host) return null;
  return { version, command, host, port, payload: data.slice(offset) };
}

function concatBytes(left, right) {
  if (!left.length) return right.slice();
  if (!right.length) return left.slice();
  const merged = new Uint8Array(left.length + right.length);
  merged.set(left);
  merged.set(right, left.length);
  return merged;
}

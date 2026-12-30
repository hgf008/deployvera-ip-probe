const http = require("http");
const https = require("https");

const port = Number(process.env.PORT) || 3000;
const appLabel = process.env.APP_LABEL || "DeployVera Free IP Probe";

// 友情链接：在这里增删，格式 { name: "显示名", url: "https://..." }
const FRIEND_LINKS = [
  { name: "115网盘论坛", url: "https://115.nkk.de5.net/" },
  { name: "GitHub 源码", url: "https://github.com/" },
];

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === "127.0.0.1" || ip === "::1" || ip === "localhost") return true;
  if (ip.startsWith("10.") || ip.startsWith("192.168.")) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
  return false;
}

function pickFirstValidIp(raw) {
  if (!raw) return "";
  const parts = String(raw)
    .split(",")
    .map((s) => s.trim().replace(/^::ffff:/, ""))
    .filter(Boolean);
  for (const ip of parts) {
    if (!isPrivateIp(ip) && /^[a-fA-F0-9.:]+$/.test(ip)) {
      return ip;
    }
  }
  return parts[0] || "";
}

function getClientIp(req) {
  const cfIp = pickFirstValidIp(req.headers["cf-connecting-ip"]);
  if (cfIp) return cfIp;

  const realIp = pickFirstValidIp(req.headers["x-real-ip"]);
  if (realIp) return realIp;

  const xffIp = pickFirstValidIp(req.headers["x-forwarded-for"]);
  if (xffIp) return xffIp;

  const addr = req.socket.remoteAddress || "";
  return addr.replace(/^::ffff:/, "");
}

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith("https:") ? https : http;
    const req = lib.get(url, { timeout: 5000, headers: { "User-Agent": "deployvera-ip-probe/2.0" } }, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("timeout", () => {
      req.destroy(new Error("timeout"));
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj, null, 2));
}

// IP 类型 & 来源判定 + 欺诈值/综合评分（启发式，规则公开）
// 数据源：ip-api.com（proxy/hosting/mobile 标记）+ ipquery.io（is_vpn/is_proxy/is_tor/is_datacenter/risk_score），均免费免注册。
function assessIntel(geo, risk) {
  const flags = {
    datacenter: Boolean(geo?.hosting || risk?.is_datacenter),
    proxy: Boolean(geo?.proxy || risk?.is_proxy),
    vpn: Boolean(risk?.is_vpn),
    tor: Boolean(risk?.is_tor),
    mobile: Boolean(geo?.mobile || risk?.is_mobile),
  };

  let type = "住宅宽带";
  if (flags.tor) type = "Tor 出口节点";
  else if (flags.vpn) type = "VPN";
  else if (flags.proxy) type = "代理";
  else if (flags.datacenter) type = "机房 / 托管";
  else if (flags.mobile) type = "移动网络";

  // 综合评分：满分 100，按风险特征扣分
  let score = 100;
  const deductions = [];
  if (flags.datacenter) { score -= 40; deductions.push("机房IP -40"); }
  if (flags.proxy) { score -= 30; deductions.push("代理 -30"); }
  if (flags.vpn) { score -= 25; deductions.push("VPN -25"); }
  if (flags.tor) { score -= 50; deductions.push("Tor -50"); }
  const riskScore = Number(risk?.risk_score);
  if (Number.isFinite(riskScore) && riskScore > 0) {
    const d = Math.min(30, Math.round(riskScore * 0.3));
    score -= d;
    deductions.push(`风险分${riskScore} -${d}`);
  }
  score = Math.max(0, Math.min(100, score));

  // 欺诈值：优先用 ipquery 风险分与本地扣分取高者，夹在 0-100
  const fraud = Math.max(
    0,
    Math.min(100, Math.max(Number.isFinite(riskScore) ? riskScore : 0, 100 - score))
  );

  const quality =
    score >= 80 ? "优质网络" : score >= 60 ? "良好网络" : score >= 40 ? "普通网络" : "高风险网络";

  return { type, flags, fraud, score, quality, deductions };
}

const HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${appLabel}</title>
  <style>
    :root {
      --bg: #0b1020;
      --card: rgba(255, 255, 255, 0.06);
      --border: rgba(255, 255, 255, 0.12);
      --text: #eef2ff;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --bad: #f87171;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
      color: var(--text);
      background:
        radial-gradient(900px 500px at 15% -10%, rgba(56, 189, 248, 0.22), transparent 60%),
        radial-gradient(800px 500px at 85% 0%, rgba(129, 140, 248, 0.2), transparent 60%),
        var(--bg);
      display: flex;
      align-items: flex-start;
      justify-content: center;
      padding: 24px;
    }
    .wrap { width: 100%; max-width: 860px; }
    .top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 18px;
      gap: 12px;
      flex-wrap: wrap;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      background: var(--card);
      border: 1px solid var(--border);
      font-size: 13px;
      color: var(--muted);
    }
    .dot {
      width: 8px; height: 8px; border-radius: 50%;
      background: var(--ok);
      box-shadow: 0 0 10px var(--ok);
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 28px;
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      box-shadow: 0 20px 60px rgba(0, 0, 0, 0.35);
      margin-bottom: 16px;
    }
    .label { font-size: 13px; color: var(--muted); letter-spacing: 0.04em; margin-bottom: 8px; }
    .score-row { display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
    .score-num { font-size: 52px; font-weight: 800; line-height: 1; }
    .score-num small { font-size: 16px; color: var(--muted); font-weight: 500; }
    .verdict { font-size: 15px; line-height: 1.6; }
    .verdict .q { font-weight: 700; }
    .dual { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 680px) { .dual { grid-template-columns: 1fr; } }
    .stack h3 { font-size: 14px; color: var(--muted); margin-bottom: 8px; font-weight: 600; }
    .ip {
      font-size: clamp(20px, 3.4vw, 28px);
      font-weight: 700;
      letter-spacing: -0.02em;
      background: linear-gradient(90deg, #ffffff, #bae6fd, #c7d2fe);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      word-break: break-all;
      margin-bottom: 14px;
    }
    .btn {
      border: 1px solid var(--border);
      background: rgba(255, 255, 255, 0.08);
      color: var(--text);
      padding: 10px 16px;
      border-radius: 12px;
      cursor: pointer;
      font-size: 14px;
      transition: 0.2s ease;
    }
    .btn:hover { background: rgba(255, 255, 255, 0.16); transform: translateY(-1px); }
    .btn-primary {
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      border: none;
      color: #0b1020;
      font-weight: 600;
    }
    .search { display: flex; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }
    .search input {
      flex: 1;
      min-width: 200px;
      padding: 12px 16px;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: rgba(0, 0, 0, 0.28);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    .search input:focus { border-color: var(--accent); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
    .item {
      background: rgba(0, 0, 0, 0.22);
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 14px;
      padding: 14px 16px;
    }
    .item .k { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
    .item .v { font-size: 14px; font-weight: 500; word-break: break-word; }
    .tag {
      display: inline-block; padding: 1px 9px; border-radius: 999px;
      font-size: 12px; font-weight: 600; margin-right: 6px;
    }
    .tag-good { background: rgba(52, 211, 153, 0.16); color: var(--ok); }
    .tag-warn { background: rgba(251, 191, 36, 0.16); color: var(--warn); }
    .tag-bad { background: rgba(248, 113, 113, 0.16); color: var(--bad); }
    .tag-info { background: rgba(56, 189, 248, 0.16); color: var(--accent); }
    .bar { height: 8px; background: rgba(255,255,255,0.08); border-radius: 999px; overflow: hidden; margin-top: 8px; }
    .bar > i { display: block; height: 100%; border-radius: 999px; transition: width 0.6s ease; }
    .footer {
      margin-top: 16px;
      display: flex;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
      flex-wrap: wrap;
      gap: 8px;
      line-height: 1.7;
    }
    .err { color: #fca5a5; font-size: 13px; margin-bottom: 12px; min-height: 18px; }
    .friend-links { text-align: center; font-size: 13px; color: var(--muted); padding: 4px 0 8px; }
    .friend-links a { color: var(--muted); text-decoration: none; margin: 0 8px; transition: 0.2s ease; }
    .friend-links a:hover { color: var(--accent); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div class="badge"><span class="dot"></span><span>${appLabel}</span></div>
      <div class="badge" id="uptime">运行检测中...</div>
    </div>

    <div class="card">
      <div class="label">综合评分（双栈取低者）</div>
      <div class="score-row">
        <div class="score-num"><span id="scoreNum">-</span><small> / 100</small></div>
        <div class="verdict" id="verdict">正在探测 IPv4 / IPv6 双出口…</div>
      </div>
    </div>

    <div class="dual">
      <div class="card stack" id="card4"><h3>你的 IPv4 出口</h3><div class="ip">探测中…</div></div>
      <div class="card stack" id="card6"><h3>你的 IPv6 出口</h3><div class="ip">探测中…</div></div>
    </div>

    <div class="card">
      <div class="label">查任意 IP</div>
      <form class="search" id="searchForm">
        <input id="ipInput" placeholder="输入任意 IPv4 / IPv6 地址查询" />
        <button class="btn btn-primary" type="submit">查询 IP</button>
        <button class="btn" type="button" id="copyBtn">复制报告</button>
      </form>
      <div class="err" id="errText"></div>
      <div id="searchResult"></div>
      <div class="footer">
        <span>API 接口：<code>/api/ip</code> · 健康检查：<code>/health</code><br>
        评分规则：满分 100，机房 -40、代理 -30、VPN -25、Tor -50，风险分按 0.3 倍扣（上限 -30）；欺诈值取风险分与扣分高者。数据来自免费接口 ip-api.com + ipquery.io，为启发式估算。</span>
        <span id="timeText">-</span>
      </div>
    </div>

    <div class="friend-links">
      友情链接：${FRIEND_LINKS.map((l) => `<a href="${l.url}" target="_blank" rel="noopener noreferrer">${l.name}</a>`).join("·")}
    </div>
  </div>

  <script>
    const $ = (id) => document.getElementById(id);
    const results = {}; // {v4: data, v6: data}

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    }
    function scoreColor(s) { return s >= 80 ? "var(--ok)" : s >= 50 ? "var(--warn)" : "var(--bad)"; }
    function qualityTag(intel) {
      const cls = intel.score >= 80 ? "tag-good" : intel.score >= 50 ? "tag-warn" : "tag-bad";
      return '<span class="tag ' + cls + '">' + esc(intel.quality) + "</span>";
    }

    function renderStack(el, title, data) {
      const g = data.geo || {};
      const it = data.intel || {};
      const rows = [
        ["国家 / 地区", g.country || "-"],
        ["省 / 城市", [g.region, g.city].filter(Boolean).join(" / ") || "-"],
        ["运营商 (ISP)", g.isp || "-"],
        ["AS 编号 / 组织", g.as || "-"],
        ["IP 类型 & 来源", esc(it.type || "未知")],
        ["网络类型", qualityTag(it) + (it.deductions?.length ? '<span class="tag tag-info">' + esc(it.deductions.join("、")) + "</span>" : "")],
        ["欺诈值（估算）", (it.fraud ?? "-") + " / 100"],
        ["时区", g.timezone || "-"],
      ];
      el.innerHTML =
        "<h3>" + title + "</h3>" +
        '<div class="ip">' + esc(data.ip) + "</div>" +
        '<div class="grid">' +
        '<div class="item"><div class="k">单栈评分</div><div class="v"><b style="color:' + scoreColor(it.score ?? 0) + '">' + (it.score ?? "-") + "</b> / 100" +
        '<div class="bar"><i style="width:' + (it.score ?? 0) + "%;background:" + scoreColor(it.score ?? 0) + '"></i></div></div></div>' +
        rows.map(([k, v]) => '<div class="item"><div class="k">' + k + '</div><div class="v">' + v + "</div></div>").join("") +
        "</div>";
    }

    function updateVerdict() {
      const stacks = [results.v4, results.v6].filter(Boolean);
      if (!stacks.length) return;
      const worst = Math.min(...stacks.map((d) => d.intel?.score ?? 100));
      $("scoreNum").textContent = worst;
      $("scoreNum").style.color = scoreColor(worst);
      const parts = [];
      if (results.v4) parts.push("IPv4 " + results.v4.intel.type + "（" + results.v4.intel.score + "分）");
      else parts.push("IPv4 未检测到");
      if (results.v6) parts.push("IPv6 " + results.v6.intel.type + "（" + results.v6.intel.score + "分）");
      else parts.push("IPv6 未检测到");
      let consistency = "";
      if (results.v4 && results.v6) {
        const sameCountry = results.v4.geo?.country === results.v6.geo?.country;
        consistency = sameCountry ? "双栈同国家，未见明显分流。" : "双栈国家不同，可能走了分流/代理。";
      }
      const quality = worst >= 80 ? "优质网络" : worst >= 60 ? "良好网络" : worst >= 40 ? "普通网络" : "高风险网络";
      $("verdict").innerHTML = '<span class="q">' + quality + "</span> · " + esc(parts.join("，")) + "。" + esc(consistency);
      $("timeText").textContent = "更新时间：" + new Date().toLocaleString();
    }

    // 出口探测接口链：ipify 在部分网络（尤其国内直连）会被墙/超时，逐个回退；
    // 最后兜底用本站 /api/ip（服务器看到的客户端 IP，至少保证 IPv4 能显示）。
    const PROBE_URLS = {
      v4: [
        "https://api4.ipify.org?format=json",
        "https://ipv4.icanhazip.com",
        "https://v4.ident.me",
        "https://api.ip.sb/ip",
      ],
      v6: [
        "https://api6.ipify.org?format=json",
        "https://ipv6.icanhazip.com",
        "https://v6.ident.me",
        "https://api.ip.sb/ip",
      ],
    };

    async function fetchIpFrom(url) {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 6000);
      try {
        const text = await (await fetch(url, { signal: ctrl.signal })).text();
        clearTimeout(t);
        const m = text.match(/[a-fA-F0-9]{0,4}(?::[a-fA-F0-9]{0,4}){2,7}|\\d{1,3}(?:\\.\\d{1,3}){3}/);
        return m ? m[0] : null;
      } catch {
        clearTimeout(t);
        return null;
      }
    }

    async function probeStack(key, elId, title) {
      const el = $(elId);
      let ip = null;
      for (const url of PROBE_URLS[key]) {
        ip = await fetchIpFrom(url);
        if (ip && (key === "v6") === ip.includes(":")) break;
        ip = null;
      }
      try {
        if (!ip && key === "v4") {
          // 兜底：本站服务器看到的客户端 IP
          const data = await (await fetch("/api/ip")).json();
          if (data.ip && data.ip !== "unknown" && !data.ip.includes(":")) {
            results[key] = data;
            renderStack(el, title, data);
            updateVerdict();
            return;
          }
        }
        if (!ip) throw new Error("no ip");
        const data = await (await fetch("/api/ip?ip=" + encodeURIComponent(ip))).json();
        results[key] = data;
        renderStack(el, title, data);
      } catch (e) {
        el.innerHTML = "<h3>" + title + '</h3><div class="ip">未检测到</div><div class="item"><div class="k">状态</div><div class="v">无此协议出口（网络不支持，或探测接口被拦截）</div></div>';
      }
      updateVerdict();
    }

    async function queryIp(targetIp) {
      $("errText").textContent = "";
      $("searchResult").innerHTML = '<div class="label">查询中…</div>';
      try {
        const res = await fetch("/api/ip?ip=" + encodeURIComponent(targetIp.trim()));
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "查询失败");
        const holder = document.createElement("div");
        renderStack(holder, "查询结果", data);
        $("searchResult").innerHTML = "";
        $("searchResult").appendChild(holder);
      } catch (e) {
        $("searchResult").innerHTML = "";
        $("errText").textContent = e.message;
      }
    }

    async function loadHealth() {
      try {
        const data = await (await fetch("/health")).json();
        const s = data.uptimeSec;
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        $("uptime").textContent = "在线 · 已运行 " + (d > 0 ? d + " 天 " : "") + h + " 小时 " + m + " 分";
      } catch {
        $("uptime").textContent = "健康检查异常";
      }
    }

    $("searchForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const v = $("ipInput").value.trim();
      if (v) queryIp(v);
    });

    $("copyBtn").addEventListener("click", async () => {
      const lines = ["IP 检测报告 " + new Date().toLocaleString()];
      for (const [k, name] of [["v4", "IPv4"], ["v6", "IPv6"]]) {
        const d = results[k];
        if (d) lines.push(name + ": " + d.ip + " | " + (d.geo?.country || "") + " " + (d.geo?.city || "") + " | " + d.intel.type + " | 欺诈值 " + d.intel.fraud + " | 评分 " + d.intel.score + " (" + d.intel.quality + ")");
        else lines.push(name + ": 未检测到");
      }
      await navigator.clipboard.writeText(lines.join("\\n"));
      const old = $("copyBtn").textContent;
      $("copyBtn").textContent = "已复制 ✓";
      setTimeout(() => ($("copyBtn").textContent = old), 1500);
    });

    probeStack("v4", "card4", "你的 IPv4 出口");
    probeStack("v6", "card6", "你的 IPv6 出口");
    loadHealth();
    setInterval(loadHealth, 10000);
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (urlObj.pathname === "/health") {
    return sendJson(res, 200, { ok: true, uptimeSec: Math.floor(process.uptime()) });
  }

  if (urlObj.pathname === "/api/ip") {
    const queryIp = (urlObj.searchParams.get("ip") || "").trim();
    const targetIp = queryIp || getClientIp(req);

    if (queryIp && !/^[a-fA-F0-9.:]+$/.test(queryIp)) {
      return sendJson(res, 400, { error: "请输入有效的 IPv4 或 IPv6 地址" });
    }

    let geo = null;
    let risk = null;
    if (targetIp && !isPrivateIp(targetIp)) {
      const [geoRes, riskRes] = await Promise.allSettled([
        fetchJson(
          `http://ip-api.com/json/${encodeURIComponent(targetIp)}?lang=zh-CN&fields=status,message,country,regionName,city,isp,as,timezone,proxy,hosting,mobile,query`
        ),
        fetchJson(`https://api.ipquery.io/${encodeURIComponent(targetIp)}`),
      ]);
      if (geoRes.status === "fulfilled" && geoRes.value.status === "success") {
        const info = geoRes.value;
        geo = {
          country: info.country,
          region: info.regionName,
          city: info.city,
          isp: info.isp,
          as: info.as,
          timezone: info.timezone,
          proxy: Boolean(info.proxy),
          hosting: Boolean(info.hosting),
          mobile: Boolean(info.mobile),
        };
      }
      if (riskRes.status === "fulfilled" && riskRes.value.risk) {
        risk = riskRes.value.risk;
        // ip-api 失败时用 ipquery 的归属地兜底
        if (!geo && riskRes.value.location) {
          const loc = riskRes.value.location;
          geo = {
            country: loc.country,
            region: loc.state,
            city: loc.city,
            isp: riskRes.value.isp?.isp || "",
            as: [riskRes.value.isp?.asn, riskRes.value.isp?.org].filter(Boolean).join(" "),
            timezone: loc.timezone,
            proxy: Boolean(risk.is_proxy),
            hosting: Boolean(risk.is_datacenter),
            mobile: Boolean(risk.is_mobile),
          };
        }
      }
    }

    const displayHost = req.headers["x-forwarded-host"] || req.headers.host || "";

    return sendJson(res, 200, {
      app: appLabel,
      ip: targetIp || "unknown",
      geo,
      intel: assessIntel(geo, risk),
      host: displayHost,
      time: new Date().toISOString(),
    });
  }

  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(HTML);
});

server.listen(port, "0.0.0.0", () => {
  console.log(`Listening on 0.0.0.0:${port}`);
});

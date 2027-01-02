// IPTest · 现代 IP 检测工具箱（单文件版，零依赖）
// 页面：/ IP检测  /routing 分流测试  /dns DNS泄露
// 接口：/api/ip  /api/dns-leak/id  /api/dns-leak/result  /health
// 环境变量：PORT、APP_LABEL
const http = require("http");
const https = require("https");
const dns = require("dns").promises;

const port = Number(process.env.PORT) || 3000;
const appLabel = process.env.APP_LABEL || "IPTest";
const VERSION = "iptest-v2";

const FRIEND_LINKS = [
  { name: "115网盘论坛", url: "https://115.nkk.de5.net/" },
  { name: "GitHub 源码", url: "https://github.com/" },
];

function isPrivateIp(ip) {
  if (!ip) return true;
  const s = String(ip).toLowerCase();
  if (s === "127.0.0.1" || s === "::1" || s === "localhost") return true;
  if (s.startsWith("10.") || s.startsWith("192.168.") || s.startsWith("169.254.")) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(s)) return true;
  if (s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd")) return true;
  if (/^198\.(1[89])\./.test(s) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(s)) return true; // 基准测试/CGNAT 保留段
  if (s.startsWith("0.") || s.startsWith("240.")) return true;
  return false;
}

function pickFirstValidIp(raw) {
  if (!raw) return "";
  const parts = String(raw).split(",").map((s) => s.trim().replace(/^::ffff:/, "")).filter(Boolean);
  for (const ip of parts) {
    if (!isPrivateIp(ip) && /^[a-fA-F0-9.:]+$/.test(ip)) return ip;
  }
  return parts[0] || "";
}

function getClientIp(req) {
  return (
    pickFirstValidIp(req.headers["cf-connecting-ip"]) ||
    pickFirstValidIp(req.headers["x-real-ip"]) ||
    pickFirstValidIp(req.headers["x-forwarded-for"]) ||
    String(req.socket.remoteAddress || "").replace(/^::ffff:/, "")
  );
}

function fetchText(url, redirects, timeoutMs, extraHeaders) {
  const left = redirects == null ? 3 : redirects;
  const timeout = timeoutMs || 6000;
  return new Promise((resolve, reject) => {
    const lib = url.startsWith("https:") ? https : http;
    const headers = { "User-Agent": "iptest-probe/2.0", Accept: "application/json,text/plain,*/*", ...(extraHeaders || {}) };
    const req = lib.get(url, { timeout, headers }, (res) => {
      const hardTimer = setTimeout(() => req.destroy(new Error("deadline")), timeout);
      res.on("end", () => clearTimeout(hardTimer));
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && left > 0) {
        res.resume();
        resolve(fetchText(new URL(res.headers.location, url).toString(), left - 1, timeout, extraHeaders));
        return;
      }
      let data = "";
      res.on("data", (c) => { data += c; if (data.length > 2000000) req.destroy(new Error("too large")); });
      res.on("end", () => resolve({ status: res.statusCode, text: data }));
    });
    const connectTimer = setTimeout(() => req.destroy(new Error("deadline")), timeout + 500);
    req.on("response", () => clearTimeout(connectTimer));
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
  });
}

async function fetchJson(url, timeoutMs, extraHeaders) {
  const r = await fetchText(url, 3, timeoutMs, extraHeaders);
  return JSON.parse(r.text);
}

// 地理位置中文化：国家用 Intl 简体中文名，省/市先查常用对照表，再用逆地理编码补齐
const PLACE_ZH = {
  "Hong Kong":"香港","Kowloon":"九龙","New Territories":"新界","Macau":"澳门","Taipei":"台北","Taichung":"台中","Kaohsiung":"高雄",
  "Beijing":"北京","Shanghai":"上海","Guangzhou":"广州","Shenzhen":"深圳","Chengdu":"成都","Hangzhou":"杭州","Wuhan":"武汉",
  "Nanjing":"南京","Tianjin":"天津","Chongqing":"重庆","Suzhou":"苏州","Xiamen":"厦门","Qingdao":"青岛","Dalian":"大连",
  "Singapore":"新加坡","Tokyo":"东京","Osaka":"大阪","Seoul":"首尔","Busan":"釜山","Bangkok":"曼谷","Jakarta":"雅加达",
  "Kuala Lumpur":"吉隆坡","Manila":"马尼拉","Hanoi":"河内","Ho Chi Minh City":"胡志明市","Mumbai":"孟买","Delhi":"德里",
  "Sydney":"悉尼","Melbourne":"墨尔本","Brisbane":"布里斯班","Perth":"珀斯","Auckland":"奥克兰","London":"伦敦",
  "Frankfurt":"法兰克福","Berlin":"柏林","Amsterdam":"阿姆斯特丹","Paris":"巴黎","Madrid":"马德里","Milan":"米兰",
  "Zurich":"苏黎世","Stockholm":"斯德哥尔摩","Warsaw":"华沙","Prague":"布拉格","Vienna":"维也纳","Dublin":"都柏林",
  "Moscow":"莫斯科","Istanbul":"伊斯坦布尔","Dubai":"迪拜","Ashburn":"阿什本","New York":"纽约","Los Angeles":"洛杉矶",
  "San Jose":"圣何塞","San Francisco":"旧金山","Seattle":"西雅图","Chicago":"芝加哥","Dallas":"达拉斯","Houston":"休斯顿",
  "Phoenix":"菲尼克斯","Denver":"丹佛","Atlanta":"亚特兰大","Miami":"迈阿密","Toronto":"多伦多","Vancouver":"温哥华",
  "Montreal":"蒙特利尔","Sao Paulo":"圣保罗","S\u00e3o Paulo":"圣保罗","Mexico City":"墨西哥城","Santiago":"圣地亚哥",
  "Queensland":"昆士兰州","New South Wales":"新南威尔士州","Victoria":"维多利亚州","California":"加利福尼亚州",
  "Virginia":"弗吉尼亚州","Texas":"得克萨斯州","Washington":"华盛顿州","Oregon":"俄勒冈州","Illinois":"伊利诺伊州",
  "New York State":"纽约州","Ontario":"安大略省","British Columbia":"不列颠哥伦比亚省","Bavaria":"巴伐利亚州",
  "England":"英格兰","Scotland":"苏格兰","Guangdong":"广东","Zhejiang":"浙江","Jiangsu":"江苏","Sichuan":"四川",
  "Hubei":"湖北","Hunan":"湖南","Fujian":"福建","Shandong":"山东","Henan":"河南","Hebei":"河北","Liaoning":"辽宁"
};
let regionNamesZh = null;
try { regionNamesZh = new Intl.DisplayNames(["zh-CN"], { type: "region" }); } catch {}
function countryZh(cc, fallback) {
  if (cc && regionNamesZh) { try { return regionNamesZh.of(String(cc).toUpperCase()) || fallback || ""; } catch {} }
  return fallback || "";
}
function placeZh(name) {
  if (!name) return "";
  if (PLACE_ZH[name]) return PLACE_ZH[name];
  const stripped = name.replace(/^(South|North|East|West|Central|Greater)\s+/i, "");
  return PLACE_ZH[stripped] || name;
}
function withDeadline(promise, ms) {
  return Promise.race([promise, new Promise((r) => setTimeout(() => r({ status: "timeout" }), ms))]);
}
async function enrichGeoZh(geo) {
  if (!geo) return geo;
  geo.countryZh = countryZh(geo.countryCode, geo.country);
  try { geo.countryEn = new Intl.DisplayNames(["en"], { type: "region" }).of(String(geo.countryCode).toUpperCase()) || ""; } catch { geo.countryEn = ""; }
  geo.regionZh = placeZh(geo.region);
  geo.cityZh = placeZh(geo.city);
  // 省/市仍是英文时，用经纬度逆地理编码取中文名（免费接口，失败则保留对照表结果）
  const needZh = /[A-Za-z]/.test(geo.regionZh || "") || /[A-Za-z]/.test(geo.cityZh || "");
  if (needZh && geo.lat != null && geo.lon != null) {
    try {
      const j = await fetchJson(
        "https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=" + geo.lat +
        "&longitude=" + geo.lon + "&localityLanguage=zh", 2200);
      if (j.principalSubdivision && /[A-Za-z]/.test(geo.regionZh || "")) geo.regionZh = j.principalSubdivision;
      if (j.city && /[A-Za-z]/.test(geo.cityZh || "")) geo.cityZh = j.city;
    } catch {}
  }
  return geo;
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(obj, null, 2));
}

// IP 类型&来源 + 欺诈值/综合评分（启发式，规则公开）
// 数据源：ip-api.com + ipquery.io + RDAP(rdap.org)，均免费免注册。
function assessIntel(geo, risk, rdap) {
  const flags = {
    datacenter: Boolean(geo?.hosting || risk?.is_datacenter),
    proxy: Boolean(geo?.proxy || risk?.is_proxy),
    vpn: Boolean(risk?.is_vpn),
    tor: Boolean(risk?.is_tor),
    mobile: Boolean(geo?.mobile || risk?.is_mobile),
  };
  // 广播 IP：地理位置国家与 RDAP 注册国家不一致
  const broadcast = Boolean(
    geo?.countryCode && rdap?.country &&
    geo.countryCode.toUpperCase() !== String(rdap.country).toUpperCase()
  );

  const tags = [];
  if (flags.datacenter) tags.push("IDC 机房");
  if (broadcast) tags.push("广播 IP");
  if (flags.vpn) tags.push("VPN");
  if (flags.proxy) tags.push("代理");
  if (flags.tor) tags.push("Tor 出口");
  if (flags.mobile) tags.push("移动网络");
  if (!tags.length) tags.push("住宅宽带");

  let networkType = "住宅宽带网络";
  if (flags.tor) networkType = "Tor 网络";
  else if (flags.vpn) networkType = "VPN 网络";
  else if (flags.proxy) networkType = "代理网络";
  else if (flags.datacenter) networkType = "机房 / 托管网络";
  else if (flags.mobile) networkType = "移动网络";

  let score = 100;
  const deductions = [];
  if (flags.datacenter) { score -= 40; deductions.push("机房IP -40"); }
  if (flags.proxy) { score -= 30; deductions.push("代理 -30"); }
  if (flags.vpn) { score -= 25; deductions.push("VPN -25"); }
  if (flags.tor) { score -= 50; deductions.push("Tor -50"); }
  if (broadcast) { score -= 10; deductions.push("广播IP -10"); }
  const riskScore = Number(risk?.risk_score);
  if (Number.isFinite(riskScore) && riskScore > 0) {
    const d = Math.min(30, Math.round(riskScore * 0.3));
    if (d > 0) { score -= d; deductions.push("风险分" + riskScore + " -" + d); }
  }
  score = Math.max(0, Math.min(100, score));
  const fraud = Math.max(0, Math.min(100, Math.max(Number.isFinite(riskScore) ? riskScore : 0, 100 - score)));
  const quality = score >= 80 ? "优质网络" : score >= 60 ? "良好网络" : score >= 40 ? "普通网络" : "高风险网络";
  const riskLevel = score >= 85 ? "低风险" : score >= 65 ? "轻度风险" : score >= 40 ? "中度风险" : "高风险";
  const fraudLevel = fraud < 30 ? "低" : fraud < 60 ? "中" : "高";

  // 风险提醒：IP类型&来源 / 欺诈值 / 网络类型 / 综合评分 各一条
  const warnings = [];
  if (flags.tor) warnings.push({ field: "type", level: "high", text: "Tor 出口节点，绝大多数网站会直接拦截或要求验证，不建议用于登录重要账号。" });
  else if (flags.datacenter) warnings.push({ field: "type", level: "medium", text: "机房 IP 容易被网站风控识别，可能频繁出验证码、限制注册/登录，流媒体与 AI 服务可能判定为代理。" });
  else if (flags.vpn || flags.proxy) warnings.push({ field: "type", level: "medium", text: "带 VPN/代理特征，部分网站会拦截或要求额外验证，账号异地登录提醒也更常见。" });
  else if (flags.mobile) warnings.push({ field: "type", level: "low", text: "移动网络 IP，风险较低；注意运营商 NAT 下多人共用出口，个别站点可能误伤。" });
  else warnings.push({ field: "type", level: "low", text: "住宅宽带 IP，来源正常，风控风险较低。" });
  if (broadcast) warnings.push({ field: "type", level: "medium", text: "广播 IP：注册国家与实际使用地不一致，可能触发地区限制、版权区域判断错误或账号异常提醒。" });

  if (fraud >= 60) warnings.push({ field: "fraud", level: "high", text: "欺诈值高，可能被注册、支付与风控系统拦截或封禁，建议更换 IP 后再操作重要账号。" });
  else if (fraud >= 30) warnings.push({ field: "fraud", level: "medium", text: "欺诈值中等，有一定被风控拦截的概率，重要操作前建议换更干净的 IP。" });
  else warnings.push({ field: "fraud", level: "low", text: "欺诈值低，未见明显滥用记录。" });

  if (flags.datacenter) warnings.push({ field: "network", level: "medium", text: "机房/托管网络，Netflix、ChatGPT 等服务常对机房段做地区或代理限制。" });
  else if (flags.tor) warnings.push({ field: "network", level: "high", text: "Tor 网络匿名性高但可用性差，多数商业网站不可用。" });
  else if (flags.vpn || flags.proxy) warnings.push({ field: "network", level: "medium", text: "VPN/代理网络，注意 DNS 是否泄露真实 IP（可用本站 DNS 泄露页检测）。" });
  else warnings.push({ field: "network", level: "low", text: "网络类型正常，未见代理/机房特征。" });

  if (score < 40) warnings.push({ field: "score", level: "high", text: "综合评分低，不建议用于注册、支付、重要账号登录，容易触发风控。" });
  else if (score < 65) warnings.push({ field: "score", level: "medium", text: "综合评分一般，日常浏览可用，重要账号操作请谨慎。" });
  else if (score < 85) warnings.push({ field: "score", level: "low", text: "综合评分良好，有轻度风险特征，正常使用问题不大。" });
  else warnings.push({ field: "score", level: "low", text: "综合评分优秀，IP 质量好。" });

  return { type: tags[0], tags, broadcast, flags, fraud, fraudLevel, score, quality, riskLevel, networkType, deductions, warnings };
}

function parseRdap(j) {
  if (!j || typeof j !== "object") return null;
  let cidr = "";
  const c = j.cidr0_cidrs && j.cidr0_cidrs[0];
  if (c) {
    if (c.v4prefix) cidr = c.v4prefix + "/" + c.length;
    else if (c.v6prefix) cidr = c.v6prefix + "/" + c.length;
  }
  if (!cidr && j.startAddress && j.endAddress) cidr = j.startAddress + " - " + j.endAddress;
  let registered = "";
  for (const e of j.events || []) {
    if (e.eventAction === "registration" && e.eventDate) registered = String(e.eventDate).slice(0, 10);
  }
  return { cidr, registered, country: j.country || "", name: j.name || "", handle: j.handle || "" };
}

const ipCache = new Map(); // ip -> {at, data}
const CACHE_TTL = 5 * 60 * 1000;

async function lookupIp(targetIp) {
  const hit = ipCache.get(targetIp);
  if (hit && Date.now() - hit.at < CACHE_TTL) return { ...hit.data, cached: true };

  let geo = null;
  let risk = null;
  let rdap = null;
  if (targetIp && !isPrivateIp(targetIp)) {
    const geoP = fetchJson("http://ip-api.com/json/" + encodeURIComponent(targetIp) +
      "?lang=zh-CN&fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,proxy,hosting,mobile,query", 3200);
    const riskP = fetchJson("https://api.ipquery.io/" + encodeURIComponent(targetIp), 3200);
    const rdapP = fetchJson("https://rdap.org/ip/" + encodeURIComponent(targetIp), 3000);
    const ipapiP = fetchJson("https://api.ipapi.is/?q=" + encodeURIComponent(targetIp), 3000);
    rdapP.catch(() => {}); ipapiP.catch(() => {}); // 先挂兜底，避免等待期间拒绝变成未处理异常
    const [geoRes, riskRes] = await Promise.allSettled([geoP, riskP]);
    // RDAP / ipapi.is 只补 CIDR 与注册时间，慢了就放弃，不拖住主结果
    const [rdapRes, ipapiRes] = await Promise.all([
      withDeadline(rdapP.then((v) => ({ status: "fulfilled", value: v }), () => ({ status: "rejected" })), 1600),
      withDeadline(ipapiP.then((v) => ({ status: "fulfilled", value: v }), () => ({ status: "rejected" })), 1600),
    ]);
    if (geoRes.status === "fulfilled" && geoRes.value.status === "success") {
      const i = geoRes.value;
      const asnMatch = String(i.as || "").match(/^(AS\d+)\s*(.*)$/i);
      geo = {
        country: i.country || "", countryCode: i.countryCode || "",
        region: i.regionName || "", city: i.city || "",
        lat: i.lat ?? null, lon: i.lon ?? null,
        isp: i.isp || "", org: i.org || "",
        asn: asnMatch ? asnMatch[1].toUpperCase() : "",
        asnOwner: i.asname || (asnMatch ? asnMatch[2] : ""),
        as: i.as || "", timezone: i.timezone || "",
        proxy: Boolean(i.proxy), hosting: Boolean(i.hosting), mobile: Boolean(i.mobile),
      };
    }
    if (riskRes.status === "fulfilled" && riskRes.value.risk) {
      risk = riskRes.value.risk;
      if (!geo && riskRes.value.location) {
        const loc = riskRes.value.location;
        const isp = riskRes.value.isp || {};
        geo = {
          country: loc.country || "", countryCode: loc.country_code || "",
          region: loc.state || "", city: loc.city || "",
          lat: loc.latitude ?? null, lon: loc.longitude ?? null,
          isp: isp.isp || "", org: isp.org || "",
          asn: isp.asn && isp.asn !== "AS0" ? isp.asn : "", asnOwner: isp.org || "",
          as: [isp.asn !== "AS0" ? isp.asn : "", isp.org].filter(Boolean).join(" "),
          timezone: loc.timezone || "",
          proxy: Boolean(risk.is_proxy), hosting: Boolean(risk.is_datacenter), mobile: Boolean(risk.is_mobile),
        };
      }
    }
    if (rdapRes.status === "fulfilled") rdap = parseRdap(rdapRes.value);
    if ((!rdap || !rdap.cidr) && ipapiRes.status === "fulfilled" && ipapiRes.value.asn) {
      const a = ipapiRes.value.asn;
      rdap = {
        cidr: a.route || (rdap && rdap.cidr) || "",
        registered: (rdap && rdap.registered) || "",
        country: a.country || (rdap && rdap.country) || "",
        name: (rdap && rdap.name) || "", handle: (rdap && rdap.handle) || "",
      };
    }
    if (geo && !geo.country && !geo.countryCode) geo = null;
    geo = await enrichGeoZh(geo);
  }

  let intel = assessIntel(geo, risk, rdap);
  if (targetIp && isPrivateIp(targetIp)) {
    intel = { ...intel, type: "内网/保留地址", tags: ["内网/保留地址"], networkType: "内网/保留网络",
      fraud: 0, fraudLevel: "低", score: null, quality: "无公网数据", riskLevel: "未知", deductions: [],
      warnings: [{ field: "score", level: "medium", text: "这是内网/保留地址，没有公网归属与风险数据；若查询域名得到此结果，说明解析被本地代理的假 IP 污染。" }] };
  }
  const data = {
    ip: targetIp || "unknown",
    geo, rdap, intel,
    cached: false,
  };
  if (geo) ipCache.set(targetIp, { at: Date.now(), data });
  if (ipCache.size > 500) ipCache.clear();
  return data;
}

const HTML = `<!doctype html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>__APP_LABEL__ · 现代 IP 检测工具箱</title>
<meta name="description" content="一站式网络诊断工具箱：IP 检测、分流测试与 DNS 泄露检测。" />
<style>
:root{
  --bg:#070b16;--card:rgba(255,255,255,.045);--card2:rgba(255,255,255,.07);
  --border:rgba(255,255,255,.1);--text:#f1f5f9;--muted:#94a3b8;
  --accent:#22d3ee;--accent2:#818cf8;--ok:#34d399;--warn:#fbbf24;--bad:#f87171;
  --input:rgba(0,0,0,.35);
}
html[data-theme="light"]{
  --bg:#f1f5f9;--card:#ffffff;--card2:#f8fafc;--border:#e2e8f0;
  --text:#0f172a;--muted:#64748b;--input:#ffffff;
}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;color:var(--text);background:var(--bg);
background-image:linear-gradient(rgba(148,163,184,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(148,163,184,.05) 1px,transparent 1px);background-size:36px 36px}
a{color:var(--accent);text-decoration:none}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.topbar{position:sticky;top:0;z-index:20;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);background:color-mix(in srgb,var(--bg) 82%,transparent);border-bottom:1px solid var(--border)}
.topbar-in{max-width:1080px;margin:0 auto;padding:12px 18px;display:flex;align-items:center;gap:18px}
.logo{display:flex;align-items:center;gap:10px;font-size:20px;font-weight:800;color:var(--text);white-space:nowrap}
.logo-mark{width:34px;height:34px;border-radius:50%;background:linear-gradient(135deg,#22d3ee,#818cf8);display:flex;align-items:center;justify-content:center;color:#fff;font-size:14px;font-weight:800}
.logo b{color:var(--accent);font-weight:800}
nav{display:flex;gap:6px;overflow-x:auto;flex:1;scrollbar-width:none}
nav::-webkit-scrollbar{display:none}
nav a{color:var(--muted);padding:7px 14px;border-radius:999px;font-size:14px;white-space:nowrap;border:1px solid transparent}
nav a:hover{color:var(--text)}
nav a.active{color:var(--accent);border-color:var(--accent)}
.icon-btn{border:1px solid var(--border);background:var(--card);color:var(--text);width:36px;height:36px;border-radius:50%;cursor:pointer;font-size:16px;flex:none}
.wrap{width:100%;max-width:800px;margin:0 auto;padding:28px 18px 10px}
.wrap.wide{max-width:1080px}
h1{font-size:clamp(24px,4vw,34px);text-align:center;letter-spacing:-.02em}
.sub{text-align:center;color:var(--muted);margin:10px 0 24px;font-size:14px;line-height:1.7}
.search{display:flex;gap:10px;margin-bottom:18px}
.search input{flex:1;min-width:0;padding:14px 18px;border-radius:14px;border:1px solid var(--border);background:var(--input);color:var(--text);font-size:15px;outline:none}
.search input:focus{border-color:var(--accent)}
.btn{border:1px solid var(--border);background:var(--card2);color:var(--text);padding:11px 18px;border-radius:12px;cursor:pointer;font-size:14px;white-space:nowrap}
.btn:hover{border-color:var(--accent)}
.btn-primary{background:linear-gradient(135deg,#06b6d4,#6366f1);border:none;color:#fff;font-weight:700;padding:11px 26px}
.btn-sm{padding:6px 12px;font-size:13px;border-radius:999px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:22px;margin-bottom:16px}
.card h2{font-size:17px;margin-bottom:6px}
.card .desc{color:var(--muted);font-size:13px;line-height:1.7;margin-bottom:14px}
.row{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:13px 2px;border-bottom:1px solid var(--border)}
.row:last-child{border-bottom:none}
.row .k{color:var(--muted);font-size:14px;flex:none}
.row .v{font-size:14px;font-weight:600;text-align:right;word-break:break-all}
.ip-big{font-size:clamp(19px,3.6vw,26px);font-weight:800;letter-spacing:-.01em}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;margin:0 0 4px 6px;border:1px solid}
.tag-good{color:var(--ok);border-color:var(--ok)}
.tag-warn{color:var(--warn);border-color:var(--warn)}
.tag-bad{color:var(--bad);border-color:var(--bad)}
.tag-info{color:var(--accent);border-color:var(--accent)}
.tag-muted{color:var(--muted);border-color:var(--border)}
.dual{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:640px){.dual{grid-template-columns:1fr}}
.exit-card h3{font-size:14px;color:var(--muted);display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.exit-ip{font-size:clamp(17px,3vw,22px);font-weight:800;word-break:break-all}
.exit-meta{color:var(--muted);font-size:13px;margin-top:8px;line-height:1.7}
.score-wrap{flex:1;max-width:420px}
.score-bar{position:relative;height:10px;border-radius:999px;background:linear-gradient(90deg,#ef4444,#f59e0b,#84cc16,#22c55e)}
.score-dot{position:absolute;top:50%;width:18px;height:18px;border-radius:50%;background:#fff;border:3px solid #0f172a;transform:translate(-50%,-50%);transition:left .6s ease}
.score-txt{font-size:13px;color:var(--muted);margin-top:8px;text-align:right}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));gap:12px}
.site{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:14px}
.site-head{display:flex;align-items:center;gap:10px;margin-bottom:10px}
.site-ico{width:32px;height:32px;border-radius:9px;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:800;font-size:14px;flex:none}
.site-name{font-weight:700;font-size:14px}
.site-ip{font-size:13px;word-break:break-all}
.site-meta{color:var(--muted);font-size:12px;margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.cc{border:1px solid var(--border);border-radius:6px;padding:0 6px;font-size:11px;font-weight:700}
.toolbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.err{color:var(--bad);font-size:13px;min-height:18px;margin-bottom:10px}
.muted{color:var(--muted);font-size:13px;line-height:1.8}
pre{background:var(--input);border:1px solid var(--border);border-radius:12px;padding:16px;overflow-x:auto;font-size:13px;line-height:1.7;margin:10px 0}
code{font-family:ui-monospace,Menlo,Consolas,monospace}
.footer{max-width:800px;margin:8px auto 0;padding:18px;text-align:center;color:var(--muted);font-size:12px;line-height:2}
.footer a{color:var(--muted);margin:0 6px}
.footer a:hover{color:var(--accent)}
.risk{font-size:12px;margin-top:5px;font-weight:500;line-height:1.6;text-align:right}
.risk-high{color:var(--bad)}.risk-medium{color:var(--warn)}.risk-low{color:var(--ok)}
.alert{border:1px solid var(--warn);border-radius:12px;padding:12px 16px;margin-bottom:6px;font-size:13px;line-height:1.8}
.alert-high{border-color:var(--bad)}
.spin{display:inline-block;width:14px;height:14px;border:2px solid var(--border);border-top-color:var(--accent);border-radius:50%;animation:sp .8s linear infinite;vertical-align:-2px}
@keyframes sp{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<header class="topbar"><div class="topbar-in">
  <a class="logo" href="/"><span class="logo-mark">IP</span><span>IP<b>Test</b></span></a>
  <nav id="nav">
    <a href="/" data-p="/">IP 检测</a>
    <a href="/routing" data-p="/routing">分流测试</a>
    <a href="/dns" data-p="/dns">DNS 泄露</a>
  </nav>
  <button class="icon-btn" id="themeBtn" title="切换主题">☀</button>
</div></header>
<main class="wrap" id="app"></main>
<footer class="footer">
  <div>检测在你的浏览器与本站接口间完成，本站不存储、不上传你的检测数据；IP 归属与风险数据来自免费接口 ip-api.com / ipquery.io / RDAP，为启发式估算。</div>
  <div>友情链接：__FRIEND_LINKS__</div>
  <div>©2026 __APP_LABEL__ · 为网络诊断而生 · <span class="mono">__VERSION__</span></div>
</footer>
<script>
var APP = document.getElementById("app");
var path = location.pathname.replace(/\\/+$/,"") || "/";
document.querySelectorAll("#nav a").forEach(function(a){ if(a.getAttribute("data-p")===path) a.className="active"; });
if(path==="/routing") APP.className="wrap wide";

var savedTheme = localStorage.getItem("iptest-theme");
if(savedTheme) document.documentElement.setAttribute("data-theme", savedTheme);
document.getElementById("themeBtn").addEventListener("click", function(){
  var next = document.documentElement.getAttribute("data-theme")==="dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("iptest-theme", next);
});

function esc(s){ return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];}); }
function flagEmoji(cc){
  if(!cc || cc.length!==2) return "";
  return String.fromCodePoint.apply(null, cc.toUpperCase().split("").map(function(ch){return 127397+ch.charCodeAt(0);}));
}
function scoreColor(s){ return s>=80?"var(--ok)":s>=50?"var(--warn)":"var(--bad)"; }
function tag(text, cls){ return '<span class="tag '+(cls||"tag-info")+'">'+esc(text)+"</span>"; }
function copyText(t, btn){
  var done=function(){ if(btn){var o=btn.textContent;btn.textContent="已复制 ✓";setTimeout(function(){btn.textContent=o;},1400);} };
  if(navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(done, done);
  else done();
}
function fetchJson(url, ms){
  var ctrl = new AbortController();
  var t = setTimeout(function(){ctrl.abort();}, ms||12000);
  return fetch(url,{signal:ctrl.signal}).then(function(r){
    clearTimeout(t);
    return r.json().then(function(j){ if(!r.ok) throw new Error(j.error||("HTTP "+r.status)); return j; });
  }, function(e){ clearTimeout(t); throw e; });
}


/* ============ 首页：IP 检测 ============ */
var PROBE_URLS = {
  v4: ["https://api4.ipify.org?format=json","https://ipv4.icanhazip.com","https://v4.ident.me","https://api.ip.sb/ip"],
  v6: ["https://api6.ipify.org?format=json","https://ipv6.icanhazip.com","https://v6.ident.me","https://api.ip.sb/ip"]
};
function probeIp(key){
  var urls = PROBE_URLS[key], i = 0;
  function next(){
    if(i >= urls.length) return Promise.resolve(null);
    var url = urls[i++];
    var ctrl = new AbortController();
    var t = setTimeout(function(){ctrl.abort();}, 6000);
    return fetch(url,{signal:ctrl.signal}).then(function(r){return r.text();}).then(function(text){
      clearTimeout(t);
      var m = text.match(/[a-fA-F0-9]{0,4}(?::[a-fA-F0-9]{0,4}){2,7}|\\d{1,3}(?:\\.\\d{1,3}){3}/);
      var ip = m ? m[0] : null;
      if(ip && (key==="v6") === (ip.indexOf(":")>=0)) return ip;
      return next();
    }).catch(function(){ clearTimeout(t); return next(); });
  }
  return next();
}

function detailRows(d, elapsed){
  var g = d.geo || {}, it = d.intel || {}, rd = d.rdap || {};
  var loc = [g.countryZh||g.country, g.regionZh||g.region, g.cityZh||g.city].filter(function(x,i,a){return x && a.indexOf(x)===i;}).join(" / ") || "-";
  var latlon = (g.lat!=null && g.lon!=null) ? (g.lat + ", " + g.lon) : "-";
  var asnHtml = g.asn ? '<a href="https://bgp.he.net/'+esc(g.asn)+'" target="_blank" rel="noopener noreferrer">'+esc(g.asn)+"</a>" : "-";
  var tags = (it.tags||[]).map(function(t){
    var cls = (t==="住宅宽带"||t==="移动网络") ? "tag-good" : (t==="广播 IP" ? "tag-warn" : "tag-bad");
    return tag(t, cls);
  }).join("");
  var fraudCls = it.fraudLevel==="低" ? "tag-good" : it.fraudLevel==="中" ? "tag-warn" : "tag-bad";
  function warnHtml(field){
    return (it.warnings||[]).filter(function(w){return w.field===field;}).map(function(w){
      var icon = w.level==="low" ? "✓ " : "⚠ ";
      return '<div class="risk risk-'+w.level+'">'+icon+esc(w.text)+"</div>";
    }).join("");
  }
  var rows = [
    ["地理位置", flagEmoji(g.countryCode) + " " + esc(loc)],
    ["经纬度", esc(latlon)],
    ["ASN", asnHtml],
    ["ASN 所有者", esc(g.asnOwner || "-")],
    ["ISP / 组织", esc([g.isp, g.org].filter(function(x,i,a){return x && a.indexOf(x)===i;}).join(" / ") || "-")],
    ["IP 类型 & 来源", (tags || "-") + warnHtml("type")],
    ["欺诈值", '<a href="https://scamalytics.com/ip/'+esc(d.ip)+'" target="_blank" rel="noopener noreferrer">'+esc(it.fraud)+"%"+"</a>" + tag(it.fraudLevel, fraudCls) + warnHtml("fraud")],
    ["网络类型", tag(it.networkType || "-", it.score>=80?"tag-good":it.score>=50?"tag-warn":"tag-bad") + warnHtml("network")],
    ["CIDR", '<span class="mono">'+esc(rd.cidr || "-")+"</span>"],
    ["注册时间", esc(rd.registered || "-")],
    ["时区", esc(g.timezone || "-")],
    ["查询耗时", esc(elapsed!=null ? elapsed + " ms" : "-") + (d.cached ? tag("缓存","tag-muted") : "")]
  ];
  var score = it.score==null ? 0 : it.score;
  var bad = (it.warnings||[]).filter(function(w){return w.level!=="low";});
  var alertHtml = bad.length ?
    '<div class="alert'+(bad.some(function(w){return w.level==="high";})?" alert-high":"")+'"><b>⚠ 风险提醒</b><br>' +
    bad.map(function(w){return "· "+esc(w.text);}).join("<br>") + "</div>" :
    '<div class="alert" style="border-color:var(--ok)"><b>✓ 风险提醒</b><br>· 未见明显风险特征，IP 质量良好。</div>';
  return alertHtml + rows.map(function(r){
    return '<div class="row"><span class="k">'+r[0]+'</span><span class="v">'+r[1]+"</span></div>";
  }).join("") +
  '<div class="row"><span class="k">综合评分</span><span class="score-wrap">' +
    '<span class="score-bar" style="display:block"><span class="score-dot" style="left:'+score+'%"></span></span>' +
    '<div class="score-txt"><b style="color:'+scoreColor(score)+'">'+(it.score==null?"-":score+"%")+"</b> · "+esc(it.riskLevel||"")+" · "+esc(it.quality||"")+
    (it.deductions && it.deductions.length ? "（"+esc(it.deductions.join("、"))+"）" : "")+"</div>" + warnHtml("score") + "</span></div>";
}

function pageHome(){
  document.title = "IPTest · 现代 IP 检测工具箱";
  APP.innerHTML =
    "<h1>一站式网络诊断工具箱</h1>" +
    '<p class="sub">检测你的 IPv4 / IPv6 出口、IP 类型与来源、欺诈值与综合评分</p>' +
    '<form class="search" id="qForm"><input id="qInput" placeholder="输入 IP 或域名进行查询，如 1.1.1.1 / google.com" />' +
    '<button class="btn btn-primary" type="submit">查询</button></form>' +
    '<div class="err" id="errText"></div>' +
    '<section class="card" id="detailCard"><div class="muted"><span class="spin"></span> 正在探测你的出口 IP…</div></section>' +
    '<div class="dual">' +
      '<section class="card exit-card" id="card4"><h3>你的 IPv4 出口</h3><div class="exit-ip">探测中…</div></section>' +
      '<section class="card exit-card" id="card6"><h3>你的 IPv6 出口</h3><div class="exit-ip">探测中…</div></section>' +
    "</div>";

  var hidden = false, current = null, exits = {};
  function renderDetail(d, elapsed, isQuery){
    current = d;
    var ipShow = hidden ? "••••••••••••" : d.ip;
    document.getElementById("detailCard").innerHTML =
      '<div class="row"><span class="k">IP 地址'+(isQuery?"（查询结果）":"")+'</span><span class="v">' +
        '<span class="ip-big mono">'+esc(ipShow)+"</span> " +
        '<button class="btn btn-sm" id="eyeBtn" title="隐藏/显示">'+(hidden?"显示":"隐藏")+"</button> " +
        '<button class="btn btn-sm" id="copyBtn">复制</button> ' +
        '<button class="btn btn-sm" id="reBtn">重新检测</button></span></div>' +
      detailRows(d, elapsed);
    document.getElementById("eyeBtn").onclick = function(){ hidden = !hidden; renderDetail(current, elapsed, isQuery); };
    document.getElementById("copyBtn").onclick = function(){ copyText(current.ip, this); };
    document.getElementById("reBtn").onclick = function(){ detect(); };
  }
  function renderExit(elId, title, d){
    var el = document.getElementById(elId);
    if(!d){
      el.innerHTML = "<h3>"+title+tag("未检测到","tag-muted")+'</h3><div class="exit-ip">—</div>' +
        '<div class="exit-meta">无此协议出口（网络不支持，或探测接口被拦截）</div>';
      return;
    }
    var g = d.geo || {}, it = d.intel || {};
    el.innerHTML = "<h3>"+title+tag("可用","tag-good")+"</h3>" +
      '<div class="exit-ip mono">'+esc(hidden ? "••••••••" : d.ip)+"</div>" +
      '<div class="exit-meta">'+flagEmoji(g.countryCode)+" "+esc([g.countryZh||g.country,g.cityZh||g.city].filter(Boolean).join(" / ")) +
      "<br>"+esc(it.networkType||"")+" · 评分 <b style=\\"color:"+scoreColor(it.score||0)+"\\">"+esc(it.score)+"</b> · 欺诈值 "+esc(it.fraud)+"%</div>";
  }
  function loadExit(key, elId, title){
    return probeIp(key).then(function(ip){
      if(!ip && key==="v4"){
        return fetchJson("/api/ip").then(function(d){
          if(d.ip && d.ip!=="unknown" && d.ip.indexOf(":")<0){ exits[key]=d; renderExit(elId,title,d); return d; }
          renderExit(elId,title,null); return null;
        }).catch(function(){ renderExit(elId,title,null); return null; });
      }
      if(!ip){ renderExit(elId,title,null); return null; }
      var t0 = Date.now();
      return fetchJson("/api/ip?ip="+encodeURIComponent(ip)).then(function(d){
        d._elapsed = Date.now()-t0; exits[key]=d; renderExit(elId,title,d); return d;
      }).catch(function(){ renderExit(elId,title,null); return null; });
    });
  }
  function detect(){
    document.getElementById("errText").textContent = "";
    var p4 = loadExit("v4","card4","你的 IPv4 出口");
    var p6 = loadExit("v6","card6","你的 IPv6 出口");
    p4.then(function(d4){
      if(d4){ renderDetail(d4, d4._elapsed, false); return; }
      return p6.then(function(d6){
        if(d6){ renderDetail(d6, d6._elapsed, false); return; }
        var t0 = Date.now();
        return fetchJson("/api/ip").then(function(d){ renderDetail(d, Date.now()-t0, false); });
      });
    }).catch(function(e){
      document.getElementById("detailCard").innerHTML = '<div class="err">检测失败：'+esc(e.message)+"</div>";
    });
  }
  document.getElementById("qForm").addEventListener("submit", function(e){
    e.preventDefault();
    var q = document.getElementById("qInput").value.trim();
    if(!q) return;
    document.getElementById("errText").textContent = "";
    document.getElementById("detailCard").innerHTML = '<div class="muted"><span class="spin"></span> 查询中…</div>';
    var t0 = Date.now();
    fetchJson("/api/ip?q="+encodeURIComponent(q)).then(function(d){
      renderDetail(d, Date.now()-t0, true);
      if(d.resolvedFrom) document.getElementById("errText").textContent = d.resolvedFrom + " 解析到 " + d.ip + (d.addresses && d.addresses.length>1 ? "（共 "+d.addresses.length+" 个地址）" : "");
    }).catch(function(err){
      document.getElementById("detailCard").innerHTML = '<div class="err">查询失败：'+esc(err.message)+"</div>";
    });
  });
  detect();
}

/* ============ 分流测试 ============ */
var SITES = [
  ["ChatGPT","chatgpt.com","#10a37f"],["Claude","claude.ai","#d97757"],["Gemini","gemini.google.com","#4285f4"],
  ["Google","www.google.com","#4285f4"],["YouTube","www.youtube.com","#ff0000"],["Netflix","www.netflix.com","#e50914"],
  ["Disney+","www.disneyplus.com","#113ccf"],["TikTok","www.tiktok.com","#000000"],["X (Twitter)","x.com","#000000"],
  ["Instagram","www.instagram.com","#e1306c"],["Facebook","www.facebook.com","#1877f2"],["Telegram","telegram.org","#229ed9"],
  ["GitHub","github.com","#333333"],["Microsoft","www.microsoft.com","#00a4ef"],["Apple","www.apple.com","#555555"],
  ["Amazon","www.amazon.com","#ff9900"],["Cloudflare","www.cloudflare.com","#f48120"],["Wikipedia","www.wikipedia.org","#636466"],
  ["Reddit","www.reddit.com","#ff4500"],["Twitch","www.twitch.tv","#9146ff"],["Spotify","open.spotify.com","#1db954"],
  ["PayPal","www.paypal.com","#003087"],["Binance","www.binance.com","#f0b90b"],["Steam","store.steampowered.com","#171a21"],
  ["百度","www.baidu.com","#2932e1"],["哔哩哔哩","www.bilibili.com","#fb7299"],["淘宝","www.taobao.com","#ff5000"],["微信","weixin.qq.com","#07c160"]
];
function testSite(site, mainIp){
  var name = site[0], domain = site[1];
  var t0 = Date.now();
  var ctrl = new AbortController();
  var timer = setTimeout(function(){ctrl.abort();}, 7000);
  // Cloudflare 站点的 /cdn-cgi/trace 会返回浏览器访问该站时的出口 IP 与国家，可实测分流
  return fetch("https://"+domain+"/cdn-cgi/trace",{signal:ctrl.signal}).then(function(r){return r.text();}).then(function(text){
    clearTimeout(timer);
    var ip = (text.match(/^ip=(.+)$/m)||[])[1];
    var loc = (text.match(/^loc=(.+)$/m)||[])[1];
    if(ip) return {name:name,domain:domain,ip:ip.trim(),cc:(loc||"").trim(),ms:Date.now()-t0,measured:true,ok:true};
    throw new Error("no trace");
  }).catch(function(){
    clearTimeout(timer);
    // 非 Cloudflare 站点不返回出口：用 favicon 测连通性与延迟，出口按主出口推定并明确标注
    return new Promise(function(resolve){
      var img = new Image(), done = false, start = Date.now();
      var to = setTimeout(function(){ if(!done){done=true;resolve({name:name,domain:domain,ip:null,cc:"",ms:null,measured:false,ok:false});} }, 7000);
      function finish(ok){ if(done) return; done=true; clearTimeout(to);
        resolve({name:name,domain:domain,ip:ok?mainIp:null,cc:"",ms:ok?Date.now()-start:null,measured:false,ok:ok}); }
      img.onload = function(){finish(true);};
      img.onerror = function(){finish(true);}; // 404 也说明连通
      img.src = "https://"+domain+"/favicon.ico?_="+Date.now();
    });
  });
}
function pageRouting(){
  document.title = "分流测试 · IPTest";
  APP.innerHTML =
    "<h1>分流测试</h1>" +
    '<p class="sub">检测各站点实际出口 IP，判断代理分流规则是否生效<br>标「实测」的站点由其 trace 接口返回出口；标「推定」的站点不返回出口，按主出口显示</p>' +
    '<div class="toolbar"><span id="summary" class="muted"><span class="spin"></span> 检测中…</span>' +
    '<button class="btn" id="reBtn">重新检测</button></div>' +
    '<div class="grid" id="siteGrid"></div>';
  var grid = document.getElementById("siteGrid");
  function card(site, r){
    var color = site[2];
    var body;
    if(!r) body = '<div class="site-ip muted"><span class="spin"></span> 检测中…</div>';
    else if(!r.ok) body = '<div class="site-ip" style="color:var(--bad)">不可达 / 超时</div><div class="site-meta">'+esc(r.domain)+"</div>";
    else body = '<div class="site-ip mono">'+esc(r.ip||"—")+"</div>" +
      '<div class="site-meta">'+(r.cc?'<span class="cc">'+esc(r.cc)+"</span>":"") +
      "<span>"+esc(r.ms)+" ms</span>" + tag(r.measured?"实测":"推定", r.measured?"tag-good":"tag-muted") + "</div>";
    return '<div class="site"><div class="site-head"><span class="site-ico" style="background:'+color+'">'+esc(site[0].slice(0,1))+'</span>' +
      '<span class="site-name">'+esc(site[0])+"</span></div>"+body+"</div>";
  }
  function run(){
    grid.innerHTML = SITES.map(function(s){return card(s,null);}).join("");
    document.getElementById("summary").innerHTML = '<span class="spin"></span> 检测中…';
    fetchJson("/api/ip").then(function(main){ return main.ip; }).catch(function(){return null;}).then(function(mainIp){
      var results = new Array(SITES.length), idx = 0, doneCount = 0;
      function worker(){
        if(idx >= SITES.length) return Promise.resolve();
        var i = idx++;
        return testSite(SITES[i], mainIp).then(function(r){
          results[i] = r; doneCount++;
          grid.children[i].outerHTML = card(SITES[i], r);
          var exits = {};
          results.forEach(function(x){ if(x && x.ok && x.ip) exits[x.ip]=1; });
          document.getElementById("summary").textContent =
            SITES.length + " 个站点 · " + Object.keys(exits).length + " 个出口 IP · 已完成 " + doneCount + "/" + SITES.length;
          return worker();
        });
      }
      var workers = [];
      for(var w=0; w<6; w++) workers.push(worker());
      return Promise.all(workers);
    });
  }
  document.getElementById("reBtn").onclick = run;
  run();
}

/* ============ DNS 泄露 ============ */
function pageDns(){
  document.title = "DNS 泄露检测 · IPTest";
  APP.innerHTML =
    "<h1>DNS 泄露检测</h1>" +
    '<p class="sub">通过唯一子域名探测实际为你解析的 DNS 服务器，判断 DNS 是否绕过代理<br>探测由第三方服务 bash.ws 记录解析来源，本站不存储结果</p>' +
    '<section class="card"><div class="toolbar"><h2>检测结果</h2><button class="btn" id="reBtn">重新检测</button></div>' +
    '<div id="dnsResult"><div class="muted"><span class="spin"></span> 正在触发 DNS 探测…</div></div></section>';
  function run(){
    var box = document.getElementById("dnsResult");
    box.innerHTML = '<div class="muted"><span class="spin"></span> 正在触发 DNS 探测…</div>';
    Promise.all([fetchJson("/api/dns-leak/id"), fetchJson("/api/ip").catch(function(){return null;})]).then(function(pair){
      var id = pair[0].id, main = pair[1];
      var probes = [];
      for(var i=1;i<=10;i++){
        probes.push(new Promise(function(resolve){
          var img = new Image();
          img.onload = img.onerror = function(){ resolve(); };
          img.src = "https://"+i+"."+id+".bash.ws/favicon.ico?_="+Date.now();
          setTimeout(resolve, 3500);
        }));
      }
      return Promise.all(probes).then(function(){
        box.innerHTML = '<div class="muted"><span class="spin"></span> 正在读取解析记录…</div>';
        var tries = 0;
        function poll(){
          tries++;
          return fetchJson("/api/dns-leak/result?id="+encodeURIComponent(id)).then(function(data){
            var servers = (data.servers||[]).filter(function(s){return s.type==="dns";});
            if(!servers.length && tries < 3) return new Promise(function(r){setTimeout(r,1500);}).then(poll);
            render(servers, data.conclusion, main);
          });
        }
        return poll();
      });
    }).catch(function(e){
      box.innerHTML = '<div class="err">检测失败：'+esc(e.message)+'。可能是 bash.ws 被拦截，稍后重试。</div>';
    });
  }
  function render(servers, conclusion, main){
    var box = document.getElementById("dnsResult");
    if(!servers.length){
      box.innerHTML = '<div class="row"><span class="k">结论</span><span class="v">'+tag("未能测得","tag-warn")+"</span></div>" +
        '<p class="muted">没有记录到 DNS 解析来源（探测域名可能被广告拦截或防火墙挡住），这不等于没有泄露，请放行 bash.ws 后重测。</p>';
      return;
    }
    var mainCountry = main && main.geo ? (main.geo.countryEn || main.geo.country) : "";
    var mainCountryZh = main && main.geo ? (main.geo.countryZh || main.geo.country) : "";
    var countries = {};
    servers.forEach(function(s){ if(s.country_name) countries[s.country_name]=1; });
    var mismatch = mainCountry && !countries[mainCountry];
    var verdict = mismatch ? tag("可能泄露 / 与出口不一致","tag-bad") : tag("未见明显泄露","tag-good");
    var rows = servers.map(function(s){
      return '<div class="row"><span class="k mono">'+esc(s.ip)+'</span><span class="v">'+
        esc(s.country_name||"-")+(s.asn?" · "+esc(s.asn):"")+"</span></div>";
    }).join("");
    box.innerHTML =
      '<div class="row"><span class="k">结论</span><span class="v">'+verdict+"</span></div>" +
      (main ? '<div class="row"><span class="k">你的出口 IP</span><span class="v mono">'+esc(main.ip)+"（"+esc(mainCountryZh||"-")+"）</span></div>" : "") +
      '<div class="row"><span class="k">检测到的 DNS 服务器</span><span class="v">'+servers.length+" 台</span></div>" + rows +
      '<p class="muted">判断依据：DNS 服务器所在国家与出口 IP 国家'+(mismatch?"不一致，DNS 可能没走代理":"一致")+
      "。若你开了代理/VPN 却看到本地运营商的 DNS，即为泄露。"+(conclusion?" bash.ws 结论："+esc(conclusion):"")+"</p>";
  }
  document.getElementById("reBtn").onclick = run;
  run();
}

if(path==="/") pageHome();
else if(path==="/routing") pageRouting();
else if(path==="/dns") pageDns();
else APP.innerHTML = "<h1>404</h1><p class=\\"sub\\">页面不存在，<a href=\\"/\\">回到 IP 检测</a></p>";
</script>
</body>
</html>`;

async function resolveDomain(host) {
  // 优先 Cloudflare DoH，避免本地代理 DNS 返回 198.18.x.x 假 IP
  try {
    const out = [];
    for (const type of ["A", "AAAA"]) {
      const j = await fetchJson(
        "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + "&type=" + type,
        4000, { Accept: "application/dns-json" });
      for (const a of j.Answer || []) {
        if (/^[a-fA-F0-9.:]+$/.test(a.data) && a.data.includes(type === "A" ? "." : ":")) out.push(a.data);
      }
    }
    if (out.length) return [...new Set(out)];
  } catch {}
  const all = await dns.lookup(host, { all: true });
  return all.map((a) => a.address);
}

function renderHtml() {
  return HTML
    .replaceAll("__APP_LABEL__", appLabel)
    .replaceAll("__VERSION__", VERSION)
    .replaceAll("__FRIEND_LINKS__", FRIEND_LINKS.map((l) =>
      `<a href="${l.url}" target="_blank" rel="noopener noreferrer">${l.name}</a>`).join("·"));
}

const PAGE_PATHS = new Set(["/", "/routing", "/dns"]);
const startAt = Date.now();

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = urlObj.pathname.replace(/\/+$/, "") || "/";

  try {
    if (pathname === "/health") {
      return sendJson(res, 200, { ok: true, version: VERSION, uptimeSec: Math.floor((Date.now() - startAt) / 1000) });
    }

    if (pathname === "/api/ip") {
      const t0 = Date.now();
      const q = (urlObj.searchParams.get("q") || urlObj.searchParams.get("ip") || "").trim();
      let targetIp = q || getClientIp(req);
      let resolvedFrom = "";
      let addresses = [];
      if (q && !/^[a-fA-F0-9.:]+$/.test(q)) {
        // 域名查询：先解析
        const host = q.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0];
        if (!/^[a-zA-Z0-9.-]+$/.test(host) || !host.includes(".")) {
          return sendJson(res, 400, { error: "请输入有效的 IP 地址或域名" });
        }
        try {
          addresses = await resolveDomain(host);
          if (!addresses.length) throw new Error("empty");
          targetIp = addresses.find((a) => !a.includes(":")) || addresses[0];
          resolvedFrom = host;
        } catch {
          return sendJson(res, 400, { error: "域名解析失败：" + host });
        }
      }
      const data = await lookupIp(targetIp);
      return sendJson(res, 200, {
        version: VERSION,
        app: appLabel,
        ...data,
        ...(resolvedFrom ? { resolvedFrom, addresses } : {}),
        host: req.headers["x-forwarded-host"] || req.headers.host || "",
        elapsedMs: Date.now() - t0,
        time: new Date().toISOString(),
      });
    }

    if (pathname === "/api/dns-leak/id") {
      const r = await fetchText("https://bash.ws/id");
      const id = r.text.trim();
      if (!/^[a-zA-Z0-9]{6,40}$/.test(id)) return sendJson(res, 502, { error: "DNS 探测服务暂不可用" });
      return sendJson(res, 200, { id });
    }

    if (pathname === "/api/dns-leak/result") {
      const id = (urlObj.searchParams.get("id") || "").trim();
      if (!/^[a-zA-Z0-9]{6,40}$/.test(id)) return sendJson(res, 400, { error: "id 无效" });
      const data = await fetchJson(`https://bash.ws/dnsleak/test/${id}?json`);
      const servers = Array.isArray(data) ? data.filter((s) => s && s.type === "dns") : [];
      const conclusion = Array.isArray(data)
        ? (data.find((s) => s && s.type === "conclusion") || {}).ip || ""
        : "";
      return sendJson(res, 200, { servers, conclusion });
    }

    if (PAGE_PATHS.has(pathname)) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
      return res.end(renderHtml());
    }

    res.writeHead(404, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
    return res.end(renderHtml());
  } catch (err) {
    return sendJson(res, 500, { error: "服务器内部错误：" + err.message });
  }
});

process.on("unhandledRejection", (e) => console.error("unhandledRejection:", e && e.message));
server.listen(port, "0.0.0.0", () => {
  console.log(`IPTest ${VERSION} listening on 0.0.0.0:${port}`);
});

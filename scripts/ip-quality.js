/**
 * Loon 3.5+ IP 质量综合检测脚本
 * - Generic 模式：在节点详情或插件脚本中运行，返回自适应浅/深色模式的 HTML 卡片
 * - Network-Changed 模式：网络切换时后台检测当前出口 IP，按需发送系统通知
 */

const UA_BROWSER =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

const OPENAI_BLOCKED_CC = new Set([
  "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF"
]);

const CLAUDE_BLOCKED_CC = new Set([
  "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF"
]);

const GEMINI_BLOCKED_CC = new Set([
  "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"
]);

const STORE_KEY_LAST_IP = "ip_quality_last_notified_ip";

let finished = false;
function finish(payload) {
  if (finished) return;
  finished = true;
  if (typeof payload === "undefined") {
    $done();
  } else {
    $done(payload);
  }
}

function parseArgs() {
  const raw = typeof $argument !== "undefined" && $argument !== null ? $argument : {};
  let obj = {};
  if (typeof raw === "object") {
    obj = raw;
  } else if (typeof raw === "string" && raw.trim()) {
    try {
      obj = JSON.parse(raw);
    } catch (_) {
      raw.split("&").forEach((pair) => {
        const idx = pair.indexOf("=");
        if (idx > 0) {
          obj[decodeURIComponent(pair.slice(0, idx))] = decodeURIComponent(pair.slice(idx + 1));
        }
      });
    }
  }
  const toBool = (val, fallback) => {
    if (typeof val === "boolean") return val;
    if (typeof val === "string") {
      if (val.toLowerCase() === "true") return true;
      if (val.toLowerCase() === "false") return false;
    }
    return fallback;
  };
  const timeoutSec = Number(obj.timeoutSec);
  return {
    checkIPv6: toBool(obj.checkIPv6, true),
    checkAI: toBool(obj.checkAI, true),
    checkMedia: toBool(obj.checkMedia, true),
    maskIP: toBool(obj.maskIP, false),
    ipapiKey: typeof obj.ipapiKey === "string" ? obj.ipapiKey.trim() : "",
    timeoutMs: Number.isFinite(timeoutSec) && timeoutSec >= 2 && timeoutSec <= 20 ? timeoutSec * 1000 : 5000,
    onlyNotifyDiff: toBool(obj.onlyNotifyDiff, true)
  };
}

function getEnvContext() {
  const env = typeof $environment !== "undefined" && $environment ? $environment : {};
  const params = env.params || {};
  const nodeInfo = params.nodeInfo || null;
  const nodeName = params.node || (nodeInfo && nodeInfo.name) || "";
  const policyGroup = params.policyGroup || "";
  const proxyChain = params.proxyChainInfo || null;
  const scriptName = typeof $script !== "undefined" && $script && $script.name ? String($script.name) : "";
  const isNetworkChanged = scriptName === "网络切换 IP 质量检测";
  return { nodeName, nodeInfo, policyGroup, proxyChain, isNetworkChanged };
}

function httpRequest(method, url, extraOptions, nodeName, timeoutMs) {
  return new Promise((resolve) => {
    const opts = Object.assign(
      {
        url,
        timeout: timeoutMs,
        headers: { "User-Agent": UA_BROWSER }
      },
      extraOptions || {}
    );
    if (nodeName) {
      opts.node = nodeName;
    }
    const fn = $httpClient[method.toLowerCase()];
    if (typeof fn !== "function") {
      resolve({ error: "unsupported_method", status: 0, headers: {}, data: "" });
      return;
    }
    try {
      fn(opts, (error, response, data) => {
        if (error) {
          resolve({ error: String(error), status: 0, headers: {}, data: "" });
          return;
        }
        resolve({
          error: null,
          status: response && typeof response.status === "number" ? response.status : 0,
          headers: (response && response.headers) || {},
          data: typeof data === "string" ? data : ""
        });
      });
    } catch (e) {
      resolve({ error: String(e), status: 0, headers: {}, data: "" });
    }
  });
}

function getHeaderCI(headers, name) {
  if (!headers || typeof headers !== "object") return "";
  const lower = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower) {
      return String(headers[k] || "");
    }
  }
  return "";
}

function escapeHtml(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function countryCodeToFlag(cc) {
  const code = String(cc || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return "🌐";
  if (code === "TW") return "🇹🇼";
  const base = 0x1f1e6;
  return String.fromCodePoint(base + code.charCodeAt(0) - 65, base + code.charCodeAt(1) - 65);
}

function maskIpAddress(ip, enabled) {
  if (!ip || !enabled) return ip || "未知";
  if (ip.includes(":")) {
    const parts = ip.split(":");
    if (parts.length <= 2) return ip;
    return `${parts[0]}:${parts[1]}:*:*:${parts[parts.length - 1] || ""}`;
  }
  const parts = ip.split(".");
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  return ip;
}

function getFraudTier(score) {
  if (score === null || score === undefined || Number.isNaN(Number(score))) {
    return { text: "未知", color: "#94a3b8" };
  }
  const s = Number(score);
  if (s <= 15) return { text: "极度纯净", color: "#16a34a" };
  if (s <= 25) return { text: "纯净", color: "#22c55e" };
  if (s <= 40) return { text: "中性", color: "#84cc16" };
  if (s <= 55) return { text: "轻度风险", color: "#eab308" };
  if (s <= 75) return { text: "中度风险", color: "#f97316" };
  return { text: "高风险", color: "#ef4444" };
}

function parseCfTrace(text) {
  const out = {};
  if (!text) return out;
  text.split(/\r?\n/).forEach((line) => {
    const idx = line.indexOf("=");
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  });
  return out;
}

function safeUtilsLookup(ip) {
  const result = { cc: "", asn: "", aso: "" };
  if (!ip || typeof $utils === "undefined" || !$utils) return result;
  try {
    if (typeof $utils.geoip === "function") result.cc = String($utils.geoip(ip) || "").trim().toUpperCase();
  } catch (_) {}
  try {
    if (typeof $utils.ipasn === "function") result.asn = String($utils.ipasn(ip) || "").trim();
  } catch (_) {}
  try {
    if (typeof $utils.ipaso === "function") result.aso = String($utils.ipaso(ip) || "").trim();
  } catch (_) {}
  return result;
}

async function fetchIPPure(nodeName, timeoutMs) {
  const res = await httpRequest("GET", "https://my.ippure.com/v1/info", null, nodeName, timeoutMs);
  if (res.error || !res.data) return null;
  try {
    const j = JSON.parse(res.data);
    if (!j || typeof j !== "object") return null;
    return {
      ip: j.ip || j.ipAddress || j.query || "",
      country: j.country || "",
      countryCode: (j.countryCode || "").toUpperCase(),
      region: j.region || "",
      city: j.city || "",
      asn: j.asn != null ? String(j.asn).replace(/^AS/i, "") : (j.asNumber ? String(j.asNumber) : ""),
      org: j.asOrganization || "",
      fraudScore: typeof j.fraudScore === "number" ? j.fraudScore : (j.fraudScore != null && !Number.isNaN(Number(j.fraudScore)) ? Number(j.fraudScore) : null),
      isResidential: typeof j.isResidential === "boolean" ? j.isResidential : null,
      isBroadcast: typeof j.isBroadcast === "boolean" ? j.isBroadcast : null
    };
  } catch (_) {
    return null;
  }
}

async function fetchIpApi(nodeName, timeoutMs) {
  const url =
    "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,mobile,query&lang=zh-CN";
  const res = await httpRequest("GET", url, null, nodeName, timeoutMs);
  if (res.error || !res.data) return null;
  try {
    const j = JSON.parse(res.data);
    if (!j || j.status !== "success") return null;
    const asnMatch = String(j.as || "").match(/^AS(\d+)/i);
    return {
      ip: j.query || "",
      country: j.country || "",
      countryCode: (j.countryCode || "").toUpperCase(),
      region: j.regionName || "",
      city: j.city || "",
      asn: asnMatch ? asnMatch[1] : "",
      org: j.org || j.isp || "",
      isp: j.isp || "",
      hosting: Boolean(j.hosting),
      proxy: Boolean(j.proxy),
      mobile: Boolean(j.mobile)
    };
  } catch (_) {
    return null;
  }
}

async function fetchIPv6(nodeName, timeoutMs) {
  const res = await httpRequest(
    "GET",
    "https://api6.ipify.org?format=json",
    null,
    nodeName,
    Math.min(timeoutMs, 3500)
  );
  if (res.error || !res.data) return "";
  try {
    const j = JSON.parse(res.data);
    const ip = String((j && j.ip) || "").trim();
    return ip.includes(":") ? ip : "";
  } catch (_) {
    return "";
  }
}

async function fetchIpApiIs(ip, apiKey, nodeName, timeoutMs) {
  if (!apiKey) return null;
  const body = { key: apiKey, v: 1 };
  if (ip) body.q = ip;
  const res = await httpRequest(
    "POST",
    "https://api.ipapi.is/",
    {
      headers: {
        "Content-Type": "application/json",
        "User-Agent": UA_BROWSER
      },
      body: JSON.stringify(body)
    },
    nodeName,
    timeoutMs
  );
  if (res.error || !res.data || res.status >= 400) return null;
  try {
    const j = JSON.parse(res.data);
    if (!j || j.error) return null;
    return {
      isDatacenter: Boolean(j.is_datacenter),
      isVpn: Boolean(j.is_vpn),
      vpnService: (j.vpn && j.vpn.service) || "",
      isProxy: Boolean(j.is_proxy),
      isTor: Boolean(j.is_tor),
      isAbuser: Boolean(j.is_abuser),
      isMobile: Boolean(j.is_mobile),
      isCrawler: Boolean(j.is_crawler),
      abuserScore: (j.company && j.company.abuser_score) || "",
      companyType: (j.company && j.company.type) || "",
      asnType: (j.asn && j.asn.type) || ""
    };
  } catch (_) {
    return null;
  }
}

async function checkChatGPT(nodeName, timeoutMs) {
  const [traceRes, statusRes] = await Promise.all([
    httpRequest("GET", "https://chatgpt.com/cdn-cgi/trace", null, nodeName, timeoutMs),
    httpRequest(
      "GET",
      "https://ios.chat.openai.com/public-api/mobile/server_status/v1",
      null,
      nodeName,
      timeoutMs
    )
  ]);
  const trace = parseCfTrace(traceRes.data);
  const loc = (trace.loc || "").toUpperCase();
  if (loc && OPENAI_BLOCKED_CC.has(loc)) {
    return { label: "ChatGPT", status: `不支持 (${loc})`, color: "#ef4444", ok: false };
  }
  if (statusRes.status === 200) {
    return { label: "ChatGPT", status: loc ? `可用 (${loc})` : "可用", color: "#22c55e", ok: true };
  }
  if (statusRes.status === 403 || statusRes.status === 429) {
    return { label: "ChatGPT", status: loc ? `风控/受限 (${loc})` : "风控/受限", color: "#f97316", ok: false };
  }
  if (loc) {
    return { label: "ChatGPT", status: `地区允许 (${loc})`, color: "#84cc16", ok: true };
  }
  return { label: "ChatGPT", status: "超时/失败", color: "#94a3b8", ok: false };
}

async function checkClaude(nodeName, timeoutMs) {
  const [traceRes, loginRes] = await Promise.all([
    httpRequest("GET", "https://claude.ai/cdn-cgi/trace", null, nodeName, timeoutMs),
    httpRequest("GET", "https://claude.ai/login", { "auto-redirect": false }, nodeName, timeoutMs)
  ]);
  const trace = parseCfTrace(traceRes.data);
  const loc = (trace.loc || "").toUpperCase();
  const redirectLoc = getHeaderCI(loginRes.headers, "location").toLowerCase();
  if ((loc && CLAUDE_BLOCKED_CC.has(loc)) || redirectLoc.includes("unavailable")) {
    return { label: "Claude", status: loc ? `不支持 (${loc})` : "不支持", color: "#ef4444", ok: false };
  }
  if (loginRes.status === 200 || (loginRes.status >= 300 && loginRes.status < 400)) {
    return { label: "Claude", status: loc ? `可用 (${loc})` : "可用", color: "#22c55e", ok: true };
  }
  if (loginRes.status === 403) {
    return { label: "Claude", status: loc ? `CF 风控 (${loc})` : "CF 风控", color: "#f97316", ok: false };
  }
  if (loc) {
    return { label: "Claude", status: `地区允许 (${loc})`, color: "#84cc16", ok: true };
  }
  return { label: "Claude", status: "超时/失败", color: "#94a3b8", ok: false };
}

async function checkGemini(nodeName, timeoutMs, fallbackCC) {
  const res = await httpRequest("GET", "https://gemini.google.com/", null, nodeName, timeoutMs);
  if (res.error || !res.data) {
    if (fallbackCC && GEMINI_BLOCKED_CC.has(fallbackCC)) {
      return { label: "Gemini", status: `不支持 (${fallbackCC})`, color: "#ef4444", ok: false };
    }
    return { label: "Gemini", status: "超时/失败", color: "#94a3b8", ok: false };
  }
  const regionMatch = res.data.match(/,2,1,200,"([A-Z]{3})"/);
  const regionTag = regionMatch ? regionMatch[1] : (fallbackCC || "");
  if (res.data.includes("45631641,null,true")) {
    return { label: "Gemini", status: regionTag ? `可用 (${regionTag})` : "可用", color: "#22c55e", ok: true };
  }
  if (fallbackCC && GEMINI_BLOCKED_CC.has(fallbackCC)) {
    return { label: "Gemini", status: `不支持 (${fallbackCC})`, color: "#ef4444", ok: false };
  }
  return { label: "Gemini", status: regionTag ? `受限 (${regionTag})` : "不支持/受限", color: "#f97316", ok: false };
}

async function checkNetflix(nodeName, timeoutMs) {
  const [r1, r2] = await Promise.all([
    httpRequest("GET", "https://www.netflix.com/title/81280792", null, nodeName, timeoutMs),
    httpRequest("GET", "https://www.netflix.com/title/70143836", null, nodeName, timeoutMs)
  ]);

  const extractRegion = (headers) => {
    const origin = getHeaderCI(headers, "x-originating-url");
    if (!origin) return "";
    const m = origin.match(/netflix\.com\/([a-z]{2})(?:-[a-z]{2})?\//i);
    return m ? m[1].toUpperCase() : "US";
  };

  if (r1.status === 200 || r2.status === 200) {
    const region = extractRegion(r1.status === 200 ? r1.headers : r2.headers);
    return { label: "Netflix", status: region ? `完整解锁 (${region})` : "完整解锁", color: "#22c55e", ok: true };
  }
  if (r1.status === 403 || r2.status === 403) {
    return { label: "Netflix", status: "禁止访问 (403)", color: "#ef4444", ok: false };
  }
  if (r1.status === 404 || r2.status === 404) {
    const rOrig = await httpRequest("GET", "https://www.netflix.com/title/80018499", null, nodeName, timeoutMs);
    if (rOrig.status === 200) {
      const region = extractRegion(rOrig.headers);
      return { label: "Netflix", status: region ? `仅自制剧 (${region})` : "仅自制剧", color: "#eab308", ok: true };
    }
    return { label: "Netflix", status: "未解锁", color: "#ef4444", ok: false };
  }
  return { label: "Netflix", status: "超时/失败", color: "#94a3b8", ok: false };
}

async function checkYouTube(nodeName, timeoutMs) {
  const res = await httpRequest(
    "GET",
    "https://www.youtube.com/premium",
    {
      headers: {
        "User-Agent": UA_BROWSER,
        "Accept-Language": "en-US,en;q=0.9"
      }
    },
    nodeName,
    timeoutMs
  );
  if (res.error || !res.data) {
    return { label: "YouTube", status: "超时/失败", color: "#94a3b8", ok: false };
  }
  if (res.data.includes("Premium is not available in your country")) {
    return { label: "YouTube", status: "不支持送中/地区受限", color: "#ef4444", ok: false };
  }
  const m =
    res.data.match(/"countryCode":"([A-Z]{2})"/) ||
    res.data.match(/"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"/);
  const cc = m ? m[1] : "";
  if (cc === "CN") {
    return { label: "YouTube", status: "已送中 (CN)", color: "#ef4444", ok: false };
  }
  if (res.status === 200) {
    return { label: "YouTube", status: cc ? `Premium (${cc})` : "支持 Premium", color: "#22c55e", ok: true };
  }
  return { label: "YouTube", status: `异常 (${res.status})`, color: "#f97316", ok: false };
}

function buildHtmlMessage(summary, args, env) {
  const lines = [];
  const divider = `<font color="#8e8e93">────────────────────</font>`;
  const row = (label, valueHtml) => `<b>${escapeHtml(label)}：</b>${valueHtml}`;

  // 头部节点信息
  const targetTitle = env.nodeName || (env.policyGroup ? `策略组: ${env.policyGroup}` : "当前默认出口");
  lines.push(`<font color="#3b82f6"><b>${escapeHtml(targetTitle)}</b></font>`);
  if (env.nodeInfo && env.nodeInfo.type) {
    const serverBrief = env.nodeInfo.address
      ? `${env.nodeInfo.type} · ${maskIpAddress(env.nodeInfo.address, args.maskIP)}`
      : env.nodeInfo.type;
    lines.push(`<font color="#8e8e93">${escapeHtml(serverBrief)}</font>`);
  }
  lines.push(divider);

  // 基础出口信息
  const flag = countryCodeToFlag(summary.countryCode);
  const displayIP = maskIpAddress(summary.ip, args.maskIP);
  lines.push(row("出口 IP", `<code>${escapeHtml(displayIP)}</code>`));
  if (args.checkIPv6) {
    const v6Text = summary.ipv6
      ? `<font color="#22c55e">${escapeHtml(maskIpAddress(summary.ipv6, args.maskIP))}</font>`
      : `<font color="#8e8e93">无 IPv6 出口</font>`;
    lines.push(row("IPv6", v6Text));
  }
  lines.push(row("位置", `${flag} ${escapeHtml(summary.locationText)}`));
  lines.push(row("ASN", escapeHtml(summary.asnText)));

  lines.push(divider);

  // 风险与属性
  const tier = getFraudTier(summary.fraudScore);
  const scoreDisplay =
    summary.fraudScore !== null
      ? `<font color="${tier.color}"><b>${summary.fraudScore} / 100 · ${tier.text}</b></font>`
      : `<font color="#8e8e93">未能获取 IPPure 评分</font>`;
  lines.push(row("纯净度评分", scoreDisplay));

  const propBadges = [];
  if (summary.isResidential !== null) {
    propBadges.push(
      summary.isResidential
        ? `<font color="#22c55e"><b>住宅 IP</b></font>`
        : `<font color="#3b82f6">机房 IP</font>`
    );
  }
  if (summary.isBroadcast !== null) {
    propBadges.push(
      summary.isBroadcast
        ? `<font color="#f59e0b">广播 IP</font>`
        : `<font color="#22c55e"><b>原生 IP</b></font>`
    );
  }
  if (summary.ipApiFlags.length > 0) {
    propBadges.push(`<font color="#f97316">${escapeHtml(summary.ipApiFlags.join(" / "))}</font>`);
  }
  if (propBadges.length > 0) {
    lines.push(row("IP 属性", propBadges.join(" · ")));
  }

  // 可选 ipapi.is 深度风控
  if (summary.ipapiIs) {
    const d = summary.ipapiIs;
    const risks = [];
    if (d.isVpn) risks.push(d.vpnService ? `VPN(${d.vpnService})` : "VPN");
    if (d.isProxy) risks.push("Proxy");
    if (d.isTor) risks.push("Tor");
    if (d.isAbuser) risks.push("Abuser");
    if (d.isCrawler) risks.push("Crawler");
    if (d.isDatacenter) risks.push("Datacenter");
    if (d.isMobile) risks.push("Mobile");
    const riskHtml =
      risks.length > 0
        ? `<font color="#f97316">${escapeHtml(risks.join(", "))}</font>`
        : `<font color="#22c55e">无风险标记</font>`;
    lines.push(row("深度标记", riskHtml));
    if (d.abuserScore) {
      lines.push(row("滥用指数", escapeHtml(d.abuserScore)));
    }
  }

  // AI 检测
  if (summary.aiResults.length > 0) {
    lines.push(divider);
    summary.aiResults.forEach((item) => {
      lines.push(row(item.label, `<font color="${item.color}"><b>${escapeHtml(item.status)}</b></font>`));
    });
  }

  // 流媒体检测
  if (summary.mediaResults.length > 0) {
    lines.push(divider);
    summary.mediaResults.forEach((item) => {
      lines.push(row(item.label, `<font color="${item.color}"><b>${escapeHtml(item.status)}</b></font>`));
    });
  }

  lines.push(divider);
  lines.push(`<font color="#8e8e93">耗时 ${summary.elapsedMs} ms · 数据源: ${escapeHtml(summary.sources.join(" + "))}</font>`);

  return `<p style="text-align: left; font-family: -apple-system, BlinkMacSystemFont, sans-serif; font-size: 14px; line-height: 1.55;">${lines.join("<br>")}</p>`;
}

async function main() {
  const startTime = Date.now();
  const args = parseArgs();
  const env = getEnvContext();

  // 基础 IP 信息并发请求
  const baseTasks = [
    fetchIPPure(env.nodeName, args.timeoutMs),
    fetchIpApi(env.nodeName, args.timeoutMs),
    args.checkIPv6 && !env.isNetworkChanged ? fetchIPv6(env.nodeName, args.timeoutMs) : Promise.resolve("")
  ];

  // 网络切换静默通知模式不做耗时的 AI/流媒体探测，只做轻量 IP 与风险检测
  const aiTasks =
    args.checkAI && !env.isNetworkChanged
      ? [checkChatGPT(env.nodeName, args.timeoutMs), checkClaude(env.nodeName, args.timeoutMs)]
      : [];
  const mediaTasks =
    args.checkMedia && !env.isNetworkChanged
      ? [checkNetflix(env.nodeName, args.timeoutMs), checkYouTube(env.nodeName, args.timeoutMs)]
      : [];

  const [baseResults, aiEarlyResults, mediaResults] = await Promise.all([
    Promise.all(baseTasks),
    Promise.all(aiTasks),
    Promise.all(mediaTasks)
  ]);

  const ippure = baseResults[0];
  const ipapi = baseResults[1];
  const ipv6 = baseResults[2];

  const ip = (ippure && ippure.ip) || (ipapi && ipapi.ip) || "";
  if (!ip) {
    if (env.isNetworkChanged) {
      finish();
      return;
    }
    finish({
      title: "IP 质量检测",
      htmlMessage:
        `<p style="text-align: center; font-family: -apple-system, sans-serif; font-size: 15px;">` +
        `<font color="#ef4444"><b>查询失败或超时</b></font><br><br>` +
        `<font color="#8e8e93">请检查节点连通性，或在插件参数中调大超时时间。</font></p>`
    });
    return;
  }

  const localGeo = safeUtilsLookup(ip);
  const countryCode = (ippure && ippure.countryCode) || (ipapi && ipapi.countryCode) || localGeo.cc || "";

  // 第二轮并发：Gemini（需要参考 countryCode）和可选 ipapi.is 深度检测
  const [geminiResult, ipapiIsResult] = await Promise.all([
    args.checkAI && !env.isNetworkChanged
      ? checkGemini(env.nodeName, args.timeoutMs, countryCode)
      : Promise.resolve(null),
    args.ipapiKey ? fetchIpApiIs(ip, args.ipapiKey, env.nodeName, args.timeoutMs) : Promise.resolve(null)
  ]);

  const aiResults = aiEarlyResults.slice();
  if (geminiResult) aiResults.push(geminiResult);

  // 合并位置、ASN 与标记信息
  const locParts = [
    (ipapi && ipapi.country) || (ippure && ippure.country) || countryCode,
    (ipapi && ipapi.region) || (ippure && ippure.region) || "",
    (ipapi && ipapi.city) || (ippure && ippure.city) || ""
  ].filter(Boolean);
  const uniqueLoc = locParts.filter((v, idx) => locParts.indexOf(v) === idx);
  const locationText = uniqueLoc.join(" · ") || "未知";

  const asnNum = (ippure && ippure.asn) || (ipapi && ipapi.asn) || localGeo.asn.replace(/^AS/i, "") || "";
  const orgName = (ippure && ippure.org) || (ipapi && ipapi.org) || localGeo.aso || "未知";
  const asnText = asnNum ? `AS${asnNum} · ${orgName}` : orgName;

  const ipApiFlags = [];
  if (ipapi) {
    if (ipapi.proxy) ipApiFlags.push("Proxy");
    if (ipapi.hosting) ipApiFlags.push("Hosting");
    if (ipapi.mobile) ipApiFlags.push("Mobile");
  }

  const sources = [];
  if (ippure) sources.push("IPPure");
  if (ipapi) sources.push("ip-api");
  if (ipapiIsResult) sources.push("ipapi.is");

  const summary = {
    ip,
    ipv6,
    countryCode,
    locationText,
    asnText,
    fraudScore: ippure ? ippure.fraudScore : null,
    isResidential: ippure ? ippure.isResidential : null,
    isBroadcast: ippure ? ippure.isBroadcast : null,
    ipApiFlags,
    ipapiIs: ipapiIsResult,
    aiResults,
    mediaResults,
    sources,
    elapsedMs: Date.now() - startTime
  };

  if (env.isNetworkChanged) {
    const lastIp = typeof $persistentStore !== "undefined" ? $persistentStore.read(STORE_KEY_LAST_IP) : "";
    if (args.onlyNotifyDiff && lastIp === ip) {
      finish();
      return;
    }
    if (typeof $persistentStore !== "undefined") {
      $persistentStore.write(ip, STORE_KEY_LAST_IP);
    }
    const tier = getFraudTier(summary.fraudScore);
    const flag = countryCodeToFlag(summary.countryCode);
    const typeTag =
      summary.isResidential !== null
        ? `${summary.isResidential ? "住宅" : "机房"}/${summary.isBroadcast ? "广播" : "原生"}`
        : summary.ipApiFlags.join("/") || "常规";
    const scoreStr = summary.fraudScore !== null ? `风险分 ${summary.fraudScore} (${tier.text})` : "风险分未知";
    $notification.post(
      "出口 IP 质量检测",
      `${flag} ${maskIpAddress(ip, args.maskIP)} · ${typeTag}`,
      `${locationText}\n${asnText}\n${scoreStr}`,
      { clipboard: ip }
    );
    finish();
    return;
  }

  finish({
    title: "🛡️ IP 质量检测",
    htmlMessage: buildHtmlMessage(summary, args, env)
  });
}

main().catch((err) => {
  console.log("ip-quality error: " + String(err));
  const env = getEnvContext();
  if (env.isNetworkChanged) {
    finish();
  } else {
    finish({
      title: "IP 质量检测",
      htmlMessage: `<p style="text-align: center; font-family: -apple-system, sans-serif;"><font color="#ef4444"><b>脚本执行异常</b></font><br>${escapeHtml(String(err))}</p>`
    });
  }
});

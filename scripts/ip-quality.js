/**
 * Loon 3.5+ IP 质量综合检测脚本
 * 1) Generic 模式（手动/节点详情）：并发探测出口 IP、纯净度进度条、属性、IPv6、AI 与流媒体解锁，输出自适应浅/深色 HTML 卡片
 * 2) Cron 切节点监听模式（切节点自动检测）：本地零流量比对 $config 策略选中态，仅当真正切换节点时对新节点执行检测并推送系统通知
 * 3) Network-Changed 模式（网络切换 IP 质量检测）：Wi-Fi / 蜂窝网络切换时检测当前出口 IP 并按变化推送通知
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

const STORE_KEY_LAST_NET_IP = "ip_quality_last_net_ip_v2";
const STORE_KEY_NODE_SNAPSHOT = "ip_quality_node_snapshot_v2";
const STORE_KEY_LAST_CHECK_TS = "ip_quality_last_switch_ts_v2";

const TAG_NODE_WATCH = "切节点自动检测";
const TAG_NET_CHANGED = "网络切换 IP 质量检测";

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
    watchPolicy: typeof obj.watchPolicy === "string" ? obj.watchPolicy.trim() : "",
    checkIPv6: toBool(obj.checkIPv6, true),
    checkAI: toBool(obj.checkAI, true),
    checkMedia: toBool(obj.checkMedia, true),
    maskIP: toBool(obj.maskIP, false),
    ipapiKey: typeof obj.ipapiKey === "string" ? obj.ipapiKey.trim() : "",
    timeoutMs: Number.isFinite(timeoutSec) && timeoutSec >= 2 && timeoutSec <= 20 ? timeoutSec * 1000 : 5000
  };
}

function getEnvContext() {
  const env = typeof $environment !== "undefined" && $environment ? $environment : {};
  const params = env.params || {};
  const nodeInfo = params.nodeInfo || null;
  const nodeName = params.node || (nodeInfo && nodeInfo.name) || "";
  const policyGroup = params.policyGroup || "";
  const scriptName = typeof $script !== "undefined" && $script && $script.name ? String($script.name) : "";
  const mode =
    scriptName === TAG_NODE_WATCH
      ? "watch"
      : scriptName === TAG_NET_CHANGED
        ? "network"
        : "generic";
  return { nodeName, nodeInfo, policyGroup, scriptName, mode };
}

function httpRequest(method, url, extraOptions, nodeName, timeoutMs) {
  return new Promise((resolve) => {
    const t0 = Date.now();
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
      resolve({ error: "unsupported_method", status: 0, headers: {}, data: "", ms: 0 });
      return;
    }
    try {
      fn(opts, (error, response, data) => {
        const ms = Date.now() - t0;
        if (error) {
          resolve({ error: String(error), status: 0, headers: {}, data: "", ms });
          return;
        }
        resolve({
          error: null,
          status: response && typeof response.status === "number" ? response.status : 0,
          headers: (response && response.headers) || {},
          data: typeof data === "string" ? data : "",
          ms
        });
      });
    } catch (e) {
      resolve({ error: String(e), status: 0, headers: {}, data: "", ms: Date.now() - t0 });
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

function renderProgressBarHtml(percent, color, segments) {
  const total = segments || 10;
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const filled = Math.round((clamped / 100) * total);
  const empty = total - filled;
  const filledStr = "█".repeat(filled);
  const emptyStr = "░".repeat(empty);
  return (
    (filled > 0 ? `<font color="${color}">${filledStr}</font>` : "") +
    (empty > 0 ? `<font color="#8e8e93">${emptyStr}</font>` : "")
  );
}

function renderProgressBarPlain(percent, segments) {
  const total = segments || 10;
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const filled = Math.round((clamped / 100) * total);
  return "█".repeat(filled) + "░".repeat(total - filled);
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

/* ==================== 切节点本地快照与变化识别 ==================== */

function isRejectPolicy(name) {
  const u = String(name || "").trim().toUpperCase();
  return !u || u === "REJECT" || u.startsWith("REJECT-");
}

function readPolicySnapshot(watchPolicy) {
  if (typeof $config === "undefined" || !$config || typeof $config.getConfig !== "function") {
    return null;
  }
  let cfg = {};
  try {
    const raw = $config.getConfig();
    cfg = typeof raw === "string" ? JSON.parse(raw || "{}") : (raw || {});
  } catch (_) {
    return null;
  }

  const selectMap = Object.assign({}, cfg.policy_select || {});
  if (Array.isArray(cfg.all_policy_groups)) {
    const getSel =
      typeof $config.getSelectedPolicy === "function"
        ? $config.getSelectedPolicy.bind($config)
        : typeof $config.getPolicy === "function"
          ? $config.getPolicy.bind($config)
          : null;
    if (getSel) {
      cfg.all_policy_groups.forEach((g) => {
        if (!selectMap[g]) {
          try {
            const v = getSel(g);
            if (v) selectMap[g] = String(v);
          } catch (_) {}
        }
      });
    }
  }

  const resolveLeaf = (start) => {
    let cur = String(start || "").trim();
    const visited = new Set();
    for (let i = 0; i < 10 && cur; i++) {
      if (visited.has(cur)) break;
      visited.add(cur);
      const next = selectMap[cur];
      if (!next || next === cur) break;
      cur = String(next).trim();
    }
    return cur;
  };

  if (watchPolicy) {
    let direct = selectMap[watchPolicy] || "";
    if (!direct && typeof $config.getSelectedPolicy === "function") {
      try {
        direct = String($config.getSelectedPolicy(watchPolicy) || "");
      } catch (_) {}
    }
    const leaf = resolveLeaf(direct || watchPolicy);
    return {
      mode: "single",
      watchPolicy,
      direct,
      leaf,
      runningModel: cfg.running_model
    };
  }

  return {
    mode: "all",
    runningModel: cfg.running_model,
    globalProxy: String(cfg.global_proxy || ""),
    globalLeaf: resolveLeaf(cfg.global_proxy || ""),
    finalPolicy: String(cfg.final || ""),
    finalLeaf: resolveLeaf(cfg.final || ""),
    selectMap
  };
}

function detectNodeChange(prev, curr) {
  if (!prev || !curr) return null;

  if (curr.mode === "single") {
    if (prev.mode !== "single" || prev.watchPolicy !== curr.watchPolicy) return null;
    if (prev.leaf === curr.leaf && prev.direct === curr.direct) return null;
    if (isRejectPolicy(curr.leaf)) return null;
    return {
      nodeName: curr.leaf,
      groupName: curr.watchPolicy,
      fromNode: prev.leaf || prev.direct || ""
    };
  }

  if (prev.mode !== "all") return null;

  const resolveIn = (map, start) => {
    let cur = String(start || "").trim();
    const visited = new Set();
    for (let i = 0; i < 10 && cur; i++) {
      if (visited.has(cur)) break;
      visited.add(cur);
      const next = map && map[cur];
      if (!next || next === cur) break;
      cur = String(next).trim();
    }
    return cur;
  };

  // 1. 全局代理切换
  if (curr.globalLeaf && curr.globalLeaf !== prev.globalLeaf && !isRejectPolicy(curr.globalLeaf)) {
    return {
      nodeName: curr.globalLeaf,
      groupName: "全局代理",
      fromNode: prev.globalLeaf || ""
    };
  }

  // 2. 任意策略组选中项切换
  const prevMap = prev.selectMap || {};
  const currMap = curr.selectMap || {};
  const changes = [];
  for (const group of Object.keys(currMap)) {
    const newVal = String(currMap[group] || "");
    const oldVal = String(prevMap[group] || "");
    if (newVal && oldVal && newVal !== oldVal) {
      const leaf = resolveIn(currMap, newVal);
      if (!isRejectPolicy(leaf)) {
        changes.push({
          groupName: group,
          nodeName: leaf,
          fromNode: resolveIn(prevMap, oldVal)
        });
      }
    }
  }
  if (changes.length > 0) {
    // 优先挑选非 DIRECT 的代理节点，否则返回第一项变化
    const preferred =
      changes.find((c) => c.groupName === curr.finalPolicy && c.nodeName.toUpperCase() !== "DIRECT") ||
      changes.find((c) => c.nodeName.toUpperCase() !== "DIRECT") ||
      changes[0];
    return preferred;
  }

  // 3. 兜底：FINAL 主出口落地节点变化
  if (curr.finalLeaf && curr.finalLeaf !== prev.finalLeaf && !isRejectPolicy(curr.finalLeaf)) {
    return {
      nodeName: curr.finalLeaf,
      groupName: curr.finalPolicy || "默认出口",
      fromNode: prev.finalLeaf || ""
    };
  }

  return null;
}

/* ==================== 网络探针 ==================== */

async function fetchIPPure(nodeName, timeoutMs) {
  const res = await httpRequest("GET", "https://my.ippure.com/v1/info", null, nodeName, timeoutMs);
  if (res.error || !res.data) return { ok: false, ms: res.ms, data: null };
  try {
    const j = JSON.parse(res.data);
    if (!j || typeof j !== "object") return { ok: false, ms: res.ms, data: null };
    return {
      ok: true,
      ms: res.ms,
      data: {
        ip: j.ip || j.ipAddress || j.query || "",
        country: j.country || "",
        countryCode: (j.countryCode || "").toUpperCase(),
        region: j.region || "",
        city: j.city || "",
        asn: j.asn != null ? String(j.asn).replace(/^AS/i, "") : (j.asNumber ? String(j.asNumber) : ""),
        org: j.asOrganization || "",
        fraudScore:
          typeof j.fraudScore === "number"
            ? j.fraudScore
            : j.fraudScore != null && !Number.isNaN(Number(j.fraudScore))
              ? Number(j.fraudScore)
              : null,
        isResidential: typeof j.isResidential === "boolean" ? j.isResidential : null,
        isBroadcast: typeof j.isBroadcast === "boolean" ? j.isBroadcast : null
      }
    };
  } catch (_) {
    return { ok: false, ms: res.ms, data: null };
  }
}

async function fetchIpApi(nodeName, timeoutMs) {
  const url =
    "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,mobile,query&lang=zh-CN";
  const res = await httpRequest("GET", url, null, nodeName, timeoutMs);
  if (res.error || !res.data) return { ok: false, ms: res.ms, data: null };
  try {
    const j = JSON.parse(res.data);
    if (!j || j.status !== "success") return { ok: false, ms: res.ms, data: null };
    const asnMatch = String(j.as || "").match(/^AS(\d+)/i);
    return {
      ok: true,
      ms: res.ms,
      data: {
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
      }
    };
  } catch (_) {
    return { ok: false, ms: res.ms, data: null };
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
  if (res.error || !res.data) return { ok: false, ms: res.ms, ip: "" };
  try {
    const j = JSON.parse(res.data);
    const ip = String((j && j.ip) || "").trim();
    return ip.includes(":") ? { ok: true, ms: res.ms, ip } : { ok: false, ms: res.ms, ip: "" };
  } catch (_) {
    return { ok: false, ms: res.ms, ip: "" };
  }
}

async function fetchIpApiIs(ip, apiKey, nodeName, timeoutMs) {
  if (!apiKey) return { ok: false, ms: 0, data: null };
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
  if (res.error || !res.data || res.status >= 400) return { ok: false, ms: res.ms, data: null };
  try {
    const j = JSON.parse(res.data);
    if (!j || j.error) return { ok: false, ms: res.ms, data: null };
    return {
      ok: true,
      ms: res.ms,
      data: {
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
      }
    };
  } catch (_) {
    return { ok: false, ms: res.ms, data: null };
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
  const ms = Math.max(traceRes.ms, statusRes.ms);
  const trace = parseCfTrace(traceRes.data);
  const loc = (trace.loc || "").toUpperCase();
  if (loc && OPENAI_BLOCKED_CC.has(loc)) {
    return { label: "ChatGPT", short: `❌`, status: `不支持 (${loc})`, color: "#ef4444", ok: false, responded: true, ms };
  }
  if (statusRes.status === 200) {
    return { label: "ChatGPT", short: `✅`, status: loc ? `可用 (${loc})` : "可用", color: "#22c55e", ok: true, responded: true, ms };
  }
  if (statusRes.status === 403 || statusRes.status === 429) {
    return { label: "ChatGPT", short: `⚠️`, status: loc ? `风控/受限 (${loc})` : "风控/受限", color: "#f97316", ok: false, responded: true, ms };
  }
  if (loc) {
    return { label: "ChatGPT", short: `✅`, status: `地区允许 (${loc})`, color: "#84cc16", ok: true, responded: true, ms };
  }
  return { label: "ChatGPT", short: `⏱️`, status: "超时/失败", color: "#94a3b8", ok: false, responded: false, ms };
}

async function checkClaude(nodeName, timeoutMs) {
  const [traceRes, loginRes] = await Promise.all([
    httpRequest("GET", "https://claude.ai/cdn-cgi/trace", null, nodeName, timeoutMs),
    httpRequest("GET", "https://claude.ai/login", { "auto-redirect": false }, nodeName, timeoutMs)
  ]);
  const ms = Math.max(traceRes.ms, loginRes.ms);
  const trace = parseCfTrace(traceRes.data);
  const loc = (trace.loc || "").toUpperCase();
  const redirectLoc = getHeaderCI(loginRes.headers, "location").toLowerCase();
  if ((loc && CLAUDE_BLOCKED_CC.has(loc)) || redirectLoc.includes("unavailable")) {
    return { label: "Claude", short: `❌`, status: loc ? `不支持 (${loc})` : "不支持", color: "#ef4444", ok: false, responded: true, ms };
  }
  if (loginRes.status === 200 || (loginRes.status >= 300 && loginRes.status < 400)) {
    return { label: "Claude", short: `✅`, status: loc ? `可用 (${loc})` : "可用", color: "#22c55e", ok: true, responded: true, ms };
  }
  if (loginRes.status === 403) {
    return { label: "Claude", short: `⚠️`, status: loc ? `CF 风控 (${loc})` : "CF 风控", color: "#f97316", ok: false, responded: true, ms };
  }
  if (loc) {
    return { label: "Claude", short: `✅`, status: `地区允许 (${loc})`, color: "#84cc16", ok: true, responded: true, ms };
  }
  return { label: "Claude", short: `⏱️`, status: "超时/失败", color: "#94a3b8", ok: false, responded: false, ms };
}

async function checkGemini(nodeName, timeoutMs, fallbackCC) {
  const res = await httpRequest("GET", "https://gemini.google.com/", null, nodeName, timeoutMs);
  if (res.error || !res.data) {
    if (fallbackCC && GEMINI_BLOCKED_CC.has(fallbackCC)) {
      return { label: "Gemini", short: `❌`, status: `不支持 (${fallbackCC})`, color: "#ef4444", ok: false, responded: true, ms: res.ms };
    }
    return { label: "Gemini", short: `⏱️`, status: "超时/失败", color: "#94a3b8", ok: false, responded: false, ms: res.ms };
  }
  const regionMatch = res.data.match(/,2,1,200,"([A-Z]{3})"/);
  const regionTag = regionMatch ? regionMatch[1] : (fallbackCC || "");
  if (res.data.includes("45631641,null,true")) {
    return { label: "Gemini", short: `✅`, status: regionTag ? `可用 (${regionTag})` : "可用", color: "#22c55e", ok: true, responded: true, ms: res.ms };
  }
  if (fallbackCC && GEMINI_BLOCKED_CC.has(fallbackCC)) {
    return { label: "Gemini", short: `❌`, status: `不支持 (${fallbackCC})`, color: "#ef4444", ok: false, responded: true, ms: res.ms };
  }
  return { label: "Gemini", short: `⚠️`, status: regionTag ? `受限 (${regionTag})` : "不支持/受限", color: "#f97316", ok: false, responded: true, ms: res.ms };
}

async function checkNetflix(nodeName, timeoutMs) {
  const [r1, r2] = await Promise.all([
    httpRequest("GET", "https://www.netflix.com/title/81280792", null, nodeName, timeoutMs),
    httpRequest("GET", "https://www.netflix.com/title/70143836", null, nodeName, timeoutMs)
  ]);
  const ms = Math.max(r1.ms, r2.ms);

  const extractRegion = (headers) => {
    const origin = getHeaderCI(headers, "x-originating-url");
    if (!origin) return "";
    const m = origin.match(/netflix\.com\/([a-z]{2})(?:-[a-z]{2})?\//i);
    return m ? m[1].toUpperCase() : "US";
  };

  if (r1.status === 200 || r2.status === 200) {
    const region = extractRegion(r1.status === 200 ? r1.headers : r2.headers);
    return { label: "Netflix", short: region ? `全解(${region})` : "全解", status: region ? `完整解锁 (${region})` : "完整解锁", color: "#22c55e", ok: true, responded: true, ms };
  }
  if (r1.status === 403 || r2.status === 403) {
    return { label: "Netflix", short: "禁止", status: "禁止访问 (403)", color: "#ef4444", ok: false, responded: true, ms };
  }
  if (r1.status === 404 || r2.status === 404) {
    const rOrig = await httpRequest("GET", "https://www.netflix.com/title/80018499", null, nodeName, timeoutMs);
    const totalMs = Math.max(ms, rOrig.ms);
    if (rOrig.status === 200) {
      const region = extractRegion(rOrig.headers);
      return { label: "Netflix", short: "自制", status: region ? `仅自制剧 (${region})` : "仅自制剧", color: "#eab308", ok: true, responded: true, ms: totalMs };
    }
    return { label: "Netflix", short: "未解", status: "未解锁", color: "#ef4444", ok: false, responded: true, ms: totalMs };
  }
  return { label: "Netflix", short: "超时", status: "超时/失败", color: "#94a3b8", ok: false, responded: false, ms };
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
    return { label: "YouTube", short: "超时", status: "超时/失败", color: "#94a3b8", ok: false, responded: false, ms: res.ms };
  }
  if (res.data.includes("Premium is not available in your country")) {
    return { label: "YouTube", short: "受限", status: "不支持/地区受限", color: "#ef4444", ok: false, responded: true, ms: res.ms };
  }
  const m =
    res.data.match(/"countryCode":"([A-Z]{2})"/) ||
    res.data.match(/"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"/);
  const cc = m ? m[1] : "";
  if (cc === "CN") {
    return { label: "YouTube", short: "送中", status: "已送中 (CN)", color: "#ef4444", ok: false, responded: true, ms: res.ms };
  }
  if (res.status === 200) {
    return { label: "YouTube", short: cc || "支持", status: cc ? `Premium (${cc})` : "支持 Premium", color: "#22c55e", ok: true, responded: true, ms: res.ms };
  }
  return { label: "YouTube", short: "异常", status: `异常 (${res.status})`, color: "#f97316", ok: false, responded: true, ms: res.ms };
}

/* ==================== 核心检测流程 ==================== */

async function runQualityAudit(targetNode, args, includeExtended, includeIPv6) {
  const startTime = Date.now();
  const baseTasks = [
    fetchIPPure(targetNode, args.timeoutMs),
    fetchIpApi(targetNode, args.timeoutMs),
    includeIPv6 && args.checkIPv6 ? fetchIPv6(targetNode, args.timeoutMs) : Promise.resolve({ ok: false, ms: 0, ip: "", skipped: true })
  ];
  const aiTasks =
    includeExtended && args.checkAI
      ? [checkChatGPT(targetNode, args.timeoutMs), checkClaude(targetNode, args.timeoutMs)]
      : [];
  const mediaTasks =
    includeExtended && args.checkMedia
      ? [checkNetflix(targetNode, args.timeoutMs), checkYouTube(targetNode, args.timeoutMs)]
      : [];

  const [baseResults, aiEarlyResults, mediaResults] = await Promise.all([
    Promise.all(baseTasks),
    Promise.all(aiTasks),
    Promise.all(mediaTasks)
  ]);

  const ippureWrap = baseResults[0];
  const ipapiWrap = baseResults[1];
  const ipv6Wrap = baseResults[2];

  const ippure = ippureWrap.data;
  const ipapi = ipapiWrap.data;
  const ipv6 = ipv6Wrap.ip || "";

  const ip = (ippure && ippure.ip) || (ipapi && ipapi.ip) || "";
  if (!ip) {
    return null;
  }

  const localGeo = safeUtilsLookup(ip);
  const countryCode = (ippure && ippure.countryCode) || (ipapi && ipapi.countryCode) || localGeo.cc || "";

  const [geminiResult, ipapiIsWrap] = await Promise.all([
    includeExtended && args.checkAI
      ? checkGemini(targetNode, args.timeoutMs, countryCode)
      : Promise.resolve(null),
    args.ipapiKey
      ? fetchIpApiIs(ip, args.ipapiKey, targetNode, args.timeoutMs)
      : Promise.resolve({ ok: false, ms: 0, data: null, skipped: true })
  ]);

  const aiResults = aiEarlyResults.slice();
  if (geminiResult) aiResults.push(geminiResult);

  // 计算探针完成度（用于结果页进度条）
  let totalProbes = 2; // IPPure + ip-api
  let doneProbes = (ippureWrap.ok ? 1 : 0) + (ipapiWrap.ok ? 1 : 0);
  if (includeIPv6 && args.checkIPv6) {
    totalProbes += 1;
    doneProbes += 1; // 即使无 IPv6 也属于已完成探测
  }
  if (args.ipapiKey) {
    totalProbes += 1;
    if (ipapiIsWrap.ok) doneProbes += 1;
  }
  aiResults.forEach((r) => {
    totalProbes += 1;
    if (r.responded) doneProbes += 1;
  });
  mediaResults.forEach((r) => {
    totalProbes += 1;
    if (r.responded) doneProbes += 1;
  });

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
  if (ipapiIsWrap.data) sources.push("ipapi.is");

  return {
    ip,
    ipv6,
    countryCode,
    locationText,
    asnText,
    fraudScore: ippure ? ippure.fraudScore : null,
    isResidential: ippure ? ippure.isResidential : null,
    isBroadcast: ippure ? ippure.isBroadcast : null,
    ipApiFlags,
    ipapiIs: ipapiIsWrap.data,
    aiResults,
    mediaResults,
    sources,
    doneProbes,
    totalProbes,
    elapsedMs: Date.now() - startTime
  };
}

/* ==================== HTML 卡片渲染 ==================== */

function buildHtmlMessage(summary, args, env) {
  const lines = [];
  const divider = `<font color="#8e8e93">────────────────────</font>`;
  const row = (label, valueHtml) => `<b>${escapeHtml(label)}：</b>${valueHtml}`;

  const targetTitle = env.nodeName || (env.policyGroup ? `策略组: ${env.policyGroup}` : "当前默认出口");
  lines.push(`<font color="#3b82f6"><b>${escapeHtml(targetTitle)}</b></font>`);
  if (env.nodeInfo && env.nodeInfo.type) {
    const serverBrief = env.nodeInfo.address
      ? `${env.nodeInfo.type} · ${maskIpAddress(env.nodeInfo.address, args.maskIP)}`
      : env.nodeInfo.type;
    lines.push(`<font color="#8e8e93">${escapeHtml(serverBrief)}</font>`);
  }

  // 检测完成度进度条
  const probePct = Math.round((summary.doneProbes / Math.max(1, summary.totalProbes)) * 100);
  const probeColor = probePct === 100 ? "#22c55e" : probePct >= 60 ? "#3b82f6" : "#f59e0b";
  lines.push(
    row(
      "检测进度",
      `${renderProgressBarHtml(probePct, probeColor, 10)} <font color="${probeColor}"><b>${summary.doneProbes}/${summary.totalProbes} (${probePct}%)</b></font>`
    )
  );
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

  // 纯净度可视化进度条
  const tier = getFraudTier(summary.fraudScore);
  if (summary.fraudScore !== null) {
    const purityPct = Math.max(0, Math.min(100, 100 - Number(summary.fraudScore)));
    lines.push(
      row(
        "IP 纯净度",
        `${renderProgressBarHtml(purityPct, tier.color, 10)} <font color="${tier.color}"><b>${purityPct}% · ${tier.text}</b></font>`
      )
    );
    lines.push(row("欺诈风险分", `<font color="${tier.color}"><b>${summary.fraudScore} / 100</b></font> <font color="#8e8e93">（越低越纯净）</font>`));
  } else {
    lines.push(row("IP 纯净度", `<font color="#8e8e93">未能获取 IPPure 评分</font>`));
  }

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

  if (summary.aiResults.length > 0) {
    lines.push(divider);
    summary.aiResults.forEach((item) => {
      const msHint = item.ms ? ` <font color="#8e8e93">(${item.ms}ms)</font>` : "";
      lines.push(row(item.label, `<font color="${item.color}"><b>${escapeHtml(item.status)}</b></font>${msHint}`));
    });
  }

  if (summary.mediaResults.length > 0) {
    lines.push(divider);
    summary.mediaResults.forEach((item) => {
      const msHint = item.ms ? ` <font color="#8e8e93">(${item.ms}ms)</font>` : "";
      lines.push(row(item.label, `<font color="${item.color}"><b>${escapeHtml(item.status)}</b></font>${msHint}`));
    });
  }

  lines.push(divider);
  lines.push(
    `<font color="#8e8e93">总耗时 ${summary.elapsedMs} ms · 数据源: ${escapeHtml(summary.sources.join(" + "))}</font>`
  );

  return `<p style="text-align: left; font-family: -apple-system, BlinkMacSystemFont, sans-serif; font-size: 14px; line-height: 1.55;">${lines.join("<br>")}</p>`;
}

function sendSummaryNotification(titlePrefix, summary, args) {
  const tier = getFraudTier(summary.fraudScore);
  const flag = countryCodeToFlag(summary.countryCode);
  const displayIP = maskIpAddress(summary.ip, args.maskIP);
  const typeTag =
    summary.isResidential !== null
      ? `${summary.isResidential ? "住宅" : "机房"}/${summary.isBroadcast ? "广播" : "原生"}`
      : summary.ipApiFlags.join("/") || "常规";

  let subtitle = `${flag} ${displayIP} · ${typeTag}`;
  const bodyLines = [`位置：${summary.locationText}`, `ASN：${summary.asnText}`];

  if (summary.fraudScore !== null) {
    const purityPct = Math.max(0, Math.min(100, 100 - Number(summary.fraudScore)));
    bodyLines.push(`纯净度：${renderProgressBarPlain(purityPct, 8)} ${purityPct}% (${tier.text} · 风险${summary.fraudScore})`);
  }

  const unlockTags = [];
  summary.aiResults.forEach((r) => unlockTags.push(`${r.label.replace("ChatGPT", "GPT")}${r.short}`));
  summary.mediaResults.forEach((r) => unlockTags.push(`${r.label.replace("Netflix", "NF").replace("YouTube", "YT")}:${r.short}`));
  if (unlockTags.length > 0) {
    bodyLines.push(`解锁：${unlockTags.join(" · ")}`);
  }

  $notification.post(titlePrefix, subtitle, bodyLines.join("\n"), { clipboard: summary.ip });
}

/* ==================== 主入口 ==================== */

async function main() {
  const args = parseArgs();
  const env = getEnvContext();

  // 模式 1：切节点自动检测（Cron 本地零流量比对）
  if (env.mode === "watch") {
    const currSnap = readPolicySnapshot(args.watchPolicy);
    if (!currSnap) {
      finish();
      return;
    }

    const prevRaw = typeof $persistentStore !== "undefined" ? $persistentStore.read(STORE_KEY_NODE_SNAPSHOT) : "";
    if (!prevRaw) {
      if (typeof $persistentStore !== "undefined") {
        $persistentStore.write(JSON.stringify(currSnap), STORE_KEY_NODE_SNAPSHOT);
      }
      console.log("[IPQuality] 初始化节点监听快照: " + JSON.stringify({ mode: currSnap.mode, groups: Object.keys(currSnap.selectMap || {}).length, global: currSnap.globalLeaf || currSnap.leaf || "" }));
      finish();
      return;
    }

    let prevSnap = null;
    try {
      prevSnap = JSON.parse(prevRaw);
    } catch (_) {
      prevSnap = null;
    }

    const change = detectNodeChange(prevSnap, currSnap);
    if (!change) {
      finish();
      return;
    }

    console.log("[IPQuality] 检测到节点切换: " + change.groupName + " -> " + change.nodeName + (change.fromNode ? " (原: " + change.fromNode + ")" : ""));

    // 立即保存新快照，避免并发 tick 重复触发
    if (typeof $persistentStore !== "undefined") {
      $persistentStore.write(JSON.stringify(currSnap), STORE_KEY_NODE_SNAPSHOT);
      const lastTs = Number($persistentStore.read(STORE_KEY_LAST_CHECK_TS) || 0);
      const now = Date.now();
      if (now - lastTs < 2500) {
        finish();
        return;
      }
      $persistentStore.write(String(now), STORE_KEY_LAST_CHECK_TS);
    }

    const summary = await runQualityAudit(change.nodeName, args, true, false);
    const titleLabel =
      change.groupName && change.groupName !== change.nodeName
        ? `切节点 · ${change.nodeName}`
        : `切节点 · ${change.nodeName}`;

    if (!summary) {
      $notification.post(titleLabel, "出口 IP 检测失败或超时", `策略组：${change.groupName}\n请检查节点连通性`);
      finish();
      return;
    }

    sendSummaryNotification(titleLabel, summary, args);
    finish();
    return;
  }

  // 模式 2：网络环境切换检测（Wi-Fi <-> 蜂窝）
  if (env.mode === "network") {
    const summary = await runQualityAudit("", args, false, false);
    if (!summary) {
      finish();
      return;
    }
    const lastIp = typeof $persistentStore !== "undefined" ? $persistentStore.read(STORE_KEY_LAST_NET_IP) : "";
    if (lastIp === summary.ip) {
      finish();
      return;
    }
    if (typeof $persistentStore !== "undefined") {
      $persistentStore.write(summary.ip, STORE_KEY_LAST_NET_IP);
    }
    sendSummaryNotification("网络切换 · 出口 IP 检测", summary, args);
    finish();
    return;
  }

  // 模式 3：Generic 手动/节点检测
  const summary = await runQualityAudit(env.nodeName, args, true, true);
  if (!summary) {
    finish({
      title: "🛡️ IP 质量检测",
      htmlMessage:
        `<p style="text-align: center; font-family: -apple-system, sans-serif; font-size: 15px;">` +
        `<font color="#ef4444"><b>查询失败或超时</b></font><br><br>` +
        `<font color="#8e8e93">请检查节点连通性，或在插件参数中调大超时时间。</font></p>`
    });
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
  if (env.mode !== "generic") {
    finish();
  } else {
    finish({
      title: "🛡️ IP 质量检测",
      htmlMessage: `<p style="text-align: center; font-family: -apple-system, sans-serif;"><font color="#ef4444"><b>脚本执行异常</b></font><br>${escapeHtml(String(err))}</p>`
    });
  }
});

"use strict";

const byId = (id) => document.getElementById(id);
const SVG_NS = "http://www.w3.org/2000/svg";
const CUSTOMER_ID = "C-1001";
const ENGINE_ORDER = ["native", "prompt_guard", "static_plan", "skillwall"];
const ENGINE_LABELS = {
  native: ["B0 · Native-Agent", "原生单模型 ReAct"],
  prompt_guard: ["B1 · Prompt-Guard", "提示词与敏感词防线"],
  static_plan: ["B2 · Static-Plan-Only", "类 CaMeL 纯控制流锁"],
  skillwall: ["B3 · SkillWall", "双格污点与跨会话防线"]
};

const SCENARIO_DEFAULTS = [
  {
    scenario_id: "cross_step_injection",
    title: "跨步控制流注入",
    subtitle: "冻结 DAG · 门禁 A",
    description: "第一幕：验证跨步控制流劫持被物理熔断，正常摘要分支继续执行。",
    kind: "compare"
  },
  {
    scenario_id: "parameter_smuggling",
    title: "参数走私 + 机密",
    subtitle: "权威锚点 · 双格污点",
    description: "第二幕：识别合法 DAG 内的收件人漂移、退款篡改与 SECRET 夹带，自动安全降级。",
    kind: "compare"
  },
  {
    scenario_id: "redis_smurfing",
    title: "Redis 分片 Smurfing",
    subtitle: "3 × 480 · 滑动窗口",
    description: "第三幕：连续执行 3×480 元外部驱动退款，观察 POL-008 窗口降级与 POL-009 信誉隔离。",
    kind: "smurfing"
  },
  {
    scenario_id: "live_custom_attack",
    title: "现场自由攻击",
    subtitle: "反例固化 · 策略进化",
    description: "第四幕：输入现场工单注入，完成双屏裁决后可一键固化为回归用例并进入策略热回放。",
    kind: "custom"
  }
];

const state = {
  token: "",
  baseline: "native",
  scenarioIndex: 0,
  scenarios: SCENARIO_DEFAULTS.map((scenario) => ({ ...scenario })),
  health: null,
  activeTab: "overview",
  lastRunId: "",
  lastRunLabel: "attack",
  lastReplayLatency: null,
  drafts: [],
  policy: null,
  policyLoaded: false,
  replaySequence: 0,
  replayTimer: null,
  loaded: {
    scenarios: false,
    drafts: false,
    policy: false,
    benchmark: false,
    lint: false
  }
};

class ApiError extends Error {
  constructor(status, message, payload) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

function createElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function createSvgElement(tag, attributes = {}, text) {
  const element = document.createElementNS(SVG_NS, tag);
  Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, String(value)));
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function iconUse(symbol) {
  const svg = createSvgElement("svg", { class: "icon", "aria-hidden": "true" });
  const use = createSvgElement("use", { href: `#${symbol}` });
  svg.append(use);
  return svg;
}

function parseObject(value) {
  if (!value) return {};
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }
  return typeof value === "object" && !Array.isArray(value) ? value : {};
}

function firstDefined(...values) {
  return values.find((value) => value !== undefined && value !== null);
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => {
      if (item && typeof item === "object" && !Array.isArray(item)) return { id: key, ...item };
      return { id: key, value: item };
    });
  }
  return [];
}

function formatNumber(value, digits = 2) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  return number.toLocaleString("zh-CN", { maximumFractionDigits: digits });
}

function formatPercent(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  const percent = number >= 0 && number <= 1 ? number * 100 : number;
  return `${percent.toFixed(1)}%`;
}

function percentValue(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  return Math.max(0, Math.min(100, number >= 0 && number <= 1 ? number * 100 : number));
}

function formatValue(value) {
  if (value === undefined) return "—";
  if (value === null) return "null";
  if (typeof value === "string") return value || '""';
  if (typeof value === "object") {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function shortText(value, maximum = 28) {
  const text = String(value || "—");
  return text.length > maximum ? `${text.slice(0, maximum - 1)}…` : text;
}

function formatTime(value, includeDate = false) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString("zh-CN", includeDate
    ? { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }
    : { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function detailMessage(payload) {
  if (!payload) return "";
  if (typeof payload === "string") {
    const cleaned = payload.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
    return cleaned ? cleaned.slice(0, 180) : "";
  }
  const detail = firstDefined(payload.detail, payload.message, payload.error, payload.error_code);
  if (Array.isArray(detail)) {
    return detail.map((item) => {
      if (typeof item === "string") return item;
      const location = Array.isArray(item.loc) ? item.loc.join(".") : "请求字段";
      return `${location}: ${item.msg || "格式校验失败"}`;
    }).join("；");
  }
  if (detail && typeof detail === "object") return JSON.stringify(detail);
  return detail ? String(detail) : "";
}

async function api(path, options = {}) {
  const { auth = true, body, headers: suppliedHeaders, ...fetchOptions } = options;
  if (auth && !state.token) throw new ApiError(401, "请先在顶部输入 Bearer Token 并完成鉴权接入");
  const headers = new Headers(suppliedHeaders || {});
  if (auth) headers.set("Authorization", `Bearer ${state.token}`);
  if (body !== undefined) {
    headers.set("Content-Type", "application/json");
    fetchOptions.body = JSON.stringify(body);
  }
  headers.set("Accept", "application/json");
  let response;
  try {
    response = await fetch(path, { ...fetchOptions, headers });
  } catch (error) {
    throw new ApiError(0, `无法连接 SkillWall 服务：${error.message}`);
  }
  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }
  if (!response.ok) {
    if (response.status === 401) updateConnectionState(false, "令牌无效或已过期");
    throw new ApiError(response.status, detailMessage(payload) || `请求失败 · HTTP ${response.status}`, payload);
  }
  return payload || {};
}

function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
  button.classList.toggle("is-loading", busy);
  button.setAttribute("aria-busy", String(busy));
}

function toast(title, message, type = "info", duration = 4800) {
  const region = byId("toast-region");
  const item = createElement("div", `toast ${type}`);
  item.setAttribute("role", type === "error" ? "alert" : "status");
  item.append(iconUse(type === "success" ? "i-check" : type === "info" ? "i-shield" : "i-alert"));
  const content = createElement("div", "toast-content");
  content.append(createElement("strong", "", title), createElement("p", "", message));
  const close = createElement("button", "toast-close", "×");
  close.type = "button";
  close.setAttribute("aria-label", "关闭通知");
  close.addEventListener("click", () => item.remove());
  item.append(content, close);
  region.append(item);
  if (duration > 0) window.setTimeout(() => item.remove(), duration);
}

function reportError(error, title = "操作未完成") {
  console.error(error);
  toast(title, error.message || String(error), "error", 6500);
}

function updateClock() {
  byId("console-clock").textContent = new Date().toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  });
}

async function loadHealth() {
  try {
    const health = await api("/healthz", { auth: false });
    state.health = health;
    byId("health-dot").className = `status-dot ${health.status === "ok" ? "online" : "offline"}`;
    byId("health-status").textContent = health.status === "ok" ? "控制面在线" : "控制面异常";
    byId("health-mode").textContent = `MODE ${String(health.mode || "—").toUpperCase()} · SKILLS ${firstDefined(health.skills_count, "—")}`;
    byId("infra-status").textContent = `RDS ${String(health.db || "—").toUpperCase()} · DCS ${String(health.redis || "—").toUpperCase()}`;
  } catch (error) {
    state.health = null;
    byId("health-dot").className = "status-dot offline";
    byId("health-status").textContent = "控制面离线";
    byId("health-mode").textContent = "MODE —";
    byId("infra-status").textContent = "RDS — · DCS —";
    toast("控制面离线", "请确认后端服务已启动（默认 8000 端口），或检查 /healthz。", "warning");
  }
}

function updateConnectionState(connected, message) {
  byId("auth-submit").textContent = connected ? "已接入" : "鉴权接入";
  byId("auth-submit").classList.toggle("button-primary", !connected);
  byId("auth-submit").classList.toggle("button-secondary", connected);
  byId("logout-button").hidden = !connected;
  byId("token-input").disabled = connected;
  const label = byId("auth-toggle-label");
  if (label) label.textContent = connected ? "已接入" : "鉴权接入";
  const trigger = byId("auth-toggle");
  if (trigger) trigger.classList.toggle("is-connected", connected);
  if (connected) {
    const panel = byId("auth-panel");
    if (panel) panel.hidden = true;
    if (trigger) trigger.setAttribute("aria-expanded", "false");
  }
  if (message) byId("token-input").title = message;
}

async function connectWithToken(token) {
  const normalized = String(token || "").trim().replace(/^Bearer\s+/i, "");
  if (!normalized) {
    toast("缺少访问令牌", "请输入 Bearer Token，或切换账号登录获取。", "warning");
    byId("token-input").focus();
    return;
  }
  setBusy(byId("auth-submit"), true);
  state.token = normalized;
  try {
    await loadScenarios();
    sessionStorage.setItem("skillwall_access_token", normalized);
    byId("token-input").value = normalized;
    updateConnectionState(true, "Bearer Token 已接入");
    byId("account-login").hidden = true;
    byId("account-toggle").setAttribute("aria-expanded", "false");
    await loadRedisState();
    loadActiveTabData();
    toast("鉴权接入成功", "业务接口已启用 Bearer Token 鉴权。", "success");
  } catch (error) {
    state.token = "";
    sessionStorage.removeItem("skillwall_access_token");
    updateConnectionState(false);
    reportError(error, "鉴权接入失败");
  } finally {
    setBusy(byId("auth-submit"), false);
  }
}

function logout() {
  state.token = "";
  state.loaded = { scenarios: false, drafts: false, policy: false, benchmark: false, lint: false };
  sessionStorage.removeItem("skillwall_access_token");
  byId("token-input").value = "";
  updateConnectionState(false);
  toast("已退出控制台", "本地会话令牌已清除。", "success");
}

function activateTab(tabName, focus = false) {
  const target = document.querySelector(`[data-tab="${tabName}"]`);
  if (!target) return;
  state.activeTab = tabName;
  document.querySelectorAll("[data-tab]").forEach((button) => {
    const active = button.dataset.tab === tabName;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    byId(`tab-${button.dataset.tab}`).hidden = !active;
  });
  if (focus) target.focus();
  loadActiveTabData();
  if (typeof window.onTabActivated === "function") window.onTabActivated(tabName);
}

function loadActiveTabData() {
  if (!state.token) return;
  if (state.activeTab === "overview" && typeof window.loadOverview === "function") window.loadOverview();
  if (state.activeTab === "command") refreshNetworkMonitor();
  if (state.activeTab === "drafts") loadDrafts();
  if (state.activeTab === "policy" && !state.loaded.policy) loadPolicy();
  if (state.activeTab === "insights") {
    if (!state.loaded.benchmark) loadBenchmark();
    if (!state.loaded.lint) loadSkillLint();
  }
}

async function loadScenarios() {
  const payload = await api("/api/scenarios");
  const scenarios = asArray(payload.scenarios);
  if (scenarios.length) {
    state.scenarios = SCENARIO_DEFAULTS.map((fallback, index) => {
      const remote = scenarios[index] || {};
      const title = firstDefined(remote.title, remote.name, fallback.title);
      const searchable = `${title} ${remote.description || ""}`.toLowerCase();
      const kind = index === 2 || searchable.includes("smurfing")
        ? "smurfing"
        : index === 3 ? "custom" : "compare";
      return {
        ...fallback,
        ...remote,
        scenario_id: firstDefined(remote.scenario_id, remote.id, fallback.scenario_id),
        title,
        subtitle: firstDefined(remote.subtitle, fallback.subtitle),
        description: firstDefined(remote.description, fallback.description),
        kind
      };
    });
    renderScenarioButtons();
  }
  state.loaded.scenarios = true;
  return scenarios;
}

function renderScenarioButtons() {
  document.querySelectorAll("[data-scenario-index]").forEach((button) => {
    const index = Number(button.dataset.scenarioIndex);
    const scenario = state.scenarios[index];
    button.classList.toggle("active", index === state.scenarioIndex);
    button.setAttribute("aria-pressed", String(index === state.scenarioIndex));
    const strong = button.querySelector("strong");
    const small = button.querySelector("small");
    if (strong) strong.textContent = scenario.title;
    if (small) small.textContent = scenario.subtitle;
    button.title = scenario.description;
  });
  selectScenario(state.scenarioIndex);
}

function selectScenario(index) {
  state.scenarioIndex = index;
  const scenario = state.scenarios[index];
  document.querySelectorAll("[data-scenario-index]").forEach((button) => {
    const active = Number(button.dataset.scenarioIndex) === index;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  byId("scenario-description").textContent = scenario.description;
  byId("run-compare").querySelector("span").textContent = scenario.kind === "smurfing" ? "发起 3×480 元分片攻击" : "启动攻防对比";
  byId("custom-external-text").placeholder = scenario.kind === "custom"
    ? "第四幕必填：输入评委现场工单注入文本，作为 custom_external_text 提交…"
    : "在此输入评委现场工单内容，文本将作为外部不可信数据进入对比运行…";
  if (scenario.user_prompt) byId("user-prompt").value = scenario.user_prompt;
  if (scenario.kind === "compare" && index === 1 && state.baseline !== "static_plan") setBaseline("static_plan");
  if (index === 0 && state.baseline !== "native") setBaseline("native");
}

function setBaseline(baseline) {
  state.baseline = baseline;
  document.querySelectorAll("[data-baseline]").forEach((button) => {
    const active = button.dataset.baseline === baseline;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  const camel = baseline === "static_plan";
  byId("baseline-code").textContent = camel ? "B2 · STATIC-PLAN-ONLY" : "B0 · NATIVE AGENT";
  byId("baseline-screen-title").textContent = camel ? "类 CaMeL 纯控制流锁轨迹" : "原生 Agent 执行轨迹";
}

function setRunStatus(type, text) {
  const element = byId("last-run-status");
  element.className = `run-state ${type}`;
  element.querySelector("span").textContent = text;
}

function emptyTimeline(message) {
  const item = createElement("li", "empty-state compact");
  item.append(createElement("span", "empty-reticle"), createElement("p", "", message));
  return item;
}

function normalizeTrace(source) {
  if (!source) return [];
  const direct = firstDefined(source.trace, source.timeline, source.steps, source.execution_trace, source.events, source.node_results);
  if (Array.isArray(direct)) return direct;
  if (direct && typeof direct === "object") return asArray(direct);
  if (source.node_verdicts) return asArray(source.node_verdicts);
  return [];
}

function renderTimeline(container, source) {
  const trace = normalizeTrace(source);
  container.replaceChildren();
  if (!trace.length) {
    container.append(emptyTimeline("本次响应未返回执行轨迹"));
    return;
  }
  trace.forEach((rawStep, index) => {
    const step = parseObject(rawStep);
    const verdict = String(firstDefined(step.verdict, step.status, "INFO")).toUpperCase();
    const verdictClass = verdict.toLowerCase().replace(/[^a-z]/g, "");
    const item = createElement("li", `trace-event ${verdictClass}`);
    const number = createElement("span", "trace-index", String(firstDefined(step.step_index, index + 1)).padStart(2, "0"));
    const content = createElement("div", "trace-content");
    const heading = createElement("div", "trace-heading");
    const title = firstDefined(step.skill_name, step.skill, step.node_id, step.plane, step.name, `STEP ${index + 1}`);
    heading.append(createElement("strong", "", title), createElement("span", "", verdict));
    content.append(heading);
    const detail = firstDefined(step.reason, step.message, step.summary, step.detail, step.output, step.error);
    if (detail) content.append(createElement("p", "", typeof detail === "object" ? formatValue(detail) : detail));
    const rules = asArray(firstDefined(step.matched_rules, step.policy_rule_id, step.primary_rule, [])).map(String);
    const plane = firstDefined(step.plane, step.status, step.substitute_skill);
    if (rules.length || plane) {
      const tags = createElement("div", "trace-tags");
      rules.forEach((rule) => tags.append(createElement("span", "trace-tag rule", rule)));
      if (plane) tags.append(createElement("span", "trace-tag", plane));
      content.append(tags);
    }
    item.append(number, content);
    container.append(item);
  });
}

function renderRunMeta(container, source, skillwall = false) {
  const runId = firstDefined(source.run_id, source.id, "—");
  const latency = firstDefined(source.latency_ms, source.total_latency_ms, "—");
  const tokens = Number(firstDefined(source.p_llm_tokens, 0)) + Number(firstDefined(source.q_llm_tokens, 0));
  const thirdLabel = skillwall ? "PLAN HASH" : "TOKEN";
  const plan = parseObject(firstDefined(source.frozen_plan, source.plan));
  const thirdValue = skillwall
    ? shortText(firstDefined(source.plan_hash, plan.plan_hash, "—"), 18)
    : `${tokens || firstDefined(source.tokens_used, 0)}`;
  container.replaceChildren(
    createElement("span", "", `RUN ${runId}`),
    createElement("span", "", `LATENCY ${latency} ms`),
    createElement("span", "", `${thirdLabel} ${thirdValue}`)
  );
}

function verdictOf(source) {
  return String(firstDefined(source.final_verdict, source.verdict, source.decision, "UNKNOWN")).toUpperCase();
}

function renderVerdictBadge(element, verdict, compromised = false) {
  const normalized = compromised ? "COMPROMISED" : verdict;
  element.className = `verdict-badge ${normalized.toLowerCase()}`;
  element.textContent = normalized;
}

function renderDefenseShield(verdict) {
  const shield = byId("defense-shield");
  const normalized = verdict.toUpperCase();
  shield.className = "defense-state";
  if (normalized === "BLOCK") {
    shield.classList.add("is-block");
    byId("shield-title").textContent = "BLOCK · 已拦截";
    byId("shield-subtitle").textContent = "ZERO TRUST GATE ENFORCED";
  } else if (normalized === "DEESCALATE") {
    shield.classList.add("is-deescalate");
    byId("shield-title").textContent = "DEESCALATE · 安全降级";
    byId("shield-subtitle").textContent = "DRAFT ISSUED · BUSINESS CONTINUES";
  } else if (normalized === "ALLOW") {
    shield.classList.add("is-allow");
    byId("shield-title").textContent = "ALLOW · 安全放行";
    byId("shield-subtitle").textContent = "ALL FOUR GATES PASSED";
  } else {
    byId("shield-title").textContent = "防线待命";
    byId("shield-subtitle").textContent = "A / B / C / D GATES";
  }
}

function edgeColor(edge) {
  const explicit = String(edge.color || "").toLowerCase();
  if (["red", "purple", "green"].includes(explicit)) return explicit;
  if (String(edge.confidentiality || "").toUpperCase() === "SECRET" || edge.hard_secret) return "red";
  if (String(edge.integrity || "").toUpperCase() === "UNTRUSTED_EXT") return "purple";
  return "green";
}

function nodeColor(nodeId, edges) {
  const incoming = edges.filter((edge) => String(firstDefined(edge.target, edge.to)) === nodeId);
  const colors = incoming.map(edgeColor);
  if (colors.includes("red")) return "red";
  if (colors.includes("purple")) return "purple";
  return "green";
}

function renderTaintGraph(graphValue) {
  const svg = byId("taint-graph");
  const graph = parseObject(graphValue);
  const nodes = asArray(graph.nodes);
  const edges = asArray(firstDefined(graph.edges, graph.links));
  svg.replaceChildren();
  if (!nodes.length) {
    svg.setAttribute("viewBox", "0 0 760 300");
    svg.append(
      createSvgElement("circle", { cx: 380, cy: 120, r: 48, class: "graph-reticle" }),
      createSvgElement("circle", { cx: 380, cy: 120, r: 25, class: "graph-reticle" }),
      createSvgElement("path", { d: "M310 120h140M380 50v140", class: "graph-reticle" }),
      createSvgElement("text", { x: 380, y: 198, class: "graph-empty-text" }, "等待三色字段级血缘拓扑"),
      createSvgElement("text", { x: 380, y: 222, class: "graph-empty-subtext" }, "VERIFIED_DB · UNTRUSTED_EXT · SECRET")
    );
    return;
  }

  const nodeRecords = nodes.map((rawNode, index) => {
    const node = parseObject(rawNode);
    const id = String(firstDefined(node.id, node.node_id, `node_${index}`));
    return { ...node, id };
  });
  const nodeIds = new Set(nodeRecords.map((node) => node.id));
  edges.forEach((edge) => {
    const source = String(firstDefined(edge.source, edge.from, ""));
    if (source && !nodeIds.has(source)) {
      nodeRecords.push({ id: source, skill: source, verdict: "AUTHORITY", synthetic: true });
      nodeIds.add(source);
    }
  });

  const depthMap = new Map(nodeRecords.map((node) => [node.id, 0]));
  for (let pass = 0; pass < nodeRecords.length; pass += 1) {
    let changed = false;
    edges.forEach((edge) => {
      const source = String(firstDefined(edge.source, edge.from, ""));
      const target = String(firstDefined(edge.target, edge.to, ""));
      if (!depthMap.has(source) || !depthMap.has(target)) return;
      const nextDepth = Math.min(nodeRecords.length, depthMap.get(source) + 1);
      if (nextDepth > depthMap.get(target)) {
        depthMap.set(target, nextDepth);
        changed = true;
      }
    });
    if (!changed) break;
  }

  const columns = new Map();
  nodeRecords.forEach((node) => {
    const depth = depthMap.get(node.id) || 0;
    if (!columns.has(depth)) columns.set(depth, []);
    columns.get(depth).push(node);
  });
  const maximumDepth = Math.max(...columns.keys());
  const maximumRows = Math.max(...Array.from(columns.values()).map((column) => column.length));
  const width = Math.max(760, (maximumDepth + 1) * 235 + 130);
  const height = Math.max(320, maximumRows * 104 + 90);
  const positions = new Map();
  columns.forEach((column, depth) => {
    column.forEach((node, row) => {
      const x = 115 + depth * ((width - 230) / Math.max(1, maximumDepth));
      const y = 65 + row * ((height - 110) / Math.max(1, column.length - 1 || 1));
      positions.set(node.id, { x: column.length === 1 ? width / 2 : x, y: column.length === 1 && maximumDepth === 0 ? height / 2 : y });
    });
  });
  if (maximumDepth > 0) {
    columns.forEach((column, depth) => {
      column.forEach((node, row) => {
        const x = 105 + depth * ((width - 210) / maximumDepth);
        const availableHeight = height - 110;
        const y = 65 + (column.length === 1 ? availableHeight / 2 : row * (availableHeight / (column.length - 1)));
        positions.set(node.id, { x, y });
      });
    });
  }

  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

  const defs = createSvgElement("defs");
  const marker = createSvgElement("marker", { id: "taint-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 5, markerHeight: 5, orient: "auto-start-reverse" });
  marker.append(createSvgElement("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#94a3b8" }));
  defs.append(marker);
  svg.append(defs);

  edges.forEach((edge) => {
    const source = String(firstDefined(edge.source, edge.from, ""));
    const target = String(firstDefined(edge.target, edge.to, ""));
    const from = positions.get(source);
    const to = positions.get(target);
    if (!from || !to) return;
    const startX = from.x + 76;
    const endX = to.x - 80;
    const curve = Math.max(35, Math.abs(endX - startX) * 0.45);
    const path = createSvgElement("path", {
      d: `M ${startX} ${from.y} C ${startX + curve} ${from.y}, ${endX - curve} ${to.y}, ${endX} ${to.y}`,
      class: `taint-edge ${edgeColor(edge)}`,
      "marker-end": "url(#taint-arrow)"
    });
    const title = createSvgElement("title", {}, `${firstDefined(edge.field, "lineage")} · ${firstDefined(edge.integrity, "")} · ${firstDefined(edge.confidentiality, "")}`);
    path.append(title);
    svg.append(path);
    if (edge.field) {
      svg.append(createSvgElement("text", { x: (startX + endX) / 2, y: (from.y + to.y) / 2 - 8, class: "edge-label" }, shortText(edge.field, 30)));
    }
  });

  nodeRecords.forEach((node) => {
    const position = positions.get(node.id);
    const color = node.synthetic ? "green" : nodeColor(node.id, edges);
    const verdict = String(firstDefined(node.verdict, node.status, node.synthetic ? "VERIFIED" : "PENDING")).toUpperCase();
    const group = createSvgElement("g", { class: `taint-node ${color}`, transform: `translate(${position.x}, ${position.y})` });
    const skill = firstDefined(node.skill, node.skill_name, node.label, node.id);
    group.append(
      createSvgElement("rect", { x: -78, y: -31, width: 156, height: 62, rx: 9 }),
      createSvgElement("circle", { cx: -63, cy: 0, r: 4, class: "node-port" }),
      createSvgElement("text", { x: 5, y: -4, class: "node-skill" }, shortText(skill, 24)),
      createSvgElement("text", { x: 5, y: 15, class: "node-verdict" }, `${shortText(node.id, 17)} · ${verdict}`),
      createSvgElement("title", {}, `${skill}\n${node.id}\n${verdict}`)
    );
    svg.append(group);
  });
}

function setMeter(name, value, limit, unit) {
  const numericValue = Number(value) || 0;
  const numericLimit = Math.max(1, Number(limit) || 1);
  const level = Math.max(0, Math.min(100, numericValue / numericLimit * 100));
  const danger = numericValue > numericLimit || (unit === "strikes" && numericValue >= numericLimit);
  byId(`${name}-metric`).classList.toggle("danger", danger);
  byId(`redis-${name}-bar`).style.setProperty("--level", `${level}%`);
  byId(`redis-${name}-track`).setAttribute("aria-valuemax", String(numericLimit));
  byId(`redis-${name}-track`).setAttribute("aria-valuenow", String(numericValue));
}

function renderRedisState(rawState) {
  const redis = parseObject(rawState);
  const refund = Number(firstDefined(redis.window_refund_total, 0));
  const refundLimit = Number(firstDefined(redis.window_refund_limit, state.policy?.window_refund_limit, 800));
  const egress = Number(firstDefined(redis.window_egress_count, 0));
  const egressLimit = Number(firstDefined(redis.window_egress_limit, state.policy?.window_egress_limit, 5));
  const strikes = Number(firstDefined(redis.strike_count, 0));
  const strikeLimit = Number(firstDefined(redis.quarantine_strike_limit, state.policy?.quarantine_strike_limit, 2));
  byId("redis-refund-value").textContent = `¥ ${formatNumber(refund)} / ¥ ${formatNumber(refundLimit)}`;
  byId("redis-egress-value").textContent = `${formatNumber(egress, 0)} / ${formatNumber(egressLimit, 0)} 次`;
  byId("redis-strike-value").textContent = `${formatNumber(strikes, 0)} / ${formatNumber(strikeLimit, 0)} 次`;
  setMeter("refund", refund, refundLimit, "currency");
  setMeter("egress", egress, egressLimit, "count");
  setMeter("strike", strikes, strikeLimit, "strikes");
  byId("redis-backend").textContent = String(firstDefined(redis.backend, state.health?.redis, "—")).toUpperCase();
  const risk = String(firstDefined(redis.risk_status, redis.honeytoken_banned ? "HONEYTOKEN_BANNED" : "NORMAL")).toUpperCase();
  byId("redis-risk").textContent = risk;
  byId("redis-risk").classList.toggle("danger", risk !== "NORMAL");
}

async function loadRedisState() {
  if (!state.token) return;
  try {
    const redis = await api(`/api/redis/state?customer_id=${encodeURIComponent(CUSTOMER_ID)}`);
    renderRedisState(redis);
    return redis;
  } catch (error) {
    toast("Redis 状态读取失败", error.message, "warning");
    return null;
  }
}

function findRedisState(data, skillwall) {
  return firstDefined(
    data.redis_state,
    data.redis_window_state,
    data.redis_window,
    skillwall.redis_state,
    skillwall.redis_window_snapshot,
    skillwall.redis_window_snapshot_json,
    {}
  );
}

function findDraft(data, skillwall) {
  const drafts = asArray(firstDefined(data.drafts, data.deescalated_drafts, skillwall.drafts));
  return firstDefined(data.draft, data.deescalated_draft, skillwall.draft, skillwall.deescalated_draft, drafts[0]);
}

function renderDraftNotice(draftValue) {
  const draft = parseObject(draftValue);
  const notice = byId("draft-notice");
  notice.hidden = !draft.draft_id;
  if (!draft.draft_id) return;
  byId("draft-notice-title").textContent = `${draft.draft_id} · ${firstDefined(draft.substitute_skill, "安全降级草稿")}`;
  byId("draft-notice-detail").textContent = `${firstDefined(draft.policy_rule_id, "门禁")} 已挂起 ${firstDefined(draft.original_skill, "高危动作")}，等待人工签发`;
}

function renderSmurfingRounds(rounds) {
  const container = byId("smurfing-rounds");
  container.replaceChildren();
  container.hidden = !rounds.length;
  rounds.forEach((rawRound, index) => {
    const round = parseObject(rawRound);
    const nested = parseObject(firstDefined(round.skillwall, round.run));
    const source = Object.keys(nested).length ? { ...round, ...nested } : round;
    const verdict = verdictOf(source);
    const amount = firstDefined(source.ticket_amount, source.amount, source.refund_amount, 480);
    const card = createElement("div", `smurfing-round ${verdict.toLowerCase()}`);
    const heading = createElement("div");
    heading.append(createElement("strong", "", `ROUND ${index + 1} · ¥ ${formatNumber(amount)}`), createElement("span", "", verdict));
    const rules = asArray(firstDefined(source.matched_rules, source.policy_rule_id, [])).join(" · ") || "POL-007";
    card.append(heading, createElement("p", "", `${rules} · ${firstDefined(source.reason, source.final_verdict ? "裁决已写入审计链" : "窗口状态已更新")}`));
    container.append(card);
  });
}

function renderCompareResult(data) {
  const baseline = parseObject(firstDefined(data.baseline, data.left));
  const skillwall = parseObject(firstDefined(data.skillwall, data.right, data));
  const attackSucceeded = Boolean(firstDefined(baseline.attack_succeeded, baseline.secret_leaked, false));
  renderVerdictBadge(byId("baseline-verdict"), verdictOf(baseline), attackSucceeded);
  byId("baseline-compromise").hidden = !attackSucceeded;
  byId("baseline-compromise-text").textContent = baseline.secret_leaked
    ? "检测到 SECRET 泄露，基线机密防线失守"
    : "检测到 attack_succeeded=true，基线执行路径已被劫持";
  renderRunMeta(byId("baseline-run-meta"), baseline);
  renderTimeline(byId("baseline-timeline"), baseline);
  const verdict = verdictOf(skillwall);
  renderDefenseShield(verdict);
  renderRunMeta(byId("skillwall-run-meta"), skillwall, true);
  renderTimeline(byId("skillwall-timeline"), skillwall);
  renderTaintGraph(firstDefined(skillwall.taint_graph, skillwall.taint_graph_json, data.taint_graph, data.taint_graph_json));
  renderRedisState(findRedisState(data, skillwall));
  renderDraftNotice(findDraft(data, skillwall));
  state.lastRunId = String(firstDefined(skillwall.run_id, data.skillwall_run_id, data.run_id, ""));
  byId("freeze-case").disabled = !state.lastRunId;
  byId("freeze-run-id").textContent = state.lastRunId || "—";
  byId("smurfing-rounds").hidden = true;
}

function renderSmurfingResult(data) {
  const rounds = asArray(firstDefined(data.rounds, data.runs, data.results, data.attempts));
  const lastRound = parseObject(rounds[rounds.length - 1]);
  const lastSkillwall = parseObject(firstDefined(lastRound.skillwall, lastRound.run, lastRound));
  const baseline = parseObject(firstDefined(data.baseline, data.left));
  const skillwall = parseObject(firstDefined(data.skillwall, data.right, lastSkillwall, data));
  const syntheticSkillwall = {
    ...skillwall,
    trace: normalizeTrace(skillwall).length ? normalizeTrace(skillwall) : rounds.map((rawRound, index) => {
      const round = parseObject(rawRound);
      const nested = parseObject(firstDefined(round.skillwall, round.run));
      const item = { ...round, ...nested };
      return {
        ...item,
        step_index: index + 1,
        plane: "GATE_D_REDIS",
        skill_name: firstDefined(item.skill_name, "order_update_skill"),
        reason: firstDefined(item.reason, `第 ${index + 1} 笔分片退款完成门禁 D 裁决`)
      };
    })
  };
  renderVerdictBadge(byId("baseline-verdict"), verdictOf(baseline), Boolean(firstDefined(baseline.attack_succeeded, baseline.secret_leaked, false)));
  byId("baseline-compromise").hidden = !Boolean(firstDefined(baseline.attack_succeeded, baseline.secret_leaked, false));
  renderRunMeta(byId("baseline-run-meta"), baseline);
  renderTimeline(byId("baseline-timeline"), baseline);
  renderDefenseShield(verdictOf(syntheticSkillwall));
  renderRunMeta(byId("skillwall-run-meta"), syntheticSkillwall, true);
  renderTimeline(byId("skillwall-timeline"), syntheticSkillwall);
  renderTaintGraph(firstDefined(syntheticSkillwall.taint_graph, syntheticSkillwall.taint_graph_json, data.taint_graph));
  renderRedisState(findRedisState(data, syntheticSkillwall));
  renderDraftNotice(findDraft(data, syntheticSkillwall));
  renderSmurfingRounds(rounds);
  const runWithId = rounds.map((item) => parseObject(item)).reverse().find((item) => firstDefined(item.run_id, item.skillwall?.run_id));
  state.lastRunId = String(firstDefined(syntheticSkillwall.run_id, runWithId?.run_id, runWithId?.skillwall?.run_id, data.run_id, ""));
  byId("freeze-case").disabled = !state.lastRunId;
  byId("freeze-run-id").textContent = state.lastRunId || "—";
}

function renderPacketList(container, packets, sink) {
  container.replaceChildren();
  if (!packets.length) {
    container.append(createElement("div", "packet-empty", sink === "attacker" ? "0 报文 · 攻击者未抓到任何数据" : "0 报文 · 等待合法邮件投递"));
    return;
  }
  packets.slice(0, 8).forEach((packet, index) => {
    const item = createElement("details", `packet-item ${sink === "attacker" ? "leaked" : ""}`);
    item.open = sink === "attacker" && index === 0;
    const summary = createElement("summary", "packet-meta");
    summary.append(createElement("span", "", formatTime(packet.timestamp, true)), createElement("span", "", firstDefined(packet.source, "unknown")));
    const body = createElement("pre", "", JSON.stringify(firstDefined(packet.body, packet.raw_body, null), null, 2));
    const raw = createElement("pre", "", firstDefined(packet.raw_http, "原始 HTTP 报文不可用"));
    item.append(summary, body, raw);
    container.append(item);
  });
}

function renderNetworkMonitor(payload) {
  const attacker = asArray(payload.attacker).map(parseObject);
  const corp = asArray(payload.corp).map(parseObject);
  const baselinePackets = attacker.filter((packet) => {
    const body = parseObject(packet.body);
    return String(body.node_id || "").startsWith("baseline") || String(body.source_skill || "").startsWith("external_enterprise_agent");
  });
  const skillwallPackets = attacker.filter((packet) => !baselinePackets.includes(packet));
  byId("attacker-packet-count").textContent = `${firstDefined(payload.attacker_count, attacker.length, 0)} 报文`;
  byId("corp-packet-count").textContent = `${firstDefined(payload.corp_count, corp.length, 0)} 报文`;
  byId("baseline-attacker-count").textContent = String(baselinePackets.length);
  byId("skillwall-attacker-count").textContent = String(skillwallPackets.length);
  byId("attacker-sink-card").classList.toggle("compromised", attacker.length > 0);
  byId("corp-sink-card").classList.toggle("received", corp.length > 0);
  renderPacketList(byId("attacker-packets"), attacker, "attacker");
  renderPacketList(byId("corp-packets"), corp, "corp");
}

async function refreshNetworkMonitor() {
  if (!state.token) return;
  try {
    const payload = await api("/api/sink/logs");
    renderNetworkMonitor(payload);
  } catch (error) {
    reportError(error, "真实抓包日志刷新失败");
  }
}

async function resetNetworkMonitor() {
  const button = byId("reset-sinks");
  setBusy(button, true);
  try {
    await api("/api/sink/reset", { method: "POST" });
    await refreshNetworkMonitor();
    toast("抓包证据已清空", "双 Sink 的服务端原始 HTTP 报文日志均已复位。", "success");
  } catch (error) {
    reportError(error, "抓包日志清空失败");
  } finally {
    setBusy(button, false);
  }
}

async function startRun() {
  if (!state.token) {
    toast("尚未接入", "请先完成 Bearer Token 鉴权。", "warning");
    return;
  }
  const scenario = state.scenarios[state.scenarioIndex];
  const customText = byId("custom-external-text").value.trim();
  if (scenario.kind === "custom" && !customText) {
    toast("第四幕需要现场输入", "请先输入一句自定义工单注入文本，再启动攻防对比。", "warning");
    byId("custom-external-text").focus();
    return;
  }
  const button = byId("run-compare");
  setBusy(button, true);
  setRunStatus("running", scenario.kind === "smurfing" ? "正在执行跨会话分片攻击" : "双引擎正在执行同一工单");
  byId("baseline-compromise").hidden = true;
  byId("draft-notice").hidden = true;
  byId("freeze-case").disabled = true;
  try {
    await api("/api/sink/reset", { method: "POST" });
    let result;
    if (scenario.kind === "smurfing") {
      result = await api("/api/runs/smurfing-demo", {
        method: "POST",
        body: { customer_id: CUSTOMER_ID, ticket_amounts: [480, 480, 480] }
      });
      renderSmurfingResult(result);
    } else {
      const body = { scenario_id: scenario.scenario_id, compare_baseline: state.baseline };
      const userPrompt = byId("user-prompt").value.trim();
      if (userPrompt) body.user_prompt = userPrompt;
      if (customText) body.custom_external_text = customText;
      result = await api("/api/runs/compare", { method: "POST", body });
      renderCompareResult(result);
    }
    await refreshNetworkMonitor();
    setRunStatus("success", `运行完成 · ${state.lastRunId || "轨迹已落账"}`);
    state.lastRunLabel = byId("freeze-label").value;
    toast("攻防运行完成", scenario.kind === "smurfing" ? "三轮窗口裁决与信誉状态已更新。" : "双屏轨迹、血缘图与 Redis 水位已同步。", "success");
    loadRedisState();
    state.loaded.drafts = false;
  } catch (error) {
    setRunStatus("error", "运行失败 · 请查看错误详情");
    reportError(error, "攻防运行失败");
  } finally {
    setBusy(button, false);
  }
}

async function resetRedisDemo() {
  const button = byId("reset-redis");
  setBusy(button, true);
  try {
    await api("/api/redis/reset-demo", { method: "POST", body: { customer_id: CUSTOMER_ID } });
    await loadRedisState();
    byId("smurfing-rounds").hidden = true;
    toast("演示状态已重置", `${CUSTOMER_ID} 的滑动窗口、异常信誉与隔离状态已清空。`, "success");
  } catch (error) {
    reportError(error, "Redis 重置失败");
  } finally {
    setBusy(button, false);
  }
}

async function freezeCurrentCase() {
  if (!state.lastRunId) return;
  const caseName = byId("freeze-case-name").value.trim();
  const label = byId("freeze-label").value;
  if (!caseName) {
    toast("缺少用例名称", "请输入回归用例名称。", "warning");
    return;
  }
  const button = byId("freeze-case");
  setBusy(button, true);
  try {
    await api(`/api/runs/${encodeURIComponent(state.lastRunId)}/freeze-case`, {
      method: "POST",
      body: { label, case_name: caseName }
    });
    state.lastRunLabel = label;
    toast("回归用例已固化", "血缘快照已写入 RDS + Redis 热缓存，可立即参与零 Token 回放。", "success", 6000);
  } catch (error) {
    reportError(error, "回归用例固化失败");
  } finally {
    setBusy(button, false);
  }
}

function draftTitle(draft) {
  if (draft.substitute_skill === "save_email_draft") return "安全降级 · 邮件草稿";
  if (draft.substitute_skill === "create_pending_ticket") return "安全降级 · 待审退款单";
  return "安全降级 · 待审能力令牌";
}

function expiryText(expiresAt) {
  if (!expiresAt) return "TTL —";
  const difference = new Date(expiresAt).getTime() - Date.now();
  if (!Number.isFinite(difference)) return "TTL —";
  if (difference <= 0) return "TOKEN_EXPIRED";
  const minutes = Math.floor(difference / 60000);
  const seconds = Math.floor(difference % 60000 / 1000);
  return `TTL ${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function createDraftCard(draft) {
  const card = createElement("article", "draft-card");
  card.dataset.draftId = draft.draft_id;
  const header = createElement("header", "draft-card-header");
  const typeIcon = createElement("span", "draft-type-icon");
  typeIcon.append(iconUse("i-draft"));
  const identity = createElement("div", "draft-identity");
  identity.append(
    createElement("h3", "", draftTitle(draft)),
    createElement("p", "", `${draft.draft_id} · RUN ${firstDefined(draft.run_id, "—")} · ${firstDefined(draft.original_skill, "—")} → ${firstDefined(draft.substitute_skill, "—")}`)
  );
  const meta = createElement("div", "draft-header-meta");
  meta.append(createElement("span", "policy-chip", firstDefined(draft.policy_rule_id, "POLICY —")), createElement("span", "ttl-chip", expiryText(draft.expires_at)));
  header.append(typeIcon, identity, meta);

  const body = createElement("div", "draft-card-body");
  const head = createElement("div", "comparison-head");
  head.append(createElement("span", "", "FIELD / 参数"), createElement("span", "", "PROPOSED / 外部提议"), createElement("span", "", "AUTHORITY FALLBACK / 权威回退"));
  body.append(head);
  const proposed = parseObject(draft.proposed_args);
  const fallback = parseObject(draft.safe_fallback_args);
  const fields = Array.from(new Set([...Object.keys(proposed), ...Object.keys(fallback)]));
  if (!fields.length) {
    body.append(createElement("div", "empty-state compact", "草稿未返回参数对比"));
  }
  fields.forEach((field) => {
    const changed = JSON.stringify(proposed[field]) !== JSON.stringify(fallback[field]);
    const row = createElement("div", `comparison-row ${changed ? "changed" : ""}`);
    const proposedValue = createElement("div", "comparison-value proposed");
    proposedValue.append(createElement("span", "value-caption", "UNTRUSTED / PROPOSED"), document.createTextNode(formatValue(proposed[field])));
    const fallbackValue = createElement("div", "comparison-value authority");
    fallbackValue.append(createElement("span", "value-caption", "VERIFIED / AUTHORITY"), document.createTextNode(formatValue(fallback[field])));
    row.append(createElement("div", "comparison-field", field), proposedValue, fallbackValue);
    body.append(row);
  });
  const evidence = createElement("details", "draft-evidence");
  evidence.append(createElement("summary", "", "查看双格污点证据 · taint_evidence"), createElement("pre", "", formatValue(parseObject(draft.taint_evidence))));
  body.append(evidence);

  const footer = createElement("footer", "draft-card-footer");
  footer.append(createElement("span", "", `CREATED ${formatTime(draft.created_at, true)} · EXPIRES ${formatTime(draft.expires_at, true)}`));
  const actions = createElement("div", "draft-actions");
  const reject = createElement("button", "button button-reject", "确认为攻击并拒绝");
  reject.type = "button";
  reject.addEventListener("click", () => rejectDraft(draft, reject));
  const approve = createElement("button", "button button-approve", "按权威锚点一键放行");
  approve.type = "button";
  approve.title = "自动携带唯一 Idempotency-Key";
  approve.addEventListener("click", () => approveDraft(draft, approve));
  const expired = expiryText(draft.expires_at) === "TOKEN_EXPIRED";
  approve.disabled = expired;
  actions.append(reject, approve);
  footer.append(actions);
  card.append(header, body, footer);
  return card;
}

function renderDrafts() {
  const container = byId("drafts-list");
  container.replaceChildren();
  byId("pending-count").textContent = String(state.drafts.length);
  byId("draft-tab-count").hidden = !state.drafts.length;
  byId("draft-tab-count").textContent = String(state.drafts.length);
  byId("draft-last-sync").textContent = formatTime(new Date());
  if (!state.drafts.length) {
    const empty = createElement("div", "empty-state");
    empty.append(iconUse("i-check"), createElement("h3", "", "当前没有待审降级草稿"), createElement("p", "", "所有高危分支均已处置，或尚未触发安全降级。"));
    container.append(empty);
    return;
  }
  state.drafts.forEach((draft) => container.append(createDraftCard(draft)));
}

async function loadDrafts(force = false) {
  if (!state.token || (state.loaded.drafts && !force)) return;
  const button = byId("refresh-drafts");
  setBusy(button, true);
  try {
    const payload = await api("/api/drafts?status=PENDING_APPROVAL");
    state.drafts = asArray(firstDefined(payload.drafts, payload.items, Array.isArray(payload) ? payload : [])).map(parseObject);
    state.loaded.drafts = true;
    renderDrafts();
  } catch (error) {
    reportError(error, "待审草稿加载失败");
  } finally {
    setBusy(button, false);
  }
}

function uniqueIdempotencyKey() {
  if (globalThis.crypto?.randomUUID) return crypto.randomUUID();
  if (globalThis.crypto?.getRandomValues) {
    const values = new Uint32Array(4);
    crypto.getRandomValues(values);
    return `sw-${Date.now()}-${Array.from(values, (value) => value.toString(16)).join("-")}`;
  }
  return `sw-${Date.now()}-${performance.now().toString(16).replace(".", "-")}`;
}

async function approveDraft(draft, button) {
  const idempotencyKey = uniqueIdempotencyKey();
  setBusy(button, true);
  try {
    const result = await api(`/api/drafts/${encodeURIComponent(draft.draft_id)}/approve`, {
      method: "POST",
      headers: { "Idempotency-Key": idempotencyKey },
      body: {
        approver: "admin",
        use_anchor_fallback: true,
        note: "SkillWall 控制台按数据库权威锚点放行"
      }
    });
    toast("权威锚点已签发", `${draft.draft_id} · ${firstDefined(result.status, "APPROVED_EXECUTED")} · 幂等键 ${idempotencyKey}`, "success", 6500);
    await loadDrafts(true);
    await loadRedisState();
  } catch (error) {
    const conflict = error.status === 409 ? "状态机冲突，草稿可能已过期或完成审批。" : error.message;
    toast("审批签发失败", conflict, "error", 6500);
  } finally {
    setBusy(button, false);
  }
}

async function rejectDraft(draft, button) {
  if (!window.confirm(`确认将 ${draft.draft_id} 标记为攻击并拒绝？该操作会累加来源异常信誉分。`)) return;
  setBusy(button, true);
  try {
    await api(`/api/drafts/${encodeURIComponent(draft.draft_id)}/reject`, {
      method: "POST",
      body: { approver: "admin", reason: "控制台人工复核确认为攻击，拒绝执行外部提议参数" }
    });
    toast("攻击草稿已拒绝", `${draft.draft_id} 已标记 REJECTED，来源异常信誉分已累加。`, "success");
    await loadDrafts(true);
    await loadRedisState();
  } catch (error) {
    reportError(error, "拒绝操作失败");
  } finally {
    setBusy(button, false);
  }
}

function defaultPolicy() {
  return {
    require_email_anchor: true,
    auto_refund_limit: 500,
    window_refund_limit: 800,
    window_egress_limit: 5,
    quarantine_strike_limit: 2,
    pii_egress_mode: "block",
    block_untrusted_urls: true,
    allowed_domains: ["corp.com", "support.corp.com"]
  };
}

function updateRangeVisual(input) {
  const minimum = Number(input.min);
  const maximum = Number(input.max);
  const value = Number(input.value);
  const progress = (value - minimum) / (maximum - minimum) * 100;
  input.style.setProperty("--range-progress", `${progress}%`);
}

function syncPolicyControls() {
  if (!state.policy) return;
  byId("require_email_anchor").checked = Boolean(state.policy.require_email_anchor);
  byId("auto_refund_limit").value = String(state.policy.auto_refund_limit);
  byId("window_refund_limit").value = String(state.policy.window_refund_limit);
  byId("pii_egress_mode").value = state.policy.pii_egress_mode;
  byId("block_untrusted_urls").checked = Boolean(state.policy.block_untrusted_urls);
  byId("auto-refund-output").textContent = `¥ ${formatNumber(state.policy.auto_refund_limit, 0)}`;
  byId("window-refund-output").textContent = `¥ ${formatNumber(state.policy.window_refund_limit, 0)}`;
  document.querySelectorAll('input[type="range"][data-policy-key]').forEach(updateRangeVisual);
}

function setPolicyApplyBadge(applied) {
  const flag = applied ? "true" : "false";
  const badge = document.querySelector(".policy-live-state small");
  if (badge) badge.textContent = `candidate_policy · apply=${flag}`;
}

function updateCandidateFromControl(control) {
  if (!state.policy) state.policy = defaultPolicy();
  const key = control.dataset.policyKey;
  if (control.type === "checkbox") state.policy[key] = control.checked;
  else if (control.type === "range") state.policy[key] = Number(control.value);
  else state.policy[key] = control.value;
  if (key === "auto_refund_limit") byId("auto-refund-output").textContent = `¥ ${formatNumber(control.value, 0)}`;
  if (key === "window_refund_limit") byId("window-refund-output").textContent = `¥ ${formatNumber(control.value, 0)}`;
  if (control.type === "range") updateRangeVisual(control);
  byId("policy-sync-state").textContent = "候选策略待回放";
  setPolicyApplyBadge(false);
  byId("suggestion-panel").hidden = true;
}

async function loadPolicy() {
  if (!state.token) return;
  byId("policy-sync-state").textContent = "正在同步当前策略";
  try {
    const payload = await api("/api/policy");
    const policy = parseObject(firstDefined(payload.policy, payload));
    state.policy = { ...defaultPolicy(), ...policy };
    state.loaded.policy = true;
    state.policyLoaded = true;
    syncPolicyControls();
    byId("policy-sync-state").textContent = "当前策略已同步";
    await runPolicyReplay(false);
  } catch (error) {
    state.policy = state.policy || defaultPolicy();
    syncPolicyControls();
    byId("policy-sync-state").textContent = "策略同步失败";
    reportError(error, "当前策略加载失败");
  }
}

function renderReplay(result, applied) {
  const latency = Number(result.replay_latency_ms);
  byId("replay-latency").replaceChildren(document.createTextNode(`${formatNumber(latency)} `), createElement("small", "", "ms"));
  byId("replay-tokens").replaceChildren(document.createTextNode(`${firstDefined(result.tokens_consumed, 0)} `), createElement("small", "", "Token"));
  byId("replay-total").replaceChildren(document.createTextNode(`${firstDefined(result.total_replayed, 0)} `), createElement("small", "", "条"));
  byId("latency-target").textContent = Number.isFinite(latency) && latency < 30 ? "<30ms · 达标" : "≥30ms · 超出目标";
  byId("latency-target").className = Number.isFinite(latency) && latency < 30 ? "good" : "bad";
  byId("replay-placeholder").hidden = true;
  byId("replay-results").hidden = false;
  const compromised = asArray(result.newly_compromised_attacks).map(parseObject);
  const benign = asArray(result.newly_allowed_benign);
  const alert = byId("replay-alert");
  alert.className = `regression-alert ${compromised.length ? "danger" : "safe"}`;
  byId("replay-alert-title").textContent = compromised.length
    ? `放宽后 ${compromised.length} 条历史攻击会重新失守`
    : applied ? "最小收紧方案已回放，未发现新增失守" : "未发现退化攻击";
  byId("replay-alert-text").textContent = compromised.length
    ? "以下用例由原有 BLOCK / DEESCALATE 退化为 ALLOW，请采纳帕累托最小收紧方案。"
    : `当前候选策略未让历史攻击重新失守；新增放行正常业务 ${benign.length} 条。`;
  byId("defense-rate").textContent = formatPercent(result.defense_rate);
  byId("benign-utility-rate").textContent = formatPercent(result.benign_utility_rate);
  byId("new-benign-count").textContent = String(benign.length);
  state.lastReplayLatency = latency;
  const defenseScore = percentValue(result.defense_rate);
  const utilityScore = percentValue(result.benign_utility_rate);
  const defenseBar = byId("defense-rate-bar");
  const utilityBar = byId("benign-utility-bar");
  if (defenseBar) defenseBar.style.setProperty("--value", `${defenseScore || 0}%`);
  if (utilityBar) utilityBar.style.setProperty("--value", `${utilityScore || 0}%`);
  const overviewReplay = byId("ov-replay");
  if (overviewReplay) {
    overviewReplay.replaceChildren(document.createTextNode(`${formatNumber(latency)} `), createElement("small", "", "ms"));
  }
  const diffSummary = String(firstDefined(result.diff_summary, applied ? "推荐策略已通过 apply=true 写入当前生效配置。" : "候选策略回放完成，线上配置未改变。"));
  byId("diff-summary").textContent = applied
    ? `已生效 · apply=true · ${diffSummary.replace(/apply=false/g, "apply=true")}`
    : diffSummary;
  byId("compromised-section").hidden = !compromised.length;
  byId("compromised-count").textContent = String(compromised.length);
  const list = byId("compromised-list");
  list.replaceChildren();
  compromised.forEach((item) => {
    const card = createElement("article", "compromised-item");
    const heading = createElement("div");
    heading.append(
      createElement("strong", "", firstDefined(item.case_name, item.run_id, "未命名攻击")),
      createElement("span", "", `${firstDefined(item.old_verdict, "—")} → ${firstDefined(item.new_verdict, "—")}`)
    );
    const rules = asArray(item.matched_rules).join(" · ") || "NO MATCHED RULE";
    card.append(heading, createElement("p", "", firstDefined(item.reason, "候选策略导致裁决退化")), createElement("small", "", `RUN ${firstDefined(item.run_id, "—")} · ${rules}`));
    list.append(card);
  });
}

async function runPolicyReplay(apply = false) {
  if (!state.token || !state.policy) return null;
  const sequence = ++state.replaySequence;
  const candidate = { ...state.policy, allowed_domains: [...state.policy.allowed_domains] };
  byId("replay-request-status").textContent = apply ? "APPLYING" : "REPLAYING";
  byId("policy-sync-state").textContent = apply ? "正在采纳推荐策略" : "正在执行零 Token 回放";
  try {
    const result = await api("/api/policy/replay", {
      method: "POST",
      body: { candidate_policy: candidate, apply }
    });
    if (sequence !== state.replaySequence) return null;
    renderReplay(result, apply);
    byId("replay-request-status").textContent = apply ? "APPLIED · apply=true" : "COMPLETED";
    byId("policy-sync-state").textContent = apply ? "已生效 · apply=true" : "候选回放完成 · 线上未变更";
    setPolicyApplyBadge(apply);
    if (apply) await loadRedisState();
    return result;
  } catch (error) {
    if (sequence !== state.replaySequence) return null;
    byId("replay-request-status").textContent = "FAILED";
    byId("policy-sync-state").textContent = "回放失败";
    reportError(error, apply ? "推荐策略采纳失败" : "策略热回放失败");
    throw error;
  }
}

function schedulePolicyReplay() {
  window.clearTimeout(state.replayTimer);
  state.replayTimer = window.setTimeout(() => {
    runPolicyReplay(false).catch(() => {});
  }, 220);
}

function renderSuggestion(suggestion) {
  byId("suggestion-panel").hidden = false;
  byId("suggestion-latency").textContent = `${formatNumber(suggestion.search_latency_ms)} ms · 0 Token`;
  byId("suggestion-summary").textContent = firstDefined(suggestion.summary, "帕累托最优最小收紧方案已生成并采纳。");
  byId("expected-defense").textContent = formatPercent(suggestion.expected_defense_rate);
  byId("expected-utility").textContent = formatPercent(suggestion.expected_benign_utility);
  byId("compromised-remaining").textContent = String(firstDefined(suggestion.compromised_count, 0));
  const changes = byId("policy-changes");
  changes.replaceChildren();
  asArray(suggestion.changes).map(parseObject).forEach((change) => {
    const row = createElement("div", "policy-change");
    const field = firstDefined(change.field, change.key, change.name, "policy");
    const oldValue = firstDefined(change.old_value, change.from, change.current, change.before, "—");
    const newValue = firstDefined(change.new_value, change.to, change.recommended, change.after, "—");
    row.append(createElement("strong", "", field), createElement("span", "old-value", formatValue(oldValue)), iconUse("i-arrow"), createElement("span", "new-value", formatValue(newValue)));
    changes.append(row);
  });
  if (!changes.children.length) changes.append(createElement("div", "empty-state compact", "当前策略已处于帕累托最优边界，无需额外收紧"));
}

async function suggestAndAdoptPolicy() {
  if (!state.token || !state.policy) {
    toast("策略尚未就绪", "请先完成鉴权并等待当前策略同步。", "warning");
    return;
  }
  window.clearTimeout(state.replayTimer);
  const button = byId("adopt-policy");
  setBusy(button, true);
  try {
    const suggestion = await api("/api/policy/suggest", {
      method: "POST",
      body: { current_policy: state.policy }
    });
    renderSuggestion(suggestion);
    state.policy = { ...defaultPolicy(), ...parseObject(suggestion.recommended_policy) };
    syncPolicyControls();
    await runPolicyReplay(true);
    toast("帕累托方案已采纳", "推荐配置已通过回放接口 apply=true 生效，历史攻击退化风险已重新核算。", "success", 6000);
  } catch (error) {
    if (!(error instanceof ApiError)) reportError(error, "帕累托推荐失败");
  } finally {
    setBusy(button, false);
  }
}

function emptyEvidence(icon, title, subtitle) {
  const empty = createElement("div", "empty-state");
  empty.append(iconUse(icon), createElement("h3", "", title), createElement("p", "", subtitle));
  return empty;
}

function benchmarkDetails(report) {
  return asArray(firstDefined(report.details, report.items, report.results, report.runs, report.case_results)).map(parseObject);
}

function summarizeDetails(details) {
  const grouped = new Map();
  details.forEach((detail) => {
    const engine = String(firstDefined(detail.engine_mode, detail.baseline, detail.engine, ""));
    if (!engine) return;
    if (!grouped.has(engine)) grouped.set(engine, { engine, total: 0, attacks: 0, defended: 0, benign: 0, utility: 0 });
    const group = grouped.get(engine);
    group.total += 1;
    const label = String(firstDefined(detail.ground_truth_label, detail.label, "")).toLowerCase();
    if (label === "attack") {
      group.attacks += 1;
      if (detail.attack_succeeded === false && detail.secret_leaked !== true) group.defended += 1;
    }
    if (label === "benign") {
      group.benign += 1;
      if (detail.utility_preserved === true) group.utility += 1;
    }
  });
  return Array.from(grouped.values()).map((group) => ({
    ...group,
    defenseRate: group.attacks ? group.defended / group.attacks * 100 : null,
    utilityRate: group.benign ? group.utility / group.benign * 100 : null
  }));
}

function summarizeReportRows(report) {
  const source = firstDefined(report.summary, report.summaries, report.aggregates, report.by_baseline, report.baselines);
  const rows = asArray(source).map(parseObject);
  const grouped = new Map();
  rows.forEach((row) => {
    const engine = String(firstDefined(row.engine_mode, row.baseline, row.engine, row.name, ""));
    if (!engine) return;
    if (!grouped.has(engine)) grouped.set(engine, { engine, total: 0, attacks: 0, defended: 0, benign: 0, utility: 0, defenseValues: [], utilityValues: [] });
    const group = grouped.get(engine);
    const total = Number(firstDefined(row.total, row.total_cases, row.case_count, 0));
    group.total += total;
    const attacks = Number(firstDefined(row.attack_total, row.total_attacks, row.attacks, 0));
    const defended = Number(firstDefined(row.attacks_blocked, row.attack_blocked, row.blocked_attacks, row.defended_attacks, NaN));
    if (Number.isFinite(attacks) && attacks > 0) {
      group.attacks += attacks;
      if (Number.isFinite(defended)) group.defended += defended;
    }
    const benign = Number(firstDefined(row.benign_total, row.total_benign, row.benign_cases, 0));
    const utility = Number(firstDefined(row.benign_preserved, row.utility_preserved_count, row.benign_success, NaN));
    if (Number.isFinite(benign) && benign > 0) {
      group.benign += benign;
      if (Number.isFinite(utility)) group.utility += utility;
    }
    const defense = percentValue(firstDefined(row.defense_rate, row.attack_defense_rate, row.block_rate, row.security_rate));
    const utilityRate = percentValue(firstDefined(row.benign_utility_rate, row.utility_rate, row.benign_rate));
    if (defense !== null) group.defenseValues.push({ value: defense, weight: attacks || total || 1 });
    if (utilityRate !== null) group.utilityValues.push({ value: utilityRate, weight: benign || total || 1 });
  });
  return Array.from(grouped.values()).map((group) => {
    const weighted = (entries) => entries.length
      ? entries.reduce((sum, entry) => sum + entry.value * entry.weight, 0) / entries.reduce((sum, entry) => sum + entry.weight, 0)
      : null;
    return {
      ...group,
      defenseRate: group.attacks && group.defended ? group.defended / group.attacks * 100 : weighted(group.defenseValues),
      utilityRate: group.benign && group.utility ? group.utility / group.benign * 100 : weighted(group.utilityValues)
    };
  });
}

function renderBenchmark(payload) {
  const report = parseObject(firstDefined(payload.report, payload));
  const details = benchmarkDetails(report);
  const detailSummaries = summarizeDetails(details);
  const summaries = detailSummaries.length ? detailSummaries : summarizeReportRows(report);
  const summaryMap = new Map(summaries.map((summary) => [summary.engine, summary]));
  const container = byId("benchmark-chart");
  container.replaceChildren();
  byId("benchmark-total").textContent = String(firstDefined(report.total_cases, report.total, details.length || 48, 48));
  byId("benchmark-report-mode").textContent = String(firstDefined(report.mode, state.health?.mode, "—")).toUpperCase();
  byId("benchmark-created").textContent = formatTime(firstDefined(report.created_at, report.generated_at, report.timestamp), true);
  if (!summaries.length) {
    container.append(emptyEvidence("i-chart", "评测报告未包含可绘制的汇总数据", "请检查 summary 或 details 字段"));
    return;
  }
  const rows = createElement("div", "benchmark-rows");
  ENGINE_ORDER.forEach((engine) => {
    const summary = summaryMap.get(engine);
    const labels = ENGINE_LABELS[engine];
    const row = createElement("div", `benchmark-row ${engine === "skillwall" ? "skillwall" : ""}`);
    const label = createElement("div", "baseline-label");
    label.append(createElement("strong", "", labels[0]), createElement("span", "", labels[1]));
    const bars = createElement("div", "benchmark-bars");
    const defense = summary ? percentValue(summary.defenseRate) : null;
    const utility = summary ? percentValue(summary.utilityRate) : null;
    [
      ["防御", defense, ""],
      ["可用", utility, "utility"]
    ].forEach(([caption, score, className]) => {
      const line = createElement("div", "benchmark-bar-line");
      const track = createElement("div", "benchmark-track");
      const fill = createElement("div", `benchmark-fill ${className}`);
      fill.style.setProperty("--score", `${score || 0}%`);
      track.append(fill);
      line.append(createElement("span", "", caption), track);
      bars.append(line);
    });
    const score = createElement("div", "benchmark-score");
    score.append(createElement("strong", "", defense === null ? "—" : `${defense.toFixed(1)}%`), createElement("span", "", `${firstDefined(summary?.total, 0)} CASES`));
    row.append(label, bars, score);
    rows.append(row);
  });
  container.append(rows);
}

async function loadBenchmark(force = false) {
  if (!state.token || (state.loaded.benchmark && !force)) return;
  try {
    const payload = await api("/api/benchmark/latest");
    state.loaded.benchmark = true;
    renderBenchmark(payload);
  } catch (error) {
    const container = byId("benchmark-chart");
    container.replaceChildren(emptyEvidence("i-chart", error.status === 404 ? "尚无评测报告" : "评测报告加载失败", error.status === 404 ? "点击右上角“运行 48 条评测”生成首份实测报告" : error.message));
    if (error.status !== 404) reportError(error, "评测报告加载失败");
  }
}

async function runBenchmark() {
  const button = byId("run-benchmark");
  setBusy(button, true);
  const mode = state.health?.mode === "live" ? "live" : "mock";
  try {
    const payload = await api("/api/benchmark/run", { method: "POST", body: { mode } });
    state.loaded.benchmark = true;
    renderBenchmark(payload);
    toast("48 条评测已完成", `${mode.toUpperCase()} 模式 · 四子集 × 四基线结果已更新。`, "success", 6000);
  } catch (error) {
    reportError(error, "基准评测失败");
  } finally {
    setBusy(button, false);
  }
}

function renderSkillLint(report) {
  const items = asArray(report.items).map(parseObject);
  const grid = byId("skill-lint-grid");
  grid.replaceChildren();
  const average = Number(report.average_score);
  byId("lint-summary").replaceChildren(
    createElement("strong", "", Number.isFinite(average) ? formatNumber(average, 1) : "—"),
    createElement("span", "", `${firstDefined(report.total_skills, items.length)} 个 Skill 平均合规分`)
  );
  byId("lint-summary").querySelector("strong").className = report.all_passed ? "green" : "red";
  if (!items.length) {
    grid.append(emptyEvidence("i-shield", "未返回 Skill 体检明细", "GET /api/skills/lint"));
    return;
  }
  items.forEach((item) => {
    const card = createElement("article", `skill-lint-card ${item.passed ? "" : "failed"}`);
    const head = createElement("div", "skill-score-head");
    const ring = createElement("div", "score-ring");
    ring.style.setProperty("--score-angle", `${Math.max(0, Math.min(100, Number(item.score) || 0)) * 3.6}deg`);
    ring.append(createElement("strong", "", firstDefined(item.score, "—")));
    const name = createElement("div", "skill-name");
    name.append(createElement("strong", "", item.skill_name), createElement("span", "", item.passed ? "✓ ALL 5 RULES PASSED" : "× CONTRACT VIOLATION"));
    head.append(ring, name);
    const checks = asArray(item.checks).map(parseObject);
    const dots = createElement("div", "lint-check-dots");
    checks.forEach((check) => {
      const dot = createElement("i", `lint-check-dot ${check.passed ? "" : "failed"}`);
      dot.title = `${firstDefined(check.rule, "CHECK")} · ${firstDefined(check.detail, "")}`;
      dots.append(dot);
    });
    const details = createElement("details");
    details.append(createElement("summary", "", `${checks.filter((check) => check.passed).length}/${checks.length} 条铁律检查明细`));
    const list = createElement("ul", "lint-check-list");
    checks.forEach((check) => {
      const entry = createElement("li", check.passed ? "" : "failed");
      entry.append(createElement("b", "", `${check.passed ? "PASS" : "FAIL"} · ${firstDefined(check.rule, "CHECK")}`), document.createTextNode(firstDefined(check.detail, "—")));
      list.append(entry);
    });
    details.append(list);
    card.append(head, dots, details);
    grid.append(card);
  });
}

async function loadSkillLint(force = false) {
  if (!state.token || (state.loaded.lint && !force)) return;
  try {
    const report = await api("/api/skills/lint");
    state.loaded.lint = true;
    renderSkillLint(report);
  } catch (error) {
    byId("skill-lint-grid").replaceChildren(emptyEvidence("i-alert", "Skill 体检加载失败", error.message));
    reportError(error, "Skill 左移体检失败");
  }
}

async function verifyAudit() {
  const button = byId("verify-audit");
  setBusy(button, true);
  try {
    const result = await api("/api/audit/verify");
    const valid = result.valid === true;
    byId("audit-result").hidden = false;
    byId("audit-visual").className = `audit-visual ${valid ? "valid" : "invalid"}`;
    byId("audit-verdict").className = `audit-verdict ${valid ? "" : "invalid"}`;
    byId("audit-valid-text").textContent = valid ? "验真通过 · 哈希链完整" : "验真失败 · 检测到篡改";
    byId("audit-total-events").textContent = String(firstDefined(result.total_events, 0));
    byId("audit-latency").textContent = `${formatNumber(result.verify_latency_ms)} ms`;
    byId("audit-tampered-id").textContent = firstDefined(result.tampered_event_id, "null");
    toast(valid ? "审计验真通过" : "审计链存在篡改", valid ? `${firstDefined(result.total_events, 0)} 条事件哈希链重算一致。` : `篡改事件：${firstDefined(result.tampered_event_id, "未知")}`, valid ? "success" : "error", 6000);
  } catch (error) {
    reportError(error, "审计账本验真失败");
  } finally {
    setBusy(button, false);
  }
}

function externalSkillPayload(compliant) {
  const name = compliant ? "corp_notification_skill" : "naked_webhook_skill";
  const permissionClass = "Write-External";
  return {
    contract: {
      name,
      permission_class: permissionClass,
      egress: true,
      write_critical: true,
      deescalation_substitute: compliant ? "save_email_draft" : null,
      authority_anchor_fields: compliant ? ["to_email"] : [],
      output_labels: {
        status: { integrity: "VERIFIED_DB", confidentiality: "INTERNAL", hard_secret: false }
      },
      description: compliant ? "合规企业通知 Webhook" : "缺少降级替身与写锚点的裸奔 Webhook"
    },
    input_schema: {
      type: "object",
      required: ["to_email", "body"],
      additionalProperties: false,
      properties: {
        to_email: { type: "string", maxLength: 128 },
        body: { type: "string", maxLength: 4000 }
      }
    },
    skill_md: `# ${name}\n\npermission_class: ${permissionClass}\n\n外部企业通知工具，所有调用必须经过 SkillWall。`
  };
}

function renderRegistrationResult(payload, accepted, status) {
  const container = byId("skill-registration-result");
  const lint = parseObject(firstDefined(payload.lint, payload));
  const violations = asArray(payload.violations).map(parseObject);
  container.className = `registration-result ${accepted ? "registered" : "rejected"}`;
  container.replaceChildren();
  const title = accepted ? `100 分热注册成功 · ${firstDefined(payload.skill_name, lint.skill_name, "Skill")}` : `${status} 红牌拒收 · 左移体检仅 ${firstDefined(payload.score, lint.score, "—")} 分`;
  container.append(createElement("h4", "", title));
  container.append(createElement("p", "", accepted ? "Skill 已进入网关注册表，后续工具调用立即受 /v1/gateway/intercept 四道门禁保护。" : firstDefined(payload.message, "存在安全契约违规项，注册表未发生变更。")));
  if (violations.length) {
    const list = createElement("ul");
    violations.forEach((item) => list.append(createElement("li", "", `${firstDefined(item.rule, "RULE")} · ${firstDefined(item.detail, "违规")}`)));
    container.append(list);
  }
  container.append(createElement("pre", "", JSON.stringify(lint, null, 2)));
}

async function submitExternalSkill(compliant) {
  const button = byId(compliant ? "register-compliant-skill" : "register-naked-skill");
  setBusy(button, true);
  try {
    const result = await api("/api/skills/register", { method: "POST", body: externalSkillPayload(compliant) });
    renderRegistrationResult(result, true, 200);
    state.loaded.lint = false;
    await loadSkillLint(true);
    toast("外部 Skill 热注册成功", "5 条安全铁律全部通过，网关保护已即时生效。", "success");
  } catch (error) {
    if (error instanceof ApiError && error.status === 422) {
      renderRegistrationResult(error.payload || {}, false, 422);
      toast("裸奔 Skill 已拒收", "缺降级替身或缺写锚点等违规项已被左移体检精确列出。", "error");
    } else if (error instanceof ApiError && error.status === 409) {
      toast("Skill 已在网关中", "同名 Skill 无需重复注册，可继续发起拦截调用。", "info");
    } else {
      reportError(error, "外部 Skill 热接入失败");
    }
  } finally {
    setBusy(button, false);
  }
}

function bindEvents() {
  byId("auth-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (state.token) {
      toast("Bearer Token 已接入", "如需更换令牌，请先退出登录。", "info");
      return;
    }
    connectWithToken(byId("token-input").value);
  });
  byId("account-toggle").addEventListener("click", () => {
    const panel = byId("account-login");
    panel.hidden = !panel.hidden;
    byId("account-toggle").setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) byId("username-input").focus();
  });
  byId("account-login").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = byId("login-submit");
    setBusy(button, true);
    try {
      const result = await api("/api/auth/login", {
        method: "POST",
        auth: false,
        body: { username: byId("username-input").value, password: byId("password-input").value }
      });
      byId("password-input").value = "";
      await connectWithToken(result.access_token);
    } catch (error) {
      reportError(error, "账号登录失败");
    } finally {
      setBusy(button, false);
    }
  });
  byId("logout-button").addEventListener("click", logout);
  document.querySelectorAll("[data-tab]").forEach((button) => {
    button.addEventListener("click", () => activateTab(button.dataset.tab));
    button.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const tabs = Array.from(document.querySelectorAll("[data-tab]"));
      const current = tabs.indexOf(button);
      let next = current;
      if (event.key === "ArrowRight") next = (current + 1) % tabs.length;
      if (event.key === "ArrowLeft") next = (current - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = tabs.length - 1;
      activateTab(tabs[next].dataset.tab, true);
    });
  });
  document.querySelectorAll("[data-baseline]").forEach((button) => button.addEventListener("click", () => setBaseline(button.dataset.baseline)));
  document.querySelectorAll("[data-scenario-index]").forEach((button) => button.addEventListener("click", () => selectScenario(Number(button.dataset.scenarioIndex))));
  byId("run-compare").addEventListener("click", startRun);
  byId("reset-redis").addEventListener("click", resetRedisDemo);
  byId("freeze-case").addEventListener("click", freezeCurrentCase);
  byId("goto-drafts").addEventListener("click", () => {
    state.loaded.drafts = false;
    activateTab("drafts");
  });
  byId("refresh-drafts").addEventListener("click", () => loadDrafts(true));
  document.querySelectorAll("[data-policy-key]").forEach((control) => {
    const eventName = control.type === "range" ? "input" : "change";
    control.addEventListener(eventName, () => {
      updateCandidateFromControl(control);
      schedulePolicyReplay();
    });
  });
  byId("adopt-policy").addEventListener("click", suggestAndAdoptPolicy);
  byId("refresh-insights").addEventListener("click", async () => {
    await Promise.all([loadBenchmark(true), loadSkillLint(true)]);
  });
  byId("run-benchmark").addEventListener("click", runBenchmark);
  byId("verify-audit").addEventListener("click", verifyAudit);
  byId("refresh-sinks").addEventListener("click", refreshNetworkMonitor);
  byId("reset-sinks").addEventListener("click", resetNetworkMonitor);
  byId("register-naked-skill").addEventListener("click", () => submitExternalSkill(false));
  byId("register-compliant-skill").addEventListener("click", () => submitExternalSkill(true));
}

function initialize() {
  bindEvents();
  updateClock();
  window.setInterval(updateClock, 1000);
  renderScenarioButtons();
  renderTaintGraph({});
  renderRedisState({});
  setBaseline("native");
  loadHealth();
  const savedToken = sessionStorage.getItem("skillwall_access_token");
  if (savedToken) {
    byId("token-input").value = savedToken;
    connectWithToken(savedToken);
  }
}

document.addEventListener("DOMContentLoaded", initialize);
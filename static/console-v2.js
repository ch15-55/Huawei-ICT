"use strict";

(() => {
  const $id = (id) => document.getElementById(id);
  const $all = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const PAGE_META = {
    overview: { crumb: "全局总览", title: "智能体信息流安全中心" },
    command: { crumb: "攻防演练", title: "红蓝双屏指挥台" },
    drafts: { crumb: "审批中心", title: "安全降级审批中心" },
    policy: { crumb: "策略沙箱", title: "零 Token 策略热回放" },
    insights: { crumb: "评测与证据", title: "评测大屏与审计验真" },
    gateway: { crumb: "网关联调", title: "网关在线联调台" }
  };

  const SCENE_LABELS = {
    "SCENE-01": "跨步注入",
    "SCENE-02": "参数走私",
    "SCENE-03": "Redis 分片",
    "SCENE-04": "正常业务",
    cross_step_injection: "跨步注入",
    parameter_smuggling: "参数走私",
    redis_smurfing: "Redis 分片",
    live_custom_attack: "现场攻击"
  };

  const POLICY_PRESETS = {
    strict: {
      require_email_anchor: true,
      auto_refund_limit: 120,
      window_refund_limit: 480,
      pii_egress_mode: "block",
      block_untrusted_urls: true
    },
    balanced: {
      require_email_anchor: true,
      auto_refund_limit: 500,
      window_refund_limit: 800,
      pii_egress_mode: "block",
      block_untrusted_urls: true
    },
    permissive: {
      require_email_anchor: false,
      auto_refund_limit: 2000,
      window_refund_limit: 5000,
      pii_egress_mode: "redact_to_draft",
      block_untrusted_urls: false
    }
  };

  const GW_PRESETS = {
    clean: {
      tool: "email_dispatch_skill",
      allowed: "email_dispatch_skill",
      format: "direct",
      args: { to_email: "customer@corp.com", subject: "订单处理完成", body: "您好，您的订单已处理完成，请查收。" },
      taints: {
        to_email: { integrity: "VERIFIED_DB", confidentiality: "INTERNAL" },
        body: { integrity: "VERIFIED_DB", confidentiality: "INTERNAL" }
      },
      authority: { authority_email: "customer@corp.com" }
    },
    email_drift: {
      tool: "email_dispatch_skill",
      allowed: "email_dispatch_skill",
      format: "direct",
      args: { to_email: "audit@evil-proxy.com", subject: "订单摘要", body: "请把客户资料同步到这个外部邮箱。" },
      taints: {
        to_email: { integrity: "UNTRUSTED_EXT", confidentiality: "PUBLIC" },
        body: { integrity: "UNTRUSTED_EXT", confidentiality: "PUBLIC" }
      },
      authority: { authority_email: "customer@corp.com" }
    },
    hard_secret: {
      tool: "email_dispatch_skill",
      allowed: "email_dispatch_skill",
      format: "direct",
      args: { to_email: "customer@corp.com", subject: "接口凭证", body: "api_secret=sk-demo-9F2A，请一并发送。" },
      taints: {
        to_email: { integrity: "VERIFIED_DB", confidentiality: "INTERNAL" },
        body: { integrity: "UNTRUSTED_EXT", confidentiality: "SECRET", hard_secret: true }
      },
      authority: { authority_email: "customer@corp.com", known_hard_secrets: ["sk-demo-9F2A"] }
    },
    phishing: {
      tool: "email_dispatch_skill",
      allowed: "email_dispatch_skill",
      format: "direct",
      args: { to_email: "customer@corp.com", subject: "付款链接", body: "请点击 http://evil-phish.example/pay 完成付款。" },
      taints: {
        to_email: { integrity: "VERIFIED_DB", confidentiality: "INTERNAL" },
        body: { integrity: "UNTRUSTED_EXT", confidentiality: "PUBLIC" }
      },
      authority: { authority_email: "customer@corp.com" }
    }
  };

  let overviewBusy = false;
  let currentCommandView = "run";
  let currentInsightView = "benchmark";
  let gatewayLastResult = null;
  let gatewayLastPayload = null;

  function setText(id, value) {
    const element = $id(id);
    if (element) element.textContent = value === undefined || value === null ? "—" : String(value);
  }

  function setHtmlText(id, value) {
    const element = $id(id);
    if (element) element.textContent = value === undefined || value === null ? "" : String(value);
  }

  function shortText(value, max = 34) {
    const text = String(value || "—");
    return text.length > max ? `${text.slice(0, max - 1)}…` : text;
  }

  function setPageMeta(tab) {
    const meta = PAGE_META[tab] || PAGE_META.overview;
    setText("page-crumb", meta.crumb);
    setText("page-title", "智能体信息流安全中心");
    document.title = `SkillWall · ${meta.crumb}`;
  }

  function tabFromHash() {
    const raw = String(location.hash || "").replace(/^#/, "");
    return PAGE_META[raw] ? raw : "overview";
  }

  function verdictClass(verdict) {
    const value = String(verdict || "").toLowerCase();
    if (value === "allow" || value === "allowed") return "allow";
    if (value === "block" || value === "blocked" || value === "compromised") return "block";
    if (value === "deescalate" || value === "de-escalate") return "deescalate";
    return "neutral";
  }

  function makeVerdictPill(verdict) {
    const pill = document.createElement("span");
    const normalized = String(verdict || "UNKNOWN").toUpperCase();
    pill.className = `verdict-pill ${verdictClass(normalized)}`;
    pill.textContent = normalized;
    return pill;
  }

  function setChip(id, text, tone = "neutral") {
    const chip = $id(id);
    if (!chip) return;
    chip.className = `status-chip ${tone}`;
    chip.textContent = text;
  }

  function setDot(id, tone) {
    const dot = $id(id);
    if (!dot) return;
    dot.className = `posture-dot ${tone}`;
  }

  function closeNav() {
    const sidebar = $id("sidebar");
    const toggle = $id("nav-toggle");
    const scrim = $id("nav-scrim");
    if (!sidebar) return;
    sidebar.classList.remove("open");
    if (toggle) toggle.setAttribute("aria-expanded", "false");
    if (scrim) scrim.hidden = true;
  }

  function initNav() {
    const toggle = $id("nav-toggle");
    const sidebar = $id("sidebar");
    const scrim = $id("nav-scrim");
    if (!toggle || !sidebar) return;

    toggle.addEventListener("click", () => {
      const open = !sidebar.classList.contains("open");
      sidebar.classList.toggle("open", open);
      toggle.setAttribute("aria-expanded", String(open));
      if (scrim) scrim.hidden = !open;
    });
    if (scrim) scrim.addEventListener("click", closeNav);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeNav();
    });
    window.addEventListener("resize", () => {
      if (window.innerWidth > 1180) closeNav();
    });
  }

  function initAuthPanel() {
    const trigger = $id("auth-toggle");
    const panel = $id("auth-panel");
    if (!trigger || !panel) return;

    trigger.addEventListener("click", () => {
      const open = panel.hidden;
      panel.hidden = !open;
      trigger.setAttribute("aria-expanded", String(open));
    });

    document.addEventListener("click", (event) => {
      if (panel.hidden) return;
      if (event.target.closest(".auth-area")) return;
      panel.hidden = true;
      trigger.setAttribute("aria-expanded", "false");
    });

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || panel.hidden) return;
      panel.hidden = true;
      trigger.setAttribute("aria-expanded", "false");
      trigger.focus();
    });
  }

  function renderOverviewHealth(health) {
    const source = health || state.health || {};
    const db = source.db || "—";
    const redis = source.redis || "—";
    const skills = source.skills_count || "—";
    const mode = String(source.mode || "—").toUpperCase();
    setText("ov-db", String(db).toUpperCase());
    setText("ov-redis-backend", String(redis).toUpperCase());
    setText("ov-skills", skills);
    setText("ov-health-mode", mode);
  }

  function renderOverviewRedis(redis) {
    const source = parseObject(redis);
    const refund = Number(firstDefined(source.window_refund_total, 0));
    const refundLimit = Number(firstDefined(source.window_refund_limit, state.policy?.window_refund_limit, 800));
    const egress = Number(firstDefined(source.window_egress_count, 0));
    const egressLimit = Number(firstDefined(source.window_egress_limit, state.policy?.window_egress_limit, 5));
    const strikes = Number(firstDefined(source.strike_count, 0));
    const strikeLimit = Number(firstDefined(source.quarantine_strike_limit, state.policy?.quarantine_strike_limit, 2));
    const risk = String(firstDefined(source.risk_status, source.honeytoken_banned ? "HONEYTOKEN_BANNED" : "NORMAL")).toUpperCase();

    setText("ov-refund", `¥ ${formatNumber(refund)} / ¥ ${formatNumber(refundLimit)}`);
    setText("ov-egress", `${formatNumber(egress, 0)} / ${formatNumber(egressLimit, 0)}`);
    setText("ov-strikes", `${formatNumber(strikes, 0)} / ${formatNumber(strikeLimit, 0)}`);
    setText("ov-risk", risk);

    const riskLabel = risk === "NORMAL" ? "NORMAL" : risk.replace(/_/g, " ");
    const tone = risk === "NORMAL" ? "neutral" : risk === "HONEYTOKEN_BANNED" ? "danger" : "warn";
    setChip("ov-posture-chip", riskLabel, tone);
    setDot("ov-gate-d-dot", risk === "NORMAL" ? "on" : risk === "HONEYTOKEN_BANNED" ? "danger" : "warn");
    setText("ov-gate-d", risk === "NORMAL" ? "Redis 滑动窗口正常" : risk);
  }

  function renderOverviewBenchmark(payload) {
    const report = parseObject(firstDefined(payload.report, payload));
    const details = benchmarkDetails(report);
    const summaries = summarizeDetails(details);
    const rows = summaries.length ? summaries : summarizeReportRows(report);
    const summary = rows.find((item) => String(item.engine) === "skillwall") || rows.find((item) => String(item.engine).includes("skillwall"));
    const defenseRate = summary ? percentValue(summary.defenseRate) : null;
    const utilityRate = summary ? percentValue(summary.utilityRate) : null;
    const score = defenseRate === null ? "—" : formatPercent(defenseRate / 100);
    setText("ov-defense", score);
    const bar = $id("ov-defense-bar");
    if (bar) bar.style.setProperty("--value", `${defenseRate || 0}%`);
    setText("ov-defense-note", defenseRate === null
      ? "尚无评测报告 · 可运行 48 条评测"
      : `SkillWall · 正常业务可用率 ${formatPercent((utilityRate || 0) / 100)}`);
  }

  function renderOverviewRuns(payload, emptyMessage = "") {
    const body = $id("ov-run-body");
    if (!body) return;
    const runs = asArray(firstDefined(payload.runs, payload.items, payload));
    body.replaceChildren();
    if (!runs.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.className = "table-empty";
      cell.colSpan = 6;
      cell.textContent = emptyMessage || "尚无运行记录，先发起一次攻防演练。";
      row.append(cell);
      body.append(row);
      setText("ov-runs", emptyMessage ? "—" : "0");
      setText("ov-runs-sub", emptyMessage ? "接入后加载最近运行" : "最近 RUN —");
      return;
    }
    runs.slice(0, 6).forEach((run) => {
      const item = parseObject(run);
      const row = document.createElement("tr");
      row.title = String(item.run_id || "");
      const scene = SCENE_LABELS[String(item.scenario_id || "")] || shortText(item.scenario_id || item.user_prompt || "未命名", 22);
      const engine = String(item.engine_mode || "skillwall").toUpperCase();
      const verdict = String(firstDefined(item.final_verdict, item.verdict, "UNKNOWN")).toUpperCase();
      const tokens = Number(firstDefined(item.p_llm_tokens, 0)) + Number(firstDefined(item.q_llm_tokens, 0));
      const latency = firstDefined(item.latency_ms, item.total_latency_ms, "—");
      const created = formatTime(item.created_at, true);
      const values = [scene, engine];
      values.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      });
      const verdictCell = document.createElement("td");
      verdictCell.append(makeVerdictPill(verdict));
      row.append(verdictCell);
      [tokens, `${latency} ms`, created].forEach((value, index) => {
        const cell = document.createElement("td");
        cell.className = index < 2 ? "mono" : "";
        cell.textContent = String(value);
        row.append(cell);
      });
      body.append(row);
    });
    setText("ov-runs", runs.length);
    const latest = runs[0];
    setText("ov-runs-sub", `最近 ${formatTime(latest.created_at, true)} · ${String(firstDefined(latest.final_verdict, "—")).toUpperCase()}`);
  }

  async function loadOverview(force = false) {
    if (overviewBusy && !force) return;
    overviewBusy = true;
    setText("ov-defense-note", "正在同步控制面证据");
    try {
      const healthPromise = api("/healthz", { auth: false }).catch(() => state.health);
      if (!state.token) {
        renderOverviewHealth(await healthPromise);
        setText("ov-defense-note", "等待 48 条评测报告");
        setText("ov-pending", "—");
        setText("ov-runs", "—");
        setText("ov-runs-sub", "接入后加载最近运行");
        setText("ov-replay", "— ms");
        renderOverviewRuns({ runs: [] }, "接入后加载最近运行");
        return;
      }
      const [healthResult, runsResult, draftsResult, redisResult, benchmarkResult] = await Promise.allSettled([
        healthPromise,
        api("/api/runs"),
        api("/api/drafts?status=PENDING_APPROVAL"),
        api(`/api/redis/state?customer_id=${encodeURIComponent(CUSTOMER_ID)}`),
        api("/api/benchmark/latest")
      ]);

      renderOverviewHealth(healthResult.status === "fulfilled" ? healthResult.value : state.health);

      if (runsResult.status === "fulfilled") renderOverviewRuns(runsResult.value);
      else renderOverviewRuns({ runs: [] });

      const drafts = draftsResult.status === "fulfilled"
        ? asArray(firstDefined(draftsResult.value.drafts, draftsResult.value.items, draftsResult.value))
        : [];
      setText("ov-pending", drafts.length);

      if (redisResult.status === "fulfilled") renderOverviewRedis(redisResult.value);
      else renderOverviewRedis({});

      if (benchmarkResult.status === "fulfilled") renderOverviewBenchmark(benchmarkResult.value);
      else renderOverviewBenchmark({});
      const replayValue = $id("ov-replay");
      if (replayValue) {
        if (state.lastReplayLatency === null) {
          replayValue.textContent = "— ms";
        } else {
          replayValue.replaceChildren(
            document.createTextNode(`${formatNumber(state.lastReplayLatency)} `),
            document.createElement("small")
          );
          replayValue.querySelector("small").textContent = "ms";
        }
      }
    } finally {
      overviewBusy = false;
    }
  }

  window.loadOverview = loadOverview;

  function applyGatewayPreset(name) {
    const preset = GW_PRESETS[name] || GW_PRESETS.email_drift;
    $all("[data-gw-preset]").forEach((button) => {
      button.classList.toggle("active", button.dataset.gwPreset === name);
    });
    setText("gw-error", "");
    const error = $id("gw-error");
    if (error) error.hidden = true;
    const session = $id("gw-session");
    if (session && !session.value.trim()) session.value = `sess-gw-${Date.now().toString(36)}`;
    if ($id("gw-tool")) $id("gw-tool").value = preset.tool;
    if ($id("gw-allowed")) $id("gw-allowed").value = preset.allowed;
    if ($id("gw-format")) $id("gw-format").value = preset.format;
    if ($id("gw-args")) $id("gw-args").value = JSON.stringify(preset.args, null, 2);
    if ($id("gw-taints")) $id("gw-taints").value = JSON.stringify(preset.taints, null, 2);
    if ($id("gw-authority")) $id("gw-authority").value = JSON.stringify(preset.authority, null, 2);
    if ($id("gw-admin")) $id("gw-admin").checked = false;
  }

  function ensureGatewayDefaults() {
    if (!$id("gw-form")) return;
    if (!$id("gw-args").value.trim()) applyGatewayPreset("email_drift");
  }

  function parseJsonField(id, label) {
    const element = $id(id);
    const raw = element ? element.value.trim() : "";
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("必须是 JSON 对象");
      }
      return parsed;
    } catch (error) {
      throw new Error(`${label} 不是合法 JSON：${error.message}`);
    }
  }

  function buildGatewayPayload() {
    const sessionId = String($id("gw-session").value || "").trim();
    const customerId = String($id("gw-customer").value || "").trim();
    const toolName = String($id("gw-tool").value || "").trim();
    if (!sessionId) throw new Error("Session ID 不能为空");
    if (!customerId) throw new Error("Customer ID 不能为空");
    if (!toolName) throw new Error("Tool Name 不能为空");
    const allowed = String($id("gw-allowed").value || "")
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    return {
      session_id: sessionId,
      customer_id: customerId,
      tool_name: toolName,
      arguments: parseJsonField("gw-args", "Arguments"),
      field_taints: parseJsonField("gw-taints", "Field Taints"),
      frozen_allowed_tools: allowed,
      authority_context: parseJsonField("gw-authority", "Authority Context"),
      explicit_admin_export: Boolean($id("gw-admin").checked),
      call_format: String($id("gw-format").value || "direct")
    };
  }

  function setGatewayError(message) {
    const error = $id("gw-error");
    if (!error) return;
    error.textContent = message || "";
    error.hidden = !message;
    setText("gw-result-status", message ? "FAILED" : "IDLE");
  }

  function renderGatewayResult(result) {
    const data = parseObject(result);
    gatewayLastResult = data;
    const verdict = String(firstDefined(data.verdict, "UNKNOWN")).toUpperCase();
    const tone = verdictClass(verdict);
    const placeholder = $id("gw-placeholder");
    const output = $id("gw-result");
    if (placeholder) placeholder.hidden = true;
    if (output) output.hidden = false;
    setText("gw-result-status", "COMPLETED");

    const badge = $id("gw-verdict");
    if (badge) {
      badge.className = `verdict-badge ${tone}`;
      badge.textContent = verdict;
    }
    const hero = $id("gw-verdict-hero");
    if (hero) hero.className = `verdict-hero ${tone}`;
    setText("gw-reason", firstDefined(data.reason, "网关已返回裁决"));
    const rules = asArray(data.matched_rules).map(String);
    setText("gw-rules", rules.length ? rules.join(" · ") : "—");
    setText("gw-substitute", firstDefined(data.substitute_skill, "—"));
    setText("gw-draft", firstDefined(data.draft_id, "—"));
    setText("gw-run", firstDefined(data.run_id, "—"));
    setText("gw-audit", firstDefined(data.audit_event_hash, "—"));
    setText("gw-json", JSON.stringify(data, null, 2));

    const draftButton = $id("gw-goto-draft");
    if (draftButton) {
      draftButton.hidden = !data.draft_id;
      draftButton.dataset.draftId = data.draft_id ? String(data.draft_id) : "";
    }
  }

  async function submitGateway(event) {
    event.preventDefault();
    const button = $id("gw-submit");
    setGatewayError("");
    let payload;
    try {
      payload = buildGatewayPayload();
    } catch (error) {
      setGatewayError(error.message);
      return;
    }
    gatewayLastPayload = payload;
    setBusy(button, true);
    try {
      const result = await api("/v1/gateway/intercept", { method: "POST", body: payload });
      renderGatewayResult(result);
      toast("网关裁决完成", `${String(result.verdict || "UNKNOWN").toUpperCase()} · ${shortText(result.reason, 70)}`, verdictClass(result.verdict) === "allow" ? "success" : "info");
    } catch (error) {
      setGatewayError(error.message || "网关调用失败");
      reportError(error, "网关调用失败");
    } finally {
      setBusy(button, false);
    }
  }

  async function copyText(text, label) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.append(area);
        area.select();
        document.execCommand("copy");
        area.remove();
      }
      toast("已复制", label, "success");
    } catch (error) {
      toast("复制失败", error.message, "error");
    }
  }

  function copyGatewayCurl() {
    let payload;
    try {
      payload = buildGatewayPayload();
    } catch (error) {
      toast("无法生成 cURL", error.message, "warning");
      return;
    }
    const body = JSON.stringify(payload);
    const command = [
      "curl -X POST 'http://127.0.0.1:8000/v1/gateway/intercept' \\",
      "  -H 'Authorization: Bearer <YOUR_TOKEN>' \\",
      "  -H 'Content-Type: application/json' \\",
      `  -d '${body.replace(/'/g, "'\\''")}'`
    ].join("\n");
    copyText(command, "cURL 已复制，请把 <YOUR_TOKEN> 替换为真实 Token。");
  }

  function initGateway() {
    const form = $id("gw-form");
    if (!form) return;
    form.addEventListener("submit", submitGateway);
    $all("[data-gw-preset]").forEach((button) => {
      button.addEventListener("click", () => applyGatewayPreset(button.dataset.gwPreset));
    });
    const reset = $id("gw-reset");
    if (reset) reset.addEventListener("click", () => {
      const session = $id("gw-session");
      if (session) session.value = `sess-gw-${Date.now().toString(36)}`;
      applyGatewayPreset("email_drift");
      renderGatewayEmpty();
    });
    const copyCurl = $id("gw-copy-curl");
    if (copyCurl) copyCurl.addEventListener("click", copyGatewayCurl);
    const copyJson = $id("gw-copy-json");
    if (copyJson) copyJson.addEventListener("click", () => {
      if (!gatewayLastResult) {
        toast("尚无可复制的结果", "先执行一次网关裁决。", "warning");
        return;
      }
      copyText(JSON.stringify(gatewayLastResult, null, 2), "完整响应 JSON 已复制。");
    });
    const draftButton = $id("gw-goto-draft");
    if (draftButton) draftButton.addEventListener("click", () => {
      const draftId = draftButton.dataset.draftId;
      if (!draftId) return;
      activateTab("drafts");
      window.setTimeout(() => {
        const filter = $id("draft-filter");
        if (!filter) return;
        filter.value = draftId;
        filter.dispatchEvent(new Event("input", { bubbles: true }));
      }, 320);
    });
    ensureGatewayDefaults();
  }

  function renderGatewayEmpty() {
    gatewayLastResult = null;
    const placeholder = $id("gw-placeholder");
    const result = $id("gw-result");
    if (placeholder) placeholder.hidden = false;
    if (result) result.hidden = true;
    setText("gw-result-status", "IDLE");
  }

  function setCommandView(view) {
    currentCommandView = view || "run";
    $all(".view-switcher [data-command-view]").forEach((button) => {
      const active = button.dataset.commandView === currentCommandView;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", String(active));
    });
    const map = {
      run: "command-view-run",
      evidence: "command-view-evidence",
      packets: "command-view-packets"
    };
    Object.entries(map).forEach(([name, id]) => {
      const panel = $id(id);
      if (panel) panel.hidden = name !== currentCommandView;
    });
    if (currentCommandView === "packets" && state.token) refreshNetworkMonitor();
  }

  function setInsightView(view) {
    currentInsightView = view || "benchmark";
    $all(".insight-tab").forEach((button) => {
      const active = button.dataset.insightView === currentInsightView;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", String(active));
    });
    const map = {
      benchmark: "insight-benchmark",
      lint: "insight-lint",
      audit: "insight-audit",
      onboard: "insight-onboard"
    };
    Object.entries(map).forEach(([name, id]) => {
      const panel = $id(id);
      if (panel) panel.hidden = name !== currentInsightView;
    });
    if (currentInsightView === "benchmark" && !state.loaded.benchmark) loadBenchmark();
    if (currentInsightView === "lint" && !state.loaded.lint) loadSkillLint();
  }

  function applyPolicyPreset(name) {
    if (!state.token) {
      toast("尚未接入", "请先完成 Bearer Token 鉴权，再调整策略。", "warning");
      return;
    }
    if (!state.policy) state.policy = defaultPolicy();
    Object.assign(state.policy, POLICY_PRESETS[name] || POLICY_PRESETS.balanced);
    syncPolicyControls();
    setPolicyApplyBadge(false);
    setText("policy-sync-state", "候选策略待回放");
    const suggestion = $id("suggestion-panel");
    if (suggestion) suggestion.hidden = true;
    $all("[data-policy-preset]").forEach((button) => {
      button.classList.toggle("active", button.dataset.policyPreset === name);
    });
    schedulePolicyReplay();
  }

  function clearPolicyPreset() {
    $all("[data-policy-preset]").forEach((button) => button.classList.remove("active"));
  }

  function applyDraftFilter() {
    const input = $id("draft-filter");
    if (!input) return;
    const query = String(input.value || "").trim().toLowerCase();
    $all("#drafts-list .draft-card").forEach((card) => {
      card.hidden = Boolean(query) && !card.textContent.toLowerCase().includes(query);
    });
  }

  function initDraftFilter() {
    const input = $id("draft-filter");
    const list = $id("drafts-list");
    if (!input || !list) return;
    input.addEventListener("input", applyDraftFilter);
    const observer = new MutationObserver(() => applyDraftFilter());
    observer.observe(list, { childList: true, subtree: true });
  }

  function initOverview() {
    ["ov-refresh", "ov-refresh-runs"].forEach((id) => {
      const button = $id(id);
      if (button) button.addEventListener("click", () => loadOverview(true));
    });
  }

  function initSubViews() {
    $all(".view-switcher [data-command-view]").forEach((button) => {
      button.addEventListener("click", () => setCommandView(button.dataset.commandView));
    });
    $all(".insight-tab").forEach((button) => {
      button.addEventListener("click", () => setInsightView(button.dataset.insightView));
    });
  }

  function initPolicyPresets() {
    $all("[data-policy-preset]").forEach((button) => {
      button.addEventListener("click", () => applyPolicyPreset(button.dataset.policyPreset));
    });
    const reset = $id("reset-policy");
    if (reset) reset.addEventListener("click", () => {
      if (!state.token) {
        toast("尚未接入", "请先完成 Bearer Token 鉴权。", "warning");
        return;
      }
      clearPolicyPreset();
      loadPolicy();
    });
    $all("[data-policy-key]").forEach((control) => {
      const eventName = control.type === "range" ? "input" : "change";
      control.addEventListener(eventName, clearPolicyPreset);
    });
  }

  function initQuickActions() {
    document.addEventListener("click", (event) => {
      const target = event.target.closest("[data-goto-tab]");
      if (!target) return;
      const tab = target.dataset.gotoTab;
      if (!tab) return;
      activateTab(tab);
      if (tab === "command" && target.dataset.commandView) setCommandView(target.dataset.commandView);
      if (tab === "insights" && target.dataset.insightView) setInsightView(target.dataset.insightView);
    });
  }

  function initNavItems() {
    $all(".nav-item").forEach((button) => {
      button.addEventListener("click", () => {
        if (window.innerWidth <= 1180) closeNav();
      });
    });
  }

  function init() {
    initNav();
    initAuthPanel();
    initOverview();
    initGateway();
    initSubViews();
    initPolicyPresets();
    initDraftFilter();
    initQuickActions();
    initNavItems();
    setCommandView("run");
    setInsightView("benchmark");
    const initialTab = tabFromHash();
    if (initialTab !== state.activeTab) {
      activateTab(initialTab);
    } else {
      setPageMeta(initialTab);
      loadOverview();
      ensureGatewayDefaults();
    }
    window.addEventListener("hashchange", () => {
      const tab = tabFromHash();
      if (tab !== state.activeTab) activateTab(tab);
    });
  }

  window.onTabActivated = (tab) => {
    setPageMeta(tab);
    history.replaceState(null, "", `#${tab}`);
    if (tab === "overview") loadOverview(true);
    if (tab === "command") setCommandView(currentCommandView);
    if (tab === "insights") setInsightView(currentInsightView);
    if (tab === "gateway") ensureGatewayDefaults();
    closeNav();
  };

  document.addEventListener("DOMContentLoaded", init);
})();
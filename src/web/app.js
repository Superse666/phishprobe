(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="phishprobe-csrf"]');
  const TOKEN = csrfMeta ? (csrfMeta.getAttribute("content") || "") : "";
  const root = document.documentElement;
  const MAX_BATCH_URLS = 200;
  const MAX_REQUEST_BYTES = 240 * 1024;
  const isAndroidEmbedded =
    navigator.userAgent.includes("PhishProbeAndroid") ||
    new URLSearchParams(window.location.search).get("embedded") === "android";

  if (isAndroidEmbedded) {
    root.setAttribute("data-embedded", "android");
  }

  const state = {
    offline: false,
    proxyDetected: false,
    scanInFlight: false,
    scanController: null,
    batchInFlight: false,
    batchController: null,
    evalInFlight: false,
    feedsInFlight: false,
    connected: true,
    activeReportFile: null,
    lastFocusedBeforeOverlay: null
  };

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function verdictCode(v) {
    if (v === "SAFE") return "NO_RISK_FOUND";
    if (v === "INVALIDINPUT") return "INVALID_INPUT";
    return String(v || "UNKNOWN");
  }

  function verdictTone(v) {
    if (v === "SAFE") return "tone-safe";
    if (v === "SUSPICIOUS" || v === "UNREACHABLE" || v === "INVALIDINPUT") return "tone-warn";
    return "tone-danger";
  }

  function verdictFillClass(v) {
    if (v === "SAFE") return "fill-safe";
    if (v === "SUSPICIOUS" || v === "UNREACHABLE" || v === "INVALIDINPUT") return "fill-warn";
    return "fill-danger";
  }

  function verdictZh(v) {
    const map = {
      SAFE: "未发现风险",
      SUSPICIOUS: "可疑",
      HIGH: "高危",
      CRITICAL: "极高危",
      BLOCKED: "已阻断（SSRF/协议拦截）",
      UNREACHABLE: "无法检测（目标不可达）",
      INVALIDINPUT: "输入无效"
    };
    return map[v] || String(v || "");
  }

  function severityTone(s) {
    if (s === "info") return "tone-neutral";
    if (s === "low") return "tone-accent";
    if (s === "medium") return "tone-warn";
    return "tone-danger";
  }

  function severityZh(s) {
    const map = { info: "提示", low: "低危", medium: "中危", high: "高危", critical: "严重" };
    return map[s] || String(s || "");
  }

  function catZh(c) {
    const map = {
      ssrf: "抗 SSRF 安全",
      lexical: "词法与同形字",
      brand_impersonation: "品牌与高校仿冒",
      redirect: "重定向轨迹",
      tls: "TLS 证书审计",
      rdap: "域名注册年龄",
      html_content: "页面凭据嗅探",
      threat_feed: "威胁情报库",
      perimeter: "周边安全策略"
    };
    return map[c] || String(c || "");
  }

  function gradeTone(g) {
    if (g === "A") return "tone-safe";
    if (g === "B") return "tone-accent";
    if (g === "C") return "tone-warn";
    return "tone-danger";
  }

  function gradeZh(g) {
    const map = { A: "加固良好", B: "基线达标", C: "存在缺失", D: "防护薄弱" };
    return map[g] || String(g || "");
  }

  function utf8ByteLen(text) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(text).length;
    }
    return unescape(encodeURIComponent(text)).length;
  }

  function setConnectionState(ok, reason) {
    state.connected = ok;
    const desktopDot = document.getElementById("desktop-live-dot");
    const mobileDot = document.getElementById("mobile-live-dot");
    const desktopText = document.getElementById("desktop-status-text");
    const mobileText = document.getElementById("mobile-status-text");
    const banner = document.getElementById("connection-banner");

    if (desktopDot) desktopDot.classList.toggle("offline", !ok);
    if (mobileDot) mobileDot.classList.toggle("offline", !ok);
    if (desktopText) desktopText.textContent = ok ? "本地内核就绪" : "内核连接中断";
    if (mobileText) mobileText.textContent = ok ? "就绪" : "断线";
    if (banner) {
      banner.classList.toggle("hidden", ok);
      if (!ok && reason) {
        const span = banner.querySelector("span");
        if (span) span.textContent = "本地内核连接中断：" + reason;
      }
    }
  }

  async function api(method, path, payload, options) {
    const optsCfg = options || {};
    const timeoutMs = optsCfg.timeoutMs || 30000;
    const externalController = optsCfg.controller || null;
    const localController = externalController || new AbortController();
    let timedOut = false;

    const timer = window.setTimeout(() => {
      timedOut = true;
      localController.abort();
    }, timeoutMs);

    const fetchOpts = {
      method,
      headers: { "X-Phishprobe-Token": TOKEN },
      signal: localController.signal
    };

    if (payload !== undefined) {
      fetchOpts.headers["Content-Type"] = "application/json";
      fetchOpts.body = JSON.stringify(payload);
    }

    try {
      const resp = await fetch(path, fetchOpts);
      const data = await resp.json().catch(() => ({ error: "服务端响应解析失败" }));
      if (!resp.ok) {
        const err = new Error(data.error || ("HTTP " + resp.status));
        err.status = resp.status;
        throw err;
      }
      setConnectionState(true);
      return data;
    } catch (e) {
      if (e && e.name === "AbortError") {
        if (timedOut) {
          throw new Error("请求超时，请检查目标可达性或稍后重试");
        }
        const cancelErr = new Error("已取消本次请求");
        cancelErr.cancelled = true;
        throw cancelErr;
      }
      throw e;
    } finally {
      window.clearTimeout(timer);
    }
  }

  /* 主题切换（与 Android MainActivity 保持 key 和 id 兼容） */
  const themeBtn = document.getElementById("theme-toggle");
  const mobileThemeBtn = document.getElementById("mobile-theme-toggle");
  const themeLabel = document.getElementById("theme-label");

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", normalized);
    const isDark = normalized === "dark";
    if (themeLabel) themeLabel.textContent = isDark ? "切换浅色纸面" : "切换深色值守";
    if (themeBtn) themeBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
    if (mobileThemeBtn) mobileThemeBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
  }

  function toggleTheme() {
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      localStorage.setItem("phishprobe-desktop-theme", next);
    } catch (e) {}
  }

  try {
    const savedTheme = localStorage.getItem("phishprobe-desktop-theme");
    applyTheme(savedTheme === "light" ? "light" : "dark");
  } catch (e) {
    applyTheme("dark");
  }

  if (themeBtn) themeBtn.addEventListener("click", toggleTheme);
  if (mobileThemeBtn) mobileThemeBtn.addEventListener("click", toggleTheme);

  /* 导航切换（同步桌面左侧栏与移动端底部 5-Tab 栏 + ARIA） */
  const navBtns = Array.from(document.querySelectorAll(".nav-item, .tab-item"));
  const views = Array.from(document.querySelectorAll(".view"));

  function switchView(name) {
    navBtns.forEach(btn => {
      const active = btn.dataset.view === name;
      btn.classList.toggle("active", active);
      if (active) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    views.forEach(v => v.classList.toggle("active", v.id === "view-" + name));
    if (name === "reports") loadReports();
    if (name === "feeds") refreshStatus();
  }

  navBtns.forEach(btn => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  /* 页内全屏报告预览抽屉（零 target=_blank） */
  const drawer = document.getElementById("report-drawer");
  const drawerTitle = document.getElementById("drawer-title");
  const drawerFrame = document.getElementById("report-drawer-frame");
  const drawerCloseBtn = document.getElementById("drawer-close-btn");
  const drawerOpenExtBtn = document.getElementById("drawer-open-ext-btn");

  if (drawerOpenExtBtn && isAndroidEmbedded) {
    drawerOpenExtBtn.textContent = "导出 PDF / 独立页";
  }

  function openReportDrawer(filename) {
    if (!filename || !drawer || !drawerFrame) return;
    state.activeReportFile = filename;
    state.lastFocusedBeforeOverlay = document.activeElement;
    const href = "/reports/" + encodeURIComponent(filename);
    if (drawerTitle) drawerTitle.textContent = filename;
    drawerFrame.src = href;
    drawer.classList.remove("hidden");
    document.body.classList.add("drawer-open");
    if (drawerCloseBtn) drawerCloseBtn.focus();
  }

  function closeReportDrawer() {
    if (!drawer || drawer.classList.contains("hidden")) return;
    drawer.classList.add("hidden");
    if (drawerFrame) drawerFrame.src = "about:blank";
    state.activeReportFile = null;
    document.body.classList.remove("drawer-open");
    if (state.lastFocusedBeforeOverlay && typeof state.lastFocusedBeforeOverlay.focus === "function") {
      state.lastFocusedBeforeOverlay.focus();
    }
  }

  if (drawerCloseBtn) drawerCloseBtn.addEventListener("click", closeReportDrawer);
  if (drawerOpenExtBtn) {
    drawerOpenExtBtn.addEventListener("click", () => {
      if (!state.activeReportFile) return;
      const href = "/reports/" + encodeURIComponent(state.activeReportFile);
      if (isAndroidEmbedded) {
        // 跳转到同源 /reports/ 触发 Android 原生顶栏与系统 PrintManager 导出 PDF
        window.location.assign(href);
      } else {
        window.open(href, "_blank", "noopener");
      }
    });
  }

  /* 桌面端退出后台服务二次确认弹窗 */
  const confirmModal = document.getElementById("confirm-modal");
  const confirmCancelBtn = document.getElementById("confirm-cancel-btn");
  const confirmOkBtn = document.getElementById("confirm-ok-btn");

  function openShutdownModal() {
    if (isAndroidEmbedded || !confirmModal) return;
    state.lastFocusedBeforeOverlay = document.activeElement;
    confirmModal.classList.remove("hidden");
    if (confirmCancelBtn) confirmCancelBtn.focus();
  }

  function closeShutdownModal() {
    if (!confirmModal || confirmModal.classList.contains("hidden")) return;
    confirmModal.classList.add("hidden");
    if (state.lastFocusedBeforeOverlay && typeof state.lastFocusedBeforeOverlay.focus === "function") {
      state.lastFocusedBeforeOverlay.focus();
    }
  }

  async function executeShutdown() {
    closeShutdownModal();
    try {
      await api("POST", "/api/shutdown", undefined, { timeoutMs: 5000 });
    } catch (e) {}
    document.body.innerHTML =
      '<div class="shutdown-screen">phishprobe 本地服务已安全退出，现在可以关闭此窗口。</div>';
  }

  const desktopShutdownBtn = document.getElementById("shutdown-btn");
  const mobileShutdownBtn = document.getElementById("mobile-shutdown-btn");
  if (desktopShutdownBtn) desktopShutdownBtn.addEventListener("click", openShutdownModal);
  if (mobileShutdownBtn) mobileShutdownBtn.addEventListener("click", openShutdownModal);
  if (confirmCancelBtn) confirmCancelBtn.addEventListener("click", closeShutdownModal);
  if (confirmOkBtn) confirmOkBtn.addEventListener("click", executeShutdown);
  if (confirmModal) {
    confirmModal.addEventListener("click", e => {
      if (e.target === confirmModal) closeShutdownModal();
    });
  }

  document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
      if (confirmModal && !confirmModal.classList.contains("hidden")) {
        closeShutdownModal();
      } else if (drawer && !drawer.classList.contains("hidden")) {
        closeReportDrawer();
      }
    }
  });

  /* 代理开关联动与提示 */
  const optProxyWrap = document.getElementById("opt-proxy-wrap");
  const optUseProxy = document.getElementById("opt-use-proxy");
  const proxyWarningNote = document.getElementById("proxy-warning-note");
  const batchProxyWrap = document.getElementById("batch-proxy-wrap");
  const batchOfflineCheck = document.getElementById("batch-offline");

  function syncProxyControls() {
    const showSingleProxy = state.proxyDetected && !state.offline;
    if (optProxyWrap) optProxyWrap.classList.toggle("hidden", !showSingleProxy);
    if (proxyWarningNote) {
      const warnVisible = showSingleProxy && optUseProxy && optUseProxy.checked;
      proxyWarningNote.classList.toggle("hidden", !warnVisible);
    }
    if (batchProxyWrap && batchOfflineCheck) {
      batchProxyWrap.classList.toggle("hidden", !(state.proxyDetected && !batchOfflineCheck.checked));
    }
  }

  if (optUseProxy) optUseProxy.addEventListener("change", syncProxyControls);
  if (batchOfflineCheck) batchOfflineCheck.addEventListener("change", syncProxyControls);

  /* 状态同步与失联监测（后台定时轮询附带 ?poll=1，不重置桌面端空闲退出计时器） */
  async function refreshStatus(isBackgroundPoll) {
    try {
      const endpoint = isBackgroundPoll ? "/api/status?poll=1" : "/api/status";
      const st = await api("GET", endpoint, undefined, { timeoutMs: 10000 });
      state.proxyDetected = Boolean(st.proxy_detected);

      const verText = "v" + st.version;
      const sidebarVer = document.getElementById("sidebar-ver");
      const mobileVer = document.getElementById("mobile-ver");
      if (sidebarVer) sidebarVer.textContent = verText;
      if (mobileVer) mobileVer.textContent = verText;

      const feedCountStr = Number(st.feed_entries || 0).toLocaleString();
      const navFeedCount = document.getElementById("nav-feed-count");
      const navReportCount = document.getElementById("nav-report-count");
      const tabReportBadge = document.getElementById("tab-report-badge");
      if (navFeedCount) navFeedCount.textContent = feedCountStr;
      if (navReportCount) navReportCount.textContent = String(st.report_count || 0);
      if (tabReportBadge) {
        const cnt = Number(st.report_count || 0);
        tabReportBadge.textContent = cnt > 99 ? "99+" : String(cnt);
        tabReportBadge.classList.toggle("hidden", cnt === 0);
      }

      const statusFeeds = document.getElementById("status-feeds");
      if (statusFeeds) {
        statusFeeds.textContent =
          st.feed_entries > 0
            ? feedCountStr + " 条" + (st.feed_stale ? "（已过期）" : "")
            : "未初始化";
      }

      const proxyLabel = st.proxy_detected ? "系统代理" : "直连";
      const statusProxy = document.getElementById("status-proxy");
      const feedStatProxy = document.getElementById("feed-stat-proxy");
      if (statusProxy) statusProxy.textContent = proxyLabel;
      if (feedStatProxy) feedStatProxy.textContent = proxyLabel;

      const feedStatCount = document.getElementById("feed-stat-count");
      const feedStatTime = document.getElementById("feed-stat-time");
      if (feedStatCount) feedStatCount.textContent = feedCountStr;
      if (feedStatTime) {
        feedStatTime.textContent =
          (st.feed_updated_at || "尚未拉取") + (st.feed_stale ? " · 建议刷新" : "");
      }

      syncProxyControls();
    } catch (e) {
      if (!e || !e.cancelled) {
        setConnectionState(false, (e && e.message) ? e.message : "请检查本地后台服务是否仍在运行");
      }
    }
  }

  const reconnectBtn = document.getElementById("reconnect-btn");
  if (reconnectBtn) reconnectBtn.addEventListener("click", () => refreshStatus(false));

  window.setInterval(() => {
    if (document.visibilityState === "visible") {
      refreshStatus(true);
    }
  }, 30000);

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      refreshStatus(true);
    }
  });

  /* 单条模式切换与输入框快捷操作 */
  const btnOnline = document.getElementById("mode-online");
  const btnOffline = document.getElementById("mode-offline");
  const scanInput = document.getElementById("scan-url-input");
  const scanClearBtn = document.getElementById("scan-clear-btn");
  const scanPasteBtn = document.getElementById("scan-paste-btn");
  const scanBtn = document.getElementById("scan-submit-btn");
  const scanCancelBtn = document.getElementById("scan-cancel-btn");
  const scanFeedback = document.getElementById("scan-feedback");
  const scanResult = document.getElementById("scan-result");
  const scanReportAction = document.getElementById("scan-report-action");

  function setOfflineMode(offline) {
    state.offline = Boolean(offline);
    if (btnOnline) {
      btnOnline.classList.toggle("active", !state.offline);
      btnOnline.setAttribute("aria-pressed", state.offline ? "false" : "true");
    }
    if (btnOffline) {
      btnOffline.classList.toggle("active", state.offline);
      btnOffline.setAttribute("aria-pressed", state.offline ? "true" : "false");
    }
    syncProxyControls();
  }

  if (btnOnline) btnOnline.addEventListener("click", () => setOfflineMode(false));
  if (btnOffline) btnOffline.addEventListener("click", () => setOfflineMode(true));

  function syncClearButton() {
    if (scanClearBtn && scanInput) {
      scanClearBtn.classList.toggle("hidden", scanInput.value.length === 0);
    }
  }

  if (scanInput) {
    scanInput.addEventListener("input", syncClearButton);
  }
  if (scanClearBtn) {
    scanClearBtn.addEventListener("click", () => {
      scanInput.value = "";
      syncClearButton();
      scanInput.focus();
    });
  }
  if (scanPasteBtn) {
    scanPasteBtn.addEventListener("click", async () => {
      try {
        if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
          const text = await navigator.clipboard.readText();
          if (text && text.trim()) {
            scanInput.value = text.trim();
            syncClearButton();
            scanInput.focus();
            return;
          }
        }
        scanFeedback.innerHTML =
          '<div class="notice-bar">剪贴板为空或当前环境限制直接读取，请长按输入框手动粘贴。</div>';
      } catch (e) {
        scanFeedback.innerHTML =
          '<div class="notice-bar">当前浏览器未授权读取剪贴板，请直接长按输入框粘贴链接。</div>';
      }
    });
  }

  document.querySelectorAll(".sample-chip").forEach(btn => {
    btn.addEventListener("click", () => {
      if (state.scanInFlight) return;
      scanInput.value = btn.dataset.sample || "";
      syncClearButton();
      setOfflineMode(btn.dataset.offline === "true");
      runSingleScan();
    });
  });

  function applyScaleMeters(container) {
    const fills = container.querySelectorAll(".meter-fill[data-scale]");
    fills.forEach(el => {
      const ratio = Math.max(0, Math.min(1, Number(el.getAttribute("data-scale")) || 0));
      el.style.transform = "scaleX(" + ratio + ")";
    });
  }

  function renderScanReport(r) {
    const vFill = verdictFillClass(r.verdict);
    const catDefs = [
      ["ssrf", "抗 SSRF 安全"],
      ["brand", "品牌与高校仿冒"],
      ["lexical", "词法与同形字"],
      ["html", "页面凭据嗅探"],
      ["tls", "TLS 证书审计"],
      ["rdap", "RDAP 域名年龄"],
      ["redirect", "重定向轨迹"],
      ["feeds", "威胁情报库"]
    ];
    const scores = r.category_scores || {};
    const maxScore = Math.max(0, ...catDefs.map(([k]) => scores[k] || 0));

    const barsHtml = catDefs
      .map(([key, label]) => {
        const val = Number(scores[key] || 0);
        const ratio = Math.min(1, val / 100);
        let fillCls = "fill-empty";
        if (val > 0 && val === maxScore) {
          fillCls = r.verdict === "SAFE" ? "fill-accent" : vFill;
        } else if (val > 0) {
          fillCls = "fill-muted";
        }
        return `<div class="bar-row"><div class="bar-label">${esc(label)}</div><div class="bar-track"><div class="meter-fill ${fillCls}" data-scale="${ratio.toFixed(4)}"></div></div><div class="bar-val">+${val}</div></div>`;
      })
      .join("");

    const warnHtml =
      r.warnings && r.warnings.length
        ? `<div class="notice-bar">安全边界提示：${r.warnings.map(esc).join("；")}</div>`
        : "";

    const hopsHtml =
      r.hops && r.hops.length
        ? `<div class="hops-track">${r.hops
            .map(h => {
              const code = h.status_code ? "HTTP " + h.status_code : "中断";
              const rtype = h.redirect_type ? " · " + esc(h.redirect_type) : "";
              const err = h.error
                ? `<div class="hop-meta text-danger">${esc(h.error)}</div>`
                : "";
              return `<div class="hop-node"><div class="hop-head"><span class="code-tag">HOP-${String(
                h.hop_index
              ).padStart(2, "0")}</span><span class="hop-meta">${code}${rtype} · ${
                h.latency_ms
              } ms</span></div><div class="hop-url">${esc(
                h.url
              )}</div><div class="hop-meta">IP ${esc(h.resolved_ip || "-")}</div>${err}</div>`;
            })
            .join("")}</div>`
        : `<div class="kv-v-sans text-muted">${
            r.offline_mode
              ? "离线零发包模式下未发起网络请求。"
              : "未产生网络跳步记录（请求已前置阻断或未建立连接）。"
          }</div>`;

    const evHtml =
      r.evidences && r.evidences.length
        ? `<div class="table-wrap"><table class="responsive-table"><thead><tr><th class="col-w-id">编号</th><th class="col-w-sev">级别</th><th class="col-w-cat">维度</th><th>判定说明与证据切片</th><th class="num-col col-w-score">权重</th></tr></thead><tbody>${r.evidences
            .map(ev => {
              const art = ev.artifact
                ? `<div class="ev-artifact">${esc(ev.artifact)}</div>`
                : "";
              return `<tr><td data-label="编号"><span class="code-tag">${esc(
                ev.id
              )}</span></td><td data-label="级别"><span class="badge ${severityTone(
                ev.severity
              )}"><span class="dot"></span>${esc(
                severityZh(ev.severity)
              )}</span></td><td data-label="维度" class="text-secondary">${esc(
                catZh(ev.category)
              )}</td><td data-label="判定说明" class="cell-block"><div class="ev-title">${esc(
                ev.title
              )}</div><div class="ev-detail">${esc(
                ev.detail
              )}</div>${art}</td><td data-label="权重" class="num-col">+${ev.score}</td></tr>`;
            })
            .join("")}</tbody></table></div>`
        : '<div class="ok-bar">本次体检未命中钓鱼或恶意风险证据，链接在已开启的检查维度下表现正常。</div>';

    let perimHtml = "";
    if (r.perimeter) {
      const p = r.perimeter;
      const hcards = (p.headers || [])
        .map(hc => {
          const cls = hc.healthy
            ? "tone-safe"
            : hc.present
            ? "tone-warn"
            : "tone-neutral";
          const txt = hc.healthy ? "正常" : hc.present ? "需收紧" : "缺失";
          return `<div class="header-item"><div class="header-item-top"><span class="header-name">${esc(
            hc.name
          )}</span><span class="badge ${cls}"><span class="dot"></span>${txt}</span></div><div class="header-val">${esc(
            hc.summary || "-"
          )}</div></div>`;
        })
        .join("");

      const pf =
        p.findings && p.findings.length
          ? `<div class="table-wrap"><table class="responsive-table"><thead><tr><th class="col-w-owasp">OWASP 映射</th><th class="col-w-sev">级别</th><th>边缘安全观察与加固建议</th></tr></thead><tbody>${p.findings
              .map(f => {
                const art = f.artifact
                  ? `<div class="ev-artifact">${esc(f.artifact)}</div>`
                  : "";
                return `<tr><td data-label="OWASP"><span class="code-tag">${esc(
                  f.owasp_ref
                )}</span></td><td data-label="级别"><span class="badge ${severityTone(
                  f.severity
                )}"><span class="dot"></span>${esc(
                  severityZh(f.severity)
                )}</span></td><td data-label="观察建议" class="cell-block"><div class="ev-title">${esc(
                  f.title
                )}</div><div class="ev-detail">${esc(f.detail)}</div>${art}</td></tr>`;
              })
              .join("")}</tbody></table></div>`
          : '<div class="ok-bar">已检查的 HTTP 响应头、会话 Cookie 标志、第三方脚本 SRI 与错误面均未发现明显薄弱项。</div>';

      perimHtml = `<section class="card">
        <div class="card-head">
          <div class="card-title">OWASP Top 10:2025 被动周边安全态势</div>
          <div class="card-head-right">
            <span class="card-meta">姿态分 ${p.posture_score} / 100（独立于钓鱼风险分）</span>
            <span class="badge ${gradeTone(p.grade)}"><span class="dot"></span>评级 ${esc(
        p.grade
      )} · ${esc(gradeZh(p.grade))}</span>
          </div>
        </div>
        <div class="header-grid">${hcards}</div>
        ${pf}
        <div class="scope-note">${esc(p.unverified_scope_note)}</div>
      </section>`;
    }

    const tlsHtml = r.tls
      ? `<div class="kv-list">
          <div class="kv-row"><div class="kv-k">校验状态</div><div class="kv-v-sans">${esc(
            r.tls.verify_error ||
              (r.tls.verified ? "WebPKI 信任链验证通过" : "证书验证未通过")
          )}</div></div>
          <div class="kv-row"><div class="kv-k">证书主体</div><div class="kv-v">${esc(
            r.tls.subject_cn || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">签发机构</div><div class="kv-v-sans">${esc(
            r.tls.issuer || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">有效期</div><div class="kv-v">${esc(
            r.tls.not_before || "-"
          )} 至 ${esc(r.tls.not_after || "-")}（剩余 ${
          r.tls.days_remaining != null ? r.tls.days_remaining : "-"
        } 天）</div></div>
          <div class="kv-row"><div class="kv-k">证书链</div><div class="kv-v">${
            r.tls.chain_len
          } 级（自签名：${r.tls.self_signed ? "是" : "否"}）</div></div>
        </div>`
      : '<div class="kv-v-sans text-muted">未执行原生 TLS 审计（非 HTTPS、离线模式或连接已拦截）。</div>';

    const rdapHtml = r.rdap
      ? `<div class="kv-list divider-section">
          <div class="kv-row"><div class="kv-k">RDAP 根域</div><div class="kv-v">${esc(
            r.rdap.domain || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">注册时长</div><div class="kv-v-sans">${
            r.rdap.domain_age_days != null
              ? esc(
                  r.rdap.domain_age_days +
                    " 天（注册于 " +
                    (r.rdap.registered_at || "-") +
                    "）"
                )
              : esc(r.rdap.error || "未返回")
          }</div></div>
          <div class="kv-row"><div class="kv-k">注册商</div><div class="kv-v-sans">${esc(
            r.rdap.registrar || "-"
          )}</div></div>
        </div>`
      : "";

    const htmlBlock = r.html
      ? `<div class="kv-list">
          <div class="kv-row"><div class="kv-k">页面标题</div><div class="kv-v-sans">${esc(
            r.html.title || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">内容类型</div><div class="kv-v">${esc(
            r.html.content_type || "-"
          )}（${r.html.body_bytes} 字节）</div></div>
          <div class="kv-row"><div class="kv-k">密码输入框</div><div class="kv-v-sans">${
            r.html.has_password_input ? "检测到" : "未发现"
          }</div></div>
          <div class="kv-row"><div class="kv-k">跨域表单</div><div class="kv-v">${esc(
            (r.html.cross_domain_form_actions || []).join("，") || "无"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">隐蔽 iframe</div><div class="kv-v">${
            r.html.hidden_iframes
          } 个</div></div>
          <div class="kv-row"><div class="kv-k">可疑下载</div><div class="kv-v">${esc(
            r.html.suspicious_download || "无"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">混淆脚本</div><div class="kv-v-sans">${esc(
            (r.html.obfuscated_js_hits || []).join("；") || "未发现"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">宣称品牌</div><div class="kv-v-sans">${esc(
            (r.html.claimed_brands || []).join("、") || "无"
          )}</div></div>
        </div>`
      : '<div class="kv-v-sans text-muted">未拉取目标 HTML 文档（离线模式或已前置阻断）。</div>';

    const cov = r.coverage || {};
    const covCompleted = (cov.completed_names || [])
      .map(n => `<span class="badge tone-safe"><span class="dot"></span>${esc(n)}</span>`)
      .join("");
    const covSkipped = (cov.skipped_names || [])
      .map(n => `<span class="badge tone-neutral">${esc(n)}</span>`)
      .join("");
    const covDetailRow =
      covCompleted || covSkipped
        ? `<div class="kv-row"><div class="kv-k">覆盖明细</div><div class="coverage-tags">${covCompleted}${covSkipped}</div></div>`
        : "";

    const siteTypeRow = r.site_profile
      ? `<div class="kv-row"><div class="kv-k">网站类型</div><div class="kv-v-sans"><span class="badge tone-accent"><span class="dot"></span>${esc(
          r.site_profile.primary_type
        )}</span><span class="card-meta inline-meta-gap">置信度 ${
          r.site_profile.confidence
        }%</span></div></div>`
      : "";

    const siteProfileBlock = r.site_profile
      ? `<div class="kv-list divider-section">
          <div class="kv-row"><div class="kv-k">站点画像</div><div class="kv-v-sans">${esc(
            r.site_profile.primary_type
          )}（${r.site_profile.confidence}%）</div></div>
          <div class="kv-row"><div class="kv-k">功能标签</div><div class="kv-v-sans">${esc(
            (r.site_profile.sub_tags || []).join(" · ") || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">技术指纹</div><div class="kv-v">${esc(
            r.site_profile.tech_stack || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">站点简介</div><div class="kv-v-sans">${esc(
            r.site_profile.description || "-"
          )}</div></div>
          <div class="kv-row"><div class="kv-k">分类依据</div><div class="kv-v-sans text-secondary">${esc(
            (r.site_profile.signals || []).join("；") || "-"
          )}</div></div>
        </div>`
      : "";

    const feedsNote =
      r.feeds && r.feeds.hits && r.feeds.hits.length
        ? r.feeds.hits.map(h => h.source + "：" + h.threat).join("；")
        : r.feeds && r.feeds.notes && r.feeds.notes.length
        ? r.feeds.notes.join("；")
        : "已核验开源情报源，未命中黑名单。";

    const scoreRatio = Math.min(1, Number(r.risk_score || 0) / 100);

    return `
      ${warnHtml}
      <section class="grid-12">
        <div class="card col-5">
          <div class="card-head">
            <div class="card-title">钓鱼与恶意综合判定</div>
            <span class="badge ${verdictTone(r.verdict)}"><span class="dot"></span>${esc(
      verdictCode(r.verdict)
    )} · ${esc(verdictZh(r.verdict))}</span>
          </div>
          <div class="score-hero">
            <div class="score-num">${r.risk_score}<span class="score-max">/ 100</span></div>
            <div class="card-meta">耗时 ${r.duration_ms} ms</div>
          </div>
          <div class="meter-track"><div class="meter-fill ${vFill}" data-scale="${scoreRatio.toFixed(
      4
    )}"></div></div>
          <div class="kv-list">
            <div class="kv-row"><div class="kv-k">检测覆盖</div><div class="kv-v-sans">${esc(
              cov.summary || "-"
            )}</div></div>
            ${covDetailRow}
            ${siteTypeRow}
            <div class="kv-row"><div class="kv-k">输入链接</div><div class="kv-v">${esc(
              r.input_url
            )}</div></div>
            <div class="kv-row"><div class="kv-k">最终落点</div><div class="kv-v">${esc(
              r.final_url
            )}</div></div>
            <div class="kv-row"><div class="kv-k">有效根域</div><div class="kv-v">${esc(
              r.effective_domain || "-"
            )}</div></div>
            <div class="kv-row"><div class="kv-k">落点 IP</div><div class="kv-v">${esc(
              r.final_ip || "-"
            )}</div></div>
          </div>
        </div>
        <div class="card col-7">
          <div class="card-head">
            <div class="card-title">多维风险分值拆解</div>
            <span class="card-meta">命中 ${(r.evidences || []).length} 条去重证据</span>
          </div>
          <div class="bar-list">${barsHtml}</div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div class="card-title">重定向跳转轨迹链</div>
          <span class="card-meta">共 ${(r.hops || []).length} 跳</span>
        </div>
        ${hopsHtml}
      </section>

      <section class="card">
        <div class="card-head">
          <div class="card-title">可解释证据链明细</div>
          <span class="card-meta">按风险权重降序排列</span>
        </div>
        ${evHtml}
      </section>

      ${perimHtml}

      <section class="grid-12">
        <div class="card col-6">
          <div class="card-head"><div class="card-title">TLS 证书链与 RDAP 档案</div></div>
          ${tlsHtml}
          ${rdapHtml}
        </div>
        <div class="card col-6">
          <div class="card-head"><div class="card-title">HTML 静态审计、站点画像与情报</div></div>
          ${htmlBlock}
          ${siteProfileBlock}
          <div class="kv-list divider-section">
            <div class="kv-row"><div class="kv-k">情报核验</div><div class="kv-v-sans">${esc(
              feedsNote
            )}</div></div>
          </div>
        </div>
      </section>
    `;
  }

  async function runSingleScan() {
    if (state.scanInFlight) return;
    const url = scanInput.value.trim();
    if (!url) {
      scanFeedback.innerHTML = '<div class="err-bar" role="alert">请输入待体检的网址</div>';
      scanInput.focus();
      return;
    }

    state.scanInFlight = true;
    const controller = new AbortController();
    state.scanController = controller;

    scanBtn.disabled = true;
    scanBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>体检中</span>';
    if (scanCancelBtn) scanCancelBtn.classList.remove("hidden");
    scanFeedback.innerHTML = "";
    scanReportAction.innerHTML = "";

    try {
      const payload = {
        url,
        offline: state.offline,
        include_perimeter: document.getElementById("opt-perimeter").checked,
        use_system_proxy: !state.offline && Boolean(optUseProxy && optUseProxy.checked),
        timeout_secs: 6
      };
      const res = await api("POST", "/api/scan", payload, {
        controller,
        timeoutMs: 45000
      });
      scanResult.innerHTML = renderScanReport(res.report);
      window.requestAnimationFrame(() => applyScaleMeters(scanResult));

      if (res.report_file) {
        const previewBtn = document.createElement("button");
        previewBtn.type = "button";
        previewBtn.className = "btn btn-secondary";
        previewBtn.textContent = "预览归档报告";
        previewBtn.addEventListener("click", () => openReportDrawer(res.report_file));
        scanReportAction.appendChild(previewBtn);
      }
      refreshStatus();
    } catch (e) {
      if (e && e.cancelled) {
        scanFeedback.innerHTML = '<div class="notice-bar">已取消本次检测请求。</div>';
      } else {
        scanFeedback.innerHTML =
          '<div class="err-bar" role="alert">检测失败：' + esc(e.message) + "</div>";
      }
    } finally {
      state.scanInFlight = false;
      state.scanController = null;
      scanBtn.disabled = false;
      scanBtn.textContent = "开始体检";
      if (scanCancelBtn) scanCancelBtn.classList.add("hidden");
    }
  }

  if (scanBtn) scanBtn.addEventListener("click", runSingleScan);
  if (scanCancelBtn) {
    scanCancelBtn.addEventListener("click", () => {
      if (state.scanController) state.scanController.abort();
    });
  }
  if (scanInput) {
    scanInput.addEventListener("keydown", e => {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault();
        if (!state.scanInFlight) runSingleScan();
      }
    });
  }

  /* 批量扫描 */
  const batchInput = document.getElementById("batch-input");
  const batchCountHint = document.getElementById("batch-count-hint");
  const batchFile = document.getElementById("batch-file-input");
  const batchBtn = document.getElementById("batch-submit-btn");
  const batchCancelBtn = document.getElementById("batch-cancel-btn");
  const batchUseProxy = document.getElementById("batch-use-proxy");

  function parseBatchUrls(rawText) {
    return String(rawText || "")
      .replace(/^\uFEFF/, "")
      .split(/\r?\n/)
      .map(s => s.replace(/^\uFEFF/, "").trim())
      .filter(s => s && !s.startsWith("#"));
  }

  function updateBatchCountHint() {
    if (!batchInput || !batchCountHint) return;
    const urls = parseBatchUrls(batchInput.value);
    const bytes = utf8ByteLen(batchInput.value);
    if (urls.length > MAX_BATCH_URLS) {
      batchCountHint.textContent =
        "当前共 " +
        urls.length +
        " 条有效网址，超出上限 " +
        MAX_BATCH_URLS +
        " 条（提交时将仅扫描前 200 条）";
    } else if (bytes > MAX_REQUEST_BYTES) {
      batchCountHint.textContent =
        "当前内容约 " +
        Math.ceil(bytes / 1024) +
        " KiB，已超出单次请求体上限 240 KiB，请分批提交";
    } else {
      batchCountHint.textContent =
        "当前已输入 " + urls.length + " 条有效网址（上限 " + MAX_BATCH_URLS + " 条）";
    }
  }

  if (batchInput) batchInput.addEventListener("input", updateBatchCountHint);

  const batchImportBtn = document.getElementById("batch-import-btn");
  if (batchImportBtn && batchFile) {
    batchImportBtn.addEventListener("click", () => batchFile.click());
    batchFile.addEventListener("change", async () => {
      const file = batchFile.files && batchFile.files[0];
      if (!file) return;
      batchInput.value = await file.text();
      updateBatchCountHint();
      batchFile.value = "";
    });
  }

  if (batchCancelBtn) {
    batchCancelBtn.addEventListener("click", () => {
      if (state.batchController) state.batchController.abort();
    });
  }

  if (batchBtn) {
    batchBtn.addEventListener("click", async () => {
      if (state.batchInFlight) return;
      const allUrls = parseBatchUrls(batchInput.value);
      const fb = document.getElementById("batch-feedback");
      const out = document.getElementById("batch-result");
      const act = document.getElementById("batch-report-action");

      if (!allUrls.length) {
        fb.innerHTML = '<div class="err-bar" role="alert">请先输入或导入至少 1 条有效 URL</div>';
        return;
      }

      const truncated = allUrls.length > MAX_BATCH_URLS;
      const urls = allUrls.slice(0, MAX_BATCH_URLS);
      const offline = Boolean(batchOfflineCheck && batchOfflineCheck.checked);
      const payload = {
        urls,
        offline,
        use_system_proxy: !offline && Boolean(batchUseProxy && batchUseProxy.checked),
        concurrency: 16
      };

      const payloadBytes = utf8ByteLen(JSON.stringify(payload));
      if (payloadBytes > MAX_REQUEST_BYTES) {
        fb.innerHTML =
          '<div class="err-bar" role="alert">当前请求体大小约 ' +
          Math.ceil(payloadBytes / 1024) +
          " KiB，超过单次 240 KiB 上限，请减少单批 URL 数量或剔除超长参数后重试。</div>";
        return;
      }

      state.batchInFlight = true;
      const controller = new AbortController();
      state.batchController = controller;
      batchBtn.disabled = true;
      batchBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>并发扫描中</span>';
      if (batchCancelBtn) batchCancelBtn.classList.remove("hidden");
      fb.innerHTML = truncated
        ? '<div class="notice-bar">共检测到 ' +
          allUrls.length +
          " 条网址，超出单次 200 条上限，已自动截取前 200 条进行扫描。</div>"
        : "";
      act.innerHTML = "";

      try {
        const res = await api("POST", "/api/batch", payload, {
          controller,
          timeoutMs: 120000
        });
        const b = res.batch;
        if (res.report_file) {
          const previewBtn = document.createElement("button");
          previewBtn.type = "button";
          previewBtn.className = "btn btn-secondary";
          previewBtn.textContent = "预览批量归档报告";
          previewBtn.addEventListener("click", () => openReportDrawer(res.report_file));
          act.appendChild(previewBtn);
        }

        const unavailableCount = (b.unreachable_count || 0) + (b.invalid_count || 0);
        const rows = (b.reports || [])
          .map((r, i) => {
            const reason =
              r.evidences && r.evidences[0] ? r.evidences[0].title : "未命中风险特征";
            const pBadge = r.perimeter
              ? `<span class="badge ${gradeTone(
                  r.perimeter.grade
                )}"><span class="dot"></span>${esc(r.perimeter.grade)}</span>`
              : '<span class="card-meta">-</span>';
            return `<tr><td data-label="序号"><span class="code-tag">#${String(i + 1).padStart(
              3,
              "0"
            )}</span></td><td data-label="判定"><span class="badge ${verdictTone(
              r.verdict
            )}"><span class="dot"></span>${esc(
              verdictZh(r.verdict)
            )}</span></td><td data-label="风险分" class="num-col">${
              r.risk_score
            }/100</td><td data-label="周边">${pBadge}</td><td data-label="目标 URL" class="kv-v cell-block">${esc(
              r.input_url
            )}</td><td data-label="首要依据" class="ev-detail cell-block">${esc(
              reason
            )}</td><td data-label="耗时" class="num-col">${r.duration_ms} ms</td></tr>`;
          })
          .join("");

        out.innerHTML = `
          <div class="stats-4 stats-stack">
            <div class="stat-card"><div class="stat-label">总计扫描</div><div class="stat-val">${
              b.total
            }</div><div class="stat-sub">耗时 ${b.total_duration_ms} ms · ${b.throughput_urls_per_sec.toFixed(
          1
        )} URLs/s</div></div>
            <div class="stat-card"><div class="stat-label">未发现风险</div><div class="stat-val stat-val-safe">${
              b.safe_count
            }</div><div class="stat-sub">可疑 ${b.suspicious_count} 条</div></div>
            <div class="stat-card"><div class="stat-label">高危与极高危</div><div class="stat-val stat-val-danger">${
              b.high_count + b.critical_count
            }</div><div class="stat-sub">SSRF 拦截 ${b.blocked_count} 条</div></div>
            <div class="stat-card"><div class="stat-label">无法检测与无效</div><div class="stat-val stat-val-warn">${unavailableCount}</div><div class="stat-sub">P50 ${
              b.p50_ms
            } ms · P95 ${b.p95_ms} ms</div></div>
          </div>
          <div class="card">
            <div class="card-head"><div class="card-title">批量检测明细</div><span class="card-meta">${
              b.total
            } 条结果</span></div>
            <div class="table-wrap"><table class="responsive-table"><thead><tr><th class="col-w-id">序号</th><th class="col-w-verdict">判定</th><th class="num-col col-w-score">风险分</th><th class="col-w-perim">周边</th><th>目标 URL</th><th>首要命中依据</th><th class="num-col col-w-score">耗时</th></tr></thead><tbody>${rows}</tbody></table></div>
          </div>`;
        refreshStatus();
      } catch (e) {
        if (e && e.cancelled) {
          fb.innerHTML = '<div class="notice-bar">已取消本次批量扫描。</div>';
        } else {
          fb.innerHTML =
            '<div class="err-bar" role="alert">批量扫描失败：' + esc(e.message) + "</div>";
        }
      } finally {
        state.batchInFlight = false;
        state.batchController = null;
        batchBtn.disabled = false;
        batchBtn.textContent = "开始批量扫描";
        if (batchCancelBtn) batchCancelBtn.classList.add("hidden");
      }
    });
  }

  /* 基准评测 */
  const evalBtn = document.getElementById("eval-run-btn");
  if (evalBtn) {
    evalBtn.addEventListener("click", async () => {
      if (state.evalInFlight) return;
      const fb = document.getElementById("eval-feedback");
      const out = document.getElementById("eval-result");
      state.evalInFlight = true;
      evalBtn.disabled = true;
      evalBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>评测中</span>';
      fb.innerHTML = "";
      try {
        const s = await api("POST", "/api/eval", undefined, { timeoutMs: 60000 });
        const ssrfPct =
          s.ssrf_blocked_total > 0
            ? ((s.ssrf_blocked_correct / s.ssrf_blocked_total) * 100).toFixed(1)
            : "100.0";
        const missesHtml =
          s.misses && s.misses.length
            ? '<div class="notice-bar bar-gap-top">偏差项：' +
              s.misses.map(esc).join("；") +
              "</div>"
            : '<div class="ok-bar bar-gap-top">全部 ' +
              s.total_samples +
              " 条基准样本零误差通过。</div>";
        out.innerHTML = `
          <div class="stats-4 stats-stack">
            <div class="stat-card"><div class="stat-label">Precision 精确率</div><div class="stat-val stat-val-safe">${(
              s.precision * 100
            ).toFixed(1)}%</div><div class="stat-sub">FPR 误报率 ${(
          s.fpr * 100
        ).toFixed(1)}%</div></div>
            <div class="stat-card"><div class="stat-label">Recall 召回率</div><div class="stat-val stat-val-safe">${(
              s.recall * 100
            ).toFixed(1)}%</div><div class="stat-sub">F1 分数 ${(
          s.f1 * 100
        ).toFixed(1)}%</div></div>
            <div class="stat-card"><div class="stat-label">抗 SSRF 阻断率</div><div class="stat-val stat-val-accent">${ssrfPct}%</div><div class="stat-sub">${
          s.ssrf_blocked_correct
        } / ${s.ssrf_blocked_total} 全部拦截</div></div>
            <div class="stat-card"><div class="stat-label">离线吞吐（URLs/s）</div><div class="stat-val">${Math.round(
              s.throughput_urls_per_sec
            ).toLocaleString()}</div><div class="stat-sub">P50 ${s.p50_us} μs · P95 ${
          s.p95_us
        } μs</div></div>
          </div>
          <div class="card">
            <div class="card-head"><div class="card-title">混淆矩阵与耗时摘要</div><span class="card-meta">总耗时 ${s.total_ms.toFixed(
              2
            )} ms</span></div>
            <div class="kv-list">
              <div class="kv-row"><div class="kv-k">真正例 TP</div><div class="kv-v">${
                s.tp
              }</div></div>
              <div class="kv-row"><div class="kv-k">假正例 FP</div><div class="kv-v">${
                s.fp
              }</div></div>
              <div class="kv-row"><div class="kv-k">真负例 TN</div><div class="kv-v">${
                s.tn
              }</div></div>
              <div class="kv-row"><div class="kv-k">假负例 FN</div><div class="kv-v">${
                s.fn_count
              }</div></div>
            </div>
            ${missesHtml}
          </div>`;
      } catch (e) {
        fb.innerHTML = '<div class="err-bar" role="alert">评测失败：' + esc(e.message) + "</div>";
      } finally {
        state.evalInFlight = false;
        evalBtn.disabled = false;
        evalBtn.textContent = "运行基准评测";
      }
    });
  }

  /* 威胁情报库更新 */
  const feedsBtn = document.getElementById("feeds-update-btn");
  if (feedsBtn) {
    feedsBtn.addEventListener("click", async () => {
      if (state.feedsInFlight) return;
      const fb = document.getElementById("feeds-feedback");
      state.feedsInFlight = true;
      feedsBtn.disabled = true;
      feedsBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>拉取多源情报中</span>';
      fb.innerHTML = "";
      try {
        const res = await api("POST", "/api/update-feeds", undefined, { timeoutMs: 90000 });
        const parts = (res.source_counts || [])
          .map(([name, n]) => name + "：" + Number(n).toLocaleString() + " 条")
          .join("，");
        const warn =
          res.warnings && res.warnings.length
            ? '<div class="notice-bar bar-gap-top">' + res.warnings.map(esc).join("；") + "</div>"
            : "";
        fb.innerHTML =
          '<div class="ok-bar">更新完成并已热重载到内存索引：共写入 ' +
          Number(res.total_entries || 0).toLocaleString() +
          " 条活跃记录（" +
          esc(parts) +
          "）。</div>" +
          warn;
        refreshStatus();
      } catch (e) {
        fb.innerHTML =
          '<div class="err-bar" role="alert">情报库更新失败：' + esc(e.message) + "</div>";
      } finally {
        state.feedsInFlight = false;
        feedsBtn.disabled = false;
        feedsBtn.textContent = "立即更新情报库";
      }
    });
  }

  /* 历史报告列表（点击通过页内抽屉预览，彻底消除 target=_blank 403/失效问题） */
  async function loadReports() {
    const box = document.getElementById("reports-container");
    if (!box) return;
    try {
      const res = await api("GET", "/api/reports", undefined, { timeoutMs: 15000 });
      const list = res.reports || [];
      if (!list.length) {
        box.innerHTML =
          '<div class="empty-box">暂无历史体检报告，完成一次检测后会自动归档于此。</div>';
        return;
      }
      const rows = list
        .map(item => {
          const kb = (item.size_bytes / 1024).toFixed(1);
          return `<tr><td data-label="报告文件" class="kv-v cell-block">${esc(
            item.name
          )}</td><td data-label="生成时间" class="mono text-secondary">${esc(
            item.modified_at
          )}</td><td data-label="大小" class="num-col">${kb} KB</td><td data-label="操作" class="num-col"><button class="btn btn-secondary btn-compact btn-preview" type="button" data-report-file="${esc(
            item.name
          )}">预览报告</button></td></tr>`;
        })
        .join("");

      box.innerHTML = `<div class="table-wrap"><table class="responsive-table"><thead><tr><th>报告文件名</th><th class="col-w-time">生成时间</th><th class="num-col col-w-size">大小</th><th class="num-col col-w-act">操作</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      box.querySelectorAll("button[data-report-file]").forEach(btn => {
        btn.addEventListener("click", () => openReportDrawer(btn.getAttribute("data-report-file")));
      });
    } catch (e) {
      box.innerHTML =
        '<div class="err-bar" role="alert">加载历史报告失败：' + esc(e.message) + "</div>";
    }
  }

  const reportsRefreshBtn = document.getElementById("reports-refresh-btn");
  if (reportsRefreshBtn) reportsRefreshBtn.addEventListener("click", loadReports);

  /* 对外稳定钩子：承接 Android WebView evaluateJavascript 或 URL 分享参数 */
  function openSharedUrl(url, autoScan) {
    const cleaned = String(url || "").trim();
    if (!cleaned || !scanInput) return;
    closeReportDrawer();
    closeShutdownModal();
    switchView("scan");
    scanInput.value = cleaned;
    syncClearButton();
    if (autoScan !== false && !state.scanInFlight) {
      runSingleScan();
    }
  }

  window.phishprobeOpenUrl = openSharedUrl;
  window.__phishprobeOpenSharedUrl = openSharedUrl;

  // 解析冷启动携带的 ?url= 参数并清理地址栏
  const initParams = new URLSearchParams(window.location.search);
  const initUrl = initParams.get("url");
  refreshStatus();

  if (initUrl && initUrl.trim()) {
    try {
      const cleanParams = new URLSearchParams();
      if (initParams.get("embedded") === "android") {
        cleanParams.set("embedded", "android");
      }
      const nextSearch = cleanParams.toString();
      window.history.replaceState(null, "", nextSearch ? "/?" + nextSearch : "/");
    } catch (e) {}
    openSharedUrl(initUrl.trim(), true);
  }
})();

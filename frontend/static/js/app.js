/**
 * frontend/static/js/app.js — Core UI controller for Telemetry Dashboard.
 * 
 * Rules:
 * - Zero innerHTML assignments. All dynamic data is escaped via textContent.
 * - Auto-refresh every 15s; paused when document.hidden is true.
 * - Handles offline state gracefully (no blank screen).
 * - Theme remembered in localStorage inside try/catch.
 */

(function () {
  "use strict";

  // Application State
  const state = {
    currentPage: "overview",
    devices: [],
    selectedDevice: "",
    alerts: [],
    selectedAlertId: null,
    metricsRange: "1h",
    is3DViewActive: false,
    lastUpdatedSecondsAgo: 0,
    refreshIntervalId: null,
    tickerIntervalId: null,
    ribbonAnimFrameId: null,
    ribbonAngle: 0.4,
  };

  // Helper: DOM Element clearing without innerHTML
  function clearElement(el) {
    if (!el) return;
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  // Theme Management (localStorage inside try/catch)
  function initTheme() {
    let savedTheme = "dark";
    try {
      const stored = localStorage.getItem("telemetry_theme");
      if (stored === "light" || stored === "dark") {
        savedTheme = stored;
      }
    } catch {
      // localStorage unavailable (e.g. privacy mode)
    }

    applyTheme(savedTheme);

    const toggleBtn = document.getElementById("theme-toggle-btn");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        const isLight = document.body.classList.contains("theme-light");
        const nextTheme = isLight ? "dark" : "light";
        applyTheme(nextTheme);
        try {
          localStorage.setItem("telemetry_theme", nextTheme);
        } catch {}
      });
    }
  }

  function applyTheme(theme) {
    const labelEl = document.getElementById("theme-label");
    if (theme === "light") {
      document.body.classList.remove("theme-dark");
      document.body.classList.add("theme-light");
      if (labelEl) labelEl.textContent = "Dark Theme";
    } else {
      document.body.classList.remove("theme-light");
      document.body.classList.add("theme-dark");
      if (labelEl) labelEl.textContent = "Light Theme";
    }
  }

  // Offline State Management
  function setOfflineState(isOffline) {
    const banner = document.getElementById("offline-banner");
    const dot = document.getElementById("live-dot");
    if (banner) {
      if (isOffline) {
        banner.classList.remove("hidden");
      } else {
        banner.classList.add("hidden");
      }
    }
    if (dot) {
      if (isOffline) {
        dot.classList.add("offline");
      } else {
        dot.classList.remove("offline");
      }
    }
  }

  // Safe API Fetch wrapper
  async function apiFetch(endpoint) {
    try {
      const resp = await fetch(endpoint, {
        headers: { Accept: "application/json" },
      });
      if (resp.status === 502) {
        setOfflineState(true);
        return null;
      }
      if (!resp.ok) {
        return null;
      }
      setOfflineState(false);
      return await resp.json();
    } catch {
      setOfflineState(true);
      return null;
    }
  }

  // Navigation Controller
  function initNavigation() {
    const navButtons = document.querySelectorAll(".nav-link");
    navButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const targetPage = btn.getAttribute("data-page");
        if (targetPage) {
          switchPage(targetPage);
        }
      });
    });
  }

  function switchPage(pageName) {
    state.currentPage = pageName;

    // Update nav links active state
    const navButtons = document.querySelectorAll(".nav-link");
    navButtons.forEach(function (btn) {
      if (btn.getAttribute("data-page") === pageName) {
        btn.classList.add("active");
      } else {
        btn.classList.remove("active");
      }
    });

    // Update visible page section
    const sections = document.querySelectorAll(".page-section");
    sections.forEach(function (sec) {
      if (sec.id === "page-" + pageName) {
        sec.classList.remove("hidden");
        sec.classList.add("active");
      } else {
        sec.classList.add("hidden");
        sec.classList.remove("active");
      }
    });

    // Update Topbar Title
    const titleEl = document.getElementById("page-title");
    if (titleEl) {
      const titles = {
        overview: "Overview",
        alerts: "Alerts & Triage Stepper",
        metrics: "Telemetry Metrics",
        settings: "Settings & Privacy",
      };
      titleEl.textContent = titles[pageName] || "Dashboard";
    }

    // Refresh data for current page
    loadCurrentPageData();
  }

  // Auto Refresh Controller (15s interval, paused on tab hidden)
  function initAutoRefresh() {
    const statusEl = document.getElementById("refresh-status");

    // Ticker increments seconds ago label every 1s
    state.tickerIntervalId = setInterval(function () {
      if (!document.hidden) {
        state.lastUpdatedSecondsAgo += 1;
        if (statusEl) {
          statusEl.textContent = "Updated " + state.lastUpdatedSecondsAgo + "s ago";
        }
      }
    }, 1000);

    // Fetch data every 15s
    state.refreshIntervalId = setInterval(function () {
      if (!document.hidden) {
        loadCurrentPageData();
      }
    }, 15000);

    // Visibility change listener: pause refresh when tab hidden
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        loadCurrentPageData();
      }
    });
  }

  function resetUpdatedCounter() {
    state.lastUpdatedSecondsAgo = 0;
    const statusEl = document.getElementById("refresh-status");
    if (statusEl) {
      statusEl.textContent = "Updated 0s ago";
    }
  }

  // Data Loading Dispatcher
  async function loadCurrentPageData() {
    resetUpdatedCounter();
    if (state.currentPage === "overview") {
      await loadOverviewData();
    } else if (state.currentPage === "alerts") {
      await loadAlertsData();
    } else if (state.currentPage === "metrics") {
      await loadMetricsData();
    } else if (state.currentPage === "settings") {
      await loadSettingsData();
    }
  }

  // ============================================================================
  // PAGE 1: OVERVIEW CONTROLLER
  // ============================================================================
  async function loadOverviewData() {
    // 1. Fetch Global Health Strip from /api/triage/health
    const health = await apiFetch("/api/triage/health");
    if (health) {
      const elPending = document.getElementById("stat-outbox-pending");
      const elDead = document.getElementById("stat-outbox-dead");
      const elBlind = document.getElementById("stat-blind-spots");
      const elHigh = document.getElementById("stat-alerts-high");
      const elMed = document.getElementById("stat-alerts-medium");

      if (elPending) elPending.textContent = String(health.alert_outbox_pending || 0);
      if (elDead) elDead.textContent = String(health.alert_outbox_dead || 0);
      if (elBlind) elBlind.textContent = String(health.blind_spot_windows || 0);

      const sevCounts = health.alert_counts_by_severity || {};
      if (elHigh) elHigh.textContent = String(sevCounts.high || 0);
      if (elMed) elMed.textContent = String(sevCounts.medium || 0);
    }

    // 2. Fetch registered devices from /api/devices
    const devicesList = await apiFetch("/api/devices");
    state.devices = Array.isArray(devicesList) ? devicesList : [];

    const badgeEl = document.getElementById("device-count-badge");
    if (badgeEl) {
      badgeEl.textContent = state.devices.length + " device" + (state.devices.length === 1 ? "" : "s");
    }

    const grid = document.getElementById("device-cards-grid");
    if (!grid) return;
    clearElement(grid);

    if (state.devices.length === 0) {
      const emptyCard = document.createElement("div");
      emptyCard.className = "card";
      emptyCard.style.padding = "24px";
      emptyCard.style.color = "var(--text-muted)";
      emptyCard.textContent = "No devices currently registered.";
      grid.appendChild(emptyCard);
      return;
    }

    // Populate each device card with real metrics from /api/telemetry/latest
    for (let i = 0; i < state.devices.length; i++) {
      const dev = state.devices[i];
      const devId = dev.device_id || "unknown";

      const card = document.createElement("div");
      card.className = "device-card";

      // Card Header
      const header = document.createElement("div");
      header.className = "device-card-header";

      const idText = document.createElement("span");
      idText.className = "device-id-text";
      idText.textContent = devId;

      const badge = document.createElement("span");
      badge.className = "status-badge offline";
      badge.textContent = "OFFLINE";

      header.appendChild(idText);
      header.appendChild(badge);
      card.appendChild(header);

      // Card Stats Box
      const statsBox = document.createElement("div");
      statsBox.className = "device-card-stats";

      const row1 = document.createElement("div");
      row1.className = "dev-stat-row";
      const lbl1 = document.createElement("span");
      lbl1.className = "dev-stat-lbl";
      lbl1.textContent = "Samples (1h)";
      const val1 = document.createElement("span");
      val1.className = "dev-stat-val";
      val1.textContent = "Calculating...";
      row1.appendChild(lbl1);
      row1.appendChild(val1);

      const row2 = document.createElement("div");
      row2.className = "dev-stat-row";
      const lbl2 = document.createElement("span");
      lbl2.className = "dev-stat-lbl";
      lbl2.textContent = "Last Sample Age";
      const val2 = document.createElement("span");
      val2.className = "dev-stat-val";
      val2.textContent = "None";
      row2.appendChild(lbl2);
      row2.appendChild(val2);

      statsBox.appendChild(row1);
      statsBox.appendChild(row2);
      card.appendChild(statsBox);

      // Card Alert Strip
      const alertStrip = document.createElement("div");
      alertStrip.className = "device-card-alert-strip";
      alertStrip.textContent = "Checking alerts...";
      card.appendChild(alertStrip);

      grid.appendChild(card);

      // Fetch latest telemetry to populate real status and sample age
      apiFetch("/api/telemetry/latest?device=" + encodeURIComponent(devId)).then(function (latest) {
        if (latest) {
          const status = latest.status || "offline";
          badge.className = "status-badge " + status;
          badge.textContent = status.toUpperCase();

          const ageSec = latest.age_seconds !== undefined ? latest.age_seconds : null;
          val2.textContent = ageSec !== null ? ageSec + "s ago" : "unknown";

          // Calculate approximate samples in last hour: 3600 / interval_s if online
          const interval = latest.interval_s || 15;
          const expected1h = Math.round(3600 / interval);
          val1.textContent = status === "online" ? "~" + expected1h : "0";
        } else {
          badge.className = "status-badge offline";
          badge.textContent = "OFFLINE";
          val2.textContent = "No samples";
          val1.textContent = "0";
        }
      });

      // Fetch last alert for this device
      apiFetch("/api/alerts?device=" + encodeURIComponent(devId) + "&limit=1").then(function (alerts) {
        if (Array.isArray(alerts) && alerts.length > 0) {
          const a = alerts[0];
          alertStrip.classList.add("has-alert");
          const sev = a.severity || "info";
          const time = a.last_seen || "recently";
          alertStrip.textContent = "Alert: " + sev.toUpperCase() + " (" + (a.verdict || "unclassified") + ") at " + time;
        } else {
          alertStrip.classList.remove("has-alert");
          alertStrip.textContent = "No recent alerts recorded.";
        }
      });
    }
  }

  // ============================================================================
  // PAGE 2: ALERTS & TRIAGE STEPPER CONTROLLER
  // ============================================================================
  async function loadAlertsData() {
    // Populate device filter select if needed
    const filterDevSelect = document.getElementById("filter-device");
    if (filterDevSelect && filterDevSelect.children.length <= 1) {
      state.devices.forEach(function (d) {
        const opt = document.createElement("option");
        opt.value = d.device_id;
        opt.textContent = d.device_id;
        filterDevSelect.appendChild(opt);
      });
    }

    const sevFilter = document.getElementById("filter-severity");
    const devFilter = document.getElementById("filter-device");
    const timeFilter = document.getElementById("filter-time");

    let url = "/api/alerts?limit=100";
    if (sevFilter && sevFilter.value !== "all") {
      url += "&severity=" + encodeURIComponent(sevFilter.value);
    }
    if (devFilter && devFilter.value !== "all") {
      url += "&device=" + encodeURIComponent(devFilter.value);
    }
    if (timeFilter && timeFilter.value !== "all") {
      // Calculate since ISO string
      const now = new Date();
      if (timeFilter.value === "1h") {
        url += "&since=" + encodeURIComponent(new Date(now.getTime() - 3600000).toISOString());
      } else if (timeFilter.value === "24h") {
        url += "&since=" + encodeURIComponent(new Date(now.getTime() - 86400000).toISOString());
      } else if (timeFilter.value === "7d") {
        url += "&since=" + encodeURIComponent(new Date(now.getTime() - 7 * 86400000).toISOString());
      }
    }

    const alertsData = await apiFetch(url);
    state.alerts = Array.isArray(alertsData) ? alertsData : [];

    renderAlertsTable();
  }

  function renderAlertsTable() {
    const tbody = document.getElementById("alerts-tbody");
    if (!tbody) return;
    clearElement(tbody);

    if (state.alerts.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.style.textAlign = "center";
      td.style.padding = "24px";
      td.style.color = "var(--text-muted)";
      td.textContent = "No alerts found matching filter criteria.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    state.alerts.forEach(function (alertItem) {
      const tr = document.createElement("tr");
      tr.className = "alert-row";
      tr.setAttribute("tabindex", "0");
      tr.setAttribute("role", "button");
      tr.setAttribute("aria-label", "Inspect alert #" + alertItem.id);

      if (state.selectedAlertId === alertItem.id) {
        tr.classList.add("selected");
      }

      // ID
      const tdId = document.createElement("td");
      tdId.textContent = "#" + alertItem.id;
      tr.appendChild(tdId);

      // Device
      const tdDev = document.createElement("td");
      tdDev.textContent = alertItem.device_id || "none";
      tr.appendChild(tdDev);

      // Severity (icon + text, never colour alone)
      const tdSev = document.createElement("td");
      const badge = document.createElement("span");
      const sev = (alertItem.severity || "none").toLowerCase();
      badge.className = "severity-badge " + sev;

      const icons = {
        critical: "\u25CF",
        high: "\u25CF",
        medium: "\u25B2",
        low: "\u25C6",
        none: "\u25CB",
      };
      const iconSpan = document.createElement("span");
      iconSpan.setAttribute("aria-hidden", "true");
      iconSpan.textContent = (icons[sev] || "\u25CF") + " ";
      badge.appendChild(iconSpan);

      const sevText = document.createTextNode(sev.toUpperCase());
      badge.appendChild(sevText);
      tdSev.appendChild(badge);
      tr.appendChild(tdSev);

      // Verdict
      const tdVerdict = document.createElement("td");
      tdVerdict.textContent = alertItem.verdict || "unclassified";
      tr.appendChild(tdVerdict);

      // Last Seen
      const tdTime = document.createElement("td");
      tdTime.textContent = alertItem.last_seen || "none";
      tr.appendChild(tdTime);

      // Count
      const tdCount = document.createElement("td");
      tdCount.textContent = String(alertItem.count || 1);
      tr.appendChild(tdCount);

      // Interaction listeners
      function selectRow() {
        state.selectedAlertId = alertItem.id;
        const allRows = tbody.querySelectorAll(".alert-row");
        allRows.forEach(function (r) { r.classList.remove("selected"); });
        tr.classList.add("selected");
        loadAlertExplainDetails(alertItem.id);
      }

      tr.addEventListener("click", selectRow);
      tr.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectRow();
        }
      });

      tbody.appendChild(tr);
    });

    // Automatically inspect first alert if none selected
    if (state.selectedAlertId === null && state.alerts.length > 0) {
      state.selectedAlertId = state.alerts[0].id;
      loadAlertExplainDetails(state.selectedAlertId);
      const firstRow = tbody.querySelector(".alert-row");
      if (firstRow) firstRow.classList.add("selected");
    }
  }

  // Load and render 5-step triage cascade stepper
  async function loadAlertExplainDetails(alertId) {
    const alertData = await apiFetch("/api/alerts/" + alertId);
    if (!alertData) return;

    const titleEl = document.getElementById("detail-alert-title");
    const metaEl = document.getElementById("detail-alert-meta");

    if (titleEl) {
      titleEl.textContent = "Alert #" + alertData.id + " \u2014 " + (alertData.verdict || "unclassified");
    }
    if (metaEl) {
      metaEl.textContent = "Device: " + alertData.device_id + " | First: " + alertData.first_seen + " | Last: " + alertData.last_seen + " | Seen: " + alertData.count + "x";
    }

    const steps = alertData.explain_steps || [];
    const verdict = alertData.verdict || "";

    // Stepper mapping: 5 steps fixed order:
    // 0: Normal user activity
    // 1: Your apps
    // 2: Windows/software
    // 3: Network
    // 4: Cyber-threat
    const stepNames = ["user activity", "your apps", "windows/software", "network", "verdict"];

    // Identify stopping step index where cascade stopped
    let stoppingIndex = 4; // default verdict / cyber-threat
    if (verdict === "explained_user") {
      stoppingIndex = 0;
    } else if (verdict === "explained_app") {
      stoppingIndex = 1;
    } else if (verdict === "explained_os") {
      stoppingIndex = 2;
    } else if (verdict === "network_suspicious") {
      stoppingIndex = 3;
    } else if (verdict === "unexplained_threat" || verdict === "unexplained_no_network") {
      stoppingIndex = 4;
    }

    for (let idx = 0; idx < 5; idx++) {
      const stepEl = document.getElementById("step-" + idx);
      const badgeEl = document.getElementById("badge-" + idx);
      const descEl = document.getElementById("desc-" + idx);
      if (!stepEl || !badgeEl || !descEl) continue;

      // Reset classes
      stepEl.className = "stepper-step";

      // Match step from server explain_steps
      const matched = steps.find(function (s) {
        return s.step && s.step.toLowerCase() === stepNames[idx];
      });

      const outcome = matched ? matched.outcome : "pending";
      const reason = matched ? matched.reason : "Step outcome pending.";

      if (idx < stoppingIndex) {
        // Earlier steps that passed/ruled out
        stepEl.classList.add("passed");
        badgeEl.textContent = "RULED OUT";
        descEl.textContent = reason;
      } else if (idx === stoppingIndex) {
        // Step where cascade stopped and verdict reached
        stepEl.classList.add("stopped");
        badgeEl.textContent = outcome.toUpperCase();
        descEl.textContent = reason;
      } else {
        // Subsequent steps not reached
        stepEl.classList.add("not-reached");
        badgeEl.textContent = "NOT REACHED";
        descEl.textContent = "Cascade resolved at previous step; this check was not evaluated.";
      }

      if (outcome === "could_not_check") {
        stepEl.className = "stepper-step could-not-check";
        badgeEl.textContent = "COULD NOT CHECK";
        descEl.textContent = reason;
      }
    }
  }

  // Bind filter change listeners
  const filterInputs = ["filter-severity", "filter-device", "filter-time"];
  filterInputs.forEach(function (id) {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener("change", function () {
        loadAlertsData();
      });
    }
  });

  // ============================================================================
  // PAGE 3: METRICS & CHARTS CONTROLLER
  // ============================================================================
  async function loadMetricsData() {
    const devSelect = document.getElementById("metrics-device-select");
    if (!devSelect) return;

    // Populate device options if empty
    if (devSelect.children.length === 0) {
      if (state.devices.length === 0) {
        const devList = await apiFetch("/api/devices");
        state.devices = Array.isArray(devList) ? devList : [];
      }
      state.devices.forEach(function (d) {
        const opt = document.createElement("option");
        opt.value = d.device_id;
        opt.textContent = d.device_id;
        devSelect.appendChild(opt);
      });
      if (state.devices.length > 0 && !state.selectedDevice) {
        state.selectedDevice = state.devices[0].device_id;
      }
    }

    const currentDev = devSelect.value || state.selectedDevice;
    if (!currentDev) return;

    const noticeEl = document.getElementById("range-notice");
    if (noticeEl) noticeEl.classList.add("hidden");

    // Check if 48h was selected:
    // As found in STEP 0, /api/telemetry/series supports ranges: 15m, 1h, 6h, 24h, 7d, all.
    // Range 48h is not provided by the server!
    if (state.metricsRange === "48h") {
      if (noticeEl) {
        noticeEl.textContent = "Range '48h' is not available from server (server supports: 15m, 1h, 6h, 24h, 7d, all).";
        noticeEl.classList.remove("hidden");
      }
      const canvas2d = document.getElementById("metrics-canvas-2d");
      if (canvas2d && window.TelemetryCharts) {
        window.TelemetryCharts.render2DChart(canvas2d, { timestamps: [], series: {} }, [], null);
      }
      return;
    }

    const url = "/api/telemetry/series?device=" + encodeURIComponent(currentDev) + "&range=" + encodeURIComponent(state.metricsRange);
    const seriesData = await apiFetch(url);

    // Fetch alerts for this device to render anomaly markers
    const alertsData = await apiFetch("/api/alerts?device=" + encodeURIComponent(currentDev) + "&limit=50");
    const alertsList = Array.isArray(alertsData) ? alertsData : [];

    const canvas2d = document.getElementById("metrics-canvas-2d");
    const tooltipEl = document.getElementById("chart-tooltip");

    if (canvas2d && window.TelemetryCharts) {
      window.TelemetryCharts.render2DChart(canvas2d, seriesData, alertsList, tooltipEl);
    }

    // Update 3D Canvas view if active
    if (state.is3DViewActive) {
      update3DRibbonView(seriesData);
    }
  }

  // 3D Canvas Ribbon Controller
  function update3DRibbonView(seriesData) {
    const canvas3d = document.getElementById("metrics-canvas-3d");
    if (!canvas3d || !window.TelemetryCharts) return;

    const motionNotice = document.getElementById("motion-notice");
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (prefersReducedMotion) {
      if (motionNotice) motionNotice.classList.remove("hidden");
      if (state.ribbonAnimFrameId) {
        cancelAnimationFrame(state.ribbonAnimFrameId);
        state.ribbonAnimFrameId = null;
      }
      window.TelemetryCharts.render3DRibbon(canvas3d, seriesData, { angle: 0.4 });
      return;
    }

    if (motionNotice) motionNotice.classList.add("hidden");

    if (state.ribbonAnimFrameId) {
      cancelAnimationFrame(state.ribbonAnimFrameId);
    }

    function animate() {
      state.ribbonAngle += 0.005;
      window.TelemetryCharts.render3DRibbon(canvas3d, seriesData, { angle: state.ribbonAngle });
      if (state.is3DViewActive) {
        state.ribbonAnimFrameId = requestAnimationFrame(animate);
      }
    }
    state.ribbonAnimFrameId = requestAnimationFrame(animate);
  }

  // Setup Metrics UI Listeners
  const devSelect = document.getElementById("metrics-device-select");
  if (devSelect) {
    devSelect.addEventListener("change", function () {
      state.selectedDevice = devSelect.value;
      loadMetricsData();
    });
  }

  const rangeButtons = document.querySelectorAll(".btn-range");
  rangeButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      rangeButtons.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state.metricsRange = btn.getAttribute("data-range") || "1h";
      loadMetricsData();
    });
  });

  const toggle3DBtn = document.getElementById("btn-3d-toggle");
  if (toggle3DBtn) {
    toggle3DBtn.addEventListener("click", function () {
      state.is3DViewActive = !state.is3DViewActive;
      const card3D = document.getElementById("chart-card-3d");
      if (card3D) {
        if (state.is3DViewActive) {
          card3D.classList.remove("hidden");
          loadMetricsData();
        } else {
          card3D.classList.add("hidden");
          if (state.ribbonAnimFrameId) {
            cancelAnimationFrame(state.ribbonAnimFrameId);
            state.ribbonAnimFrameId = null;
          }
        }
      }
    });
  }

  // ============================================================================
  // PAGE 4: SETTINGS CONTROLLER (READ-ONLY)
  // ============================================================================
  async function loadSettingsData() {
    const settingsData = await apiFetch("/api/settings");
    if (settingsData) {
      const elInterval = document.getElementById("setting-interval");
      const elRetention = document.getElementById("setting-retention");

      if (elInterval && settingsData.sample_interval_s !== undefined) {
        elInterval.textContent = String(settingsData.sample_interval_s) + " s";
      }
      if (elRetention && settingsData.retention_days !== undefined) {
        elRetention.textContent = String(settingsData.retention_days) + " days";
      }
    }
  }

  // Initial Boot
  window.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initNavigation();
    initAutoRefresh();
    loadCurrentPageData();
  });
})();

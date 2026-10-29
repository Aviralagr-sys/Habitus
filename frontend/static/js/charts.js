/**
 * frontend/static/js/charts.js — Pure Vanilla Canvas 2D and 3D Ribbon Charting.
 * Zero external libraries or CDNs. Fully offline.
 * Respects prefers-reduced-motion.
 * Uses zero innerHTML assignments.
 */

(function (window) {
  "use strict";

  const METRIC_COLORS = {
    "cpu.percent_total": "#3b82f6",
    "cpu_rate": "#3b82f6",
    "mem.percent": "#10b981",
    "diskio.write_bytes_delta": "#f59e0b",
    "disk_write_rate": "#f59e0b",
    "net.bytes_sent_delta": "#8b5cf6",
    "net_sent_rate": "#8b5cf6",
  };

  function setupHiDPICanvas(canvas) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const width = rect.width || canvas.width || 900;
    const height = rect.height || canvas.height || 300;

    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return { ctx, width, height };
  }

  /**
   * Render 2D Multi-line Telemetry Chart with Anomaly Markers.
   */
  function render2DChart(canvas, chartData, alertMarkers, tooltipEl) {
    if (!canvas) return;
    const { ctx, width, height } = setupHiDPICanvas(canvas);

    ctx.clearRect(0, 0, width, height);

    const padLeft = 50;
    const padRight = 30;
    const padTop = 30;
    const padBottom = 40;

    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    if (!chartData || !chartData.timestamps || chartData.timestamps.length === 0) {
      ctx.fillStyle = "#8292ab";
      ctx.font = "14px -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("No telemetry series recorded for this time range", width / 2, height / 2);
      return;
    }

    const timestamps = chartData.timestamps;
    const n = timestamps.length;
    const seriesMap = chartData.series || {};
    const seriesKeys = Object.keys(seriesMap);

    // Compute y-axis range across all series
    let minY = 0;
    let maxY = 100;
    let hasData = false;

    seriesKeys.forEach(function (k) {
      const vals = seriesMap[k] || [];
      vals.forEach(function (v) {
        if (v !== null && !isNaN(v)) {
          if (!hasData) {
            minY = v;
            maxY = v;
            hasData = true;
          } else {
            if (v < minY) minY = v;
            if (v > maxY) maxY = v;
          }
        }
      });
    });

    if (maxY === minY) {
      maxY = minY + 10;
    }
    const yRange = maxY - minY;

    // Draw gridlines
    ctx.strokeStyle = "rgba(130, 146, 171, 0.15)";
    ctx.lineWidth = 1;
    const gridRows = 4;
    for (let r = 0; r <= gridRows; r++) {
      const y = padTop + (plotH / gridRows) * r;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();

      const valLabel = Math.round(maxY - (yRange / gridRows) * r);
      ctx.fillStyle = "#8292ab";
      ctx.font = "11px -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(String(valLabel), padLeft - 8, y + 4);
    }

    // Draw X-axis tick labels
    const xStep = Math.max(1, Math.floor(n / 6));
    ctx.textAlign = "center";
    for (let i = 0; i < n; i += xStep) {
      const x = padLeft + (i / (n - 1 || 1)) * plotW;
      const tsStr = timestamps[i] || "";
      const timePart = tsStr.includes("T") ? tsStr.split("T")[1].substring(0, 5) : tsStr.substring(11, 16);
      ctx.fillStyle = "#8292ab";
      ctx.font = "11px -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.fillText(timePart || String(i), x, height - 12);
    }

    // Draw Alert Anomaly Markers (Vertical dashed red lines with diamond markers)
    if (alertMarkers && alertMarkers.length > 0) {
      alertMarkers.forEach(function (alertItem) {
        const alertTs = alertItem.last_seen || alertItem.first_seen;
        if (!alertTs) return;

        // Find nearest index
        let closestIdx = 0;
        let minDiff = Infinity;
        const alertTime = new Date(alertTs).getTime();

        timestamps.forEach(function (tStr, idx) {
          const tTime = new Date(tStr).getTime();
          const diff = Math.abs(tTime - alertTime);
          if (diff < minDiff) {
            minDiff = diff;
            closestIdx = idx;
          }
        });

        const alertX = padLeft + (closestIdx / (n - 1 || 1)) * plotW;

        // Draw vertical dashed line
        ctx.save();
        ctx.setLineDash([4, 4]);
        ctx.strokeStyle = "rgba(239, 68, 68, 0.75)";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(alertX, padTop);
        ctx.lineTo(alertX, padTop + plotH);
        ctx.stroke();
        ctx.restore();

        // Draw diamond icon
        ctx.fillStyle = "#ef4444";
        ctx.beginPath();
        ctx.moveTo(alertX, padTop - 6);
        ctx.lineTo(alertX + 5, padTop);
        ctx.lineTo(alertX, padTop + 6);
        ctx.lineTo(alertX - 5, padTop);
        ctx.closePath();
        ctx.fill();
      });
    }

    // Draw Series Lines
    const pointCoordinates = {};
    seriesKeys.forEach(function (key) {
      const vals = seriesMap[key] || [];
      const color = METRIC_COLORS[key] || "#3b82f6";

      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      let started = false;

      const coords = [];
      for (let i = 0; i < n; i++) {
        const v = vals[i];
        if (v === null || isNaN(v)) {
          started = false;
          coords.push(null);
          continue;
        }

        const x = padLeft + (i / (n - 1 || 1)) * plotW;
        const y = padTop + plotH - ((v - minY) / yRange) * plotH;
        coords.push({ x, y, val: v, time: timestamps[i] });

        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.stroke();
      pointCoordinates[key] = coords;
    });

    // Tooltip interaction on mouse move
    if (tooltipEl) {
      canvas.onmousemove = function (evt) {
        const rect = canvas.getBoundingClientRect();
        const mouseX = evt.clientX - rect.left;
        const mouseY = evt.clientY - rect.top;

        if (mouseX < padLeft || mouseX > padLeft + plotW || mouseY < padTop || mouseY > padTop + plotH) {
          tooltipEl.classList.add("hidden");
          return;
        }

        const ratio = (mouseX - padLeft) / plotW;
        const index = Math.round(ratio * (n - 1));
        const safeIdx = Math.max(0, Math.min(n - 1, index));

        const ts = timestamps[safeIdx] || "";
        const lines = ["Time: " + ts];

        seriesKeys.forEach(function (k) {
          const v = (seriesMap[k] && seriesMap[k][safeIdx] !== undefined) ? seriesMap[k][safeIdx] : null;
          const displayVal = v !== null ? v : "none";
          lines.push(k + ": " + displayVal);
        });

        tooltipEl.textContent = lines.join("\n");
        tooltipEl.style.left = String(Math.min(width - 160, mouseX + 15)) + "px";
        tooltipEl.style.top = String(Math.max(10, mouseY - 40)) + "px";
        tooltipEl.classList.remove("hidden");
      };

      canvas.onmouseleave = function () {
        tooltipEl.classList.add("hidden");
      };
    }
  }

  /**
   * Render 3D Projected Ribbon View.
   * Respects prefers-reduced-motion: if enabled, renders single stationary projection.
   */
  function render3DRibbon(canvas, chartData, animState) {
    if (!canvas) return;
    const { ctx, width, height } = setupHiDPICanvas(canvas);
    ctx.clearRect(0, 0, width, height);

    if (!chartData || !chartData.timestamps || chartData.timestamps.length === 0) {
      ctx.fillStyle = "#8292ab";
      ctx.font = "13px -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("3D Ribbon View: Waiting for series data...", width / 2, height / 2);
      return;
    }

    const seriesMap = chartData.series || {};
    const seriesKeys = Object.keys(seriesMap);
    if (seriesKeys.length === 0) return;

    const angle = (animState && animState.angle !== undefined) ? animState.angle : 0.4;
    const originX = width * 0.18;
    const originY = height * 0.72;
    const ribbonLength = width * 0.65;
    const ribbonDepth = 110;

    const timestamps = chartData.timestamps;
    const n = timestamps.length;

    // Draw baseline isometric grid
    ctx.strokeStyle = "rgba(130, 146, 171, 0.2)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(originX, originY);
    ctx.lineTo(originX + ribbonLength, originY);
    ctx.lineTo(originX + ribbonLength + Math.cos(angle) * ribbonDepth, originY - Math.sin(angle) * ribbonDepth);
    ctx.lineTo(originX + Math.cos(angle) * ribbonDepth, originY - Math.sin(angle) * ribbonDepth);
    ctx.closePath();
    ctx.stroke();

    // Render ribbons back-to-front
    seriesKeys.forEach(function (key, sIdx) {
      const vals = seriesMap[key] || [];
      const color = METRIC_COLORS[key] || "#3b82f6";

      const depthOffset = (sIdx / (seriesKeys.length || 1)) * ribbonDepth;
      const offX = Math.cos(angle) * depthOffset;
      const offY = -Math.sin(angle) * depthOffset;

      ctx.fillStyle = color.replace(")", ", 0.25)").replace("rgb", "rgba");
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;

      ctx.beginPath();
      for (let i = 0; i < n; i++) {
        const v = vals[i] || 0;
        const x = originX + offX + (i / (n - 1 || 1)) * ribbonLength;
        const y = originY + offY - Math.min(120, (v / 100) * 80);
        if (i === 0) {
          ctx.moveTo(x, y);
        } else {
          ctx.lineTo(x, y);
        }
      }

      // Complete ribbon bottom
      for (let i = n - 1; i >= 0; i--) {
        const x = originX + offX + (i / (n - 1 || 1)) * ribbonLength;
        const y = originY + offY;
        ctx.lineTo(x, y);
      }
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    });
  }

  // Export functions globally
  window.TelemetryCharts = {
    render2DChart: render2DChart,
    render3DRibbon: render3DRibbon,
  };
})(window);

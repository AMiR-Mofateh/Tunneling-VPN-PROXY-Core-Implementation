/* Hand-written canvas/SVG charts for the Aurora panel (no chart library). */
(function () {
  "use strict";
  const A = () => window.Aurora;

  function setupCanvas(canvas) {
    const rect = canvas.getBoundingClientRect();
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    const width = Math.max(1, Math.round(rect.width));
    const height = Math.max(1, Math.round(rect.height));
    if (canvas.width !== width * ratio || canvas.height !== height * ratio) {
      canvas.width = width * ratio;
      canvas.height = height * ratio;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    return { ctx, width, height };
  }

  function rgba(hex, alpha) {
    hex = (hex || "#22e4ff").replace("#", "");
    if (hex.length === 3) hex = hex.split("").map((c) => c + c).join("");
    const value = parseInt(hex, 16);
    return "rgba(" + (value >> 16 & 255) + "," + (value >> 8 & 255) + "," + (value & 255) + "," + alpha + ")";
  }

  const NICE_STEPS = [1, 2, 4, 8, 12, 16, 20, 40, 60, 80, 100, 200, 400, 600, 800, 1000];
  function niceMax(value) {
    // Round axis maxima in 1024-based units, divisible by 4 so every grid line is a round number.
    if (value <= 0) return 1024;
    const unit = Math.pow(1024, Math.max(0, Math.floor(Math.log(value) / Math.log(1024))));
    const scaled = value / unit;
    const nice = NICE_STEPS.find((step) => step >= scaled) || 1024;
    return nice * unit;
  }
  function axisLabel(value) {
    if (!value) return "0";
    const units = ["B/s", "KB/s", "MB/s", "GB/s"];
    let index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
    return (Math.round(value * 100) / 100) + " " + units[index];
  }

  function smoothPath(ctx, points) {
    if (!points.length) return;
    ctx.moveTo(points[0][0], points[0][1]);
    for (let i = 1; i < points.length; i += 1) {
      const previous = points[i - 1];
      const current = points[i];
      const midX = (previous[0] + current[0]) / 2;
      ctx.bezierCurveTo(midX, previous[1], midX, current[1], current[0], current[1]);
    }
  }

  // --------------------------------------------------------------- sparkline
  function sparkline(canvas, values, color, options) {
    options = options || {};
    const { ctx, width, height } = setupCanvas(canvas);
    ctx.clearRect(0, 0, width, height);
    if (!values || values.length < 2) return;
    const max = Math.max(1, ...values) * 1.15;
    const step = width / (values.length - 1);
    const points = values.map((value, index) => [index * step, height - 2 - (value / max) * (height - 6)]);
    const gradient = ctx.createLinearGradient(0, 0, 0, height);
    gradient.addColorStop(0, rgba(color, options.fill || 0.28));
    gradient.addColorStop(1, rgba(color, 0));
    ctx.beginPath();
    smoothPath(ctx, points);
    ctx.lineTo(width, height);
    ctx.lineTo(0, height);
    ctx.closePath();
    ctx.fillStyle = gradient;
    ctx.fill();
    ctx.beginPath();
    smoothPath(ctx, points);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.6;
    ctx.shadowColor = color;
    ctx.shadowBlur = 8;
    ctx.stroke();
    ctx.shadowBlur = 0;
  }

  // --------------------------------------------------------------- live area chart
  class LiveArea {
    constructor(box) {
      this.box = box;
      this.canvas = box.querySelector("canvas");
      this.tip = box.querySelector("[data-tip]");
      this.points = [];
      this.max = 1024;
      this.targetMax = 1024;
      this.hover = null;
      this.series = [{ key: "down", label: "Download", color: "--a3" }, { key: "up", label: "Upload", color: "--a1" }];
      new ResizeObserver(() => this.draw()).observe(box);
      box.addEventListener("mousemove", (event) => { const rect = box.getBoundingClientRect(); this.hover = event.clientX - rect.left; this.draw(); });
      box.addEventListener("mouseleave", () => { this.hover = null; this.draw(); });
      document.addEventListener("aurora:accent", () => this.draw());
    }

    setData(points) {
      this.points = (points || []).slice(-120);
      const peak = Math.max(0, ...this.points.map((p) => Math.max(p.up || 0, p.down || 0)));
      this.targetMax = niceMax(peak * 1.15);
      this.animate();
    }

    animate() {
      const start = this.max;
      const end = this.targetMax;
      const started = performance.now();
      const step = (now) => {
        const t = Math.min(1, (now - started) / 500);
        this.max = start + (end - start) * (1 - Math.pow(1 - t, 3));
        this.draw();
        if (t < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    }

    draw() {
      const { ctx, width, height } = setupCanvas(this.canvas);
      const pad = { left: 74, right: 12, top: 12, bottom: 24 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;
      ctx.clearRect(0, 0, width, height);
      ctx.font = "11px JetBrains Mono, monospace";
      ctx.textBaseline = "middle";

      for (let i = 0; i <= 4; i += 1) {
        const y = pad.top + plotH - (plotH * i) / 4;
        ctx.strokeStyle = "rgba(150,172,255,0.07)";
        ctx.lineWidth = 1;
        ctx.setLineDash(i === 0 ? [] : [3, 5]);
        ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(width - pad.right, y); ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = "rgba(169,179,209,0.55)";
        ctx.textAlign = "right";
        ctx.fillText(axisLabel((this.max * i) / 4), pad.left - 12, y);
      }

      const capacity = 120;
      const xFor = (index) => pad.left + plotW - ((this.points.length - 1 - index) / (capacity - 1)) * plotW;
      ctx.textAlign = "center";
      ctx.fillStyle = "rgba(169,179,209,0.45)";
      [120, 90, 60, 30, 0].forEach((secondsAgo) => {
        const x = pad.left + plotW - (secondsAgo / (capacity - 1)) * plotW;
        ctx.fillText(secondsAgo ? "-" + secondsAgo + "s" : "now", x, height - 9);
      });

      if (this.points.length < 2) {
        ctx.fillStyle = "rgba(169,179,209,0.4)";
        ctx.font = "12px Inter, sans-serif";
        ctx.fillText("Waiting for live samples…", pad.left + plotW / 2, pad.top + plotH / 2);
        return;
      }

      this.series.forEach((serie) => {
        const color = A().cssVar(serie.color) || "#22e4ff";
        const coords = this.points.map((p, index) => [xFor(index), pad.top + plotH - Math.min(1, (p[serie.key] || 0) / this.max) * plotH]);
        const gradient = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
        gradient.addColorStop(0, rgba(color, 0.32));
        gradient.addColorStop(1, rgba(color, 0));
        ctx.beginPath();
        smoothPath(ctx, coords);
        ctx.lineTo(coords[coords.length - 1][0], pad.top + plotH);
        ctx.lineTo(coords[0][0], pad.top + plotH);
        ctx.closePath();
        ctx.fillStyle = gradient;
        ctx.fill();
        ctx.beginPath();
        smoothPath(ctx, coords);
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.shadowColor = color;
        ctx.shadowBlur = 12;
        ctx.stroke();
        ctx.shadowBlur = 0;
        const last = coords[coords.length - 1];
        ctx.beginPath(); ctx.arc(last[0], last[1], 3.5, 0, Math.PI * 2); ctx.fillStyle = color; ctx.fill();
        ctx.beginPath(); ctx.arc(last[0], last[1], 8, 0, Math.PI * 2); ctx.fillStyle = rgba(color, 0.18); ctx.fill();
      });

      if (this.hover !== null && this.tip) {
        let index = Math.round(this.points.length - 1 - ((pad.left + plotW - this.hover) / plotW) * (capacity - 1));
        index = Math.max(0, Math.min(this.points.length - 1, index));
        const point = this.points[index];
        const x = xFor(index);
        ctx.strokeStyle = "rgba(234,240,255,0.25)";
        ctx.beginPath(); ctx.moveTo(x, pad.top); ctx.lineTo(x, pad.top + plotH); ctx.stroke();
        this.tip.innerHTML = '<div class="t">' + new Date(point.t * 1000).toLocaleTimeString() + " · " + point.sessions + " client(s)</div>" +
          '<div style="color:var(--a3)">↓ ' + A().fmtRate(point.down) + '</div><div style="color:var(--a1)">↑ ' + A().fmtRate(point.up) + "</div>";
        this.tip.style.left = Math.max(70, Math.min(width - 70, x)) + "px";
        this.tip.style.top = (pad.top + 30) + "px";
        this.tip.classList.add("show");
      } else if (this.tip) {
        this.tip.classList.remove("show");
      }
    }
  }

  // --------------------------------------------------------------- donut
  const DONUT_COLORS = ["--a1", "--a2", "--a3", "--ok", "--warn", "--info"];
  function donut(svg, legend, segments) {
    const total = segments.reduce((sum, s) => sum + s.value, 0);
    const radius = 46;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    let markup = '<circle cx="60" cy="60" r="' + radius + '" style="stroke:rgba(150,172,255,0.08)"/>';
    segments.forEach((segment, index) => {
      const length = total ? (segment.value / total) * circumference : 0;
      const color = A().cssVar(DONUT_COLORS[index % DONUT_COLORS.length]);
      markup += '<circle cx="60" cy="60" r="' + radius + '" transform="rotate(-90 60 60)" style="stroke:' + color + ";filter:drop-shadow(0 0 4px " + color + ')" ' +
        'stroke-dasharray="' + Math.max(0, length - 2) + " " + circumference + '" stroke-dashoffset="' + (-offset) + '"/>';
      offset += length;
    });
    markup += '<text x="60" y="58" text-anchor="middle" class="center-num">' + total + '</text><text x="60" y="76" text-anchor="middle" class="center-cap">flows</text>';
    svg.innerHTML = markup;
    if (legend) {
      legend.innerHTML = segments.map((segment, index) => {
        const color = A().cssVar(DONUT_COLORS[index % DONUT_COLORS.length]);
        const share = total ? Math.round((segment.value / total) * 100) : 0;
        return '<div class="item"><span class="swatch" style="background:' + color + ";color:" + color + '"></span>' + A().escapeHtml(segment.label) + "<b>" + share + "%</b></div>";
      }).join("") || '<div class="muted">No flows in the last 24 h</div>';
    }
  }

  // --------------------------------------------------------------- 24 h bars
  function hours(el, perHour) {
    const counts = new Map((perHour || []).map((row) => [row.hour, row.flows]));
    const now = new Date();
    now.setUTCMinutes(0, 0, 0);
    const values = [];
    for (let i = 23; i >= 0; i -= 1) {
      const slot = new Date(now.getTime() - i * 3600 * 1000);
      const key = slot.toISOString().slice(0, 13) + ":00:00Z";
      values.push([slot, counts.get(key) || 0]);
    }
    const max = Math.max(1, ...values.map((v) => v[1]));
    el.innerHTML = values.map((pair) => '<span class="' + (pair[1] ? "" : "zero") + '" style="height:' + Math.max(4, (pair[1] / max) * 100) + '%" title="' +
      pair[0].toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + " · " + pair[1] + ' flows"></span>').join("");
  }

  window.AuroraCharts = { LiveArea, sparkline, donut, hours, setupCanvas, rgba };
})();

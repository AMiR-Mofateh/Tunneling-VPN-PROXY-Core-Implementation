/* Signature visuals of the Aurora panel:
   TunnelCore    a perspective wormhole whose particles follow live throughput
   Constellation clients -> tunnel core -> destinations, with packets in flight
   Warp          the starfield behind the login page */
(function () {
  "use strict";
  const TAU = Math.PI * 2;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function css(name, fallback) {
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || fallback;
  }
  function rgba(hex, alpha) {
    hex = (hex || "#22e4ff").replace("#", "");
    if (hex.length === 3) hex = hex.split("").map((c) => c + c).join("");
    const v = parseInt(hex, 16);
    return "rgba(" + (v >> 16 & 255) + "," + (v >> 8 & 255) + "," + (v & 255) + "," + alpha + ")";
  }
  function fit(canvas) {
    const rect = canvas.getBoundingClientRect();
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(1, Math.round(rect.width));
    const h = Math.max(1, Math.round(rect.height));
    if (canvas.width !== w * ratio || canvas.height !== h * ratio) { canvas.width = w * ratio; canvas.height = h * ratio; }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    return { ctx, w, h };
  }
  function palette() { return { a1: css("--a1", "#22e4ff"), a2: css("--a2", "#7c5cff"), a3: css("--a3", "#ff3dc8"), ok: css("--ok", "#34f5a2") }; }
  function intensity(bytesPerSecond) { return Math.min(1, Math.log10(1 + (bytesPerSecond || 0) / 512) / 4.2); }

  // ======================================================================= TunnelCore
  class TunnelCore {
    constructor(canvas) {
      this.canvas = canvas;
      this.rings = Array.from({ length: 16 }, (_, i) => ({ z: (i + 1) / 16 }));
      this.particles = [];
      this.up = 0;
      this.down = 0;
      this.colors = palette();
      this.t = 0;
      document.addEventListener("aurora:accent", () => { this.colors = palette(); });
      new ResizeObserver(() => { if (reduced) this.frame(); }).observe(canvas);
      this.loop = this.loop.bind(this);
      if (reduced) this.frame(); else requestAnimationFrame(this.loop);
    }
    setRates(up, down) { this.up = up || 0; this.down = down || 0; }
    spawn(direction) {
      this.particles.push({ angle: Math.random() * TAU, z: direction > 0 ? 0.05 + Math.random() * 0.05 : 1.15, dir: direction,
                            speed: 0.004 + Math.random() * 0.006, size: 0.6 + Math.random() * 1.6, prev: null });
    }
    loop() { this.frame(); requestAnimationFrame(this.loop); }
    frame() {
      const { ctx, w, h } = fit(this.canvas);
      const cx = w * 0.5;
      const cy = h * 0.5 + 6;
      const radius = Math.min(w, h) * 0.075;
      const iu = intensity(this.up);
      const idn = intensity(this.down);
      const energy = Math.max(iu, idn);
      this.t += 1;

      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = "rgba(4,6,14,0.34)";
      ctx.fillRect(0, 0, w, h);

      const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, Math.max(w, h) * 0.6);
      glow.addColorStop(0, rgba(this.colors.a2, 0.10 + energy * 0.18));
      glow.addColorStop(0.45, rgba(this.colors.a1, 0.04 + energy * 0.05));
      glow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, w, h);

      ctx.globalCompositeOperation = "lighter";
      const ringSpeed = 0.0016 + energy * 0.010;
      this.rings.forEach((ring, index) => {
        ring.z -= ringSpeed * ring.z;
        if (ring.z < 0.07) ring.z = 1;
        const r = radius / ring.z;
        const alpha = Math.min(1, (1 - ring.z) * 1.1) * (0.10 + energy * 0.25);
        ctx.beginPath();
        ctx.ellipse(cx, cy, r * 1.55, r, 0, 0, TAU);
        ctx.strokeStyle = rgba(index % 3 === 0 ? this.colors.a3 : index % 2 ? this.colors.a1 : this.colors.a2, alpha);
        ctx.lineWidth = 1 + (1 - ring.z) * 1.6;
        ctx.stroke();
      });

      for (let spoke = 0; spoke < 12; spoke += 1) {
        const angle = (spoke / 12) * TAU + this.t * 0.0007;
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(angle) * radius * 1.55, cy + Math.sin(angle) * radius);
        ctx.lineTo(cx + Math.cos(angle) * w, cy + Math.sin(angle) * w * 0.64);
        ctx.strokeStyle = rgba(this.colors.a2, 0.035 + energy * 0.04);
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      const upRate = 0.15 + iu * 3.2;
      const downRate = 0.15 + idn * 3.2;
      if (Math.random() < upRate % 1) this.spawn(1);
      for (let i = 0; i < Math.floor(upRate); i += 1) this.spawn(1);
      if (Math.random() < downRate % 1) this.spawn(-1);
      for (let i = 0; i < Math.floor(downRate); i += 1) this.spawn(-1);
      if (this.particles.length > 420) this.particles.splice(0, this.particles.length - 420);

      this.particles = this.particles.filter((p) => {
        const velocity = p.speed * (0.6 + (p.dir > 0 ? iu : idn) * 2.4);
        p.z += p.dir > 0 ? velocity * (1.2 - p.z) * 3 : -velocity * p.z * 3;
        if (p.z > 1.18 || p.z < 0.06) return false;
        const depth = p.dir > 0 ? p.z : p.z;
        const r = radius / Math.max(0.07, 1.12 - depth);
        const x = cx + Math.cos(p.angle) * r * 1.55;
        const y = cy + Math.sin(p.angle) * r;
        const color = p.dir > 0 ? this.colors.a1 : this.colors.a3;
        if (p.prev) {
          ctx.beginPath();
          ctx.moveTo(p.prev[0], p.prev[1]);
          ctx.lineTo(x, y);
          ctx.strokeStyle = rgba(color, 0.55);
          ctx.lineWidth = p.size * (0.4 + depth);
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(x, y, p.size * (0.5 + depth * 0.9), 0, TAU);
        ctx.fillStyle = rgba(color, 0.9);
        ctx.fill();
        p.prev = [x, y];
        return true;
      });

      const pulse = 1 + Math.sin(this.t * 0.05) * 0.06 + energy * 0.25;
      const core = ctx.createRadialGradient(cx, cy, 0, cx, cy, radius * 2.2 * pulse);
      core.addColorStop(0, "rgba(255,255,255,0.85)");
      core.addColorStop(0.18, rgba(this.colors.a1, 0.65));
      core.addColorStop(0.5, rgba(this.colors.a2, 0.22));
      core.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = core;
      ctx.beginPath(); ctx.arc(cx, cy, radius * 2.2 * pulse, 0, TAU); ctx.fill();
      ctx.globalCompositeOperation = "source-over";
    }
  }

  // ======================================================================= Constellation
  class Constellation {
    constructor(canvas) {
      this.canvas = canvas;
      this.clients = [];
      this.destinations = [];
      this.packets = [];
      this.colors = palette();
      this.t = 0;
      this.positions = new Map();
      document.addEventListener("aurora:accent", () => { this.colors = palette(); });
      this.loop = this.loop.bind(this);
      if (!reduced) requestAnimationFrame(this.loop);
    }
    update(sessions, destinations) {
      this.clients = (sessions || []).slice(0, 8).map((s) => {
        const traffic = s.traffic || {};
        return { id: "c" + s.id, label: s.username, sub: s.mode === "tun" ? (s.virtual_ip || "TUN") : (s.mux ? "PROXY·MUX" : "PROXY"),
                 hue: window.Aurora ? window.Aurora.hue(s.username) : 200, up: traffic.rate_up || 0, down: traffic.rate_down || 0 };
      });
      const live = new Map();
      (sessions || []).forEach((s) => (s.streams && s.streams.top || []).forEach((stream) => {
        if (!stream.host) return;
        const entry = live.get(stream.host) || { weight: 0, live: true };
        entry.weight += (stream.bytes_received || 0) + (stream.bytes_sent || 0) + 1;
        live.set(stream.host, entry);
      }));
      (destinations || []).forEach((d) => { if (!live.has(d.destination)) live.set(d.destination, { weight: d.flows, live: false, blocked: d.blocked && d.blocked === d.flows }); });
      this.destinations = Array.from(live.entries()).sort((a, b) => (b[1].live - a[1].live) || (b[1].weight - a[1].weight)).slice(0, 7)
        .map(([name, meta]) => ({ id: "d" + name, label: name, live: meta.live, blocked: meta.blocked, hue: window.Aurora ? window.Aurora.hue(name) : 200 }));
      if (reduced) this.frame();
    }
    loop() { this.frame(); requestAnimationFrame(this.loop); }
    layout(list, x, h) {
      const gap = Math.min(54, (h - 40) / Math.max(1, list.length));
      const start = h / 2 - (gap * (list.length - 1)) / 2;
      list.forEach((node, index) => {
        const target = [x, start + index * gap];
        const current = this.positions.get(node.id) || [x, h / 2];
        const eased = [current[0] + (target[0] - current[0]) * 0.12, current[1] + (target[1] - current[1]) * 0.12];
        this.positions.set(node.id, eased);
        node.x = eased[0];
        node.y = eased[1];
      });
    }
    curve(ctx, a, b) {
      const mid = (a[0] + b[0]) / 2;
      ctx.moveTo(a[0], a[1]);
      ctx.bezierCurveTo(mid, a[1], mid, b[1], b[0], b[1]);
    }
    point(a, b, t) {
      const mid = (a[0] + b[0]) / 2;
      const p0 = a, p1 = [mid, a[1]], p2 = [mid, b[1]], p3 = b;
      const u = 1 - t;
      return [u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
              u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]];
    }
    frame() {
      const { ctx, w, h } = fit(this.canvas);
      ctx.clearRect(0, 0, w, h);
      this.t += 1;
      const core = [w * 0.5, h * 0.5];
      this.layout(this.clients, Math.max(110, w * 0.17), h);
      this.layout(this.destinations, Math.min(w - 120, w * 0.8), h);

      ctx.lineCap = "round";
      this.clients.forEach((c) => {
        const energy = Math.max(intensity(c.up), intensity(c.down));
        ctx.beginPath(); this.curve(ctx, [c.x + 16, c.y], [core[0] - 34, core[1]]);
        const gradient = ctx.createLinearGradient(c.x, 0, core[0], 0);
        gradient.addColorStop(0, "hsla(" + c.hue + ",90%,65%," + (0.25 + energy * 0.5) + ")");
        gradient.addColorStop(1, rgba(this.colors.a1, 0.35 + energy * 0.4));
        ctx.strokeStyle = gradient; ctx.lineWidth = 1.2 + energy * 3.5; ctx.stroke();
        if (Math.random() < 0.05 + intensity(c.up) * 0.6) this.packets.push({ from: [c.x + 16, c.y], to: [core[0] - 34, core[1]], t: 0, color: this.colors.a1, speed: 0.012 + Math.random() * 0.01 });
        if (Math.random() < 0.05 + intensity(c.down) * 0.6) this.packets.push({ from: [core[0] - 34, core[1]], to: [c.x + 16, c.y], t: 0, color: this.colors.a3, speed: 0.012 + Math.random() * 0.01 });
      });
      this.destinations.forEach((d) => {
        ctx.beginPath(); this.curve(ctx, [core[0] + 34, core[1]], [d.x - 14, d.y]);
        ctx.strokeStyle = d.blocked ? "rgba(255,77,109,0.35)" : rgba(this.colors.a2, d.live ? 0.55 : 0.22);
        ctx.setLineDash(d.live ? [] : [3, 6]);
        ctx.lineWidth = d.live ? 2 : 1.2; ctx.stroke(); ctx.setLineDash([]);
        if (d.live && Math.random() < 0.18) {
          this.packets.push({ from: [core[0] + 34, core[1]], to: [d.x - 14, d.y], t: 0, color: this.colors.a1, speed: 0.016 + Math.random() * 0.01 });
          this.packets.push({ from: [d.x - 14, d.y], to: [core[0] + 34, core[1]], t: 0, color: this.colors.a3, speed: 0.016 + Math.random() * 0.01 });
        }
      });

      ctx.globalCompositeOperation = "lighter";
      this.packets = this.packets.filter((p) => {
        p.t += p.speed;
        if (p.t >= 1) return false;
        const [x, y] = this.point(p.from, p.to, p.t);
        ctx.beginPath(); ctx.arc(x, y, 2.4, 0, TAU); ctx.fillStyle = p.color; ctx.fill();
        ctx.beginPath(); ctx.arc(x, y, 7, 0, TAU); ctx.fillStyle = rgba(p.color, 0.12); ctx.fill();
        return true;
      }).slice(-500);
      ctx.globalCompositeOperation = "source-over";

      const pulse = 1 + Math.sin(this.t * 0.06) * 0.08;
      for (let ring = 3; ring >= 1; ring -= 1) {
        ctx.beginPath(); ctx.arc(core[0], core[1], 22 + ring * 9 * pulse, 0, TAU);
        ctx.strokeStyle = rgba(ring === 1 ? this.colors.a1 : this.colors.a2, 0.14 * ring); ctx.lineWidth = 1; ctx.stroke();
      }
      const coreFill = ctx.createRadialGradient(core[0], core[1], 2, core[0], core[1], 30);
      coreFill.addColorStop(0, "#ffffff"); coreFill.addColorStop(0.3, this.colors.a1); coreFill.addColorStop(1, rgba(this.colors.a2, 0.2));
      ctx.beginPath(); ctx.arc(core[0], core[1], 26, 0, TAU); ctx.fillStyle = coreFill; ctx.fill();
      ctx.font = "600 10px Space Grotesk, sans-serif"; ctx.textAlign = "center"; ctx.fillStyle = "#05060c";
      ctx.fillText("CORE", core[0], core[1] + 3.5);

      ctx.font = "600 12px Inter, sans-serif";
      this.clients.forEach((c) => {
        ctx.beginPath(); ctx.arc(c.x, c.y, 15, 0, TAU);
        const fill = ctx.createLinearGradient(c.x - 15, c.y - 15, c.x + 15, c.y + 15);
        fill.addColorStop(0, "hsl(" + c.hue + ",95%,70%)"); fill.addColorStop(1, "hsl(" + (c.hue + 60) + ",90%,62%)");
        ctx.fillStyle = fill; ctx.fill();
        ctx.fillStyle = "#05060c"; ctx.textAlign = "center"; ctx.font = "700 11px Space Grotesk, sans-serif";
        ctx.fillText(c.label.slice(0, 2).toUpperCase(), c.x, c.y + 4);
        ctx.textAlign = "right"; ctx.font = "600 12px Inter, sans-serif"; ctx.fillStyle = "#eaf0ff";
        ctx.fillText(c.label, c.x - 24, c.y - 2);
        ctx.font = "10.5px JetBrains Mono, monospace"; ctx.fillStyle = "rgba(169,179,209,0.75)";
        ctx.fillText(c.sub, c.x - 24, c.y + 12);
      });
      this.destinations.forEach((d) => {
        ctx.beginPath(); ctx.arc(d.x, d.y, 6, 0, TAU);
        ctx.fillStyle = d.blocked ? "#ff4d6d" : "hsl(" + d.hue + ",90%,68%)"; ctx.fill();
        if (d.live) { ctx.beginPath(); ctx.arc(d.x, d.y, 11 + Math.sin(this.t * 0.1) * 2, 0, TAU); ctx.strokeStyle = "hsla(" + d.hue + ",90%,68%,0.4)"; ctx.stroke(); }
        ctx.textAlign = "left"; ctx.font = (d.live ? "600 " : "") + "12px Inter, sans-serif";
        ctx.fillStyle = d.blocked ? "#ff8095" : d.live ? "#eaf0ff" : "rgba(169,179,209,0.8)";
        const label = d.label.length > 26 ? d.label.slice(0, 25) + "…" : d.label;
        ctx.fillText(label, d.x + 14, d.y + 4);
      });
    }
  }

  // ======================================================================= Warp (login)
  class Warp {
    constructor(canvas) {
      this.canvas = canvas;
      this.stars = Array.from({ length: 360 }, () => this.star(true));
      this.colors = palette();
      this.mouse = [0, 0];
      window.addEventListener("pointermove", (e) => { this.mouse = [e.clientX / window.innerWidth - 0.5, e.clientY / window.innerHeight - 0.5]; });
      this.loop = this.loop.bind(this);
      if (reduced) this.frame(); else requestAnimationFrame(this.loop);
    }
    star(initial) { return { x: (Math.random() - 0.5) * 2, y: (Math.random() - 0.5) * 2, z: initial ? Math.random() : 1, hue: Math.random() }; }
    loop() { this.frame(); requestAnimationFrame(this.loop); }
    frame() {
      const { ctx, w, h } = fit(this.canvas);
      ctx.fillStyle = "rgba(2,4,10,0.28)";
      ctx.fillRect(0, 0, w, h);
      const cx = w * (0.32 - this.mouse[0] * 0.04);
      const cy = h * (0.5 - this.mouse[1] * 0.04);
      ctx.globalCompositeOperation = "lighter";
      for (const star of this.stars) {
        const previous = [cx + (star.x / star.z) * w * 0.35, cy + (star.y / star.z) * h * 0.35];
        star.z -= 0.0045 + (1 - star.z) * 0.006;
        if (star.z <= 0.03) { Object.assign(star, this.star(false)); continue; }
        const x = cx + (star.x / star.z) * w * 0.35;
        const y = cy + (star.y / star.z) * h * 0.35;
        if (x < -50 || x > w + 50 || y < -50 || y > h + 50) { Object.assign(star, this.star(false)); continue; }
        const color = star.hue < 0.4 ? this.colors.a1 : star.hue < 0.75 ? this.colors.a2 : this.colors.a3;
        ctx.beginPath(); ctx.moveTo(previous[0], previous[1]); ctx.lineTo(x, y);
        ctx.strokeStyle = rgba(color, Math.min(0.9, (1 - star.z) * 1.1)); ctx.lineWidth = (1 - star.z) * 2.2; ctx.stroke();
      }
      for (let ring = 1; ring <= 6; ring += 1) {
        const r = ((ring * 70 + (performance.now() / 18)) % 460);
        ctx.beginPath(); ctx.ellipse(cx, cy, r * 1.5, r, 0, 0, TAU);
        ctx.strokeStyle = rgba(this.colors.a2, Math.max(0, 0.10 - r / 5200)); ctx.lineWidth = 1; ctx.stroke();
      }
      ctx.globalCompositeOperation = "source-over";
    }
  }

  window.AuroraVisuals = { TunnelCore, Constellation, Warp };
})();

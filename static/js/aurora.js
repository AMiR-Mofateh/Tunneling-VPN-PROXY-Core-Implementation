/* Aurora panel runtime: formatting, API helper, toasts, modal, drawers,
   command palette, shortcuts, accent themes, relative time and the live poller.
   Plain ES2017, no dependencies. */
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  const $ = (selector, root) => (root || document).querySelector(selector);
  const $$ = (selector, root) => Array.from((root || document).querySelectorAll(selector));
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---------------------------------------------------------------- formatting
  const UNITS = ["B", "KB", "MB", "GB", "TB"];
  function fmtBytes(value, digits) {
    value = Number(value) || 0;
    let unit = 0;
    while (value >= 1024 && unit < UNITS.length - 1) { value /= 1024; unit += 1; }
    if (unit === 0) return Math.round(value) + " B";
    return value.toFixed(digits === undefined ? (value >= 100 ? 0 : value >= 10 ? 1 : 2) : digits) + " " + UNITS[unit];
  }
  function fmtRate(value) { return fmtBytes(value) + "/s"; }
  function splitRate(value) {
    const text = fmtRate(value);
    const index = text.indexOf(" ");
    return [text.slice(0, index), text.slice(index + 1)];
  }
  function fmtDuration(seconds) {
    seconds = Math.max(0, Math.floor(seconds || 0));
    const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60), s = seconds % 60;
    if (d) return d + "d " + h + "h";
    if (h) return h + "h " + String(m).padStart(2, "0") + "m";
    if (m) return m + "m " + String(s).padStart(2, "0") + "s";
    return s + "s";
  }
  function relTime(date) {
    const diff = (Date.now() - date.getTime()) / 1000;
    if (diff < 5) return "just now";
    if (diff < 60) return Math.floor(diff) + "s ago";
    if (diff < 3600) return Math.floor(diff / 60) + "m ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    if (diff < 86400 * 7) return Math.floor(diff / 86400) + "d ago";
    return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  function parseUtc(text) {
    if (!text) return null;
    const iso = String(text).includes("T") ? String(text) : String(text).replace(" ", "T") + "Z";
    const date = new Date(iso.endsWith("Z") ? iso : iso + "Z");
    return isNaN(date) ? null : date;
  }
  function hue(text) {
    let hash = 0;
    for (const ch of String(text)) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
    return hash % 360;
  }
  function escapeHtml(text) {
    return String(text == null ? "" : text).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);
  }
  function icon(name, cls) { return '<svg class="i ' + (cls || "sm") + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>'; }

  function refreshTimes(root) {
    $$("time[data-rel]", root).forEach((el) => {
      const date = parseUtc(el.getAttribute("datetime"));
      if (!date) return;
      el.textContent = relTime(date);
      el.title = date.toLocaleString();
    });
  }

  // ---------------------------------------------------------------- API
  const csrf = ($('meta[name="csrf-token"]') || {}).content || "";
  async function api(url, options) {
    options = options || {};
    const response = await fetch(url, {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: Object.assign({ "Accept": "application/json", "X-CSRF-Token": csrf }, options.body ? { "Content-Type": "application/json" } : {}),
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) { const error = new Error(payload.error || response.statusText); error.status = response.status; throw error; }
    return payload;
  }

  // ---------------------------------------------------------------- toasts
  const toastBox = $("[data-toasts]");
  const TONES = { success: ["check", "--ok", "var(--ok-rgb)"], error: ["alert", "--bad", "var(--bad-rgb)"], warn: ["alert", "--warn", "var(--warn-rgb)"],
                  info: ["info", "--a1", "var(--a1-rgb)"], alert: ["shield-check", "--bad", "var(--bad-rgb)"] };
  function toast(title, message, tone, timeout) {
    if (!toastBox) return;
    const spec = TONES[tone] || TONES.info;
    const node = document.createElement("div");
    node.className = "toast";
    node.style.setProperty("--tone", "var(" + spec[1] + ")");
    node.style.setProperty("--tone-rgb", spec[2]);
    timeout = timeout || 4800;
    node.innerHTML = '<span class="t-ico">' + icon(spec[0]) + '</span><div><b>' + escapeHtml(title) + '</b>' +
      (message ? '<span>' + escapeHtml(message) + '</span>' : "") + '</div><span class="bar" style="animation-duration:' + timeout + 'ms"></span>';
    toastBox.appendChild(node);
    while (toastBox.children.length > 4) toastBox.firstElementChild.remove();
    setTimeout(() => { node.classList.add("out"); setTimeout(() => node.remove(), 380); }, timeout);
  }

  // ---------------------------------------------------------------- overlay: backdrop / drawers / modal
  const backdrop = $("[data-backdrop]");
  let openDrawer = null;
  function showBackdrop(show) { if (backdrop) backdrop.classList.toggle("show", show); }
  function openDrawerById(id) {
    const drawer = document.getElementById(id);
    if (!drawer) return;
    closeAll();
    openDrawer = drawer;
    drawer.classList.add("open");
    showBackdrop(true);
    const field = $("input:not([type=hidden]), select", drawer);
    if (field) setTimeout(() => field.focus(), 300);
  }
  function closeAll() {
    if (openDrawer) { openDrawer.classList.remove("open"); openDrawer = null; }
    closeModal(false);
    closePalette();
    showBackdrop(false);
  }

  const modal = $("#confirm-modal");
  let modalResolve = null;
  function confirmDialog(options) {
    if (!modal) return Promise.resolve(window.confirm(options.text));
    $("#confirm-title", modal).textContent = options.title || "Are you sure?";
    $("[data-modal-text]", modal).textContent = options.text || "";
    const button = $("[data-modal-confirm]", modal);
    button.textContent = options.label || "Confirm";
    const info = options.tone === "info";
    button.className = "btn " + (info ? "primary" : "danger");
    $("[data-modal-icon]", modal).className = "modal-icon" + (info ? " info" : "");
    modal.classList.add("show");
    showBackdrop(true);
    setTimeout(() => button.focus(), 50);
    return new Promise((resolve) => { modalResolve = resolve; });
  }
  function closeModal(result) {
    if (!modal || !modal.classList.contains("show")) return;
    modal.classList.remove("show");
    if (!openDrawer) showBackdrop(false);
    if (modalResolve) { modalResolve(result); modalResolve = null; }
  }
  if (modal) {
    $("[data-modal-confirm]", modal).addEventListener("click", () => closeModal(true));
    $("[data-modal-cancel]", modal).addEventListener("click", () => closeModal(false));
  }
  if (backdrop) backdrop.addEventListener("click", () => { if (modal && modal.classList.contains("show")) closeModal(false); else closeAll(); });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!form.matches("form[data-confirm]") || form.dataset.confirmed === "1") return;
    event.preventDefault();
    confirmDialog({ title: form.dataset.confirmTitle, text: form.dataset.confirm, label: form.dataset.confirmLabel, tone: form.dataset.confirmTone })
      .then((ok) => { if (ok) { form.dataset.confirmed = "1"; if (form.dispatchEvent(new Event("aurora:confirmed", { cancelable: true }))) form.submit(); } });
  });

  document.addEventListener("click", (event) => {
    const opener = event.target.closest("[data-drawer-open]");
    if (opener) { event.preventDefault(); openDrawerById(opener.dataset.drawerOpen); return; }
    if (event.target.closest("[data-drawer-close]")) { closeAll(); return; }
    const copy = event.target.closest("[data-copy]");
    if (copy) {
      const code = copy.parentElement.querySelector("code");
      navigator.clipboard.writeText(code ? code.textContent : "").then(() => toast("Copied", "Command copied to the clipboard", "success", 2200));
      return;
    }
    const fill = event.target.closest("[data-fill]");
    if (fill) {
      const input = fill.closest("form").querySelector('[name="' + fill.dataset.fill + '"]');
      if (input) { input.value = fill.dataset.value; input.focus(); }
    }
  });

  // ---------------------------------------------------------------- command palette
  const palette = $("#palette");
  const paletteInput = palette && $("[data-palette-input]", palette);
  const paletteList = palette && $("[data-palette-list]", palette);
  let paletteItems = [];
  let paletteSelection = 0;
  try { paletteItems = JSON.parse(($("#palette-data") || {}).textContent || "{}").pages || []; } catch (e) { paletteItems = []; }
  paletteItems.push({ label: "Switch accent theme", action: "accent", icon: "palette", group: "Action" });

  function fuzzy(query, text) {
    query = query.toLowerCase(); text = text.toLowerCase();
    if (!query) return 1;
    if (text.includes(query)) return 2 + (text.startsWith(query) ? 1 : 0);
    let position = 0;
    for (const ch of query) { position = text.indexOf(ch, position); if (position < 0) return 0; position += 1; }
    return 1;
  }
  function renderPalette() {
    const query = paletteInput.value.trim();
    const matches = paletteItems.map((item) => [fuzzy(query, item.label + " " + item.group), item]).filter((pair) => pair[0] > 0)
      .sort((a, b) => b[0] - a[0]).map((pair) => pair[1]).slice(0, 10);
    paletteSelection = Math.min(paletteSelection, Math.max(0, matches.length - 1));
    paletteList.innerHTML = matches.map((item, index) => '<li class="' + (index === paletteSelection ? "sel" : "") + '" data-index="' + index + '">' +
      icon(item.icon || "chevron", "") + "<span>" + escapeHtml(item.label) + '</span><span class="group">' + escapeHtml(item.group || "") + "</span></li>").join("") ||
      '<li style="cursor:default">No match — try "users", "blocked" or "tracer"</li>';
    paletteList._matches = matches;
  }
  function runPaletteItem(item) {
    if (!item) return;
    closePalette();
    if (item.action === "accent") { cycleAccent(); return; }
    window.location.href = item.href;
  }
  function openPalette() {
    if (!palette) return;
    closeAll();
    palette.classList.add("show");
    showBackdrop(true);
    paletteInput.value = "";
    paletteSelection = 0;
    renderPalette();
    setTimeout(() => paletteInput.focus(), 30);
  }
  function closePalette() { if (palette && palette.classList.contains("show")) { palette.classList.remove("show"); if (!openDrawer) showBackdrop(false); } }
  if (palette) {
    paletteInput.addEventListener("input", () => { paletteSelection = 0; renderPalette(); });
    paletteInput.addEventListener("keydown", (event) => {
      const matches = paletteList._matches || [];
      if (event.key === "ArrowDown") { paletteSelection = (paletteSelection + 1) % Math.max(1, matches.length); renderPalette(); event.preventDefault(); }
      else if (event.key === "ArrowUp") { paletteSelection = (paletteSelection - 1 + matches.length) % Math.max(1, matches.length); renderPalette(); event.preventDefault(); }
      else if (event.key === "Enter") { runPaletteItem(matches[paletteSelection]); event.preventDefault(); }
    });
    paletteList.addEventListener("click", (event) => { const li = event.target.closest("li[data-index]"); if (li) runPaletteItem(paletteList._matches[Number(li.dataset.index)]); });
  }
  $$("[data-palette-open]").forEach((el) => el.addEventListener("click", openPalette));

  // ---------------------------------------------------------------- keyboard
  const goTo = { o: "/admin/overview", s: "/admin/sessions", t: "/admin/traffic", u: "/admin/users", f: "/admin/firewall", a: "/admin/activity", m: "/portal" };
  let pendingG = 0;
  document.addEventListener("keydown", (event) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); openPalette(); return; }
    if (event.key === "Escape") { closeAll(); return; }
    if (typing || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === "/") { event.preventDefault(); openPalette(); return; }
    if (event.key === "g") { pendingG = Date.now(); return; }
    if (pendingG && Date.now() - pendingG < 900 && goTo[event.key]) {
      if (goTo[event.key].startsWith("/admin") && document.body.dataset.role !== "admin") return;
      window.location.href = goTo[event.key];
    }
    pendingG = 0;
  });

  // ---------------------------------------------------------------- accent themes
  const ACCENTS = ["aurora", "matrix", "sunset", "glacier"];
  function applyAccent(name) { document.documentElement.dataset.accent = name; document.dispatchEvent(new CustomEvent("aurora:accent")); }
  function cycleAccent() {
    const next = ACCENTS[(ACCENTS.indexOf(document.documentElement.dataset.accent) + 1) % ACCENTS.length];
    try { localStorage.setItem("aurora-accent", next); } catch (e) { /* private mode */ }
    applyAccent(next);
    toast("Theme: " + next.charAt(0).toUpperCase() + next.slice(1), "Accent colours updated everywhere", "info", 2000);
  }
  try { const saved = localStorage.getItem("aurora-accent"); if (saved && ACCENTS.includes(saved)) applyAccent(saved); } catch (e) { /* ignore */ }
  $$("[data-accent-cycle]").forEach((el) => el.addEventListener("click", cycleAccent));
  function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

  // ---------------------------------------------------------------- misc widgets
  const clock = $("[data-clock]");
  function tickClock() { if (clock) clock.textContent = new Date().toLocaleTimeString(undefined, { hour12: false }); }
  tickClock();
  setInterval(tickClock, 1000);
  refreshTimes();
  setInterval(() => refreshTimes(), 30000);

  $$("[data-flash]").forEach((el) => {
    const tone = el.dataset.flash === "success" ? "success" : el.dataset.flash === "warn" ? "warn" : "error";
    toast(tone === "success" ? "Done" : tone === "warn" ? "Heads up" : "Something went wrong", el.textContent.trim(), tone, 6000);
  });

  $$("[data-card-filter]").forEach((input) => {
    input.addEventListener("input", () => {
      const query = input.value.trim().toLowerCase();
      $$(input.dataset.cardFilter).forEach((card) => { card.hidden = query && !(card.dataset.search || "").toLowerCase().includes(query); });
    });
  });

  $$("[data-strength-source]").forEach((input) => {
    const meter = input.closest(".field").querySelector("[data-strength]");
    input.addEventListener("input", () => {
      const value = input.value;
      let score = 0;
      if (value.length >= 6) score += 1;
      if (value.length >= 10) score += 1;
      if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score += 1;
      if (/\d/.test(value) && /[^A-Za-z0-9]/.test(value)) score += 1;
      if (meter) meter.dataset.score = value ? Math.max(1, score) : 0;
    });
  });

  $$("[data-range-for]").forEach((range) => {
    const target = document.getElementById(range.dataset.rangeFor);
    const out = range.closest("section") && range.closest("section").querySelector("[data-range-out]");
    const paint = () => {
      range.style.setProperty("--p", (range.value / range.max * 100) + "%");
      if (out) out.textContent = Number(range.value) ? range.value + " KB/s" : "unlimited";
    };
    range.addEventListener("input", () => { if (target) target.value = range.value; paint(); });
    if (target) target.addEventListener("input", () => { range.value = target.value || 0; paint(); });
    paint();
  });

  function countUp(el, to, formatter) {
    const from = Number(el.dataset.current || 0);
    el.dataset.current = to;
    if (reducedMotion || from === to) { el.textContent = formatter(to); return; }
    const started = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - started) / 650);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = formatter(from + (to - from) * eased);
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  // ---------------------------------------------------------------- live poller
  const listeners = [];
  let lastEventId = null;
  let pollTimer = null;
  let failures = 0;
  function onLive(callback) { listeners.push(callback); }

  async function poll() {
    try {
      const url = "/api/live" + (lastEventId !== null ? "?events_after=" + lastEventId : "?events_after=0");
      const data = await api(url);
      failures = 0;
      if (lastEventId === null) {
        lastEventId = data.events && data.events.length ? data.events[0].id : 0;
        data.events = [];
      } else if (data.events && data.events.length) {
        lastEventId = data.events[0].id;
        data.events.slice(0, 3).reverse().forEach(announce);
      }
      updateRail(data);
      listeners.forEach((callback) => { try { callback(data); } catch (error) { console.error(error); } });
    } catch (error) {
      failures += 1;
      if (error.status === 401) { window.location.href = "/login"; return; }
      setLiveLabel(failures > 2 ? "Reconnecting…" : null);
    }
    schedule();
  }
  function schedule() {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(poll, document.hidden ? 6000 : (failures ? 3000 : 1500));
  }
  function announce(event) {
    if (!["session", "security", "auth"].includes(event.category) && event.level !== "alert") return;
    const tone = event.level === "alert" ? "alert" : event.level === "warn" ? "warn" : event.level === "success" ? "success" : "info";
    toast(event.category === "session" ? "Session" : event.category === "security" ? "Security" : "Authentication", event.message, tone, 5200);
  }
  function setLiveLabel(text) { const label = $("[data-live-label]"); if (label) label.textContent = text || "Tunnel online"; }

  const railSpark = { values: [] };
  function updateRail(data) {
    setLiveLabel(null);
    const badge = $("[data-live-count]");
    const sessions = data.sessions || [];
    if (badge) { badge.textContent = sessions.length; badge.hidden = sessions.length === 0; }
    if (!data.live || !data.metrics) return;
    const total = (data.metrics.rate_up || 0) + (data.metrics.rate_down || 0);
    const rate = $("[data-rail-rate]");
    if (rate) rate.textContent = fmtRate(total);
    const clients = $("[data-rail-clients]");
    if (clients) clients.textContent = sessions.length + " online";
    const canvas = $("[data-rail-spark]");
    if (canvas && window.AuroraCharts) {
      railSpark.values = (data.metrics.history || []).slice(-40).map((p) => p.up + p.down);
      window.AuroraCharts.sparkline(canvas, railSpark.values, cssVar("--a1"));
    }
  }

  let liveStarted = false;
  function startLive() {
    if (liveStarted || document.body.dataset.role !== "admin") return;
    liveStarted = true;
    poll();
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden && pollTimer) { clearTimeout(pollTimer); poll(); } });

  window.Aurora = { $, $$, fmtBytes, fmtRate, splitRate, fmtDuration, relTime, parseUtc, hue, escapeHtml, icon, api, toast,
                    confirmDialog, openDrawer: openDrawerById, closeAll, onLive, countUp, refreshTimes, cssVar, reducedMotion, startLive };
  document.addEventListener("DOMContentLoaded", startLive);
  if (document.readyState !== "loading") setTimeout(startLive, 0);
})();

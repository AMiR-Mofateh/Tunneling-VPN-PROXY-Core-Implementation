/* Page controllers of the Aurora panel (selected by <body data-page>). */
(function () {
  "use strict";
  const A = window.Aurora;
  const C = window.AuroraCharts;
  const V = window.AuroraVisuals;
  const { $, $$ } = A;
  const page = document.body.dataset.page;

  const EVENT_ICONS = { session: "sessions", auth: "key", admin: "settings", security: "shield-check", quota: "gauge", system: "server", firewall: "firewall" };
  function eventItem(event, full) {
    const li = document.createElement("li");
    li.className = "tone-" + event.level + " fresh";
    li.dataset.cat = event.category;
    const meta = full ? event.category + (event.actor ? " · by " + event.actor : "") : (event.actor ? "by " + event.actor : "");
    li.innerHTML = '<span class="f-ico">' + A.icon(EVENT_ICONS[event.category] || "info") + '</span><span class="f-msg">' + A.escapeHtml(event.message) +
      (meta ? "<small>" + A.escapeHtml(meta) + "</small>" : "") + '</span><time datetime="' + event.timestamp.replace(" ", "T") + 'Z" data-rel></time>';
    A.refreshTimes(li);
    return li;
  }
  function prependEvents(feed, events, full, limit) {
    if (!feed || !events || !events.length) return;
    const emptyState = feed.querySelector(".empty");
    if (emptyState) emptyState.closest("li").remove();
    events.slice().reverse().forEach((event) => {
      if (Number(event.id) <= Number(feed.dataset.lastEvent || 0)) return;
      feed.prepend(eventItem(event, full));
      feed.dataset.lastEvent = event.id;
    });
    while (limit && feed.children.length > limit) feed.lastElementChild.remove();
  }

  // ===================================================================== overview
  function overview() {
    const boot = JSON.parse(($("#boot") || {}).textContent || "{}");
    const chartBox = $("[data-live-chart]");
    const chart = chartBox ? new C.LiveArea(chartBox) : null;
    const tunnelCanvas = $("[data-tunnel-core]");
    const tunnel = tunnelCanvas && V ? new V.TunnelCore(tunnelCanvas) : null;
    const topoBox = $("[data-topology]");
    const topo = topoBox && V ? new V.Constellation(topoBox.querySelector("canvas")) : null;
    let summary = boot.summary || {};
    const feed = $("[data-feed]");

    function renderSummary(data) {
      summary = data.summary || summary;
      const donutWrap = $("[data-protocols]");
      if (donutWrap) C.donut($("[data-donut]", donutWrap), $("[data-donut-legend]", donutWrap),
        (summary.protocols || []).map((p) => ({ label: p.protocol, value: p.flows })));
      const hoursEl = $("[data-hours]");
      if (hoursEl) C.hours(hoursEl, summary.per_hour);
      const blocked = $('[data-kpi="blocked"]');
      if (blocked) A.countUp(blocked, summary.blocked || 0, (v) => Math.round(v));
      const flows = $('[data-kpi="flows"]');
      if (flows) flows.textContent = summary.flows || 0;
      const bars = $("[data-top-destinations]");
      if (bars && summary.top_destinations && summary.top_destinations.length) {
        const max = Math.max(...summary.top_destinations.map((d) => d.flows));
        bars.innerHTML = summary.top_destinations.map((d) => '<div class="bar-row"><span class="glyph" style="--h:' + A.hue(d.destination) + '">' +
          A.escapeHtml(d.destination.charAt(0).toUpperCase()) + '</span><div><div class="label"><span>' + A.escapeHtml(d.destination) + "</span>" +
          (d.blocked ? '<span class="chip bad">' + d.blocked + " blocked</span>" : "") + '</div><div class="bar-track"><div class="bar-fill' +
          (d.blocked && d.blocked === d.flows ? " bad" : "") + '" style="width:' + (d.flows / max * 100).toFixed(1) + '%"></div></div></div><span class="count">' + d.flows + "</span></div>").join("");
      }
    }
    renderSummary({ summary });
    if (topo) topo.update((boot.snapshot && boot.snapshot.sessions) || [], summary.top_destinations);

    const sparkHistory = { sessions: [], rate: [] };
    function renderLive(data) {
      const sessions = data.sessions || [];
      const metrics = data.metrics || {};
      const history = metrics.history || [];
      if (chart && data.live) chart.setData(history);
      const online = $('[data-kpi="online"]');
      if (online) A.countUp(online, sessions.length, (v) => Math.round(v));
      const split = $('[data-kpi="online-split"]');
      if (split) { const tun = sessions.filter((s) => s.mode === "tun").length; split.textContent = tun + " TUN · " + (sessions.length - tun) + " proxy"; }
      if (data.live) {
        const total = (metrics.rate_up || 0) + (metrics.rate_down || 0);
        const rate = $('[data-kpi="rate"]');
        if (rate) rate.textContent = A.fmtRate(total);
        $('[data-kpi="rate-up"]').textContent = A.fmtRate(metrics.rate_up);
        $('[data-kpi="rate-down"]').textContent = A.fmtRate(metrics.rate_down);
        const [number, unit] = A.splitRate(total);
        $("[data-core-rate]").textContent = number;
        $("[data-core-unit]").textContent = unit;
        $("[data-core-up]").textContent = A.fmtRate(metrics.rate_up);
        $("[data-core-down]").textContent = A.fmtRate(metrics.rate_down);
        if (data.server) $("[data-core-uptime]").textContent = A.fmtDuration(data.server.uptime_seconds);
        if (tunnel) tunnel.setRates(metrics.rate_up, metrics.rate_down);
        sparkHistory.rate = history.slice(-40).map((p) => p.up + p.down);
        sparkHistory.sessions = history.slice(-40).map((p) => p.sessions);
        const rateSpark = $('[data-spark="rate"]');
        if (rateSpark) C.sparkline(rateSpark, sparkHistory.rate, A.cssVar("--a1"));
        const sessionSpark = $('[data-spark="sessions"]');
        if (sessionSpark) C.sparkline(sessionSpark, sparkHistory.sessions, A.cssVar("--ok"));
        Object.entries(metrics.counters || {}).forEach(([key, value]) => {
          const el = $('[data-counter="' + key + '"]');
          if (el) el.textContent = key === "heartbeat_timeouts" ? value + " drop(s)" : value;
        });
      }
      if (data.counts) {
        const today = $('[data-kpi="today"]');
        if (today) today.textContent = A.fmtBytes(data.counts.bytes_up_today + data.counts.bytes_down_today);
        const sessionsToday = $('[data-kpi="sessions-today"]');
        if (sessionsToday) sessionsToday.textContent = data.counts.sessions_today + " session(s) today";
      }
      if (topo) topo.update(sessions, summary.top_destinations);
      const topoCount = $("[data-topo-count]");
      if (topoCount) topoCount.textContent = sessions.length + " client(s)";
      const topoEmpty = $("[data-topo-empty]");
      if (topoEmpty) topoEmpty.hidden = sessions.length > 0;
      prependEvents(feed, data.events, false, 9);
      if (data.live) {
        const table = $("[data-conn-table]");
        if (table) table.textContent = data.connection_table;
        const streams = $("[data-mux-streams]");
        if (streams) streams.textContent = (data.sessions || []).reduce((sum, s) => sum + ((s.streams && s.streams.active) || 0), 0);
        const pool = $("[data-ip-pool]");
        if (pool && data.ip_pool) pool.textContent = data.ip_pool.in_use + " / " + data.ip_pool.capacity;
        const lockouts = $("[data-lockouts]");
        if (lockouts) lockouts.textContent = data.auth_lockouts;
      }
    }
    A.onLive(renderLive);
    if (boot.snapshot) renderLive(Object.assign({ live: true }, boot.snapshot, { counts: boot.counts, events: [] }));
    setInterval(() => A.api("/api/overview").then(renderSummary).catch(() => {}), 15000);
  }

  // ===================================================================== sessions
  function sessions() {
    const grid = $("[data-session-grid]");
    const sparks = new Map();
    $$("[data-spark-session]").forEach((canvas) => {
      const points = JSON.parse(canvas.dataset.points || "[]");
      sparks.set(Number(canvas.dataset.sparkSession), points);
      C.sparkline(canvas, points.map((p) => p[0] + p[1]), A.cssVar("--a2"));
    });
    let reloadPending = false;

    function removeCard(card) {
      card.classList.add("leaving");
      setTimeout(() => { card.remove(); updateEmpty(); }, 450);
    }
    function updateEmpty() {
      const count = $$("[data-session]").length;
      const empty = $("[data-session-empty]");
      if (empty) empty.hidden = count > 0;
      const total = $("[data-session-total]");
      if (total) total.textContent = count;
    }

    A.onLive((data) => {
      if (!data.live) return;
      const live = new Map((data.sessions || []).map((s) => [s.id, s]));
      $$("[data-session]").forEach((card) => {
        const session = live.get(Number(card.dataset.session));
        if (!session) { removeCard(card); return; }
        const traffic = session.traffic || {};
        $('[data-f="rate_up"]', card).textContent = A.fmtRate(traffic.rate_up);
        $('[data-f="rate_down"]', card).textContent = A.fmtRate(traffic.rate_down);
        $('[data-f="total"]', card).textContent = A.fmtBytes((traffic.bytes_up || 0) + (traffic.bytes_down || 0));
        $('[data-f="duration"]', card).textContent = A.fmtDuration(session.duration);
        $('[data-f="rtt"]', card).textContent = session.channel.rtt_ms != null ? session.channel.rtt_ms.toFixed(1) + " ms" : "—";
        $('[data-f="streams"]', card).textContent = session.mux ? session.streams.active + " / " + session.streams.opened : "—";
        const canvas = $("[data-spark-session]", card);
        if (canvas) C.sparkline(canvas, (traffic.spark || []).map((p) => p[0] + p[1]), A.cssVar("--a2"));
      });
      const known = new Set($$("[data-session]").map((card) => Number(card.dataset.session)));
      const fresh = (data.sessions || []).filter((s) => !known.has(s.id));
      if (fresh.length && !reloadPending) {
        reloadPending = true;
        A.toast("New session", fresh.map((s) => s.username).join(", ") + " just connected", "success", 1800);
        setTimeout(() => window.location.reload(), 1200);
      }
    });

    document.addEventListener("aurora:confirmed", (event) => {
      const form = event.target;
      if (!form.dataset.kick || document.body.dataset.live !== "on") return;
      event.preventDefault();
      A.api("/api/sessions/" + form.dataset.kick + "/kick", { method: "POST" })
        .then(() => { A.toast("Session kicked", "The client was told why and disconnected", "success"); const card = form.closest("[data-session]"); if (card) removeCard(card); })
        .catch(() => A.toast("Already gone", "That session was no longer active", "warn"));
    });
    if (grid) updateEmpty();
  }

  // ===================================================================== traffic
  function traffic() {
    const table = $("[data-traffic-table]");
    const toggle = $("[data-live-tail]");
    const form = $("[data-traffic-filters]");
    if (form) $$('input[name="status"], select', form).forEach((el) => el.addEventListener("change", () => form.submit()));
    if (!table || !toggle) return;
    let lastId = Number(table.dataset.lastId || 0);
    const params = new URLSearchParams(window.location.search);
    params.delete("page");
    function row(entry) {
      const tr = document.createElement("tr");
      tr.className = "fresh" + (entry.blocked ? " is-blocked" : "");
      const protoTone = entry.protocol === "TCP" ? "a1" : entry.protocol === "UDP" ? "a2" : entry.protocol === "ICMP" ? "a3" : "";
      tr.innerHTML = '<td><time datetime="' + entry.timestamp.replace(" ", "T") + 'Z" data-rel></time></td>' +
        '<td><div class="cell-main"><span class="avatar" style="--h:' + A.hue(entry.username) + '">' + A.escapeHtml(entry.username.slice(0, 2).toUpperCase()) + "</span><b>" + A.escapeHtml(entry.username) + "</b></div></td>" +
        '<td class="mono">' + A.escapeHtml(entry.dest_ip) + "</td>" +
        "<td>" + (entry.domain ? '<div class="cell-main"><span class="glyph" style="--h:' + A.hue(entry.domain) + '">' + A.escapeHtml(entry.domain.charAt(0).toUpperCase()) + "</span><span>" + A.escapeHtml(entry.domain) + "</span></div>" : '<span class="muted">—</span>') + "</td>" +
        '<td class="num">' + (entry.dest_port || "—") + '</td><td><span class="chip mono ' + protoTone + '">' + A.escapeHtml(entry.protocol || "?") + "</span></td>" +
        "<td>" + (entry.blocked ? '<span class="chip bad"><span class="dot"></span>Blocked</span>' : '<span class="chip ok"><span class="dot"></span>Allowed</span>') + "</td>";
      A.refreshTimes(tr);
      return tr;
    }
    async function tail() {
      if (toggle.checked && !document.hidden) {
        params.set("after_id", lastId);
        try {
          const data = await A.api("/api/traffic?" + params.toString());
          const body = table.tBodies[0];
          const placeholder = body.querySelector(".empty");
          if (placeholder && data.entries.length) placeholder.closest("tr").remove();
          data.entries.slice().reverse().forEach((entry) => { body.prepend(row(entry)); lastId = Math.max(lastId, entry.id); });
          while (body.children.length > 200) body.lastElementChild.remove();
        } catch (error) { /* transient */ }
      }
      setTimeout(tail, 2000);
    }
    tail();
  }

  // ===================================================================== firewall
  function firewall() {
    const ruleForm = $("[data-rule-form]");
    if (ruleForm) {
      const userField = $("[data-user-field]", ruleForm);
      $$("[data-scope]", ruleForm).forEach((radio) => radio.addEventListener("change", () => { userField.hidden = radio.value !== "user" || !radio.checked; }));
    }
    const tracer = $("[data-tracer]");
    if (!tracer) return;
    const lane = $("[data-lane]");
    const verdict = $("[data-verdict]");
    tracer.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(tracer);
      const steps = $$(".chain-step");
      steps.forEach((step) => step.classList.remove("scanning", "skip", "hit-block", "hit-accept", "na"));
      verdict.hidden = true;
      let result;
      try {
        result = await A.api("/api/firewall/trace?" + new URLSearchParams({ user_id: data.get("user_id"), dest: data.get("dest"), port: data.get("port") || "" }));
      } catch (error) { A.toast("Trace failed", error.message, "error"); return; }
      lane.classList.remove("run", "blocked");
      void lane.offsetWidth;
      lane.classList.toggle("blocked", result.blocked);
      lane.classList.add("run");
      const applicable = (result.applicable_ids || []).map(String);
      steps.forEach((step) => { if (step.dataset.ruleId !== "default" && !applicable.includes(step.dataset.ruleId)) step.classList.add("na"); });
      const visited = result.steps.map((s) => String(s.rule.id));
      const order = steps.filter((step) => step.dataset.ruleId !== "default");
      const sequence = order.filter((step) => visited.includes(step.dataset.ruleId));
      const matchedId = result.rule ? String(result.rule.id) : "default";
      const highlight = sequence.concat(matchedId === "default" ? [steps.find((s) => s.dataset.ruleId === "default")] : []);
      highlight.forEach((step, index) => {
        if (!step) return;
        setTimeout(() => {
          step.classList.add("scanning");
          setTimeout(() => {
            step.classList.remove("scanning");
            if (step.dataset.ruleId === matchedId) step.classList.add(result.blocked ? "hit-block" : "hit-accept");
            else step.classList.add("skip");
          }, 280);
        }, index * 320);
      });
      setTimeout(() => {
        verdict.hidden = false;
        verdict.className = "verdict " + (result.blocked ? "blocked" : "accepted");
        $("[data-verdict-icon]", verdict).innerHTML = A.icon(result.blocked ? "ban" : "check", "lg");
        const target = result.destination + (result.port ? ":" + result.port : "") + (result.domain && result.resolved_ip ? " → " + result.resolved_ip : "");
        $("[data-verdict-title]", verdict).textContent = (result.blocked ? "Blocked · " : "Accepted · ") + target;
        $("[data-verdict-text]", verdict).textContent = result.rule
          ? "Decided by rule #" + result.rule.id + " (" + (result.rule.scope === "user" ? "per-user exception" : "global") + ") after checking " + result.steps.length + " of " + result.chain_length + " rule(s)."
          : "No rule matched (" + result.chain_length + " checked) — the default policy forwards the packet.";
      }, Math.max(1, highlight.length) * 320 + 300);
    });
  }

  // ===================================================================== activity
  function activity() {
    const feed = $("[data-feed-full]");
    const filter = $("[data-event-filter]");
    let category = "";
    function applyFilter() { $$("li[data-cat]", feed).forEach((li) => { li.hidden = category && li.dataset.cat !== category; }); }
    if (filter) filter.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-cat]");
      if (!button) return;
      $$("button", filter).forEach((b) => b.classList.toggle("on", b === button));
      category = button.dataset.cat;
      applyFilter();
    });
    A.onLive((data) => { prependEvents(feed, data.events, true, 250); applyFilter(); });
  }

  // ===================================================================== portal
  function portal() {
    const tabs = $("[data-tabs]");
    if (tabs) tabs.addEventListener("click", (event) => {
      const button = event.target.closest("[data-tab]");
      if (!button) return;
      $$("[data-tab]", tabs).forEach((b) => b.classList.toggle("on", b === button));
      $$("[data-tab-panel]").forEach((panel) => { panel.hidden = panel.dataset.tabPanel !== button.dataset.tab; });
    });
    const state = $("[data-conn-state]");
    async function refresh() {
      try {
        const me = await A.api("/api/me");
        const up = me.sessions.reduce((sum, s) => sum + (s.traffic.rate_up || 0), 0);
        const down = me.sessions.reduce((sum, s) => sum + (s.traffic.rate_down || 0), 0);
        $('[data-me="up"]').textContent = A.fmtRate(up);
        $('[data-me="down"]').textContent = A.fmtRate(down);
        $('[data-me="used"]').textContent = A.fmtBytes(me.quota_used_bytes);
        if (state) {
          state.classList.toggle("on", me.sessions.length > 0);
          $("[data-conn-label]", state).textContent = me.sessions.length ? "Connected · " + me.sessions.length + " session(s)" : "Not connected";
          const dot = $(".live-dot", state);
          if (dot) dot.style.cssText = me.sessions.length ? "" : "animation:none;opacity:.5";
        }
      } catch (error) { /* ignore */ }
      setTimeout(refresh, document.hidden ? 8000 : 2500);
    }
    refresh();
  }

  // ===================================================================== login
  function login() {
    const canvas = $("#warp");
    if (canvas && V) new V.Warp(canvas);
    const reveal = $("[data-reveal]");
    if (reveal) reveal.addEventListener("click", () => {
      const input = document.getElementById(reveal.dataset.reveal);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      reveal.innerHTML = A.icon(show ? "eye-off" : "eye");
    });
    const caps = $("[data-caps]");
    const password = $("#password");
    if (caps && password) password.addEventListener("keyup", (event) => caps.classList.toggle("show", event.getModifierState && event.getModifierState("CapsLock")));
    const typer = $("[data-typer]");
    if (!typer) return;
    const script = [
      ["$ ", "python3 client.py --mode proxy\n", ""],
      ["", "→ ClientHello  DH-2048 · nonce 8f3c…a91d\n", "dim"],
      ["", "← ServerHello  + PSK proof ", "dim"], ["", "verified\n", "ok"],
      ["", "→ HKDF-SHA256  4 record keys derived\n", "dim"],
      ["", "→ auth student ", "dim"], ["", "ok · session #42\n", "ok"],
      ["", "⇄ tunnel up · AEAD · fingerprint ", "dim"], ["", "87b1:5cbd:d2e7:7448\n", "acc"],
      ["", "⇄ 12 streams multiplexed · rtt 3.1 ms", ""],
    ];
    if (A.reducedMotion) {
      typer.innerHTML = script.map((s) => s[0] + (s[2] ? '<span class="' + s[2] + '">' + A.escapeHtml(s[1]) + "</span>" : A.escapeHtml(s[1]))).join("");
      return;
    }
    typer.innerHTML = "";
    let part = 0;
    let char = 0;
    let html = "";
    function type() {
      if (part >= script.length) { typer.innerHTML = html + '<span class="caret"></span>'; return; }
      const [prefix, body, tone] = script[part];
      if (char === 0) html += A.escapeHtml(prefix);
      const ch = A.escapeHtml(body.charAt(char));
      html += tone ? '<span class="' + tone + '">' + ch + "</span>" : ch;
      char += 1;
      if (char >= body.length) { part += 1; char = 0; }
      typer.innerHTML = html + '<span class="caret"></span>';
      setTimeout(type, body.charAt(char - 1) === "\n" ? 380 : 18 + Math.random() * 24);
    }
    setTimeout(type, 500);
  }

  // ===================================================================== users
  function users() {
    if (window.location.hash === "#new-user") A.openDrawer("new-user");
  }

  const controllers = { overview, sessions, traffic, firewall, activity, portal, login, users };
  if (controllers[page]) controllers[page]();
})();

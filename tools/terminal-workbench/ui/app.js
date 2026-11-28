/* Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173) */
/* Zero-CDN 3-surface Browser Cockpit controller (strict CSP, DOM-safe textContent only). */

(function () {
  "use strict";

  const BASE_PATH = (document.body.getAttribute("data-base-path") || "").replace(/\/$/, "");
  const encoder = new TextEncoder();

  const state = {
    me: null,
    pool: null,
    sessions: [],
    activeSessionId: null,
    ws: null,
    wsConnected: false,
    manualDisconnect: false,
    reconnectTimer: 0,
    reconnectDelayMs: 600,
    tokenCountdownTimer: 0,
    tokenExpiresAt: 0,
    lastTokenCommands: { env: "", direct: "" },
    term: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function apiUrl(path) {
    return BASE_PATH + path;
  }

  function wsUrl(sessionId) {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return proto + "//" + window.location.host + BASE_PATH + "/ws/sessions/" + encodeURIComponent(sessionId);
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    window.clearTimeout(showToast._t);
    showToast._t = window.setTimeout(() => el.classList.add("hidden"), 2800);
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ credentials: "same-origin" }, options || {});
    const headers = Object.assign({ "X-Requested-With": "nexus-terminal-workbench" }, opts.headers || {});
    if (opts.body && typeof opts.body === "object") {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    opts.headers = headers;
    const resp = await fetch(apiUrl(path), opts);
    if (resp.status === 401 && state.me && state.me.auth_mode === "dev-login") {
      window.location.assign(apiUrl("/login"));
      throw new Error("Session expired");
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || "Request failed (" + resp.status + ")");
    }
    return data;
  }

  function setView(viewName) {
    document.body.setAttribute("data-view", viewName);
    document.querySelectorAll(".view-btn").forEach((btn) => {
      const active = btn.getAttribute("data-view-target") === viewName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    if (viewName !== "cli" && state.term) {
      window.requestAnimationFrame(() => {
        state.term.fit();
        $("terminal-viewport").focus();
      });
    }
    renderCliSurface();
  }

  function setWsVisual(status, label) {
    const dot = $("ws-dot");
    dot.className = "status-dot " + status;
    $("ws-status-text").textContent = label;
    const btn = $("btn-reconnect");
    btn.disabled = !state.activeSessionId;
    btn.textContent = status === "connected" ? "Disconnect" : "Reconnect";
  }

  function getActiveSession() {
    return state.sessions.find((s) => s.session_id === state.activeSessionId) || null;
  }

  function renderHeaderAndPool() {
    if (state.me) {
      $("stream-badge").textContent = "stream: " + state.me.stream_name;
      $("backend-badge").textContent = "backend: " + state.me.backend;
      const persistLabel = state.me.backend === "local-tmux" ? "tmux persistent" : "persistent PTY";
      const hintEl = $("footer-hint");
      if (hintEl) {
        hintEl.textContent = "VT100 / ANSI / 256-color / TrueColor · Alt-Screen (?1049h) · " + persistLabel + " across disconnect";
      }
      $("user-name").textContent = state.me.username;
      $("user-hash").textContent = state.me.owner_sub_hash;
      if (state.me.auth_mode === "dev-login") {
        $("btn-logout").classList.remove("hidden");
      }
      if (state.me.capabilities) {
        if (!state.me.capabilities.cockpit_split_pane) {
          $("btn-view-cockpit").classList.add("hidden");
          if (document.body.getAttribute("data-view") === "cockpit") setView("tui");
        }
        if (!state.me.capabilities.allow_native_attach) {
          $("btn-view-cli").classList.add("hidden");
          $("btn-open-cli-surface").disabled = true;
        }
      }
    }

    if (state.pool) {
      const ready = state.pool.warm_ready || 0;
      const target = state.pool.warm_pool_size || 0;
      const prov = state.pool.warm_provisioning || 0;
      $("pool-pill-text").textContent = "Warm Pool: " + ready + "/" + target + " ready";
      const dot = $("pool-dot");
      dot.className = "dot " + (ready > 0 || target === 0 ? "dot-ok" : "dot-warn");

      const pct = target > 0 ? Math.min(100, Math.round((ready / target) * 100)) : 100;
      $("pool-bar-fill").style.width = pct + "%";
      $("insp-pool-ready").textContent = ready + " / " + target;
      $("insp-pool-prov").textContent = String(prov);
      $("insp-pool-user").textContent = state.pool.caller_active_sessions + " / " + state.pool.max_sessions_per_user;
      $("insp-pool-total").textContent = state.pool.total_active_sessions + " / " + state.pool.max_total_sessions;
      $("insp-pool-avg").textContent = state.pool.avg_claim_ms ? state.pool.avg_claim_ms + " ms" : "—";
      $("quota-pill").textContent = state.pool.caller_active_sessions + "/" + state.pool.max_sessions_per_user;
    }
  }

  function formatClientsSummary(clients) {
    if (!clients || !clients.length) return "0 attached";
    const browsers = clients.filter((c) => c.kind === "browser").length;
    const clis = clients.filter((c) => c.kind === "cli").length;
    const parts = [];
    if (browsers) parts.push(browsers > 1 ? browsers + " Browser" : "Browser");
    if (clis) parts.push(clis > 1 ? clis + " CLI" : "CLI");
    return clients.length + " attached: " + (parts.join(" + ") || "client");
  }

  function renderTabs() {
    const container = $("session-tabs");
    container.textContent = "";
    state.sessions.forEach((sess) => {
      const isActive = sess.session_id === state.activeSessionId;
      const tab = document.createElement("div");
      tab.className = "session-tab" + (isActive ? " active" : "");
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", isActive ? "true" : "false");

      const dot = document.createElement("span");
      dot.className = "dot " + (isActive && state.wsConnected ? "dot-ok" : "");
      tab.appendChild(dot);

      const label = document.createElement("span");
      label.textContent = sess.title + " (" + sess.session_id.slice(-4) + ")";
      tab.appendChild(label);

      const closeBtn = document.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "tab-close";
      closeBtn.textContent = "×";
      closeBtn.title = "Close session";
      closeBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closeSession(sess.session_id);
      });
      tab.appendChild(closeBtn);

      tab.addEventListener("click", () => selectSession(sess.session_id));
      container.appendChild(tab);
    });
  }

  function renderInspector() {
    const sess = getActiveSession();
    $("btn-reset-session").disabled = !sess;
    $("btn-reconnect").disabled = !sess;
    if (!sess) {
      $("active-session-title").textContent = "No session selected";
      $("active-slot-id").textContent = "—";
      $("clients-pill-text").textContent = "0 attached";
      $("insp-session-id").textContent = "—";
      $("insp-slot-id").textContent = "—";
      $("insp-backend").textContent = "—";
      $("insp-claim-ms").textContent = "—";
      $("insp-reset-ms").textContent = "—";
      $("insp-reset-count").textContent = "0";
      $("insp-clients").textContent = "0 attached";
      $("insp-socket").textContent = "—";
      return;
    }

    $("active-session-title").textContent = sess.title;
    $("active-slot-id").textContent = "slot:" + sess.slot_id;
    const summary = formatClientsSummary(sess.attached_clients || []);
    $("clients-pill-text").textContent = summary;

    $("insp-session-id").textContent = sess.session_id;
    $("insp-slot-id").textContent = sess.slot_id;
    $("insp-backend").textContent = sess.backend;
    $("insp-claim-ms").textContent = sess.claim_latency_ms + " ms" + (sess.warm_hit ? " (warm hit)" : " (cold)");
    $("insp-reset-ms").textContent = sess.last_reset_ms !== null ? sess.last_reset_ms + " ms" : "Not reset yet";
    $("insp-reset-count").textContent = String(sess.reset_count || 0);
    $("insp-clients").textContent = summary;

    if (state.me) {
      $("insp-user").textContent = state.me.username + " (" + state.me.auth_source + ")";
      $("insp-groups").textContent = (state.me.groups || []).join(", ") || "—";
      $("insp-owner-hash").textContent = state.me.owner_sub_hash;
    }
    const iso = sess.isolation || {};
    $("insp-socket").textContent = iso.pod_name
      ? (iso.namespace || "terminal") + "/" + iso.pod_name
      : iso.tmux_socket || "isolated-pty:" + sess.slot_id;
  }

  function renderCliSurface() {
    const sess = getActiveSession();
    $("cli-session-pill").textContent = "Target Session: " + (sess ? sess.session_id : "none");
    $("cli-coattach-pill").textContent = "Live Clients: " + formatClientsSummary(sess ? sess.attached_clients : []);
    $("btn-mint-token").disabled = !sess || (state.me && state.me.capabilities && !state.me.capabilities.allow_native_attach);
  }

  function disconnectWs(manual) {
    state.manualDisconnect = Boolean(manual);
    window.clearTimeout(state.reconnectTimer);
    if (state.ws) {
      try {
        state.ws.onclose = null;
        state.ws.close(1000, manual ? "user disconnect" : "switch session");
      } catch (_e) {
        /* ignore */
      }
      state.ws = null;
    }
    state.wsConnected = false;
    const engineLabel = state.me && state.me.backend === "local-tmux" ? "tmux" : "persistent PTY";
    setWsVisual("disconnected", manual ? "Disconnected (" + engineLabel + " session kept alive)" : "Disconnected");
    renderTabs();
  }

  function connectWs(sessionId) {
    disconnectWs(false);
    if (!sessionId) return;
    setWsVisual("reconnecting", "Connecting WebSocket…");

    const ws = new WebSocket(wsUrl(sessionId));
    ws.binaryType = "arraybuffer";
    state.ws = ws;

    ws.onopen = () => {
      state.wsConnected = true;
      state.reconnectDelayMs = 600;
      setWsVisual("connected", "Connected · live PTY stream");
      renderTabs();
      if (state.term) {
        sendResize(state.term.cols, state.term.rows);
        $("terminal-viewport").focus();
      }
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        if (state.term) {
          state.term.writeBytes(new Uint8Array(ev.data));
        }
        return;
      }
      if (typeof ev.data === "string") {
        let msg = null;
        try {
          msg = JSON.parse(ev.data);
        } catch (_e) {
          return;
        }
        if (!msg || typeof msg !== "object") return;
        const sess = getActiveSession();
        if (msg.type === "ready" || msg.type === "clients") {
          if (sess && Array.isArray(msg.clients)) {
            sess.attached_clients = msg.clients;
            renderInspector();
            renderCliSurface();
          }
        } else if (msg.type === "session_reset") {
          if (state.term) {
            state.term.reset();
            state.term.writeText(
              "\x1b[36m[throwaway reset complete · slot " + msg.slot_id + " · " + msg.latency_ms + " ms]\x1b[0m\r\n"
            );
            sendResize(state.term.cols, state.term.rows);
          }
          refreshState();
        } else if (msg.type === "session_closed") {
          state.manualDisconnect = true;
          setWsVisual("disconnected", "Session closed");
          showToast("Session closed");
          refreshState();
        } else if (msg.type === "auth_expired") {
          state.manualDisconnect = true;
          showToast("Session authentication expired — re-authenticating…");
          window.setTimeout(() => {
            if (state.me && state.me.auth_mode === "dev-login") {
              window.location.assign(apiUrl("/login"));
            } else {
              window.location.reload();
            }
          }, 400);
        }
      }
    };

    ws.onerror = () => {
      /* handled by onclose */
    };

    ws.onclose = (ev) => {
      if (state.ws !== ws) return;
      state.ws = null;
      state.wsConnected = false;
      renderTabs();
      if (ev && ev.code === 4401) {
        state.manualDisconnect = true;
        setWsVisual("disconnected", "Authentication expired — reloading…");
        window.setTimeout(() => {
          if (state.me && state.me.auth_mode === "dev-login") {
            window.location.assign(apiUrl("/login"));
          } else {
            window.location.reload();
          }
        }, 400);
        return;
      }
      if (state.manualDisconnect || state.activeSessionId !== sessionId) {
        const engineLabel = state.me && state.me.backend === "local-tmux" ? "tmux" : "persistent PTY";
        setWsVisual("disconnected", "Disconnected (" + engineLabel + " session kept alive)");
        return;
      }
      setWsVisual("reconnecting", "Reconnecting in " + Math.round(state.reconnectDelayMs / 100) / 10 + "s…");
      state.reconnectTimer = window.setTimeout(() => {
        state.reconnectDelayMs = Math.min(5000, state.reconnectDelayMs * 1.5);
        if (state.activeSessionId === sessionId && !state.manualDisconnect) {
          connectWs(sessionId);
        }
      }, state.reconnectDelayMs);
    };
  }

  function sendResize(cols, rows) {
    $("term-dims").textContent = cols + "×" + rows;
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ type: "resize", cols: cols, rows: rows }));
    }
  }

  function sendInput(str) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(encoder.encode(str));
    }
  }

  function selectSession(sessionId) {
    if (state.activeSessionId === sessionId && state.wsConnected) return;
    state.activeSessionId = sessionId;
    if (state.term) state.term.reset();
    renderTabs();
    renderInspector();
    renderCliSurface();
    connectWs(sessionId);
  }

  async function createSession() {
    try {
      const sess = await apiFetch("/api/sessions", { method: "POST", body: {} });
      state.sessions.push(sess);
      const pill = $("latency-pill");
      pill.textContent = "Claim: " + sess.claim_latency_ms + " ms" + (sess.warm_hit ? " · warm" : " · cold");
      pill.classList.remove("hidden");
      showToast("Claimed fresh slot " + sess.slot_id + " in " + sess.claim_latency_ms + " ms");
      await refreshPool();
      selectSession(sess.session_id);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function resetActiveSession() {
    const sess = getActiveSession();
    if (!sess) return;
    $("btn-reset-session").disabled = true;
    try {
      const updated = await apiFetch("/api/sessions/" + encodeURIComponent(sess.session_id) + "/reset", {
        method: "POST",
        body: {},
      });
      const idx = state.sessions.findIndex((s) => s.session_id === sess.session_id);
      if (idx >= 0) state.sessions[idx] = updated;
      const pill = $("latency-pill");
      pill.textContent = "Reset: " + updated.reset_latency_ms + " ms" + (updated.warm_hit ? " · warm" : " · cold");
      pill.classList.remove("hidden");
      showToast("Throwaway OS Reset in " + updated.reset_latency_ms + " ms (old scratch wiped)");
      renderTabs();
      renderInspector();
      await refreshPool();
      window.setTimeout(refreshPool, 900);
    } catch (err) {
      showToast(err.message);
    } finally {
      $("btn-reset-session").disabled = !getActiveSession();
    }
  }

  async function closeSession(sessionId) {
    try {
      await apiFetch("/api/sessions/" + encodeURIComponent(sessionId), { method: "DELETE" });
      state.sessions = state.sessions.filter((s) => s.session_id !== sessionId);
      if (state.activeSessionId === sessionId) {
        disconnectWs(true);
        if (state.sessions.length > 0) {
          selectSession(state.sessions[0].session_id);
        } else {
          state.activeSessionId = null;
          if (state.term) state.term.reset();
        }
      }
      renderTabs();
      renderInspector();
      renderCliSurface();
      await refreshPool();
    } catch (err) {
      showToast(err.message);
    }
  }

  async function mintAttachToken() {
    const sess = getActiveSession();
    if (!sess) return;
    try {
      const data = await apiFetch("/api/sessions/" + encodeURIComponent(sess.session_id) + "/attach-token", {
        method: "POST",
        body: {},
      });
      state.lastTokenCommands.env = data.cli_env_command;
      state.lastTokenCommands.direct = data.cli_command;
      $("cli-cmd-env").textContent = data.cli_env_command;
      $("cli-cmd-direct").textContent = data.cli_command;
      $("btn-copy-cmd-env").disabled = false;
      $("btn-copy-cmd-direct").disabled = false;

      state.tokenExpiresAt = Date.now() + (data.expires_in || 60) * 1000;
      const ttlEl = $("cli-ttl-pill");
      ttlEl.classList.remove("hidden");
      window.clearInterval(state.tokenCountdownTimer);
      const tick = () => {
        const rem = Math.max(0, Math.ceil((state.tokenExpiresAt - Date.now()) / 1000));
        if (rem <= 0) {
          ttlEl.textContent = "Token expired — mint a new single-use token";
          window.clearInterval(state.tokenCountdownTimer);
        } else {
          ttlEl.textContent = "Expires in " + rem + "s · single-use HMAC-SHA256";
        }
      };
      tick();
      state.tokenCountdownTimer = window.setInterval(tick, 1000);
      showToast("Minted 60s single-use attach token");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function refreshPool() {
    try {
      state.pool = await apiFetch("/api/pool");
      renderHeaderAndPool();
    } catch (_e) {
      /* ignore transient */
    }
  }

  async function refreshState() {
    const [me, pool, sessResp] = await Promise.all([
      apiFetch("/api/me"),
      apiFetch("/api/pool"),
      apiFetch("/api/sessions"),
    ]);
    state.me = me;
    state.pool = pool;
    state.sessions = sessResp.sessions || [];
    renderHeaderAndPool();
    renderTabs();
    renderInspector();
    renderCliSurface();
  }

  function copyText(text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast("Copied " + label)).catch(() => showToast("Copy failed"));
    }
  }

  async function bootstrap() {
    state.term = new window.NexusTerminalEmulator($("terminal-viewport"), {
      onInput: sendInput,
      onResize: sendResize,
      onTitle: (title) => {
        if (title) $("active-session-title").textContent = title.slice(0, 64);
      },
    });

    document.querySelectorAll(".view-btn").forEach((btn) => {
      btn.addEventListener("click", () => setView(btn.getAttribute("data-view-target")));
    });

    $("btn-open-cli-surface").addEventListener("click", () => setView("cli"));
    $("btn-new-session").addEventListener("click", createSession);
    $("btn-reset-session").addEventListener("click", resetActiveSession);
    $("btn-mint-token").addEventListener("click", mintAttachToken);
    $("btn-copy-cmd-env").addEventListener("click", () => copyText(state.lastTokenCommands.env, "env attach command"));
    $("btn-copy-cmd-direct").addEventListener("click", () => copyText(state.lastTokenCommands.direct, "attach command"));

    $("btn-reconnect").addEventListener("click", () => {
      if (!state.activeSessionId) return;
      if (state.wsConnected) {
        disconnectWs(true);
        const engineLabel = state.me && state.me.backend === "local-tmux" ? "tmux" : "persistent PTY";
        showToast("WebSocket disconnected — " + engineLabel + " keeps running in background");
      } else {
        connectWs(state.activeSessionId);
      }
    });

    $("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      $("btn-theme").textContent = next === "dark" ? "Light" : "Dark";
    });

    $("btn-copy").addEventListener("click", () => {
      const sel = window.getSelection ? window.getSelection().toString() : "";
      if (sel) copyText(sel, "terminal selection");
      else showToast("Select text in the terminal first");
    });

    $("btn-paste").addEventListener("click", () => {
      if (navigator.clipboard && navigator.clipboard.readText) {
        navigator.clipboard.readText().then((txt) => {
          if (txt && state.term) state.term.pasteText(txt);
        }).catch(() => showToast("Clipboard paste blocked by browser permission"));
      }
    });

    $("btn-clear").addEventListener("click", () => {
      if (state.term) state.term.clearScrollback();
    });

    try {
      await refreshState();
      if (state.sessions.length === 0) {
        await createSession();
      } else {
        selectSession(state.sessions[0].session_id);
      }
      window.setInterval(refreshPool, 4000);
    } catch (err) {
      showToast("Failed to load workbench: " + err.message);
    }
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();

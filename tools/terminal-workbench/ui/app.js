/* Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173) */
/* Zero-CDN 3-surface Browser Cockpit controller (strict CSP, DOM-safe textContent only). */

(function () {
  "use strict";

  const BASE_PATH = (document.body.getAttribute("data-base-path") || "").replace(/\/$/, "");
  const SIDEBAR_STORAGE_KEY = "fx.sidebar.terminal";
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
    tokenSessionId: null,
    tokenKnownCliIds: new Set(),
    mintingToken: false,
    mintRequestSeq: 0,
    mintTargetSessionId: null,
    lastTokenCommands: { env: "", direct: "", proxy: "", connectTo: "" },
    lastNonCliView: "cockpit",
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

  function safeStorageGet(key) {
    try {
      return window.localStorage ? window.localStorage.getItem(key) : null;
    } catch (_e) {
      return null;
    }
  }

  function safeStorageSet(key, val) {
    try {
      if (window.localStorage) window.localStorage.setItem(key, val);
    } catch (_e) {
      /* optional preference */
    }
  }

  function showToast(msg) {
    const el = $("toast");
    if (!el) return;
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

  function applySidebarRail(collapsed) {
    const side = $("nexus-sidebar");
    const btn = $("btn-sidebar-toggle");
    if (!side || !btn) return;
    if (collapsed) {
      side.setAttribute("data-rail", "true");
    } else {
      side.removeAttribute("data-rail");
    }
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    const label = collapsed ? "Expand sidebar" : "Collapse sidebar";
    btn.setAttribute("aria-label", label);
    btn.title = label;
    safeStorageSet(SIDEBAR_STORAGE_KEY, collapsed ? "rail" : "full");
    if (document.body.getAttribute("data-view") !== "cli" && state.term) {
      window.requestAnimationFrame(() => state.term.fit());
    }
  }

  function wireSidebar() {
    const initialRail = safeStorageGet(SIDEBAR_STORAGE_KEY) === "rail";
    applySidebarRail(initialRail);

    const toggleBtn = $("btn-sidebar-toggle");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const side = $("nexus-sidebar");
        applySidebarRail(!(side && side.hasAttribute("data-rail")));
      });
    }

    const mobileToggle = $("btn-mobile-nav-toggle");
    const side = $("nexus-sidebar");
    const closeMobileNav = () => {
      if (!side || !mobileToggle) return;
      side.removeAttribute("data-mobile-open");
      mobileToggle.setAttribute("aria-expanded", "false");
    };
    if (mobileToggle && side) {
      mobileToggle.addEventListener("click", () => {
        const nextOpen = side.getAttribute("data-mobile-open") !== "true";
        if (nextOpen) side.setAttribute("data-mobile-open", "true");
        else side.removeAttribute("data-mobile-open");
        mobileToggle.setAttribute("aria-expanded", String(nextOpen));
      });
      document.addEventListener("click", (ev) => {
        if (
          side.getAttribute("data-mobile-open") === "true" &&
          ev.target instanceof Node &&
          !side.contains(ev.target)
        ) {
          closeMobileNav();
        }
      });
      document.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && side.getAttribute("data-mobile-open") === "true") {
          closeMobileNav();
          mobileToggle.focus();
        }
      });
      if (typeof window.matchMedia === "function") {
        const wideMq = window.matchMedia("(min-width: 901px)");
        const onMedia = () => {
          if (wideMq.matches) closeMobileNav();
        };
        if (wideMq.addEventListener) wideMq.addEventListener("change", onMedia);
      }
    }

    const termNav = $("sidebar-terminal-link");
    if (termNav) {
      termNav.addEventListener("click", () => {
        closeMobileNav();
        setView(state.lastNonCliView || "cockpit");
      });
    }

    const cliNav = $("sidebar-cli-link");
    if (cliNav) {
      cliNav.addEventListener("click", () => {
        closeMobileNav();
        setView("cli");
      });
    }

    configureSidebarLinks(
      document.body.getAttribute("data-stream-name") || "",
      document.body.getAttribute("data-factory-name") || "",
      document.body.getAttribute("data-connect-url") || "",
      document.body.getAttribute("data-desktop-href") || ""
    );
  }

  function isSafeConnectUrl(raw) {
    const clean = (raw || "").trim();
    if (!clean || clean.length > 512) return false;
    if (/[\u0000-\u0020\u007f"'<>\\?#]/.test(clean)) return false;
    if (clean.startsWith("/")) {
      if (clean.startsWith("//")) return false;
      if (clean.split("/").includes("..")) return false;
      return true;
    }
    try {
      const parsed = new URL(clean);
      if (parsed.username || parsed.password || !parsed.hostname || parsed.search || parsed.hash) return false;
      if (parsed.pathname.split("/").includes("..")) return false;
      const host = parsed.hostname;
      const isRfc1123 =
        host.length <= 253 &&
        /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(host);
      if (parsed.protocol === "https:") return isRfc1123;
      if (parsed.protocol === "http:" && (host === "127.0.0.1" || host === "localhost" || host === "[::1]")) {
        return true;
      }
    } catch (_e) {
      return false;
    }
    return false;
  }

  function configureSidebarLinks(streamName, factoryName, connectUrl, desktopHref) {
    if (streamName) {
      if ($("sidebar-stream-name")) $("sidebar-stream-name").textContent = streamName;
      if ($("sidebar-stream-code")) $("sidebar-stream-code").textContent = streamName;
    }
    if (factoryName) {
      if ($("sidebar-factory-name")) $("sidebar-factory-name").textContent = factoryName;
      if ($("sidebar-factory-row")) $("sidebar-factory-row").classList.remove("hidden");
    }
    const cleanConnect = (connectUrl || "").trim();
    const hasConnect = isSafeConnectUrl(cleanConnect);
    if (hasConnect) {
      if ($("sidebar-connect-switch")) {
        $("sidebar-connect-switch").setAttribute("href", cleanConnect);
        $("sidebar-connect-switch").classList.remove("hidden");
      }
      if ($("sidebar-connect-link")) {
        $("sidebar-connect-link").setAttribute("href", cleanConnect);
      }
      if ($("sidebar-portal-wrap")) $("sidebar-portal-wrap").classList.remove("hidden");
    } else {
      if ($("sidebar-connect-switch")) $("sidebar-connect-switch").classList.add("hidden");
      if ($("sidebar-portal-wrap")) $("sidebar-portal-wrap").classList.add("hidden");
    }

    const cleanDesktop = (desktopHref || "").trim();
    if (cleanDesktop && cleanDesktop.startsWith("/")) {
      if ($("sidebar-desktop-link")) {
        $("sidebar-desktop-link").setAttribute("href", cleanDesktop);
        $("sidebar-desktop-link").classList.remove("hidden");
      }
    } else if ($("sidebar-desktop-link")) {
      $("sidebar-desktop-link").classList.add("hidden");
    }
  }

  function setView(viewName) {
    if (viewName !== "cli") {
      state.lastNonCliView = viewName;
    }
    document.body.setAttribute("data-view", viewName);
    document.querySelectorAll(".view-btn").forEach((btn) => {
      const active = btn.getAttribute("data-view-target") === viewName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    if ($("sidebar-terminal-link")) {
      if (viewName === "cli") {
        $("sidebar-terminal-link").removeAttribute("aria-current");
      } else {
        $("sidebar-terminal-link").setAttribute("aria-current", "page");
      }
    }
    if ($("sidebar-cli-link")) {
      if (viewName === "cli") {
        $("sidebar-cli-link").setAttribute("aria-current", "page");
      } else {
        $("sidebar-cli-link").removeAttribute("aria-current");
      }
    }
    if (viewName !== "cli" && state.term) {
      window.requestAnimationFrame(() => {
        state.term.fit();
        $("terminal-viewport").focus();
      });
    }
    renderCliSurface();
    if (viewName === "cli") {
      maybeAutoMintAttachToken();
    }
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
      $("stream-badge").textContent = state.me.stream_name;
      if ($("backend-badge")) $("backend-badge").textContent = state.me.backend;
      const persistLabel = state.me.backend === "local-tmux" ? "tmux" : "PTY";
      const hintEl = $("footer-hint");
      if (hintEl) {
        hintEl.textContent = "Persistent " + persistLabel + " session across disconnect · /work shared with Desktop";
      }
      const displayName = state.me.username || state.me.sub || "User";
      $("user-name").textContent = displayName;
      if ($("user-avatar")) {
        const ch = (displayName.trim()[0] || "U").toUpperCase();
        $("user-avatar").textContent = ch;
      }
      if ($("pop-user-name")) $("pop-user-name").textContent = displayName;
      if ($("pop-user-sub")) $("pop-user-sub").textContent = state.me.sub || "—";
      if ($("pop-user-groups")) $("pop-user-groups").textContent = (state.me.groups || []).join(", ") || "—";
      $("user-hash").textContent = state.me.owner_sub_hash;
      if (state.me.auth_mode === "dev-login") {
        $("btn-logout").classList.remove("hidden");
        if ($("pop-logout-rule")) $("pop-logout-rule").classList.remove("hidden");
      }
      const desktopHref =
        state.me.capabilities && state.me.capabilities.desktop_enabled
          ? state.me.capabilities.desktop_path || "/desktop/"
          : "";
      configureSidebarLinks(
        state.me.stream_name || "",
        state.me.factory_name || "",
        state.me.connect_url || "",
        desktopHref
      );
      if (state.me.capabilities) {
        if (!state.me.capabilities.cockpit_split_pane) {
          $("btn-view-cockpit").classList.add("hidden");
          if (document.body.getAttribute("data-view") === "cockpit") setView("tui");
        }
        if (!state.me.capabilities.allow_native_attach) {
          $("btn-view-cli").classList.add("hidden");
          if ($("sidebar-cli-link")) $("sidebar-cli-link").classList.add("hidden");
          $("btn-open-cli-surface").disabled = true;
        }
      }
    }

    if (state.pool) {
      const ready = state.pool.warm_ready || 0;
      const target = state.pool.warm_pool_size || 0;
      const prov = state.pool.warm_provisioning || 0;
      $("pool-pill-text").textContent = target > 0 ? "Ready (" + ready + "/" + target + ")" : "Ready";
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
    if ($("btn-copy-session-id")) $("btn-copy-session-id").disabled = !sess;
    if (!sess) {
      $("active-session-title").textContent = "No session selected";
      if ($("active-session-id")) $("active-session-id").textContent = "—";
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
    if ($("active-session-id")) $("active-session-id").textContent = sess.session_id;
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

  function clearAttachTokenState(message, ttlMessage) {
    window.clearInterval(state.tokenCountdownTimer);
    state.tokenCountdownTimer = 0;
    state.tokenExpiresAt = 0;
    state.tokenSessionId = null;
    state.tokenKnownCliIds = new Set();
    state.lastTokenCommands = { env: "", direct: "", proxy: "", connectTo: "" };
    if (message !== undefined && $("cli-cmd-env")) {
      $("cli-cmd-env").textContent = message;
    }
    if ($("cli-cmd-direct")) $("cli-cmd-direct").textContent = "—";
    if ($("cli-cmd-proxy")) $("cli-cmd-proxy").textContent = "—";
    if ($("cli-cmd-connect-to")) $("cli-cmd-connect-to").textContent = "—";
    if ($("btn-copy-cmd-env")) $("btn-copy-cmd-env").disabled = true;
    if ($("btn-copy-cmd-direct")) $("btn-copy-cmd-direct").disabled = true;
    if ($("btn-copy-cmd-proxy")) $("btn-copy-cmd-proxy").disabled = true;
    if ($("btn-copy-cmd-connect-to")) $("btn-copy-cmd-connect-to").disabled = true;
    const ttlEl = $("cli-ttl-pill");
    if (ttlEl) {
      if (ttlMessage) {
        ttlEl.textContent = ttlMessage;
        ttlEl.classList.remove("hidden");
      } else {
        ttlEl.classList.add("hidden");
      }
    }
  }

  function renderCliSurface() {
    const sess = getActiveSession();
    $("cli-session-pill").textContent = "Session: " + (sess ? sess.session_id : "none");
    $("cli-coattach-pill").textContent = "Clients: " + formatClientsSummary(sess ? sess.attached_clients : []);
    const nativeDisabled = Boolean(state.me && state.me.capabilities && !state.me.capabilities.allow_native_attach);
    $("btn-mint-token").disabled = Boolean(!sess || nativeDisabled || state.mintingToken);
    if (nativeDisabled) {
      clearAttachTokenState("Native local terminal attach is disabled for this Stream.");
    } else if (!sess) {
      clearAttachTokenState("Create or select a terminal session first.");
    } else if (state.tokenSessionId && state.tokenSessionId !== sess.session_id) {
      clearAttachTokenState("Click Refresh Token to mint a single-use attach command.");
    }
  }

  function maybeAutoMintAttachToken() {
    const sess = getActiveSession();
    if (!sess) return;
    if (state.me && state.me.capabilities && !state.me.capabilities.allow_native_attach) return;
    const stillFresh =
      state.tokenSessionId === sess.session_id &&
      Boolean(state.lastTokenCommands.env) &&
      state.tokenExpiresAt - Date.now() > 15000;
    if (stillFresh) return;
    if (state.mintingToken && state.mintTargetSessionId === sess.session_id) return;
    mintAttachToken(true);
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
    setWsVisual("reconnecting", "Connecting…");

    const ws = new WebSocket(wsUrl(sessionId));
    ws.binaryType = "arraybuffer";
    state.ws = ws;

    ws.onopen = () => {
      state.wsConnected = true;
      state.reconnectDelayMs = 600;
      setWsVisual("connected", "Connected");
      renderTabs();
      if (state.term) {
        sendResize(state.term.cols, state.term.rows);
        if (document.body.getAttribute("data-view") !== "cli") {
          $("terminal-viewport").focus();
        }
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
            if (state.tokenSessionId === sess.session_id && state.lastTokenCommands.env) {
              const cliIds = msg.clients
                .filter((c) => c && c.kind === "cli")
                .map((c) => c.client_id || "");
              if (cliIds.some((id) => !state.tokenKnownCliIds.has(id))) {
                clearAttachTokenState(
                  "Single-use attach token used by local CLI — click Refresh Token to attach another terminal.",
                  "Token used — click Refresh Token"
                );
              }
            }
            renderInspector();
            renderCliSurface();
          }
        } else if (msg.type === "session_reset") {
          if (state.term) {
            state.term.reset();
            state.term.writeText(
              "\x1b[36m[reset complete · slot " + msg.slot_id + " · " + msg.latency_ms + " ms]\x1b[0m\r\n"
            );
            sendResize(state.term.cols, state.term.rows);
          }
          refreshState();
        } else if (msg.type === "session_closed") {
          state.manualDisconnect = true;
          state.mintRequestSeq += 1;
          state.mintingToken = false;
          state.mintTargetSessionId = null;
          clearAttachTokenState("Session closed.");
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
    const changed = state.activeSessionId !== sessionId;
    state.activeSessionId = sessionId;
    if (changed) {
      state.mintRequestSeq += 1;
      state.mintingToken = false;
      state.mintTargetSessionId = null;
      clearAttachTokenState(
        document.body.getAttribute("data-view") === "cli"
          ? "Minting single-use attach token…"
          : "Click Refresh Token to mint a single-use attach command."
      );
    }
    if (state.term) state.term.reset();
    renderTabs();
    renderInspector();
    renderCliSurface();
    connectWs(sessionId);
    if (document.body.getAttribute("data-view") === "cli") {
      maybeAutoMintAttachToken();
    }
  }

  async function createSession() {
    try {
      const sess = await apiFetch("/api/sessions", { method: "POST", body: {} });
      state.sessions.push(sess);
      const pill = $("latency-pill");
      pill.textContent = "Claim: " + sess.claim_latency_ms + " ms" + (sess.warm_hit ? " · warm" : " · cold");
      pill.classList.remove("hidden");
      showToast("Session ready in " + sess.claim_latency_ms + " ms");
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
      showToast("Reset complete in " + updated.reset_latency_ms + " ms");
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
      if (state.tokenSessionId === sessionId || state.mintTargetSessionId === sessionId) {
        state.mintRequestSeq += 1;
        state.mintingToken = false;
        state.mintTargetSessionId = null;
        clearAttachTokenState("Create or select a terminal session first.");
      }
      if (state.activeSessionId === sessionId) {
        disconnectWs(true);
        if (state.sessions.length > 0) {
          selectSession(state.sessions[0].session_id);
        } else {
          state.activeSessionId = null;
          state.mintRequestSeq += 1;
          state.mintingToken = false;
          state.mintTargetSessionId = null;
          clearAttachTokenState("Create or select a terminal session first.");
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

  async function mintAttachToken(silent) {
    const sess = getActiveSession();
    if (!sess) return;
    if (state.me && state.me.capabilities && !state.me.capabilities.allow_native_attach) {
      renderCliSurface();
      return;
    }
    const targetSessionId = sess.session_id;
    if (state.mintingToken && state.mintTargetSessionId === targetSessionId) return;
    const reqSeq = ++state.mintRequestSeq;
    state.mintingToken = true;
    state.mintTargetSessionId = targetSessionId;
    clearAttachTokenState("Minting single-use attach token…");
    $("btn-mint-token").disabled = true;
    try {
      const data = await apiFetch("/api/sessions/" + encodeURIComponent(targetSessionId) + "/attach-token", {
        method: "POST",
        body: {},
      });
      if (reqSeq !== state.mintRequestSeq || state.activeSessionId !== targetSessionId) {
        return;
      }
      const liveSess = getActiveSession();
      if (!liveSess || liveSess.session_id !== targetSessionId) {
        return;
      }
      const envCmd = data.cli_env_command || "";
      const directCmd = data.cli_command || "";
      const proxyCmd = data.cli_proxy_command || (envCmd ? envCmd + " --proxy " + ["http", "127.0.0.1:8888"].join("://") : "");
      const connectToCmd = data.cli_connect_to_command || (envCmd ? envCmd + " --connect-to 127.0.0.1:8443" : "");

      state.tokenSessionId = targetSessionId;
      state.tokenKnownCliIds = new Set(
        (liveSess.attached_clients || []).filter((c) => c && c.kind === "cli").map((c) => c.client_id || "")
      );
      state.lastTokenCommands.env = envCmd;
      state.lastTokenCommands.direct = directCmd;
      state.lastTokenCommands.proxy = proxyCmd;
      state.lastTokenCommands.connectTo = connectToCmd;

      $("cli-cmd-env").textContent = envCmd;
      $("cli-cmd-direct").textContent = directCmd;
      if ($("cli-cmd-proxy")) $("cli-cmd-proxy").textContent = proxyCmd;
      if ($("cli-cmd-connect-to")) $("cli-cmd-connect-to").textContent = connectToCmd;

      $("btn-copy-cmd-env").disabled = !envCmd;
      $("btn-copy-cmd-direct").disabled = !directCmd;
      if ($("btn-copy-cmd-proxy")) $("btn-copy-cmd-proxy").disabled = !proxyCmd;
      if ($("btn-copy-cmd-connect-to")) $("btn-copy-cmd-connect-to").disabled = !connectToCmd;

      state.tokenExpiresAt = Date.now() + (data.expires_in || 60) * 1000;
      const ttlEl = $("cli-ttl-pill");
      ttlEl.classList.remove("hidden");
      window.clearInterval(state.tokenCountdownTimer);
      const tick = () => {
        if (state.tokenSessionId !== targetSessionId || state.activeSessionId !== targetSessionId) {
          window.clearInterval(state.tokenCountdownTimer);
          state.tokenCountdownTimer = 0;
          return;
        }
        const rem = Math.max(0, Math.ceil((state.tokenExpiresAt - Date.now()) / 1000));
        if (rem <= 0) {
          clearAttachTokenState(
            "Token expired — click Refresh Token to mint a new single-use command.",
            "Token expired — click Refresh Token"
          );
        } else {
          ttlEl.textContent = "Expires in " + rem + "s · single-use";
        }
      };
      tick();
      if (state.tokenSessionId === targetSessionId) {
        state.tokenCountdownTimer = window.setInterval(tick, 1000);
      }
      if (!silent) showToast("Fresh 60s attach token ready");
    } catch (err) {
      if (reqSeq === state.mintRequestSeq && state.activeSessionId === targetSessionId) {
        clearAttachTokenState("Unable to mint attach token: " + err.message);
        showToast(err.message);
      }
    } finally {
      if (reqSeq === state.mintRequestSeq) {
        state.mintingToken = false;
        state.mintTargetSessionId = null;
      }
      renderCliSurface();
      if (
        document.body.getAttribute("data-view") === "cli" &&
        state.activeSessionId &&
        state.activeSessionId !== targetSessionId &&
        !state.mintingToken
      ) {
        maybeAutoMintAttachToken();
      }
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

  function fallbackCopyText(text, label) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      ta.style.pointerEvents = "none";
      document.body.appendChild(ta);
      ta.select();
      const ok = typeof document.execCommand === "function" && document.execCommand("copy");
      ta.remove();
      showToast(ok ? "Copied " + label : "Clipboard unavailable — select and copy manually");
    } catch (_e) {
      showToast("Clipboard unavailable — select and copy manually");
    }
  }

  function copyText(text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard
        .writeText(text)
        .then(() => showToast("Copied " + label))
        .catch(() => fallbackCopyText(text, label));
      return;
    }
    fallbackCopyText(text, label);
  }

  async function bootstrap() {
    wireSidebar();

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
    $("btn-mint-token").addEventListener("click", () => mintAttachToken(false));
    $("btn-copy-cmd-env").addEventListener("click", () => copyText(state.lastTokenCommands.env, "attach command"));
    $("btn-copy-cmd-direct").addEventListener("click", () => copyText(state.lastTokenCommands.direct, "direct command"));
    if ($("btn-copy-cmd-proxy")) {
      $("btn-copy-cmd-proxy").addEventListener("click", () => copyText(state.lastTokenCommands.proxy, "proxy attach command"));
    }
    if ($("btn-copy-cmd-connect-to")) {
      $("btn-copy-cmd-connect-to").addEventListener("click", () => copyText(state.lastTokenCommands.connectTo, "tunnel attach command"));
    }
    if ($("btn-copy-session-id")) {
      $("btn-copy-session-id").addEventListener("click", () => {
        const sess = getActiveSession();
        if (sess) copyText(sess.session_id, "session ID");
      });
    }

    $("btn-reconnect").addEventListener("click", () => {
      if (!state.activeSessionId) return;
      if (state.wsConnected) {
        disconnectWs(true);
        const engineLabel = state.me && state.me.backend === "local-tmux" ? "tmux" : "persistent PTY";
        showToast("Disconnected — " + engineLabel + " keeps running in background");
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
      const initialHash = (window.location.hash || "").toLowerCase();
      if (initialHash === "#cli" || initialHash === "#local") {
        setView("cli");
      } else if (initialHash === "#tui") {
        setView("tui");
      }
      window.setInterval(refreshPool, 4000);
    } catch (err) {
      showToast("Failed to load workbench: " + err.message);
    }
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();

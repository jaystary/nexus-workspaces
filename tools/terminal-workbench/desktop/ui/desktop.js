/* Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184) */
/* Same-origin Unkernel hybrid desktop controller:
 *  - Verifies WebAssembly.Suspending + self.crossOriginIsolated (1-click /terminal/ fallback).
 *  - Drives 13-minute pre-expiry /desktop/api/auth/ping + dual-socket Wisp HANDOVER.
 *  - Performs Layer-2 hard-disconnect reconnect for pod-side tmux/9p recovery.
 *  - Boots strictly from same-origin <desktop.path>static/ (zero external CDN fetches).
 */
(function () {
  "use strict";

  const body = document.body;
  const desktopPath = (body.dataset.desktopPath || "/desktop").replace(/\/+$/, "");
  const terminalPath = (body.dataset.terminalPath || "/terminal").replace(/\/+$/, "");
  const maxWsLifetime = Math.max(2, parseInt(body.dataset.maxWsLifetime || "900", 10) || 900);
  const handoverAt = Math.max(1, parseInt(body.dataset.handoverAt || "780", 10) || 780);

  const els = {
    fallbackBanner: document.getElementById("fallback-banner"),
    fallbackReason: document.getElementById("fallback-reason"),
    authBanner: document.getElementById("auth-banner"),
    authReason: document.getElementById("auth-reason"),
    btnReauth: document.getElementById("btn-reauth"),
    wispDot: document.getElementById("wisp-dot"),
    wispText: document.getElementById("wisp-state-text"),
    epochPill: document.getElementById("epoch-pill"),
    sessionCode: document.getElementById("session-id-code"),
    connCode: document.getElementById("conn-id-code"),
    capJspi: document.getElementById("cap-jspi"),
    capCoi: document.getElementById("cap-coi"),
    bundleStatus: document.getElementById("bundle-status"),
    handoverCount: document.getElementById("handover-count"),
    bootLog: document.getElementById("boot-log"),
    btnHandoverNow: document.getElementById("btn-handover-now"),
    btnReconnect: document.getElementById("btn-reconnect-wisp"),
  };

  function logLine(text) {
    if (!els.bootLog) return;
    const stamp = new Date().toISOString().slice(11, 19);
    els.bootLog.textContent += `[${stamp}] ${text}\n`;
  }

  function setStatus(state, text) {
    if (els.wispDot) {
      els.wispDot.className = "dot " + state;
    }
    if (els.wispText) {
      els.wispText.textContent = text;
    }
  }

  function checkBrowserCapabilities() {
    const hasJspi =
      typeof WebAssembly !== "undefined" && typeof WebAssembly.Suspending === "function";
    const isIsolated = Boolean(self.crossOriginIsolated);
    if (els.capJspi) els.capJspi.textContent = hasJspi ? "available" : "unavailable";
    if (els.capCoi) els.capCoi.textContent = isIsolated ? "true (SharedArrayBuffer ready)" : "false";
    return { hasJspi, isIsolated, supported: hasJspi && isIsolated };
  }

  function wsOriginUrl(path) {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}${path}`;
  }

  class WispHandoverClient {
    constructor(sessionId) {
      this.sessionId = sessionId;
      this.epoch = 0;
      this.connId = null;
      this.ws = null;
      this.handoverTimer = null;
      this.reconnectTimer = null;
      this.handoverCount = 0;
      this.handingOver = false;
      this.retired = false;
      this.onWispBinary = null;
    }

    connectInitial() {
      this.clearTimers();
      this.epoch += 1;
      const url = wsOriginUrl(
        `${desktopPath}/ws/wisp/${encodeURIComponent(this.sessionId)}?epoch=${this.epoch}`
      );
      logLine(`opening Wisp epoch ${this.epoch} (${this.sessionId})`);
      const sock = new WebSocket(url);
      sock.binaryType = "arraybuffer";
      this.attachSocket(sock, false);
    }

    attachSocket(sock, isHandover) {
      sock.addEventListener("open", () => {
        if (!isHandover) {
          this.ws = sock;
          setStatus("ok", "Connected (locked Wisp)");
          if (els.btnHandoverNow) els.btnHandoverNow.disabled = false;
          if (els.btnReconnect) els.btnReconnect.disabled = false;
        }
      });

      sock.addEventListener("message", (ev) => {
        if (typeof ev.data === "string") {
          this.handleControlMessage(sock, ev.data, isHandover);
        } else if (ev.data instanceof ArrayBuffer && sock === this.ws) {
          if (typeof this.onWispBinary === "function") {
            this.onWispBinary(new Uint8Array(ev.data));
          }
        }
      });

      sock.addEventListener("close", (ev) => {
        // Ignore close of a cleanly retired previous socket after handover.
        if (sock !== this.ws) return;
        if (ev.code === 4000) return;
        if (ev.code === 4401) {
          this.showAuthExpired("WebSocket reached 15-minute auth lifetime cap.");
          return;
        }
        setStatus("warn", `Disconnected (${ev.code}); recovering…`);
        logLine(`Wisp connection dropped (code=${ev.code}); scheduling Layer-2 reconnect`);
        this.scheduleReconnect();
      });
    }

    handleControlMessage(sock, raw, isHandover) {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch (_err) {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "wisp_ready") {
        if (isHandover && msg.awaiting_handover) {
          sock.send(
            JSON.stringify({
              type: "HANDOVER",
              prev_conn_id: this.connId,
              epoch: msg.epoch,
            })
          );
          return;
        }
        this.connId = msg.conn_id || null;
        this.epoch = msg.epoch || this.epoch;
        if (els.epochPill) els.epochPill.textContent = `epoch: ${this.epoch}`;
        if (els.connCode) els.connCode.textContent = `wisp: ${this.connId || "—"}`;
        const triggerS = Number(msg.handover_at_seconds) || handoverAt;
        this.scheduleHandover(triggerS);
        logLine(`Wisp ready conn=${this.connId} epoch=${this.epoch} (next handover in ${triggerS}s)`);
        window.dispatchEvent(
          new CustomEvent("nexus:wisp-ready", { detail: { sessionId: this.sessionId, epoch: this.epoch } })
        );
        return;
      }

      if (msg.type === "handover_ack") {
        const oldWs = this.ws;
        this.ws = sock;
        this.connId = msg.conn_id;
        this.epoch = msg.epoch;
        this.handoverCount = Number(msg.handover_count) || this.handoverCount + 1;
        this.handingOver = false;
        if (els.epochPill) els.epochPill.textContent = `epoch: ${this.epoch}`;
        if (els.connCode) els.connCode.textContent = `wisp: ${this.connId}`;
        if (els.handoverCount) els.handoverCount.textContent = String(this.handoverCount);
        setStatus("ok", `Connected (handover #${this.handoverCount})`);
        logLine(
          `seamless HANDOVER complete -> conn=${this.connId} epoch=${this.epoch} migrated=${JSON.stringify(msg.migrated_streams || [])}`
        );
        if (oldWs && oldWs !== sock && oldWs.readyState === WebSocket.OPEN) {
          oldWs.close(4000, "handover complete");
        }
        this.scheduleHandover(handoverAt);
        return;
      }

      if (msg.type === "auth_expired") {
        this.showAuthExpired(msg.reason || "Session authentication expired.");
      }
    }

    scheduleHandover(delaySeconds) {
      if (this.handoverTimer) clearTimeout(this.handoverTimer);
      this.handoverTimer = setTimeout(() => {
        this.performPreExpiryHandover();
      }, Math.max(1000, delaySeconds * 1000));
    }

    async performPreExpiryHandover() {
      if (this.handingOver || !this.connId || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
        return;
      }
      this.handingOver = true;
      setStatus("warn", "Refreshing OIDC session for handover…");
      try {
        const resp = await fetch(`${desktopPath}/api/auth/ping`, {
          method: "GET",
          credentials: "same-origin",
          redirect: "manual",
          cache: "no-store",
        });
        if (!resp.ok || resp.type === "opaqueredirect") {
          this.handingOver = false;
          this.showAuthExpired(`Pre-expiry auth ping returned HTTP ${resp.status || 302}.`);
          return;
        }
        const nextEpoch = this.epoch + 1;
        const url = wsOriginUrl(
          `${desktopPath}/ws/wisp/${encodeURIComponent(this.sessionId)}?epoch=${nextEpoch}&handover=${encodeURIComponent(this.connId)}`
        );
        logLine(`auth ping 200 OK; opening handover socket epoch=${nextEpoch}`);
        const ws2 = new WebSocket(url);
        ws2.binaryType = "arraybuffer";
        this.attachSocket(ws2, true);
      } catch (err) {
        this.handingOver = false;
        logLine(`pre-expiry handover failed: ${err}`);
      }
    }

    scheduleReconnect() {
      if (this.reconnectTimer || this.retired) return;
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connectInitial();
        window.dispatchEvent(
          new CustomEvent("nexus:wisp-reconnected", { detail: { sessionId: this.sessionId } })
        );
      }, 1500);
    }

    showAuthExpired(reason) {
      this.retired = true;
      this.clearTimers();
      setStatus("err", "Re-authentication required");
      if (els.authReason) els.authReason.textContent = reason;
      if (els.authBanner) els.authBanner.classList.remove("hidden");
      logLine(`auth expired: ${reason}`);
    }

    clearTimers() {
      if (this.handoverTimer) {
        clearTimeout(this.handoverTimer);
        this.handoverTimer = null;
      }
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
    }
  }

  async function ensureSession() {
    const listResp = await fetch(`${desktopPath}/api/sessions`, { credentials: "same-origin" });
    if (!listResp.ok) throw new Error(`GET /api/sessions -> HTTP ${listResp.status}`);
    const listData = await listResp.json();
    if (Array.isArray(listData.sessions) && listData.sessions.length > 0) {
      return listData.sessions[0].session_id;
    }
    const createResp = await fetch(`${desktopPath}/api/sessions`, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "nexus-terminal-workbench",
      },
      body: JSON.stringify({ title: "Hybrid Desktop" }),
    });
    if (!createResp.ok) throw new Error(`POST /api/sessions -> HTTP ${createResp.status}`);
    const created = await createResp.json();
    return created.session_id;
  }

  async function loadSameOriginManifest() {
    const resp = await fetch(`${desktopPath}/static/manifest.json`, {
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!resp.ok) throw new Error(`manifest HTTP ${resp.status}`);
    const manifest = await resp.json();
    if (els.bundleStatus) {
      els.bundleStatus.textContent = `${manifest.runtime || "unkernel"} (${manifest.version || "pinned"})`;
    }
    logLine(
      `loaded same-origin static bundle manifest: runtime=${manifest.runtime} assets=${(manifest.assets || []).length}`
    );
    return manifest;
  }

  async function boot() {
    if (els.btnReauth) {
      els.btnReauth.addEventListener("click", () => {
        window.location.reload();
      });
    }

    const caps = checkBrowserCapabilities();
    if (!caps.supported) {
      setStatus("warn", "JSPI/COI unavailable — use Terminal");
      if (els.fallbackBanner) els.fallbackBanner.classList.remove("hidden");
      logLine(
        `browser capability guard triggered (WebAssembly.Suspending=${caps.hasJspi}, crossOriginIsolated=${caps.isIsolated}); offering 1-click fallback to ${terminalPath}/`
      );
      return;
    }

    try {
      await loadSameOriginManifest();
      const sessionId = await ensureSession();
      if (els.sessionCode) els.sessionCode.textContent = `session: ${sessionId}`;
      const client = new WispHandoverClient(sessionId);
      window.__nexusDesktopWisp = client;
      if (els.btnHandoverNow) {
        els.btnHandoverNow.addEventListener("click", () => client.performPreExpiryHandover());
      }
      if (els.btnReconnect) {
        els.btnReconnect.addEventListener("click", () => client.connectInitial());
      }
      client.connectInitial();
    } catch (err) {
      setStatus("err", "Boot failed");
      logLine(`desktop boot error: ${err}`);
    }
  }

  window.addEventListener("DOMContentLoaded", boot);
})();

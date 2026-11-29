/* Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184) */
/* Same-origin Unkernel hybrid desktop controller:
 *  - Verifies WebAssembly.Suspending + self.crossOriginIsolated (1-click /terminal/ fallback).
 *  - Drives 13-minute pre-expiry /desktop/api/auth/ping + bidirectional-fenced dual-socket
 *    Wisp HANDOVER (zero dropped or reordered bytes in either direction, retry on transient error).
 *  - Performs Layer-2 hard-disconnect reconnect for pod-side tmux/9p recovery.
 *  - Boots strictly from same-origin <desktop.path>static/ (zero external CDN fetches),
 *    mounting live Unkernel bundles inside #vm-canvas with a dual-MessagePort Wisp bridge
 *    while preserving stub manifest compatibility.
 */
(function () {
  "use strict";

  const body = document.body;
  const desktopPath = (body.dataset.desktopPath || "/desktop").replace(/\/+$/, "");
  const terminalPath = (body.dataset.terminalPath || "/terminal").replace(/\/+$/, "");
  const handoverAt = Math.max(1, parseInt(body.dataset.handoverAt || "780", 10) || 780);
  const SAFE_ENTRY_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*\.html$/;

  const els = {
    desktopMain: document.querySelector(".desktop-main"),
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
    runtimeState: document.getElementById("runtime-state"),
    handoverCount: document.getElementById("handover-count"),
    vmCanvas: document.getElementById("vm-canvas"),
    vmFrameHost: document.getElementById("vm-frame-host"),
    bootLog: document.getElementById("boot-log"),
    btnHandoverNow: document.getElementById("btn-handover-now"),
    btnReconnect: document.getElementById("btn-reconnect-wisp"),
    btnToggleLog: document.getElementById("btn-toggle-log"),
    btnToggleInspector: document.getElementById("btn-toggle-inspector"),
    sidebar: document.getElementById("nexus-sidebar"),
    btnSidebarToggle: document.getElementById("btn-sidebar-toggle"),
    btnMobileNavToggle: document.getElementById("btn-mobile-nav-toggle"),
    connectionDrawer: document.getElementById("connection-drawer"),
    sidebarFactoryRow: document.getElementById("sidebar-factory-row"),
    sidebarConnectSwitch: document.getElementById("sidebar-connect-switch"),
    sidebarPortalWrap: document.getElementById("sidebar-portal-wrap"),
  };

  function logLine(text) {
    if (!els.bootLog) return;
    const stamp = new Date().toISOString().slice(11, 19);
    els.bootLog.textContent += `[${stamp}] ${text}\n`;
    els.bootLog.scrollTop = els.bootLog.scrollHeight;
  }

  function setStatus(state, text) {
    if (els.wispDot) els.wispDot.className = "dot " + state;
    if (els.wispText) els.wispText.textContent = text;
  }

  function setRuntimeState(text) {
    if (els.runtimeState) els.runtimeState.textContent = text;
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

  function validateManifestEntry(entry) {
    if (typeof entry !== "string" || !entry || entry.length > 256) return null;
    if (entry.includes("..") || entry.includes("\\") || entry.startsWith("/")) return null;
    if (entry.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) return null;
    if (!SAFE_ENTRY_RE.test(entry)) return null;
    return entry;
  }

  function encodeWispClose(streamId, reason) {
    const out = new Uint8Array(6);
    out[0] = 0x04;
    new DataView(out.buffer).setUint32(1, streamId >>> 0, true);
    out[5] = (reason === undefined ? 0x02 : reason) & 0xff;
    return out;
  }

  class WispHandoverClient {
    constructor(sessionId) {
      this.sessionId = sessionId;
      this.epoch = 0;
      this.connId = null;
      this.ws = null;
      this.connectingWs = null;
      this.pendingHandoverWs = null;
      this.handoverTimer = null;
      this.handoverRetryTimer = null;
      this.reconnectTimer = null;
      this.handoverCount = 0;
      this.handingOver = false;
      this.outboundFrozen = false;
      this.frozenOutboundQueue = [];
      this.waitingServerFence = false;
      this.pendingNewWsBinary = [];
      this.pendingHandoverAck = null;
      this.retired = false;
      this.onWispBinary = null;
      this.onWispReset = null;
    }

    sendBinary(bytes) {
      if (this.outboundFrozen) {
        this.frozenOutboundQueue.push(bytes);
        return;
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(bytes);
      }
    }

    _deliverBinary(bytes) {
      if (typeof this.onWispBinary === "function") {
        this.onWispBinary(bytes);
      }
    }

    _notifyReset(reason) {
      if (typeof this.onWispReset === "function") {
        this.onWispReset(reason);
      }
    }

    _completeSwapIfReady() {
      if (this.retired || this.waitingServerFence || !this.pendingHandoverAck || !this.pendingHandoverWs) {
        return;
      }
      const msg = this.pendingHandoverAck;
      const newWs = this.pendingHandoverWs;
      const oldWs = this.ws;

      this.ws = newWs;
      this.pendingHandoverWs = null;
      this.pendingHandoverAck = null;
      this.connId = msg.conn_id;
      this.epoch = msg.epoch;
      this.handoverCount = Number(msg.handover_count) || this.handoverCount + 1;
      this.handingOver = false;
      this.outboundFrozen = false;

      // Flush buffered binary packets that arrived on newWs after oldWs server fence completed.
      const bufferedIn = this.pendingNewWsBinary.splice(0);
      for (const frame of bufferedIn) {
        this._deliverBinary(frame);
      }
      // Flush any client frames queued while oldWs was fenced.
      const bufferedOut = this.frozenOutboundQueue.splice(0);
      for (const frame of bufferedOut) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(frame);
        }
      }

      if (els.epochPill) els.epochPill.textContent = `epoch: ${this.epoch}`;
      if (els.connCode) els.connCode.textContent = `wisp: ${this.connId}`;
      if (els.handoverCount) els.handoverCount.textContent = String(this.handoverCount);
      setStatus("ok", "Connected");
      logLine(
        `seamless fenced HANDOVER complete -> conn=${this.connId} epoch=${this.epoch} migrated=${JSON.stringify(msg.migrated_streams || [])}`
      );
      if (oldWs && oldWs !== newWs && oldWs.readyState === WebSocket.OPEN) {
        oldWs.close(4000, "handover complete");
      }
      this.scheduleHandover(handoverAt);
    }

    _abortHandoverAndRetry(reason) {
      const pending = this.pendingHandoverWs;
      this.handingOver = false;
      this.waitingServerFence = false;
      this.pendingHandoverWs = null;
      this.pendingHandoverAck = null;
      this.pendingNewWsBinary.length = 0;
      this.outboundFrozen = false;
      if (pending && (pending.readyState === WebSocket.OPEN || pending.readyState === WebSocket.CONNECTING)) {
        try {
          pending.close(1000, "handover aborted");
        } catch (_err) {
          // ignore close race
        }
      }
      const queued = this.frozenOutboundQueue.splice(0);
      if (this.retired) {
        return;
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        for (const frame of queued) {
          this.ws.send(frame);
        }
        setStatus("warn", "Handover failed; retrying…");
        logLine(`handover attempt failed (${reason}); scheduling retry`);
        if (!this.handoverRetryTimer) {
          this.handoverRetryTimer = setTimeout(() => {
            this.handoverRetryTimer = null;
            this.performPreExpiryHandover();
          }, 3000);
        }
      } else {
        setStatus("warn", "Primary socket closed during handover; recovering…");
        logLine(`handover aborted (${reason}) while primary socket closed; scheduling Layer-2 reconnect`);
        this._notifyReset(`handover aborted (${reason})`);
        this.scheduleReconnect();
      }
    }

    connectInitial() {
      this.clearTimers();
      const prevWs = this.ws;
      const prevConnecting = this.connectingWs;
      const prevPending = this.pendingHandoverWs;
      this.ws = null;
      this.connectingWs = null;
      this.pendingHandoverWs = null;
      this.pendingHandoverAck = null;
      this.pendingNewWsBinary.length = 0;
      this.frozenOutboundQueue.length = 0;
      this.handingOver = false;
      this.outboundFrozen = false;
      this.waitingServerFence = false;
      if (prevConnecting && (prevConnecting.readyState === WebSocket.OPEN || prevConnecting.readyState === WebSocket.CONNECTING)) {
        try {
          prevConnecting.close(1000, "superseded");
        } catch (_err) {
          // ignore
        }
      }
      if (prevPending && (prevPending.readyState === WebSocket.OPEN || prevPending.readyState === WebSocket.CONNECTING)) {
        try {
          prevPending.close(1000, "manual reconnect");
        } catch (_err) {
          // ignore
        }
      }
      if (prevWs && (prevWs.readyState === WebSocket.OPEN || prevWs.readyState === WebSocket.CONNECTING)) {
        try {
          prevWs.close(1000, "manual reconnect");
        } catch (_err) {
          // ignore
        }
        this._notifyReset("Wisp socket reconnected");
      }

      this.epoch += 1;
      const url = wsOriginUrl(
        `${desktopPath}/ws/wisp/${encodeURIComponent(this.sessionId)}?epoch=${this.epoch}`
      );
      logLine(`opening Wisp epoch ${this.epoch} (${this.sessionId})`);
      const sock = new WebSocket(url);
      sock.binaryType = "arraybuffer";
      this.connectingWs = sock;
      this.attachSocket(sock, false);
    }

    attachSocket(sock, isHandover) {
      sock.addEventListener("open", () => {
        if (!isHandover) {
          if (this.retired || this.connectingWs !== sock) {
            try {
              sock.close(1000, "superseded");
            } catch (_err) {
              // ignore
            }
            return;
          }
          this.connectingWs = null;
          this.ws = sock;
          setStatus("ok", "Connected");
          if (els.btnHandoverNow) els.btnHandoverNow.disabled = false;
          if (els.btnReconnect) els.btnReconnect.disabled = false;
        }
      });

      sock.addEventListener("error", () => {
        if (isHandover && sock === this.pendingHandoverWs) {
          this._abortHandoverAndRetry("handover socket error");
        }
      });

      sock.addEventListener("message", (ev) => {
        if (typeof ev.data === "string") {
          this.handleControlMessage(sock, ev.data, isHandover);
        } else if (ev.data instanceof ArrayBuffer) {
          const bytes = new Uint8Array(ev.data);
          if (sock === this.ws) {
            // Deliver all remaining tail binary frames from oldWs in strict order.
            this._deliverBinary(bytes);
          } else if (sock === this.pendingHandoverWs) {
            // Buffer newWs binaries until oldWs emits handover_server_fence.
            this.pendingNewWsBinary.push(bytes);
          }
        }
      });

      sock.addEventListener("close", (ev) => {
        if (isHandover && sock === this.pendingHandoverWs) {
          this._abortHandoverAndRetry(`handover socket closed (${ev.code})`);
          return;
        }
        if (!isHandover && sock === this.connectingWs) {
          this.connectingWs = null;
          if (ev.code === 4401) {
            this.showAuthExpired("WebSocket reached 15-minute auth lifetime cap.");
            return;
          }
          if (!this.retired) {
            setStatus("warn", `Connect failed (${ev.code}); retrying…`);
            logLine(`Wisp initial connect closed (code=${ev.code}); scheduling Layer-2 reconnect`);
            this.scheduleReconnect();
          }
          return;
        }
        if (sock === this.ws && this.waitingServerFence) {
          // R2-H2: Release fence ONLY on clean server-fence close (4000); abnormal close (e.g. 1006) must reconnect!
          if (ev.code === 4000 && ev.wasClean) {
            this.waitingServerFence = false;
            this._completeSwapIfReady();
            return;
          }
          this._abortHandoverAndRetry(`primary socket closed abnormally (${ev.code}) during server fence`);
          return;
        }
        if (sock !== this.ws) return;
        // R2-M1: Under TCP jitter, oldWs may deliver fence -> close(4000) before newWs delivers handover_ack.
        // Keep primary intact while pendingHandoverWs is completing the swap; if newWs fails later, _abortHandoverAndRetry recovers.
        if (ev.code === 4000 && this.pendingHandoverWs) return;
        this.ws = null;
        if (ev.code === 4000) {
          // R1-L1: If active primary closed with 4000 outside a live swap, recover rather than stalling silently.
          setStatus("warn", "Handover lost; reconnecting…");
          logLine("Wisp primary closed with 4000 without active swap; scheduling Layer-2 reconnect");
          this._notifyReset("handover lost");
          this.scheduleReconnect();
          return;
        }
        if (ev.code === 4401) {
          this.showAuthExpired("WebSocket reached 15-minute auth lifetime cap.");
          return;
        }
        setStatus("warn", `Disconnected (${ev.code}); recovering…`);
        logLine(`Wisp connection dropped (code=${ev.code}); scheduling Layer-2 reconnect`);
        this._notifyReset(`Wisp connection dropped (code=${ev.code})`);
        this.scheduleReconnect();
      });
    }

    handleControlMessage(sock, raw, isHandover) {
      // R1-M2: Reject control frames from superseded or orphaned sockets so they cannot corrupt active state.
      if (sock !== this.ws && sock !== this.pendingHandoverWs) return;
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch (_err) {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "handover_server_fence" && sock === this.ws) {
        // Every server->client frame on oldWs has now arrived in order.
        this.waitingServerFence = false;
        this._completeSwapIfReady();
        return;
      }

      if (msg.type === "wisp_ready") {
        if (isHandover && msg.awaiting_handover) {
          // Freeze client->server sends on oldWs, emit client fence on oldWs, then send HANDOVER on newWs.
          this.outboundFrozen = true;
          this.waitingServerFence = true;
          if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.ws.send(JSON.stringify({ type: "handover_client_fence", epoch: msg.epoch }));
          }
          sock.send(
            JSON.stringify({
              type: "HANDOVER",
              prev_conn_id: this.connId,
              epoch: msg.epoch,
              client_fence: true,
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

      if (msg.type === "handover_ack" && sock === this.pendingHandoverWs) {
        if (this.retired) return;
        this.pendingHandoverAck = msg;
        this._completeSwapIfReady();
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
      if (this.retired || this.handingOver || !this.connId || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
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
        if (this.retired) {
          this.handingOver = false;
          return;
        }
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
        this.pendingHandoverWs = ws2;
        this.attachSocket(ws2, true);
      } catch (err) {
        if (this.retired) {
          this.handingOver = false;
          return;
        }
        this._abortHandoverAndRetry(String(err));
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
      this.handingOver = false;
      this.waitingServerFence = false;
      this.pendingHandoverAck = null;
      if (els.btnHandoverNow) els.btnHandoverNow.disabled = true;
      if (els.btnReconnect) els.btnReconnect.disabled = true;
      const pending = this.pendingHandoverWs;
      const connecting = this.connectingWs;
      this.pendingHandoverWs = null;
      this.connectingWs = null;
      if (connecting && (connecting.readyState === WebSocket.OPEN || connecting.readyState === WebSocket.CONNECTING)) {
        try {
          connecting.close(1000, "auth expired");
        } catch (_err) {
          // ignore close race
        }
      }
      if (pending && (pending.readyState === WebSocket.OPEN || pending.readyState === WebSocket.CONNECTING)) {
        try {
          pending.close(1000, "auth expired");
        } catch (_err) {
          // ignore close race
        }
      }
      this.clearTimers();
      this._notifyReset(reason);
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
      if (this.handoverRetryTimer) {
        clearTimeout(this.handoverRetryTimer);
        this.handoverRetryTimer = null;
      }
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
    }
  }

  class NexusWispBridge {
    constructor(client, bridgeConfig) {
      this.client = client;
      this.config = bridgeConfig;
      this.initialCredit = 64;
      this.wispConnected = false;
      this.guestPort = null;
      this.hostPort = null;
      this.guestStreams = new Set();
      this.hostStreams = new Set();
      this.nextGuestId = 1;
      this.nextHostId = 2;
      this.attachedBootId = null;
      this.iframe = null;
      this.runtimeInfo = { state: "loading", distro: null, cpus: 0, commands: [] };

      client.onWispBinary = (bytes) => this.handleServerBinary(bytes);
      client.onWispReset = (reason) => this.handleServerReset(reason);
    }

    _sendHello(port) {
      if (!port || !this.wispConnected) return;
      port.postMessage({ type: "wisp:hello", credit: this.initialCredit });
    }

    handleServerBinary(bytes) {
      if (!bytes || bytes.length < 5) return;
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const ptype = bytes[0];
      const sid = dv.getUint32(1, true);

      if (sid === 0 && ptype === 0x03 && bytes.length >= 9) {
        this.initialCredit = Math.max(1, dv.getUint32(5, true));
        this.wispConnected = true;
        this._sendHello(this.guestPort);
        this._sendHello(this.hostPort);
        return;
      }
      if (sid === 0) return;

      const isGuest = (sid & 1) === 1;
      const port = isGuest ? this.guestPort : this.hostPort;
      const tracked = isGuest ? this.guestStreams : this.hostStreams;
      if (ptype === 0x04) tracked.delete(sid);
      if (!port) return;
      const copy = bytes.slice();
      port.postMessage({ type: "wisp:rx", packet: copy }, [copy.buffer]);
    }

    handleServerReset(reason) {
      this.wispConnected = false;
      this.guestStreams.clear();
      this.hostStreams.clear();
      if (this.guestPort) this.guestPort.postMessage({ type: "wisp:reset", reason });
      if (this.hostPort) this.hostPort.postMessage({ type: "wisp:reset", reason });
    }

    _teardownPorts() {
      for (const sid of this.guestStreams) {
        this.client.sendBinary(encodeWispClose(sid, 0x02));
      }
      for (const sid of this.hostStreams) {
        this.client.sendBinary(encodeWispClose(sid, 0x02));
      }
      this.guestStreams.clear();
      this.hostStreams.clear();
      if (this.guestPort) {
        try {
          this.guestPort.close();
        } catch (_err) {
          // ignore
        }
        this.guestPort = null;
      }
      if (this.hostPort) {
        try {
          this.hostPort.close();
        } catch (_err) {
          // ignore
        }
        this.hostPort = null;
      }
    }

    _bindPort(port, expectedParity, trackedSet) {
      port.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "wisp:ping") {
          this._sendHello(port);
          return;
        }
        if (msg.type === "wisp:tx" && msg.packet) {
          const raw = msg.packet instanceof Uint8Array ? msg.packet : new Uint8Array(msg.packet);
          if (raw.length < 5) return;
          const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
          const ptype = raw[0];
          const sid = dv.getUint32(1, true);
          if (sid === 0 || (sid & 1) !== expectedParity) return;
          if (expectedParity === 1) {
            this.nextGuestId = Math.max(this.nextGuestId, sid + 2);
          } else {
            this.nextHostId = Math.max(this.nextHostId, sid + 2);
          }
          if (ptype === 0x01) trackedSet.add(sid);
          else if (ptype === 0x04) trackedSet.delete(sid);
          this.client.sendBinary(raw);
        }
      };
    }

    attachIframe(iframe) {
      this.iframe = iframe;
      window.addEventListener("message", (ev) => {
        if (ev.origin !== window.location.origin) return;
        if (!this.iframe || ev.source !== this.iframe.contentWindow) return;
        const data = ev.data;
        if (!data || typeof data !== "object") return;

        if (data.type === "nexus:iframe-ready") {
          const bootId = typeof data.bootId === "string" && data.bootId ? data.bootId : null;
          // R1-M1: Deduplicate 250ms retry pings from the same iframe boot so live ports are never torn down.
          if (bootId && bootId === this.attachedBootId && this.guestPort && this.hostPort) {
            this._sendHello(this.guestPort);
            this._sendHello(this.hostPort);
            return;
          }
          this._teardownPorts();
          this.attachedBootId = bootId;
          const guestCh = new MessageChannel();
          const hostCh = new MessageChannel();
          this.guestPort = guestCh.port1;
          this.hostPort = hostCh.port1;
          this._bindPort(this.guestPort, 1, this.guestStreams);
          this._bindPort(this.hostPort, 0, this.hostStreams);

          // R1-L2: Pass monotonic starting stream IDs so reloaded iframes never collide with queued packets.
          const firstGuestId = this.nextGuestId;
          const firstHostId = this.nextHostId;
          this.iframe.contentWindow.postMessage(
            {
              type: "nexus:wisp-ports",
              bootId,
              guestPort: guestCh.port2,
              hostPort: hostCh.port2,
              firstGuestId,
              firstHostId,
              config: this.config,
            },
            window.location.origin,
            [guestCh.port2, hostCh.port2]
          );
          logLine("attached dual-MessagePort Wisp bridge to Unkernel runtime iframe");
          this._sendHello(this.guestPort);
          this._sendHello(this.hostPort);
          return;
        }

        if (data.type === "nexus:boot-status") {
          const st = String(data.state || "");
          this.runtimeInfo.state = st || this.runtimeInfo.state;
          if (data.distro) this.runtimeInfo.distro = String(data.distro);
          if (typeof data.cpus === "number") this.runtimeInfo.cpus = data.cpus;
          if (Array.isArray(data.commands)) this.runtimeInfo.commands = data.commands.map(String);
          window.__nexusDesktopRuntime = { ...this.runtimeInfo, iframe: this.iframe };

          if (st === "downloading") {
            setRuntimeState(`Downloading (${this.runtimeInfo.distro || "alpine"})…`);
            logLine(`Unkernel downloading kernel/distro (${this.runtimeInfo.distro || "alpine"})`);
          } else if (st === "running") {
            setRuntimeState(`Running (${this.runtimeInfo.distro || "alpine"}, ${this.runtimeInfo.cpus || 1} CPU)`);
            logLine(`Unkernel Linux VM running (distro=${this.runtimeInfo.distro || "alpine"}, cpus=${this.runtimeInfo.cpus || 1})`);
            if (els.bootLog && els.btnToggleLog) {
              els.bootLog.classList.add("hidden");
              els.btnToggleLog.setAttribute("aria-pressed", "false");
              els.btnToggleLog.textContent = "Show Log";
            }
          } else if (st === "commands-ready") {
            logLine(`Unkernel host commands registered: ${(this.runtimeInfo.commands || []).join(", ")}`);
          } else if (st === "error") {
            setRuntimeState(`Error: ${data.message || "boot failed"}`);
            logLine(`Unkernel boot error: ${data.message || "unknown"}`);
          }
          window.dispatchEvent(new CustomEvent("nexus:runtime-status", { detail: { ...this.runtimeInfo } }));
        }
      });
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

  async function loadDesktopConfig() {
    // R1-L6: Fail closed to RAM-only ephemeral mode whenever config fetch fails or omits ramOnly.
    const fallback = {
      storageMode: "ephemeral",
      ramOnly: true,
      indexedDbDisabled: true,
      routingJudge: body.dataset.routingJudge || "table-only",
      workVolumeMode: "ephemeral",
      agentMode: "pod",
    };
    try {
      const resp = await fetch(`${desktopPath}/api/desktop/config`, {
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!resp.ok) return fallback;
      const cfg = await resp.json();
      if (!cfg || typeof cfg !== "object") return fallback;
      const ramOnly = cfg.ramOnly === undefined ? true : Boolean(cfg.ramOnly);
      const indexedDbDisabled =
        ramOnly || (cfg.persistence && typeof cfg.persistence === "object" && cfg.persistence.indexedDb === false);
      return {
        storageMode: String(cfg.storageMode || fallback.storageMode),
        ramOnly,
        indexedDbDisabled,
        routingJudge: String(cfg.routingJudge || fallback.routingJudge),
        workVolumeMode: String(cfg.workVolumeMode || fallback.workVolumeMode),
        agentMode: String(cfg.codexMode || fallback.agentMode),
      };
    } catch (_err) {
      return fallback;
    }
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

  function buildUnkernelIframeUrl(safeEntry, manifest, desktopCfg) {
    const params = new URLSearchParams();
    const outer = new URLSearchParams(window.location.search);
    const distro = typeof manifest.default_distro === "string" && /^[a-z0-9_-]+$/.test(manifest.default_distro)
      ? manifest.default_distro
      : "alpine";
    params.set("distro", distro);
    params.set("routes", "0");
    if (desktopCfg.ramOnly || desktopCfg.indexedDbDisabled) {
      params.set("data", "0");
      params.set("autosuspend", "0");
      params.set("askleave", "0");
    }
    if (desktopCfg.ramOnly) {
      params.set("ramonly", "1");
    }
    const cpus = outer.get("cpus");
    if (cpus && /^[1-9]\d?$/.test(cpus)) params.set("cpus", cpus);
    const worker = outer.get("worker");
    if (worker === "0" || worker === "1") params.set("worker", worker);
    const mem = outer.get("mem");
    if (mem && /^[1-9]\d{2,3}$/.test(mem)) params.set("mem", mem);
    if (outer.get("verbose") === "1") params.set("verbose", "1");
    if (outer.get("autohide") === "0" || outer.get("autohide") === "1") {
      params.set("autohide", outer.get("autohide"));
    }
    return `${desktopPath}/static/${safeEntry}?${params.toString()}`;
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
    } catch (_err) {
      return false;
    }
    return false;
  }

  function wireSidebarControls() {
    const factoryName = (body.dataset.factoryName || "").trim();
    if (factoryName && els.sidebarFactoryRow) {
      els.sidebarFactoryRow.classList.remove("hidden");
    }
    const connectUrl = (body.dataset.connectUrl || "").trim();
    if (isSafeConnectUrl(connectUrl)) {
      if (els.sidebarConnectSwitch) els.sidebarConnectSwitch.classList.remove("hidden");
      if (els.sidebarPortalWrap) els.sidebarPortalWrap.classList.remove("hidden");
    }
    if (els.btnSidebarToggle && els.sidebar) {
      els.btnSidebarToggle.addEventListener("click", () => {
        const isRail = els.sidebar.hasAttribute("data-rail");
        if (isRail) {
          els.sidebar.removeAttribute("data-rail");
        } else {
          els.sidebar.setAttribute("data-rail", "true");
        }
        const expanded = isRail;
        els.btnSidebarToggle.setAttribute("aria-expanded", String(expanded));
        const label = expanded ? "Collapse sidebar" : "Expand sidebar";
        els.btnSidebarToggle.setAttribute("aria-label", label);
        els.btnSidebarToggle.title = label;
      });
    }
    if (els.btnMobileNavToggle && els.sidebar) {
      const setMobileOpen = (open) => {
        if (open) {
          els.sidebar.setAttribute("data-mobile-open", "true");
        } else {
          els.sidebar.removeAttribute("data-mobile-open");
        }
        els.btnMobileNavToggle.setAttribute("aria-expanded", String(Boolean(open)));
      };
      els.btnMobileNavToggle.addEventListener("click", () => {
        setMobileOpen(els.sidebar.getAttribute("data-mobile-open") !== "true");
      });
      document.addEventListener("click", (ev) => {
        if (
          els.sidebar.getAttribute("data-mobile-open") === "true" &&
          ev.target instanceof Node &&
          !els.sidebar.contains(ev.target)
        ) {
          setMobileOpen(false);
        }
      });
      document.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && els.sidebar.getAttribute("data-mobile-open") === "true") {
          setMobileOpen(false);
          els.btnMobileNavToggle.focus();
        }
      });
      if (typeof window.matchMedia === "function") {
        const wideMq = window.matchMedia("(min-width: 901px)");
        const onMedia = () => {
          if (wideMq.matches) setMobileOpen(false);
        };
        if (wideMq.addEventListener) wideMq.addEventListener("change", onMedia);
      }
    }
    // M2: Dismiss native popover="auto" diagnostics drawer when focus leaves the host window
    // (e.g. clicking inside the Unkernel iframe or switching browser windows).
    window.addEventListener("blur", dismissConnectionDrawer);
  }

  function dismissConnectionDrawer() {
    const drawer = els.connectionDrawer || document.getElementById("connection-drawer");
    if (drawer && typeof drawer.hidePopover === "function") {
      try {
        if (drawer.matches(":popover-open")) {
          drawer.hidePopover();
        }
      } catch (_err) {
        /* ignore */
      }
    }
  }

  function bindIframeDrawerDismiss(iframe) {
    if (!iframe) return;
    const attach = () => {
      try {
        const doc = iframe.contentDocument;
        if (!doc) return;
        doc.removeEventListener("pointerdown", dismissConnectionDrawer, true);
        doc.removeEventListener("focusin", dismissConnectionDrawer, true);
        doc.addEventListener("pointerdown", dismissConnectionDrawer, true);
        doc.addEventListener("focusin", dismissConnectionDrawer, true);
      } catch (_err) {
        /* cross-origin fallback relies on window blur */
      }
    };
    iframe.addEventListener("load", attach);
    attach();
  }

  function wireStageControls() {
    wireSidebarControls();
    if (els.btnToggleInspector && els.desktopMain) {
      els.btnToggleInspector.addEventListener("click", () => {
        const collapsed = els.desktopMain.classList.toggle("inspector-collapsed");
        els.btnToggleInspector.setAttribute("aria-pressed", String(!collapsed));
        els.btnToggleInspector.textContent = collapsed ? "Show Inspector" : "Hide Inspector";
      });
    }
    if (els.btnToggleLog && els.bootLog) {
      els.btnToggleLog.addEventListener("click", () => {
        const hidden = els.bootLog.classList.toggle("hidden");
        els.btnToggleLog.setAttribute("aria-pressed", String(!hidden));
        els.btnToggleLog.textContent = hidden ? "Show Log" : "Hide Log";
      });
    }
  }

  function mountLiveUnkernelRuntime(safeEntry, manifest, desktopCfg, sessionId, client) {
    if (!els.vmCanvas || !els.vmFrameHost) return;
    const bridge = new NexusWispBridge(client, {
      sessionId,
      storageMode: desktopCfg.storageMode,
      ramOnly: desktopCfg.ramOnly,
      routingJudge: desktopCfg.routingJudge,
      workVolumeMode: desktopCfg.workVolumeMode,
      agentMode: desktopCfg.agentMode,
    });
    window.__nexusWispBridge = bridge;

    const iframe = document.createElement("iframe");
    iframe.id = "unkernel-frame";
    iframe.className = "unkernel-frame";
    iframe.title = "Same-Origin Unkernel Linux Runtime";
    iframe.setAttribute("referrerpolicy", "no-referrer");

    bridge.attachIframe(iframe);
    bindIframeDrawerDismiss(iframe);

    const frameUrl = buildUnkernelIframeUrl(safeEntry, manifest, desktopCfg);
    els.vmCanvas.classList.add("live-runtime");
    els.vmFrameHost.classList.remove("hidden");
    els.vmFrameHost.replaceChildren(iframe);
    if (els.btnToggleLog) {
      els.btnToggleLog.classList.remove("hidden");
      els.btnToggleLog.setAttribute("aria-pressed", "true");
      els.btnToggleLog.textContent = "Hide Log";
    }
    if (els.desktopMain && els.btnToggleInspector) {
      els.desktopMain.classList.add("inspector-collapsed");
      els.btnToggleInspector.setAttribute("aria-pressed", "false");
      els.btnToggleInspector.textContent = "Show Inspector";
    }

    setRuntimeState("Booting Unkernel Linux…");
    logLine(`mounting same-origin Unkernel runtime: ${frameUrl}`);
    iframe.src = frameUrl;
  }

  async function boot() {
    wireStageControls();
    if (els.btnReauth) {
      els.btnReauth.addEventListener("click", () => {
        window.location.reload();
      });
    }

    const caps = checkBrowserCapabilities();
    if (!caps.supported) {
      setStatus("warn", "JSPI/COI unavailable — use Terminal");
      setRuntimeState("Unavailable (use /terminal/)");
      if (els.fallbackBanner) els.fallbackBanner.classList.remove("hidden");
      logLine(
        `browser capability guard triggered (WebAssembly.Suspending=${caps.hasJspi}, crossOriginIsolated=${caps.isIsolated}); offering 1-click fallback to ${terminalPath}/`
      );
      return;
    }

    try {
      const [manifest, desktopCfg] = await Promise.all([loadSameOriginManifest(), loadDesktopConfig()]);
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

      if (manifest && Object.prototype.hasOwnProperty.call(manifest, "entry") && manifest.entry != null) {
        const safeEntry = validateManifestEntry(manifest.entry);
        if (!safeEntry) {
          setRuntimeState("Refused invalid bundle entry");
          logLine(`refused unsafe manifest entry: ${String(manifest.entry)}`);
        } else {
          mountLiveUnkernelRuntime(safeEntry, manifest, desktopCfg, sessionId, client);
        }
      } else {
        setRuntimeState("Stub manifest (Wisp ready)");
      }

      client.connectInitial();
    } catch (err) {
      setStatus("err", "Boot failed");
      setRuntimeState("Boot failed");
      logLine(`desktop boot error: ${err}`);
    }
  }

  window.__nexusDesktopHelpers = {
    validateManifestEntry,
    buildUnkernelIframeUrl,
    WispHandoverClient,
    NexusWispBridge,
  };
  window.addEventListener("DOMContentLoaded", boot);
})();

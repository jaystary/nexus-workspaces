/* Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173) */
/* Zero-dependency VT100 / ANSI / 256-color / 24-bit TrueColor terminal emulator with Alt-Screen (?1049h). */

(function () {
  "use strict";

  const ANSI_16 = [
    "#111827", "#ef4444", "#22c55e", "#f59e0b",
    "#3b82f6", "#a855f7", "#06b6d4", "#e2e8f0",
    "#475569", "#f87171", "#4ade80", "#fbbf24",
    "#60a5fa", "#c084fc", "#22d3ee", "#f8fafc",
  ];

  function color256(idx) {
    const n = idx | 0;
    if (n < 0 || n > 255) return null;
    if (n < 16) return ANSI_16[n];
    if (n < 232) {
      const c = n - 16;
      const b = c % 6;
      const g = ((c - b) / 6) % 6;
      const r = Math.floor(c / 36);
      const map = [0, 95, 135, 175, 215, 255];
      return "rgb(" + map[r] + "," + map[g] + "," + map[b] + ")";
    }
    const v = 8 + (n - 232) * 10;
    return "rgb(" + v + "," + v + "," + v + ")";
  }

  function defaultAttr() {
    return { fg: null, bg: null, bold: false, dim: false, italic: false, underline: false, inverse: false, strike: false };
  }

  function cloneAttr(a) {
    return { fg: a.fg, bg: a.bg, bold: a.bold, dim: a.dim, italic: a.italic, underline: a.underline, inverse: a.inverse, strike: a.strike };
  }

  function sameAttr(a, b) {
    return (
      a.fg === b.fg &&
      a.bg === b.bg &&
      a.bold === b.bold &&
      a.dim === b.dim &&
      a.italic === b.italic &&
      a.underline === b.underline &&
      a.inverse === b.inverse &&
      a.strike === b.strike
    );
  }

  function makeRow(cols, attr) {
    const cells = new Array(cols);
    const a = attr ? cloneAttr(attr) : defaultAttr();
    for (let i = 0; i < cols; i += 1) {
      cells[i] = { ch: " ", attr: a };
    }
    return cells;
  }

  class TerminalEmulator {
    constructor(container, options) {
      this.container = container;
      this.onInput = (options && options.onInput) || function () {};
      this.onResize = (options && options.onResize) || function () {};
      this.onTitle = (options && options.onTitle) || function () {};

      this.cols = 120;
      this.rows = 36;
      this.maxScrollback = 2000;

      this.attr = defaultAttr();
      this.cursorVisible = true;
      this.appCursorKeys = false;
      this.bracketedPaste = false;
      this.usingAlt = false;

      this.mainState = this._createBufferState(this.cols, this.rows);
      this.altState = this._createBufferState(this.cols, this.rows);
      this.state = this.mainState;

      // Parser state: "normal" | "esc" | "csi" | "osc" | "osc_esc" | "charset" | "dcs"
      this._pstate = "normal";
      this._csiBuf = "";
      this._oscBuf = "";
      this._decoder = new TextDecoder("utf-8");

      this._rafId = 0;
      this._dirtyAll = true;
      this._dirtyRows = new Set();
      this._scrollbackNodes = [];
      this._rowNodes = [];

      this._measureCell();
      this._rebuildDom();
      this._bindEvents();
      this.fit();
    }

    _createBufferState(cols, rows) {
      const grid = [];
      for (let r = 0; r < rows; r += 1) {
        grid.push(makeRow(cols));
      }
      return {
        grid: grid,
        scrollback: [],
        cx: 0,
        cy: 0,
        savedCx: 0,
        savedCy: 0,
        savedAttr: defaultAttr(),
        scrollTop: 0,
        scrollBottom: rows - 1,
        wrapNext: false,
      };
    }

    _measureCell() {
      const probe = document.createElement("span");
      probe.textContent = "MMMMMMMMMM";
      probe.style.visibility = "hidden";
      probe.style.position = "absolute";
      probe.style.whiteSpace = "pre";
      this.container.appendChild(probe);
      const rect = probe.getBoundingClientRect();
      this.container.removeChild(probe);
      if (rect && rect.width > 0) {
        this.cellW = rect.width / 10;
      } else if (!this.cellW) {
        this.cellW = 7.8;
      }
      if (rect && rect.height > 0) {
        this.cellH = rect.height;
      } else if (!this.cellH) {
        this.cellH = 17.2;
      }
    }

    _rowContentLength(row) {
      for (let i = row.length - 1; i >= 0; i -= 1) {
        const cell = row[i];
        if (!cell) continue;
        if (
          cell.ch !== " " ||
          cell.attr.bg !== null ||
          cell.attr.inverse ||
          cell.attr.underline ||
          cell.attr.strike
        ) {
          return i + 1;
        }
      }
      return 0;
    }

    fit() {
      if (!this.container || this.container.isConnected === false) return;
      if (this.container.clientWidth <= 0 || this.container.clientHeight <= 0) return;
      if (typeof this.container.getBoundingClientRect === "function") {
        const crect = this.container.getBoundingClientRect();
        if (crect && (crect.width <= 0 || crect.height <= 0)) return;
      }
      this._measureCell();
      const style = window.getComputedStyle(this.container);
      const padX = (parseFloat(style.paddingLeft) || 0) + (parseFloat(style.paddingRight) || 0);
      const padY = (parseFloat(style.paddingTop) || 0) + (parseFloat(style.paddingBottom) || 0);
      const rawW = this.container.clientWidth - padX - 8;
      const rawH = this.container.clientHeight - padY;
      if (rawW <= 0 || rawH <= 0) return;
      const innerW = Math.max(160, rawW);
      const innerH = Math.max(90, rawH);
      const nextCols = Math.max(20, Math.min(300, Math.floor(innerW / this.cellW)));
      const nextRows = Math.max(6, Math.min(120, Math.floor(innerH / this.cellH)));
      if (nextCols !== this.cols || nextRows !== this.rows) {
        this.resize(nextCols, nextRows);
        this.onResize(nextCols, nextRows);
      }
    }

    resize(cols, rows) {
      this.cols = cols;
      this.rows = rows;
      [this.mainState, this.altState].forEach((st) => {
        const isMain = st === this.mainState;
        let scrollShift = 0;
        if (st.grid.length > rows) {
          if (isMain) {
            while (st.grid.length > rows && st.grid.length - 1 > st.cy) {
              const tail = st.grid[st.grid.length - 1];
              if (this._rowContentLength(tail) === 0) {
                st.grid.pop();
              } else {
                break;
              }
            }
            while (st.grid.length > rows) {
              const shifted = st.grid.shift();
              st.scrollback.push(shifted);
              if (st.scrollback.length > this.maxScrollback) {
                st.scrollback.shift();
              }
              scrollShift -= 1;
            }
          } else {
            st.grid.length = rows;
          }
        }
        if (isMain && st.grid.length < rows && st.scrollback.length > 0) {
          const hasBlankTailBelowCursor =
            st.grid.length - 1 > st.cy &&
            this._rowContentLength(st.grid[st.grid.length - 1]) === 0;
          const hasScreenContent = st.grid.some((row) => this._rowContentLength(row) > 0);
          if (!hasBlankTailBelowCursor && hasScreenContent) {
            while (st.grid.length < rows && st.scrollback.length > 0) {
              st.grid.unshift(st.scrollback.pop());
              scrollShift += 1;
            }
          }
        }
        while (st.grid.length < rows) {
          st.grid.push(makeRow(cols));
        }
        for (let r = 0; r < rows; r += 1) {
          const row = st.grid[r];
          // Preserve all non-blank characters across narrow/wide transitions instead of clipping!
          const minWidth = isMain ? Math.max(cols, this._rowContentLength(row)) : cols;
          if (row.length < minWidth) {
            while (row.length < minWidth) row.push({ ch: " ", attr: defaultAttr() });
          } else if (row.length > minWidth) {
            row.length = minWidth;
          }
        }
        st.cx = Math.max(0, Math.min(st.cx, cols - 1));
        st.cy = Math.max(0, Math.min(st.cy + scrollShift, rows - 1));
        st.savedCy = Math.max(0, Math.min(st.savedCy + scrollShift, rows - 1));
        st.scrollTop = 0;
        st.scrollBottom = rows - 1;
        st.wrapNext = false;
      });
      this._dirtyAll = true;
      this._scheduleRender();
    }

    reset() {
      this.attr = defaultAttr();
      this.cursorVisible = true;
      this.appCursorKeys = false;
      this.bracketedPaste = false;
      this.usingAlt = false;
      this.mainState = this._createBufferState(this.cols, this.rows);
      this.altState = this._createBufferState(this.cols, this.rows);
      this.state = this.mainState;
      this._pstate = "normal";
      this._dirtyAll = true;
      this._scheduleRender();
    }

    clearScrollback() {
      this.mainState.scrollback = [];
      this._dirtyAll = true;
      this._scheduleRender();
    }

    writeBytes(uint8Array) {
      const text = this._decoder.decode(uint8Array, { stream: true });
      if (text) {
        this.writeText(text);
      }
    }

    writeText(text) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i];
        const code = ch.charCodeAt(0);
        if (this._pstate === "normal") {
          this._handleNormalChar(ch, code);
        } else if (this._pstate === "esc") {
          this._handleEscChar(ch);
        } else if (this._pstate === "charset") {
          this._pstate = "normal";
        } else if (this._pstate === "csi") {
          if (code >= 0x40 && code <= 0x7e) {
            this._handleCsi(this._csiBuf, ch);
            this._csiBuf = "";
            this._pstate = "normal";
          } else if (this._csiBuf.length < 128) {
            this._csiBuf += ch;
          } else {
            this._csiBuf = "";
            this._pstate = "normal";
          }
        } else if (this._pstate === "osc") {
          if (code === 0x07) {
            this._handleOsc(this._oscBuf);
            this._oscBuf = "";
            this._pstate = "normal";
          } else if (code === 0x1b) {
            this._pstate = "osc_esc";
          } else if (this._oscBuf.length < 512) {
            this._oscBuf += ch;
          }
        } else if (this._pstate === "osc_esc") {
          if (ch === "\\") {
            this._handleOsc(this._oscBuf);
            this._oscBuf = "";
            this._pstate = "normal";
          } else {
            this._oscBuf = "";
            this._pstate = "normal";
          }
        } else if (this._pstate === "dcs") {
          if (code === 0x07 || ch === "\\") {
            this._pstate = "normal";
          }
        }
      }
      this._scheduleRender();
    }

    _markRow(r) {
      if (r >= 0 && r < this.rows) {
        this._dirtyRows.add(r);
      }
    }

    _handleNormalChar(ch, code) {
      const st = this.state;
      if (code === 0x1b) {
        this._pstate = "esc";
        return;
      }
      if (code === 0x07) {
        return;
      }
      if (code === 0x08) {
        st.wrapNext = false;
        if (st.cx > 0) st.cx -= 1;
        this._markRow(st.cy);
        return;
      }
      if (code === 0x09) {
        st.wrapNext = false;
        st.cx = Math.min(this.cols - 1, ((st.cx >> 3) + 1) << 3);
        this._markRow(st.cy);
        return;
      }
      if (code === 0x0d) {
        st.wrapNext = false;
        st.cx = 0;
        this._markRow(st.cy);
        return;
      }
      if (code === 0x0a || code === 0x0b || code === 0x0c) {
        this._lineFeed();
        return;
      }
      if (code < 0x20) {
        return;
      }

      if (st.wrapNext) {
        st.wrapNext = false;
        st.cx = 0;
        this._lineFeed();
      }
      st.grid[st.cy][st.cx] = { ch: ch, attr: cloneAttr(this.attr) };
      this._markRow(st.cy);
      if (st.cx + 1 >= this.cols) {
        st.wrapNext = true;
      } else {
        st.cx += 1;
      }
    }

    _lineFeed() {
      const st = this.state;
      st.wrapNext = false;
      if (st.cy === st.scrollBottom) {
        this._scrollUp(1);
      } else if (st.cy < this.rows - 1) {
        st.cy += 1;
        this._markRow(st.cy);
      }
    }

    _scrollUp(count) {
      const st = this.state;
      const n = Math.max(1, Math.min(count, st.scrollBottom - st.scrollTop + 1));
      for (let i = 0; i < n; i += 1) {
        const removed = st.grid.splice(st.scrollTop, 1)[0];
        if (!this.usingAlt && st.scrollTop === 0 && st.scrollBottom === this.rows - 1) {
          st.scrollback.push(removed);
          if (st.scrollback.length > this.maxScrollback) {
            st.scrollback.shift();
          }
        }
        st.grid.splice(st.scrollBottom, 0, makeRow(this.cols));
      }
      this._dirtyAll = true;
    }

    _scrollDown(count) {
      const st = this.state;
      const n = Math.max(1, Math.min(count, st.scrollBottom - st.scrollTop + 1));
      for (let i = 0; i < n; i += 1) {
        st.grid.splice(st.scrollBottom, 1);
        st.grid.splice(st.scrollTop, 0, makeRow(this.cols));
      }
      this._dirtyAll = true;
    }

    _handleEscChar(ch) {
      const st = this.state;
      if (ch === "[") {
        this._csiBuf = "";
        this._pstate = "csi";
        return;
      }
      if (ch === "]") {
        this._oscBuf = "";
        this._pstate = "osc";
        return;
      }
      if (ch === "(" || ch === ")" || ch === "*" || ch === "+") {
        this._pstate = "charset";
        return;
      }
      if (ch === "P" || ch === "_" || ch === "^") {
        this._pstate = "dcs";
        return;
      }
      if (ch === "7") {
        st.savedCx = st.cx;
        st.savedCy = st.cy;
        st.savedAttr = cloneAttr(this.attr);
      } else if (ch === "8") {
        st.cx = Math.min(this.cols - 1, st.savedCx);
        st.cy = Math.min(this.rows - 1, st.savedCy);
        this.attr = cloneAttr(st.savedAttr);
        st.wrapNext = false;
        this._markRow(st.cy);
      } else if (ch === "M") {
        st.wrapNext = false;
        if (st.cy === st.scrollTop) {
          this._scrollDown(1);
        } else if (st.cy > 0) {
          st.cy -= 1;
          this._markRow(st.cy);
        }
      } else if (ch === "D") {
        this._lineFeed();
      } else if (ch === "E") {
        st.cx = 0;
        this._lineFeed();
      } else if (ch === "c") {
        this.reset();
      }
      this._pstate = "normal";
    }

    _handleOsc(buf) {
      const semi = buf.indexOf(";");
      if (semi <= 0) return;
      const code = buf.slice(0, semi);
      if (code === "0" || code === "2") {
        this.onTitle(buf.slice(semi + 1));
      }
    }

    _handleCsi(rawParams, cmd) {
      const st = this.state;
      const isPrivate = rawParams.startsWith("?");
      const clean = isPrivate ? rawParams.slice(1) : rawParams.replace(/^[>=<!]/, "");
      const parts = clean === "" ? [] : clean.split(";");
      const param = (idx, def) => {
        const v = parts[idx];
        if (v === undefined || v === "") return def;
        const n = parseInt(v, 10);
        return Number.isNaN(n) ? def : n;
      };

      if (isPrivate) {
        const modes = parts.map((p) => parseInt(p, 10));
        const setMode = cmd === "h";
        if (cmd === "h" || cmd === "l") {
          for (const m of modes) {
            if (m === 25) {
              this.cursorVisible = setMode;
              this._markRow(st.cy);
            } else if (m === 1) {
              this.appCursorKeys = setMode;
            } else if (m === 2004) {
              this.bracketedPaste = setMode;
            } else if (m === 1049 || m === 1047 || m === 47) {
              if (setMode && !this.usingAlt) {
                this.mainState.savedCx = this.mainState.cx;
                this.mainState.savedCy = this.mainState.cy;
                this.altState = this._createBufferState(this.cols, this.rows);
                this.state = this.altState;
                this.usingAlt = true;
                this._dirtyAll = true;
              } else if (!setMode && this.usingAlt) {
                this.state = this.mainState;
                this.state.cx = Math.min(this.cols - 1, this.mainState.savedCx);
                this.state.cy = Math.min(this.rows - 1, this.mainState.savedCy);
                this.usingAlt = false;
                this._dirtyAll = true;
              }
            }
          }
        }
        return;
      }

      st.wrapNext = false;
      const prevY = st.cy;

      switch (cmd) {
        case "A":
          st.cy = Math.max(st.scrollTop, st.cy - Math.max(1, param(0, 1)));
          break;
        case "B":
          st.cy = Math.min(st.scrollBottom, st.cy + Math.max(1, param(0, 1)));
          break;
        case "C":
          st.cx = Math.min(this.cols - 1, st.cx + Math.max(1, param(0, 1)));
          break;
        case "D":
          st.cx = Math.max(0, st.cx - Math.max(1, param(0, 1)));
          break;
        case "E":
          st.cx = 0;
          st.cy = Math.min(this.rows - 1, st.cy + Math.max(1, param(0, 1)));
          break;
        case "F":
          st.cx = 0;
          st.cy = Math.max(0, st.cy - Math.max(1, param(0, 1)));
          break;
        case "G":
          st.cx = Math.max(0, Math.min(this.cols - 1, param(0, 1) - 1));
          break;
        case "d":
          st.cy = Math.max(0, Math.min(this.rows - 1, param(0, 1) - 1));
          break;
        case "H":
        case "f":
          st.cy = Math.max(0, Math.min(this.rows - 1, param(0, 1) - 1));
          st.cx = Math.max(0, Math.min(this.cols - 1, param(1, 1) - 1));
          break;
        case "J": {
          const mode = param(0, 0);
          if (mode === 0) {
            const row = st.grid[st.cy];
            for (let c = st.cx; c < row.length; c += 1) row[c] = { ch: " ", attr: defaultAttr() };
            if (row.length > this.cols) row.length = this.cols;
            for (let r = st.cy + 1; r < this.rows; r += 1) st.grid[r] = makeRow(this.cols);
          } else if (mode === 1) {
            for (let r = 0; r < st.cy; r += 1) st.grid[r] = makeRow(this.cols);
            for (let c = 0; c <= st.cx && c < st.grid[st.cy].length; c += 1) {
              st.grid[st.cy][c] = { ch: " ", attr: defaultAttr() };
            }
          } else if (mode === 2 || mode === 3) {
            for (let r = 0; r < this.rows; r += 1) st.grid[r] = makeRow(this.cols);
            if (mode === 3) st.scrollback = [];
          }
          this._dirtyAll = true;
          break;
        }
        case "K": {
          const mode = param(0, 0);
          const row = st.grid[st.cy];
          if (mode === 0) {
            for (let c = st.cx; c < row.length; c += 1) row[c] = { ch: " ", attr: defaultAttr() };
            if (row.length > this.cols) row.length = this.cols;
          } else if (mode === 1) {
            for (let c = 0; c <= st.cx && c < row.length; c += 1) row[c] = { ch: " ", attr: defaultAttr() };
          } else if (mode === 2) {
            st.grid[st.cy] = makeRow(this.cols);
          }
          this._markRow(st.cy);
          break;
        }
        case "X": {
          const n = Math.max(1, Math.min(this.cols, param(0, 1)));
          const row = st.grid[st.cy];
          for (let c = st.cx; c < Math.min(this.cols, st.cx + n); c += 1) {
            row[c] = { ch: " ", attr: defaultAttr() };
          }
          this._markRow(st.cy);
          break;
        }
        case "P": {
          const n = Math.max(1, Math.min(Math.max(1, this.cols - st.cx), param(0, 1)));
          const row = st.grid[st.cy];
          if (row.length > this.cols) row.length = this.cols;
          row.splice(st.cx, n);
          while (row.length < this.cols) row.push({ ch: " ", attr: defaultAttr() });
          this._markRow(st.cy);
          break;
        }
        case "@": {
          const n = Math.max(1, Math.min(Math.max(1, this.cols - st.cx), param(0, 1)));
          const row = st.grid[st.cy];
          if (row.length > this.cols) row.length = this.cols;
          for (let i = 0; i < n; i += 1) row.splice(st.cx, 0, { ch: " ", attr: defaultAttr() });
          row.length = this.cols;
          this._markRow(st.cy);
          break;
        }
        case "L": {
          const n = Math.max(1, Math.min(this.rows, param(0, 1)));
          for (let i = 0; i < n; i += 1) {
            st.grid.splice(st.scrollBottom, 1);
            st.grid.splice(st.cy, 0, makeRow(this.cols));
          }
          this._dirtyAll = true;
          break;
        }
        case "M": {
          const n = Math.max(1, Math.min(this.rows, param(0, 1)));
          for (let i = 0; i < n; i += 1) {
            st.grid.splice(st.cy, 1);
            st.grid.splice(st.scrollBottom, 0, makeRow(this.cols));
          }
          this._dirtyAll = true;
          break;
        }
        case "S":
          this._scrollUp(Math.max(1, param(0, 1)));
          break;
        case "T":
          this._scrollDown(Math.max(1, param(0, 1)));
          break;
        case "r": {
          const top = Math.max(1, param(0, 1)) - 1;
          const bot = Math.min(this.rows, param(1, this.rows)) - 1;
          if (top < bot) {
            st.scrollTop = top;
            st.scrollBottom = bot;
          } else {
            st.scrollTop = 0;
            st.scrollBottom = this.rows - 1;
          }
          st.cx = 0;
          st.cy = 0;
          break;
        }
        case "s":
          st.savedCx = st.cx;
          st.savedCy = st.cy;
          break;
        case "u":
          st.cx = Math.min(this.cols - 1, st.savedCx);
          st.cy = Math.min(this.rows - 1, st.savedCy);
          break;
        case "n":
          if (param(0, 0) === 6) {
            this.onInput("\x1b[" + (st.cy + 1) + ";" + (st.cx + 1) + "R");
          }
          break;
        case "m":
          this._applySgr(parts.length ? parts.map((p) => parseInt(p || "0", 10)) : [0]);
          break;
        default:
          break;
      }
      this._markRow(prevY);
      this._markRow(st.cy);
    }

    _applySgr(codes) {
      let i = 0;
      while (i < codes.length) {
        const c = Number.isNaN(codes[i]) ? 0 : codes[i];
        if (c === 0) {
          this.attr = defaultAttr();
        } else if (c === 1) {
          this.attr.bold = true;
        } else if (c === 2) {
          this.attr.dim = true;
        } else if (c === 3) {
          this.attr.italic = true;
        } else if (c === 4) {
          this.attr.underline = true;
        } else if (c === 7) {
          this.attr.inverse = true;
        } else if (c === 9) {
          this.attr.strike = true;
        } else if (c === 22) {
          this.attr.bold = false;
          this.attr.dim = false;
        } else if (c === 23) {
          this.attr.italic = false;
        } else if (c === 24) {
          this.attr.underline = false;
        } else if (c === 27) {
          this.attr.inverse = false;
        } else if (c === 29) {
          this.attr.strike = false;
        } else if (c >= 30 && c <= 37) {
          this.attr.fg = ANSI_16[c - 30];
        } else if (c === 39) {
          this.attr.fg = null;
        } else if (c >= 40 && c <= 47) {
          this.attr.bg = ANSI_16[c - 40];
        } else if (c === 49) {
          this.attr.bg = null;
        } else if (c >= 90 && c <= 97) {
          this.attr.fg = ANSI_16[c - 90 + 8];
        } else if (c >= 100 && c <= 107) {
          this.attr.bg = ANSI_16[c - 100 + 8];
        } else if ((c === 38 || c === 48) && i + 1 < codes.length) {
          const isFg = c === 38;
          const mode = codes[i + 1];
          if (mode === 5 && i + 2 < codes.length) {
            const col = color256(codes[i + 2]);
            if (isFg) this.attr.fg = col;
            else this.attr.bg = col;
            i += 2;
          } else if (mode === 2 && i + 4 < codes.length) {
            const r = Math.max(0, Math.min(255, codes[i + 2] | 0));
            const g = Math.max(0, Math.min(255, codes[i + 3] | 0));
            const b = Math.max(0, Math.min(255, codes[i + 4] | 0));
            const col = "rgb(" + r + "," + g + "," + b + ")";
            if (isFg) this.attr.fg = col;
            else this.attr.bg = col;
            i += 4;
          }
        }
        i += 1;
      }
    }

    _scheduleRender() {
      if (this._rafId) return;
      this._rafId = window.requestAnimationFrame(() => {
        this._rafId = 0;
        this._renderNow();
      });
    }

    _renderRowInto(el, cells, cursorCol) {
      el.textContent = "";
      let runStart = 0;
      const n = cells.length;
      while (runStart < n) {
        const isCursor = runStart === cursorCol;
        const baseAttr = cells[runStart].attr;
        let runEnd = runStart + 1;
        if (!isCursor) {
          while (runEnd < n && runEnd !== cursorCol && sameAttr(cells[runEnd].attr, baseAttr)) {
            runEnd += 1;
          }
        }
        let text = "";
        for (let k = runStart; k < runEnd; k += 1) {
          text += cells[k].ch;
        }
        const hasStyle =
          isCursor ||
          baseAttr.fg ||
          baseAttr.bg ||
          baseAttr.bold ||
          baseAttr.dim ||
          baseAttr.italic ||
          baseAttr.underline ||
          baseAttr.inverse ||
          baseAttr.strike;

        if (!hasStyle) {
          el.appendChild(document.createTextNode(text));
        } else {
          const span = document.createElement("span");
          span.textContent = text;
          const classes = [];
          if (isCursor) classes.push("term-cursor");
          if (baseAttr.bold) classes.push("term-bold");
          if (baseAttr.dim) classes.push("term-dim");
          if (baseAttr.italic) classes.push("term-italic");
          if (baseAttr.underline) classes.push("term-underline");
          if (baseAttr.strike) classes.push("term-strike");
          if (classes.length) span.className = classes.join(" ");
          if (!isCursor) {
            if (baseAttr.inverse) {
              span.style.color = baseAttr.bg || "#070a0f";
              span.style.backgroundColor = baseAttr.fg || "#e2e8f0";
            } else {
              if (baseAttr.fg) span.style.color = baseAttr.fg;
              if (baseAttr.bg) span.style.backgroundColor = baseAttr.bg;
            }
          }
          el.appendChild(span);
        }
        runStart = runEnd;
      }
    }

    _rebuildDom() {
      this.container.textContent = "";
      this._scrollbackNodes = [];
      this._rowNodes = [];
      const st = this.state;
      if (!this.usingAlt && st.scrollback.length > 0) {
        const startIdx = Math.max(0, st.scrollback.length - 400);
        for (let i = startIdx; i < st.scrollback.length; i += 1) {
          const div = document.createElement("div");
          div.className = "term-row";
          this._renderRowInto(div, st.scrollback[i], -1);
          this.container.appendChild(div);
          this._scrollbackNodes.push(div);
        }
      }
      for (let r = 0; r < this.rows; r += 1) {
        const div = document.createElement("div");
        div.className = "term-row";
        const cCol = this.cursorVisible && r === st.cy ? st.cx : -1;
        this._renderRowInto(div, st.grid[r], cCol);
        this.container.appendChild(div);
        this._rowNodes.push(div);
      }
      this.container.scrollTop = this.container.scrollHeight;
    }

    _renderNow() {
      const st = this.state;
      const atBottom =
        this.container.scrollHeight - this.container.scrollTop - this.container.clientHeight < 36;
      if (this._dirtyAll || this._rowNodes.length !== this.rows) {
        this._dirtyAll = false;
        this._dirtyRows.clear();
        this._rebuildDom();
        return;
      }
      this._dirtyRows.add(st.cy);
      this._dirtyRows.forEach((r) => {
        if (r >= 0 && r < this._rowNodes.length) {
          const cCol = this.cursorVisible && r === st.cy ? st.cx : -1;
          this._renderRowInto(this._rowNodes[r], st.grid[r], cCol);
        }
      });
      this._dirtyRows.clear();
      if (atBottom) {
        this.container.scrollTop = this.container.scrollHeight;
      }
    }

    _bindEvents() {
      this.container.addEventListener("keydown", (ev) => {
        if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && (ev.key === "C" || ev.key === "c")) {
          return;
        }
        if (ev.metaKey && (ev.key === "c" || ev.key === "v")) {
          return;
        }
        const seq = this._mapKeyEvent(ev);
        if (seq !== null) {
          ev.preventDefault();
          this.onInput(seq);
        }
      });

      this.container.addEventListener("paste", (ev) => {
        const text = ev.clipboardData && ev.clipboardData.getData("text/plain");
        if (!text) return;
        ev.preventDefault();
        this.pasteText(text);
      });

      if (typeof ResizeObserver !== "undefined") {
        let timer = 0;
        this._ro = new ResizeObserver(() => {
          window.clearTimeout(timer);
          timer = window.setTimeout(() => this.fit(), 60);
        });
        this._ro.observe(this.container);
      }
    }

    pasteText(text) {
      if (!text) return;
      if (this.bracketedPaste) {
        // Strip ESC bytes so clipboard text cannot inject CSI 201~ bracketed-paste breakout (M4).
        const safeText = text.replace(/\x1b/g, "");
        this.onInput("\x1b[200~" + safeText + "\x1b[201~");
      } else {
        this.onInput(text);
      }
    }

    _mapKeyEvent(ev) {
      const key = ev.key;
      if (ev.ctrlKey && !ev.altKey && !ev.metaKey) {
        if (key.length === 1) {
          const upper = key.toUpperCase().charCodeAt(0);
          if (upper >= 65 && upper <= 90) {
            return String.fromCharCode(upper - 64);
          }
          if (key === "[" || key === "3") return "\x1b";
          if (key === "\\") return "\x1c";
          if (key === "]") return "\x1d";
          if (key === " ") return "\x00";
        }
      }
      if (ev.altKey && !ev.ctrlKey && !ev.metaKey && key.length === 1) {
        return "\x1b" + key;
      }
      const pfx = this.appCursorKeys ? "\x1bO" : "\x1b[";
      switch (key) {
        case "Enter": return "\r";
        case "Backspace": return "\x7f";
        case "Tab": return ev.shiftKey ? "\x1b[Z" : "\t";
        case "Escape": return "\x1b";
        case "ArrowUp": return pfx + "A";
        case "ArrowDown": return pfx + "B";
        case "ArrowRight": return pfx + "C";
        case "ArrowLeft": return pfx + "D";
        case "Home": return "\x1b[H";
        case "End": return "\x1b[F";
        case "Insert": return "\x1b[2~";
        case "Delete": return "\x1b[3~";
        case "PageUp": return "\x1b[5~";
        case "PageDown": return "\x1b[6~";
        case "F1": return "\x1bOP";
        case "F2": return "\x1bOQ";
        case "F3": return "\x1bOR";
        case "F4": return "\x1bOS";
        case "F5": return "\x1b[15~";
        case "F6": return "\x1b[17~";
        case "F7": return "\x1b[18~";
        case "F8": return "\x1b[19~";
        case "F9": return "\x1b[20~";
        case "F10": return "\x1b[21~";
        case "F11": return "\x1b[23~";
        case "F12": return "\x1b[24~";
        default:
          if (!ev.ctrlKey && !ev.metaKey && key.length === 1) {
            return key;
          }
          return null;
      }
    }
  }

  window.NexusTerminalEmulator = TerminalEmulator;
})();

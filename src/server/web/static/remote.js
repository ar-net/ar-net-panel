/* Ar-Net remote desktop — stable HTTP frame stream + optional WS input.
 * Fit/1:1 uses CSS transform only — never touches the network or canvas bitmap size.
 */
"use strict";
(() => {
  const qs = new URLSearchParams(location.search);
  const sessionId = qs.get("id") || "";
  const hostname = qs.get("host") || "host";
  const viewOnly = qs.get("view_only") === "1";
  let viaRelay = qs.get("via_relay") === "1";
  if (!sessionId) {
    document.getElementById("rd-status").textContent = "Brak session id.";
    return;
  }

  document.title = (viewOnly ? "Podgląd" : "Pulpit") + " — " + hostname;
  document.getElementById("rd-title").textContent = (viewOnly ? "Podgląd" : "Sterowanie") + " — " + hostname;

  let csrf = "";
  let seq = 0;
  let stopped = false;
  let queue = [];
  let sending = false;
  let fitContain = true; // dopasowany
  let frameW = 0;
  let frameH = 0;
  let displayScale = 1;
  let inputErrAt = 0;
  let ws = null;
  let wsGen = 0;
  let lastStatusAt = 0;
  let paintBusy = false;
  let pendingPaint = null;
  let streamOkAt = 0;

  const stage = document.getElementById("rd-stage");
  const scaler = document.getElementById("rd-scaler");
  const canvas = document.getElementById("rd-frame");
  const ctx = canvas.getContext("2d", { alpha: false, desynchronized: true });
  const placeholder = document.getElementById("rd-placeholder");
  const statusEl = document.getElementById("rd-status");
  const fitBtn = document.getElementById("rd-fit");

  async function api(method, path, body) {
    const opts = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (method !== "GET" && csrf) opts.headers["X-CSRF-Token"] = csrf;
    const res = await fetch("/api/v1" + path, opts);
    let data = null;
    try { data = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) {
      const e = (data && data.error) || {};
      throw new Error(e.message || ("Błąd " + res.status));
    }
    return data;
  }

  function setStatus(text) {
    statusEl.textContent = text;
  }

  function modeLabel() {
    return fitContain ? "dopasowano" : "1:1";
  }

  function streamingStatus() {
    return (viewOnly ? "Podgląd" : "Sterowanie") + " · " + hostname
      + (viaRelay ? " · via relay" : "")
      + " · klatka " + seq
      + (frameW ? (" · " + frameW + "×" + frameH) : "")
      + " · " + modeLabel()
      + " · " + Math.round(displayScale * 100) + "%";
  }

  async function endSession() {
    if (stopped) return;
    stopped = true;
    wsGen++;
    try { if (ws) ws.close(); } catch (_) { /* ignore */ }
    ws = null;
    try { await api("POST", "/remote/" + sessionId + "/stop", {}); }
    catch (e) { setStatus(e.message); }
    setStatus("Sesja zakończona.");
    setTimeout(() => window.close(), 400);
  }

  /** Fit/1:1: only change scaler box + canvas transform. Never canvas.width / network. */
  function layoutCanvas() {
    try {
      if (!frameW || !frameH || !canvas.classList.contains("visible")) return;
      let scale = 1;
      if (fitContain) {
        const sw = stage.clientWidth;
        const sh = stage.clientHeight;
        if (sw < 2 || sh < 2) return;
        scale = Math.min(sw / frameW, sh / frameH);
        if (!isFinite(scale) || scale <= 0) scale = 1;
      }
      displayScale = scale;
      const dw = Math.max(1, Math.round(frameW * scale));
      const dh = Math.max(1, Math.round(frameH * scale));
      scaler.style.width = dw + "px";
      scaler.style.height = dh + "px";
      // Keep bitmap CSS box at native size; GPU-scale into the scaler clip.
      canvas.style.width = frameW + "px";
      canvas.style.height = frameH + "px";
      canvas.style.transform = scale === 1 ? "none" : ("scale(" + scale + ")");
    } catch (_) { /* never break the stream */ }
  }

  function flushInput() {
    if (sending || !queue.length || viewOnly || stopped) return;
    const batch = [];
    let lastMove = null;
    while (queue.length && batch.length < 64) {
      const e = queue.shift();
      if (e.type === "mouse_move") lastMove = e;
      else {
        if (lastMove) { batch.push(lastMove); lastMove = null; }
        batch.push(e);
      }
    }
    if (lastMove) batch.push(lastMove);

    if (ws && ws.readyState === 1) {
      try {
        ws.send(JSON.stringify({ type: "input", events: batch }));
        return;
      } catch (_) { /* fall through to HTTP */ }
    }

    sending = true;
    api("POST", "/remote/" + sessionId + "/input", { events: batch })
      .catch((e) => {
        const now = Date.now();
        if (now - inputErrAt > 2000) {
          inputErrAt = now;
          setStatus("Wejście: " + (e.message || "błąd"));
        }
      })
      .finally(() => { sending = false; });
  }
  setInterval(flushInput, 33);

  /** Map pointer to 0..1 using the visible (transformed) canvas box. */
  const rel = (ev) => {
    const r = canvas.getBoundingClientRect();
    if (!r.width || !r.height) return { x: 0, y: 0 };
    return {
      x: Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)),
      y: Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height)),
    };
  };

  function pushEv(ev) {
    queue.push(ev);
    if (queue.length > 160) {
      const kept = [];
      let lastMove = null;
      for (const e of queue) {
        if (e.type === "mouse_move") lastMove = e;
        else kept.push(e);
      }
      if (lastMove) kept.push(lastMove);
      queue = kept;
    }
  }

  if (!viewOnly) {
    const onPointer = (type) => (ev) => {
      if (ev.button === 1) return;
      ev.preventDefault();
      stage.focus({ preventScroll: true });
      try { stage.setPointerCapture(ev.pointerId); } catch (_) { /* ignore */ }
      const p = rel(ev);
      pushEv({ type, x: p.x, y: p.y, button: ev.button });
    };
    stage.addEventListener("pointermove", (ev) => {
      const p = rel(ev);
      pushEv({ type: "mouse_move", x: p.x, y: p.y });
    });
    stage.addEventListener("pointerdown", onPointer("mouse_down"));
    stage.addEventListener("pointerup", onPointer("mouse_up"));
    stage.addEventListener("pointercancel", onPointer("mouse_up"));
    stage.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      pushEv({ type: "mouse_wheel", x: 0, y: 0, delta_y: -ev.deltaY });
    }, { passive: false });
    stage.addEventListener("contextmenu", (ev) => ev.preventDefault());
    stage.addEventListener("keydown", (ev) => {
      ev.preventDefault();
      pushEv({ type: "key_down", key: ev.key, code: ev.code, x: 0, y: 0 });
    });
    stage.addEventListener("keyup", (ev) => {
      ev.preventDefault();
      pushEv({ type: "key_up", key: ev.key, code: ev.code, x: 0, y: 0 });
    });
  }

  document.getElementById("rd-end").onclick = (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    endSession();
  };

  let blockInputOn = qs.get("block_input") === "1";
  const blockBtn = document.getElementById("rd-block");
  const uploadLabel = document.getElementById("rd-upload-label");
  const uploadInput = document.getElementById("rd-upload");
  const pullBtn = document.getElementById("rd-pull");
  if (!viewOnly) {
    if (blockBtn) {
      blockBtn.hidden = false;
      blockBtn.textContent = blockInputOn ? "Odblokuj input" : "Blokuj input";
      blockBtn.onclick = async (ev) => {
        ev.preventDefault();
        try {
          const next = !blockInputOn;
          await api("POST", "/remote/" + encodeURIComponent(sessionId) + "/block-input", { block: next, totp_code: "" });
          blockInputOn = next;
          blockBtn.textContent = blockInputOn ? "Odblokuj input" : "Blokuj input";
          setStatus(blockInputOn ? "Input użytkownika zablokowany" : "Input użytkownika odblokowany");
        } catch (e) {
          setStatus("Blokada: " + (e.message || e));
        }
      };
    }
    if (uploadLabel && uploadInput) {
      uploadLabel.hidden = false;
      uploadInput.onchange = async () => {
        const file = uploadInput.files && uploadInput.files[0];
        if (!file) return;
        try {
          const fd = new FormData();
          fd.append("file", file);
          const opts = { method: "POST", credentials: "same-origin", body: fd, headers: { Accept: "application/json" } };
          if (csrf) opts.headers["X-CSRF-Token"] = csrf;
          const resp = await fetch("/api/v1/remote/" + encodeURIComponent(sessionId) + "/files", opts);
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            const e = (data && data.error) || {};
            throw new Error(e.message || data.message || ("HTTP " + resp.status));
          }
          setStatus("Wysłano plik: " + (data.filename || file.name));
        } catch (e) {
          setStatus("Upload: " + (e.message || e));
        }
        uploadInput.value = "";
      };
    }
    if (pullBtn) {
      pullBtn.hidden = false;
      pullBtn.onclick = async (ev) => {
        ev.preventDefault();
        const path = window.prompt("Ścieżka pliku na hoście (np. C:\\\\Users\\\\Public\\\\file.txt)");
        if (!path) return;
        try {
          const data = await api("POST", "/remote/" + encodeURIComponent(sessionId) + "/files/request", {
            path: path, totp_code: "",
          });
          setStatus("Pobieranie zlecone: " + (data.filename || path) + " · transfer " + (data.transfer_id || ""));
        } catch (e) {
          setStatus("Pobierz: " + (e.message || e));
        }
      };
    }
    const monBtn = document.getElementById("rd-monitor");
    if (monBtn) {
      monBtn.hidden = false;
      monBtn.onclick = async (ev) => {
        ev.preventDefault();
        const raw = window.prompt("Indeks monitora (0 = cały pulpit wirtualny)", "0");
        if (raw == null) return;
        const idx = parseInt(raw, 10);
        if (Number.isNaN(idx) || idx < 0) return;
        try {
          await api("POST", "/remote/" + encodeURIComponent(sessionId) + "/monitor", { monitor_index: idx, totp_code: "" });
          setStatus("Monitor " + idx);
        } catch (e) { setStatus("Monitor: " + (e.message || e)); }
      };
    }
    const maskBtn = document.getElementById("rd-mask");
    if (maskBtn) {
      maskBtn.hidden = false;
      let masked = false;
      maskBtn.onclick = async (ev) => {
        ev.preventDefault();
        try {
          if (masked) {
            await api("POST", "/remote/" + encodeURIComponent(sessionId) + "/screen-mask", { clear: true, totp_code: "" });
            masked = false;
            maskBtn.textContent = "Maska";
            setStatus("Maska wyłączona");
          } else {
            await api("POST", "/remote/" + encodeURIComponent(sessionId) + "/screen-mask", {
              clear: false, x: 0.35, y: 0.35, w: 0.3, h: 0.3, totp_code: "",
            });
            masked = true;
            maskBtn.textContent = "Zdejmij maskę";
            setStatus("Maska prywatności (środek ekranu)");
          }
        } catch (e) { setStatus("Maska: " + (e.message || e)); }
      };
    }
  }

  fitBtn.textContent = "1:1";
  fitBtn.onclick = (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    fitContain = !fitContain;
    document.body.classList.toggle("rd-fit-1to1", !fitContain);
    fitBtn.textContent = fitContain ? "1:1" : "Dopasuj";
    fitBtn.blur();
    // Layout only — stream continues uninterrupted.
    requestAnimationFrame(() => {
      layoutCanvas();
      if (seq > 0) setStatus(streamingStatus());
      stage.focus({ preventScroll: true });
    });
  };
  window.addEventListener("resize", () => requestAnimationFrame(layoutCanvas));

  function enqueuePaint(blob, hdrW, hdrH) {
    pendingPaint = { blob, hdrW, hdrH };
    pumpPaint();
  }

  async function pumpPaint() {
    if (paintBusy) return;
    paintBusy = true;
    while (pendingPaint && !stopped) {
      const job = pendingPaint;
      pendingPaint = null;
      try {
        const bitmap = await createImageBitmap(job.blob);
        try {
          const w = bitmap.width || job.hdrW || 0;
          const h = bitmap.height || job.hdrH || 0;
          if (w < 2 || h < 2) continue;
          // Skip 1×1 keepalive placeholders.
          if (w <= 2 && h <= 2) continue;
          const sizeChanged = canvas.width !== w || canvas.height !== h;
          if (sizeChanged) {
            canvas.width = w;
            canvas.height = h;
            frameW = w;
            frameH = h;
          } else {
            frameW = w;
            frameH = h;
          }
          ctx.drawImage(bitmap, 0, 0);
          canvas.classList.add("visible");
          placeholder.classList.add("hidden");
          if (sizeChanged) layoutCanvas();
          else if (!scaler.style.width) layoutCanvas();
          streamOkAt = Date.now();
          setStatus(streamingStatus());
        } finally {
          bitmap.close();
        }
      } catch (_) { /* keep polling */ }
    }
    paintBusy = false;
  }

  async function checkSessionEnded() {
    const now = Date.now();
    if (now - lastStatusAt < 1500) return false;
    lastStatusAt = now;
    const st = await api("GET", "/remote/" + sessionId).catch(() => null);
    if (!st) return false;
    if (st.via_relay) viaRelay = true;
    if (st.status === "failed" || st.status === "ended") {
      setStatus("Sesja: " + st.status + (st.error ? " — " + st.error : ""));
      stopped = true;
      return true;
    }
    if (Date.now() - streamOkAt > 4000 && seq > 0) {
      setStatus("Wznowienie strumienia… (klatka " + seq + ")");
    } else if (seq === 0) {
      setStatus(st.agent_connected
        ? (st.stream_phase === "switching"
          ? "Przełączanie pulpitu / logowanie…"
          : "Agent połączony — przechwytywanie…")
        : "Oczekiwanie na agenta…");
    }
    return false;
  }

  /** Primary stable path: HTTP long-poll. Independent of fit toggle / WS. */
  async function pollFrames() {
    while (!stopped) {
      try {
        const url = "/api/v1/remote/" + sessionId + "/frame?since=" + seq + "&wait_ms=2000";
        const resp = await fetch(url, { credentials: "same-origin", headers: { Accept: "image/jpeg" } });
        if (resp.status === 410) {
          setStatus("Sesja zakończona.");
          stopped = true;
          break;
        }
        if (resp.status === 200) {
          const blob = await resp.blob();
          if (blob.size >= 100) {
            const next = resp.headers.get("X-Frame-Seq");
            if (next) seq = Number(next);
            const hdrW = Number(resp.headers.get("X-Frame-Width") || 0);
            const hdrH = Number(resp.headers.get("X-Frame-Height") || 0);
            enqueuePaint(blob, hdrW, hdrH);
          }
          continue;
        }
        // 204 / other — session may still be alive (helper respawn).
        if (await checkSessionEnded()) break;
      } catch (e) {
        if (stopped) break;
        setStatus("Błąd sieci: " + e.message + " — ponawiam…");
        await new Promise((r) => setTimeout(r, 500));
      }
    }
  }

  /** Lightweight WS for input only — frames never go over WS (proxy-safe). */
  function connectInputWs() {
    if (stopped || viewOnly) return;
    const gen = ++wsGen;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    let socket;
    try {
      socket = new WebSocket(proto + "//" + location.host + "/api/v1/remote/" + sessionId + "/ws");
    } catch (_) {
      return;
    }
    socket.binaryType = "arraybuffer";
    socket.onopen = () => {
      if (gen !== wsGen) { try { socket.close(); } catch (_) {} return; }
      ws = socket;
      const hb = setInterval(() => {
        if (gen !== wsGen || stopped || socket.readyState !== 1) { clearInterval(hb); return; }
        try { socket.send(JSON.stringify({ type: "ping" })); } catch (_) { /* ignore */ }
      }, 20000);
    };
    socket.onmessage = (ev) => {
      if (typeof ev.data !== "string") return; // ignore binary frames — HTTP owns video
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === "ended" && msg.status === "ended") {
        // Only honor explicit end; ignore channel-close noise.
      }
    };
    socket.onclose = () => {
      if (stopped || gen !== wsGen) return;
      if (ws === socket) ws = null;
      setTimeout(() => { if (!stopped && gen === wsGen) connectInputWs(); }, 1000);
    };
  }

  (async () => {
    try {
      const me = await api("GET", "/me");
      csrf = me.csrf || "";
    } catch (_) {
      setStatus("Brak sesji panelu — zaloguj się ponownie.");
      return;
    }
    setStatus("Oczekiwanie na agenta…");
    stage.focus({ preventScroll: true });
    connectInputWs();
    pollFrames();
  })();
})();

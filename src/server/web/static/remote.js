/* Ar-Net remote desktop — HTML5 soft-KVM (WS push + HTTP fallback). */
"use strict";
(() => {
  const qs = new URLSearchParams(location.search);
  const sessionId = qs.get("id") || "";
  const hostname = qs.get("host") || "host";
  const viewOnly = qs.get("view_only") === "1";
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
  // Default: fit-to-window (dopasowany). Button label shows the *other* mode.
  let fitContain = true;
  let frameW = 0;
  let frameH = 0;
  let inputErrAt = 0;
  let useWs = false;
  let ws = null;
  let pendingMeta = null;
  let lastPhase = "";
  let wsGeneration = 0;
  let httpPolling = false;
  let paintBusy = false;
  let pendingPaint = null; // latest-wins job

  const stage = document.getElementById("rd-stage");
  const canvas = document.getElementById("rd-frame");
  const ctx = canvas.getContext("2d", { alpha: false });
  const placeholder = document.getElementById("rd-placeholder");
  const statusEl = document.getElementById("rd-status");
  const fitBtn = document.getElementById("rd-fit");

  async function api(method, path, body) {
    const opts = { method, credentials: "same-origin", headers: { "Accept": "application/json" } };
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

  function phaseLabel(st) {
    const phase = (st && st.stream_phase) || lastPhase || "";
    lastPhase = phase;
    const desk = (st && st.desktop) ? (" · " + st.desktop) : "";
    const age = (st && st.last_frame_age_ms >= 0) ? (" · " + st.last_frame_age_ms + " ms") : "";
    switch (phase) {
      case "streaming":
        return (viewOnly ? "Podgląd" : "Sterowanie") + " · " + hostname
          + " · klatka " + seq + (frameW ? (" · " + frameW + "×" + frameH) : "")
          + (fitContain ? " · dopasowano" : " · 1:1")
          + (useWs ? " · ws" : " · http") + desk;
      case "switching":
        return "Przełączanie pulpitu / logowanie…" + desk + " (klatka " + seq + ")";
      case "stalled":
        return "Wznowienie strumienia…" + desk + age;
      case "connecting":
      default:
        return st && st.agent_connected
          ? "Agent połączony — przechwytywanie pulpitu…"
          : "Status: " + ((st && st.status) || "pending") + " — czekam na agenta…";
    }
  }

  async function endSession() {
    if (stopped) return;
    stopped = true;
    wsGeneration++;
    try { if (ws) ws.close(); } catch (_) { /* ignore */ }
    ws = null;
    useWs = false;
    try { await api("POST", "/remote/" + sessionId + "/stop", {}); }
    catch (e) { statusEl.textContent = e.message; }
    statusEl.textContent = "Sesja zakończona.";
    setTimeout(() => window.close(), 400);
  }

  function layoutCanvas() {
    try {
      if (!frameW || !frameH || !canvas.classList.contains("visible")) return;
      if (!fitContain) {
        canvas.style.width = frameW + "px";
        canvas.style.height = frameH + "px";
        return;
      }
      const sw = stage.clientWidth;
      const sh = stage.clientHeight;
      if (sw < 2 || sh < 2) return;
      const scale = Math.min(sw / frameW, sh / frameH);
      canvas.style.width = Math.max(1, Math.floor(frameW * scale)) + "px";
      canvas.style.height = Math.max(1, Math.floor(frameH * scale)) + "px";
    } catch (_) { /* layout must never break the stream */ }
  }

  const flushInputHttp = async () => {
    if (sending || !queue.length || viewOnly || stopped || useWs) return;
    sending = true;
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
    try {
      await api("POST", "/remote/" + sessionId + "/input", { events: batch });
    } catch (e) {
      const now = Date.now();
      if (now - inputErrAt > 2000) {
        inputErrAt = now;
        statusEl.textContent = "Wejście zablokowane: " + (e.message || "błąd");
      }
    }
    sending = false;
  };

  const flushInputWs = () => {
    if (!useWs || !ws || ws.readyState !== 1 || !queue.length || viewOnly || stopped) return;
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
    try {
      ws.send(JSON.stringify({ type: "input", events: batch }));
    } catch (_) { /* ignore */ }
  };

  setInterval(() => {
    if (useWs) flushInputWs();
    else if (queue.length) flushInputHttp();
  }, 50);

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
    if (queue.length > 120) {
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

  // Fit toggle is CSS-only — must never touch the socket / session.
  fitBtn.textContent = "1:1";
  fitBtn.setAttribute("aria-pressed", fitContain ? "true" : "false");
  fitBtn.onclick = (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    fitContain = !fitContain;
    document.body.classList.toggle("rd-fit-1to1", !fitContain);
    fitBtn.textContent = fitContain ? "1:1" : "Dopasuj";
    fitBtn.setAttribute("aria-pressed", fitContain ? "true" : "false");
    fitBtn.blur();
    requestAnimationFrame(() => {
      layoutCanvas();
      stage.focus({ preventScroll: true });
    });
  };
  window.addEventListener("resize", () => requestAnimationFrame(layoutCanvas));

  async function paintBitmap(bitmap, hdrW, hdrH, rect) {
    try {
      if (rect) {
        if (canvas.width < 2) {
          canvas.width = hdrW || bitmap.width;
          canvas.height = hdrH || bitmap.height;
          frameW = canvas.width;
          frameH = canvas.height;
        }
        ctx.drawImage(bitmap, rect.x || 0, rect.y || 0);
      } else {
        frameW = bitmap.width || hdrW || 0;
        frameH = bitmap.height || hdrH || 0;
        if (frameW < 2 || frameH < 2) return false;
        if (canvas.width !== frameW || canvas.height !== frameH) {
          canvas.width = frameW;
          canvas.height = frameH;
        }
        ctx.drawImage(bitmap, 0, 0);
      }
      canvas.classList.add("visible");
      placeholder.classList.add("hidden");
      layoutCanvas();
      statusEl.textContent = (viewOnly ? "Podgląd" : "Sterowanie") + " · " + hostname
        + " · klatka " + seq + " · " + frameW + "×" + frameH
        + (fitContain ? " · dopasowano" : " · 1:1")
        + (useWs ? " · ws" : " · http");
      return true;
    } finally {
      try { bitmap.close(); } catch (_) { /* ignore */ }
    }
  }

  async function paintFrameBlob(blob, hdrW, hdrH, rect) {
    let bitmap;
    try {
      bitmap = await createImageBitmap(blob);
    } catch (_) {
      return false;
    }
    return paintBitmap(bitmap, hdrW, hdrH, rect);
  }

  function enqueuePaint(job) {
    pendingPaint = job; // drop intermediate frames — keep WS reader unblocked
    pumpPaint();
  }

  async function pumpPaint() {
    if (paintBusy) return;
    paintBusy = true;
    while (pendingPaint && !stopped) {
      const job = pendingPaint;
      pendingPaint = null;
      try {
        await paintFrameBlob(job.blob, job.hdrW, job.hdrH, job.rect);
        if (document.activeElement !== stage && document.activeElement !== fitBtn
            && document.activeElement !== document.getElementById("rd-end")) {
          stage.focus({ preventScroll: true });
        }
      } catch (_) { /* never kill stream on paint errors */ }
    }
    paintBusy = false;
  }

  async function pollHttp() {
    if (httpPolling || stopped) return;
    httpPolling = true;
    while (!stopped && !useWs) {
      try {
        const url = "/api/v1/remote/" + sessionId + "/frame?since=" + seq + "&wait_ms=2500";
        const resp = await fetch(url, { credentials: "same-origin", headers: { Accept: "image/jpeg" } });
        if (resp.status === 410) {
          statusEl.textContent = "Sesja zakończona.";
          stopped = true;
          break;
        }
        if (resp.status === 200) {
          const blob = await resp.blob();
          if (blob.size < 100) continue;
          const next = resp.headers.get("X-Frame-Seq");
          if (next) seq = Number(next);
          const hdrW = Number(resp.headers.get("X-Frame-Width") || 0);
          const hdrH = Number(resp.headers.get("X-Frame-Height") || 0);
          enqueuePaint({ blob, hdrW, hdrH, rect: null });
        } else {
          const st = await api("GET", "/remote/" + sessionId).catch(() => null);
          if (st) {
            if (st.status === "failed" || st.status === "ended") {
              statusEl.textContent = "Sesja: " + st.status + (st.error ? " — " + st.error : "");
              stopped = true;
              break;
            }
            statusEl.textContent = phaseLabel(st);
          }
        }
      } catch (e) {
        statusEl.textContent = "Błąd strumienia: " + e.message;
        await new Promise((r) => setTimeout(r, 800));
      }
    }
    httpPolling = false;
  }

  function connectWs() {
    if (stopped) return;
    const gen = ++wsGeneration;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = proto + "//" + location.host + "/api/v1/remote/" + sessionId + "/ws";
    let socket;
    try {
      socket = new WebSocket(url);
    } catch (_) {
      useWs = false;
      pollHttp();
      return;
    }
    socket.binaryType = "arraybuffer";
    let opened = false;
    const failTimer = setTimeout(() => {
      if (!opened && gen === wsGeneration) {
        try { socket.close(); } catch (_) { /* ignore */ }
        useWs = false;
        statusEl.textContent = "WS niedostępne — fallback HTTP…";
        pollHttp();
      }
    }, 4000);

    socket.onopen = () => {
      if (gen !== wsGeneration) { try { socket.close(); } catch (_) {} return; }
      opened = true;
      clearTimeout(failTimer);
      useWs = true;
      ws = socket;
      statusEl.textContent = "Konsola WS połączona — czekam na klatki…";
      const hb = setInterval(() => {
        if (gen !== wsGeneration || stopped || socket.readyState !== 1) {
          clearInterval(hb);
          return;
        }
        try { socket.send(JSON.stringify({ type: "ping" })); } catch (_) { /* ignore */ }
      }, 20000);
    };

    // CRITICAL: keep this handler synchronous — never await here.
    // Blocking the WS reader (old await paint) filled the TCP window; server closed the socket
    // when the operator toggled 1:1 ↔ dopasuj (layout + paint storm).
    socket.onmessage = (ev) => {
      if (gen !== wsGeneration || stopped) return;
      if (typeof ev.data === "string") {
        let msg;
        try { msg = JSON.parse(ev.data); } catch (_) { return; }
        if (msg.type === "ended") {
          statusEl.textContent = "Sesja zakończona.";
          stopped = true;
          return;
        }
        if (msg.type === "status" || msg.type === "hello") {
          if (msg.frame_seq) seq = Math.max(seq, Number(msg.frame_seq) || 0);
          if (msg.seq) seq = Math.max(seq, Number(msg.seq) || 0);
          statusEl.textContent = phaseLabel(msg);
          return;
        }
        if (msg.type === "frame_meta") {
          pendingMeta = msg;
          if (msg.seq) seq = Number(msg.seq);
          return;
        }
        return;
      }
      const src = ev.data instanceof ArrayBuffer ? ev.data : null;
      if (!src) return;
      // Copy buffer immediately so the WS stack can reuse its memory.
      const copy = src.slice(0);
      const buf = new Uint8Array(copy);
      if (buf.length < 2) return;
      const kind = buf[0];
      let jpeg;
      let rect = null;
      let hdrW = 0;
      let hdrH = 0;
      const dv = new DataView(copy);
      if (kind === 1 && buf.length > 9) {
        hdrW = dv.getUint32(1, true);
        hdrH = dv.getUint32(5, true);
        jpeg = buf.subarray(9);
      } else if (kind === 2 && buf.length > 17) {
        rect = {
          x: dv.getUint32(1, true),
          y: dv.getUint32(5, true),
          w: dv.getUint32(9, true),
          h: dv.getUint32(13, true),
        };
        jpeg = buf.subarray(17);
        if (pendingMeta) {
          hdrW = pendingMeta.width || 0;
          hdrH = pendingMeta.height || 0;
        }
      } else {
        jpeg = buf;
      }
      if (jpeg.length < 100) return;
      enqueuePaint({
        blob: new Blob([jpeg], { type: "image/jpeg" }),
        hdrW, hdrH, rect,
      });
    };

    socket.onclose = () => {
      clearTimeout(failTimer);
      if (stopped || gen !== wsGeneration) return;
      useWs = false;
      if (ws === socket) ws = null;
      statusEl.textContent = "WS rozłączone — ponawiam…";
      // Prefer WS reconnect; HTTP only as interim.
      pollHttp();
      setTimeout(() => {
        if (!stopped && gen === wsGeneration && !useWs) connectWs();
      }, 600);
    };
    socket.onerror = () => { /* onclose reconnects */ };
  }

  (async () => {
    try {
      const me = await api("GET", "/me");
      csrf = me.csrf || "";
    } catch (_) {
      statusEl.textContent = "Brak sesji panelu — zaloguj się ponownie.";
      return;
    }
    statusEl.textContent = "Oczekiwanie na agenta…";
    stage.focus({ preventScroll: true });
    connectWs();
  })();
})();

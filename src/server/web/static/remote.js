/* Ar-Net remote desktop viewer — full-tab, browser-fitted (VMware-like). */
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
  document.getElementById("rd-title").textContent = (viewOnly ? "Podgląd" : "Pulpit") + " — " + hostname;

  let csrf = "";
  let seq = 0;
  let stopped = false;
  let queue = [];
  let sending = false;
  let fitContain = true; // default: fit entire frame into the browser stage
  let frameW = 0;
  let frameH = 0;
  let inputErrAt = 0;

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

  async function endSession() {
    if (stopped) return;
    stopped = true;
    try { await api("POST", "/remote/" + sessionId + "/stop", {}); }
    catch (e) { statusEl.textContent = e.message; }
    statusEl.textContent = "Sesja zakończona.";
    setTimeout(() => window.close(), 400);
  }

  function layoutCanvas() {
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
  }

  const flushInput = async () => {
    if (sending || !queue.length || viewOnly || stopped) return;
    sending = true;
    // Coalesce moves so one HTTP POST carries a short batch (~20 Hz).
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
  // Pace input uploads — mouse-move storms were tripping the panel API rate limit.
  setInterval(() => { if (queue.length) flushInput(); }, 50);

  /** Map pointer position to 0..1 relative to the visible canvas (letterboxed stage OK). */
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
      if (ev.button === 1) return; // ignore middle
      ev.preventDefault();
      stage.focus({ preventScroll: true });
      try { stage.setPointerCapture(ev.pointerId); } catch (_) { /* ignore */ }
      const p = rel(ev);
      pushEv({ type, x: p.x, y: p.y, button: ev.button });
    };
    // Listen on stage so letterboxed margins still drive input (coords clamped to canvas).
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

  document.getElementById("rd-end").onclick = () => endSession();
  fitBtn.textContent = "1:1";
  fitBtn.onclick = () => {
    fitContain = !fitContain;
    document.body.classList.toggle("rd-fit-1to1", !fitContain);
    fitBtn.textContent = fitContain ? "1:1" : "Dopasuj";
    layoutCanvas();
  };
  window.addEventListener("resize", layoutCanvas);

  async function paintFrame(blob, hdrW, hdrH) {
    let bitmap;
    try {
      bitmap = await createImageBitmap(blob);
    } catch (_) {
      statusEl.textContent = "Klatka " + seq + " — uszkodzony JPEG";
      return false;
    }
    try {
      frameW = bitmap.width || hdrW || 0;
      frameH = bitmap.height || hdrH || 0;
      if (frameW < 2 || frameH < 2) {
        statusEl.textContent = "Klatka " + seq + " — pusty obraz";
        return false;
      }
      if (canvas.width !== frameW || canvas.height !== frameH) {
        canvas.width = frameW;
        canvas.height = frameH;
      }
      ctx.drawImage(bitmap, 0, 0);
      canvas.classList.add("visible");
      placeholder.classList.add("hidden");
      layoutCanvas();
      statusEl.textContent = (viewOnly ? "Podgląd" : "Sterowanie") + " · " + hostname
        + " · klatka " + seq + " · " + frameW + "×" + frameH
        + (fitContain ? " · dopasowano" : " · 1:1");
      return true;
    } finally {
      bitmap.close();
    }
  }

  async function poll() {
    while (!stopped) {
      try {
        const url = "/api/v1/remote/" + sessionId + "/frame?since=" + seq + "&wait_ms=2500";
        const resp = await fetch(url, { credentials: "same-origin", headers: { Accept: "image/jpeg" } });
        if (resp.status === 410) {
          statusEl.textContent = "Sesja zakończona.";
          break;
        }
        if (resp.status === 200) {
          const blob = await resp.blob();
          if (blob.size < 100) {
            statusEl.textContent = "Otrzymano pustą klatkę…";
            continue;
          }
          const next = resp.headers.get("X-Frame-Seq");
          if (next) seq = Number(next);
          const hdrW = Number(resp.headers.get("X-Frame-Width") || 0);
          const hdrH = Number(resp.headers.get("X-Frame-Height") || 0);
          await paintFrame(blob, hdrW, hdrH);
          // Focus stage once so keyboard works; avoid stealing focus every frame.
          if (document.activeElement !== stage && document.activeElement !== fitBtn
              && document.activeElement !== document.getElementById("rd-end")) {
            stage.focus({ preventScroll: true });
          }
        } else {
          const st = await api("GET", "/remote/" + sessionId).catch(() => null);
          if (st) {
            if (st.status === "failed" || st.status === "ended") {
              statusEl.textContent = "Sesja: " + st.status + (st.error ? " — " + st.error : "");
              break;
            }
            statusEl.textContent = st.agent_connected
              ? "Agent połączony — przechwytywanie pulpitu…"
              : "Status: " + (st.status || "?") + " — czekam na agenta…";
          }
        }
      } catch (e) {
        statusEl.textContent = "Błąd strumienia: " + e.message;
        await new Promise((r) => setTimeout(r, 800));
      }
    }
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
    poll();
  })();
})();

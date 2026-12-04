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
  let fitCover = true;

  const stage = document.getElementById("rd-stage");
  const img = document.getElementById("rd-frame");
  const placeholder = document.getElementById("rd-placeholder");
  const statusEl = document.getElementById("rd-status");
  stage.classList.add("fit-cover");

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

  const flushInput = async () => {
    if (sending || !queue.length || viewOnly || stopped) return;
    sending = true;
    const batch = queue.splice(0, 40);
    try { await api("POST", "/remote/" + sessionId + "/input", { events: batch }); }
    catch (_) { /* ignore */ }
    sending = false;
    if (queue.length) flushInput();
  };

  const rel = (ev) => {
    const r = img.getBoundingClientRect();
    if (!r.width || !r.height) return { x: 0, y: 0 };
    return {
      x: Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)),
      y: Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height)),
    };
  };

  if (!viewOnly) {
    stage.addEventListener("mousemove", (ev) => {
      const p = rel(ev); queue.push({ type: "mouse_move", x: p.x, y: p.y }); flushInput();
    });
    stage.addEventListener("mousedown", (ev) => {
      ev.preventDefault(); const p = rel(ev);
      queue.push({ type: "mouse_down", x: p.x, y: p.y, button: ev.button }); flushInput();
    });
    stage.addEventListener("mouseup", (ev) => {
      ev.preventDefault(); const p = rel(ev);
      queue.push({ type: "mouse_up", x: p.x, y: p.y, button: ev.button }); flushInput();
    });
    stage.addEventListener("wheel", (ev) => {
      queue.push({ type: "mouse_wheel", x: 0, y: 0, delta_y: -ev.deltaY }); flushInput();
    }, { passive: true });
    stage.addEventListener("contextmenu", (ev) => ev.preventDefault());
    stage.addEventListener("keydown", (ev) => {
      ev.preventDefault();
      queue.push({ type: "key_down", key: ev.key, code: ev.code, x: 0, y: 0 }); flushInput();
    });
    stage.addEventListener("keyup", (ev) => {
      ev.preventDefault();
      queue.push({ type: "key_up", key: ev.key, code: ev.code, x: 0, y: 0 }); flushInput();
    });
  }

  document.getElementById("rd-end").onclick = () => endSession();
  document.getElementById("rd-fit").onclick = () => {
    fitCover = !fitCover;
    stage.classList.toggle("fit-cover", fitCover);
    document.getElementById("rd-fit").textContent = fitCover ? "1:1" : "Dopasuj";
  };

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
          if (blob.size < 100 || blob.type && !blob.type.includes("jpeg") && !blob.type.includes("octet-stream")) {
            statusEl.textContent = "Otrzymano pustą/uszkodzoną klatkę…";
            continue;
          }
          const next = resp.headers.get("X-Frame-Seq");
          if (next) seq = Number(next);
          const old = img.src;
          const url = URL.createObjectURL(blob);
          await new Promise((resolve) => {
            img.onload = () => resolve(true);
            img.onerror = () => resolve(false);
            img.src = url;
          });
          if (old && old.startsWith("blob:")) URL.revokeObjectURL(old);
          if (img.naturalWidth > 0) {
            img.classList.add("visible");
            placeholder.classList.add("hidden");
            statusEl.textContent = (viewOnly ? "Podgląd" : "Sterowanie") + " · " + hostname + " · klatka " + seq
              + " · " + img.naturalWidth + "×" + img.naturalHeight;
          } else {
            statusEl.textContent = "Klatka " + seq + " — obraz nieczytelny (czarny/uszkodzony)";
          }
          stage.focus();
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
    stage.focus();
    poll();
  })();
})();

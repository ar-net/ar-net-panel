/* Ar-Net Control Panel SPA — vanilla JS, bez zależności i bez inline (CSP). */
"use strict";
(() => {
  const app = document.getElementById("app");
  const state = { me: null, csrf: "", route: "", demo: false };

  // ---------- DOM helpers (textContent only — no HTML injection) ----------
  function h(tag, attrs, ...kids) {
    const el = document.createElementNS(tag.startsWith("svg:") ? "http://www.w3.org/2000/svg" : "http://www.w3.org/1999/xhtml", tag.replace(/^svg:/, ""));
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else if (k === "class") el.setAttribute("class", v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const mount = (...nodes) => { app.replaceChildren(...nodes); };
  const fmtDate = (s) => s ? new Date(s).toLocaleString("pl-PL", { timeZone: "Europe/Warsaw" }) : "—";
  const ago = (s) => {
    if (!s) return "—";
    const m = Math.round((Date.now() - new Date(s).getTime()) / 60000);
    if (m < 1) return "przed chwilą"; if (m < 60) return m + " min temu";
    const hh = Math.round(m / 60); if (hh < 48) return hh + " h temu";
    return Math.round(hh / 24) + " dni temu";
  };

  // ---------- API ----------
  class ApiError extends Error { constructor(status, code, msg) { super(msg); this.status = status; this.code = code; } }
  async function api(method, path, body) {
    const opts = { method, credentials: "same-origin", headers: { "Accept": "application/json" } };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    if (method !== "GET" && state.csrf) opts.headers["X-CSRF-Token"] = state.csrf;
    const res = await fetch("/api/v1" + path, opts);
    let data = null;
    try { data = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) {
      const e = (data && data.error) || {};
      if (res.status === 401 && path !== "/auth/login" && !path.startsWith("/auth/mfa")) { state.me = null; showLogin(e.message); }
      throw new ApiError(res.status, e.code || "error", e.message || ("Błąd " + res.status));
    }
    return data;
  }

  // ---------- modal (TOTP re-auth etc.) ----------
  const modal = document.getElementById("modal");
  function ask(title, fields, okLabel) {
    return new Promise((resolve) => {
      document.getElementById("modal-title").textContent = title;
      const body = document.getElementById("modal-body");
      const inputs = {};
      body.replaceChildren(...fields.filter((f) => f && !f.skip).map((f) => {
        if (f.text) return h("p", { class: "muted" }, f.text);
        const inp = f.options
          ? h("select", { id: "m-" + f.name }, f.options.map(([v, l]) => h("option", { value: v, selected: f.value != null && String(f.value) === String(v) ? true : null }, l)))
          : h("input", { id: "m-" + f.name, type: f.type || "text", autocomplete: f.autocomplete || "off", inputmode: f.inputmode, maxlength: f.maxlength, placeholder: f.placeholder || "", value: f.value != null ? String(f.value) : "" });
        inputs[f.name] = inp;
        return h("div", {}, h("label", { for: "m-" + f.name }, f.label), inp);
      }));
      document.getElementById("modal-err").textContent = "";
      document.getElementById("modal-ok").textContent = okLabel || "Potwierdź";
      const form = document.getElementById("modal-form");
      const cancel = document.getElementById("modal-cancel");
      const done = (val) => { form.onsubmit = null; cancel.onclick = null; modal.close(); resolve(val); };
      form.onsubmit = (ev) => { ev.preventDefault(); const out = {}; for (const [k, v] of Object.entries(inputs)) out[k] = v.value.trim(); done(out); };
      cancel.onclick = () => done(null);
      modal.addEventListener("cancel", () => resolve(null), { once: true });
      modal.showModal();
      const first = Object.values(inputs)[0]; if (first) first.focus();
    });
  }
  // TOTP only at login — step-up prompts removed; keep a skippable marker so call sites stay stable.
  const totpField = { skip: true };
  function info(title, ...nodes) {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").replaceChildren(...nodes.filter((n) => n !== null && n !== undefined && n !== false));
    document.getElementById("modal-err").textContent = "";
    document.getElementById("modal-ok").textContent = "Zamknij";
    document.getElementById("modal-cancel").classList.add("hidden");
    const form = document.getElementById("modal-form");
    form.onsubmit = (ev) => { ev.preventDefault(); modal.close(); document.getElementById("modal-cancel").classList.remove("hidden"); };
    modal.showModal();
  }

  // ---------- auth flow ----------
  function brand() { return h("div", { class: "brand" }, h("img", { src: "/favicon.svg", alt: "" }), "Ar-Net", h("small", {}, "Control Panel")); }

  function showLogin(msg) {
    const err = h("p", { class: "err", role: "alert" }, msg || "");
    const email = h("input", { id: "email", type: "email", autocomplete: "username", required: true });
    const pass = h("input", { id: "password", type: "password", autocomplete: "current-password", required: true });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Zaloguj");
    const form = h("form", { class: "auth-card", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = ""; btn.disabled = true;
      try {
        const r = await api("POST", "/auth/login", { email: email.value, password: pass.value });
        state.csrf = r.csrf;
        r.mfa_enrolled ? showMFAVerify() : showMFASetup();
      } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
    } },
      brand(), h("h1", {}, "Logowanie"), h("p", { class: "muted" }, "Dostęp wyłącznie z adresów na liście dozwolonych. Wymagane hasło i kod TOTP."),
      h("label", { for: "email" }, "E-mail"), email, h("label", { for: "password" }, "Hasło"), pass, err, btn,
      h("p", { class: "muted mono" }, " · Ar-Net"));
    mount(h("main", { class: "auth" }, form));
    email.focus();
  }

  function showMFAVerify() {
    const err = h("p", { class: "err", role: "alert" });
    const code = h("input", { id: "code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, placeholder: "123456" });
    const rec = h("input", { id: "rec", autocomplete: "off", placeholder: "xxxx-xxxx-xxxx" });
    const recWrap = h("div", { class: "hidden" }, h("label", { for: "rec" }, "Kod zapasowy"), rec);
    const toggle = h("a", { href: "#", onclick: (e) => { e.preventDefault(); recWrap.classList.toggle("hidden"); } }, "Nie masz dostępu do aplikacji? Użyj kodu zapasowego");
    const btn = h("button", { class: "btn primary", type: "submit" }, "Potwierdź");
    const form = h("form", { class: "auth-card", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = ""; btn.disabled = true;
      try {
        const body = rec.value.trim() && !recWrap.classList.contains("hidden") ? { recovery_code: rec.value.trim() } : { code: code.value.trim() };
        const r = await api("POST", "/auth/mfa/verify", body);
        state.csrf = r.csrf; await afterLogin();
      } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
    } }, brand(), h("h1", {}, "Weryfikacja dwuetapowa"), h("p", { class: "muted" }, "Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej."),
      h("label", { for: "code" }, "Kod TOTP"), code, recWrap, err, btn, h("p", {}, toggle));
    mount(h("main", { class: "auth" }, form)); code.focus();
  }

  async function showMFASetup() {
    let setup;
    try { setup = await api("POST", "/auth/mfa/setup"); } catch (e) { showLogin(e.message); return; }
    const err = h("p", { class: "err", role: "alert" });
    const code = h("input", { id: "code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, placeholder: "123456" });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Włącz TOTP");
    const form = h("form", { class: "auth-card", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = ""; btn.disabled = true;
      try {
        const r = await api("POST", "/auth/mfa/verify", { code: code.value.trim() });
        state.csrf = r.csrf; showRecoveryCodes(r.recovery_codes || []);
      } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
    } }, brand(), h("h1", {}, "Skonfiguruj TOTP"),
      h("p", { class: "muted" }, "Konto wymaga uwierzytelniania dwuskładnikowego. Zeskanuj kod w aplikacji (np. Aegis, FreeOTP, Microsoft/Google Authenticator) i wpisz wygenerowany kod."),
      h("img", { class: "qr", src: setup.qr_url + "?t=" + Date.now(), alt: "Kod QR konfiguracji TOTP" }),
      h("label", {}, "Lub wpisz sekret ręcznie"), h("div", { class: "secret mono" }, setup.secret),
      h("label", { for: "code" }, "Kod z aplikacji"), code, err, btn);
    mount(h("main", { class: "auth" }, form)); code.focus();
  }

  function showRecoveryCodes(codes) {
    const card = h("div", { class: "auth-card" }, brand(), h("h1", {}, "Kody zapasowe"),
      h("p", { class: "muted" }, "Zapisz je w bezpiecznym miejscu (sejf haseł / wydruk w sejfie). Każdy działa jeden raz. Nie zostaną pokazane ponownie."),
      h("div", { class: "codes mono" }, codes.map((c) => h("span", {}, c))),
      h("button", { class: "btn primary", type: "button", onclick: () => afterLogin() }, "Zapisałem kody — dalej"));
    mount(h("main", { class: "auth" }, card));
  }

  function showPasswordChange(forced) {
    const err = h("p", { class: "err", role: "alert" });
    const cur = h("input", { id: "cur", type: "password", autocomplete: "current-password" });
    const n1 = h("input", { id: "n1", type: "password", autocomplete: "new-password" });
    const n2 = h("input", { id: "n2", type: "password", autocomplete: "new-password" });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Ustaw hasło");
    const form = h("form", { class: "auth-card", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = "";
      if (n1.value !== n2.value) { err.textContent = "Hasła nie są identyczne."; return; }
      btn.disabled = true;
      try { await api("POST", "/auth/password", { current_password: cur.value, new_password: n1.value }); await afterLogin(); }
      catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
    } }, brand(), h("h1", {}, forced ? "Ustaw własne hasło" : "Zmiana hasła"),
      h("p", { class: "muted" }, "Min. 12 znaków i 3 z 4 grup: małe, wielkie litery, cyfry, znaki specjalne."),
      h("label", { for: "cur" }, forced ? "Hasło jednorazowe" : "Obecne hasło"), cur,
      h("label", { for: "n1" }, "Nowe hasło"), n1, h("label", { for: "n2" }, "Powtórz nowe hasło"), n2, err, btn);
    mount(h("main", { class: "auth" }, form)); cur.focus();
  }

  async function afterLogin() {
    try { state.me = await api("GET", "/me"); } catch (e) { return; }
    state.csrf = state.me.csrf; state.demo = state.me.demo;
    if (state.me.must_change_password) { showPasswordChange(true); return; }
    if (!location.hash || location.hash === "#") location.hash = "#/przeglad";
    render();
  }

  // ---------- shell ----------
  const NAV_OPS = [
    ["przeglad", "Przegląd"], ["computers", "Computers"], ["agenci", "Agenci"], ["users", "Users"], ["siec", "Sieć"],
    ["zdarzenia", "Zdarzenia"], ["kopie", "Kopie"], ["aktualizacje", "Aktualizacje"], ["przywracanie", "Przywracanie"],
  ];
  const NAV_CLIENT = [
    ["przeglad", "Przegląd"], ["computers", "Computers"], ["agenci", "Agenci"], ["users", "Users"], ["siec", "Sieć"],
    ["zdarzenia", "Zdarzenia"], ["kopie", "Kopie"], ["aktualizacje", "Aktualizacje"], ["ustawienia", "Ustawienia"],
  ];
  // First-class admin console (MSP) — not buried only under Settings tabs.
  const NAV_ADMIN = [
    ["klienci", "Klienci"], ["uzytkownicy", "Loginy panelu"], ["audyt", "Audyt"], ["bezpieczenstwo", "Bezpieczeństwo"],
  ];
  const isClient = () => state.me && state.me.role === "client";
  const isAdmin = () => state.me && state.me.role === "admin";

  function navLink(id, label, route) {
    return h("a", { href: "#/" + id, class: route === id ? "active" : "", "aria-current": route === id ? "page" : null }, label);
  }

  function shell(content) {
    const me = state.me;
    const route = state.route.split("/")[0];
    let nav;
    if (isClient()) {
      nav = h("nav", { class: "nav", "aria-label": "Nawigacja" }, NAV_CLIENT.map(([id, label]) => navLink(id, label, route)));
    } else {
      const ops = NAV_OPS.map(([id, label]) => navLink(id, label, route));
      const admin = isAdmin()
        ? [h("div", { class: "nav-sep", role: "presentation" }, "Administracja"), ...NAV_ADMIN.map(([id, label]) => navLink(id, label, route))]
        : [];
      nav = h("nav", { class: "nav", "aria-label": "Nawigacja" }, ...ops, ...admin, navLink("ustawienia", "Ustawienia", route));
    }
    const clientLabel = me.tenant_name
      ? h("div", { class: "side-foot" }, h("div", {}, me.tenant_name), me.branch_name ? h("div", { class: "muted" }, "Oddział: " + me.branch_name) : null, h("div", { class: "mono" }, "v" + me.version))
      : h("div", { class: "side-foot" }, h("div", {}, "Okno serwisowe: wybierane w planie (domyślnie 20:00–2:00)"), h("div", { class: "mono" }, "v" + me.version));
    const side = h("aside", { class: "side" }, brand(), nav, clientLabel);
    const logout = h("button", { class: "btn sm", onclick: async () => { try { await api("POST", "/auth/logout"); } catch (_) { /* ignore */ } state.me = null; location.hash = ""; showLogin("Wylogowano."); } }, "Wyloguj");
    const roleBadge = isClient() ? h("span", { class: "badge info" }, "klient") : h("span", { class: "badge cyan" }, me.role);
    const top = h("div", { class: "top" },
      h("div", {}, state.demo ? h("span", { class: "badge demo", title: "ARNET_DEMO_DATA=true — dane przykładowe" }, "TRYB DEMO") : null,
        me.tenant_name ? h("span", { class: "badge" }, me.tenant_name) : null),
      h("div", { class: "who" }, roleBadge, h("span", {}, me.display_name || me.email), logout));
    mount(h("div", { class: "shell" }, side, h("main", { class: "main", id: "main" }, top, content)));
  }

  function render() {
    if (!state.me) return;
    state.route = (location.hash || "#/przeglad").replace(/^#\/?/, "").split("?")[0] || "przeglad";
    const parts = state.route.split("/");
    const r = parts[0];
    if ((r === "agenci" || r === "computers") && parts[1]) {
      viewAgentPage(parts[1], parts[2] || "podstawowe", r === "computers" ? "computers" : "agenci");
      return;
    }
    const views = {
      przeglad: viewOverview, computers: viewComputers, agenci: viewAgents, users: viewHostUsers, siec: viewNetwork,
      zdarzenia: viewEvents, kopie: viewBackups, aktualizacje: viewUpdates, przywracanie: viewRestore,
      klienci: viewClientsAdmin, uzytkownicy: viewUsersAdmin, audyt: viewAuditAdmin, bezpieczenstwo: viewSecurityAdmin,
      ustawienia: viewSettings,
    };
    (views[r] || viewOverview)();
  }
  window.addEventListener("hashchange", render);

  // idle logout hint (server enforces 15 min idle anyway)
  let idleTimer = null;
  function resetIdle() {
    clearTimeout(idleTimer);
    if (!state.me) return;
    idleTimer = setTimeout(() => { state.me = null; showLogin("Sesja wygasła z powodu bezczynności (15 min)."); }, (state.me.idle_timeout_sec || 900) * 1000);
  }
  ["click", "keydown"].forEach((ev) => document.addEventListener(ev, resetIdle, { passive: true }));

  // ---------- views ----------
  function kpi(label, value, sub, cls, barPct, barHot) {
    const bar = barPct === undefined ? null : h("div", { class: "bar" + (barHot ? " hot" : "") }, h("i"));
    if (bar) bar.firstChild.style.width = Math.max(0, Math.min(100, barPct)) + "%";
    return h("div", { class: "card kpi " + (cls || "") }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "sub" }, sub), bar);
  }

  function trendChart(trend) {
    const W = 640, H = 180, pad = 26, n = trend.length || 1;
    const max = Math.max(1, ...trend.map((t) => t.failed_logons), ...trend.map((t) => t.alerts * 10));
    const svg = h("svg:svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Trend 7 dni: nieudane logowania i alerty" });
    for (let i = 0; i <= 4; i++) { const y = pad + (H - 2 * pad) * i / 4; svg.append(h("svg:line", { class: "gl", x1: pad, x2: W - 6, y1: y, y2: y })); }
    const bw = (W - pad - 10) / n;
    trend.forEach((t, i) => {
      const x = pad + i * bw + 6;
      const h1 = (H - 2 * pad) * t.failed_logons / max, h2 = (H - 2 * pad) * (t.alerts * 10) / max;
      svg.append(h("svg:rect", { class: "b1", x, y: H - pad - h1, width: bw / 2 - 6, height: Math.max(1, h1), rx: 3 }, h("svg:title", {}, `${t.day}: ${t.failed_logons} nieudanych logowań`)));
      svg.append(h("svg:rect", { class: "b2", x: x + bw / 2 - 4, y: H - pad - h2, width: bw / 2 - 6, height: Math.max(1, h2), rx: 3 }, h("svg:title", {}, `${t.day}: ${t.alerts} alertów`)));
      svg.append(h("svg:text", { x: x + bw / 2 - 8, y: H - 8, "text-anchor": "middle" }, t.day.slice(5)));
    });
    return svg;
  }

  function statusBadge(s, online) {
    if (s === "active" && online === false) s = "offline";
    const map = { active: ["ok", "online"], offline: ["hot", "offline"], pending: ["warn", "oczekuje"], revoked: ["", "odwołany"] };
    const [c, l] = map[s] || ["", s];
    return h("span", { class: "badge " + c }, h("span", { class: "dot " + c }), l);
  }

  function hostsTable(hosts) {
    if (!hosts.length) return h("div", { class: "empty" }, "Brak zarejestrowanych agentów. Wygeneruj token rejestracji w zakładce Agenci i zainstaluj agenta Windows (Install-ArNetAgent.ps1 / MSI).");
    return h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Klient", "Host", "System", "Agent", "Heartbeat", "Status"].map((x) => h("th", {}, x)))),
      h("tbody", {}, hosts.map((x) => h("tr", {}, h("td", {}, x.client), h("td", { class: "mono" }, x.hostname), h("td", {}, x.os || "—"),
        h("td", { class: "mono" }, x.agent_version || "—", x.outdated ? h("span", { class: "badge warn sm-gap" }, "↑") : null), h("td", {}, ago(x.last_heartbeat)), h("td", {}, statusBadge(x.status, x.online)))))));
  }

  async function viewOverview() {
    shell(h("div", { class: "boot" }, "Ładowanie przeglądu…"));
    let o;
    try { o = await api("GET", "/dashboard/overview"); } catch (e) { if (e.status !== 401) shell(errorCard(e)); return; }
    const a = o.agents;
    const slaTxt = o.backup.total ? `${o.backup.in_rpo}/${o.backup.total} jobów w RPO` : "brak jobów Nakivo";
    const net = o.network || {};
    const adminStrip = isAdmin() ? h("section", { class: "card admin-strip" },
      h("h2", {}, "Administracja"),
      h("div", { class: "row-actions" },
        h("a", { class: "btn sm", href: "#/klienci" }, "Klienci i oddziały"),
        h("a", { class: "btn sm", href: "#/uzytkownicy" }, "Użytkownicy"),
        h("a", { class: "btn sm", href: "#/audyt" }, "Audyt"),
        h("a", { class: "btn sm", href: "#/bezpieczenstwo" }, "Bezpieczeństwo (IP)"),
        h("a", { class: "btn sm", href: "#/ustawienia/system" }, "System"))) : null;
    const content = h("div", {},
      h("div", { class: "top" }, h("div", {}, h("h1", {}, "Przegląd"), h("div", { class: "muted" }, "Stan na " + fmtDate(o.generated_at) + (o.demo ? " · dane przykładowe" : "")))),
      h("div", { class: "kpis" },
        kpi("Agenci online", `${a.online}/${a.total}`, a.total ? `${a.offline} offline · ${a.pending} oczekuje` : "brak agentów", a.offline ? "warn" : "ok", a.total ? a.online * 100 / a.total : 0),
        kpi("Sieć", `${net.up || 0}/${net.devices || 0}`, `${net.sites || 0} lokalizacji · ${net.alerts || 0} alertów`, net.down ? "warn" : "ok", net.devices ? (net.up || 0) * 100 / net.devices : 0),
        kpi("Nieudane logowania 24 h", String(o.failed_logons_24h), "Security 4625 ze wszystkich hostów", o.failed_logons_24h > 50 ? "hot" : "ok"),
        kpi("SLA kopii", o.backup.total ? o.backup.pct.toFixed(1) + "%" : "—", slaTxt, o.backup.total && o.backup.pct < 95 ? "warn" : "ok", o.backup.total ? o.backup.pct : 0),
        kpi("Agenci do aktualizacji", String(o.agents_outdated), o.ota.latest_version ? "najnowszy: " + o.ota.latest_version : "brak release", o.agents_outdated ? "warn" : "ok"),
        kpi("Oczekujące patche", String(o.pending_patches), "brakujące KB (WUA)", o.pending_patches ? "warn" : "ok"),
        kpi("Otwarte alerty", String(o.open_alerts), "wymagają reakcji", o.open_alerts ? "hot" : "ok")),
      adminStrip,
      h("div", { class: "cols" },
        h("section", { class: "card" }, h("h2", {}, "Trend 7 dni", h("span", { class: "legend" }, h("span", {}, h("i", { class: "l1" }), "nieudane logowania"), h("span", {}, h("i", { class: "l2" }), "alerty ×10"))), trendChart(o.trend)),
        h("section", { class: "card" }, h("h2", {}, "Ostatnie alerty"),
          o.recent_alerts.length ? h("ul", { class: "alerts" }, o.recent_alerts.map((al) => h("li", {}, h("span", { class: "badge " + al.severity }, al.severity),
            h("div", {}, h("div", { class: "t" }, al.title), h("div", { class: "h mono" }, al.host)), h("span", { class: "muted" }, ago(al.created_at)))))
            : h("div", { class: "empty" }, "Brak alertów."))),
      h("section", { class: "card" }, h("h2", {}, "Hosty"), hostsTable(o.hosts)),
      h("section", { class: "card mt", id: "ota" }, h("h2", {}, "Aktualizacje agentów (OTA)", h("span", { class: "badge info" }, "canary → staged → full"),
          o.agents_outdated && can("admin") ? h("a", { class: "btn sm primary", href: "#/aktualizacje/ota" }, "Aktualizuj z panelu") : null),
        h("div", { class: "ota" }, h("div", {}, h("b", {}, String(o.ota.up_to_date)), "aktualne"), h("div", {}, h("b", {}, String(o.ota.outdated)), "dostępna aktualizacja"),
          h("div", {}, h("b", {}, String(o.ota.in_progress)), "w toku"), h("div", {}, h("b", {}, String(o.ota.failed)), "błąd / rollback")),
        h("p", { class: "note" }, "Z panelu: Agenci → „Aktualizuj wymagających” albo Aktualizacje → Agenci (OTA). Podpisane self_update + ZIP.sig.")));
    shell(content);
  }

  // ---------- shared view helpers ----------
  const can = (role) => ({ client: 1, readonly: 1, operator: 2, admin: 3 }[state.me.role] || 0) >= ({ client: 1, readonly: 1, operator: 2, admin: 3 }[role] || 9);
  const EVENT_NAMES = { 4624: "Udane logowanie", 4625: "Nieudane logowanie", 4634: "Wylogowanie", 4648: "Logowanie jawnymi poświadczeniami", 4672: "Uprawnienia specjalne",
    4720: "Utworzono konto", 4722: "Włączono konto", 4724: "Reset hasła", 4728: "Dodano do grupy globalnej", 4732: "Dodano do grupy lokalnej (admin)", 4740: "Blokada konta", 1102: "Wyczyszczono dziennik" };
  const LOGON_TYPES = { 2: "interaktywne", 3: "sieciowe", 4: "wsadowe", 5: "usługa", 7: "odblokowanie", 10: "RDP", 11: "z pamięci podręcznej" };
  const todayWarsaw = () => new Intl.DateTimeFormat("sv-SE", { timeZone: "Europe/Warsaw" }).format(new Date());
  const timeWarsaw = (d = new Date()) => new Intl.DateTimeFormat("en-GB", { timeZone: "Europe/Warsaw", hour: "2-digit", minute: "2-digit", hour12: false }).format(d);
  /** Wypełnia datę/od/do oknem „teraz → +hours godzin” (Europe/Warsaw). */
  function setWindowNow(dateEl, startEl, endEl, hours = 2) {
    const now = new Date();
    dateEl.value = todayWarsaw();
    startEl.value = timeWarsaw(now);
    endEl.value = timeWarsaw(new Date(now.getTime() + hours * 3600 * 1000));
  }
  function table(headers, rows, emptyText) {
    if (!rows.length) return h("div", { class: "empty" }, emptyText || "Brak danych.");
    return h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))), h("tbody", {}, rows)));
  }
  function pageHead(title, sub, ...right) {
    return h("div", { class: "top" }, h("div", {}, h("h1", {}, title), sub ? h("div", { class: "muted" }, sub) : null), h("div", { class: "row-actions" }, right));
  }
  function field(id, label, input) { input.id = id; return h("div", {}, h("label", { for: id }, label), input); }
  const sel = (opts, val) => h("select", {}, opts.map(([v, l]) => h("option", { value: v, selected: String(v) === String(val) ? true : null }, l)));
  const inp = (attrs) => h("input", attrs || {});
  async function loadInto(fn) {
    shell(h("div", { class: "boot" }, "Ładowanie…"));
    try { await fn(); } catch (e) { if (e.status !== 401) shell(errorCard(e)); }
  }
  function sevBadge(sev) { const c = { critical: "critical", high: "high", warning: "warning", medium: "warn", info: "info", Critical: "critical", Important: "high", Moderate: "warn", Low: "info" }[sev] || ""; return h("span", { class: "badge " + c }, sev); }
  function subTabs(base, tabs, active) { return h("div", { class: "tabs" }, tabs.map(([id, l]) => h("a", { href: "#/" + base + "/" + id, class: active === id ? "active" : "" }, l))); }
  async function withTotp(title, text, fn, okLabel) {
    const a = await ask(title, [{ text }], okLabel || "Potwierdź");
    if (!a) return false;
    try { await fn(""); return true; } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); return false; }
  }
  async function act(fn) { try { await fn(); render(); } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); } }

  // ---------- Users (Axence-like: Windows accounts on agents) ----------
  function userStatusBadge(u) {
    if (u.disabled === true) return h("span", { class: "badge" }, "wyłączone");
    if (u.locked === true) return h("span", { class: "badge warn" }, "zablokowane");
    return h("span", { class: "badge ok" }, "aktywne");
  }
  function hostUserRow(u, opts) {
    const pw = u.has_password
      ? h("span", { class: "badge ok", title: u.password_updated_at ? fmtDate(u.password_updated_at) : "" }, "w panelu")
      : h("span", { class: "muted" }, "—");
    return h("tr", {
      class: opts && opts.selected ? "active-row" : "",
      onclick: opts && opts.onSelect ? () => opts.onSelect(u) : undefined,
      style: opts && opts.onSelect ? "cursor:pointer" : undefined,
    },
      h("td", { class: "mono" }, u.account),
      h("td", { class: "mono" }, h("a", { href: "#/computers/" + encodeURIComponent(u.agent_id) + "/users", onclick: (ev) => ev.stopPropagation() }, u.hostname),
        u.online ? " " : null, u.online ? h("span", { class: "badge ok" }, "online") : null),
      h("td", {}, u.client),
      opts && opts.showKind ? h("td", {}, u.kind || "—") : null,
      h("td", {}, u.is_admin ? h("span", { class: "badge warn" }, "admin") : "—"),
      h("td", {}, u.logged_on ? h("span", { class: "badge ok" }, u.session_state || "tak") : "—"),
      h("td", {}, userStatusBadge(u)),
      h("td", {}, pw),
      h("td", {}, h("span", { class: "row-actions", onclick: (ev) => ev.stopPropagation() },
        h("button", {
          class: "btn sm", type: "button", title: "Kopiuj konto",
          onclick: () => navigator.clipboard.writeText(u.account).catch(() => {}),
        }, "Kopiuj"),
        hostCredentialActions(u))));
  }
  function viewHostUsers() {
    return loadInto(async () => {
      const r = await api("GET", "/host-users");
      const st = r.stats || {};
      const primaries = r.primaries || (r.users || []).filter((u) => u.is_primary);
      const others = r.others || (r.users || []).filter((u) => !u.is_primary && u.kind !== "group");
      const q = inp({ placeholder: "Szukaj konta / hosta / klienta…", type: "search" });
      const filter = sel([
        ["", "Główne konta"],
        ["admin", "Administratorzy (główne)"],
        ["logged", "Zalogowani"],
        ["disabled", "Wyłączone (panel boczny)"],
        ["local", "Konta lokalne"],
      ], "");
      // Prefer online host, else first primary — side panel useful immediately.
      let selectedHost = (primaries.find((u) => u.online) || primaries[0] || {}).agent_id || "";
      const mainBox = h("div");
      const sideBox = h("div", { class: "users-side" });
      const hostName = (agentId) =>
        ((others.find((x) => x.agent_id === agentId) || primaries.find((x) => x.agent_id === agentId) || {}).hostname) || "hoście";
      const draw = () => {
        const term = q.value.toLowerCase(), f = filter.value;
        const list = primaries.filter((u) => {
          if (term && !(u.account + " " + u.hostname + " " + u.client + " " + (u.domain || "")).toLowerCase().includes(term)) return false;
          if (f === "admin" && !u.is_admin) return false;
          if (f === "logged" && !u.logged_on) return false;
          if (f === "local" && u.kind !== "local") return false;
          // "disabled" keeps the primary list visible; side panel shows disabled accounts.
          return true;
        });
        // Keep side panel anchored when the selected host disappears from the filtered main list.
        if (selectedHost && !list.some((u) => u.agent_id === selectedHost)) {
          selectedHost = (list[0] && list[0].agent_id) || selectedHost;
        }
        mainBox.replaceChildren(table(
          ["Konto", "Host", "Klient", "Admin", "Zalogowany", "Status", "Hasło", ""],
          list.map((u) => hostUserRow(u, {
            selected: selectedHost === u.agent_id,
            onSelect: (row) => { selectedHost = row.agent_id; draw(); },
          })),
          list.length ? null : "Brak głównych kont — wymagany agent ≥ 0.5.5 z odświeżoną inwentaryzacją."));
        const sideFilter = f === "disabled"
          ? others.filter((u) => u.disabled === true || u.locked === true)
          : others.filter((u) => u.agent_id === selectedHost);
        const sideTitle = f === "disabled"
          ? "Wyłączone / zablokowane (wszystkie hosty)"
          : (selectedHost ? "Pozostałe konta na " + hostName(selectedHost) : "Wybierz host z listy głównej");
        const sideList = (f === "disabled" || selectedHost) ? sideFilter.filter((u) => {
          if (term && !(u.account + " " + u.hostname).toLowerCase().includes(term)) return false;
          if (f === "local" && u.kind !== "local") return false;
          return true;
        }) : [];
        sideBox.replaceChildren(
          h("h3", {}, sideTitle),
          selectedHost || f === "disabled"
            ? table(
              ["Konto", "Host", "Klient", "Typ", "Admin", "Zalogowany", "Status", "Hasło", ""],
              sideList.map((u) => hostUserRow(u, { showKind: true })),
              sideList.length ? null : (f === "disabled" ? "Brak wyłączonych kont." : "Brak dodatkowych kont na tym hoście."))
            : h("p", { class: "muted" }, "Kliknij wiersz głównego konta, aby zobaczyć pozostałe konta Windows na tym komputerze."));
      };
      q.oninput = draw; filter.onchange = draw; draw();
      shell(h("div", { class: "stack" },
        pageHead("Users",
          `${st.primaries || primaries.length} głównych · ${st.others || others.length} dodatkowych · ${st.hosts || 0} hostów` +
          (st.logged_on ? ` · ${st.logged_on} zalogowanych` : "") +
          (st.disabled ? ` · ${st.disabled} wyłączonych` : "")),
        h("p", { class: "note" }, "Jak Axence: jedno główne konto na komputer (zalogowany użytkownik interaktywny, inaczej aktywne konto lokalne). Pozostałe — w panelu obok."),
        h("div", { class: "toolbar filters" }, q, filter),
        h("div", { class: "users-split" },
          h("section", { class: "card" }, h("h2", {}, "Główne konta"), mainBox),
          h("section", { class: "card users-side-card" }, sideBox))));
    });
  }

  function hostCredentialActions(u) {
    if (!can("operator") || u.kind === "group") return null;
    const setPw = h("button", { class: "btn sm primary", type: "button", onclick: async () => {
      const a = await ask("Hasło — " + u.account, [
        { text: "Zapis w panelu (szyfrowane). Opcjonalnie ustaw od razu na hoście (lokalne SAM)." },
        { name: "password", label: "Nowe hasło", type: "password", autocomplete: "new-password" },
        { name: "apply", label: "Ustaw na hoście (tak/nie)", placeholder: "tak" },
      ], "Zapisz");
      if (!a || !a.password) return;
      try {
        const res = await api("POST", "/agents/" + encodeURIComponent(u.agent_id) + "/host-credentials", {
          account: u.account, username: u.name, domain: u.domain, password: a.password,
          apply: /^(t|y|1)/i.test((a.apply || "tak").trim()),
        });
        info("Hasło", h("p", {}, res.note || "OK"), res.command_id ? h("p", { class: "muted" }, "Komenda: " + res.command_id) : null);
        render();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, u.has_password ? "Zmień hasło" : "Ustaw hasło");
    const reveal = u.has_password && can("admin") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
      const ok = await withTotp("Pokaż hasło", u.account, async () => {
        const res = await api("POST", "/agents/" + encodeURIComponent(u.agent_id) + "/host-credentials/reveal", { account: u.account });
        info("Hasło — " + u.account, h("p", { class: "muted" }, "Skopiuj i zamknij. Operacja audytowana."),
          h("div", { class: "secret mono" }, res.password || ""),
          h("button", { class: "btn sm", type: "button", onclick: () => navigator.clipboard.writeText(res.password || "").catch(() => {}) }, "Kopiuj hasło"));
      });
      return ok;
    } }, "Pokaż") : null;
    return h("span", { class: "row-actions" }, setPw, reveal);
  }

  // ---------- Computers (Axence-like inventory) ----------
  function viewComputers() {
    return loadInto(async () => {
      const [r, hu] = await Promise.all([
        api("GET", "/agents"),
        api("GET", "/host-users").catch(() => ({ primaries: [] })),
      ]);
      const primaryBy = {};
      (hu.primaries || []).forEach((u) => { if (u.agent_id) primaryBy[u.agent_id] = u.account || ""; });
      const q = inp({ placeholder: "Szukaj hosta / klienta / użytkownika…", type: "search" });
      const st = sel([
        ["", "Wszystkie"],
        ["online", "Online"],
        ["offline", "Offline"],
        ["patches", "Z brakującymi KB"],
        ["outdated", "Agent do aktualizacji"],
        ["revoked", "Odwołane"],
      ], "");
      const box = h("div");
      const paired = (a) => !!a.enrolled_at;
      const draw = () => {
        const term = q.value.toLowerCase(), f = st.value;
        const list = (r.agents || []).filter((a) => {
          // Computers = only hosts that enrolled; unpaired revoked stay off this list (delete on Agenci).
          if (!paired(a)) return false;
          const primary = primaryBy[a.id] || "";
          if (term && !(a.hostname + " " + a.client + " " + (a.branch || "") + " " + (a.last_ip || "") + " " + primary).toLowerCase().includes(term)) return false;
          if (f === "online") return a.online;
          if (f === "offline") return a.status === "active" && !a.online;
          if (f === "patches") return (a.missing_kb || 0) > 0;
          if (f === "outdated") return !!a.outdated;
          if (f === "revoked") return a.status === "revoked";
          return true;
        });
        box.replaceChildren(table(
          ["Host", "Klient", "Oddział", "System", "Główny użytkownik", "IP", "Brak. KB", "Status", ""],
          list.map((a) => h("tr", {
            style: "cursor:pointer",
            onclick: () => { location.hash = "#/computers/" + encodeURIComponent(a.id); },
          },
            h("td", { class: "mono" }, h("a", {
              href: "#/computers/" + encodeURIComponent(a.id),
              onclick: (ev) => ev.stopPropagation(),
            }, a.hostname)),
            h("td", {}, a.client),
            h("td", {}, a.branch || "—"),
            h("td", {}, a.os || "—"),
            h("td", { class: "mono" }, primaryBy[a.id] || "—"),
            h("td", { class: "mono" }, a.last_ip || "—"),
            h("td", {}, (a.missing_kb || 0) > 0
              ? h("a", { href: "#/computers/" + encodeURIComponent(a.id) + "/patches", onclick: (ev) => ev.stopPropagation() },
                h("span", { class: "badge warn" }, String(a.missing_kb)))
              : "0"),
            h("td", {}, statusBadge(a.status, a.online)),
            h("td", {}, a.status !== "revoked" && can("operator") ? h("span", { class: "row-actions", onclick: (ev) => ev.stopPropagation() },
              h("button", { class: "btn sm primary", type: "button", onclick: () => openRemoteDesktop(a.id, a.hostname, false) }, "Pulpit"),
              h("button", { class: "btn sm", type: "button", onclick: () => openRemoteDesktop(a.id, a.hostname, true) }, "Podgląd"),
              h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(a.id) }, "Szczegóły")) : null))),
          list.length ? null : "Brak komputerów spełniających kryteria."));
      };
      q.oninput = draw; st.onchange = draw; draw();
      const inventory = (r.agents || []).filter((a) => paired(a));
      const live = inventory.filter((a) => a.status !== "revoked");
      const revokedN = inventory.filter((a) => a.status === "revoked").length;
      const on = live.filter((a) => a.online).length;
      const kb = live.reduce((n, a) => n + (a.missing_kb || 0), 0);
      shell(h("div", { class: "stack" },
        pageHead("Computers", `${live.length} komputerów · ${on} online` + (revokedN ? ` · ${revokedN} odwołanych` : "") + (kb ? ` · ${kb} brakujących KB` : ""),
          h("a", { class: "btn sm", href: "#/agenci" }, "Zarządzanie agentami")),
        h("p", { class: "note" }, "Inwentaryzacja komputerów (jak Axence): odwołane hosty zostają na liście. Wpis bez rejestracji usuwasz w Agenci."),
        h("div", { class: "toolbar filters" }, q, st),
        h("section", { class: "card" }, box)));
    });
  }

  // ---------- Agenci ----------
  function viewAgents() {
    return loadInto(async () => {
      const r = await api("GET", "/agents");
      const q = inp({ placeholder: "Szukaj hosta / klienta…", type: "search" });
      const st = sel([["", "Wszystkie statusy"], ["online", "Online"], ["offline", "Offline"], ["pending", "Oczekujące"], ["revoked", "Odwołane"], ["outdated", "Do aktualizacji"]], "");
      const box = h("div");
      const draw = () => {
        const term = q.value.toLowerCase(), f = st.value;
        const list = r.agents.filter((a) => (!term || (a.hostname + " " + a.client).toLowerCase().includes(term)) &&
          (!f || (f === "online" && a.online) || (f === "offline" && a.status === "active" && !a.online) || (f === "outdated" && a.outdated) || a.status === f));
        box.replaceChildren(table(["Klient", "Oddział", "Host", "System", "Agent", "Heartbeat", "IP", "Brak. KB", "Status", ""], list.map((a) => h("tr", {},
          h("td", {}, a.client), h("td", {}, a.branch || "—"), h("td", { class: "mono" }, h("a", { href: "#/agenci/" + encodeURIComponent(a.id), title: "Szczegóły komputera" }, a.hostname)), h("td", {}, a.os || "—"),
          h("td", { class: "mono" }, a.agent_version || "—", " ", a.outdated ? h("span", { class: "badge warn", title: "min. " + a.min_version }, "do aktualizacji") : null),
          h("td", {}, ago(a.last_heartbeat)), h("td", { class: "mono" }, a.last_ip || "—"), h("td", {}, String(a.missing_kb)), h("td", {}, statusBadge(a.status, a.online)),
          h("td", {}, (() => {
            const actions = [];
            if (a.status !== "revoked" && can("operator")) {
              actions.push(
                h("button", { class: "btn sm primary", title: "Pulpit zdalny (sterowanie)", onclick: () => openRemoteDesktop(a.id, a.hostname, false) }, "Pulpit"),
                h("button", { class: "btn sm", title: "Tylko podgląd", onclick: () => openRemoteDesktop(a.id, a.hostname, true) }, "Podgląd"));
              if (can("admin")) {
                actions.push(h("button", { class: "btn sm", title: "Przypisz oddział", onclick: async () => {
                  let clients = { branches: [] };
                  try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
                  const opts = [["", "— bez oddziału"]].concat(
                    (clients.branches || []).filter((b) => !a.tenant_id || b.tenant_id === a.tenant_id).map((b) => [b.id, b.name]));
                  const ans = await ask("Przypisz oddział", [
                    { text: a.hostname + " · " + a.client },
                    { name: "branch_id", label: "Oddział", options: opts },
                    totpField,
                  ], "Zapisz");
                  if (!ans) return;
                  try {
                    await api("POST", "/agents/" + encodeURIComponent(a.id) + "/branch", { branch_id: ans.branch_id || "", totp_code: ans.totp_code });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Oddział"));
                if (a.outdated) {
                  actions.push(h("button", { class: "btn sm primary", title: "Zleć self_update — agent pobierze najnowszy ZIP po mTLS", onclick: () => withTotp("Aktualizuj agenta",
                    `Wysłanie komendy self_update do ${a.hostname} (obecnie ${a.agent_version || "?"} → ${r.latest_package || "najnowsza paczka"}). Wymagany agent ≥ 0.4.3 i podpis ZIP.sig.`,
                    async (code) => {
                      const res = await api("POST", "/agents/" + encodeURIComponent(a.id) + "/update", { totp_code: code });
                      info("Aktualizacja zlecona", h("p", {}, `${res.hostname}: ${res.from_version || "?"} → ${res.target_version}`), h("p", { class: "muted" }, res.note || ""));
                    }).then((ok) => ok && setTimeout(render, 500)) }, "Aktualizuj"));
                }
                actions.push(h("button", { class: "btn sm danger", title: "Wymaga wpisania nazwy hosta", onclick: async () => {
                  const conf = await ask("Odwołaj agenta — potwierdzenie", [
                    { text: `Trwałe odwołanie ${a.hostname} (${a.client}). Certyfikat mTLS zostanie unieważniony — agent przestanie działać. Tej operacji nie da się cofnąć.` },
                    { name: "confirm", label: `Aby potwierdzić, wpisz dokładnie: ${a.hostname}`, placeholder: a.hostname },
                  ], "Odwołaj trwale");
                  if (!conf) return;
                  if ((conf.confirm || "").trim().toLowerCase() !== String(a.hostname || "").trim().toLowerCase()) {
                    info("Anulowano", h("p", { class: "err" }, "Nazwa hosta nie zgadza się — odwołanie przerwane."));
                    return;
                  }
                  try {
                    await api("POST", "/agents/" + encodeURIComponent(a.id) + "/revoke", { totp_code: "", reason: "panel" });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Odwołaj"));
              }
            }
            // Revoked + never enrolled → removable; enrolled revoked stay on inventory lists.
            if (a.status === "revoked" && !a.enrolled_at && can("admin")) {
              actions.push(h("button", { class: "btn sm danger", title: "Usuń wpis (nigdy nie zarejestrowany)", onclick: async () => {
                const conf = await ask("Usuń wpis agenta", [
                  { text: `${a.hostname} nie był sparowany z komputerem (brak rejestracji). Usunięcie kasuje wpis z listy.` },
                  { name: "confirm", label: `Aby potwierdzić, wpisz dokładnie: ${a.hostname}`, placeholder: a.hostname },
                ], "Usuń");
                if (!conf) return;
                if ((conf.confirm || "").trim().toLowerCase() !== String(a.hostname || "").trim().toLowerCase()) {
                  info("Anulowano", h("p", { class: "err" }, "Nazwa hosta nie zgadza się — usuwanie przerwane."));
                  return;
                }
                try {
                  await api("DELETE", "/agents/" + encodeURIComponent(a.id), { totp_code: "" });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń"));
            }
            return actions.length ? h("span", { class: "row-actions" }, ...actions) : null;
          })()))),
          "Brak agentów spełniających kryteria."));
      };
      q.addEventListener("input", draw); st.addEventListener("change", draw); draw();
      const counts = { all: r.agents.length, on: r.agents.filter((a) => a.online).length, out: r.agents.filter((a) => a.outdated).length };
      const updateOutdated = can("admin") && counts.out ? h("button", { class: "btn primary", onclick: () => withTotp("Aktualizuj wymagających",
        `Zleć self_update dla ${counts.out} agent(ów) poniżej paczki ${r.latest_package || "—"}. Hosty < 0.4.3 zostaną pominięte (ręczna migracja MSI).`,
        async (code) => {
          const res = await api("POST", "/agents/update-outdated", { totp_code: code });
          const qn = (res.queued || []).length, sk = (res.skipped || []).length;
          info("Aktualizacja agentów",
            h("p", {}, `Cel: ${res.target_version || "—"} · zlecono: ${qn} · pominięto: ${sk}`),
            qn ? h("ul", {}, res.queued.map((x) => h("li", { class: "mono" }, `${x.hostname}: ${x.from_version} → ${x.target_version}`))) : null,
            sk ? h("p", { class: "muted" }, "Pominięte: " + res.skipped.map((x) => `${x.hostname} (${x.reason})`).join("; ")) : null,
            h("p", { class: "muted" }, res.note || ""));
        }).then((ok) => ok && setTimeout(render, 800)) }, `Aktualizuj wymagających (${counts.out})`) : null;
      const parts = [pageHead("Agenci", `${counts.all} hostów · ${counts.on} online · ${counts.out} do aktualizacji` + (r.latest_package ? ` · paczka ${r.latest_package}` : ""),
        can("admin") ? h("span", { class: "row-actions" },
          updateOutdated,
          h("a", { class: "btn", href: "/api/v1/agent-packages/latest", download: true }, "Pobierz ZIP"),
          h("a", { class: "btn", href: "/api/v1/agent-packages/latest.msi", download: true }, "Pobierz MSI")) : null)];
      if (can("admin")) parts.push(await agentDownloadCard());
      parts.push(h("section", { class: "card" }, h("div", { class: "filters" }, q, st), box));
      if (can("admin")) parts.push(tokenCard(r));
      if (!isClient()) {
        parts.push(h("p", { class: "note" }, r.enrollment_enabled
          ? "Agent Windows (.NET 8, usługa ArNetAgent): pobierz MSI (zalecane) lub ZIP — obie paczki zawierają CA panelu. Instalacja do C:\\Program Files\\ArNet\\Agent. Potem wyłącznie mTLS :8443 — heartbeat co 60 s."
          : "Rejestracja agentów jest wyłączona — serwer nie ma skonfigurowanego CA agentów (ARNET_AGENT_CA_*). Uruchom ponownie install.sh."));
      } else {
        parts.push(h("p", { class: "note" }, "Podgląd agentów Twojej organizacji. Zmiany (odwołanie, OTA, tokeny) wykonuje administrator MSP."));
      }
      shell(h("div", { class: "stack" }, parts));
    });
  }
  async function agentDownloadCard() {
    let pkg = { items: [], ca_available: false, server_pin: "", note: "" };
    try { pkg = await api("GET", "/agent-packages"); } catch (_) { /* brak paczki / endpointu */ }
    const items = pkg.items || [];
    const latestZip = items.find((p) => p.kind === "zip") || items.find((p) => /\.zip$/i.test(p.name || ""));
    const latestMsi = items.find((p) => p.kind === "msi") || items.find((p) => /\.msi$/i.test(p.name || ""));
    const pin = pkg.server_pin || (latestZip && latestZip.server_pin) || (latestMsi && latestMsi.server_pin) || "";
    const sizeOf = (p) => p ? (p.size / 1e6).toFixed(1) + " MB" : "—";
    const host = location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname;
    const srv = `https://${host}:8443`;
    const msiName = (latestMsi && latestMsi.name) || "ArNetAgent-0.5.0-x64.msi";
    const zipName = (latestZip && latestZip.name) || "ArNetAgent-0.5.0-win-x64.zip";
    const zipDir = zipName.replace(/\.zip$/i, "");
    const pinArg = pin ? ` SERVER_PIN=${pin}` : "";
    const pinPs = pin ? ` -ServerPin ${pin}` : "";
    if (!latestZip && !latestMsi) {
      return h("section", { class: "card" },
        h("h2", {}, "Pobieranie agenta Windows"),
        h("div", { class: "empty" }, "Brak paczki na serwerze (/opt/arnet/downloads). Wgraj ZIP (build.sh) i/lub MSI (build.ps1 -Msi)."));
    }
    const steps = [
      h("h3", {}, "Instalacja — krok po kroku"),
      h("ol", { class: "install-steps" },
        h("li", {}, "Wygeneruj token poniżej — skopiuj ", h("code", {}, "arnet-enr-…"), " (jednorazowy, ≤ 24 h)."),
        h("li", {}, "Pobierz MSI (zalecane) lub ZIP przyciskami powyżej."),
        h("li", {}, "Na komputerze Windows uruchom PowerShell / cmd ", h("b", {}, "jako Administrator"), "."),
        h("li", {}, "Zainstaluj jedną z metod poniżej (wstaw swój token zamiast ", h("code", {}, "arnet-enr-XXXX"), ")."),
        h("li", {}, "Sprawdź panel → Agenci (heartbeat ~60 s). Katalog: ", h("code", {}, "C:\\Program Files\\ArNet\\Agent"), ".")),
    ];
    if (latestMsi) {
      steps.push(
        h("h3", {}, "A) MSI — kreator (zalecane)"),
        h("p", { class: "muted" }, "URL, CA, pin i klucz wydawcy są już w instalatorze. W kreatorze wklej tylko token."),
        h("div", { class: "secret mono" },
`# Pobierz: ${msiName}
# Dwuklik lub:
msiexec /i "${msiName}"`),
        h("h3", {}, "B) MSI — silent (bez UI)"),
        h("div", { class: "secret mono" },
`msiexec /i "${msiName}" /qn SERVER_URL=${srv} ENROLL_TOKEN=arnet-enr-XXXX${pinArg}

# Aktualizacja (bez ponownej rejestracji) — bez ENROLL_TOKEN:
msiexec /i "${msiName}" /qn SERVER_URL=${srv}${pinArg}

# Odinstalowanie:
msiexec /x "${msiName}" /qn`));
    }
    if (latestZip) {
      steps.push(
        h("h3", {}, latestMsi ? "C) ZIP + PowerShell" : "A) ZIP + PowerShell"),
        h("div", { class: "secret mono" },
`# Rozpakuj ${zipName}, potem:
cd $env:USERPROFILE\\Downloads\\${zipDir}\\${zipDir}
# (jesli katalog jest jednopoziomowy: cd ...\\${zipDir})

powershell -ExecutionPolicy Bypass -File .\\Install-ArNetAgent.ps1 \`
  -ServerUrl ${srv} \`
  -EnrollToken arnet-enr-XXXX \`
  -ServerCaFile .\\caddy-local-root.crt \`
  -SourceExe .\\ArNetAgent.exe${pinPs}

# Klucz wydawcy OTA (jesli jest w paczce — Install robi to sam):
# .\\Set-UpdatePublisherKey.ps1 -PublicKeyFile .\\update-publisher.pem

# Aktualizacja bez tokena:
powershell -ExecutionPolicy Bypass -File .\\Install-ArNetAgent.ps1 \`
  -ServerUrl ${srv} -ServerCaFile .\\caddy-local-root.crt -SourceExe .\\ArNetAgent.exe${pinPs}

# Odinstalowanie:
powershell -ExecutionPolicy Bypass -File .\\Uninstall-ArNetAgent.ps1`));
    }
    steps.push(
      h("h3", {}, "Diagnostyka"),
      h("div", { class: "secret mono" },
`& 'C:\\Program Files\\ArNet\\Agent\\ArNetAgent.exe' --version
& 'C:\\Program Files\\ArNet\\Agent\\ArNetAgent.exe' --check-config
Get-Service ArNetAgent
# Logi: Podglad zdarzen → Dzienniki aplikacji Windows → zrodlo ArNetAgent`),
      pin ? h("p", { class: "muted mono" }, "ServerPin: " + pin) : null,
      h("p", { class: "note" }, "Wymagania: wyjscie TCP 8443 do panelu, host w allowliscie agentow. Paczka zawiera caddy-local-root.crt",
        latestMsi || latestZip ? " i update-publisher.pem (OTA)." : "."));
    return h("section", { class: "card" },
      h("h2", {}, "Pobieranie agenta Windows"),
      h("div", { class: "stack" },
        latestMsi
          ? h("p", {}, "MSI ", h("b", { class: "mono" }, latestMsi.name), " · ", sizeOf(latestMsi),
              " · ", h("code", {}, "C:\\Program Files\\ArNet\\Agent"), " · CA + pin + klucz wydawcy w paczce.")
          : h("p", { class: "muted" }, "MSI niedostępne — zbuduj na Windows: ", h("code", {}, ".\\scripts\\build.ps1 -Msi"), "."),
        latestZip
          ? h("p", {}, "ZIP ", h("b", { class: "mono" }, latestZip.name), " · ", sizeOf(latestZip),
              " · ", h("code", {}, "Install-ArNetAgent.ps1"), " (także OTA / self_update).")
          : null,
        h("div", { class: "row-actions" },
          latestMsi ? h("a", { class: "btn primary", href: "/api/v1/agent-packages/latest.msi" }, "Pobierz MSI") : null,
          latestZip ? h("a", { class: "btn" + (latestMsi ? "" : " primary"), href: "/api/v1/agent-packages/latest" }, "Pobierz ZIP") : null,
          pkg.ca_available ? h("a", { class: "btn", href: "/api/v1/agent-packages/caddy-local-root.crt" }, "Pobierz tylko CA") : null),
        ...steps));
  }
  async function openRemoteDesktop(agentId, hostname, viewOnly) {
    const a = await ask(viewOnly ? "Podgląd pulpitu — " + hostname : "Pulpit zdalny — " + hostname, [
      { text: "Otworzy się nowa zakładka z pulpitem dopasowanym do okna przeglądarki" + (viewOnly ? " (bez sterowania)." : " — mysz i klawiatura.") },
    ], "Połącz");
    if (!a) return;
    let sessionId;
    try {
      const res = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/remote/start", {
        totp_code: a.totp_code, view_only: !!viewOnly,
      });
      sessionId = res.session_id;
    } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); return; }

    const url = "/remote.html?id=" + encodeURIComponent(sessionId)
      + "&host=" + encodeURIComponent(hostname)
      + "&view_only=" + (viewOnly ? "1" : "0");
    const win = window.open(url, "arnet-remote-" + sessionId, "noopener,noreferrer");
    if (!win) {
      info("Pulpit", h("p", {}, "Przeglądarka zablokowała nową kartę. "),
        h("p", {}, h("a", { href: url, target: "_blank", rel: "noopener" }, "Otwórz pulpit ręcznie")));
    }
  }

  function diskCards(disks) {
    if (!Array.isArray(disks) || !disks.length) return h("p", { class: "muted" }, "Brak danych o dyskach.");
    return h("div", { class: "device-metrics" }, disks.map((d) => {
      const total = Number(d.total_gb) || 0, free = Number(d.free_gb) || 0;
      const used = Math.max(0, total - free);
      const pct = total > 0 ? Math.round((used / total) * 100) : 0;
      return h("div", { class: "metric-card" },
        h("div", { class: "label" }, d.name || "Dysk"),
        h("div", { class: "value" }, pct + "%"),
        h("div", { class: "sub" }, used.toFixed(1) + " / " + total.toFixed(1) + " GB · " + (d.fs || "")),
        h("div", { class: "bar" + (pct >= 90 ? " hot" : "") }, h("i", { style: "width:" + pct + "%" })));
    }));
  }
  // mode: "host" = scan + install-all + schedule; "kb" = install-one + schedule (no redundant scan)
  function wuActions(agentId, hostname, kb, mode) {
    if (!can("operator")) return null;
    const kind = mode || (kb ? "kb" : "host");
    const scan = kind === "host" ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Skan WU — " + hostname, "Wyszukaj brakujące aktualizacje (WUA).",
      async () => {
        const res = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/wu/scan", {});
        info("Skan zlecony", h("p", {}, res.note || "OK"), h("p", { class: "muted" }, "Komenda: " + (res.command_id || "—")));
      }).then((ok) => ok && setTimeout(render, 800)) }, "Skanuj") : null;
    const installOne = kind === "kb" && kb ? h("button", { class: "btn sm primary", type: "button", onclick: () => withTotp("Instaluj " + kb, hostname + " — instalacja teraz.",
      async () => {
        const res = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/wu/install", { kb_filter: kb, allow_reboot: false });
        info("Instalacja zlecona", h("p", {}, res.note || "OK"), h("p", { class: "muted" }, "Komenda: " + (res.command_id || "—")));
      }).then((ok) => ok && setTimeout(render, 800)) }, "Instaluj") : null;
    const installAll = kind === "host" ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
      const a = await ask("Instalacja WU — " + hostname, [
        { text: "Zainstaluj wszystkie brakujące poprawki." },
        { name: "reboot", label: "Zezwól na restart (tak/nie)", placeholder: "nie" },
      ], "Zleć teraz");
      if (!a) return;
      try {
        const res = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/wu/install", {
          allow_reboot: /^(t|y|1)/i.test(a.reboot || ""),
        });
        info("Instalacja zlecona", h("p", {}, res.note || "OK"), h("p", { class: "muted" }, "Komenda: " + (res.command_id || "—")));
        setTimeout(render, 800);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Instaluj wszystkie") : null;
    const schedule = h("button", { class: "btn sm", type: "button", onclick: async () => {
      const def = new Date(Date.now() + 60 * 60 * 1000);
      def.setMinutes(0, 0, 0);
      const pad = (n) => String(n).padStart(2, "0");
      const localDefault = `${def.getFullYear()}-${pad(def.getMonth() + 1)}-${pad(def.getDate())}T${pad(def.getHours())}:${pad(def.getMinutes())}`;
      const a = await ask("Zaplanuj instalację — " + hostname, [
        { text: kb ? ("KB: " + kb) : "Wszystkie brakujące KB" },
        { name: "at", label: "Data i godzina (czas lokalny)", type: "datetime-local", value: localDefault },
        { name: "reboot", label: "Zezwól na restart (tak/nie)", placeholder: "nie" },
      ], "Zaplanuj");
      if (!a || !a.at) return;
      try {
        const dt = new Date(a.at);
        if (Number.isNaN(dt.getTime())) { info("Błąd", h("p", { class: "err" }, "Nieprawidłowa data.")); return; }
        if (dt.getTime() < Date.now() - 60 * 1000) {
          info("Błąd", h("p", { class: "err" }, "Termin nie może być w przeszłości."));
          return;
        }
        const res = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/wu/install", {
          kb_filter: kb || "", allow_reboot: /^(t|y|1)/i.test(a.reboot || ""),
          not_before: dt.toISOString(),
        });
        info("Zaplanowano", h("p", {}, res.note || "OK"), h("p", { class: "muted" }, "Od: " + fmtDate(dt.toISOString())));
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Zaplanuj…");
    return h("span", { class: "row-actions" }, scan, installOne, installAll, schedule);
  }
  function viewAgentPage(id, tabName, listBase) {
    const base = listBase === "agenci" ? "agenci" : "computers";
    const listHref = "#/" + base;
    const listLabel = base === "computers" ? "← Computers" : "← Agenci";
    return loadInto(async () => {
      let d;
      try { d = await api("GET", "/agents/" + encodeURIComponent(id)); }
      catch (e) {
        shell(h("div", { class: "stack" }, pageHead("Komputer", "Błąd"), h("p", { class: "err" }, e.message),
          h("a", { class: "btn", href: listHref }, listLabel)));
        return;
      }
      const inv = d.inventory || {};
      const kv = (k, v) => h("tr", {}, h("th", {}, k), h("td", { class: "mono" }, v === undefined || v === null || v === "" ? "—" : String(v)));
      const up = d.uptime_sec ? `${Math.floor(d.uptime_sec / 86400)} d ${Math.floor((d.uptime_sec % 86400) / 3600)} h` : "—";
      const online = d.status === "active" && d.last_heartbeat && (Date.now() - new Date(d.last_heartbeat).getTime() < 3 * 60 * 1000);
      const memMb = inv.memory_mb != null ? Number(inv.memory_mb) : null;
      const tabs = ["podstawowe", "patches", "users", "admini", "certyfikaty", "komendy"];
      let tab = tabName || "podstawowe";
      if (!tabs.includes(tab)) tab = "podstawowe";
      const setTab = (t) => { location.hash = "#/" + base + "/" + encodeURIComponent(id) + "/" + t; };

      const header = h("div", { class: "device-header" },
        h("div", {},
          h("a", { class: "btn sm", href: listHref }, listLabel),
          h("h1", { class: "device-title" }, d.hostname),
          h("div", { class: "muted" },
            (d.last_ip || "—") + (inv.fqdn ? " · " + inv.fqdn : "") +
            (inv.domain || inv.workgroup ? " · " + (inv.domain || inv.workgroup) : "") +
            " · " + (d.client || "") + (d.branch ? " / " + d.branch : ""))),
        h("div", { class: "device-header-actions" },
          statusBadge(d.status, online),
          h("span", { class: "badge " + (online ? "ok" : "") }, online ? "Agent połączony" : "Agent niedostępny"),
          h("span", { class: "mono muted" }, d.agent_version || "—"),
          d.status !== "revoked" && can("operator") ? h("span", { class: "row-actions" },
            h("button", { class: "btn primary", onclick: () => openRemoteDesktop(d.id, d.hostname, false) }, "Pulpit"),
            h("button", { class: "btn", onclick: () => openRemoteDesktop(d.id, d.hostname, true) }, "Podgląd")) : null,
          d.status === "revoked" && !d.enrolled_at && can("admin") ? h("button", { class: "btn danger", type: "button", onclick: async () => {
            const conf = await ask("Usuń wpis agenta", [
              { text: `${d.hostname} nie był sparowany z komputerem. Usunięcie kasuje wpis z listy.` },
              { name: "confirm", label: `Aby potwierdzić, wpisz dokładnie: ${d.hostname}`, placeholder: d.hostname },
            ], "Usuń");
            if (!conf) return;
            if ((conf.confirm || "").trim().toLowerCase() !== String(d.hostname || "").trim().toLowerCase()) {
              info("Anulowano", h("p", { class: "err" }, "Nazwa hosta nie zgadza się — usuwanie przerwane."));
              return;
            }
            try {
              await api("DELETE", "/agents/" + encodeURIComponent(d.id), { totp_code: "" });
              location.hash = listHref;
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Usuń wpis") : null));

      const metrics = h("div", { class: "device-metrics" },
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "CPU"), h("div", { class: "value" }, String(inv.cpu_count || "—")), h("div", { class: "sub" }, inv.cpu_model || d.os || "rdzenie")),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "RAM"), h("div", { class: "value" }, memMb != null ? (memMb / 1024).toFixed(1) + " GB" : "—"), h("div", { class: "sub" }, "pamięć fizyczna")),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "Uptime"), h("div", { class: "value" }, up), h("div", { class: "sub" }, "od ostatniego restartu")),
        h("div", { class: "metric-card" + ((d.pending_kb_count || 0) > 0 ? " warn" : "") },
          h("div", { class: "label" }, "Brakujące KB"),
          h("div", { class: "value" }, String(d.pending_kb_count || 0)),
          h("div", { class: "sub" }, "Windows Update"),
          (d.pending_kb_count || 0) > 0
            ? h("button", { class: "btn sm", type: "button", style: "margin-top:8px", onclick: () => setTab("patches") }, "Zobacz")
            : null));

      const tabBar = h("div", { class: "tabs" }, tabs.map((t) => h("a", {
        href: "#/" + base + "/" + encodeURIComponent(id) + "/" + t,
        class: tab === t ? "active" : "",
        onclick: (ev) => { ev.preventDefault(); setTab(t); },
      }, ({ podstawowe: "Podstawowe", patches: "Aktualizacje", users: "Users", admini: "Administratorzy", certyfikaty: "Certyfikaty", komendy: "Komendy" })[t])));

      let body;
      if (tab === "patches") {
        const patches = d.pending_patches || [];
        body = h("section", { class: "card" },
          h("h2", {}, `Brakujące poprawki (${patches.length})`, wuActions(d.id, d.hostname, null, "host")),
          table(["KB", "Tytuł", "Ważność", "Restart", "Wykryto", ""],
            patches.map((p) => h("tr", {},
              h("td", { class: "mono" }, p.kb), h("td", {}, p.title), h("td", {}, sevBadge(p.severity)),
              h("td", {}, p.reboot_required ? h("span", { class: "badge warn" }, "tak") : "—"),
              h("td", { class: "muted" }, ago(p.detected_at)),
              h("td", {}, wuActions(d.id, d.hostname, p.kb, "kb")))),
            "Brak brakujących KB — uruchom skan WUA."));
      } else if (tab === "users") {
        const pu = d.primary_user;
        const locals = Array.isArray(inv.local_users) ? inv.local_users : [];
        const logged = Array.isArray(inv.logged_on) ? inv.logged_on : [];
        const primaryKey = pu ? String(pu.account || "").toLowerCase() : "";
        const extra = locals.filter((u) => {
          const acct = String(u.account || ((u.domain || "") + "\\" + (u.name || ""))).toLowerCase();
          return acct && acct !== primaryKey;
        });
        const refreshInv = can("operator") ? h("button", {
          class: "btn sm", type: "button",
          onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
            const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
            info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
          }).then((ok) => ok && setTimeout(render, 1500)),
        }, "Odśwież") : null;
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Główne konto", h("span", { class: "row-actions" },
              h("a", { class: "btn sm", href: "#/users" }, "Widok Users"), refreshInv)),
            pu
              ? h("table", { class: "kv" }, h("tbody", {},
                kv("Konto", pu.account),
                kv("Status", pu.disabled ? "wyłączone" : (pu.locked ? "zablokowane" : "aktywne")),
                kv("Admin", pu.is_admin ? "tak" : "nie"),
                kv("Zalogowany", pu.logged_on ? (pu.session_state || "tak") : "nie")))
              : h("p", { class: "muted" }, "Brak głównego konta w inwentaryzacji — uruchom Odśwież.")),
          h("section", { class: "card" },
            h("h2", {}, "Pozostałe konta lokalne"),
            table(["Konto", "Status"], extra.map((u) => {
              const acct = u.account || ((u.domain || "") + "\\" + (u.name || ""));
              const st = u.disabled === true ? "wyłączone" : (u.locked === true ? "zablokowane" : "aktywne");
              return h("tr", {}, h("td", { class: "mono" }, acct), h("td", {}, st));
            }), "Brak innych kont lokalnych.")),
          logged.length ? h("section", { class: "card" },
            h("h2", {}, "Sesje"),
            table(["Konto", "Stan"], logged.map((s) => h("tr", {},
              h("td", { class: "mono" }, s.account || ((s.domain || "") + "\\" + (s.name || ""))),
              h("td", {}, s.state || "—"))), "—")) : null);
      } else if (tab === "admini") {
        const admins = Array.isArray(inv.local_admins) ? inv.local_admins : [];
        body = h("section", { class: "card" },
          h("h2", {}, "Administratorzy lokalni", h("button", {
            class: "btn sm", type: "button",
            onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
              const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
              info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
            }).then((ok) => ok && setTimeout(render, 1500)),
          }, "Odśwież")),
          table(["Konto", "Typ / status", ""], admins.map((a) => {
            const acct = a.account || ((a.domain || "") + "\\" + (a.name || ""));
            const flags = [a.type || "", a.builtin_admin ? "RID-500" : "", a.disabled === true ? "wyłączone" : a.disabled === false ? "aktywne" : ""].filter(Boolean).join(" · ");
            return h("tr", {}, h("td", { class: "mono" }, acct), h("td", {}, flags || "—"),
              h("td", {}, h("button", { class: "btn sm", type: "button", onclick: () => navigator.clipboard.writeText(acct).catch(() => {}) }, "Kopiuj")));
          }), "Brak danych (agent ≥ 0.5.4)."));
      } else if (tab === "certyfikaty") {
        body = h("section", { class: "card" }, h("h2", {}, "Certyfikaty mTLS"),
          table(["Serial", "Ważny do", "Status"], (d.certs || []).map((c) => h("tr", {},
            h("td", { class: "mono", title: "SHA-256 " + c.fingerprint }, (c.serial || "").slice(0, 16) + "…"),
            h("td", {}, fmtDate(c.not_after)),
            h("td", {}, c.revoked_at ? h("span", { class: "badge" }, "odwołany") : c.superseded_at ? h("span", { class: "badge" }, "zastąpiony") : h("span", { class: "badge ok" }, "aktywny")))),
            "Brak certyfikatów."));
      } else if (tab === "komendy") {
        body = h("section", { class: "card" }, h("h2", {}, "Ostatnie komendy"),
          table(["Typ", "Status", "Utworzono", "Zakończono"], (d.commands || []).map((c) => h("tr", {},
            h("td", { class: "mono" }, c.type), h("td", {}, c.status),
            h("td", {}, fmtDate(c.created_at)), h("td", {}, fmtDate(c.finished_at)))),
            "Brak komend."));
      } else {
        const skip = new Set(["cpu_count", "memory_mb", "cpu_model"]);
        const scalarRows = Object.entries(inv)
          .filter(([k, v]) => typeof v !== "object" && !skip.has(k))
          .slice(0, 24)
          .map(([k, v]) => kv(k, v));
        body = h("div", { class: "stack" },
          h("section", { class: "card" }, h("h2", {}, "Dyski"), diskCards(inv.disks)),
          h("section", { class: "card" }, h("h2", {}, "Podstawowe"),
            h("table", { class: "kv" }, h("tbody", {},
              kv("Klient", d.client), kv("Oddział", d.branch || "—"), kv("System", d.os),
              kv("MachineGuid", d.machine_guid), kv("Zarejestrowany", d.enrolled_at ? fmtDate(d.enrolled_at) : "—"),
              kv("Heartbeat", d.last_heartbeat ? fmtDate(d.last_heartbeat) : "—"),
              kv("ID", d.id),
              d.primary_user ? kv("Główny użytkownik", d.primary_user.account) : null))),
          scalarRows.length ? h("section", { class: "card" },
            h("h2", {}, "Inwentaryzacja" + (d.inventory_at ? " (" + fmtDate(d.inventory_at) + ")" : "")),
            h("table", { class: "kv" }, h("tbody", {}, scalarRows))) : null);
      }

      shell(h("div", { class: "stack device-page" }, header, metrics, tabBar, body));
    });
  }
  function tokenCard(r) {
    const tenant = sel(r.tenants.map((t) => [t.id, t.name]), r.tenants[0] && r.tenants[0].id);
    const desc = inp({ placeholder: "np. KANC-WS015 — nowy komputer" });
    const ttl = sel([[24, "24 h"], [8, "8 h"], [1, "1 h"]], 24);
    const form = h("form", { class: "form-row", onsubmit: async (ev) => {
      ev.preventDefault();
      const a = await ask("Nowy token rejestracji", [{ text: "Token zostanie pokazany tylko raz." }, totpField], "Generuj");
      if (!a) return;
      try {
        const res = await api("POST", "/enrollment-tokens", { tenant_id: tenant.value, description: desc.value, ttl_hours: Number(ttl.value), totp_code: a.totp_code });
        const srv = `https://${location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname}:8443`;
        const pin = r.agent_server_pin ? ` -ServerPin ${r.agent_server_pin}` : "";
        const msiPin = r.agent_server_pin ? ` SERVER_PIN=${r.agent_server_pin}` : "";
        info("Token rejestracji agenta", h("p", {}, "Skopiuj teraz — nie zostanie wyświetlony ponownie. Ważny do " + fmtDate(res.expires_at) + "."), h("div", { class: "secret mono" }, res.token),
          h("p", { class: "muted" }, "MSI (zalecane): pobierz z panelu, uruchom jako Administrator — URL/CA/pin są już w instalatorze; wklej tylko token:"),
          h("div", { class: "secret mono" }, res.token),
          h("p", { class: "muted" }, "Silent MSI:"),
          h("div", { class: "secret mono" }, `msiexec /i ArNetAgent-0.5.0-x64.msi /qn SERVER_URL=${srv} ENROLL_TOKEN=${res.token}${msiPin}`),
          h("p", { class: "muted" }, "albo ZIP + PowerShell:"),
          h("div", { class: "secret mono" }, `powershell -ExecutionPolicy Bypass -File .\\Install-ArNetAgent.ps1 -ServerUrl ${srv} -EnrollToken ${res.token}${pin}`),
          r.agent_server_pin ? h("p", { class: "muted" }, "TLS „internal”: CA/pin są w MSI/ZIP (albo: ", h("a", { href: "/api/v1/agent-packages/caddy-local-root.crt" }, "pobierz caddy-local-root.crt"), ").") : null);
        modal.addEventListener("close", () => render(), { once: true });
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, field("tk-tenant", "Klient", tenant), field("tk-desc", "Opis", desc), field("tk-ttl", "Ważność", ttl), h("button", { class: "btn primary", type: "submit" }, "Generuj token"));
    const isExpired = (t) => new Date(t.expires_at) < new Date();
    const st = (t) => t.revoked_at ? h("span", { class: "badge" }, "unieważniony") : t.used_at ? h("span", { class: "badge ok" }, "użyty") : isExpired(t) ? h("span", { class: "badge" }, "wygasł") : h("span", { class: "badge warn" }, "aktywny");
    const tkv = (k, v) => h("tr", {}, h("th", {}, k), h("td", { class: "mono" }, v === undefined || v === null || v === "" ? "—" : String(v)));
    const showToken = (t) => {
      const rows = [
        tkv("Klient", t.tenant),
        tkv("Opis", t.description || "—"),
        tkv("Utworzono", fmtDate(t.created_at)),
        tkv("Utworzył", t.created_by || "—"),
        tkv("Wygasa", fmtDate(t.expires_at)),
        tkv("Status", t.revoked_at ? "unieważniony" : t.used_at ? "użyty" : isExpired(t) ? "wygasł" : "aktywny"),
      ];
      if (t.used_at) {
        rows.push(tkv("Użyty", fmtDate(t.used_at)));
        rows.push(tkv("Agent", t.used_by_hostname || t.used_by_agent_id || "—"));
        if (t.used_by_agent_id) {
          rows.push(h("tr", {}, h("th", {}, ""), h("td", {},
            h("a", { class: "btn sm", href: "#/agenci/" + encodeURIComponent(t.used_by_agent_id) }, "Otwórz komputer"))));
        }
      }
      if (t.revoked_at) rows.push(tkv("Unieważniony", fmtDate(t.revoked_at)));
      info("Token rejestracji — podgląd",
        h("p", { class: "muted" }, "Plaintext tokenu nie jest przechowywany po utworzeniu — poniżej metadane."),
        h("table", { class: "kv" }, h("tbody", {}, rows)));
    };
    const tokenActions = (t) => {
      const btns = [];
      if (t.used_at || t.revoked_at || isExpired(t)) {
        btns.push(h("button", { class: "btn sm", type: "button", onclick: () => showToken(t) }, "Podgląd"));
      }
      if (!t.revoked_at && !t.used_at && !isExpired(t)) {
        btns.push(h("button", { class: "btn sm danger", type: "button", onclick: () => withTotp("Unieważnij token", t.description || t.id,
          (code) => api("POST", "/enrollment-tokens/" + t.id + "/revoke", { totp_code: code })).then((ok) => ok && render()) }, "Unieważnij"));
      }
      if (t.revoked_at || isExpired(t)) {
        btns.push(h("button", { class: "btn sm danger", type: "button", onclick: async () => {
          const conf = await ask("Usuń token", [
            { text: `Usunąć wpis tokenu „${t.description || t.id.slice(0, 8)}” (${t.revoked_at ? "unieważniony" : "wygasły"})?` },
          ], "Usuń");
          if (!conf) return;
          try {
            await api("DELETE", "/enrollment-tokens/" + t.id, {});
            render();
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Usuń"));
      }
      return btns.length ? h("span", { class: "row-actions" }, ...btns) : null;
    };
    return h("section", { class: "card" }, h("h2", {}, "Tokeny rejestracji agentów"), form,
      h("p", { class: "note" }, "Użyte tokeny — podgląd (host, data). Wygasłe / unieważnione — można usunąć z listy. Aktywne — tylko unieważnienie."),
      table(["Utworzono", "Klient", "Opis", "Wygasa", "Użyty przez", "Utworzył", "Status", ""], (r.tokens || []).map((t) => h("tr", {},
        h("td", {}, fmtDate(t.created_at)),
        h("td", {}, t.tenant),
        h("td", {}, t.description || "—"),
        h("td", {}, fmtDate(t.expires_at)),
        h("td", {}, t.used_at
          ? h("span", {}, t.used_by_hostname
            ? h("a", { class: "mono", href: "#/agenci/" + encodeURIComponent(t.used_by_agent_id || "") }, t.used_by_hostname)
            : "—",
            h("div", { class: "muted" }, ago(t.used_at)))
          : "—"),
        h("td", { class: "muted" }, t.created_by),
        h("td", {}, st(t)),
        h("td", {}, tokenActions(t)))), "Brak tokenów."));
  }

  // ---------- Sieć ----------
  function viewNetwork() {
    return loadInto(async () => {
      const [sites, devices, alerts, agentsRes, discovery] = await Promise.all([
        api("GET", "/network/sites"),
        api("GET", "/network/devices"),
        api("GET", "/network/alerts"),
        api("GET", "/agents").catch(() => ({ agents: [] })),
        api("GET", "/network/discovery").catch(() => ({ agents_with_agent: [], hosts_without_agent: [] })),
      ]);
      const siteList = sites.sites || [];
      const selected = state.route.split("/")[1] || (siteList[0] && siteList[0].id) || "";
      let map = { devices: [], layout: {} };
      if (selected) {
        try { map = await api("GET", "/network/sites/" + selected + "/map"); } catch (_) { /* ignore */ }
      }
      const layout = (map.layout && typeof map.layout === "object") ? map.layout : {};
      const ipInCidrs = (ip, cidrs) => {
        if (!ip || !(cidrs || []).length) return false;
        const parts = ip.split(".").map(Number);
        if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
        const ipn = ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
        return cidrs.some((c) => {
          const m = String(c || "").trim().match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
          if (!m) return false;
          const bits = Number(m[5]);
          if (bits < 0 || bits > 32) return false;
          const base = ((Number(m[1]) << 24) >>> 0) + (Number(m[2]) << 16) + (Number(m[3]) << 8) + Number(m[4]);
          const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
          return (ipn & mask) === (base & mask);
        });
      };
      const agentsLive = (agentsRes.agents || []).filter((a) => a.status !== "revoked");
      const agentOptsFor = (cidrs) => {
        const ranked = agentsLive.slice().sort((a, b) => {
          const ain = ipInCidrs(a.last_ip, cidrs) ? 0 : 1;
          const bin = ipInCidrs(b.last_ip, cidrs) ? 0 : 1;
          if (ain !== bin) return ain - bin;
          if (!!b.online !== !!a.online) return b.online ? 1 : -1;
          return (a.hostname || "").localeCompare(b.hostname || "", "pl");
        });
        return ranked.map((a) => {
          const inNet = ipInCidrs(a.last_ip, cidrs);
          return [a.id, `${a.hostname || a.id.slice(0, 8)} (${a.last_ip || "brak IP"})${inNet ? " · w CIDR" : ""}${a.online ? " · online" : ""}`];
        });
      };
      const agentOpts = [["panel", "Panel (ten serwer) · TCP"]].concat(agentOptsFor([]));
      const probeLabel = (id) => {
        if (!id) return "Panel";
        const a = agentsLive.find((x) => x.id === id);
        return a ? (a.hostname || id.slice(0, 8)) : id.slice(0, 8);
      };
      const create = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        let clients = { clients: [], branches: [] };
        try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
        const tenantOpts = (clients.clients || []).map((c) => [c.id, c.name]);
        const branchOpts = [["", "— bez oddziału"]].concat((clients.branches || []).map((b) => [b.id, b.tenant + " / " + b.name]));
        const fields = [
          { name: "name", label: "Nazwa", placeholder: "Biuro / VLAN 20" },
          { name: "cidrs", label: "CIDR (przecinki)", placeholder: "192.168.10.0/24" },
          { name: "probe_agent_id", label: "Sonda", options: agentOpts, value: "panel" },
        ];
        if (tenantOpts.length) fields.unshift({ name: "tenant_id", label: "Klient", options: tenantOpts }, { name: "branch_id", label: "Oddział", options: branchOpts });
        fields.push(totpField);
        const a = await ask("Nowa lokalizacja sieci", fields, "Utwórz");
        if (!a) return;
        try {
          const cidrs = (a.cidrs || "").split(",").map((x) => x.trim()).filter(Boolean);
          const probe = (!a.probe_agent_id || a.probe_agent_id === "panel") ? "" : a.probe_agent_id;
          await api("POST", "/network/sites", {
            name: a.name, cidrs,
            probe_agent_id: probe, tenant_id: a.tenant_id || "", branch_id: a.branch_id || "", totp_code: a.totp_code,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj lokalizację") : null;
      const addDev = can("operator") && selected ? h("button", { class: "btn", onclick: async () => {
        const a = await ask("Dodaj urządzenie", [
          { name: "ip", label: "Adres IP", placeholder: "192.168.10.1" },
          { name: "hostname", label: "Hostname", placeholder: "gw-biuro" },
          totpField,
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/network/devices", { site_id: selected, ip: a.ip, hostname: a.hostname || "", totp_code: a.totp_code });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj urządzenie") : null;
      const siteRows = siteList.map((s) => h("tr", { class: s.id === selected ? "active-row" : "" },
        h("td", {}, h("a", { href: "#/siec/" + s.id }, s.name)), h("td", {}, s.branch || "—"), h("td", { class: "mono" }, (s.cidrs || []).join(", ") || "—"),
        h("td", {}, String(s.up_count != null ? s.up_count : s.device_count) + (s.device_count != null ? " / " + s.device_count : "")),
        h("td", {}, String(s.open_alerts)),
        h("td", {}, s.probe_agent_id
          ? h("span", { class: "mono", title: s.probe_agent_id }, probeLabel(s.probe_agent_id))
          : h("span", { class: "badge ok" }, "Panel")),
        h("td", { class: "muted" }, s.last_probe_at ? ago(s.last_probe_at) : "—"),
        h("td", {}, s.enabled ? h("span", { class: "badge ok" }, "aktywna") : h("span", { class: "badge" }, "wył.")),
        h("td", {}, h("span", { class: "row-actions" },
          can("admin") ? h("button", { class: "btn sm", onclick: async () => {
            const opts = [["panel", "Panel (ten serwer) · TCP"]].concat(agentOptsFor(s.cidrs || []));
            const a = await ask("Edytuj lokalizację " + s.name, [
              { name: "name", label: "Nazwa", value: s.name },
              { name: "cidrs", label: "CIDR (przecinki)", value: (s.cidrs || []).join(", ") },
              { name: "probe_agent_id", label: "Sonda", options: opts, value: s.probe_agent_id || "panel" },
              totpField,
            ], "Zapisz");
            if (!a) return;
            try {
              const probe = (!a.probe_agent_id || a.probe_agent_id === "panel") ? "" : a.probe_agent_id;
              await api("PATCH", "/network/sites/" + s.id, {
                name: a.name,
                cidrs: (a.cidrs || "").split(",").map((x) => x.trim()).filter(Boolean),
                probe_agent_id: probe,
                totp_code: a.totp_code,
              });
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Edytuj") : null,
          can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
            const opts = [["panel", "Panel (ten serwer) · TCP — gdy panel jest w tej sieci"]].concat(agentOptsFor(s.cidrs || []));
            const preferred = s.probe_agent_id || "panel";
            const fields = [
              { text: `${s.name}: domyślnie sonda z panelu (TCP do hostów z CIDR). Agent tylko gdy panel nie widzi tej sieci (oddział zdalny).` },
              { name: "probe_agent_id", label: "Sonda", options: opts, value: preferred },
              totpField,
            ];
            const a = await ask("Uruchom sondę sieci", fields, "Uruchom");
            if (!a) return;
            try {
              const res = await api("POST", "/network/sites/" + s.id + "/probe", {
                totp_code: a.totp_code,
                probe_agent_id: a.probe_agent_id || "panel",
                persist: true,
              });
              info(res.source === "panel" ? "Sonda (panel)" : "Sonda (agent)",
                h("p", {}, res.note || `Cele: ${res.targets || "?"}`),
                res.async ? h("p", { class: "muted" }, "Skan CIDR trwa w tle — odśwież widok za 1–2 minuty.") : null);
              setTimeout(render, res.async ? 2500 : 800);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Sonda") : null))));
      const mapNodes = {};
      const mapDevs = map.devices || [];
      const canEditMap = can("operator") && !!selected;
      // Spread new devices without saved coords so they don't stack on top of each other.
      const taken = new Set(Object.keys(layout).filter((id) => layout[id] && layout[id].x != null).map((id) => {
        const p = layout[id];
        return Math.round(p.x) + ":" + Math.round(p.y);
      }));
      const nextSlot = (i) => {
        for (let n = i; n < i + 64; n++) {
          const x = 10 + (n % 7) * 13;
          const y = 14 + Math.floor(n / 7) * 16;
          const key = Math.round(x) + ":" + Math.round(y);
          if (!taken.has(key)) { taken.add(key); return { x, y }; }
        }
        return { x: 50, y: 50 };
      };
      const mapBox = h("div", { class: "net-map" + (canEditMap ? "" : " readonly") },
        mapDevs.length
          ? mapDevs.map((d, i) => {
            const saved = layout[d.id] || {};
            const pos = (saved.x != null && saved.y != null) ? { x: saved.x, y: saved.y } : nextSlot(i);
            mapNodes[d.id] = { x: pos.x, y: pos.y };
            return h("div", {
              class: "net-node" + (d.has_agent ? " has-agent" : "") + (canEditMap ? "" : " locked"),
              "data-id": d.id,
              title: (d.hostname || d.ip) + (d.has_agent ? " (agent)" : " (bez agenta)") + (canEditMap ? " — przeciągnij" : ""),
              style: `left:${pos.x}%;top:${pos.y}%`,
            },
              h("div", { class: "net-dot " + (d.status === "up" ? "ok" : d.status === "down" ? "hot" : "") + (d.has_agent ? " agent" : "") }),
              h("div", { class: "mono net-label" }, d.hostname || d.ip));
          })
          : h("div", { class: "net-map-empty" },
              h("p", {}, "Mapa jest pusta — brak urządzeń w tej lokalizacji."),
              h("p", { class: "muted" }, "Dodaj lokalizację z CIDR (automatycznie pojawia się gateway .1), uruchom ", h("b", {}, "Sondę"), " z przypisanym agentem albo ", h("b", {}, "Dodaj urządzenie"), " ręcznie.")));
      if (canEditMap && mapDevs.length) {
        let drag = null;
        const clampPos = (clientX, clientY) => {
          const box = mapBox.getBoundingClientRect();
          if (box.width < 1 || box.height < 1) return null;
          return {
            x: Math.round(Math.max(3, Math.min(97, ((clientX - box.left) / box.width) * 100)) * 10) / 10,
            y: Math.round(Math.max(5, Math.min(95, ((clientY - box.top) / box.height) * 100)) * 10) / 10,
          };
        };
        mapBox.addEventListener("pointerdown", (ev) => {
          if (ev.button != null && ev.button !== 0) return;
          const node = ev.target.closest(".net-node");
          if (!node || !mapBox.contains(node)) return;
          ev.preventDefault();
          node.setPointerCapture(ev.pointerId);
          drag = { el: node, id: node.getAttribute("data-id"), moved: false };
          node.classList.add("dragging");
        });
        mapBox.addEventListener("pointermove", (ev) => {
          if (!drag) return;
          const pos = clampPos(ev.clientX, ev.clientY);
          if (!pos || !drag.id) return;
          drag.moved = true;
          mapNodes[drag.id] = pos;
          drag.el.style.left = pos.x + "%";
          drag.el.style.top = pos.y + "%";
          mapBox.classList.add("dirty");
        });
        const endDrag = () => {
          if (!drag) return;
          drag.el.classList.remove("dragging");
          drag = null;
        };
        mapBox.addEventListener("pointerup", endDrag);
        mapBox.addEventListener("pointercancel", endDrag);
        mapBox.addEventListener("lostpointercapture", endDrag);
      }
      const saveMap = canEditMap ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        try {
          await api("PUT", "/network/sites/" + selected + "/map", { nodes: mapNodes });
          mapBox.classList.remove("dirty");
          info("Mapa", h("p", {}, "Układ zapisany."));
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz układ mapy") : null;
      const discAgents = discovery.agents_with_agent || [];
      const discMissing = (discovery.hosts_without_agent || []).filter((d) => !selected || d.site_id === selected);
      const host = location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname;
      const srv = `https://${host}:8443`;
      shell(h("div", {},
        h("div", { class: "page-head" }, h("h1", {}, "Sieć"), h("div", { class: "row-actions" }, addDev, create)),
        h("section", { class: "card" }, h("h2", {}, "Lokalizacje"),
          h("p", { class: "note" }, "Odkrywanie ciągłe: panel/agent skanuje cały CIDR (nie tylko znane IP), domyślnie co 5 min. Ręczna „Sonda” uruchamia skan od razu."),
          table(["Nazwa", "Oddział", "CIDR", "Up / wszystkie", "Alerty", "Sonda", "Ostatni skan", "Status", ""], siteRows, "Brak lokalizacji — dodaj pierwszą.")),
        h("section", { class: "card mt" }, h("h2", {}, "Mapa", h("span", { class: "net-map-toolbar" }, saveMap)), mapBox,
          h("p", { class: "note" }, canEditMap
            ? "Przeciągnij węzły myszą (lub palcem), potem „Zapisz układ mapy”. Zielona obwódka = host z agentem. Status z ostatniej sondy."
            : "Podgląd mapy (tylko odczyt). Zielona obwódka = host z agentem.")),
        h("section", { class: "card mt" }, h("h2", {}, "Discovery — agenci vs hosty bez agenta"),
          h("p", { class: "muted" }, "Porównanie agentów zapisanych w panelu z hostami odkrytymi w lokalizacjach (sonda / ręczne IP). Na hostach bez agenta zainstaluj MSI z zakładki Agenci."),
          h("div", { class: "cols" },
            h("div", {},
              h("h3", {}, `Agenci zainstalowani (${discAgents.length})`),
              table(["Host", "IP", "Status", "Wersja"], discAgents.map((a) => h("tr", {},
                h("td", {}, a.hostname || "—"), h("td", { class: "mono" }, a.last_ip || "—"),
                h("td", {}, a.online ? h("span", { class: "badge ok" }, "online") : h("span", { class: "badge" }, a.status || "offline")),
                h("td", { class: "mono" }, a.agent_version || "—"))), "Brak agentów.")),
            h("div", {},
              h("h3", {}, `Hosty bez agenta (${discMissing.length})`),
              table(["IP", "Host", "Lokalizacja", "Status", ""], discMissing.map((d) => h("tr", {},
                h("td", { class: "mono" }, d.ip), h("td", {}, d.hostname || "—"), h("td", {}, d.site || "—"),
                h("td", {}, h("span", { class: "badge warn" }, d.status || "unknown")),
                h("td", {}, can("admin") ? h("a", { class: "btn sm", href: "#/agenci", title: "Pobierz MSI i zainstaluj na tym IP" }, "Instaluj") : null))),
                "Brak hostów bez agenta (uruchom Sondę albo dodaj urządzenia)."))),
          h("div", { class: "secret mono" },
`# Przyklad instalacji na hoscie bez agenta (Administrator):
msiexec /i ArNetAgent-0.5.0-x64.msi /qn SERVER_URL=${srv} ENROLL_TOKEN=arnet-enr-XXXX`)),
        h("section", { class: "card mt" }, h("h2", {}, "Urządzenia"),
          table(["IP", "Host", "Typ", "Agent", "Status", "Ostatnio"], (devices.devices || []).filter((d) => !selected || d.site_id === selected).map((d) => h("tr", {},
            h("td", { class: "mono" }, d.ip), h("td", {}, d.hostname || "—"), h("td", {}, d.device_type),
            h("td", {}, d.has_agent ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge warn" }, "nie")),
            h("td", {}, h("span", { class: "badge " + (d.status === "up" ? "ok" : d.status === "down" ? "hot" : "warn") }, d.status)), h("td", {}, fmtDate(d.last_seen_at)))), "Brak urządzeń.")),
        h("section", { class: "card mt" }, h("h2", {}, "Alerty sieci"),
          table(["Czas", "Ważność", "Tytuł", "Status", ""], (alerts.alerts || []).map((a) => h("tr", {},
            h("td", {}, fmtDate(a.created_at)), h("td", {}, a.severity), h("td", {}, a.title), h("td", {}, a.status),
            h("td", {}, can("operator") && a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/network/alerts/" + a.id + "/ack", {})) }, "Ack") : null))), "Brak otwartych alertów."))));
    });
  }

  // ---------- Zdarzenia ----------
  const evState = { event_id: "", host: "", hours: "24", alerts: "" };
  function viewEvents() {
    return loadInto(async () => {
      const qs = new URLSearchParams({ hours: evState.hours, event_id: evState.event_id || "0", host: evState.host });
      const [ev, al, agentsRes] = await Promise.all([
        api("GET", "/security-events?" + qs),
        api("GET", "/alerts?status=" + (evState.alerts || "")),
        api("GET", "/agents").catch(() => ({ agents: [] })),
      ]);
      const eid = sel([["", "Wszystkie zdarzenia"]].concat(Object.entries(EVENT_NAMES).map(([k, v]) => [k, k + " — " + v])), evState.event_id);
      const fromAgents = (agentsRes.agents || []).map((a) => a.hostname).filter(Boolean);
      const fromEvents = (ev.items || []).map((e) => e.host).filter(Boolean);
      const fromAlerts = (al.items || []).map((a) => a.host).filter(Boolean);
      const hostNames = [...new Set(fromAgents.concat(fromEvents, fromAlerts))].sort((a, b) => a.localeCompare(b, "pl"));
      const hostOpts = [["", "Wszystkie hosty"]].concat(hostNames.map((n) => [n, n]));
      // Keep current filter even if not in the known list (typed / offline hosts).
      if (evState.host && !hostNames.includes(evState.host)) hostOpts.push([evState.host, evState.host + " (filtr)"]);
      const host = sel(hostOpts, evState.host);
      host.setAttribute("aria-label", "Host");
      const hours = sel([["24", "24 h"], ["168", "7 dni"], ["720", "30 dni"]], evState.hours);
      const filt = h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); Object.assign(evState, { event_id: eid.value, host: host.value.trim(), hours: hours.value }); render(); } },
        eid, host, hours, h("button", { class: "btn", type: "submit" }, "Filtruj"));
      const chips = h("div", { class: "chips" }, ev.stats.length ? ev.stats.map((s) => h("button", { class: "chip" + (String(s.event_id) === evState.event_id ? " active" : "") + ([1102, 4740, 4720, 4732].includes(s.event_id) ? " hot" : ""),
        onclick: () => { evState.event_id = String(s.event_id) === evState.event_id ? "" : String(s.event_id); render(); } }, h("b", {}, String(s.count)), " ", s.event_id + " " + (EVENT_NAMES[s.event_id] || ""))) : h("span", { class: "muted" }, "Brak zdarzeń w okresie."));
      const top = h("section", { class: "card" }, h("h2", {}, "Najczęstsze źródła nieudanych logowań"),
        table(["Adres IP", "Liczba 4625"], ev.top_sources.map((t) => h("tr", {}, h("td", { class: "mono" }, t.ip), h("td", {}, String(t.count)))), "Brak nieudanych logowań."));
      const alertTabs = h("div", { class: "tabs" }, [["", "Aktywne"], ["closed", "Zamknięte"], ["all", "Wszystkie"]].map(([v, l]) =>
        h("a", { href: "#/zdarzenia", class: evState.alerts === v ? "active" : "", onclick: (e) => { e.preventDefault(); evState.alerts = v; render(); } }, l)));
      const alerts = h("section", { class: "card" }, h("h2", {}, "Alerty", alertTabs),
        table(["Czas", "Ważność", "Tytuł", "Host", "Status", "Potwierdził", ""], al.items.map((a) => h("tr", {}, h("td", {}, fmtDate(a.created_at)), h("td", {}, sevBadge(a.severity)),
          h("td", {}, a.title), h("td", { class: "mono" }, a.host), h("td", {}, h("span", { class: "badge " + (a.status === "open" ? "hot" : a.status === "ack" ? "warn" : "") }, { open: "otwarty", ack: "potwierdzony", closed: "zamknięty" }[a.status])),
          h("td", { class: "muted" }, a.ack_by || "—"),
          h("td", {}, can("operator") && a.status !== "closed" ? h("span", {}, a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/alerts/" + a.id + "/ack", {})) }, "Potwierdź") : null, " ",
            h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/alerts/" + a.id + "/close", {})) }, "Zamknij")) : null))), "Brak alertów."));
      const evTable = h("section", { class: "card" }, h("h2", {}, `Zdarzenia bezpieczeństwa (${ev.total}${ev.total > ev.items.length ? ", pokazano " + ev.items.length : ""})`), filt, chips,
        h("div", { class: "scroll" }, table(["Czas", "Klient", "Host", "Zdarzenie", "Konto", "Źródło", "Typ logowania"], ev.items.map((e) => h("tr", {}, h("td", {}, fmtDate(e.time_created)), h("td", {}, e.client), h("td", { class: "mono" }, e.host),
          h("td", {}, h("span", { class: "badge " + ([1102].includes(e.event_id) ? "critical" : [4740, 4720, 4732].includes(e.event_id) ? "high" : e.event_id === 4625 ? "warn" : "info") }, String(e.event_id)), " ", EVENT_NAMES[e.event_id] || ""),
          h("td", { class: "mono" }, e.account || "—"), h("td", { class: "mono" }, e.source_ip || "—"), h("td", {}, e.logon_type ? (LOGON_TYPES[e.logon_type] || e.logon_type) + " (" + e.logon_type + ")" : "—"))),
          "Brak zdarzeń dla wybranych filtrów. Telemetria Event Log pochodzi z agentów Windows (F2/F3).")));
      shell(h("div", { class: "stack" }, pageHead("Zdarzenia bezpieczeństwa", "Security Event Log: 4624/4625/4740/4672/4720/4732/1102 · reguły: brute force, RDP spoza allowlist, czyszczenie logu"),
        alerts, h("div", { class: "cols" }, evTable, top)));
    });
  }

  // ---------- Kopie ----------
  function fmtDur(min) { if (min >= 999999) return "nigdy"; if (min < 60) return min + " min"; if (min < 2880) return Math.round(min / 60) + " h"; return Math.round(min / 1440) + " dni"; }
  function viewBackups() {
    return loadInto(async () => {
      const r = await api("GET", "/backups/jobs");
      const pct = r.total ? (r.in_rpo * 100 / r.total) : 0;
      const rows = r.jobs.map((j) => {
        const ratio = Math.min(200, j.drift_minutes * 100 / Math.max(1, j.rpo_minutes));
        const bar = h("div", { class: "bar" + (j.in_rpo ? "" : " hot") }, h("i")); bar.firstChild.style.width = Math.min(100, ratio / 2) + "%";
        return h("tr", {}, h("td", {}, j.name), h("td", { class: "mono" }, j.type), h("td", {}, fmtDate(j.last_run_at)), h("td", {}, fmtDate(j.last_success_at)),
          h("td", {}, h("span", { class: "badge " + (j.last_status === "successful" ? "ok" : "hot") }, j.last_status || "—")),
          h("td", {}, fmtDur(j.drift_minutes) + " / RPO " + fmtDur(j.rpo_minutes), bar), h("td", {}, j.in_rpo ? h("span", { class: "badge ok" }, "w RPO") : h("span", { class: "badge hot" }, "przekroczone")));
      });
      const parts = [pageHead("Kopie zapasowe (Nakivo)", r.connector_status),
        h("div", { class: "kpis" }, kpi("SLA kopii", r.total ? pct.toFixed(1) + "%" : "—", `${r.in_rpo}/${r.total} jobów w RPO`, pct < 95 && r.total ? "warn" : "ok", pct),
          kpi("Joby", String(r.total), "monitorowane joby Nakivo", "ok"), kpi("Przekroczone RPO", String(r.total - r.in_rpo), "wymagają reakcji", r.total - r.in_rpo ? "hot" : "ok")),
        h("section", { class: "card" }, h("h2", {}, "Joby i dryf RPO"), table(["Job", "Typ", "Ostatnie uruchomienie", "Ostatni sukces", "Status", "Dryf RPO", ""], rows,
          "Brak jobów. Po konfiguracji połączenia z Nakivo Director (F4) joby pojawią się automatycznie."))];
      parts.push(await nakivoCard(r.nakivo));
      shell(h("div", { class: "stack" }, parts));
    });
  }
  async function nakivoCard(conn) {
    const c = conn || {};
    const status = h("p", { class: "note" }, conn ? `Zapisano ${fmtDate(c.updated_at)} · hasło: ${c.secret_set ? "ustawione (write-only)" : "brak"} · ${c.last_error || ""}` : "Połączenie nieskonfigurowane.");
    if (!can("admin")) return h("section", { class: "card" }, h("h2", {}, "Połączenie z Nakivo Director"), status, conn ? h("p", { class: "mono" }, c.base_url + " · " + c.username) : null);
    const url = inp({ placeholder: "https://nakivo.firma.local:4443", value: c.base_url || "" });
    const user = inp({ placeholder: "svc_arnet_ro", value: c.username || "", autocomplete: "off" });
    const pass = inp({ type: "password", placeholder: c.secret_set ? "•••••• (pozostaw puste = bez zmian)" : "hasło konta serwisowego", autocomplete: "new-password" });
    const fp = inp({ placeholder: "AA:BB:… (SHA-256 certyfikatu Director)", value: c.tls_fingerprint || "" });
    const form = h("form", { class: "grid2", onsubmit: async (e) => {
      e.preventDefault();
      const ok = await withTotp("Zapis poświadczeń Nakivo", "Hasło zostanie zaszyfrowane (AES-256-GCM) i nigdy nie będzie zwracane przez API.",
        (code) => api("PUT", "/settings/nakivo", { base_url: url.value.trim(), username: user.value.trim(), password: pass.value, tls_fingerprint: fp.value.trim(), totp_code: code }), "Zapisz");
      if (ok) render();
    } }, field("nk-url", "Adres Director (HTTPS)", url), field("nk-user", "Konto serwisowe (odczyt + restore)", user), field("nk-pass", "Hasło (write-only)", pass), field("nk-fp", "Odcisk TLS (pinning)", fp),
      h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Zapisz połączenie")));
    const sync = conn && c.secret_set ? h("button", { class: "btn", onclick: () => withTotp("Synchronizacja Nakivo", c.base_url,
      (code) => api("POST", "/settings/nakivo/sync", { totp_code: code }), "Synchronizuj").then((ok) => ok && render()) }, "Synchronizuj joby") : null;
    const report = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
      try {
        const res = await fetch("/api/v1/reports", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
          body: JSON.stringify({ kind: "backup_rpo", format: "csv" }) });
        if (!res.ok) throw new Error("Raport: HTTP " + res.status);
        const blob = await res.blob();
        const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "backup-rpo.csv"; a.click();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Raport RPO (CSV)") : null;
    return h("section", { class: "card" }, h("h2", {}, "Połączenie z Nakivo Director"), status, form, h("div", { class: "row-actions mt" }, sync, report));
  }

  // ---------- Aktualizacje ----------
  function viewUpdates() {
    const tab = state.route.split("/")[1] || "kb";
    const updTabs = isClient()
      ? [["kb", "Brakujące KB"], ["plany", "Plany (podgląd)"]]
      : [["kb", "Brakujące KB"], ["plany", "Plany aktualizacji"], ["harmonogramy", "Harmonogramy"], ["ota", "Agenci (OTA)"]];
    const tabs = subTabs("aktualizacje", updTabs, tab);
    return loadInto(async () => {
      let body;
      if (tab === "plany") body = await updPlans();
      else if (tab === "harmonogramy" && !isClient()) body = await updSchedules();
      else if (tab === "ota" && !isClient()) body = await updOTA();
      else body = await updKB();
      shell(h("div", { class: "stack" }, pageHead("Aktualizacje", isClient()
        ? "Podgląd brakujących KB i planów Twojej organizacji"
        : "Windows Update w wybranym oknie serwisowym (Europe/Warsaw, maks. 12 h) · podpisane komendy"), tabs, body));
    });
  }
  async function updKB() {
    const r = await api("GET", "/patches?missing=1");
    const byHost = {}; const byAgent = {};
    r.items.forEach((p) => {
      byHost[p.host] = (byHost[p.host] || 0) + 1;
      byAgent[p.host] = p.agent_id;
    });
    return h("div", { class: "stack" },
      h("div", { class: "chips" }, Object.entries(byHost).map(([k, v]) => h("span", {
        class: "chip", title: "Otwórz komputer",
        onclick: () => { if (byAgent[k]) location.hash = "#/computers/" + encodeURIComponent(byAgent[k]) + "/patches"; },
      }, h("b", {}, String(v)), " " + k))),
      h("section", { class: "card" }, h("h2", {}, `Brakujące aktualizacje (${r.items.length})`,
        can("operator") ? h("span", { class: "row-actions" },
          h("a", { class: "btn sm primary", href: "#/aktualizacje/plany" }, "Zaplanuj instalację")) : null),
        table(["Klient", "Host", "KB", "Tytuł", "Klasyfikacja", "Ważność", "Restart", "Wykryto", ""], r.items.map((p) => h("tr", {},
          h("td", {}, p.client),
          h("td", { class: "mono" }, h("a", { href: "#/computers/" + encodeURIComponent(p.agent_id) + "/patches" }, p.host)),
          h("td", { class: "mono" }, p.kb), h("td", {}, p.title), h("td", {}, p.classification),
          h("td", {}, sevBadge(p.severity)),
          h("td", {}, p.reboot_required ? h("span", { class: "badge warn" }, "wymagany") : "—"),
          h("td", { class: "muted" }, ago(p.detected_at)),
          h("td", {}, wuActions(p.agent_id, p.host, p.kb, "kb")))),
          "Wszystkie hosty są aktualne (lub brak danych z agentów — skan WUA).")));
  }
  async function updPlans() {
    const [plans, ag] = await Promise.all([api("GET", "/updates/plans"), api("GET", "/agents")]);
    const live = ag.agents.filter((a) => a.status !== "revoked");
    const checks = live.map((a) => { const c = h("input", { type: "checkbox", value: a.id, class: "cb" }); return [c, h("label", { class: "check" }, c, ` ${a.hostname} `, h("span", { class: "muted" }, a.client + (a.missing_kb ? ` · ${a.missing_kb} KB` : "")))]; });
    const mode = sel([["scan", "Skan (lista brakujących KB)"], ["dry_run", "Dry-run (symulacja + szacowany restart)"], ["install", "Instalacja"]], "dry_run");
    const date = inp({ type: "date", value: todayWarsaw() });
    const ws = inp({ type: "time", value: "20:00" }), we = inp({ type: "time", value: "02:00" });
    const kb = inp({ placeholder: "opcjonalnie: KB5044284, KB5043050" });
    const reboot = h("input", { type: "checkbox", id: "up-reboot" });
    const note = inp({ placeholder: "np. zgłoszenie #1234" });
    const err = h("p", { class: "err" });
    const form = h("form", { class: "stack", onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      const ids = checks.filter(([c]) => c.checked).map(([c]) => c.value);
      try {
        await api("POST", "/updates/plans", { agent_ids: ids, mode: mode.value, window_date: date.value, window_start: ws.value, window_end: we.value, kb_filter: kb.value, allow_reboot: reboot.checked, note: note.value });
        render();
      } catch (ex) { err.textContent = ex.message; }
    } }, h("div", { class: "hosts-pick" }, checks.map(([, l]) => l)),
      h("div", { class: "grid4" }, field("up-mode", "Tryb", mode), field("up-date", "Data", date), field("up-ws", "Od", ws), field("up-we", "Do", we)),
      h("div", { class: "row-actions" },
        h("button", { type: "button", class: "btn sm", onclick: () => setWindowNow(date, ws, we, 2), title: "Ustaw datę/godzinę na teraz (Europe/Warsaw) + 2 h" }, "Okno: teraz (+2 h)"),
        h("button", { type: "button", class: "btn sm", onclick: () => { date.value = todayWarsaw(); ws.value = "20:00"; we.value = "02:00"; }, title: "Domyślne okno nocne" }, "Okno: 20:00–02:00")),
      h("div", { class: "grid2" }, field("up-kb", "Filtr KB", kb), field("up-note", "Notatka", note)),
      h("label", { class: "check" }, reboot, " Zezwól na restart (tylko tryb instalacji, w oknie)"), err,
      h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Utwórz plan")));
    const stB = (s) => h("span", { class: "badge " + ({ pending_confirm: "warn", scheduled: "info", succeeded: "ok", failed: "hot", cancelled: "" }[s] || "") },
      { pending_confirm: "czeka na potwierdzenie", scheduled: "zaplanowany", running: "w toku", succeeded: "sukces", failed: "błąd", cancelled: "anulowany" }[s] || s);
    const rows = plans.items.map((p) => h("tr", {}, h("td", {}, fmtDate(p.created_at)), h("td", {}, { scan: "skan", dry_run: "dry-run", install: "instalacja" }[p.mode]),
      h("td", { class: "mono" }, p.hosts.join(", ")), h("td", {}, `${p.window_date} ${p.window_start}–${p.window_end}`), h("td", {}, p.allow_reboot ? "tak" : "nie"),
      h("td", { class: "muted" }, p.requested_by), h("td", {}, stB(p.status), p.confirmed_by ? h("div", { class: "muted" }, "✓ " + p.confirmed_by) : null),
      h("td", {}, can("operator") && ["pending_confirm", "scheduled", "running"].includes(p.status) ? h("span", {},
        p.status === "pending_confirm" ? h("button", { class: "btn sm primary", onclick: () => withTotp("Potwierdź plan aktualizacji", `${p.mode} · ${p.hosts.length} host(ów) · ${p.window_date} ${p.window_start}–${p.window_end}`,
          (code) => api("POST", "/updates/plans/" + p.id + "/confirm", { totp_code: code }), "Potwierdź").then((ok) => ok && render()) }, "Potwierdź") : null, " ",
        p.status === "scheduled" ? h("button", { class: "btn sm primary", onclick: () => withTotp("Wyślij komendy WU", p.mode + " → agenci",
          (code) => api("POST", "/updates/plans/" + p.id + "/dispatch", { totp_code: code }), "Wyślij").then((ok) => ok && render()) }, "Wyślij do agentów") : null, " ",
        ["pending_confirm", "scheduled"].includes(p.status) ? h("button", { class: "btn sm danger", onclick: () => act(() => api("POST", "/updates/plans/" + p.id + "/cancel", {})) }, "Anuluj") : null) : null)));
    return h("div", { class: "stack" },
      can("operator") ? h("section", { class: "card" }, h("h2", {}, "Nowy plan aktualizacji"), live.length ? form : h("div", { class: "empty" }, "Brak agentów — plan wymaga co najmniej jednego hosta.")) : null,
      h("section", { class: "card" }, h("h2", {}, "Plany"), table(["Utworzono", "Tryb", "Hosty", "Okno", "Restart", "Zlecił", "Status", ""], rows, "Brak planów.")),
      h("p", { class: "note" }, "Po potwierdzeniu „Wyślij do agentów” ustawia not_before na początek okna serwisowego (Europe/Warsaw). Komendy są podpisane ECDSA P-256."));
  }
  async function updSchedules() {
    const r = await api("GET", "/updates/schedules");
    const form = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
      const a = await ask("Harmonogram WU", [
        { name: "name", label: "Nazwa", placeholder: "Nocny skan" },
        { name: "cron_expr", label: "Cron", placeholder: "0 20 * * 1-5" },
        { name: "mode", label: "Tryb (scan|install)", placeholder: "scan" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      try {
        await api("POST", "/updates/schedules", { name: a.name, cron_expr: a.cron_expr || "0 20 * * 1-5", mode: a.mode || "scan", agent_ids: [], totp_code: a.totp_code });
        render();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Nowy harmonogram") : null;
    return h("div", { class: "stack" },
      h("section", { class: "card" }, h("h2", {}, "Harmonogramy", form),
        table(["Nazwa", "Cron", "Tryb", "Okno", "Restart", "Ostatnio", ""], (r.schedules || []).map((s) => h("tr", {},
          h("td", {}, s.name), h("td", { class: "mono" }, s.cron_expr), h("td", {}, s.mode),
          h("td", {}, s.window_start + "–" + s.window_end), h("td", {}, s.allow_reboot ? "tak" : "nie"),
          h("td", {}, fmtDate(s.last_run_at)), h("td", {}, s.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge" }, "off")))),
          "Brak harmonogramów."),
        h("p", { class: "note" }, "Worker serwera sprawdza cron co minutę (Europe/Warsaw) i w oknie czasowym kolejkuje wu_scan / wu_install do agentów.")));
  }
  async function updOTA() {
    const [r, ro] = await Promise.all([api("GET", "/agent-updates"), api("GET", "/agent-rollouts")]);
    const outdated = (r.matrix || []).filter((a) => a.outdated && a.status !== "revoked");
    const target = r.package_latest || r.latest || "—";
    const updateOne = (a) => withTotp("Aktualizuj agenta",
      `${a.hostname}: ${a.agent_version || "?"} → ${target}. Wymagany agent ≥ 0.4.3 i ZIP.sig.`,
      async (code) => {
        const res = await api("POST", "/agents/" + encodeURIComponent(a.id) + "/update", { totp_code: code });
        info("Aktualizacja zlecona", h("p", {}, `${res.hostname}: ${res.from_version || "?"} → ${res.target_version}`), h("p", { class: "muted" }, res.note || ""));
      }).then((ok) => ok && setTimeout(render, 500));
    const updateAll = can("admin") && outdated.length ? h("button", { class: "btn primary", onclick: () => withTotp("Aktualizuj wymagających",
      `Zleć self_update dla ${outdated.length} agent(ów) → ${target}. Hosty < 0.4.3 zostaną pominięte.`,
      async (code) => {
        const res = await api("POST", "/agents/update-outdated", { totp_code: code });
        const qn = (res.queued || []).length, sk = (res.skipped || []).length;
        info("Aktualizacja agentów",
          h("p", {}, `Cel: ${res.target_version || "—"} · zlecono: ${qn} · pominięto: ${sk}`),
          qn ? h("ul", {}, res.queued.map((x) => h("li", { class: "mono" }, `${x.hostname}: ${x.from_version} → ${x.target_version}`))) : null,
          sk ? h("p", { class: "muted" }, "Pominięte: " + res.skipped.map((x) => `${x.hostname} (${x.reason})`).join("; ")) : null);
      }).then((ok) => ok && setTimeout(render, 800)) }, `Aktualizuj wymagających (${outdated.length})`) : null;
    const matrix = table(["Klient", "Host", "Wersja", "Wymagana min.", "Status", ""], r.matrix.map((a) => h("tr", {}, h("td", {}, a.client), h("td", { class: "mono" }, a.hostname),
      h("td", { class: "mono" }, a.agent_version || "—"), h("td", { class: "mono" }, a.min_version),
      h("td", {}, a.status === "revoked" ? h("span", { class: "badge" }, "odwołany") : a.outdated ? h("span", { class: "badge warn" }, "dostępna aktualizacja → " + target) : h("span", { class: "badge ok" }, "aktualny")),
      h("td", {}, can("admin") && a.outdated && a.status !== "revoked" ? h("button", { class: "btn sm primary", onclick: () => updateOne(a) }, "Aktualizuj") : null))), "Brak agentów.");
    const rel = table(["Wersja", "Kanał", "Status", "SHA-256", "Rozmiar", "Wydano", "Agentów"], r.releases.map((x) => h("tr", {}, h("td", { class: "mono" }, x.version), h("td", {}, h("span", { class: "badge " + (x.channel === "canary" ? "warn" : "info") }, x.channel)),
      h("td", {}, x.status), h("td", { class: "mono muted", title: x.sha256 }, x.sha256 ? x.sha256.slice(0, 16) + "…" : "—"), h("td", {}, x.size ? (x.size / 1e6).toFixed(1) + " MB" : "—"), h("td", {}, fmtDate(x.released_at)), h("td", {}, String(x.agents)))),
      "Brak release'ów agenta. Wymagany ZIP + ZIP.sig (ECDSA wydawcy).");
    const pol = table(["Klient", "Min. wersja agenta", "Kanał", ""], r.policies.map((p) => {
      const v = inp({ value: p.min_agent_version, class: "narrow" }); const ch = sel([["stable", "stable"], ["canary", "canary"]], p.channel);
      return h("tr", {}, h("td", {}, p.tenant), h("td", {}, can("admin") ? v : p.min_agent_version), h("td", {}, can("admin") ? ch : p.channel),
        h("td", {}, can("admin") ? h("button", { class: "btn sm", onclick: () => withTotp("Polityka agentów", `${p.tenant}: min ${v.value}, kanał ${ch.value}`,
          (code) => api("PUT", "/settings/agent-policy/" + p.tenant_id, { min_agent_version: v.value.trim(), channel: ch.value, totp_code: code }), "Zapisz").then((ok) => ok && render()) }, "Zapisz") : null));
    }), "Brak klientów.");
    const published = (r.releases || []).filter((x) => x.status === "published");
    const rollCreate = can("admin") && published[0] ? h("button", { class: "btn", onclick: () => withTotp("Rollout canary", published[0].version,
      (code) => api("POST", "/agent-rollouts", { release_id: published[0].id, stage: "canary", start: true, totp_code: code }), "Start canary").then((ok) => ok && render()) }, "Start canary " + published[0].version) : null;
    const rolls = table(["Wersja", "Etap", "%", "Status", "Fail", "Poprzednia", ""], (ro.rollouts || []).map((x) => h("tr", {},
      h("td", { class: "mono" }, x.version), h("td", {}, x.stage), h("td", {}, String(x.target_percent)), h("td", {}, x.status),
      h("td", {}, x.failed + "/" + x.agents), h("td", { class: "mono" }, x.previous_version || "—"),
      h("td", {}, can("admin") ? h("span", { class: "row-actions" },
        x.status === "pending" || x.status === "paused" ? h("button", { class: "btn sm primary", onclick: () => withTotp("Start rollout", x.version,
          (code) => api("POST", "/agent-rollouts/" + x.id + "/start", { totp_code: code }), "Start").then((ok) => ok && render()) }, "Start") : null,
        x.status === "running" ? h("button", { class: "btn sm", onclick: () => withTotp("Oceń próg błędów", x.version,
          (code) => api("POST", "/agent-rollouts/" + x.id + "/evaluate", { totp_code: code }), "Oceń").then((ok) => ok && render()) }, "Oceń") : null,
        x.status === "running" || x.status === "paused" ? h("button", { class: "btn sm danger", onclick: () => withTotp("Rollback OTA", x.version,
          (code) => api("POST", "/agent-rollouts/" + x.id + "/rollback", { totp_code: code }), "Rollback").then((ok) => ok && render()) }, "Rollback") : null) : null))),
      "Brak rolloutów.");
    return h("div", { class: "stack" },
      h("section", { class: "card" }, h("h2", {}, "Macierz host × wersja", h("span", { class: "badge info" }, "paczka: " + target), updateAll), matrix,
        h("p", { class: "note" }, "Przycisk „Aktualizuj” zleca podpisaną komendę self_update — agent pobiera ZIP po mTLS w następnym cyklu (~60 s gdy online).")),
      h("section", { class: "card" }, h("h2", {}, "Rollout OTA (canary → staged → full)", rollCreate), rolls),
      h("div", { class: "cols" }, h("section", { class: "card" }, h("h2", {}, "Release'y agenta"), rel), h("section", { class: "card" }, h("h2", {}, "Polityka per klient"), pol)),
      h("p", { class: "note" }, r.note));
  }

  // ---------- Przywracanie ----------
  function viewRestore() {
    return loadInto(async () => {
      const r = await api("GET", "/restore/plans");
      const job = sel(r.jobs.map((j) => [j.id, j.name + (j.last_success_at ? " (ost. sukces " + fmtDate(j.last_success_at) + ")" : "")]), r.jobs[0] && r.jobs[0].id);
      const point = inp({ placeholder: "np. 2026-11-02 23:00 lub ID punktu z Nakivo" });
      const tmode = sel([["alternate", "Lokalizacja alternatywna (zalecane do testów)"], ["original", "Lokalizacja oryginalna (nadpisanie!)"]], "alternate");
      const thost = inp({ placeholder: "np. UG-SQL01-RESTORE" });
      const date = inp({ type: "date", value: todayWarsaw() });
      const ws = inp({ type: "time", value: "21:00" }), we = inp({ type: "time", value: "23:00" });
      const just = h("textarea", { rows: 3, placeholder: "Powód, numer zgłoszenia, zakres (min. 10 znaków)" });
      const err = h("p", { class: "err" });
      const form = h("form", { class: "stack", onsubmit: async (e) => {
        e.preventDefault(); err.textContent = "";
        try {
          await api("POST", "/restore/plans", { job_id: job.value, recovery_point_ref: point.value, target_mode: tmode.value, target_host: thost.value, window_date: date.value, window_start: ws.value, window_end: we.value, justification: just.value });
          render();
        } catch (ex) { err.textContent = ex.message; }
      } }, h("div", { class: "grid2" }, field("rs-job", "1. Job kopii", job), field("rs-point", "2. Punkt przywracania", point)),
        h("div", { class: "grid2" }, field("rs-tmode", "3. Cel", tmode), field("rs-thost", "Host docelowy", thost)),
        h("div", { class: "grid4" }, field("rs-date", "4. Data", date), field("rs-ws", "Od", ws), field("rs-we", "Do", we), h("div")),
        h("div", { class: "row-actions" },
          h("button", { type: "button", class: "btn sm", onclick: () => setWindowNow(date, ws, we, 2) }, "Okno: teraz (+2 h)"),
          h("button", { type: "button", class: "btn sm", onclick: () => { date.value = todayWarsaw(); ws.value = "20:00"; we.value = "02:00"; } }, "Okno: 20:00–02:00")),
        field("rs-just", "5. Uzasadnienie", just), err, h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Wyślij do akceptacji (2 administratorów)")));
      const stB = (s) => h("span", { class: "badge " + ({ pending_approval: "warn", approved: "ok", rejected: "hot", failed: "hot", succeeded: "ok" }[s] || "") },
        { pending_approval: "czeka na akceptację", approved: "zatwierdzony", rejected: "odrzucony", running: "w toku", succeeded: "wykonany", failed: "błąd", cancelled: "anulowany" }[s] || s);
      const rows = r.items.map((p) => {
        const n = (p.approver1 ? 1 : 0) + (p.approver2 ? 1 : 0);
        const mine = p.requested_by_id === state.me.id || p.approver1_id === state.me.id;
        return h("tr", {}, h("td", {}, fmtDate(p.created_at)), h("td", {}, p.job_name), h("td", { class: "mono" }, p.recovery_point_ref),
          h("td", {}, p.target.mode === "alternate" ? "alt.: " + p.target.host : h("span", { class: "badge hot" }, "oryginalna")), h("td", {}, `${p.window_date} ${p.window_start}–${p.window_end}`),
          h("td", { class: "muted" }, p.requested_by, h("div", { class: "small" }, p.justification)), h("td", {}, stB(p.status), h("div", { class: "muted" }, `akceptacje ${n}/2`, p.approver1 ? " · " + p.approver1 : "", p.approver2 ? ", " + p.approver2 : "", p.rejected_by ? " · odrzucił " + p.rejected_by : "")),
          h("td", {}, can("admin") && p.status === "pending_approval" ? h("span", {},
            mine ? h("span", { class: "muted" }, "czeka na innego admina ") : h("button", { class: "btn sm primary", onclick: () => withTotp("Zatwierdź przywracanie", `${p.job_name} → ${p.target.mode === "alternate" ? p.target.host : "lokalizacja oryginalna"}, ${p.window_date} ${p.window_start}–${p.window_end}`,
              (code) => api("POST", "/restore/plans/" + p.id + "/approve", { totp_code: code }), "Zatwierdź").then((ok) => ok && render()) }, "Zatwierdź"), " ",
            h("button", { class: "btn sm danger", onclick: () => withTotp("Odrzuć plan przywracania", p.job_name, (code) => api("POST", "/restore/plans/" + p.id + "/reject", { totp_code: code }), "Odrzuć").then((ok) => ok && render()) }, "Odrzuć")) : null));
      });
      shell(h("div", { class: "stack" }, pageHead("Planer przywracania", "Job → punkt → cel → okno → uzasadnienie → akceptacja dwóch różnych administratorów"),
        can("operator") ? h("section", { class: "card" }, h("h2", {}, "Nowy plan przywracania"), r.jobs.length ? form : h("div", { class: "empty" }, "Brak jobów kopii — skonfiguruj Nakivo w zakładce Kopie.")) : null,
        h("section", { class: "card" }, h("h2", {}, "Plany przywracania"), table(["Utworzono", "Job", "Punkt", "Cel", "Okno", "Zlecił / uzasadnienie", "Status", ""], rows, "Brak planów.")),
        h("p", { class: "note" }, "Zatwierdzony plan zostanie wykonany przez API Nakivo w wyznaczonym oknie — konektor w wersji F4/F5. Każdy krok trafia do audytu.")));
    });
  }

  function errorCard(e) { return h("section", { class: "card" }, h("h2", {}, "Błąd"), h("p", { class: "err" }, e.message)); }

  // ---------- settings ----------
  // Legacy settings deep-links → first-class admin views.
  const SETTINGS_REDIRECT = {
    allowlist: "bezpieczenstwo", klienci: "klienci", uzytkownicy: "uzytkownicy", audyt: "audyt",
  };
  const TABS = [
    ["powiadomienia", "Powiadomienia"], ["raporty", "Raporty"], ["konto", "Moje konto"], ["system", "System"],
  ];

  function adminPage(title, sub, loader) {
    return loadInto(async () => {
      if (!can("admin")) {
        shell(h("div", { class: "stack" }, pageHead(title, "Wymagana rola administratora."),
          h("section", { class: "card" }, h("p", { class: "err" }, "Brak uprawnień."))));
        return;
      }
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      shell(h("div", { class: "stack" }, pageHead(title, sub), body));
      try { await loader(body); }
      catch (e) { body.replaceChildren(errorCard(e)); }
    });
  }
  function viewClientsAdmin() {
    return adminPage("Klienci i oddziały", "Zarządzanie tenantami MSP, oddziałami i loginami klientów (podgląd).", tabClients);
  }
  function viewUsersAdmin() {
    return adminPage("Loginy panelu", "Konta personelu MSP i loginów klientów. Role: admin · operator · readonly · client. (Konta Windows hostów → zakładka Users.)", tabUsers);
  }
  function viewAuditAdmin() {
    return adminPage("Audyt", "Append-only hash chain — krytyczne operacje są zapisywane w łańcuchu.", tabAudit);
  }
  function viewSecurityAdmin() {
    return adminPage("Bezpieczeństwo", "IP allowlist panelu i agentów (fail-closed).", tabAllowlist);
  }

  function viewSettings() {
    const raw = state.route.split("/")[1] || "";
    if (SETTINGS_REDIRECT[raw]) {
      location.hash = "#/" + SETTINGS_REDIRECT[raw];
      return;
    }
    const tab = raw || (can("admin") ? "powiadomienia" : "konto");
    const tabs = h("div", { class: "tabs" }, TABS.filter(([id]) => {
      if (id === "konto") return true;
      if (isClient()) return false;
      if (id === "raporty") return can("operator");
      if (id === "powiadomienia") return can("admin");
      if (id === "system") return can("admin");
      return false;
    }).map(([id, l]) => h("a", { href: "#/ustawienia/" + id, class: tab === id ? "active" : "" }, l)));
    const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
    shell(h("div", { class: "stack" }, pageHead("Ustawienia", isClient() ? "Konto portalu klienta." : "Powiadomienia, raporty i informacje o systemie."), tabs, body));
    const fns = { powiadomienia: tabNotify, raporty: tabReports, konto: tabAccount, system: tabSystem };
    (fns[tab] || tabAccount)(body).catch((e) => body.replaceChildren(errorCard(e)));
  }

  async function tabNotify(body) {
    const r = await api("GET", "/notifications/channels");
    const add = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
      const a = await ask("Nowy kanał powiadomień", [
        { name: "kind", label: "Typ (email|webhook)", placeholder: "email" },
        { name: "name", label: "Nazwa", placeholder: "NOC e-mail" },
        { name: "host", label: "SMTP host / webhook URL", placeholder: "smtp.firma.pl lub https://…" },
        { name: "from", label: "From (e-mail)", placeholder: "panel@firma.pl" },
        { name: "to", label: "Do (przecinki)", placeholder: "soc@firma.pl" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      const kind = (a.kind || "email").toLowerCase();
      const config = kind === "webhook"
        ? { url: a.host }
        : { host: a.host, port: 587, from: a.from, to: (a.to || "").split(",").map((x) => x.trim()).filter(Boolean), tls: true };
      try {
        await api("POST", "/notifications/channels", { kind, name: a.name, config, totp_code: a.totp_code });
        tabNotify(body);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj kanał") : null;
    body.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Kanały powiadomień", add),
      h("p", { class: "note" }, "Hasła SMTP i sekrety webhooków są szyfrowane (AES-GCM) i nigdy nie wracają w API — tylko meta."),
      table(["Nazwa", "Typ", "Meta", "Status", "Utworzono"], (r.channels || []).map((c) => h("tr", {},
        h("td", {}, c.name), h("td", {}, c.kind), h("td", { class: "mono muted" }, JSON.stringify(c.config_meta || {}).slice(0, 80)),
        h("td", {}, c.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge" }, "off")),
        h("td", {}, fmtDate(c.created_at)))), "Brak kanałów.")));
  }

  async function tabReports(body) {
    const kinds = [
      ["patch_compliance", "Zgodność patchy (KB)"],
      ["backup_rpo", "Backup RPO"],
      ["network_uptime", "Sieć — status urządzeń"],
    ];
    const cards = kinds.map(([kind, label]) => h("div", { class: "card" },
      h("h2", {}, label),
      h("div", { class: "row-actions" },
        h("button", { class: "btn primary", onclick: () => downloadReport(kind, "csv") }, "CSV"),
        h("button", { class: "btn", onclick: () => downloadReport(kind, "pdf") }, "PDF"))));
    body.replaceChildren(h("p", { class: "note" }, "Raporty generowane po stronie serwera z bieżących danych PostgreSQL."), h("div", { class: "cols" }, ...cards));
  }

  async function downloadReport(kind, format) {
    try {
      const res = await fetch("/api/v1/reports", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
        body: JSON.stringify({ kind, format }),
      });
      if (!res.ok) {
        let msg = "HTTP " + res.status;
        try { const j = await res.json(); msg = (j.error && j.error.message) || msg; } catch (_) { /* ignore */ }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = kind + "." + format;
      a.click();
    } catch (e) { info("Raport", h("p", { class: "err" }, e.message)); }
  }

  async function tabAllowlist(body) {
    const r = await api("GET", "/settings/ip-allowlist");
    const err = h("p", { class: "err", role: "alert" });
    const scope = h("select", { id: "al-scope" }, h("option", { value: "panel" }, "panel"), h("option", { value: "agent" }, "agent"));
    const cidr = h("input", { id: "al-cidr", placeholder: "np. 203.0.113.10/32" });
    const desc = h("input", { id: "al-desc", placeholder: "np. biuro Szczecin" });
    const add = h("button", { class: "btn primary", type: "submit" }, "Dodaj");
    const form = h("form", { class: "form-row", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = "";
      const a = await ask("Potwierdź zmianę allowlist", [{ text: `Dodanie ${cidr.value} (${scope.value}).` }, totpField]);
      if (!a) return;
      try { await api("POST", "/settings/ip-allowlist", { scope: scope.value, cidr: cidr.value, description: desc.value, totp_code: a.totp_code }); viewSettings(); }
      catch (e) { err.textContent = e.message; }
    } }, h("div", {}, h("label", { for: "al-scope" }, "Zakres"), scope), h("div", {}, h("label", { for: "al-cidr" }, "CIDR / IP"), cidr),
      h("div", {}, h("label", { for: "al-desc" }, "Opis"), desc), add);
    const rows = r.items.map((it) => h("tr", {}, h("td", {}, h("span", { class: "badge info" }, it.scope)), h("td", { class: "mono" }, it.cidr), h("td", {}, it.description),
      h("td", { class: "muted" }, it.created_by), h("td", { class: "muted" }, fmtDate(it.created_at)),
      h("td", {}, h("button", { class: "btn sm danger", onclick: async () => {
        const a = await ask("Usuń wpis allowlist", [{ text: `Usunięcie ${it.cidr} (${it.scope}). Zmiana działa w ciągu ~${r.cache_ttl_sec} s.` }, totpField], "Usuń");
        if (!a) return;
        try { await api("DELETE", "/settings/ip-allowlist/" + encodeURIComponent(it.id), { totp_code: a.totp_code }); viewSettings(); }
        catch (e) { err.textContent = e.message; }
      } }, "Usuń"))));
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Lista dozwolonych adresów IP", h("span", { class: "badge ok" }, "Twój adres: " + r.your_ip)),
        h("p", { class: "note" }, "Fail-closed: pusta lista lub błąd bazy = brak dostępu. Zakres „panel” chroni panel WWW, „agent” — API agentów (8443). Zmiany trafiają do audytu."),
        h("p", { class: "note hot" }, "Warstwa zewnętrzna (Caddy / DOCKER-USER / nftables) ma własną listę z instalatora (.env → ARNET_ALLOWLIST_CIDRS). Nowy adres musi być dozwolony w obu warstwach."),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Zakres", "CIDR", "Opis", "Dodał", "Data", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows))),
        r.items.length ? null : h("div", { class: "empty" }, "Lista pusta — panel jest zablokowany dla wszystkich adresów.")),
      h("section", { class: "card" }, h("h2", {}, "Dodaj wpis"), form, err));
  }

  async function tabClients(body) {
    const r = await api("GET", "/clients");
    const err = h("p", { class: "err", role: "alert" });
    const refresh = () => tabClients(body);
    const addClient = h("button", { class: "btn primary", onclick: async () => {
      const a = await ask("Nowy klient", [
        { name: "name", label: "Nazwa klienta", placeholder: "Acme Sp. z o.o." },
        { name: "slug", label: "Slug (opcjonalnie)", placeholder: "acme" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      try {
        await api("POST", "/clients", { name: a.name, slug: a.slug || "", totp_code: a.totp_code });
        refresh();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj klienta");
    const addBranch = h("button", { class: "btn", onclick: async () => {
      const opts = (r.clients || []).map((c) => [c.id, c.name]);
      if (!opts.length) { info("Brak klientów", h("p", {}, "Najpierw utwórz klienta.")); return; }
      const a = await ask("Nowy oddział", [
        { name: "tenant_id", label: "Klient", options: opts },
        { name: "name", label: "Nazwa oddziału", placeholder: "Oddział Warszawa" },
        { name: "code", label: "Kod", placeholder: "WAW" },
        { name: "city", label: "Miasto", placeholder: "Warszawa" },
        { name: "address", label: "Adres", placeholder: "ul. Przykładowa 1" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      try {
        await api("POST", "/branches", { tenant_id: a.tenant_id, name: a.name, code: a.code, city: a.city, address: a.address, totp_code: a.totp_code });
        refresh();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj oddział");
    const addLogin = h("button", { class: "btn", onclick: async () => {
      const opts = (r.clients || []).map((c) => [c.id, c.name]);
      if (!opts.length) { info("Brak klientów", h("p", {}, "Najpierw utwórz klienta.")); return; }
      const branchOpts = [["", "Cały klient (wszystkie oddziały)"]].concat((r.branches || []).map((b) => [b.id, b.tenant + " / " + b.name]));
      const a = await ask("Konto klienta (podgląd)", [
        { name: "tenant_id", label: "Klient", options: opts },
        { name: "branch_id", label: "Oddział (opcjonalnie)", options: branchOpts },
        { name: "email", label: "E-mail (login)", type: "email", placeholder: "kontakt@klient.pl" },
        { name: "display_name", label: "Nazwa wyświetlana", placeholder: "Jan Kowalski" },
        totpField,
      ], "Utwórz login");
      if (!a) return;
      try {
        const res = await api("POST", "/clients/users", {
          tenant_id: a.tenant_id, branch_id: a.branch_id || "", email: a.email, display_name: a.display_name, totp_code: a.totp_code,
        });
        info("Hasło jednorazowe klienta", h("p", {}, "Przekaż je klientowi bezpiecznym kanałem. Po zalogowaniu skonfiguruje TOTP i ustawi własne hasło. Widzi tylko dane swojego klienta."),
          h("div", { class: "secret mono" }, res.one_time_password));
        refresh();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Utwórz login klienta");
    const editClient = (c) => async () => {
      const a = await ask("Edytuj klienta", [
        { name: "name", label: "Nazwa", placeholder: c.name, value: c.name },
        totpField,
      ], "Zapisz");
      if (!a) return;
      try {
        await api("PATCH", "/clients/" + encodeURIComponent(c.id), { name: a.name || c.name, totp_code: a.totp_code });
        refresh();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    };
    const editBranch = (b) => async () => {
      const a = await ask("Edytuj oddział", [
        { name: "name", label: "Nazwa", value: b.name },
        { name: "code", label: "Kod", value: b.code || "" },
        { name: "city", label: "Miasto", value: b.city || "" },
        { name: "address", label: "Adres", value: b.address || "" },
        { name: "enabled", label: "Status", options: [["true", "aktywny"], ["false", "wyłączony"]], value: b.enabled ? "true" : "false" },
        totpField,
      ], "Zapisz");
      if (!a) return;
      try {
        await api("PATCH", "/branches/" + encodeURIComponent(b.id), {
          name: a.name || b.name, code: a.code, city: a.city, address: a.address,
          enabled: a.enabled !== "false", totp_code: a.totp_code,
        });
        refresh();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    };
    const clients = r.clients || [];
    const branches = r.branches || [];
    const agentSum = clients.reduce((n, c) => n + (c.agent_count || 0), 0);
    const loginSum = clients.reduce((n, c) => n + (c.user_count || 0), 0);
    const clientRows = clients.map((c) => h("tr", {},
      h("td", {}, c.name), h("td", { class: "mono" }, c.slug),
      h("td", {}, String(c.branch_count)), h("td", {}, String(c.agent_count)), h("td", {}, String(c.user_count)),
      h("td", { class: "muted" }, fmtDate(c.created_at)),
      h("td", {}, h("button", { class: "btn sm", onclick: editClient(c) }, "Edytuj"))));
    const branchRows = branches.map((b) => h("tr", {},
      h("td", {}, b.tenant), h("td", {}, b.name), h("td", { class: "mono" }, b.code || "—"),
      h("td", {}, b.city || "—"), h("td", {}, b.address || "—"),
      h("td", {}, b.enabled ? h("span", { class: "badge ok" }, "aktywny") : h("span", { class: "badge" }, "wyłączony")),
      h("td", {}, h("button", { class: "btn sm", onclick: editBranch(b) }, "Edytuj"))));
    body.replaceChildren(
      h("div", { class: "kpis" },
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Klienci"), h("div", { class: "value" }, String(clients.length))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Oddziały"), h("div", { class: "value" }, String(branches.length))),
        h("div", { class: "card kpi ok" }, h("div", { class: "label" }, "Agenci"), h("div", { class: "value" }, String(agentSum))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Loginy klientów"), h("div", { class: "value" }, String(loginSum)))),
      h("section", { class: "card" }, h("h2", {}, "Klienci", h("span", { class: "row-actions" }, addClient)),
        h("p", { class: "note" }, "Każdy klient (tenant) ma własne oddziały i może dostać osobny login z podglądem tylko swoich danych."),
        table(["Nazwa", "Slug", "Oddziały", "Agenci", "Loginy", "Utworzono", ""], clientRows, "Brak klientów — dodaj pierwszego.")),
      h("section", { class: "card" }, h("h2", {}, "Oddziały", h("span", { class: "row-actions" }, addBranch)),
        table(["Klient", "Oddział", "Kod", "Miasto", "Adres", "Status", ""], branchRows, "Brak oddziałów.")),
      h("section", { class: "card" }, h("h2", {}, "Loginy klientów", h("span", { class: "row-actions" }, addLogin,
        h("a", { class: "btn sm", href: "#/uzytkownicy" }, "Wszyscy użytkownicy"))),
        h("p", { class: "note" }, "Rola „client” — tylko odczyt, zakres jednego klienta (opcjonalnie jednego oddziału). Pełna lista kont: widok Użytkownicy."), err));
  }

  async function tabUsers(body) {
    const r = await api("GET", "/users");
    const clients = await api("GET", "/clients").catch(() => ({ clients: [], branches: [] }));
    const err = h("p", { class: "err", role: "alert" });
    const email = h("input", { id: "u-email", type: "email", placeholder: "jan.kowalski@firma.pl" });
    const name = h("input", { id: "u-name", placeholder: "Jan Kowalski" });
    const role = h("select", { id: "u-role" }, [["operator", "operator"], ["readonly", "tylko odczyt"], ["admin", "admin"], ["client", "klient (podgląd)"]].map(([v, l]) => h("option", { value: v }, l)));
    const tenant = h("select", { id: "u-tenant" },
      h("option", { value: "" }, "— (personel MSP)"),
      ...(clients.clients || []).map((c) => h("option", { value: c.id }, c.name)));
    const branch = h("select", { id: "u-branch" }, h("option", { value: "" }, "— cały klient"));
    const syncBranches = () => {
      const tid = tenant.value;
      branch.replaceChildren(h("option", { value: "" }, "— cały klient"));
      (clients.branches || []).filter((b) => !tid || b.tenant_id === tid).forEach((b) => branch.append(h("option", { value: b.id }, b.name)));
    };
    tenant.addEventListener("change", syncBranches);
    role.addEventListener("change", () => {
      const need = role.value === "client";
      tenant.disabled = !need;
      branch.disabled = !need;
      if (!need) { tenant.value = ""; branch.value = ""; }
    });
    tenant.disabled = true; branch.disabled = true;
    const form = h("form", { class: "form-row", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = "";
      if (role.value === "client" && !tenant.value) { err.textContent = "Konto klienta wymaga wybranego klienta."; return; }
      const a = await ask("Utwórz użytkownika", [{ text: `${email.value} (${role.value})` }, totpField], "Utwórz");
      if (!a) return;
      try {
        const res = await api("POST", "/users", {
          email: email.value, display_name: name.value, role: role.value,
          tenant_id: role.value === "client" ? tenant.value : "",
          branch_id: role.value === "client" ? branch.value : "",
          totp_code: a.totp_code,
        });
        info("Hasło jednorazowe", h("p", {}, "Przekaż je użytkownikowi bezpiecznym kanałem. Przy pierwszym logowaniu skonfiguruje TOTP i ustawi własne hasło."), h("div", { class: "secret mono" }, res.one_time_password));
        tabUsers(body);
      } catch (e) { err.textContent = e.message; }
    } }, h("div", {}, h("label", { for: "u-role" }, "Rola"), role),
      h("div", {}, h("label", { for: "u-tenant" }, "Klient"), tenant),
      h("div", {}, h("label", { for: "u-branch" }, "Oddział"), branch),
      h("div", {}, h("label", { for: "u-email" }, "E-mail"), email),
      h("div", {}, h("label", { for: "u-name" }, "Nazwa"), name), h("button", { class: "btn primary", type: "submit" }, "Utwórz"));
    const act = (u, payload, label) => async () => {
      const a = await ask(label, [{ text: u.email }, totpField]); if (!a) return;
      try { await api("PATCH", "/users/" + encodeURIComponent(u.id), Object.assign({ totp_code: a.totp_code }, payload)); tabUsers(body); }
      catch (e) { err.textContent = e.message; }
    };
    const rows = r.items.map((u) => h("tr", {}, h("td", {}, u.email), h("td", {}, u.display_name),
      h("td", {}, h("span", { class: "badge info" }, u.role)),
      h("td", {}, u.tenant_name || (u.role === "client" ? "—" : "MSP")),
      h("td", {}, u.branch_name || "—"),
      h("td", {}, u.totp_enabled ? h("span", { class: "badge ok" }, "TOTP") : h("span", { class: "badge warn" }, "brak")),
      h("td", {}, u.disabled ? h("span", { class: "badge hot" }, "wyłączony") : "aktywny"), h("td", { class: "muted" }, fmtDate(u.last_login_at)),
      h("td", {}, u.id === state.me.id ? h("span", { class: "muted" }, "to Ty") : h("span", {},
        h("button", { class: "btn sm", onclick: act(u, { disabled: !u.disabled }, u.disabled ? "Włącz konto" : "Wyłącz konto") }, u.disabled ? "Włącz" : "Wyłącz"), " ",
        h("button", { class: "btn sm danger", onclick: act(u, { reset_mfa: true }, "Reset TOTP") }, "Reset TOTP")))));
    const items = r.items || [];
    const byRole = (role) => items.filter((u) => u.role === role).length;
    body.replaceChildren(
      h("div", { class: "kpis" },
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Razem"), h("div", { class: "value" }, String(items.length))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Admin"), h("div", { class: "value" }, String(byRole("admin")))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Operator / RO"), h("div", { class: "value" }, String(byRole("operator") + byRole("readonly")))),
        h("div", { class: "card kpi ok" }, h("div", { class: "label" }, "Klienci"), h("div", { class: "value" }, String(byRole("client"))))),
      h("section", { class: "card" }, h("h2", {}, "Użytkownicy i role", h("a", { class: "btn sm", href: "#/klienci" }, "Klienci i oddziały")),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["E-mail", "Nazwa", "Rola", "Klient", "Oddział", "MFA", "Status", "Ostatnie logowanie", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows)))),
      h("section", { class: "card" }, h("h2", {}, "Nowy użytkownik"),
        h("p", { class: "note" }, "Personel MSP: bez klienta. Rola „client” wymaga wybranego tenanta (opcjonalnie oddziału)."),
        form, err));
  }

  async function tabAudit(body) {
    const r = await api("GET", "/audit?limit=100");
    const status = h("span", { class: "badge" }, "nie sprawdzono");
    const verify = h("button", { class: "btn sm", onclick: async () => {
      verify.disabled = true;
      try { const v = await api("GET", "/audit/verify"); status.className = "badge " + (v.ok ? "ok" : "hot"); status.textContent = v.ok ? `łańcuch OK · ${v.count} wpisów` : `USZKODZONY przy seq ${v.broken_at}: ${v.error}`; }
      catch (e) { status.textContent = e.message; } finally { verify.disabled = false; }
    } }, "Weryfikuj łańcuch");
    const exp = h("a", { class: "btn sm", href: "/api/v1/audit/export", download: "" }, "Eksport JSON");
    const rows = r.items.map((e) => h("tr", {}, h("td", { class: "mono" }, String(e.seq)), h("td", {}, fmtDate(e.ts)), h("td", { class: "mono" }, e.action),
      h("td", {}, h("span", { class: "badge " + (e.result === "ok" ? "ok" : "hot") }, e.result)), h("td", { class: "mono" }, e.ip || "—"),
      h("td", { class: "mono" }, (e.actor_type === "user" ? "" : e.actor_type + ":") + (e.actor_id || "").slice(0, 8)),
      h("td", { class: "mono muted" }, Object.keys(e.details || {}).length ? JSON.stringify(e.details).slice(0, 120) : ""), h("td", { class: "mono muted", title: e.hash }, e.hash.slice(0, 10) + "…")));
    body.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Dziennik audytu (append-only, hash chain)", h("span", {}, status, " ", verify, " ", exp)),
      h("p", { class: "note" }, "hash = SHA-256(prev_hash ‖ canonical_json(wpis)). UPDATE/DELETE/TRUNCATE blokowane triggerem; rola aplikacji ma tylko INSERT/SELECT."),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["#", "Czas", "Akcja", "Wynik", "IP", "Aktor", "Szczegóły", "Hash"].map((x) => h("th", {}, x)))), h("tbody", {}, rows)))));
  }

  async function tabAccount(body) {
    const me = state.me;
    body.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Moje konto"),
      h("table", {}, h("tbody", {},
        h("tr", {}, h("td", { class: "muted" }, "E-mail"), h("td", {}, me.email)),
        h("tr", {}, h("td", { class: "muted" }, "Rola"), h("td", {}, me.role === "client" ? "klient (podgląd)" : me.role)),
        me.tenant_name ? h("tr", {}, h("td", { class: "muted" }, "Klient"), h("td", {}, me.tenant_name)) : null,
        me.branch_name ? h("tr", {}, h("td", { class: "muted" }, "Oddział"), h("td", {}, me.branch_name)) : null,
        h("tr", {}, h("td", { class: "muted" }, "TOTP"), h("td", {}, me.totp_enabled ? "włączone" : "wyłączone")),
        h("tr", {}, h("td", { class: "muted" }, "Pozostałe kody zapasowe"), h("td", {}, String(me.recovery_codes_left))),
        h("tr", {}, h("td", { class: "muted" }, "Sesja wygasa"), h("td", {}, fmtDate(me.session_expires_at) + " (bezczynność: 15 min)")))),
      h("p", {}, h("button", { class: "btn", onclick: () => showPasswordChange(false) }, "Zmień hasło"))));
  }

  async function tabSystem(body) {
    const s = await api("GET", "/system/info");
    const row = (k, v) => h("tr", {}, h("td", { class: "muted" }, k), h("td", { class: "mono" }, String(v)));
    body.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Informacje o systemie"), h("table", {}, h("tbody", {},
      row("Wersja", s.version), row("Wersja schematu DB", s.schema_version), row("Tryb demo", s.demo ? "tak" : "nie"), row("Adres publiczny", s.public_url || "—"),
      row("Sesja: bezczynność / maks.", `${s.session_idle_min} min / ${s.session_max_h} h`), row("Blokada konta", `po ${s.lockout_after} próbach na ${s.lockout_min} min`)))),
      h("section", { class: "card" }, h("h2", {}, "Moduły"), h("ul", {},
        ["0.5 — podpisane komendy ECDSA, OTA canary/rollback, monitoring sieci, WU dispatch, Nakivo sync, raporty/powiadomienia",
          "Poza zakresem — inwentaryzacja oprogramowania, zdalne wsparcie/RMM",
          "Dalej — reguły anomalii, Authenticode, SIEM/SSO/WebAuthn"].map((x) => h("li", {}, x)))));
  }

  // ---------- boot ----------
  (async () => {
    try {
      const me = await fetch("/api/v1/me", { credentials: "same-origin" });
      if (me.status === 403) {
        const d = await me.json().catch(() => ({}));
        mount(h("main", { class: "auth" }, h("div", { class: "auth-card" }, brand(), h("h1", {}, "Brak dostępu"), h("p", { class: "err" }, (d.error && d.error.message) || "Dostęp zablokowany."))));
        if (!(d.error && d.error.code === "password_change_required")) return;
      }
      if (me.ok || me.status === 403) { await afterLogin(); return; }
      if (me.status === 401) {
        const d = await me.json().catch(() => ({}));
        if (d.error && d.error.code === "mfa_required") { showLogin("Dokończ logowanie."); return; }
      }
      showLogin();
    } catch (_) { showLogin("Nie można połączyć się z serwerem."); }
  })();
})();

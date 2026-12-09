/* Ar-Net Control Panel SPA — vanilla JS, bez zależności i bez inline (CSP). */
"use strict";
(() => {
  const app = document.getElementById("app");
  const state = { me: null, csrf: "", route: "", demo: false, contextTenant: localStorage.getItem("arnet_ctx_tenant") || "" };
  let shellRoot = null; // persistent console layout (nav reuse across routes)
  let statusClockTimer = null;
  let statusTotalsTimer = null;
  let dgFilePathPrefix = ""; // DataGuard file-audit path filter (Wave 11)
  let _atlasUsersQ = "";
  let _atlasAssetsQ = "";
  let _mibFavOnly = false;

  function clearStatusClock() {
    if (statusClockTimer) { clearInterval(statusClockTimer); statusClockTimer = null; }
  }
  function clearStatusTotals() {
    if (statusTotalsTimer) { clearInterval(statusTotalsTimer); statusTotalsTimer = null; }
  }

  function statusClockText() {
    return new Date().toLocaleString("pl-PL", {
      timeZone: "Europe/Warsaw",
      day: "2-digit", month: "2-digit", year: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
  }

  function refreshStatusClock(el) {
    if (!el) return;
    const tick = () => { el.textContent = statusClockText(); };
    tick();
    clearStatusClock();
    statusClockTimer = setInterval(tick, 1000);
  }

  function mountAuth(...nodes) {
    shellRoot = null;
    clearStatusClock();
    clearStatusTotals();
    document.body.classList.remove("console-mode", "nav-open");
    mount(...nodes);
  }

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
    if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
      opts.headers["X-ArNet-Tenant"] = state.contextTenant;
    }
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
  async function apiUpload(path, file) {
    const fd = new FormData();
    fd.append("file", file, file.name);
    const opts = { method: "POST", credentials: "same-origin", headers: { "Accept": "application/json" }, body: fd };
    if (state.csrf) opts.headers["X-CSRF-Token"] = state.csrf;
    if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
      opts.headers["X-ArNet-Tenant"] = state.contextTenant;
    }
    const res = await fetch("/api/v1" + path, opts);
    let data = null;
    try { data = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) {
      const e = (data && data.error) || {};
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
        let inp;
        if (f.options) {
          inp = h("select", { id: "m-" + f.name }, f.options.map(([v, l]) => h("option", { value: v, selected: f.value != null && String(f.value) === String(v) ? true : null }, l)));
        } else if (f.rows) {
          inp = h("textarea", { id: "m-" + f.name, rows: String(f.rows), class: f.class || "mono", style: f.style || "width:100%;font-size:12px", placeholder: f.placeholder || "" }, f.value != null ? String(f.value) : "");
        } else {
          inp = h("input", { id: "m-" + f.name, type: f.type || "text", autocomplete: f.autocomplete || "off", inputmode: f.inputmode, maxlength: f.maxlength, placeholder: f.placeholder || "", value: f.value != null ? String(f.value) : "" });
        }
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
      h("p", { class: "auth-docs" },
        h("a", { href: "/dokumentacja" }, "Dokumentacja"),
        h("span", { class: "auth-docs-sep", "aria-hidden": "true" }, "·"),
        h("a", { href: "/changelog" }, "Changelog")),
      h("p", { class: "muted mono" }, " · Ar-Net"));
    mountAuth(h("main", { class: "auth" }, form));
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
    mountAuth(h("main", { class: "auth" }, form)); code.focus();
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
    mountAuth(h("main", { class: "auth" }, form)); code.focus();
  }

  function showRecoveryCodes(codes) {
    const card = h("div", { class: "auth-card" }, brand(), h("h1", {}, "Kody zapasowe"),
      h("p", { class: "muted" }, "Zapisz je w bezpiecznym miejscu (sejf haseł / wydruk w sejfie). Każdy działa jeden raz. Nie zostaną pokazane ponownie."),
      h("div", { class: "codes mono" }, codes.map((c) => h("span", {}, c))),
      h("button", { class: "btn primary", type: "button", onclick: () => afterLogin() }, "Zapisałem kody — dalej"));
    mountAuth(h("main", { class: "auth" }, card));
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
    mountAuth(h("main", { class: "auth" }, form)); cur.focus();
  }

  async function afterLogin() {
    try { state.me = await api("GET", "/me"); } catch (e) { return; }
    state.csrf = state.me.csrf; state.demo = state.me.demo;
    if (state.me.must_change_password) { showPasswordChange(true); return; }
    ensureClientsCache();
    if (!location.hash || location.hash === "#") location.hash = "#/przeglad";
    render();
  }

  // ---------- shell (module groups) ----------
  // Six product modules (+ Alarmowanie / Backup / Platforma SaaS).
  // HelpDesk = one nav entry; sub-tabs inside the module (like Users).
  // Left nav is always fully expanded (items + tree + more).
  const NAV_GROUPS_OPS = [
    { title: "AdminCenter", items: [
      ["przeglad", "Przegląd", "Dashboard · widgety · KPI"],
    ]},
    { title: "Network", items: [
      ["network", "Network", "Moduł · KPI · kolektory"],
    ], tree: [
      ["siec", "Sieć", "Mapa · discovery · checki · SNMP · alerty"],
      ["siec/mapy", "Mapy użytkownika", "User / smart maps"],
      ["siec/duplikaty", "Duplikaty", "MAC / hostname cross-site"],
      ["siec/syslog", "Syslog", "Komunikaty syslog UDP/TCP"],
      ["siec/traps", "SNMP traps", "Pułapki SNMP (UDP)"],
      ["siec/port-maps", "Port mapping", "Mapowanie portów switchy"],
      ["siec/netflow", "NetFlow", "Agregaty ruchu"],
      ["siec/uptime-report", "Raport dostępności", "Uptime urządzeń"],
    ], more: [
      ["siec/mib-browser", "MIB browser", "JSON OID tree"],
      ["siec/snmpv3", "SNMP v3", "Dane USM"],
    ]},
    { title: "Inventory", items: [
      ["inventory", "Inventory", "Moduł · KPI · przejścia"],
      ["computers", "Computers", "HW · SW · SMART · remote"],
      ["licencje", "Licencje", "Seats · compliance"],
      ["inventory/dystrybucja", "Dystrybucja", "Zadania MSI/EXE · defer · retry"],
      ["inventory/winget", "WinGet fleet", "Upgrade dostępne · bulk"],
      ["aktualizacje", "Aktualizacje", "WU bulk · plany · OTA"],
      ["assets", "Zasoby (Assets)", "Rejestr zasobów IT"],
      ["assets/graf", "Graf relacji CMDB", "Wizualizacja zależności asset↔asset"],
    ], more: [
      ["inventory/offline", "Skaner offline", "Import JSON bez sieci"],
    ]},
    { title: "Users", items: [
      ["users", "Users", "Activity: WWW · app · czas · druk · polityka"],
    ], more: [
      ["users/obecnosc", "Obecność", "Zalogowani teraz · presence"],
      ["users/smart-groups", "Smart groups", "Reguły członkostwa"],
      ["users/merge", "Scal tożsamości", "HOST\\user → kanoniczna"],
      ["users/ad-connectors", "Konektory AD", "LDAP/LDAPS · synchronizacja"],
      ["users/wizytowki", "Wizytówki AD", "Tel / e-mail / przełożony"],
      ["users/ad-tree", "Drzewo AD / OU", "Grupy · OU z DN"],
      ["users/ad-rsop", "RSoP / polityka lokalna", "gpresult · LGPO na hoście"],
      ["users/productywnosc-trend", "Trend produktywności", "SmartTime — wykres"],
      ["users/rozpoznawanie", "Rozpoznawanie aplikacji", "Nierozpoznane + one-click reguły"],
      ["moja-aktywnosc", "Moja aktywność", "Self-service portal"],
    ]},
    { title: "DataGuard", items: [
      ["dataguard", "DataGuard", "USB · BitLocker · Firewall"],
    ], more: [
      ["dataguard/acls", "ACL R/W/X", "Uprawnienia per principal"],
      ["dataguard/device-policy", "Klasy urządzeń", "BT · COM · Imaging"],
    ]},
    { title: "HelpDesk", items: [
      ["helpdesk", "HelpDesk", "Centrum modułu · KPI"],
      ["helpdesk/tickety", "Tickety", "Zgłoszenia · priorytet · SLA"],
      ["helpdesk/nowy", "Nowe zgłoszenie", "Otwórz zgłoszenie"],
    ], tree: [
      ["helpdesk/kpi", "KPI HD", "SLA breach · starzenie"],
      ["helpdesk/komunikaty", "Komunikaty", "Broadcast do agentów"],
      ["helpdesk/raporty", "Raporty HD", "SLA compliance"],
    ], more: [
      ["helpdesk/sla", "Polityki SLA", "Czas odpowiedzi"],
      ["helpdesk/kategorie", "Kategorie", "Personel kategorii"],
      ["helpdesk/pola", "Pola własne", "Schemat pól ticketów"],
      ["helpdesk/zastepstwa", "Zastępstwa", "Urlopy · auto-assign"],
      ["helpdesk/kb", "Baza wiedzy", "Artykuły · kategorie · oceny"],
      ["helpdesk/sciezki-zatwierdzen", "Ścieżki zatwierdzeń", "Szablony multi-step"],
      ["helpdesk/chat", "Chat", "Wątki z klientami"],
      ["helpdesk/poczta", "Poczta", "Skrzynki IMAP"],
      ["sygnalista", "Sygnalista", "Whistleblower"],
    ]},
    { title: "Alarmowanie", items: [
      ["alarmowanie", "Alarmowanie", "Centrum modułu · KPI"],
      ["zdarzenia", "Zdarzenia", "Security Event Log · alerty"],
      ["powiadomienia", "Powiadomienia", "SMTP · webhook · reguły"],
      ["raporty", "Raporty", "CSV/PDF · harmonogramy"],
    ]},
    { title: "Backup", items: [
      ["nakivo", "Nakivo", "Podgląd ostatnich kopii · API"],
    ]},
    { title: "Platforma", items: [
      ["agenci", "Agenci", "Licencje · OTA · revoke"],
      ["skrypty", "Skrypty", "Biblioteka centralna · run"],
      ["platforma/profile-agentow", "Profile agentów", "Activity / DataGuard bindings"],
      ["regulacje", "Regulacje", "RODO · monitoring · ACK"],
      ["mobile", "Mobile", "Android / MDM light"],
      ["o-programie", "O programie", "Licencja · seats · wersja"],
      ["produkt", "O produkcie", "Zakres produktu"],
    ]},
  ];
  // Admin klienta (rola client): operator w swoim tenancie — bez Administracji MSP (klienci/loginy/IP/audyt globalny).
  const NAV_GROUPS_CLIENT = [
    { title: "AdminCenter", items: [["przeglad", "Przegląd", "Status Twojego klienta"]] },
    { title: "Network", items: [
      ["network", "Network", "Przegląd · NetFlow · syslog · traps"],
      ["siec", "Sieć", "Lokalizacje · mapa · discovery · checki"],
      ["siec/mapy", "Mapy", "Smart / user maps"],
    ] },
    { title: "Inventory", items: [
      ["inventory", "Inventory", "Przegląd modułu"],
      ["computers", "Computers", "Hosty · HW/SW · remote · skrypty"],
      ["licencje", "Licencje", "Compliance"],
      ["inventory/dystrybucja", "Dystrybucja MSI", "Paczki · instalacja"],
      ["aktualizacje", "Aktualizacje", "WU bulk · plany · OTA"],
      ["assets", "Zasoby", "Ewidencja majątku"],
      ["assets/graf", "Graf relacji CMDB", "Zależności zasobów"],
      ["inventory/offline", "Skaner offline", "Import JSON"],
      ["moje-zasoby", "Moje zasoby", "Przypisane do konta"],
    ]},
    { title: "Users / SmartTime", items: [
      ["users", "Users", "Activity · polityki · AD"],
      ["moja-aktywnosc", "Moja aktywność", "Self-service · konta Windows"],
    ]},
    { title: "DataGuard", items: [["dataguard", "DataGuard", "USB / BitLocker / ACL"]] },
    { title: "HelpDesk", items: [
      ["helpdesk", "HelpDesk", "Tickety · SLA · KB · broadcast"],
      ["helpdesk/tickety", "Tickety", "Lista zgłoszeń"],
    ], tree: [
      ["helpdesk/kpi", "KPI", "SLA · starzenie"],
      ["helpdesk/komunikaty", "Komunikaty", "Broadcast"],
      ["helpdesk/raporty", "Raporty", "Statystyki HD"],
      ["helpdesk/sla", "SLA", "Polityki"],
      ["helpdesk/kb", "Baza wiedzy", "Artykuły"],
    ]},
    { title: "Alarmowanie", items: [
      ["alarmowanie", "Alarmowanie", "Centrum modułu"],
      ["zdarzenia", "Zdarzenia", "Logowania i alerty"],
      ["powiadomienia", "Powiadomienia", "Reguły · kanały"],
      ["raporty", "Raporty", "Eksport CSV/PDF"],
    ]},
    { title: "Backup", items: [["nakivo", "Nakivo", "Joby · restore"]] },
    { title: "Platforma", items: [
      ["agenci", "Agenci", "Status · OTA · instalatory"],
      ["skrypty", "Skrypty", "Biblioteka · run"],
      ["mobile", "Mobile", "MDM light · lock/wipe"],
      ["ustawienia", "Ustawienia", "Konto · opcje org"],
      ["produkt", "O produkcie", "Zakres produktu"],
    ]},
  ];
  const NAV_ADMIN = [
    ["klienci", "Klienci", "Tenant · oddziały · SaaS"],
    ["uzytkownicy", "Loginy panelu", "Admin MSP · operator · admin klienta"],
    ["audyt", "Audyt", "Łańcuch zdarzeń"],
    ["bezpieczenstwo", "Bezpieczeństwo", "IP allowlist"],
  ];
  const ROUTE_META = {
    przeglad: ["AdminCenter", "Przegląd"],
    network: ["Network", "Przegląd"],
    siec: ["Network", "Sieć"],
    "siec/syslog": ["Network", "Syslog"],
    "siec/traps": ["Network", "SNMP traps"],
    "siec/port-maps": ["Network", "Port mapping"],
    "siec/netflow": ["Network", "NetFlow"],
    "siec/mib-browser": ["Network", "MIB browser"],
    "siec/snmpv3": ["Network", "SNMP v3"],
    "siec/uptime-report": ["Network", "Raport dostępności"],
    inventory: ["Inventory", "Przegląd"],
    computers: ["Inventory", "Computers"],
    licencje: ["Inventory", "Licencje"],
    "inventory/dystrybucja": ["Inventory", "Dystrybucja MSI"],
    "inventory/winget": ["Inventory", "WinGet fleet"],
    aktualizacje: ["Inventory", "Aktualizacje"],
    assets: ["Inventory", "Zasoby"],
    "assets/graf": ["Inventory", "Graf relacji CMDB"],
    "inventory/offline": ["Inventory", "Skaner offline"],
    "moja-aktywnosc": ["Users / SmartTime", "Moja aktywność"],
    users: ["Users / SmartTime", "Users"],
    "users/podsumowanie": ["Users / SmartTime", "Podsumowanie"],
    "users/uzytkownik": ["Users / SmartTime", "Właściwości użytkownika"],
    "users/obecnosc": ["Users / SmartTime", "Obecność"],
    "users/konta": ["Users / SmartTime", "Konta"],
    "users/czas": ["Users / SmartTime", "Czas pracy"],
    "users/aplikacje": ["Users / SmartTime", "Aplikacje"],
    "users/www": ["Users / SmartTime", "Strony WWW"],
    "users/wydruki": ["Users / SmartTime", "Wydruki"],
    "users/lacze": ["Users / SmartTime", "Użycie łącza"],
    "users/ekrany": ["Users / SmartTime", "Screenshoty"],
    "users/email": ["Users / SmartTime", "E-mail"],
    "users/blokady": ["Users / SmartTime", "Blokady"],
    "users/naruszenia": ["Users / SmartTime", "Naruszenia"],
    "users/produktywnosc": ["Users / SmartTime", "Produktywność"],
    "users/rozpoznawanie": ["Users / SmartTime", "Rozpoznawanie aplikacji"],
    "users/polityka": ["Users / SmartTime", "Polityka"],
    "users/ad-connectors": ["Users / SmartTime", "Konektory AD"],
    "users/ad-tree": ["Users / SmartTime", "Drzewo AD"],
    "users/ad-rsop": ["Users / SmartTime", "RSoP / polityka lokalna"],
    "users/wizytowki": ["Users / SmartTime", "Wizytówki AD"],
    "users/smart-groups": ["Users / SmartTime", "Smart groups"],
    "users/merge": ["Users / SmartTime", "Scal tożsamości"],
    "users/productywnosc-trend": ["Users / SmartTime", "Trend produktywności"],
    "siec/mapy": ["Network", "Mapy użytkownika"],
    "siec/duplikaty": ["Network", "Duplikaty"],
    "siec/urzadzenie": ["Network", "Właściwości urządzenia"],
    dataguard: ["DataGuard", "DataGuard"],
    "dataguard/acls": ["DataGuard", "ACL"],
    "dataguard/device-policy": ["DataGuard", "Klasy urządzeń"],
    helpdesk: ["HelpDesk", "Centrum modułu"],
    "helpdesk/tickety": ["HelpDesk", "Tickety"],
    "helpdesk/nowy": ["HelpDesk", "Nowe zgłoszenie"],
    "helpdesk/sla": ["HelpDesk", "Polityki SLA"],
    "helpdesk/kb": ["HelpDesk", "Baza wiedzy"],
    "helpdesk/sciezki-zatwierdzen": ["HelpDesk", "Ścieżki zatwierdzeń"],
    "helpdesk/chat": ["HelpDesk", "Chat"],
    "helpdesk/komunikaty": ["HelpDesk", "Komunikaty"],
    "helpdesk/poczta": ["HelpDesk", "Poczta"],
    "helpdesk/raporty": ["HelpDesk", "Raporty HD"],
    "helpdesk/kategorie": ["HelpDesk", "Kategorie"],
    "helpdesk/pola": ["HelpDesk", "Pola własne"],
    "helpdesk/zastepstwa": ["HelpDesk", "Zastępstwa"],
    "helpdesk/kpi": ["HelpDesk", "KPI"],
    sygnalista: ["HelpDesk", "Sygnalista"],
    mobile: ["Platforma", "Mobile"],
    alarmowanie: ["Alarmowanie", "Przegląd"],
    zdarzenia: ["Alarmowanie", "Zdarzenia"],
    powiadomienia: ["Alarmowanie", "Powiadomienia"],
    raporty: ["Alarmowanie", "Raporty"],
    nakivo: ["Backup", "Nakivo"],
    przywracanie: ["Backup", "Przywracanie (później)"],
    agenci: ["Platforma", "Agenci"],
    skrypty: ["Platforma", "Skrypty"],
    "platforma/profile-agentow": ["Platforma", "Profile agentów"],
    regulacje: ["Platforma", "Regulacje"],
    "o-programie": ["Platforma", "O programie"],
    produkt: ["Platforma", "O produkcie"],
    klienci: ["Administracja", "Klienci"],
    uzytkownicy: ["Administracja", "Loginy panelu"],
    audyt: ["Administracja", "Audyt"],
    bezpieczenstwo: ["Administracja", "Bezpieczeństwo"],
    ustawienia: ["Platforma", "Ustawienia"],
  };
  const isClient = () => state.me && state.me.role === "client";
  const isAdmin = () => state.me && state.me.role === "admin";
  const isOperator = () => state.me && state.me.role === "operator";
  const roleLabel = () => {
    if (isClient()) return "admin klienta";
    if (isAdmin()) return "admin MSP";
    if (isOperator()) return "operator";
    return (state.me && state.me.role) || "";
  };

  function navMatch(routeFull, id) {
    if (!id) return false;
    if (routeFull === id) return "exact";
    if (routeFull.startsWith(id + "/")) return "child";
    // Network hub: map/discovery lives under #/siec/*.
    if (id === "network" && (routeFull === "siec" || routeFull.startsWith("siec/"))) return "child";
    // Alarmowanie hub: sibling routes share one nav group.
    if (id === "alarmowanie" && (routeFull === "zdarzenia" || routeFull === "powiadomienia" || routeFull === "raporty")) {
      return "child";
    }
    return false;
  }

  // Module/nav icons (outline SVG) — console chrome; no competitor assets.
  const ICON_PATHS = {
    dashboard: "M3 3h8v8H3V3zm10 0h8v5h-8V3zM3 13h8v8H3v-8zm10 7h8v-8h-8v8z",
    network: "M12 2a3 3 0 0 1 3 3v1h4v4h-1a3 3 0 1 1 0 2h1v4h-4v1a3 3 0 1 1-2 0v-1H9v1a3 3 0 1 1-2 0v-1H3v-4h1a3 3 0 1 1 0-2H3V6h4V5a3 3 0 0 1 3-3z",
    map: "M3 6l6-3 6 3 6-3v15l-6 3-6-3-6 3V6zm6 0v12m6-9v12",
    inventory: "M4 7h16v12H4V7zm2-3h12l2 3H4l2-3zm4 8h4",
    computers: "M4 5h16v10H4V5zm2 12h4m4 0h4M12 15v2",
    users: "M16 11a4 4 0 1 0-8 0 4 4 0 0 0 8 0zM4 20a8 8 0 0 1 16 0",
    dataguard: "M12 3l8 3v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-3z",
    helpdesk: "M4 5h16v10H8l-4 4V5zm4 4h8M8 12h5",
    alarms: "M12 3a7 7 0 0 1 7 7v3l2 3H3l2-3v-3a7 7 0 0 1 7-7zm0 16a2 2 0 0 0 2-2H10a2 2 0 0 0 2 2z",
    agents: "M12 2l3 3-3 3-3-3 3-3zm0 7a5 5 0 0 1 5 5v2H7v-2a5 5 0 0 1 5-5zm-7 9h14v2H5v-2z",
    settings: "M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6zm0-6v2m0 14v2M4.9 6.3l1.4 1.4M17.7 16.3l1.4 1.4M3 12h2m14 0h2M4.9 17.7l1.4-1.4M17.7 7.7l1.4-1.4",
    reports: "M5 4h14v16H5V4zm3 4h8M8 12h8M8 16h5",
    backup: "M12 3a7 7 0 0 1 7 7h2l-3 4-3-4h2a5 5 0 1 0-5 5v2a7 7 0 0 1 0-14z",
    license: "M7 4h10v16H7V4zm3 4h4M9 12h6M9 16h4",
    mobile: "M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zm4 15h.01",
    scripts: "M8 4h9l3 3v13H8V4zm9 0v3h3M10 10h6M10 14h6M10 18h4",
    clients: "M3 10h7V4H3v6zm11-6v6h7V4h-7zM3 20h7v-6H3v6zm11 0h7v-6h-7v6z",
    security: "M12 3l8 4v5c0 4.5-3 8-8 9-5-1-8-4.5-8-9V7l8-4zm-1 5v5l4 2",
    audit: "M9 5H5v14h14v-4M14 5h5v5M9 15l3 3 8-10",
    assets: "M4 8l8-4 8 4v8l-8 4-8-4V8zm8 0v12m0-12L4 12m8-4l8 4",
    updates: "M12 3v6l3-3M12 3L9 6m3 15v-6l3 3m-3-3l-3 3M4 12h4m8 0h4",
    winget: "M4 7h16v3H4V7zm2 5h12v7H6v-7zm3-8h6v3H9V4z",
    product: "M12 2l9 5v10l-9 5-9-5V7l9-5zm0 5v13m0-13L5 11m7-4l7 4",
    admin: "M12 2a4 4 0 0 1 4 4v2h2v12H6V8h2V6a4 4 0 0 1 4-4zm0 2a2 2 0 0 0-2 2v2h4V6a2 2 0 0 0-2-2z",
    tools: "M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4L15 12l-2.3-2.3 2-3.4z",
    search: "M11 4a7 7 0 1 1 0 14 7 7 0 0 1 0-14zm9 16l-4-4",
    bullet: "M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8z",
  };
  const ROUTE_ICON = {
    przeglad: "dashboard", network: "network", siec: "network", "siec/mapy": "map",
    "siec/duplikaty": "search", "siec/syslog": "reports", "siec/traps": "alarms",
    "siec/port-maps": "map", "siec/netflow": "network", "siec/uptime-report": "reports",
    "siec/mib-browser": "tools", "siec/snmpv3": "security",
    inventory: "inventory", computers: "computers", licencje: "license",
    "inventory/dystrybucja": "updates", "inventory/winget": "winget",
    "inventory/offline": "inventory", aktualizacje: "updates",
    assets: "assets", "assets/graf": "map",
    users: "users", "users/obecnosc": "users", "users/smart-groups": "users",
    "users/merge": "users", "users/ad-connectors": "admin", "users/wizytowki": "users",
    "users/ad-tree": "admin", "users/ad-rsop": "security", "users/productywnosc-trend": "reports",
    "users/rozpoznawanie": "search", "moja-aktywnosc": "users",
    dataguard: "dataguard", "dataguard/acls": "security", "dataguard/device-policy": "dataguard",
    helpdesk: "helpdesk", "helpdesk/tickety": "helpdesk", "helpdesk/nowy": "helpdesk",
    "helpdesk/kpi": "reports", "helpdesk/komunikaty": "helpdesk", "helpdesk/raporty": "reports",
    "helpdesk/sla": "alarms", "helpdesk/kategorie": "helpdesk", "helpdesk/pola": "settings",
    "helpdesk/zastepstwa": "users", "helpdesk/kb": "reports", "helpdesk/sciezki-zatwierdzen": "audit",
    "helpdesk/chat": "helpdesk", "helpdesk/poczta": "helpdesk", sygnalista: "security",
    alarmowanie: "alarms", zdarzenia: "alarms", powiadomienia: "alarms", raporty: "reports",
    nakivo: "backup", agenci: "agents", skrypty: "scripts",
    "platforma/profile-agentow": "agents", regulacje: "audit", mobile: "mobile",
    "o-programie": "license", produkt: "product", ustawienia: "settings",
    klienci: "clients", uzytkownicy: "admin", audyt: "audit", bezpieczenstwo: "security",
    "moje-zasoby": "assets",
  };
  const MODULE_ICON = {
    AdminCenter: "dashboard", Network: "network", Inventory: "inventory",
    Users: "users", "Users / SmartTime": "users", DataGuard: "dataguard",
    HelpDesk: "helpdesk", Alarmowanie: "alarms", Backup: "backup",
    Platforma: "agents", Administracja: "admin",
  };
  function ico(name, cls) {
    const d = ICON_PATHS[name] || ICON_PATHS.bullet;
    return h("span", { class: "nav-ico" + (cls ? (" " + cls) : ""), "aria-hidden": "true" },
      h("svg:svg", { viewBox: "0 0 24 24", width: "16", height: "16", fill: "none", stroke: "currentColor", "stroke-width": "1.75", "stroke-linecap": "round", "stroke-linejoin": "round" },
        h("svg:path", { d })));
  }
  function routeIco(id) {
    return ico(ROUTE_ICON[id] || "bullet");
  }

  function navLink(id, label, routeFull, hint, badge, nested) {
    const m = navMatch(routeFull, id);
    const kids = [routeIco(id), h("span", { class: "nav-label" }, label)];
    if (badge === "later") kids.push(h("span", { class: "soon", title: hint || "" }, "później"));
    return h("a", {
      href: "#/" + id,
      class: (m === "exact" ? "active" : (m === "child" ? "active-parent" : "")) + (nested ? " nav-nested" : ""),
      "aria-current": m === "exact" ? "page" : null,
      title: hint || label,
      onclick: () => { document.body.classList.remove("nav-open"); },
    }, ...kids);
  }

  function buildNav(routeFull) {
    // Always fully expanded: items + tree + more — no collapse / "Więcej" toggle.
    const groups = isClient() ? NAV_GROUPS_CLIENT : NAV_GROUPS_OPS;
    const nodes = [];
    for (const g of groups) {
      nodes.push(h("div", { class: "nav-sep", role: "presentation" },
        ico(MODULE_ICON[g.title] || "bullet", "nav-ico-sep"),
        h("span", {}, g.title)));
      for (const [id, label, hint, badge] of g.items) {
        nodes.push(navLink(id, label, routeFull, hint, badge, false));
      }
      if (g.tree && g.tree.length) {
        nodes.push(h("div", { class: "nav-tree", role: "group" },
          ...g.tree.map(([id, label, hint, badge]) => navLink(id, label, routeFull, hint, badge, true))));
      }
      if (g.more && g.more.length) {
        nodes.push(h("div", { class: "nav-tree nav-more-always", role: "group" },
          ...g.more.map(([id, label, hint, badge]) => navLink(id, label, routeFull, hint, badge, true))));
      }
    }
    if (!isClient() && isAdmin()) {
      nodes.push(h("div", { class: "nav-sep", role: "presentation" },
        ico("admin", "nav-ico-sep"), h("span", {}, "Administracja")));
      for (const [id, label, hint] of NAV_ADMIN) nodes.push(navLink(id, label, routeFull, hint));
    }
    if (!isClient()) nodes.push(navLink("ustawienia", "Ustawienia", routeFull, "Opcje · raporty · konto"));
    return h("nav", { class: "nav module-nav", "aria-label": "Moduły" }, ...nodes);
  }

  function menubarMatch(routeFull, id) {
    if (id === "nakivo" && (routeFull === "nakivo" || routeFull.startsWith("nakivo/"))) return true;
    if (id === "o-programie" && (routeFull === "o-programie" || routeFull === "produkt")) return true;
    if (id === "ustawienia" && (routeFull === "ustawienia" || routeFull.startsWith("ustawienia/"))) return true;
    if (id === "users/wydruki" && (routeFull === "users/wydruki" || routeFull.startsWith("users/"))) {
      return routeFull === "users/wydruki";
    }
    return !!navMatch(routeFull, id);
  }

  function ribbonLink(id, label, routeFull) {
    return h("a", {
      href: "#/" + id,
      class: menubarMatch(routeFull, id) ? "active" : "",
      role: "menuitem",
      title: label,
      onclick: () => { document.body.classList.remove("nav-open"); },
    }, routeIco(id), h("span", { class: "ribbon-link-label" }, label));
  }

  function ribbonGroup(title, links) {
    return h("div", { class: "ribbon-group", role: "group", "aria-label": title },
      h("div", { class: "menubar", role: "menubar" }, ...links),
      h("span", { class: "ribbon-group-title" }, title));
  }

  function buildMenubar(routeFull) {
    const tab = sessionStorage.getItem("arnet_ribbon_tab") || "glowne";
    const setTab = (t) => { sessionStorage.setItem("arnet_ribbon_tab", t); render(); };
    const tabs = h("div", { class: "ribbon-tabs", role: "tablist" },
      [["glowne", "Główne"], ["narzedzia", "Narzędzia"], ["info", "Informacje"]].map(([id, label]) =>
        h("button", {
          type: "button", role: "tab", class: "ribbon-tab" + (tab === id ? " active" : ""),
          "aria-selected": tab === id ? "true" : "false",
          onclick: () => setTab(id),
        }, label)));
    const searchBtn = h("button", {
      type: "button", class: "ribbon-search btn sm",
      title: "Wyszukaj globalnie (Ctrl+G)",
      onclick: () => openGlobalSearch(),
    }, "Szukaj ⌃G");

    let body;
    if (tab === "info") {
      body = h("div", { class: "ribbon-row" },
        ribbonGroup("Produkt", [
          ribbonLink("o-programie", "Licencja / seats", routeFull),
          ribbonLink("produkt", "O produkcie", routeFull),
        ]));
    } else if (tab === "narzedzia") {
      body = h("div", { class: "ribbon-row tools" },
        ribbonGroup("Narzędzia", [
          ribbonLink("agenci", "Agenci", routeFull),
          ribbonLink("siec/duplikaty", "Duplikaty", routeFull),
          ribbonLink("platforma/profile-agentow", "Profile", routeFull),
          ribbonLink("inventory/winget", "WinGet", routeFull),
          ribbonLink("inventory/offline", "Skaner offline", routeFull),
          ribbonLink("mobile", "Mobile", routeFull),
          ribbonLink("nakivo", "Backup", routeFull),
        ]));
    } else {
      // Main toolbar parity (HelpDesk · Admin · Reports · Inventory · DataGuard · Options).
      body = h("div", { class: "ribbon-row ribbon-main-actions" },
        ribbonGroup("HelpDesk", [
          ribbonLink("helpdesk", "HelpDesk", routeFull),
          ribbonLink("inventory/winget", "Oprogramowanie", routeFull),
          ribbonLink("inventory/dystrybucja", "Dystrybucja", routeFull),
          ribbonLink("helpdesk/komunikaty", "Komunikaty", routeFull),
        ]),
        ribbonGroup("Admin", [
          ribbonLink("przeglad", "AdminCenter", routeFull),
          ribbonLink("skrypty", "Skrypty", routeFull),
        ]),
        ribbonGroup("Raporty i alarmy", [
          ribbonLink("raporty", "Raporty", routeFull),
          ribbonLink("zdarzenia", "Zdarzenia", routeFull),
          ribbonLink("alarmowanie", "Alarmy", routeFull),
        ]),
        ribbonGroup("Inwentaryzacja", [
          ribbonLink("assets", "Assets / protokół", routeFull),
          ribbonLink("inventory/dystrybucja", "Pakiety MSI", routeFull),
          ribbonLink("assets", "Kody kreskowe", routeFull),
          ribbonLink("ustawienia/zasoby", "Zasoby", routeFull),
          ribbonLink("users/produktywnosc", "Kategorie app", routeFull),
          ribbonLink("users/rozpoznawanie", "Rozpoznawanie", routeFull),
          ribbonLink("assets", "Wzorce", routeFull),
          ribbonLink("licencje", "Typy licencji", routeFull),
        ]),
        ribbonGroup("DataGuard", [
          ribbonLink("dataguard", "DataGuard", routeFull),
        ]),
        ribbonGroup("Wydruki", [
          ribbonLink("users/wydruki", "Wydruki", routeFull),
        ]),
        ribbonGroup("Compliance", [
          ribbonLink("regulacje", "Regulacje", routeFull),
          ribbonLink("ustawienia", "Opcje", routeFull),
        ]));
    }
    return h("div", { class: "ribbon", "aria-label": "Konsola" },
      h("div", { class: "ribbon-chrome" }, tabs, searchBtn),
      body);
  }

  const GLOBAL_SEARCH_ENTRIES = [
    ["przeglad", "AdminCenter / Przegląd", "dashboard"],
    ["helpdesk", "HelpDesk", "tickety"],
    ["helpdesk/tickety", "Tickety", "helpdesk"],
    ["helpdesk/komunikaty", "Komunikaty", "broadcast"],
    ["helpdesk/kb", "Baza wiedzy", "kb"],
    ["skrypty", "Biblioteka skryptów", "powershell"],
    ["inventory/dystrybucja", "Zadania dystrybucji / MSI", "deploy"],
    ["inventory/winget", "Zarządzanie oprogramowaniem / WinGet", "winget"],
    ["licencje", "Licencje / typ licencji", "seats"],
    ["assets", "Zasoby / protokół / kody / wzorce", "cmdb"],
    ["assets/graf", "Graf relacji CMDB", "relations"],
    ["computers", "Computers", "hosty"],
    ["agenci", "Agenci", "ota"],
    ["users", "Users / Activity", "smarttime"],
    ["users/wydruki", "Audyt wydruków", "print"],
    ["users/produktywnosc", "Kategorie aplikacji / produktywność", "apps"],
    ["dataguard", "DataGuard audyt", "usb"],
    ["raporty", "Raporty", "csv"],
    ["zdarzenia", "Dziennik zdarzeń", "security"],
    ["alarmowanie", "Alarmy", "alert"],
    ["powiadomienia", "Powiadomienia / SMTP", "actions"],
    ["regulacje", "Regulacje prawne", "rodo"],
    ["ustawienia", "Opcje", "options"],
    ["ustawienia/ogolne", "Opcje · Ogólne", "options"],
    ["ustawienia/skaner", "Opcje · Skaner plików", "filescan"],
    ["ustawienia/agent", "Opcje · Agent / tray", "tray"],
    ["siec", "Sieć / mapa", "network"],
    ["o-programie", "Licencja panelu", "license"],
    ["sygnalista", "Sygnalista", "whistleblower"],
  ];

  function openGlobalSearch() {
    const existing = document.getElementById("global-search-modal");
    if (existing) { existing.remove(); }
    const q = inp({ type: "search", placeholder: "Wyszukaj globalnie (moduły, opcje, narzędzia)…", autocomplete: "off" });
    const list = h("div", { class: "global-search-list", role: "listbox" });
    let items = GLOBAL_SEARCH_ENTRIES.slice();
    let idx = 0;
    const paint = () => {
      const needle = String(q.value || "").trim().toLowerCase();
      items = GLOBAL_SEARCH_ENTRIES.filter(([id, label, tags]) => {
        if (!needle) return true;
        return (id + " " + label + " " + (tags || "")).toLowerCase().includes(needle);
      }).slice(0, 14);
      if (idx >= items.length) idx = Math.max(0, items.length - 1);
      const rows = items.length
        ? items.map(([id, label], i) => h("button", {
          type: "button", role: "option", class: "global-search-item" + (i === idx ? " active" : ""),
          onclick: () => go(id),
        }, h("span", {}, label), h("code", { class: "mono" }, "#/" + id)))
        : [h("p", { class: "muted" }, "Brak wyników.")];
      list.replaceChildren(...rows);
    };
    const go = (id) => {
      overlay.remove();
      location.hash = "#/" + id;
    };
    const close = () => overlay.remove();
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(); }
      else if (ev.key === "ArrowDown") { ev.preventDefault(); idx = Math.min(idx + 1, items.length - 1); paint(); }
      else if (ev.key === "ArrowUp") { ev.preventDefault(); idx = Math.max(idx - 1, 0); paint(); }
      else if (ev.key === "Enter") {
        ev.preventDefault();
        if (items[idx]) go(items[idx][0]);
      }
    };
    q.addEventListener("input", () => { idx = 0; paint(); });
    q.addEventListener("keydown", onKey);
    const overlay = h("div", { id: "global-search-modal", class: "global-search-overlay", onclick: (ev) => { if (ev.target === overlay) close(); } },
      h("div", { class: "global-search-card", role: "dialog", "aria-label": "Wyszukiwanie globalne" },
        h("div", { class: "global-search-head" }, q, h("button", { type: "button", class: "btn sm", onclick: close }, "Esc")),
        list));
    document.body.append(overlay);
    paint();
    setTimeout(() => q.focus(), 0);
  }

  if (!window.__arnetGlobalSearchBound) {
    window.__arnetGlobalSearchBound = true;
    window.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && String(ev.key || "").toLowerCase() === "g") {
        if (!state.me) return;
        ev.preventDefault();
        openGlobalSearch();
      }
    });
  }

  function svcChip(key, status) {
    const st = status || "na";
    const cls = "svc-chip " + st + (key === "agent" ? " agent-chip" : "");
    return h("span", { class: cls, title: key.toUpperCase() + ": " + st }, key.toUpperCase());
  }
  function svcChipRow(services, opts) {
    const s = services || {};
    const chips = ["ping", "dns", "http", "snmp", "rdp", "ssh", "smb", "print"].map((k) => svcChip(k, s[k]));
    if (opts && opts.hasAgent != null) {
      chips.unshift(svcChip("agent", opts.hasAgent ? "ok" : "fail"));
    }
    return h("span", { class: "svc-chip-row" }, ...chips);
  }
  /** Build toner slots from snmp_oid checks (Printer-MIB pack). */
  function parseTonerSlots(checks) {
    const junkMsg = (s) => {
      const t = String(s || "").trim();
      if (!t) return true;
      if (/^avg\s+\d/i.test(t) || /loss\s+\d/i.test(t)) return true; // ICMP wrongly stored on OID checks
      if (/^public$/i.test(t) || /snmp skipped/i.test(t)) return true;
      return false;
    };
    const bySlot = {};
    (checks || []).forEach((c) => {
      const oid = String((c.params && c.params.oid) || "");
      const name = String(c.name || "").toLowerCase();
      const m = oid.match(/1\.3\.6\.1\.2\.1\.43\.11\.1\.1\.([689])\.1\.(\d+)$/)
        || name.match(/toner(\d+)_(descr|level|max)/);
      if (!m) return;
      let slot, kind;
      if (m[1] && m[2] && oid.includes("43.11")) {
        slot = m[2];
        kind = { "6": "descr", "9": "level", "8": "max" }[m[1]];
      } else {
        slot = m[1];
        kind = m[2];
      }
      if (!kind || !slot) return;
      if (!bySlot[slot]) bySlot[slot] = { slot: Number(slot) };
      const raw = String(c.last_message || "").trim();
      const usable = !junkMsg(raw);
      const num = usable ? parseFloat(raw) : NaN;
      if (kind === "descr") bySlot[slot].name = usable && raw ? raw : ("Toner " + slot);
      if (kind === "level" && Number.isFinite(num)) bySlot[slot].level = num;
      if (kind === "max" && Number.isFinite(num)) bySlot[slot].max = num;
    });
    return Object.keys(bySlot).map((k) => bySlot[k]).filter((t) => t.level != null || t.name).sort((a, b) => a.slot - b.slot).map((t) => {
      let pct = null;
      if (t.level != null && t.max != null && t.max > 0 && t.level >= 0) pct = (100 * t.level) / t.max;
      else if (t.level != null && t.level >= 0 && t.level <= 100) pct = t.level;
      return { name: t.name || ("Toner " + t.slot), level: t.level, max: t.max, pct };
    });
  }
  async function ensureGlobalSnmpPack(opts) {
    const a = await ask("Pakiet SNMP globalnie", [
      { text: "Dla drukarek: tonery Printer-MIB (CMYK). Dla switchy/firewalli: IF-MIB + polling portów. Idempotentne." },
      { name: "community", label: "Community", value: "public" },
      { name: "interval", label: "Interwał OID (s)", value: "300" },
      totpField,
    ], "Wdróż");
    if (!a) return null;
    try {
      const body = {
        community: (a.community || "public").trim() || "public",
        interval_sec: Math.max(60, parseInt(a.interval || "300", 10) || 300),
        totp_code: a.totp_code || "",
      };
      if (opts && opts.siteId) body.site_id = opts.siteId;
      const r = await api("POST", "/network/snmp-packs/ensure", body);
      info("Pakiet SNMP",
        h("p", {}, "Urządzenia: " + (r.devices || 0) + " · zastosowano: " + (r.applied || 0) +
          " · pominięto: " + (r.skipped || 0) + " · nowe checki: " + (r.created_checks || 0)),
        h("p", { class: "muted" }, "Typ ustawiany automatycznie (printer/switch/firewall) gdy był host/unknown."));
      return r;
    } catch (e) {
      info("Błąd", h("p", { class: "err" }, e.message));
      return null;
    }
  }
  /** nVision-style atlas health pills: blue=up, orange=warn, red=down */
  function atlasStatusBadges(counts) {
    const up = Number(counts && (counts.up != null ? counts.up : counts.up_count)) || 0;
    const warn = Number(counts && (counts.warn != null ? counts.warn : counts.warn_count)) || 0;
    const down = Number(counts && (counts.down != null ? counts.down : counts.down_count)) || 0;
    const total = Number(counts && (counts.devices != null ? counts.devices : counts.device_count)) || (up + warn + down);
    if (!total && !up && !warn && !down) return h("span", { class: "atlas-badges muted" }, "0");
    return h("span", { class: "atlas-badges", title: "up " + up + " · warn " + warn + " · down " + down },
      up ? h("span", { class: "atlas-badge up" }, String(up)) : null,
      warn ? h("span", { class: "atlas-badge warn" }, String(warn)) : null,
      down ? h("span", { class: "atlas-badge down" }, String(down)) : null);
  }
  async function detectDeviceServices(deviceId, opts) {
    const a = await ask("Wykryj serwisy — skan portów", [
      { text: "Skanuje porty z Opcje → Monitorowanie → tcp_services (SSH/HTTP/SMB/RDP/SNMP/print…). Tworzy checki i odświeża chipy na mapie." },
      totpField,
    ], "Wykryj");
    if (!a) return null;
    try {
      const r = await api("POST", "/network/devices/" + encodeURIComponent(deviceId) + "/detect-services", {
        totp_code: a.totp_code || "",
      });
      const open = r.open || 0;
      const created = r.created || 0;
      info("Wykrywanie serwisów",
        h("p", {}, "Otwarte: " + open + " · utworzono checków: " + created + " · zaktualizowano: " + (r.updated || 0)),
        h("p", { class: "muted" }, "Porty: " + ((r.ports || []).join(", ") || "—")),
        r.partial ? h("p", { class: "muted" }, "Skan częściowy (limit czasu).") : null,
        r.services ? h("div", { class: "mt" }, svcChipRow(r.services)) : null);
      if (opts && opts.onDone) opts.onDone(r);
      return r;
    } catch (e) {
      info("Błąd", h("p", { class: "err" }, e.message));
      return null;
    }
  }
  /** Primary label like nVision: hostname/DNS first, IP only as fallback. */
  function deviceDisplayName(d) {
    if (!d) return "—";
    if (d.display_name) return d.display_name;
    const host = (d.hostname || d.agent_hostname || "").trim();
    const ip = (d.ip || d.last_ip || "").trim();
    if (host && host !== ip && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && host.toLowerCase() !== "gateway") return host;
    if ((d.agent_hostname || "").trim()) return d.agent_hostname.trim();
    return host || ip || "—";
  }
  function deviceSecondaryIP(d) {
    const ip = (d && (d.ip || d.last_ip) || "").trim();
    const primary = deviceDisplayName(d);
    if (!ip || ip === primary) return "";
    return ip;
  }
  function latencyLabel(d) {
    if (d == null || d.last_latency_ms == null || d.last_latency_ms === "") return null;
    const n = Math.round(Number(d.last_latency_ms));
    if (Number.isNaN(n)) return null;
    return n + " ms";
  }
  function windowsIconKind(osBlob) {
    const s = String(osBlob || "").toLowerCase();
    if (!s) return null;
    if (s.includes("windows server") || /\bserver\s*20(08|12|16|19|22|25)\b/.test(s) || s.includes("windows server")) {
      if (s.includes("2025")) return "winserver2025";
      if (s.includes("2022")) return "winserver2022";
      if (s.includes("2019")) return "winserver2019";
      if (s.includes("2016")) return "winserver2016";
      if (s.includes("2012")) return "winserver2012";
      return "winserver";
    }
    if (s.includes("windows 11") || /\bwin\s*11\b/.test(s) || s.includes("windows11")) return "win11";
    if (s.includes("windows 10") || /\bwin\s*10\b/.test(s) || s.includes("windows10")) return "win10";
    if (s.includes("windows 8") || s.includes("windows8") || /\bwin\s*8\b/.test(s)) return "win8";
    if (s.includes("windows 7") || s.includes("windows7") || /\bwin\s*7\b/.test(s) || s.includes("nt 6.1")) return "win7";
    if (s.includes("windows")) return "windows";
    return null;
  }
  function deviceIconKind(d) {
    if (!d) return "host";
    // Prefer freshly resolved OS/type over stale server icon_kind when OS string is richer.
    const os = String(d.agent_os || d.os || d.inventory_os || "").toLowerCase();
    const g = String(d.group || "").toLowerCase();
    const t = String(d.device_type || "").toLowerCase();
    const snmp = String(d.snmp_sysdescr || "").toLowerCase();
    const vendor = String(d.vendor || "").toLowerCase();
    const svc = d.services || {};
    const blob = [os, g, t, snmp, vendor, d.hostname || "", d.display_name || ""].join(" ");
    const win = windowsIconKind(os) || windowsIconKind(g) || windowsIconKind(snmp);
    if (win) return win;
    if (g === "firewall" || t === "firewall" || /firewall|forti|pfsense|opnsense|palo\s*alto/.test(blob)) return "firewall";
    if (t === "router" || g === "router" || (/\brouter\b|\bgateway\b/.test(blob) && !/windows|linux/.test(os))) return "router";
    if (g === "nas" || t === "nas" || /synology|qnap|true\s*nas|\bnas\b|netapp/.test(blob)) return "nas";
    if (g === "switch" || t === "switch" || /\bswitch\b|catalyst|procurve|nx-os/.test(blob)) return "switch";
    if (g === "printer" || t === "printer" || svc.print === "ok" ||
      /printer|mfp|laserjet|officejet|jetdirect|kyocera|xerox|ricoh|brother|lexmark/.test(blob)) return "printer";
    if (t === "ap" || g === "ap" || /access\s*point|\bwap\b|unifi|aironet|wifi\s*ap/.test(blob)) return "ap";
    if (t === "camera" || g === "camera" || /ip\s*camera|axis|hikvision|dahua|onvif/.test(blob)) return "camera";
    if (t === "ups" || g === "ups" || /\bups\b|smart-ups|\bapc\b/.test(blob)) return "ups";
    if (g === "server" || t === "server" || (/\bserver\b/.test(blob) && !win)) return "server";
    if (/linux|ubuntu|debian|centos|rhel|redhat/.test(os) || g === "linux") return "linux";
    if (d.icon_kind) {
      const ik = String(d.icon_kind).toLowerCase();
      if (ik && ik !== "windows" && ik !== "pc") return ik;
      if (ik === "windows" || ik === "pc") {
        const w2 = windowsIconKind(os) || windowsIconKind(g);
        if (w2) return w2;
        return ik;
      }
    }
    if (d.has_agent || d.node_kind === "agent" || d.agent_id) return "pc";
    return "host";
  }
  function deviceIconEl(d, opts) {
    opts = opts || {};
    const kind = deviceIconKind(d);
    const online = d && (d.status === "up" || d.online || d.agent_online);
    const down = d && (d.status === "down" || (d.online === false && d.has_agent) || d.agent_online === false);
    const mapMode = !!opts.map;
    const snmp = d && d.services && d.services.snmp;
    // Map: no badge clutter — status via outline. List/detail: at most one badge (priority: down > SNMP).
    let badge = null;
    if (!mapMode) {
      if (down) badge = h("span", { class: "dev-icon-badge down" }, "OFF");
      else if (snmp === "ok" || snmp === "fail") badge = h("span", { class: "dev-icon-badge snmp " + snmp }, "SNMP");
    }
    const label = (d && (d.group || d.device_type || kind)) || kind;
    return h("div", {
      class: "dev-icon kind-" + kind + (online ? " online" : "") + (down ? " down" : "") + (opts.class ? (" " + opts.class) : ""),
      title: label,
      "data-kind": kind,
    }, badge);
  }
  function openNetworkDevice(d) {
    if (!d) return;
    if (d.node_kind === "agent" && (d.agent_id || d.id) && !d.ip && !d.site_id) {
      location.hash = "#/computers/" + encodeURIComponent(d.agent_id || d.id);
      return;
    }
    const id = d.id || d.device_id;
    if (id) location.hash = "#/siec/urzadzenie/" + encodeURIComponent(id);
  }
  function mapNodeMeta(d, opts) {
    opts = opts || {};
    const compact = !!opts.compact;
    const name = deviceDisplayName(d);
    const shortName = name.length > (compact ? 14 : 22) ? (name.slice(0, compact ? 12 : 20) + "…") : name;
    const ip = deviceSecondaryIP(d);
    const lat = latencyLabel(d);
    // Compact/minimap: icon + short label only (IP/latency/AGENT stay in title tooltip).
    if (compact) {
      return [h("div", { class: "net-label" }, shortName)];
    }
    const agentMark = d && d.has_agent
      ? h("span", { class: "net-agent-dot", title: "Agent zainstalowany" }, "")
      : null;
    const metaBits = [];
    if (lat) metaBits.push(h("span", { class: "net-latency" }, lat));
    if (agentMark) metaBits.push(agentMark);
    return [
      metaBits.length ? h("div", { class: "net-node-meta" }, ...metaBits) : null,
      h("div", { class: "net-label" }, shortName),
      ip ? h("div", { class: "net-ip mono" }, ip) : null,
    ].filter(Boolean);
  }
  function osGroupLabel(os) {
    const s = String(os || "").toLowerCase();
    if (s.includes("windows 11")) return "Windows 11";
    if (s.includes("windows 10")) return "Windows 10";
    if (s.includes("windows 8")) return "Windows 8";
    if (s.includes("windows 7")) return "Windows 7";
    if (s.includes("windows server 2025")) return "Windows Server 2025";
    if (s.includes("windows server 2022")) return "Windows Server 2022";
    if (s.includes("windows server 2019")) return "Windows Server 2019";
    if (s.includes("windows server 2016")) return "Windows Server 2016";
    if (s.includes("windows server")) return "Windows Server";
    if (s.includes("windows")) return "Windows";
    if (s.includes("linux") || s.includes("ubuntu") || s.includes("debian")) return "Linux";
    if (!s) return "Nieznany OS";
    return String(os).slice(0, 40);
  }
  function distProgressBar(pct, state) {
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    return h("div", { class: "dist-progress " + (state || ""), title: p + "%" },
      h("div", { class: "dist-progress-fill", style: "width:" + p + "%" }),
      h("span", { class: "dist-progress-label" }, p + "%"));
  }

  function statusContextLabel(me) {
    if (me.tenant_name) {
      return me.tenant_name + (me.branch_name ? " · " + me.branch_name : "");
    }
    if (state.contextTenant && state._clientsCache) {
      const c = state._clientsCache.find((x) => x.id === state.contextTenant);
      if (c) return "klient: " + c.name;
    }
    if (!isClient() && !me.tenant_id) return "Atlas · wszyscy klienci";
    return "—";
  }

  function importanceLabel(v) {
    return ({ critical: "Krytyczna", important: "Ważna", normal: "Normalna", low: "Niska" })[String(v || "").toLowerCase()] || "Normalna";
  }

  function mibFavSet() {
    try { return new Set(JSON.parse(localStorage.getItem("arnet_mib_favs") || "[]")); } catch (_) { return new Set(); }
  }
  function mibFavToggle(id) {
    const s = mibFavSet();
    if (s.has(id)) s.delete(id); else s.add(id);
    localStorage.setItem("arnet_mib_favs", JSON.stringify([...s]));
  }

  async function refreshEventDrawerData() {
    try {
      const [ov, na] = await Promise.all([
        api("GET", "/dashboard/overview").catch(() => null),
        api("GET", "/network/alerts").catch(() => ({ alerts: [] })),
      ]);
      if (ov) state._statusOverview = ov;
      state._eventNetAlerts = (na && na.alerts) || [];
    } catch (_) { /* ignore */ }
  }

  function buildEventDrawerPanel() {
    const open = !!state._eventDrawerOpen;
    if (!open) return h("div", { id: "shell-event-drawer", class: "event-drawer collapsed", "aria-hidden": "true" });
    const alerts = (state._statusOverview && state._statusOverview.recent_alerts) || [];
    const netAlerts = state._eventNetAlerts || [];
    return h("div", { id: "shell-event-drawer", class: "event-drawer", role: "region", "aria-label": "Szuflada zdarzeń" },
      h("div", { class: "event-drawer-head" },
        h("strong", {}, "Zdarzenia"),
        h("span", { class: "muted" }, "host + sieć"),
        h("span", { class: "event-drawer-spacer" }),
        h("a", { class: "btn sm", href: "#/zdarzenia" }, "Zdarzenia"),
        h("a", { class: "btn sm", href: "#/alarmowanie" }, "Alarmowanie"),
        h("button", { class: "btn sm", type: "button", onclick: () => { state._eventDrawerOpen = false; render(); } }, "Zamknij")),
      h("div", { class: "event-drawer-body" },
        h("div", {},
          h("h3", {}, "Hosty"),
          table(["Czas", "Sev", "Tytuł", "Host"], alerts.slice(0, 8).map((a) => h("tr", {},
            h("td", {}, fmtDate(a.created_at)),
            h("td", {}, sevBadge(a.severity)),
            h("td", {}, a.title || "—"),
            h("td", {}, a.host || "—"))), "Brak")),
        h("div", {},
          h("h3", {}, "Sieć"),
          table(["Czas", "Sev", "Tytuł", "Status"], netAlerts.slice(0, 8).map((a) => h("tr", {},
            h("td", {}, fmtDate(a.created_at)),
            h("td", {}, a.severity || "—"),
            h("td", {}, a.title || "—"),
            h("td", {}, a.status || "—"))), "Brak"))));
  }

  async function openStatusEventDrawer() {
    state._eventDrawerOpen = !state._eventDrawerOpen;
    if (state._eventDrawerOpen) await refreshEventDrawerData();
    render();
  }

  function buildStatusbar(me) {
    const o = state._statusOverview || {};
    const net = o.network || {};
    const up = net.up || 0, warn = net.warn || 0, down = net.down || 0;
    const chkOk = net.checks_ok || 0, chkDown = net.checks_down || 0;
    const openAl = o.open_alerts || 0;
    return h("footer", { class: "statusbar", id: "shell-statusbar" },
      h("span", { class: "statusbar-item mono" }, "panel v" + me.version),
      h("span", { class: "statusbar-sep", "aria-hidden": "true" }, "·"),
      h("span", { class: "statusbar-item" }, roleLabel()),
      h("span", { class: "statusbar-sep", "aria-hidden": "true" }, "·"),
      h("span", { class: "statusbar-item statusbar-ctx" }, statusContextLabel(me)),
      h("span", { class: "statusbar-sep", "aria-hidden": "true" }, "·"),
      h("span", {
        class: "statusbar-item statusbar-chip" + (down ? " hot" : warn ? " warn" : " ok"),
        title: "Urządzenia sieciowe: up / warn / down",
      }, "Urz. ", String(up), "/", String(warn), "/", String(down)),
      h("span", {
        class: "statusbar-item statusbar-chip" + (chkDown ? " hot" : " ok"),
        title: "Checki / usługi: OK / FAIL",
      }, "Usł. ", String(chkOk), "/", String(chkDown)),
      h("button", {
        class: "statusbar-item statusbar-chip statusbar-btn" + (openAl ? " hot" : "") + (state._eventDrawerOpen ? " active" : ""),
        type: "button",
        title: state._eventDrawerOpen ? "Zamknij szufladę zdarzeń" : "Otwórz szufladę zdarzeń",
        "aria-pressed": state._eventDrawerOpen ? "true" : "false",
        onclick: () => openStatusEventDrawer(),
      }, "Alarmy ", String(openAl)),
      h("span", { class: "statusbar-spacer" }),
      h("span", { class: "statusbar-clock mono", id: "shell-clock" }, statusClockText()));
  }

  async function refreshStatusTotals() {
    if (!state.me) return;
    try {
      state._statusOverview = await api("GET", "/dashboard/overview");
    } catch (_) { /* ignore */ }
    if (!shellRoot) return;
    const old = shellRoot.querySelector("#shell-statusbar");
    if (old) old.replaceWith(buildStatusbar(state.me));
  }

  function ensureStatusTotalsPoll() {
    if (statusTotalsTimer) return;
    refreshStatusTotals();
    statusTotalsTimer = setInterval(refreshStatusTotals, 60000);
  }

  async function openDeviceCounterWizard(dev) {
    try {
      const pr = await api("GET", "/network/counter-presets");
      const presets = pr.presets || [];
      if (!presets.length) {
        info("Liczniki", h("p", { class: "muted" }, "Brak presetów."));
        return;
      }
      const a = await ask("Utwórz licznik — " + (dev.hostname || dev.ip || ""), [
        { text: "Tworzy checki snmp_oid (ruch IF-MIB, CPU HOST-RESOURCES, własny OID…) z opcjonalnymi progami." },
        { name: "preset_id", label: "Typ licznika", options: presets.map((p) => [p.id, (p.category || "") + ": " + p.name]) },
        { name: "name", label: "Etykieta (opcjonalnie)", placeholder: "np. WAN uplink" },
        { name: "if_index", label: "ifIndex / indeks (≥1, dla IF/storage)", placeholder: "1", value: "1" },
        { name: "oid", label: "OID (tylko Własny OID)", placeholder: "1.3.6.1.2.1.1.5.0" },
        { name: "community", label: "Community", placeholder: "public", value: "public" },
        { name: "interval", label: "Interwał (s)", placeholder: "60", value: "60" },
        { name: "warn_at", label: "Próg ostrzeżenia (opcjonalnie)", placeholder: "np. 80" },
        { name: "crit_at", label: "Próg krytyczny (opcjonalnie)", placeholder: "np. 95" },
        totpField,
      ], "Utwórz");
      if (!a || !a.preset_id) return;
      const body = {
        preset_id: a.preset_id,
        name: (a.name || "").trim(),
        community: (a.community || "public").trim() || "public",
        if_index: Math.max(0, parseInt(a.if_index || "0", 10) || 0),
        oid: (a.oid || "").trim(),
        interval_sec: Math.max(15, parseInt(a.interval || "60", 10) || 60),
        totp_code: a.totp_code || "",
      };
      const warn = parseFloat(a.warn_at);
      const crit = parseFloat(a.crit_at);
      if (Number.isFinite(warn)) body.warn_at = warn;
      if (Number.isFinite(crit)) body.crit_at = crit;
      const r = await api("POST", "/network/devices/" + encodeURIComponent(dev.id) + "/counters", body);
      info("Licznik", h("p", {}, "Utworzono " + (r.count || 0) + " checków SNMP OID."));
      return r;
    } catch (e) {
      info("Błąd", h("p", { class: "err" }, e.message));
      return null;
    }
  }

  function crumbs(routeFull) {
    const base = routeFull.split("/").slice(0, 2).join("/");
    const meta = ROUTE_META[routeFull] || ROUTE_META[base] || ROUTE_META[routeFull.split("/")[0]] || ["Panel", routeFull];
    return h("nav", { class: "crumbs", "aria-label": "Ścieżka" },
      h("a", { href: "#/przeglad" }, "Ar-Net"),
      h("span", { class: "crumbs-sep" }, "/"),
      h("span", {}, meta[0]),
      h("span", { class: "crumbs-sep" }, "/"),
      h("strong", {}, meta[1]));
  }

  function moduleBanner(title, lead, caps, actions) {
    const capNode = (c) => {
      if (c && typeof c === "object" && c.href) {
        return h("a", { class: "cap cap-link", href: c.href, title: c.title || c.label }, c.label);
      }
      return h("span", { class: "cap" }, typeof c === "string" ? c : (c && c.label) || "");
    };
    return h("section", { class: "module-banner" },
      h("div", { class: "module-banner-copy" },
        h("h1", {}, title),
        lead ? h("p", { class: "lead" }, lead) : null,
        caps && caps.length ? h("div", { class: "cap-row" }, caps.map(capNode)) : null),
      actions && actions.length ? h("div", { class: "module-banner-actions" }, ...actions) : null);
  }

  function shell(content) {
    document.body.classList.add("console-mode");
    const me = state.me;
    const routeFull = (state.route || "przeglad").split("?")[0];
    const nav = buildNav(routeFull);
    const menubar = buildMenubar(routeFull);
    const statusbar = buildStatusbar(me);
    const eventDrawer = buildEventDrawerPanel();
    const clientLabel = me.tenant_name
      ? h("div", { class: "side-foot", id: "shell-foot" },
          h("div", { class: "side-foot-title" }, me.tenant_name),
          me.branch_name ? h("div", { class: "muted" }, "Oddział: " + me.branch_name) : null,
          h("div", { class: "mono" }, "panel v" + me.version))
      : h("div", { class: "side-foot", id: "shell-foot" },
          h("div", { class: "side-foot-title" }, "MSP · okno 20:00–2:00"),
          h("div", { class: "muted" }, "Moduły Ar-Net Control Panel"),
          h("div", { class: "mono" }, "panel v" + me.version));
    const logout = h("button", { class: "btn sm", onclick: async () => { try { await api("POST", "/auth/logout"); } catch (_) { /* ignore */ } state.me = null; location.hash = ""; showLogin("Wylogowano."); } }, "Wyloguj");
    const roleBadge = h("span", { class: isClient() ? "badge info" : "badge cyan" }, roleLabel());
    const mspSwitch = (!isClient() && !me.tenant_id) ? h("select", {
      class: "ctx-tenant", title: "Kontekst klienta SaaS — izolacja danych per tenant. HelpDesk/Users/Sieć filtrują po wybranym kliencie.",
      onchange: (ev) => {
        state.contextTenant = ev.target.value || "";
        if (state.contextTenant) localStorage.setItem("arnet_ctx_tenant", state.contextTenant);
        else localStorage.removeItem("arnet_ctx_tenant");
        render();
      },
    }, h("option", { value: "" }, "Wszyscy klienci (Atlas)"),
      ...(state._clientsCache || []).map((c) => h("option", { value: c.id, selected: state.contextTenant === c.id ? true : null }, c.name)))
      : null;
    const ctxName = me.tenant_name
      || (state.contextTenant && state._clientsCache
        ? ((state._clientsCache.find((c) => c.id === state.contextTenant) || {}).name || "…")
        : "");
    const ctxBadge = ctxName ? h("span", { class: "badge warn", title: "Aktywny tenant — dane nie mieszają się między klientami" }, "klient: " + ctxName) : null;
    const saasHint = (!isClient() && !me.tenant_id && !state.contextTenant)
      ? h("span", { class: "badge", title: "Wybierz klienta w przełączniku Atlas, aby pracować w izolowanym kontekście SaaS" }, "wybierz klienta")
      : null;
    const navToggle = h("button", {
      type: "button", class: "nav-toggle btn sm", "aria-label": "Menu modułów",
      onclick: () => document.body.classList.toggle("nav-open"),
    }, "Menu");
    const top = h("div", { class: "top topbar" },
      h("div", { class: "topbar-left" },
        h("div", { class: "topbar-title-row" }, navToggle, crumbs(routeFull)),
        h("div", { class: "topbar-meta" },
          state.demo ? h("span", { class: "badge demo", title: "ARNET_DEMO_DATA=true" }, "TRYB DEMO") : null,
          ctxBadge, saasHint, mspSwitch)),
      h("div", { class: "who" }, roleBadge, h("span", { class: "who-name" }, me.display_name || me.email), logout));
    const tenantStrip = (!isClient() && !me.tenant_id && !state.contextTenant)
      ? h("div", { class: "tenant-strip" },
          h("span", {}, "SaaS: wybierz klienta (Atlas), aby izolować Sieć / Users / HelpDesk."))
      : (isClient() && me.tenant_name
        ? h("div", { class: "tenant-strip on" },
            h("span", {}, "Admin klienta ", h("b", {}, me.tenant_name),
              me.branch_name ? " · " + me.branch_name : "",
              " — tylko Twoja organizacja."))
        : null);
    const mainKids = [top, tenantStrip, content].filter(Boolean);

    // Reuse shell chrome: swap nav + main only (avoids remounting 40+ links every route).
    if (shellRoot && document.body.contains(shellRoot) && shellRoot.isConnected) {
      const side = shellRoot.querySelector(".side");
      const oldNav = side && side.querySelector("nav.nav");
      const oldFoot = side && side.querySelector(".side-foot");
      const tag = side && side.querySelector(".side-tagline");
      if (oldNav) oldNav.replaceWith(nav);
      if (oldFoot) oldFoot.replaceWith(clientLabel);
      else if (side) side.append(clientLabel);
      if (tag) tag.textContent = isClient() ? "Panel admina klienta" : "Konsola MSP · SaaS";
      // Ribbon must replace the outer chrome node — never nest another .ribbon inside .menubar.
      shellRoot.querySelectorAll(".ribbon .ribbon").forEach((n) => n.remove());
      const ws = shellRoot.querySelector(".workspace");
      const oldRibbon = (ws && ws.querySelector(":scope > .ribbon")) || shellRoot.querySelector(".ribbon")
        || (ws && ws.querySelector(":scope > .menubar")) || shellRoot.querySelector(".menubar");
      if (oldRibbon) oldRibbon.replaceWith(menubar);
      else if (ws) ws.insertBefore(menubar, ws.firstChild);
      const oldDrawer = shellRoot.querySelector("#shell-event-drawer");
      if (oldDrawer) oldDrawer.replaceWith(eventDrawer);
      const oldStatus = shellRoot.querySelector(".statusbar");
      if (oldStatus) oldStatus.replaceWith(statusbar);
      else {
        const workspace = shellRoot.querySelector(".workspace");
        if (workspace) {
          if (!shellRoot.querySelector("#shell-event-drawer")) workspace.append(eventDrawer);
          workspace.append(statusbar);
        }
      }
      if (!shellRoot.querySelector("#shell-event-drawer")) {
        const workspace = shellRoot.querySelector(".workspace");
        const st = workspace && workspace.querySelector(".statusbar");
        if (workspace && st) workspace.insertBefore(eventDrawer, st);
        else if (workspace) workspace.append(eventDrawer);
      }
      const main = shellRoot.querySelector("#main");
      if (main) main.replaceChildren(...mainKids);
      else {
        const workspace = shellRoot.querySelector(".workspace");
        if (workspace) workspace.insertBefore(h("main", { class: "main", id: "main" }, ...mainKids), workspace.querySelector("#shell-event-drawer") || workspace.querySelector(".statusbar") || null);
        else shellRoot.append(h("main", { class: "main", id: "main" }, ...mainKids));
      }
      refreshStatusClock(shellRoot.querySelector("#shell-clock"));
      ensureStatusTotalsPoll();
    } else {
      const backdrop = h("div", {
        class: "nav-backdrop",
        onclick: () => document.body.classList.remove("nav-open"),
        "aria-hidden": "true",
      });
      const side = h("aside", { class: "side" },
        brand(),
        h("p", { class: "side-tagline muted" }, isClient() ? "Panel admina klienta" : "Konsola MSP · SaaS"),
        nav, clientLabel);
      const workspace = h("div", { class: "workspace" },
        menubar,
        h("main", { class: "main", id: "main" }, ...mainKids),
        eventDrawer,
        statusbar);
      shellRoot = h("div", { class: "shell", id: "shell-root" },
        backdrop, side, workspace);
      mount(shellRoot);
      refreshStatusClock(shellRoot.querySelector("#shell-clock"));
      ensureStatusTotalsPoll();
    }

    if (!isClient() && !me.tenant_id && state._clientsCache === undefined && !state._clientsLoading) {
      state._clientsLoading = true;
      api("GET", "/clients").then((r) => { state._clientsCache = r.clients || []; state._clientsLoading = false; render(); })
        .catch(() => { state._clientsCache = []; state._clientsLoading = false; });
    }
  }

  function viewNotFound(route) {
    const path = route || "przeglad";
    loadInto(async () => {
      shell(h("div", { class: "stack" },
        pageHead("Nieznana trasa", "#/" + path),
        h("section", { class: "card" },
          h("p", {}, "Brak widoku dla ", h("code", { class: "mono" }, "#/" + path), "."),
          h("p", { class: "muted" }, "Sprawdź adres w pasku nawigacji lub wróć na dashboard."),
          h("a", { class: "btn primary", href: "#/przeglad" }, "Przejdź do przeglądu"))));
    });
  }

  function render() {
    if (!state.me) return;
    state.route = (location.hash || "#/przeglad").replace(/^#\/?/, "").split("?")[0] || "przeglad";
    const parts = state.route.split("/");
    let r = parts[0];
    // Legacy bookmark: #/kopie → #/nakivo
    if (r === "kopie") {
      location.hash = "#/nakivo" + (parts[1] ? "/" + parts.slice(1).join("/") : "");
      return;
    }
    if ((r === "agenci" || r === "computers") && parts[1]) {
      viewAgentPage(parts[1], parts[2] || "podstawowe", r === "computers" ? "computers" : "agenci");
      return;
    }
    // HelpDesk: #/helpdesk → tickety; #/helpdesk/tickety/{id} → detail; #/helpdesk/<sub> → widok.
    if (r === "helpdesk") {
      if (parts[1] === "tickety" && parts[2]) { viewHDTicketDetail(parts[2]); return; }
      if (parts[1] === "kb" && parts[2]) { viewHDKBDetail(parts[2]); return; }
      if (parts[1] === "sciezki-zatwierdzen") { viewHDApprovalWorkflows(); return; }
      if (parts[1] === "chat" && parts[2]) { viewHDChatThread(parts[2]); return; }
      r = parts[1] ? ("helpdesk/" + parts[1]) : "helpdesk";
    }
    if (r === "inventory") {
      if (parts[1] === "dystrybucja") { viewInventoryDystrybucja(); return; }
      if (parts[1] === "winget") { viewInventoryWinget(); return; }
      if (parts[1] === "offline") { viewOfflineScanner(); return; }
      if (!parts[1]) { viewInventoryLanding(); return; }
    }
    if (r === "skrypty") { viewSkryptyHub(); return; }
    if (r === "network" && !parts[1]) { viewNetworkLanding(); return; }
    if (r === "alarmowanie" && !parts[1]) { viewAlarmowanieLanding(); return; }
    // Users hub defaults to Activity summary tab.
    if (r === "users" && !parts[1]) {
      location.hash = "#/users/podsumowanie";
      return;
    }
    // Handle siec sub-routes.
    if (r === "siec" && parts[1]) {
      if (parts[1] === "urzadzenie" && parts[2]) { viewNetworkDevice(parts[2], parts[3] || "ogolne"); return; }
      const siecSubRoutes = {
        "syslog": viewSyslog,
        "traps": viewSNMPTraps,
        "port-maps": viewPortMaps,
        "netflow": viewNetFlow,
        "mib-browser": viewMIBBrowser,
        "snmpv3": viewSNMPv3Creds,
        "uptime-report": viewNetworkUptimeReport,
        "mapy": viewNetworkMaps,
        "duplikaty": viewNetworkDuplicates,
      };
      if (siecSubRoutes[parts[1]]) { siecSubRoutes[parts[1]](); return; }
    }
    if (r === "platforma" && parts[1] === "profile-agentow") { viewAgentProfiles(); return; }
    if (r === "regulacje") { viewRegulacje(parts[1]); return; }
    if (r === "sygnalista") { viewSygnalista(parts[1]); return; }
    if (r === "moje-zasoby") { viewMyAssets(); return; }
    if (r === "moja-aktywnosc") { viewMyActivity(); return; }
    // Handle assets sub-routes.
    if (r === "assets" && parts[1] === "graf") { viewAssetRelationGraph(); return; }
    if (r === "assets" && parts[1] && parts[1] !== "new") {
      viewAssetDetail(parts[1]); return;
    }
    // Handle users sub-routes.
    if (r === "users" && parts[1]) {
      if (parts[1] === "uzytkownik" && parts[2]) {
        viewUserProperties(decodeURIComponent(parts.slice(2).join("/")));
        return;
      }
      const usersSubRoutes = {
        "ad-connectors": viewADConnectors,
        "ad-tree": viewADTree,
        "ad-rsop": viewADRsop,
        "wizytowki": viewADBusinessCards,
        "productywnosc-trend": viewProductivityTrend,
        "smart-groups": viewSmartGroups,
        "merge": viewUserMerge,
        "obecnosc": viewUsersPresence,
      };
      if (usersSubRoutes[parts[1]]) { usersSubRoutes[parts[1]](); return; }
    }
    const views = {
      przeglad: viewOverview, computers: viewComputers, agenci: viewAgents, users: viewHostUsers, siec: viewNetwork,
      zdarzenia: viewEvents, powiadomienia: viewNotifications, nakivo: viewNakivo, aktualizacje: viewUpdates, licencje: viewLicenses,
      dataguard: viewDataGuard, raporty: viewReports, przywracanie: viewRestore, produkt: viewProduct,
      "o-programie": viewAbout,
      klienci: viewClientsAdmin, uzytkownicy: viewUsersAdmin, audyt: viewAuditAdmin, bezpieczenstwo: viewSecurityAdmin,
      ustawienia: viewSettings,
      inventory: viewInventoryLanding,
      network: viewNetworkLanding,
      alarmowanie: viewAlarmowanieLanding,
      assets: viewAssets,
      "assets/graf": viewAssetRelationGraph,
      "moje-zasoby": viewMyAssets,
      "moja-aktywnosc": viewMyActivity,
      sygnalista: viewSygnalista,
      "inventory/offline": viewOfflineScanner,
      "inventory/dystrybucja": viewInventoryDystrybucja,
      "inventory/winget": viewInventoryWinget,
      skrypty: viewSkryptyHub,
      helpdesk: viewHelpdeskLanding,
      "dataguard/device-policy": viewDGDevicePolicy,
      "helpdesk/tickety": viewHDTickets, "helpdesk/nowy": viewHDNewTicket,
      "helpdesk/sla": viewHDSLA, "helpdesk/kb": viewHDKB,
      "helpdesk/sciezki-zatwierdzen": viewHDApprovalWorkflows,
      "helpdesk/chat": viewHDChat, "helpdesk/komunikaty": viewHDBroadcasts,
      "helpdesk/poczta": viewHDMail, "helpdesk/raporty": viewHDReports,
      "helpdesk/kategorie": viewHDCategories,
      "helpdesk/pola": viewHDFields,
      "helpdesk/zastepstwa": viewHDSubstitutions,
      "helpdesk/kpi": viewHDKPIDashboard,
      mobile: viewMobileDevices,
      "dataguard/acls": viewDataGuardACLs,
    };
    const routeFull = state.route.split("?")[0];
    const handler = views[routeFull] || views[r];
    if (handler) {
      handler();
      return;
    }
    if (String(r).startsWith("helpdesk")) {
      viewHDTickets();
      return;
    }
    viewNotFound(routeFull);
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

  // Browser notification + optional beep for critical alerts (Alarmowanie).
  let _lastCriticalAlertId = null;
  function playAlertBeep() {
    if (localStorage.getItem("arnet_alert_sound") === "0") return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const o = ctx.createOscillator();
      const g = ctx.createGain();
      o.type = "sine";
      o.frequency.value = 880;
      g.gain.value = 0.08;
      o.connect(g);
      g.connect(ctx.destination);
      o.start();
      g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.35);
      o.stop(ctx.currentTime + 0.4);
      setTimeout(() => ctx.close().catch(() => {}), 500);
    } catch (_) { /* ignore */ }
  }
  async function checkCriticalAlerts() {
    if (!state.me) return;
    const notifyOn = localStorage.getItem("arnet_alert_notify") === "1";
    const soundOn = localStorage.getItem("arnet_alert_sound") !== "0";
    if (!notifyOn && !soundOn) return;
    try {
      const res = await api("GET", "/alerts?severity=critical&limit=1").catch(() => null);
      if (!res || !res.alerts || !res.alerts.length) return;
      const latest = res.alerts[0];
      if (latest && latest.id !== _lastCriticalAlertId) {
        _lastCriticalAlertId = latest.id;
        if (notifyOn && "Notification" in window && Notification.permission === "granted") {
          new Notification("Ar-Net Alert", { body: latest.title || "Nowy alert krytyczny", icon: "/favicon.ico" });
        }
        if (soundOn) playAlertBeep();
      }
    } catch (_) { /* ignore */ }
  }
  setInterval(checkCriticalAlerts, 60000);

  // ---------- views ----------
  function kpi(label, value, sub, cls, barPct, barHot) {
    const bar = barPct === undefined ? null : h("div", { class: "bar" + (barHot ? " hot" : "") }, h("i"));
    if (bar) bar.firstChild.style.width = Math.max(0, Math.min(100, barPct)) + "%";
    return h("div", { class: "card kpi " + (cls || "") }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "sub" }, sub), bar);
  }
  function kpiLink(href, label, value, sub, cls, barPct, barHot) {
    return h("a", { class: "kpi-link", href, title: "Przejdź: " + label, "aria-label": label }, kpi(label, value, sub, cls, barPct, barHot));
  }
  /** Stacked productivity bar: parts = { productive, neutral, unproductive, unclassified } (any unit). */
  function prodBar(parts, opts) {
    const p = parts || {};
    const vals = {
      productive: Number(p.productive) || 0,
      neutral: Number(p.neutral) || 0,
      unproductive: Number(p.unproductive) || 0,
      unclassified: Number(p.unclassified) || 0,
    };
    const total = vals.productive + vals.neutral + vals.unproductive + vals.unclassified;
    const pct = (n) => total > 0 ? Math.max(0, Math.round((n / total) * 1000) / 10) : 0;
    const legend = !(opts && opts.hideLegend);
    const fmt = (opts && opts.fmt) || ((n) => String(Math.round(n)));
    return h("div", { class: "st-prod-wrap" },
      legend ? h("div", { class: "st-prod-legend" },
        h("span", {}, h("i", { class: "ok" }), "Produktywne " + fmt(vals.productive) + " (" + pct(vals.productive) + "%)"),
        h("span", {}, h("i", { class: "neu" }), "Neutralne " + fmt(vals.neutral) + " (" + pct(vals.neutral) + "%)"),
        h("span", {}, h("i", { class: "bad" }), "Nieproduktywne " + fmt(vals.unproductive) + " (" + pct(vals.unproductive) + "%)"),
        h("span", {}, h("i", { class: "unk" }), "Bez kat. " + fmt(vals.unclassified) + " (" + pct(vals.unclassified) + "%)")) : null,
      h("div", { class: "st-prod-bar", title: "produktywność (stacked)" },
        vals.productive > 0 ? h("i", { class: "ok", style: "width:" + pct(vals.productive) + "%" }) : null,
        vals.neutral > 0 ? h("i", { class: "neu", style: "width:" + pct(vals.neutral) + "%" }) : null,
        vals.unproductive > 0 ? h("i", { class: "bad", style: "width:" + pct(vals.unproductive) + "%" }) : null,
        vals.unclassified > 0 ? h("i", { class: "unk", style: "width:" + pct(vals.unclassified) + "%" }) : null,
        total <= 0 ? h("i", { class: "unk", style: "width:100%;opacity:.35" }) : null));
  }
  /** Compact day cells: [{ day, value, title, cls }] */
  function dayGrid(days) {
    const list = Array.isArray(days) ? days : [];
    if (!list.length) return h("p", { class: "muted" }, "Brak danych dziennych.");
    return h("div", { class: "st-day-grid" }, list.map((d) =>
      h("div", { class: "st-day-cell " + (d.cls || ""), title: d.title || (d.day + ": " + d.value) },
        h("div", { class: "d" }, String(d.day || "").slice(5) || d.day || "—"),
        h("div", { class: "v" }, d.value == null ? "—" : String(d.value)))));
  }
  function nextSteps(title, text) {
    return h("p", { class: "st-next" }, h("strong", {}, title || "Co dalej"), " — ", text || "");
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

  // OTA update_status (variant B): current | outdated | updating | failed
  function updateStatusBadge(a) {
    const st = (a && a.update_status) || (a && a.outdated ? "outdated" : "current");
    const map = {
      current: ["ok", "Aktualna"],
      outdated: ["warn", "Nieaktualna"],
      updating: ["info", "Aktualizacja"],
      failed: ["hot", "Błąd"],
    };
    const [cls, label] = map[st] || ["", st];
    let title = "";
    if (st === "updating" && a.target_version) title = "→ " + a.target_version;
    else if (st === "failed") title = a.update_error || (a.target_version ? "→ " + a.target_version : "self_update failed");
    else if (st === "outdated" && a.min_version) title = "min. " + a.min_version + (a.target_version ? " · cel " + a.target_version : "");
    return h("span", { class: "badge " + cls, title: title || undefined }, label);
  }

  function isScanServerAgent(a) {
    const m = (a && a.modules_status) || {};
    const role = String(m.role || m.AgentRole || "").toLowerCase();
    return role === "scan_server";
  }

  function agentRoleBadge(a) {
    if (!isScanServerAgent(a)) return null;
    return h("span", { class: "badge info sm-gap", title: "Scan Server — sonda LAN (discovery/SNMP)" }, "Skaner");
  }

  function hostsTable(hosts) {
    if (!hosts.length) return h("div", { class: "empty" }, "Brak zarejestrowanych agentów. Wygeneruj token rejestracji w zakładce Agenci i zainstaluj agenta Windows (Install-ArNetAgent.ps1 / MSI).");
    return h("div", { class: "table-wrap dense" }, h("table", { class: "dense" },
      h("thead", {}, h("tr", {}, ["Klient", "Host", "System", "Agent", "Heartbeat", "Status"].map((x) => h("th", {}, x)))),
      h("tbody", {}, hosts.map((x) => h("tr", {}, h("td", {}, x.client), h("td", { class: "mono" }, x.hostname), h("td", {}, x.os || "—"),
        h("td", { class: "mono" }, x.agent_version || "—", x.outdated ? h("span", { class: "badge warn sm-gap" }, "↑") : null), h("td", {}, ago(x.last_heartbeat)), h("td", {}, statusBadge(x.status, x.online)))))));
  }

  async function viewOverview() {
    shell(h("div", { class: "boot" }, "Ładowanie przeglądu…"));
    let o, patches = { items: [] }, usb = { events: [] }, licenses = { licenses: [] };
    try { o = await api("GET", "/dashboard/overview"); } catch (e) { if (e.status !== 401) shell(errorCard(e)); return; }
    try { patches = await api("GET", "/patches?missing=1"); } catch (_) { /* ignore */ }
    try { usb = await api("GET", "/dataguard/usb-events"); } catch (_) { /* ignore */ }
    try { licenses = await api("GET", "/licenses"); } catch (_) { /* ignore */ }
    const a = o.agents || { online: 0, total: 0, offline: 0, pending: 0 };
    const backup = o.backup || { total: 0, in_rpo: 0, pct: 0 };
    const slaTxt = backup.total ? `${backup.in_rpo}/${backup.total} jobów w RPO` : "brak jobów — skonfiguruj Director";
    const net = o.network || {};
    const missKB = (patches.items || []).length;
    const usbN = (usb.events || []).length;
    const licBad = (licenses.licenses || []).filter((l) => l.compliance && !l.compliance.ok).length;
    const ctxNote = state.contextTenant ? " · filtr MSP: klient" : "";
    const wcfg = loadWidgetCfg();
    const adminStrip = isAdmin() ? h("section", { class: "card admin-strip" },
      h("h2", {}, "Administracja MSP"),
      h("p", { class: "muted" }, "Zarządzanie uprawnieniami administratorów — klienci, loginy, audyt, IP."),
      h("div", { class: "row-actions" },
        h("a", { class: "btn sm", href: "#/klienci" }, "Klienci i oddziały"),
        h("a", { class: "btn sm", href: "#/uzytkownicy" }, "Loginy panelu"),
        h("a", { class: "btn sm", href: "#/audyt" }, "Audyt"),
        h("a", { class: "btn sm", href: "#/bezpieczenstwo" }, "IP allowlist"),
        h("a", { class: "btn sm", href: "#/powiadomienia" }, "SMTP / alerty"),
        h("a", { class: "btn sm", href: "#/ustawienia/system" }, "System"))) : null;
    const widgetToggle = h("div", { class: "widget-toggles" },
      h("span", { class: "muted" }, "Widgety:"),
      ...[["kb", "KB"], ["usb", "USB"], ["lic", "Licencje"], ["net", "Sieć"], ["ota", "OTA"], ["act", "Activity"]].map(([k, l]) =>
        h("label", { class: "chip" }, h("input", {
          type: "checkbox", checked: wcfg[k] !== false ? true : null,
          onchange: (ev) => { wcfg[k] = !!ev.target.checked; saveWidgetCfg(wcfg); render(); },
        }), " " + l)));
    let actSum = { top_websites: [], top_apps: [], work: {} };
    try { actSum = await api("GET", "/activity/summary"); } catch (_) { /* ignore */ }
    const widgets = [];
    if (wcfg.kb !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "Brakujące KB", h("a", { class: "btn sm", href: "#/aktualizacje" }, "Otwórz")),
      h("p", { class: "value" }, String(missKB)),
      h("p", { class: "muted" }, missKB ? "hosty z brakującymi aktualizacjami" : "wszystkie hosty w zgodności"),
      table(["Host", "KB", "Sev"], (patches.items || []).slice(0, 6).map((p) => h("tr", {},
        h("td", { class: "mono" }, p.host || p.hostname || "—"), h("td", {}, p.kb), h("td", {}, p.severity))), "Brak danych.")));
    if (wcfg.usb !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "DataGuard USB", h("a", { class: "btn sm", href: "#/dataguard" }, "Otwórz")),
      h("p", { class: "value" }, String(usbN)),
      h("p", { class: "muted" }, "ostatnie zdarzenia USB (audyt)"),
      table(["Czas", "Host", "Urządzenie"], (usb.events || []).slice(0, 6).map((e) => h("tr", {},
        h("td", {}, ago(e.observed_at)), h("td", { class: "mono" }, e.hostname || "—"), h("td", {}, e.device_name || e.device_id || "—"))), "Brak zdarzeń USB.")));
    if (wcfg.lic !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "Licencje", h("a", { class: "btn sm", href: "#/licencje" }, "Otwórz")),
      h("p", { class: "value" }, licBad ? String(licBad) + " poza limitem" : "OK"),
      h("p", { class: "muted" }, `${(licenses.licenses || []).length} pozycji · seats vs installed`),
      table(["Nazwa", "Seats", "Inst."], (licenses.licenses || []).slice(0, 6).map((l) => h("tr", {},
        h("td", {}, l.name), h("td", {}, String(l.seats || "∞")), h("td", {}, String(l.installed ?? "—")))), "Brak licencji.")));
    if (wcfg.net !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "Sieć — alerty", h("a", { class: "btn sm", href: "#/siec" }, "Otwórz")),
      h("p", { class: "value" }, String(net.alerts || 0)),
      h("p", { class: "muted" }, `${net.down || 0} down · ${net.up || 0} up · ${(net.sites || 0)} lokalizacji`),
      h("p", { class: "note" }, "Checki ICMP/TCP/HTTP/SNMP — monitorowanie serwisów sieciowych.")));
    if (wcfg.ota !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "Agenci OTA", h("a", { class: "btn sm", href: "#/aktualizacje/ota" }, "Otwórz")),
      h("p", { class: "value" }, String(o.agents_outdated || 0)),
      h("p", { class: "muted" }, o.ota && o.ota.latest_version ? "najnowszy: " + o.ota.latest_version : "brak release"),
      h("p", { class: "note" }, `${(o.ota && o.ota.up_to_date) || 0} aktualne · ${(o.ota && o.ota.outdated) || 0} do aktualizacji`)));
    if (wcfg.act !== false) widgets.push(h("section", { class: "card widget-card" }, h("h2", {}, "Activity · Top WWW", h("a", { class: "btn sm", href: "#/users/www" }, "Otwórz")),
      h("p", { class: "value" }, String((actSum.top_websites || []).length ? (actSum.top_websites[0].visits || 0) : 0)),
      h("p", { class: "muted" }, "odwiedzenia (24 h) · agent ≥ 0.9.0"),
      table(["Host", "Wizyty"], (actSum.top_websites || []).slice(0, 6).map((x) => h("tr", {},
        h("td", { class: "mono" }, x.host), h("td", {}, String(x.visits)))), "Brak danych Activity — poczekaj na upload agenta.")));
    const moduleHub = h("section", { class: "card" },
      h("h2", {}, "Moduły"),
      h("p", { class: "muted" }, "Wejdź w pełną funkcjonalność — HelpDesk aktywny (tickety, SLA, KB, chat). Activity Users (WWW/app/czas/druk) włączone."),
      h("div", { class: "feature-grid" },
        featureTile("#/network", "Network", "Lokalizacje, discovery CIDR, mapa, checki, kolektory syslog/traps/NetFlow"),
        featureTile("#/computers", "Inventory · Computers", "HW/SW, historia zmian, usługi, SMART, BitLocker, remote desktop"),
        featureTile("#/licencje", "Inventory · Licencje", "Seats vs zainstalowane, wzorce nazw, MSI z panelu"),
        featureTile("#/aktualizacje", "Aktualizacje (WU)", "Skan/instalacja bulk, plany, harmonogramy, OTA agentów"),
        featureTile("#/users", "Users", "Konta Windows + Activity: WWW, aplikacje, czas pracy, wydruki"),
        featureTile("#/dataguard", "DataGuard", "Polityki USB audit/block, zdarzenia, BitLocker/Firewall"),
        featureTile("#/zdarzenia", "Alarmowanie", "Security events + otwarte alerty"),
        featureTile("#/raporty", "Raporty", "KB, OTA, sieć, USB, licencje, WWW/app — CSV/PDF + cron"),
        featureTile("#/nakivo", "Nakivo", "Podgląd ostatnich kopii (API · read-only)"),
        featureTile("#/agenci", "Agenci", "Tokeny enroll, revoke, self_update"),
        featureTile("#/assets", "Zasoby (Assets)", "Rejestr IT: sprzęt, seryjne, lokalizacja"),
        featureTile("#/helpdesk/tickety", "HelpDesk", "Tickety · SLA · KB · Chat · Komunikaty"),
        featureTile("#/produkt", "O produkcie", "Zakres Ar-Net Control Panel")));
    const content = h("div", { class: "stack overview-page" },
      moduleBanner("AdminCenter · Przegląd",
        "Stan na " + fmtDate(o.generated_at) + (o.demo ? " · dane przykładowe" : "") + ctxNote + ". Dashboard Ar-Net — KPI, widgety i skróty do modułów.",
        [
          { label: "Agenci", href: "#/agenci" },
          { label: "Sieć", href: "#/siec" },
          { label: "WU", href: "#/aktualizacje" },
          { label: "DataGuard", href: "#/dataguard" },
          { label: "Raporty", href: "#/raporty" },
        ],
        [h("a", { class: "btn primary sm", href: "#/computers" }, "Computers"),
         h("a", { class: "btn sm", href: "#/siec" }, "Sieć"),
         h("a", { class: "btn sm", href: "#/aktualizacje" }, "Aktualizacje")]),
      h("div", { class: "kpis" },
        kpiLink("#/agenci", "Agenci online", `${a.online}/${a.total}`, a.total ? `${a.offline} offline · ${a.pending} oczekuje` : "brak agentów", a.offline ? "warn" : "ok", a.total ? a.online * 100 / a.total : 0),
        kpiLink("#/siec", "Sieć", `${net.up || 0}/${net.devices || 0}`, `${net.sites || 0} lokalizacji · ${net.alerts || 0} alertów`, net.down ? "warn" : "ok", net.devices ? (net.up || 0) * 100 / net.devices : 0),
        kpiLink("#/zdarzenia", "Nieudane logowania 24 h", String(o.failed_logons_24h), "Security 4625", o.failed_logons_24h > 50 ? "hot" : "ok"),
        kpiLink("#/nakivo", "Backup RPO", backup.total ? (backup.pct || 0).toFixed(1) + "%" : "—", slaTxt, backup.total && backup.pct < 95 ? "warn" : "ok", backup.total ? backup.pct : 0),
        kpiLink("#/aktualizacje/ota", "Agenci OTA", String(o.agents_outdated), o.ota.latest_version ? "najnowszy: " + o.ota.latest_version : "brak release", o.agents_outdated ? "warn" : "ok"),
        kpiLink("#/aktualizacje", "Brakujące KB", String(o.pending_patches), "Windows Update", o.pending_patches ? "warn" : "ok"),
        kpiLink("#/zdarzenia", "Otwarte alerty", String(o.open_alerts), "wymagają reakcji", o.open_alerts ? "hot" : "ok")),
      widgetToggle,
      h("div", { class: "cols widgets" }, ...widgets),
      moduleHub,
      adminStrip,
      h("div", { class: "cols" },
        h("section", { class: "card" }, h("h2", {}, "Trend 7 dni", h("span", { class: "legend" }, h("span", {}, h("i", { class: "l1" }), "nieudane logowania"), h("span", {}, h("i", { class: "l2" }), "alerty ×10"))), trendChart(o.trend)),
        h("section", { class: "card" }, h("h2", {}, "Ostatnie alerty"),
          o.recent_alerts.length ? h("ul", { class: "alerts" }, o.recent_alerts.map((al) => h("li", {}, h("span", { class: "badge " + al.severity }, al.severity),
            h("div", {}, h("div", { class: "t" }, al.title), h("div", { class: "h mono" }, al.host)), h("span", { class: "muted" }, ago(al.created_at)))))
            : h("div", { class: "empty" }, "Brak alertów."))),
      h("section", { class: "card" }, h("h2", {}, "Hosty", h("a", { class: "btn sm", href: "#/computers" }, "Lista Computers")), hostsTable(o.hosts)),
      h("section", { class: "card", id: "ota" }, h("h2", {}, "Aktualizacje agentów (OTA)", h("span", { class: "badge info" }, "canary → staged → full"),
          o.agents_outdated && can("admin") ? h("a", { class: "btn sm primary", href: "#/aktualizacje/ota" }, "Aktualizuj z panelu") : null),
        h("div", { class: "ota" }, h("div", {}, h("b", {}, String(o.ota.up_to_date)), "aktualne"), h("div", {}, h("b", {}, String(o.ota.outdated)), "dostępna aktualizacja"),
          h("div", {}, h("b", {}, String(o.ota.in_progress)), "w toku"), h("div", {}, h("b", {}, String(o.ota.failed)), "błąd / rollback")),
        h("p", { class: "note" }, "Podpisane self_update + ZIP.sig · Agenci lub Aktualizacje → OTA.")));
    shell(content);
  }

  // ---------- shared view helpers ----------
  function loadWidgetCfg() {
    try { return JSON.parse(localStorage.getItem("arnet_dash_widgets") || "{}") || {}; } catch (_) { return {}; }
  }
  function saveWidgetCfg(cfg) {
    try { localStorage.setItem("arnet_dash_widgets", JSON.stringify(cfg || {})); } catch (_) { /* ignore */ }
  }
  // client = org admin (operator-equivalent inside tenant); MSP admin stays exclusive.
  const can = (role) => ({ readonly: 1, client: 2, operator: 2, admin: 3 }[state.me.role] || 0) >= ({ readonly: 1, client: 2, operator: 2, admin: 3 }[role] || 9);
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
  function table(headers, rows, emptyText, opts) {
    if (!rows.length) return h("div", { class: "empty" }, emptyText || "Brak danych.");
    const dense = opts === true || (opts && opts.dense);
    return h("div", { class: "table-wrap" + (dense ? " dense" : "") },
      h("table", { class: dense ? "dense" : null },
        h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))),
        h("tbody", {}, rows)));
  }
  function pageHead(title, sub, ...right) {
    const routeId = (location.hash || "").replace(/^#\/?/, "").split("?")[0];
    const iconName = ROUTE_ICON[routeId] || MODULE_ICON[title] || "bullet";
    return h("div", { class: "page-head" },
      h("div", { class: "page-head-copy" },
        h("h1", { class: "page-head-title" }, ico(iconName, "page-ico"), h("span", {}, title)),
        sub ? h("div", { class: "muted page-sub" }, sub) : null),
      right && right.length ? h("div", { class: "row-actions page-head-actions" }, ...right.filter(Boolean)) : null);
  }
  function featureTile(href, title, desc, badge) {
    const routeId = String(href || "").replace(/^#\/?/, "").split("?")[0];
    return h("a", { class: "feature-tile", href: href },
      h("div", { class: "feature-tile-top" },
        ico(ROUTE_ICON[routeId] || "bullet", "tile-ico"),
        h("strong", {}, title),
        badge ? h("span", { class: "soon" }, badge) : null),
      h("p", { class: "muted" }, desc));
  }
  function moduleLanding(title, lead, tiles) {
    return h("section", { class: "card module-landing" },
      h("h1", { class: "page-head-title" }, ico(MODULE_ICON[title] || "bullet", "page-ico"), h("span", {}, title)),
      lead ? h("p", { class: "lead muted" }, lead) : null,
      h("div", { class: "feature-grid" }, ...tiles));
  }
  function effectiveTenantId() {
    return state.contextTenant || (state.me && state.me.tenant_id) || "";
  }
  function needsContextTenant() {
    if (isClient() || (state.me && state.me.tenant_id)) return false;
    return !state.contextTenant;
  }
  function agentsForContextTenant(agents) {
    const tid = effectiveTenantId();
    return (agents || []).filter((a) => {
      if (a.status === "revoked") return false;
      if (!tid) return true;
      return a.tenant_id === tid;
    });
  }
  function ensureClientsCache() {
    if (state._clientsCache === undefined && !state._clientsLoading) {
      state._clientsLoading = true;
      api("GET", "/clients").then((r) => {
        state._clientsCache = r.clients || [];
        state._clientsLoading = false;
        // Single-tenant MSP: auto-select Atlas so scripts/HelpDesk do not block on "Wybierz klienta".
        if (!isClient() && !(state.me && state.me.tenant_id) && !state.contextTenant && state._clientsCache.length === 1) {
          state.contextTenant = state._clientsCache[0].id;
          localStorage.setItem("arnet_ctx_tenant", state.contextTenant);
        }
        render();
      }).catch(() => { state._clientsCache = []; state._clientsLoading = false; });
    }
  }
  function adoptTenantFromAgent(agent) {
    const tid = (agent && (agent.tenant_id || agent.tenantId)) || "";
    if (!tid || isClient() || (state.me && state.me.tenant_id)) return;
    if (state.contextTenant === tid) return;
    state.contextTenant = tid;
    localStorage.setItem("arnet_ctx_tenant", tid);
  }
  function requireContextTenant(moduleTitle, note, extraBefore) {
    if (!needsContextTenant()) return false;
    const clients = state._clientsCache || [];
    const sel = h("select", {
      class: "ctx-tenant",
      onchange: (ev) => {
        state.contextTenant = ev.target.value || "";
        if (state.contextTenant) localStorage.setItem("arnet_ctx_tenant", state.contextTenant);
        else localStorage.removeItem("arnet_ctx_tenant");
        render();
      },
    }, h("option", { value: "" }, "— wybierz klienta —"),
      ...clients.map((c) => h("option", { value: c.id }, c.name)));
    shell(h("div", { class: "stack" },
      ...(extraBefore || []),
      h("section", { class: "card tenant-gate" },
        h("h2", {}, "Wybierz klienta — " + moduleTitle),
        h("p", { class: "note" }, note || "Moduł wymaga kontekstu Atlas — dane nie mieszają się między organizacjami."),
        h("div", { class: "form-row" }, field("ctx-tenant-gate", "Klient (Atlas)", sel)))));
    ensureClientsCache();
    return true;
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

  // ---------- Users (Windows accounts on agents) ----------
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
  function requireUsersTenant(tabs) {
    return requireContextTenant("Users", "Moduł Users jest rozdzielony per klient — wybierz kontekst Atlas, aby zobaczyć konta, Activity, blokady i politykę.", [
      activityBanner(tabs),
      pageHead("Wybierz klienta", "Atlas SaaS — izolacja danych Activity"),
    ]);
  }
  function viewHostUsers() {
    const tab = state.route.split("/")[1] || "podsumowanie";
    const tabs = subTabs("users", [
      ["podsumowanie", "Podsumowanie"],
      ["konta", "Konta"],
      ["czas", "Czas pracy"],
      ["aplikacje", "Aplikacje"],
      ["www", "Strony WWW"],
      ["wydruki", "Wydruki"],
      ["lacze", "Użycie łącza"],
      ["ekrany", "Screenshoty"],
      ["email", "E-mail"],
      ["blokady", "Blokady"],
      ["naruszenia", "Naruszenia"],
      ["produktywnosc", "Produktywność"],
      ["rozpoznawanie", "Rozpoznawanie"],
      ["polityka", "Polityka"],
    ], tab === "aktywnosc" ? "podsumowanie" : tab);
    if (requireUsersTenant(tabs)) return;
    if (tab === "konta" || tab === "") return viewHostUsersAccounts(tabs);
    if (tab === "polityka") return viewActivityPolicy(tabs);
    if (tab === "czas") return viewActivityWorkTime(tabs);
    if (tab === "aplikacje") return viewActivityApps(tabs);
    if (tab === "www") return viewActivityWebsites(tabs);
    if (tab === "wydruki") return viewActivityPrints(tabs);
    if (tab === "lacze") return viewActivityBandwidth(tabs);
    if (tab === "ekrany") return viewActivityScreenshots(tabs);
    if (tab === "email") return viewActivityEmails(tabs);
    if (tab === "blokady") return viewActivityBlocks(tabs);
    if (tab === "naruszenia") return viewActivityBlockViolations(tabs);
    if (tab === "produktywnosc") return viewActivityProductivity(tabs);
    if (tab === "rozpoznawanie") return viewActivityRecognition(tabs);
    return viewActivitySummary(tabs);
  }

  function userPropsHref(account) {
    const a = String(account || "").trim();
    if (!a) return "#/users/podsumowanie";
    return "#/users/uzytkownik/" + encodeURIComponent(a);
  }

  function viewUserProperties(account) {
    const acct = String(account || "").trim();
    return loadInto(async () => {
      if (!acct) {
        shell(h("div", { class: "stack" }, pageHead("Użytkownik", "Brak konta"),
          h("a", { class: "btn", href: "#/users/konta" }, "← Konta")));
        return;
      }
      const def = activityDateDefaults();
      const qs = activityQS(def.from, def.to, { account: acct });
      const sam = (typeof accountKey === "function" ? accountKey(acct) : "") || acct.split("\\").pop() || acct;
      const [summary, prod, work, apps, webs, prints, hosts, cards, ids, viol] = await Promise.all([
        api("GET", "/activity/summary" + qs).catch(() => ({})),
        api("GET", "/activity/productivity" + qs).catch(() => ({ score: {} })),
        api("GET", "/activity/work-time" + qs).catch(() => ({ sessions: [] })),
        api("GET", "/activity/apps" + qs).catch(() => ({ apps: [] })),
        api("GET", "/activity/websites" + qs).catch(() => ({ websites: [] })),
        api("GET", "/activity/prints" + qs).catch(() => ({ prints: [], pages_total: 0, est_cost_total: 0 })),
        api("GET", "/host-users").catch(() => ({ primaries: [], others: [], users: [] })),
        api("GET", "/ad/users/cards?q=" + encodeURIComponent(sam)).catch(() => ({ users: [] })),
        api("GET", "/activity/identities").catch(() => ({ identities: [] })),
        api("GET", "/activity/block-violations" + qs).catch(() => ({ violations: [] })),
      ]);
      const allHosts = [].concat(hosts.primaries || [], hosts.others || [], hosts.users || []);
      const hostHits = allHosts.filter((u) => {
        const a = String(u.account || "");
        return a === acct || accountKey(a) === accountKey(acct) ||
          String(u.name || "").toLowerCase() === String(sam).toLowerCase();
      });
      const card = (cards.users || []).find((u) =>
        String(u.sam || "").toLowerCase() === String(sam).toLowerCase() ||
        String(u.upn || "").toLowerCase() === String(acct).toLowerCase() ||
        String(u.display_name || "").toLowerCase() === String(acct).toLowerCase()
      ) || (cards.users || [])[0] || null;
      const identity = (ids.identities || []).find((i) => {
        const can = String(i.canonical || "");
        const aliases = i.aliases || [];
        return can === acct || accountKey(can) === accountKey(acct) ||
          aliases.some((x) => x === acct || accountKey(x) === accountKey(acct));
      }) || null;
      const byUser = (summary.by_user || []).find((u) => u.account === acct) || (summary.by_user || [])[0] || {};
      const score = prod.score || {};
      const bl = score.by_level || {};
      const logged = hostHits.filter((u) => u.logged_on);
      const onlineHosts = hostHits.filter((u) => u.online);
      const metricCard = (label, value, sub, pct) => {
        const p = pct == null ? null : Math.max(0, Math.min(100, Number(pct)));
        return h("div", { class: "metric-card" + (p != null && p < 40 ? " warn" : "") },
          h("div", { class: "label" }, label),
          h("div", { class: "value" }, value == null || value === "" ? "—" : String(value)),
          sub ? h("div", { class: "sub" }, sub) : null,
          p != null ? h("div", { class: "bar" }, h("i", { style: "width:" + p + "%" })) : null);
      };
      const byDay = {};
      (work.sessions || []).forEach((s) => {
        const day = String(s.started_at || "").slice(0, 10);
        if (!day) return;
        byDay[day] = (byDay[day] || 0) + (Number(s.active_seconds) || 0);
      });
      const dayCells = Object.keys(byDay).sort().map((day) => {
        const sec = byDay[day];
        const hrs = sec / 3600;
        return {
          day, value: hrs >= 1 ? hrs.toFixed(1) + "h" : Math.round(sec / 60) + "m",
          title: day + ": " + fmtSec(sec),
          cls: hrs >= 6 ? "ok" : (hrs >= 3 ? "" : "warn"),
        };
      });
      const header = h("div", { class: "device-header" },
        h("div", {},
          h("a", { class: "btn sm", href: "#/users/konta" }, "← Konta"),
          h("h1", { class: "device-title" }, card && card.display_name ? card.display_name : fmtAccountLabel(acct)),
          h("div", { class: "muted" },
            fmtAccountLabel(acct) +
            (card && card.title ? " · " + card.title : "") +
            (card && card.department ? " · " + card.department : "") +
            (identity && identity.display_name ? " · tożsamość: " + identity.display_name : ""))),
        h("div", { class: "device-header-actions" },
          logged.length ? h("span", { class: "badge ok" }, "Zalogowany · " + logged.length) : h("span", { class: "badge" }, "Offline"),
          onlineHosts.length ? h("span", { class: "badge ok" }, "Host online · " + onlineHosts.length) : null,
          score.productive_pct != null
            ? h("span", { class: "badge " + (Number(score.productive_pct) >= 50 ? "ok" : "warn") },
                "Score " + Number(score.productive_pct).toFixed(0) + "%")
            : null,
          h("a", { class: "btn sm", href: "#/users/podsumowanie?account=" + encodeURIComponent(acct) }, "Podsumowanie"),
          h("a", { class: "btn sm", href: "#/users/czas?account=" + encodeURIComponent(acct) }, "Czas pracy"),
          h("a", { class: "btn sm", href: "#/raporty" }, "Audyt logowań"),
          can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => downloadReport("login_audit", "csv") }, "CSV logowań") : null));

      const side = h("nav", { class: "device-side-nav" },
        [
          ["#ogolne", "Ogólne"],
          ["#aktywnosc", "Aktywność"],
          ["#hosty", "Hosty"],
          ["#ad", "Wizytówka AD"],
          ["#naruszenia", "Naruszenia"],
        ].map(([href, label]) => h("a", { href: href, class: "" }, label)));

      shell(h("div", { class: "stack device-page user-props-page" },
        moduleBanner("Users · właściwości",
          "Pełny kontekst konta Windows / AD · Activity " + def.from + " → " + def.to,
          ["Activity", "AD", "Hosty"],
          [h("a", { class: "btn sm", href: "#/users/obecnosc" }, "Obecność"),
           h("a", { class: "btn sm", href: "#/users/wizytowki" }, "Wizytówki")]),
        header,
        h("div", { class: "device-split" },
          side,
          h("div", { class: "device-main stack" },
            h("section", { class: "card", id: "ogolne" },
              h("h2", {}, "KPI (" + def.from + " → " + def.to + ")"),
              h("div", { class: "device-metrics" },
                metricCard("Czas aktywny", fmtSec(byUser.active_seconds || (summary.work && summary.work.active_seconds) || 0), "sesje", null),
                metricCard("Produktywność", score.productive_pct != null ? Number(score.productive_pct).toFixed(1) + "%" : "—", "score", score.productive_pct),
                metricCard("Aplikacje", fmtMs(byUser.app_active_ms || 0), "aktywny czas app", null),
                metricCard("Wydruki",
                  String(byUser.print_jobs != null ? byUser.print_jobs : ((prints.prints || []).length || 0)),
                  (byUser.print_pages || prints.pages_total || 0) + " stron" +
                  (prints.est_cost_total != null ? " · ~" + Number(prints.est_cost_total).toFixed(2) : ""), null))),
            h("section", { class: "card", id: "aktywnosc" },
              h("h2", {}, "Aktywność wg dnia"),
              dayGrid(dayCells),
              h("div", { class: "mt" }, prodBar(bl, { fmt: (ms) => fmtMs(ms) })),
              h("div", { class: "cols mt" },
                h("div", {},
                  h("h3", {}, "Top aplikacje"),
                  table(["Aplikacja", "Czas"], (apps.apps || summary.top_apps || []).slice(0, 12).map((a) => h("tr", {},
                    h("td", {}, a.display_name || a.exe_name || a.name || "—"),
                    h("td", {}, fmtMs(a.active_ms)))), "Brak.")),
                h("div", {},
                  h("h3", {}, "Top WWW"),
                  table(["Host", "Wizyty", "Czas"], (webs.websites || summary.top_websites || []).slice(0, 12).map((x) => h("tr", {},
                    h("td", { class: "mono" }, x.host || "—"),
                    h("td", {}, String(x.visits || 0)),
                    h("td", {}, fmtSec(x.active_seconds)))), "Brak.")))),
            h("section", { class: "card", id: "hosty" },
              h("h2", {}, "Hosty i sesje"),
              table(["Konto", "Host", "Klient", "Admin", "Zalogowany", "Status", ""],
                hostHits.map((u) => h("tr", {},
                  h("td", { class: "mono" }, u.account),
                  h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(u.agent_id) }, u.hostname || "—")),
                  h("td", {}, u.client || "—"),
                  h("td", {}, u.is_admin ? h("span", { class: "badge warn" }, "admin") : "—"),
                  h("td", {}, u.logged_on ? h("span", { class: "badge ok" }, u.session_state || "tak") : "—"),
                  h("td", {}, userStatusBadge(u)),
                  h("td", {}, h("span", { class: "row-actions" },
                    h("a", { class: "btn sm", href: "#/users/czas?account=" + encodeURIComponent(acct) + "&agent_id=" + encodeURIComponent(u.agent_id || "") }, "Activity"),
                    hostCredentialActions(u))))),
                "Brak dopasowanych hostów — sprawdź inwentaryzację kont.")),
            h("section", { class: "card", id: "ad" },
              h("h2", {}, "Wizytówka AD"),
              card
                ? h("table", { class: "kv" },
                    h("tr", {}, h("th", {}, "Nazwa"), h("td", {}, card.display_name || "—")),
                    h("tr", {}, h("th", {}, "SAM / UPN"), h("td", { class: "mono" }, (card.sam || "—") + " · " + (card.upn || "—"))),
                    h("tr", {}, h("th", {}, "E-mail"), h("td", {}, card.mail || "—")),
                    h("tr", {}, h("th", {}, "Tel / komórka"), h("td", {}, (card.telephone || "—") + " · " + (card.mobile || "—"))),
                    h("tr", {}, h("th", {}, "Stanowisko / dział"), h("td", {}, (card.title || "—") + " · " + (card.department || "—"))),
                    h("tr", {}, h("th", {}, "Przełożony"), h("td", {}, card.manager_name || card.manager_dn || "—")))
                : h("p", { class: "muted" }, "Brak wizytówki AD — zsynchronizuj konektor lub sprawdź SAM."),
              identity
                ? h("p", { class: "note mt" }, "Tożsamość scalona: ", h("b", { class: "mono" }, identity.canonical),
                    " · aliasy: ", (identity.aliases || []).join(", ") || "—")
                : h("p", { class: "muted mt" }, "Brak scalenia tożsamości — ", h("a", { href: "#/users/merge" }, "Scal tożsamości"))),
            h("section", { class: "card", id: "naruszenia" },
              h("h2", {}, "Naruszenia blokad"),
              table(["Czas", "Host", "Typ", "Cel"], (viol.violations || []).slice(0, 30).map((v) => h("tr", {},
                h("td", {}, fmtDate(v.observed_at)),
                h("td", { class: "mono" }, v.hostname || "—"),
                h("td", {}, v.kind || "—"),
                h("td", { class: "mono" }, v.target || "—"))),
                "Brak naruszeń w okresie."),
              h("div", { class: "row-actions mt" },
                h("a", { class: "btn sm", href: "#/users/naruszenia?account=" + encodeURIComponent(acct) }, "Wszystkie naruszenia"),
                h("a", { class: "btn sm", href: "#/users/ekrany?account=" + encodeURIComponent(acct) }, "Screenshoty"),
                h("a", { class: "btn sm", href: "#/users/email?account=" + encodeURIComponent(acct) }, "E-mail"),
                h("a", { class: "btn sm", href: "#/users/wydruki?account=" + encodeURIComponent(acct) }, "Wydruki")))))));
    });
  }

  function viewUsersPresence() {
    return loadInto(async () => {
      const r = await api("GET", "/host-users");
      const all = [].concat(r.primaries || [], r.others || [], r.users || []);
      const logged = all.filter((u) => u.logged_on);
      const online = all.filter((u) => u.online);
      shell(h("div", { class: "stack" },
        moduleBanner("Users · Obecność",
          "Konta Windows zalogowane teraz (inventory agentów).",
          ["Logged on", "Online"],
          [h("a", { class: "btn sm", href: "#/users/konta" }, "Konta"),
           h("a", { class: "btn sm", href: "#/users/podsumowanie" }, "Podsumowanie")]),
        pageHead("Obecność",
          logged.length + " zalogowanych · " + online.length + " hostów online · " + all.length + " kont"),
        h("div", { class: "kpis" },
          kpi("Zalogowani", String(logged.length), "sesje aktywne", logged.length ? "ok hero" : ""),
          kpi("Hosty online", String(new Set(online.map((u) => u.agent_id)).size), "agenty", "ok"),
          kpi("Admini online", String(logged.filter((u) => u.is_admin).length), "podniesione uprawnienia", "warn")),
        h("section", { class: "card dense" },
          table(["Konto", "Host", "Klient", "Sesja", "Admin", "Status", ""],
            logged.map((u) => h("tr", {},
              h("td", { class: "mono" },
                h("a", { href: userPropsHref(u.account) }, fmtAccountLabel(u.account))),
              h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(u.agent_id) }, u.hostname || "—"),
                u.online ? " " : null, u.online ? h("span", { class: "badge ok" }, "online") : null),
              h("td", {}, u.client || "—"),
              h("td", {}, u.session_state || "logged_on"),
              h("td", {}, u.is_admin ? h("span", { class: "badge warn" }, "admin") : "—"),
              h("td", {}, userStatusBadge(u)),
              h("td", {}, h("a", { class: "btn sm", href: userPropsHref(u.account) }, "Właściwości")))),
            "Nikt nie jest zalogowany — odśwież inwentaryzację agentów."))));
    });
  }

  function activityBanner(tabs, extra, opts) {
    const showGuide = !!(opts && opts.guide);
    return h("div", { class: "stack" },
      moduleBanner("Users · Activity",
        "Users / SmartTime: czas pracy, aplikacje, WWW (DNS), wydruki, łącze, screenshoty, e-mail, blokady. WWW od agenta ≥ 0.9.0 · SmartTime extras ≥ 0.10.3.",
        ["Czas", "Aplikacje", "WWW", "Blokady", "Screenshoty"],
        [h("a", { class: "btn sm", href: "#/users/www" }, "Strony WWW"),
         h("a", { class: "btn sm", href: "#/users/polityka" }, "Polityka"),
         h("a", { class: "btn sm", href: "#/raporty" }, "Raporty"),
         ...(extra || [])]),
      showGuide
        ? h("div", { class: "row-actions" },
            h("span", { class: "muted" }, "Szybko:"),
            h("a", { class: "btn sm", href: "#/users/produktywnosc" }, "Produktywność"),
            h("a", { class: "btn sm", href: "#/users/productywnosc-trend" }, "Trend"),
            h("a", { class: "btn sm", href: "#/raporty" }, "Raporty Activity"))
        : null,
      tabs);
  }

  function activityDateDefaults() {
    const to = new Date();
    const from = new Date(to.getTime() - 7 * 86400000);
    const iso = (d) => d.toISOString().slice(0, 10);
    return { from: iso(from), to: iso(to) };
  }
  function activityAgentParam() {
    try {
      const q = new URLSearchParams((location.hash.split("?")[1] || ""));
      const id = q.get("agent_id") || "";
      return /^[0-9a-f-]{36}$/i.test(id) ? id : "";
    } catch (_) { return ""; }
  }
  function activityAccountParam() {
    try {
      const q = new URLSearchParams((location.hash.split("?")[1] || ""));
      return String(q.get("account") || "").trim();
    } catch (_) { return ""; }
  }
  function activitySetAccountParam(account) {
    const base = (location.hash.split("?")[0] || "#/users/podsumowanie");
    const q = new URLSearchParams((location.hash.split("?")[1] || ""));
    if (account) q.set("account", account); else q.delete("account");
    const qs = q.toString();
    location.hash = base + (qs ? "?" + qs : "");
  }
  function activityQS(from, to, extra) {
    const q = [];
    if (from) q.push("from=" + encodeURIComponent(from));
    if (to) q.push("to=" + encodeURIComponent(to));
    const aid = (extra && extra.agent_id) || activityAgentParam();
    if (aid) q.push("agent_id=" + encodeURIComponent(aid));
    const acct = (extra && extra.account != null) ? extra.account : activityAccountParam();
    if (acct) q.push("account=" + encodeURIComponent(acct));
    if (extra && extra.host) q.push("host=" + encodeURIComponent(extra.host));
    return q.length ? "?" + q.join("&") : "";
  }
  function fmtProdLevel(level) {
    const m = { productive: "produktywne", neutral: "neutralne", unproductive: "nieproduktywne", unclassified: "bez kategorii" };
    return m[level] || level || "—";
  }
  async function activityAccountSelect(onChange) {
    const sel = h("select", { class: "sm", onchange: () => {
      activitySetAccountParam(sel.value || "");
      if (onChange) onChange(sel.value || "");
    }});
    sel.appendChild(h("option", { value: "" }, "Wszyscy użytkownicy"));
    const cur = activityAccountParam();
    try {
      const def = activityDateDefaults();
      const r = await api("GET", "/activity/accounts" + activityQS(def.from, def.to, { account: "" }));
      const seen = new Set([""]);
      (r.accounts || []).forEach((a) => {
        const v = String(a.account || "").trim() || "(nieznane)";
        if (seen.has(v) || lookGarbledAccount(v)) return;
        seen.add(v);
        sel.appendChild(h("option", { value: v, selected: v === cur ? true : null }, fmtAccountLabel(v)));
      });
      if (cur && !seen.has(cur)) {
        sel.appendChild(h("option", { value: cur, selected: true }, fmtAccountLabel(cur)));
      }
    } catch (_) { /* ignore */ }
    if (cur) sel.value = cur;
    return sel;
  }
  function activityUserChips(users, selected, onPick) {
    const chips = [
      h("button", {
        type: "button",
        class: "chip" + (!selected ? " active" : ""),
        onclick: () => onPick(""),
      }, h("b", {}, "Wszyscy")),
    ];
    (users || []).forEach((u) => {
      const acct = String(u.account || "").trim() || "(nieznane)";
      chips.push(h("button", {
        type: "button",
        class: "chip" + (selected === acct ? " active" : ""),
        onclick: () => onPick(acct),
      }, h("b", {}, fmtAccountLabel(acct)),
        " · " + fmtSec(u.active_seconds)));
    });
    return h("div", { class: "chips" }, ...chips);
  }
  function activityRangeBar(fromEl, toEl, onApply, collectBtn, accountSel) {
    return h("div", { class: "row-actions mt" },
      h("label", {}, "Od ", fromEl),
      h("label", {}, "Do ", toEl),
      accountSel ? h("label", {}, "Użytkownik ", accountSel) : null,
      h("button", { class: "btn sm", type: "button", onclick: onApply }, "Filtruj"),
      collectBtn || null);
  }
  async function queueActivityCollect() {
    try {
      const r = await api("POST", "/activity/collect", { tenant_id: state.contextTenant || "", totp_code: "" });
      info("Zbieranie Activity", h("p", {}, `W kolejce: ${r.queued || 0} agentów — po ~1–2 min odśwież Strony WWW.`));
    } catch (e) {
      info("Błąd", h("p", { class: "err" }, e.message));
    }
  }
  // Prefer per-agent collect_activity; fall back to tenant-wide /activity/collect when API is unavailable.
  async function queueAgentActivityCollect(agentId, hostname) {
    const label = hostname || "agenta";
    try {
      const r = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/activity-collect", { totp_code: "" });
      info("Zbieranie Activity", h("p", {}, "Komenda ", h("code", {}, r.command_id || "?"), " w kolejce dla ", label, "."));
    } catch (e) {
      if (e.status !== 404 && e.status !== 405) {
        info("Błąd", h("p", { class: "err" }, e.message));
        return;
      }
      try {
        const r = await api("POST", "/activity/collect", { tenant_id: state.contextTenant || "", totp_code: "" });
        info("Zbieranie Activity (cały tenant)", h("p", {}, `Endpoint per-agent niedostępny — w kolejce: ${r.queued || 0} agentów (nie tylko ${label}).`));
      } catch (e2) {
        info("Błąd", h("p", { class: "err" }, e2.message));
      }
    }
  }

  function fmtSec(s) {
    s = Number(s) || 0;
    if (s < 60) return s + " s";
    if (s < 3600) return Math.round(s / 60) + " min";
    return (s / 3600).toFixed(1) + " h";
  }
  function fmtMs(ms) { return fmtSec(Math.round((Number(ms) || 0) / 1000)); }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }

  function viewActivitySummary(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      const collect = can("operator")
        ? h("button", { class: "btn sm primary", type: "button", onclick: () => queueActivityCollect() }, "Zbierz teraz")
        : null;
      const csvBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => {
        downloadReport("app_usage", "csv");
      } }, "CSV") : null;
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [csvBtn, collect].filter(Boolean), { guide: true }),
        pageHead("Podsumowanie aktywności", "Per konto Windows · zakres dat · klient Atlas"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const qs = activityQS(fromEl.value, toEl.value);
          const [r, prod, wt] = await Promise.all([
            api("GET", "/activity/summary" + qs),
            api("GET", "/activity/productivity" + qs).catch(() => ({ score: {} })),
            api("GET", "/activity/work-time" + qs).catch(() => ({ sessions: [] })),
          ]);
          const w = r.work || {};
          const rawUsers = r.by_user || [];
          const users = rawUsers.filter((u) => !lookGarbledAccount(u.account));
          const garbled = rawUsers.length - users.length;
          const aid = activityAgentParam();
          const acct = activityAccountParam();
          const bl = (prod.score && prod.score.by_level) || {};
          const prodPct = prod.score && prod.score.productive_pct != null
            ? Number(prod.score.productive_pct).toFixed(1) + "%" : "—";
          const byDay = {};
          (wt.sessions || []).forEach((s) => {
            const day = String(s.started_at || "").slice(0, 10);
            if (!day) return;
            byDay[day] = (byDay[day] || 0) + (Number(s.active_seconds) || 0);
          });
          const dayCells = Object.keys(byDay).sort().map((day) => {
            const sec = byDay[day];
            const hrs = sec / 3600;
            return {
              day, value: hrs >= 1 ? hrs.toFixed(1) + "h" : Math.round(sec / 60) + "m",
              title: day + ": " + fmtSec(sec),
              cls: hrs >= 6 ? "ok" : (hrs >= 3 ? "" : "warn"),
            };
          });
          const pickUser = (account) => {
            activitySetAccountParam(account || "");
            if (acctSel) acctSel.value = account || "";
            load();
          };
          body.replaceChildren(
            h("p", { class: "note" },
              (aid ? ("Host " + aid.slice(0, 8) + "… · ") : "") +
              (acct ? ("Użytkownik " + fmtAccountLabel(acct) + " · ") : "Wszyscy użytkownicy · ") +
              ("Zakres " + fromEl.value + " → " + toEl.value)),
            activityUserChips(users, acct, pickUser),
            h("div", { class: "kpis" },
              kpi("Użytkownicy", String(users.length), "konta w okresie", "ok hero"),
              kpi("Czas aktywny", fmtSec(w.active_seconds), "łącznie", "ok hero"),
              kpi("Produktywne", prodPct, "score w zakresie", Number(prod.score && prod.score.productive_pct) >= 50 ? "ok hero" : "warn hero"),
              kpi("Wydruki", String((r.prints && r.prints.jobs) || 0),
                ((r.prints && r.prints.pages) || 0) + " stron" +
                (r.prints && r.prints.est_cost != null ? " · ~" + Number(r.prints.est_cost).toFixed(2) + " zł" : ""), "ok")),
            garbled ? h("p", { class: "note" },
              garbled + " rekord(y) z błędnym kodowaniem nazwy ukryte — agent ≥ 0.10.9 naprawia WTS UTF-16.") : null,
            h("section", { class: "card" },
              h("h2", {}, acct ? ("Konto · " + fmtAccountLabel(acct)) : "Per użytkownik"),
              table(["Konto", "Host", "Aktywny", "Przerwy", "Aplikacje", "Wydruki", "Koszt ~", ""],
                users.map((u) => {
                  const uAcct = String(u.account || "").trim() || "(nieznane)";
                  return h("tr", {},
                    h("td", { class: "mono" },
                      h("a", { href: userPropsHref(uAcct) }, fmtAccountLabel(uAcct))),
                    h("td", { class: "mono" }, (u.hostnames && u.hostnames.length)
                      ? (u.hostnames.length === 1
                        ? (u.agent_id
                          ? h("a", { href: "#/users/czas?agent_id=" + encodeURIComponent(u.agent_id) }, u.hostnames[0])
                          : u.hostnames[0])
                        : u.hostnames.slice(0, 3).join(", ") + (u.hostnames.length > 3 ? "…" : ""))
                      : (u.hostname || "—")),
                    h("td", {}, fmtSec(u.active_seconds)),
                    h("td", {}, fmtSec(u.idle_seconds)),
                    h("td", {}, fmtMs(u.app_active_ms)),
                    h("td", {}, String(u.print_jobs || 0) + " / " + String(u.print_pages || 0) + " str."),
                    h("td", {}, u.est_print_cost != null ? Number(u.est_print_cost).toFixed(2) + " zł" : "—"),
                    h("td", {},
                      h("div", { class: "row-actions" },
                        h("button", {
                          class: "btn sm primary", type: "button",
                          onclick: () => pickUser(uAcct),
                        }, acct === uAcct ? "Wybrane" : "Pokaż"),
                        h("a", { class: "btn sm", href: userPropsHref(uAcct) }, "Właściwości"))));
                }),
                "Brak sesji Activity — wybierz zakres dat albo kliknij „Zbierz teraz”.")),
            h("section", { class: "card" },
              h("h2", {}, "Produktywność (stacked)"),
              prodBar(bl, { fmt: (ms) => fmtMs(ms) })),
            h("section", { class: "card" },
              h("h2", {}, "Aktywność wg dnia"),
              dayGrid(dayCells)),
            h("div", { class: "cols" },
              h("section", { class: "card" }, h("h2", {}, "Top aplikacje"),
                table(["Aplikacja", "Aktywny"], (r.top_apps || []).map((a) => h("tr", {},
                  h("td", {}, a.display_name || a.exe_name), h("td", {}, fmtMs(a.active_ms)))), "Brak danych — agent 0.9.0+.")),
              h("section", { class: "card" }, h("h2", {}, "Top strony WWW"),
                table(["Host", "Wizyty", "Czas"], (r.top_websites || []).map((x) => h("tr", {},
                  h("td", { class: "mono" }, x.host), h("td", {}, String(x.visits)), h("td", {}, fmtSec(x.active_seconds)))),
                  "Brak danych DNS Activity."))));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityWorkTime(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => {
          const rows = (body._csvRows || []);
          downloadClientCSV("work_time.csv", ["Start", "Koniec", "Host", "Konto", "Aktywny_s", "Idle_s"], rows);
        } }, "CSV") : null]),
        pageHead("Czas pracy", "Sesje aktywności / przerw · filtr per użytkownik Windows"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/work-time" + activityQS(fromEl.value, toEl.value));
          const sessions = r.sessions || [];
          body._csvRows = sessions.map((s) => [s.started_at, s.ended_at, s.hostname || "", s.account || "", s.active_seconds || 0, s.idle_seconds || 0]);
          let active = 0, idle = 0;
          const byDay = {};
          sessions.forEach((s) => {
            active += Number(s.active_seconds) || 0;
            idle += Number(s.idle_seconds) || 0;
            const day = String(s.started_at || "").slice(0, 10);
            if (!day) return;
            if (!byDay[day]) byDay[day] = { active: 0, idle: 0 };
            byDay[day].active += Number(s.active_seconds) || 0;
            byDay[day].idle += Number(s.idle_seconds) || 0;
          });
          const dayCells = Object.keys(byDay).sort().map((day) => {
            const d = byDay[day];
            const hrs = d.active / 3600;
            return {
              day, value: hrs >= 1 ? hrs.toFixed(1) + "h" : Math.round(d.active / 60) + "m",
              title: day + " · aktywny " + fmtSec(d.active) + " · idle " + fmtSec(d.idle),
              cls: hrs >= 6 ? "ok" : (hrs < 2 ? "warn" : ""),
            };
          });
          body.replaceChildren(
            h("div", { class: "kpis" },
              kpi("Sesje", String(sessions.length), "w zakresie", "ok hero"),
              kpi("Aktywny", fmtSec(active), "suma", "ok hero"),
              kpi("Przerwy", fmtSec(idle), "idle", idle > active ? "warn" : "ok"),
              kpi("Dni", String(Object.keys(byDay).length), "z aktywnością", "ok")),
            h("section", { class: "card" }, h("h2", {}, "Czas wg dnia"), dayGrid(dayCells)),
            h("section", { class: "card" },
              table(["Start", "Koniec", "Host", "Konto", "Aktywny", "Idle"], sessions.map((s) => h("tr", {},
                h("td", {}, fmtDate(s.started_at)), h("td", {}, fmtDate(s.ended_at)),
                h("td", { class: "mono" }, s.hostname || "—"), h("td", {}, fmtAccountLabel(s.account)),
                h("td", {}, fmtSec(s.active_seconds)), h("td", {}, fmtSec(s.idle_seconds)))),
                "Brak sesji.")));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityApps(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      const collect = can("operator")
        ? h("button", { class: "btn sm primary", type: "button", onclick: () => queueActivityCollect() }, "Zbierz teraz")
        : null;
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport("app_usage", "csv") }, "CSV") : null]),
        pageHead("Aplikacje", "Czas aktywny vs running · grupy jak Document editing / Web Browsing (bez procesów systemowych)"),
        activityRangeBar(fromEl, toEl, () => load(), collect, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const tid = state.contextTenant || (state.me && state.me.tenant_id) || "";
          const [r, prod] = await Promise.all([
            api("GET", "/activity/apps" + activityQS(fromEl.value, toEl.value)),
            api("GET", "/activity/productivity" + activityQS(fromEl.value, toEl.value)).catch(() => ({ categories: [] })),
          ]);
          const cats = prod.categories || [];
          const unclass = (r.apps || []).filter((a) => !a.level || a.level === "unclassified").length;
          body.replaceChildren(
            h("p", { class: "row-actions" },
              h("span", { class: unclass ? "badge warn" : "badge ok" }, "Bez kategorii: " + unclass),
              can("operator") ? h("button", { class: "btn sm", type: "button",
                onclick: () => downloadReport("app_usage_by_group", "csv") }, "CSV wg grupy") : null,
              h("a", { class: "btn sm", href: "#/users/rozpoznawanie" }, "Rozpoznawanie")),
            h("section", { class: "card" },
            table(["Dzień", "Host", "Konto", "Exe", "Grupa", "Kategoria", "Poziom", "Aktywny", "Running", ""], (r.apps || []).map((a) => h("tr", {},
              h("td", {}, a.day), h("td", { class: "mono" }, a.hostname || "—"), h("td", {}, fmtAccountLabel(a.account)),
              h("td", {}, a.display_name || a.exe_name),
              h("td", {}, a.group || "—"),
              h("td", {}, a.category || "—"), h("td", {}, fmtProdLevel(a.level)),
              h("td", {}, fmtMs(a.active_ms)), h("td", {}, fmtMs(a.running_ms)),
              h("td", {}, (can("admin") && (!a.level || a.level === "unclassified")) ? h("button", {
                class: "btn sm", type: "button",
                onclick: async () => {
                  const pat = (a.exe_name || a.display_name || "").replace(/\.exe$/i, "").toLowerCase();
                  try {
                    const ok = await quickAddProductivityRule("app", pat, cats, tid);
                    if (ok) load();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                },
              }, "+ reguła") : null))), "Brak danych.")));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityWebsites(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const pagesBody = h("div", { class: "stack" });
      const acctSel = await activityAccountSelect(() => load());
      const collect = can("operator")
        ? h("button", { class: "btn sm primary", type: "button", onclick: () => queueActivityCollect() }, "Zbierz teraz")
        : null;
      const csv = can("operator")
        ? h("button", { class: "btn sm", onclick: () => downloadReport("visited_websites", "csv") }, "Raport CSV")
        : null;
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [csv]),
        pageHead("Odwiedzone strony WWW", "DNS + Chromium · per użytkownik · kategorie produktywności"),
        activityRangeBar(fromEl, toEl, () => load(), collect, acctSel),
        body, pagesBody));
      async function loadPages(host) {
        pagesBody.replaceChildren(h("div", { class: "boot" }, "Ładowanie URL…"));
        try {
          const r = await api("GET", "/activity/website-pages" + activityQS(fromEl.value, toEl.value, { host: host || "" }));
          const list = r.pages || [];
          pagesBody.replaceChildren(
            h("section", { class: "card" },
              h("h2", {}, host ? ("URL · " + host) : "Strony (per URL)",
                host ? h("button", { class: "btn sm", type: "button", onclick: () => loadPages("") }, "Wszystkie") : null),
              table(["Dzień", "Host", "Konto", "Kategoria", "Poziom", "Tytuł", "URL", "Wizyty", "Ostatnio"], list.map((p) => h("tr", {},
                h("td", {}, p.day), h("td", { class: "mono" }, p.hostname || "—"), h("td", {}, fmtAccountLabel(p.account)),
                h("td", {}, p.category || "—"), h("td", {}, fmtProdLevel(p.level)),
                h("td", {}, p.title || "—"),
                h("td", { class: "mono" }, String(p.url || "").slice(0, 100)),
                h("td", {}, String(p.visits)), h("td", {}, fmtDate(p.last_seen_at)))),
                "Brak wpisów per-URL — wymaga agenta z website_pages (historia Chromium).")));
        } catch (e) {
          pagesBody.replaceChildren(h("p", { class: "muted" }, "Per-URL niedostępne: " + e.message));
        }
      }
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/websites" + activityQS(fromEl.value, toEl.value));
          const list = r.websites || [];
          const acct = activityAccountParam();
          const byLvl = { productive: 0, neutral: 0, unproductive: 0, unclassified: 0 };
          const topByLvl = { productive: [], neutral: [], unproductive: [], unclassified: [] };
          list.forEach((w) => {
            const lvl = w.level || "unclassified";
            const sec = Number(w.active_seconds) || 0;
            byLvl[lvl] = (byLvl[lvl] || 0) + sec;
            (topByLvl[lvl] || (topByLvl[lvl] = [])).push({ host: w.host, sec });
          });
          Object.keys(topByLvl).forEach((k) => {
            topByLvl[k].sort((a, b) => b.sec - a.sec);
            topByLvl[k] = topByLvl[k].slice(0, 5).map((x) => x.host);
          });
          const fmtSecShort = (sec) => {
            const m = Math.round((Number(sec) || 0) / 60);
            return m < 60 ? m + " min" : Math.floor(m / 60) + " h " + (m % 60) + " min";
          };
          body.replaceChildren(
            h("div", { class: "kpis" },
              kpi("Produktywne", fmtSecShort(byLvl.productive), (topByLvl.productive || []).slice(0, 3).join(", ") || "—", "ok"),
              kpi("Nieproduktywne", fmtSecShort(byLvl.unproductive), (topByLvl.unproductive || []).slice(0, 3).join(", ") || "—", (byLvl.unproductive || 0) > 0 ? "warn" : "ok"),
              kpi("Neutralne", fmtSecShort(byLvl.neutral), (topByLvl.neutral || []).slice(0, 3).join(", ") || "—", "ok"),
              kpi("Bez kategorii", fmtSecShort(byLvl.unclassified), (topByLvl.unclassified || []).slice(0, 3).join(", ") || "—", "ok")),
            h("p", { class: "note" },
              `Zakres ${r.from ? String(r.from).slice(0, 10) : fromEl.value} → ${r.to ? String(r.to).slice(0, 10) : toEl.value}` +
              (acct ? (" · " + fmtAccountLabel(acct)) : "") +
              ` · ${list.length} domen. Kliknij domenę, aby zobaczyć listę URL.`),
            h("section", { class: "card" },
              table(["Dzień", "Host", "Konto", "Domena", "Kategoria", "Poziom", "Tytuł", "Wizyty", "Ostatnio", ""], list.map((w) => h("tr", {},
                h("td", {}, w.day), h("td", { class: "mono" }, w.hostname || "—"), h("td", {}, fmtAccountLabel(w.account)),
                h("td", { class: "mono" }, w.host),
                h("td", {}, w.category || "—"), h("td", {}, fmtProdLevel(w.level)),
                h("td", {}, w.last_title || "—"),
                h("td", {}, String(w.visits)), h("td", {}, fmtDate(w.last_seen_at)),
                h("td", {}, h("button", { class: "btn sm", type: "button", onclick: () => loadPages(w.host) }, "URL")))),
                "Brak odwiedzin w zakresie — włącz politykę websites, kliknij „Zbierz teraz”.")));
          await loadPages("");
        } catch (e) {
          body.replaceChildren(errorCard(e));
        }
      }
      await load();
    });
  }

  function viewActivityPrints(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport("print_audit", "csv") }, "CSV") : null]),
        pageHead("Wydruki", "Audyt PrintService · koszt z polityki Activity"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/prints" + activityQS(fromEl.value, toEl.value));
          const cpp = r.cost_per_page != null ? Number(r.cost_per_page) : 0.05;
          const total = r.est_cost_total != null ? Number(r.est_cost_total) : 0;
          body.replaceChildren(
            h("p", { class: "note" },
              "Stawka: " + cpp.toFixed(2) + " / strona · łącznie ~" + total.toFixed(2) + " (" + (r.pages_total || 0) + " stron). Zmiana w zakładce Polityka."),
            h("section", { class: "card" },
              table(["Czas", "Host", "Konto", "Drukarka", "Dokument", "Strony", "Koszt"], (r.prints || []).map((p) => h("tr", {},
                h("td", {}, fmtDate(p.observed_at)), h("td", { class: "mono" }, p.hostname || "—"),
                h("td", {}, h("a", { href: userPropsHref(p.account) }, fmtAccountLabel(p.account))),
                h("td", {}, p.printer), h("td", {}, p.document_name || "—"), h("td", {}, String(p.pages)),
                h("td", {}, p.est_cost != null ? Number(p.est_cost).toFixed(2) : "—"))),
                "Brak wydruków.")));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityBandwidth(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => {
          downloadClientCSV("bandwidth.csv", ["Dzien", "Host", "Konto", "In_inet", "Out_inet", "In_LAN", "Out_LAN"], body._csvRows || []);
        } }, "CSV") : null]),
        pageHead("Użycie łącza", "Liczniki NIC + share TcpTable (LAN vs Internet)"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/bandwidth" + activityQS(fromEl.value, toEl.value));
          const rows = r.bandwidth || [];
          body._csvRows = rows.map((b) => [b.day, b.hostname || "", b.account || "", b.bytes_in_internet || 0, b.bytes_out_internet || 0, b.bytes_in_local || 0, b.bytes_out_local || 0]);
          const tops = r.top_processes || [];
          const bwTable = h("section", { class: "card" },
            h("p", { class: "note" }, "LAN vs Internet (agent ≥ 0.10.3): NIC RFC1918 → LAN; pozostałe → Internet. Top procesy: agent ≥ 0.10.27."),
            table(["Dzień", "Host", "Konto", "In (inet)", "Out (inet)", "In (LAN)", "Out (LAN)"], rows.map((b) => h("tr", {},
              h("td", {}, b.day), h("td", { class: "mono" }, b.hostname || "—"),
              h("td", {}, h("a", { href: userPropsHref(b.account) }, fmtAccountLabel(b.account))),
              h("td", {}, fmtBytes(b.bytes_in_internet)), h("td", {}, fmtBytes(b.bytes_out_internet)),
              h("td", {}, fmtBytes(b.bytes_in_local)), h("td", {}, fmtBytes(b.bytes_out_local)))),
              "Brak danych."));
          const topTable = tops.length ? h("section", { class: "card" },
            h("h2", {}, "Top procesy (TcpTable)"),
            table(["Proces", "PID", "LAN", "Internet"], tops.map((t) => h("tr", {},
              h("td", {}, t.name || t.exe || "—"),
              h("td", { class: "mono" }, String(t.pid || "")),
              h("td", {}, fmtBytes((t.bytes_in_local || 0) + (t.bytes_out_local || 0))),
              h("td", {}, fmtBytes((t.bytes_in_internet || 0) + (t.bytes_out_internet || 0))))),
              "Brak procesów.")) : null;
          body.replaceChildren(bwTable, topTable);
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityScreenshots(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      shell(h("div", { class: "stack" },
        activityBanner(tabs),
        pageHead("Screenshoty aktywności", "Agent ≥ 0.10.0 · polityka screenshots"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/screenshots" + activityQS(fromEl.value, toEl.value));
          const shots = r.screenshots || [];
          body.replaceChildren(shots.length
            ? h("div", { class: "cols" }, ...shots.map((s) => h("section", { class: "card" },
                h("h2", {}, h("a", { href: userPropsHref(s.account) }, (s.hostname || "host") + " · " + fmtAccountLabel(s.account || "—"))),
                h("p", { class: "muted" }, fmtDate(s.taken_at) + " · " + s.width + "×" + s.height),
                h("img", {
                  src: "data:" + (s.content_type || "image/jpeg") + ";base64," + (s.data_base64 || ""),
                  alt: "screenshot", style: "max-width:100%;border-radius:6px;cursor:zoom-in",
                  onclick: () => {
                    info("Screenshot · " + fmtAccountLabel(s.account || ""),
                      h("img", {
                        src: "data:" + (s.content_type || "image/jpeg") + ";base64," + (s.data_base64 || ""),
                        alt: "screenshot", style: "max-width:min(92vw,1100px);max-height:80vh",
                      }));
                  },
                }))))
            : h("p", { class: "note" }, "Brak screenshotów — włącz w Polityce i poczekaj na interwał agenta."));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityEmails(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport("email_headers", "csv") }, "CSV") : null]),
        pageHead("Nagłówki e-mail", "From/To/Subject (Outlook / .eml / Thunderbird) — bez treści wiadomości"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const r = await api("GET", "/activity/emails" + activityQS(fromEl.value, toEl.value));
          body.replaceChildren(h("section", { class: "card" },
            table(["Czas", "Host", "Konto", "Kierunek", "Od", "Do", "Temat"], (r.emails || []).map((e) => h("tr", {},
              h("td", {}, fmtDate(e.observed_at)), h("td", { class: "mono" }, e.hostname || "—"),
              h("td", {}, h("a", { href: userPropsHref(e.account) }, fmtAccountLabel(e.account))),
              h("td", {}, e.direction || "—"), h("td", {}, e.mail_from || "—"),
              h("td", {}, e.mail_to || "—"), h("td", {}, e.subject || "—"))),
              "Brak nagłówków.")));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      await load();
    });
  }

  function viewActivityBlockViolations(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const kindSel = h("select", {},
        h("option", { value: "" }, "Wszystkie typy"),
        h("option", { value: "website" }, "WWW"),
        h("option", { value: "app" }, "Aplikacje"),
        h("option", { value: "file_ext" }, "Rozszerzenia plików"),
        h("option", { value: "usb" }, "USB / DataGuard"));
      const body = h("div", { class: "stack" });
      const acctSel = await activityAccountSelect(() => load());
      const kindLabel = (k) => ({ website: "WWW", app: "Aplikacja", file_ext: "Plik", usb: "USB" }[k] || k || "—");
      async function load() {
        try {
          const qs = activityQS(fromEl.value, toEl.value) + (kindSel.value ? "&kind=" + encodeURIComponent(kindSel.value) : "");
          const r = await api("GET", "/activity/block-violations" + qs);
          const list = r.violations || [];
          body._csvRows = list.map((v) => [v.observed_at, v.hostname || "", v.account || "", v.kind || "", v.target || "", v.detail || "", v.url || ""]);
          body.replaceChildren(
            h("section", { class: "card" },
              table(["Czas", "Host", "Konto", "Typ", "Cel", "Szczegóły", "URL"], list.map((v) => h("tr", {},
                h("td", {}, fmtDate(v.observed_at)),
                h("td", { class: "mono" }, v.hostname || "—"),
                h("td", {}, h("a", { href: userPropsHref(v.account) }, fmtAccountLabel(v.account))),
                h("td", {}, kindLabel(v.kind)),
                h("td", { class: "mono" }, v.target || "—"),
                h("td", { class: "small" }, v.detail || (v.count > 1 ? ("×" + v.count) : "—")),
                h("td", { class: "mono small" }, (v.url || "").length > 48 ? (v.url || "").slice(0, 48) + "…" : (v.url || "—")))),
              "Brak naruszeń w zakresie — agent ≥ 0.10.22 rejestruje próby wejścia na zablokowane WWW i zabite aplikacje.")));
        } catch (e) {
          body.replaceChildren(errorCard(e));
        }
      }
      kindSel.onchange = () => { load(); };
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [
          h("a", { class: "btn sm", href: "#/users/blokady" }, "Reguły blokad"),
          can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => {
            downloadClientCSV("block_violations.csv", ["Czas", "Host", "Konto", "Typ", "Cel", "Szczegoly", "URL"], body._csvRows || []);
          } }, "CSV") : null,
        ].filter(Boolean)),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        h("div", { class: "row-actions mt" }, h("label", {}, "Typ ", kindSel)),
        pageHead("Naruszenia blokad", "Naruszenia: próby WWW, aplikacji (i pliki/USB gdy egzekwowane)."),
        h("div", { class: "form-row" }, field("viol-kind", "Typ", kindSel),
          h("button", { class: "btn sm", type: "button", onclick: () => load() }, "Odśwież")),
        body));
      await load();
    });
  }

  function defaultBlockPageHTML() {
    return `<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dostęp zablokowany — Ar-Net</title>
<style>
  :root {
    --bg: #05060d;
    --panel: #07091a;
    --card: #10132b;
    --ink: #f4f6ff;
    --muted: #d5daf2;
    --faint: #b7bdd6;
    --accent: #3bc7ff;
    --accent-strong: #1e30f3;
    --accent-hot: #e21e80;
    --danger: #ff6b6b;
    --ice: #c0e4f0;
    --line: rgba(183, 189, 214, 0.14);
    --accent-line: rgba(59, 199, 255, 0.28);
    --accent-dim: rgba(59, 199, 255, 0.12);
    --glow-a: rgba(30, 48, 243, 0.32);
    --glow-b: rgba(226, 30, 128, 0.16);
    --font-head: "Segoe UI", system-ui, -apple-system, sans-serif;
    --font-body: "Segoe UI", system-ui, -apple-system, sans-serif;
    color-scheme: dark;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; min-height: 100%; }
  body {
    font: 400 16px/1.65 var(--font-body);
    color: var(--ink);
    background:
      radial-gradient(900px 480px at 12% -10%, var(--glow-a), transparent 55%),
      radial-gradient(700px 420px at 95% 0%, var(--glow-b), transparent 50%),
      radial-gradient(600px 380px at 50% 110%, rgba(59, 199, 255, 0.08), transparent 45%),
      var(--bg);
    -webkit-font-smoothing: antialiased;
  }
  .wrap {
    max-width: 42rem;
    margin: 0 auto;
    padding: clamp(1.75rem, 5vw, 3.25rem) clamp(1.1rem, 4vw, 1.75rem) 2.5rem;
  }
  .brand {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: .85rem;
    margin-bottom: 1.15rem;
  }
  .mark {
    width: 2.65rem; height: 2.65rem; border-radius: 12px;
    background: linear-gradient(135deg, var(--accent-strong), #2a1fb8 55%, var(--accent-hot));
    box-shadow: 0 0 24px rgba(59, 199, 255, .35);
    display: grid; place-items: center;
    font: 700 .95rem/1 var(--font-head);
    letter-spacing: .04em;
    color: #fff;
  }
  .brand-name {
    font: 700 1.35rem/1.1 var(--font-head);
    letter-spacing: .08em;
    text-transform: uppercase;
    background: linear-gradient(90deg, var(--ice), var(--accent) 40%, #4f5dff 70%, var(--accent-hot));
    -webkit-background-clip: text; background-clip: text;
    color: transparent;
  }
  .badge {
    display: inline-block;
    margin: 0 auto 1.5rem;
    padding: .42rem 1rem;
    border-radius: 999px;
    font: 600 .72rem/1.2 var(--font-head);
    letter-spacing: .12em;
    text-transform: uppercase;
    color: #ffd0e8;
    background: rgba(226, 30, 128, .14);
    border: 1px solid rgba(226, 30, 128, .35);
  }
  .center { text-align: center; }
  h1 {
    margin: 0 0 1.15rem;
    font: 700 clamp(1.35rem, 3.6vw, 1.75rem)/1.25 var(--font-head);
    letter-spacing: -.01em;
    color: var(--ink);
  }
  .lead, .note {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: .98rem;
  }
  .host-line {
    margin: 1.1rem 0 1.4rem;
    padding: .65rem .9rem;
    border-radius: 10px;
    background: var(--accent-dim);
    border: 1px solid var(--accent-line);
    color: var(--accent);
    font: 500 .88rem/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    word-break: break-all;
  }
  .callout {
    margin: 1.5rem 0 1.75rem;
    padding: 1rem 1.15rem 1.1rem 1.2rem;
    border-radius: 12px;
    background: linear-gradient(180deg, rgba(16, 19, 43, .92), rgba(7, 9, 26, .88));
    border: 1px solid var(--line);
    border-left: 3px solid var(--accent);
    box-shadow: 0 12px 40px rgba(0, 0, 0, .28);
    text-align: left;
  }
  .callout h2 {
    margin: 0 0 .45rem;
    font: 650 1.02rem/1.3 var(--font-head);
    color: var(--ink);
  }
  .callout p {
    margin: 0;
    color: var(--faint);
    font-size: .92rem;
  }
  hr {
    border: 0;
    border-top: 1px solid var(--line);
    margin: 1.75rem 0 1.1rem;
  }
  footer {
    text-align: center;
    color: var(--faint);
    font-size: .86rem;
    line-height: 1.55;
  }
  footer strong {
    display: block;
    color: var(--muted);
    font-weight: 650;
    margin-bottom: .15rem;
  }
</style>
</head>
<body>
  <main class="wrap">
    <div class="center">
      <div class="brand" aria-label="Ar-Net">
        <div class="mark" aria-hidden="true">A</div>
        <div class="brand-name">Ar-Net</div>
      </div>
      <div class="badge">Komunikat bezpieczeństwa sieciowego</div>
      <h1>Dostęp do wybranej strony internetowej został zablokowany</h1>
      <p class="lead">
        Próba połączenia została zablokowana zgodnie z Polityką Bezpieczeństwa Informacji
        oraz zasadami korzystania z sieci teleinformatycznej obowiązującymi w&nbsp;<strong style="color:var(--ink)">Ar-Net</strong>.
      </p>
      <p class="note">
        Wybrana strona lub usługa znajduje się na liście ograniczeń
        stosowanych w celu ochrony danych służbowych oraz zapewnienia bezpieczeństwa infrastruktury IT.
      </p>
      <div class="host-line" id="blocked-host">Ar-Net</div>
    </div>

    <aside class="callout">
      <h2>Potrzebujesz dostępu do celów służbowych?</h2>
      <p>
        Jeśli dostęp jest niezbędny do wykonywania obowiązków służbowych, skontaktuj się
        z&nbsp;Administratorem Systemów Informatycznych Ar-Net w celu weryfikacji zgłoszenia.
      </p>
    </aside>

    <hr>
    <footer>
      <strong>Ar-Net</strong>
      Administrator Systemów Informatycznych
    </footer>
  </main>
</body>
</html>`;
  }

  function viewActivityBlocks(tabs) {
    return loadInto(async () => {
      let clients = { clients: [], branches: [] }, rules = { rules: [] }, lists = { lists: [], cert_pl_example: "https://hole.cert.pl/domains/v2/domains.txt" }, pol = { block_page_html: "" };
      try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
      try { rules = await api("GET", "/activity/blocks"); } catch (_) { /* ignore */ }
      const tid = state.contextTenant || (state.me && state.me.tenant_id) || "";
      const tenantName = (id) => {
        const c = (clients.clients || []).find((x) => x.id === id);
        return c ? c.name : ((id || "").slice(0, 8) || "—");
      };
      const listQS = tid ? ("?tenant_id=" + encodeURIComponent(tid)) : "";
      try { lists = await api("GET", "/activity/web-filter-lists" + listQS); } catch (_) { /* ignore */ }
      if (tid) {
        try { pol = await api("GET", "/activity/policy?tenant_id=" + encodeURIComponent(tid)); } catch (_) { /* ignore */ }
      }
      const tenantOpts = (clients.clients || []).filter((c) => !tid || c.id === tid).map((c) => [c.id, c.name]);
      const branchOpts = [["", "Cały klient (wszystkie komputery)"]].concat(
        (clients.branches || []).filter((b) => !tid || b.tenant_id === tid).map((b) => [b.id, b.name]));
      const tenantSel = h("select", {
        onchange: () => {
          state.contextTenant = tenantSel.value || "";
          if (state.contextTenant) localStorage.setItem("arnet_ctx_tenant", state.contextTenant);
          else localStorage.removeItem("arnet_ctx_tenant");
          render();
        },
      },
        ...(clients.clients || []).map((c) => h("option", { value: c.id, selected: c.id === tid ? true : null }, c.name)));
      const htmlArea = h("textarea", {
        rows: "14", class: "mono", style: "width:100%;min-height:14rem;font-size:12px",
        placeholder: "Wklej HTML strony blokady…",
      }, pol.block_page_html || defaultBlockPageHTML());
      const pacBox = h("input", { type: "checkbox", checked: pol.pac_enabled === true ? true : null });
      const denyBox = h("input", { type: "checkbox", checked: pol.web_deny_default === true ? true : null });
      const allowArea = h("textarea", {
        rows: "5", class: "mono", style: "width:100%;min-height:6rem;font-size:12px",
        placeholder: "intranet.firma.pl\n*.office365.com",
      }, Array.isArray(pol.web_allow_list) ? pol.web_allow_list.join("\n") : "");
      const saveProxyPolicy = can("admin") ? h("button", { class: "btn primary sm", type: "button", onclick: async () => {
        if (!tid) { info("Klient", h("p", {}, "Wybierz klienta.")); return; }
        const a = await ask("Zapisz PAC / deny-default", [totpField], "Zapisz");
        if (!a) return;
        const allowLines = (allowArea.value || "").split("\n").map((x) => x.trim()).filter(Boolean);
        try {
          await api("PUT", "/activity/policy", {
            tenant_id: tid,
            totp_code: a.totp_code || "",
            pac_enabled: pacBox.checked,
            mitm_enabled: pacBox.checked,
            web_deny_default: denyBox.checked,
            web_allow_list: allowLines,
            tcpip_filter_enabled: pol.tcpip_filter_enabled !== false,
            block_websites: denyBox.checked ? true : (pol.block_websites === true),
          });
          info("PAC / deny-default", h("p", {}, "Zapisano. Agent: PAC → lokalny proxy HTTP (CONNECT + plain), WFP deny-default TCP 80/443 poza allowlistą (wymaga tcpip_filter_enabled). TLS intercept tylko dla hostów z listy block przy lokalnym CA."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz PAC / deny-default") : null;
      const fmtFetch = (x) => {
        const st = x.last_fetch_status || "—";
        const at = x.last_fetched_at ? fmtDate(x.last_fetched_at) : "nigdy";
        const n = x.pattern_count != null ? String(x.pattern_count) : "0";
        return st + " · " + n + " adr. · " + at;
      };
      const visibleLists = (lists.lists || [])
        .filter((x) => !tid || x.tenant_id === tid)
        .slice()
        .sort((a, b) => {
          const ta = String(a.tenant_id || "");
          const tb = String(b.tenant_id || "");
          if (ta !== tb) return ta < tb ? -1 : 1;
          const aa = a.action === "allow" ? 0 : 1;
          const ab = b.action === "allow" ? 0 : 1;
          if (aa !== ab) return aa - ab;
          const sa = a.list_type === "static" ? 0 : 1;
          const sb = b.list_type === "static" ? 0 : 1;
          if (sa !== sb) return sa - sb;
          return String(a.name || "").localeCompare(String(b.name || ""), "pl");
        });
      const listFields = (preset) => {
        const p = preset || {};
        return [
          { name: "tenant_id", label: "Klient", options: tenantOpts, value: p.tenant_id || tid },
          { name: "branch_id", label: "Oddział / komputery", options: branchOpts, value: p.branch_id || "" },
          { name: "name", label: "Nazwa reguły", placeholder: "CERT.pl / Social media", value: p.name || "" },
          { name: "list_type", label: "Typ listy", options: [["static", "Lista statyczna"], ["dynamic", "Lista dynamiczna (URL .txt)"]], value: p.list_type || "static" },
          { name: "action", label: "Akcja", options: [["block", "Blokuj"], ["allow", "Zezwól"]], value: p.action || "block" },
          { name: "patterns_text", label: "Domeny / IP (statyczna, 1 na linię, * dozwolone)", rows: 8, placeholder: "facebook.com\n*.tiktok.com\n# komentarz", value: p.patterns_text || "" },
          { name: "external_url", label: "Zewnętrzny URL (.txt, dynamiczna)", placeholder: lists.cert_pl_example || "https://hole.cert.pl/domains/v2/domains.txt", value: p.external_url || "" },
          { name: "schedule_enabled", label: "Zakres czasu", options: [["0", "Zawsze"], ["1", "Tylko w oknie (dni/godziny)"]], value: p.schedule_enabled ? "1" : "0" },
          { name: "schedule_days", label: "Dni ISO (1=Pn…7=Nd)", placeholder: "1,2,3,4,5", value: p.schedule_days || "1,2,3,4,5,6,7" },
          { name: "schedule_start_min", label: "Od (minuty od 00:00, np. 480=08:00)", value: String(p.schedule_start_min != null ? p.schedule_start_min : 0) },
          { name: "schedule_end_min", label: "Do (minuty, 1440=koniec dnia)", value: String(p.schedule_end_min != null ? p.schedule_end_min : 1440) },
          totpField,
        ];
      };
      const payloadFromAsk = (a) => ({
        tenant_id: a.tenant_id,
        branch_id: a.branch_id || "",
        name: a.name,
        list_type: a.list_type,
        action: a.action,
        patterns_text: a.patterns_text || "",
        external_url: a.external_url || "",
        schedule_enabled: a.schedule_enabled === "1",
        schedule_days: a.schedule_days || "1,2,3,4,5,6,7",
        schedule_start_min: Number(a.schedule_start_min) || 0,
        schedule_end_min: Number(a.schedule_end_min) || 1440,
        enabled: true,
        totp_code: a.totp_code || "",
      });
      const addList = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        if (!tenantOpts.length) { info("Brak klientów", h("p", {}, "Dodaj klienta.")); return; }
        const a = await ask("Lista filtrowania WWW", listFields(null), "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/activity/web-filter-lists", payloadFromAsk(a));
          info("Lista WWW", h("p", {}, a.list_type === "dynamic"
            ? "Utworzono listę dynamiczną — pobieranie .txt w tle (odświeżanie co ~5 min)."
            : "Utworzono listę statyczną. Włącz block_websites w polityce Activity."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj listę WWW") : null;
      const addCert = can("admin") ? h("button", { class: "btn sm", onclick: async () => {
        if (!tenantOpts.length) return;
        const url = lists.cert_pl_example || "https://hole.cert.pl/domains/v2/domains.txt";
        const a = await ask("Lista CERT.pl (dynamiczna)", [
          { text: "Wstawi przykładową listę ostrzeżeń CERT Polska. Plik .txt odświeżany automatycznie." },
          { name: "tenant_id", label: "Klient", options: tenantOpts, value: tid },
          { name: "name", label: "Nazwa", value: "CERT.pl — lista ostrzeżeń" },
          { name: "external_url", label: "URL", value: url },
          totpField,
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/activity/web-filter-lists", {
            tenant_id: a.tenant_id, name: a.name || "CERT.pl", list_type: "dynamic", action: "block",
            external_url: a.external_url || url, enabled: true, totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj CERT.pl") : null;
      const addApp = can("admin") ? h("button", { class: "btn sm", onclick: async () => {
        if (!tenantOpts.length) { info("Brak klientów", h("p", {}, "Dodaj klienta.")); return; }
        const a = await ask("Reguła aplikacji", [
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "action", label: "Akcja", options: [["block", "Blokuj"], ["allow", "Zezwól"]], value: "block" },
          { name: "pattern", label: "Wzorzec exe", placeholder: "chrome.exe" },
          totpField,
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/activity/blocks", {
            tenant_id: a.tenant_id, kind: "app", action: a.action, pattern: a.pattern, totp_code: a.totp_code,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj regułę aplikacji") : null;
      const savePage = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        if (!tenantSel.value) { info("Klient", h("p", {}, "Wybierz klienta.")); return; }
        const a = await ask("Zapisz stronę blokady WWW", [totpField], "Zapisz");
        if (!a) return;
        try {
          let cur = {};
          try { cur = await api("GET", "/activity/policy?tenant_id=" + encodeURIComponent(tenantSel.value)); } catch (_) { /* ignore */ }
          const html = htmlArea.value || "";
          await api("PUT", "/activity/policy", {
            tenant_id: tenantSel.value, totp_code: a.totp_code || "",
            work_time: cur.work_time !== false, apps: cur.apps !== false, websites: cur.websites !== false,
            prints: cur.prints !== false, bandwidth: cur.bandwidth !== false,
            screenshots: cur.screenshots === true, emails: cur.emails === true,
            block_apps: cur.block_apps === true,
            // Saving a block page implies WWW blocking should be on.
            block_websites: true,
            idle_break_minutes: cur.idle_break_minutes || 5,
            screenshot_interval_min: cur.screenshot_interval_min || 15,
            print_cost_per_page: cur.print_cost_per_page ?? 0.05,
            productivity_digest: cur.productivity_digest === true,
            block_page_html: html,
          });
          info("Strona blokady", h("p", {}, "Zapisano HTML i włączono block_websites. Agent ≥ 0.10.20 serwuje stronę na LAN :80 (HTTP) i :443 (HTTPS z lokalnym CA w magazynie Root)."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz HTML") : null;
      const useDefault = can("admin") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        htmlArea.value = defaultBlockPageHTML();
      } }, "Wstaw domyślny szablon") : null;
      const appRules = (rules.rules || []).filter((x) => x.kind === "app");
      const legacyWeb = (rules.rules || []).filter((x) => x.kind === "website");
      shell(h("div", { class: "stack" },
        activityBanner(tabs),
        pageHead("Blokady WWW / aplikacji", "Listy per klient (tenant) · static/dynamic · hosts → LAN :80/:443 · agent ≥ 0.10.23"),
        h("section", { class: "card" },
          h("h2", {}, "Strona blokady WWW"),
          h("p", { class: "note" }, "HTML zamiast zablokowanej witryny. Polityka i listy są powiązane z wybranym ", h("strong", {}, "klientem"), " — komputery tego klienta dostają tylko jego reguły. Placeholdery: ", h("code", {}, "{{host}}"), ", ", h("code", {}, "{{url}}"), "."),
          h("div", { class: "form-row" }, field("blk-tenant", "Klient (zakres list i polityki)", tenantSel)),
          htmlArea,
          h("div", { class: "row-actions", style: "margin-top:.75rem" }, useDefault, savePage)),
        h("section", { class: "card" },
          h("h2", {}, "PAC i deny-default WWW"),
          h("p", { class: "note" }, "PAC kieruje przeglądarkę na lokalny proxy agenta (127.0.0.1:3128). Deny-default blokuje cały ruch HTTP/S poza allowlistą (proxy + WFP przy włączonym TCP/IP). Listy „Zezwól” powyżej też liczą się jako wyjątki."),
          h("label", { class: "chip" }, pacBox, " Włącz PAC (Proxy Auto-Config)"),
          h("label", { class: "chip", style: "margin-left:.5rem" }, denyBox, " Deny-default WWW (blokuj wszystko poza allowlistą)"),
          field("blk-allow", "Allowlista (1 domena / linia, obsługa *.suffix)", allowArea),
          h("div", { class: "row-actions", style: "margin-top:.75rem" }, saveProxyPolicy)),
        h("section", { class: "card" },
          h("h2", {}, `Listy filtrowania WWW (${visibleLists.length})` + (tid ? (" · " + tenantName(tid)) : ""), addList, addCert),
          h("p", { class: "note" }, "Statyczna: domeny/IP (priorytet przed CERT). ", h("code", {}, "*.domena"), " = apex + subdomeny (≥ 0.10.23). Egzekucja ~60 s (heartbeat). Oddział pusty = wszystkie komputery klienta. CERT.pl: ",
            h("code", {}, lists.cert_pl_example || "https://hole.cert.pl/domains/v2/domains.txt"),
            "."),
          table(["Klient", "Nazwa", "Typ", "Akcja", "Wzorce", "Status", ""], visibleLists.map((x) => h("tr", {},
            h("td", {}, tenantName(x.tenant_id)),
            h("td", {}, x.name),
            h("td", {}, x.list_type === "dynamic" ? "dynamiczna" : "statyczna"),
            h("td", {}, x.action),
            h("td", { class: "mono muted" }, x.list_type === "dynamic"
              ? ((x.external_url || "").length > 42 ? (x.external_url || "").slice(0, 42) + "…" : (x.external_url || ""))
              : String(x.pattern_count || 0) + " linii"),
            h("td", { class: "small" }, x.list_type === "dynamic" ? fmtFetch(x) : (x.schedule_enabled ? "okno czasowe" : "zawsze")),
            h("td", {}, can("admin") ? h("div", { class: "row-actions" },
              x.list_type === "dynamic" ? h("button", { class: "btn sm", onclick: async () => {
                try {
                  const r = await api("POST", "/activity/web-filter-lists/" + encodeURIComponent(x.id) + "/fetch", {});
                  info("Pobrano listę", h("p", {}, "Status: " + (r.status || "?") + ", wzorców: " + String(r.pattern_count != null ? r.pattern_count : "—")));
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Pobierz teraz") : null,
              h("button", { class: "btn sm", onclick: async () => {
                const a = await ask("Edytuj listę WWW", listFields(x), "Zapisz");
                if (!a) return;
                try {
                  await api("PUT", "/activity/web-filter-lists/" + encodeURIComponent(x.id), payloadFromAsk(a));
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Edytuj"),
              h("button", { class: "btn sm", onclick: async () => {
                const a = await ask("Usuń listę", [{ text: "Usunąć „" + x.name + "”?" }, totpField], "Usuń");
                if (!a) return;
                try { await api("DELETE", "/activity/web-filter-lists/" + encodeURIComponent(x.id), { totp_code: a.totp_code }); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń")) : null))),
            tid ? "Brak list dla tego klienta — dodaj statyczną lub CERT.pl." : "Brak list — dodaj statyczną lub CERT.pl.")),
        h("section", { class: "card" }, h("h2", {}, `Reguły aplikacji (${appRules.length})`, addApp),
          table(["Wzorzec", "Akcja", "Klient", ""], appRules.map((x) => h("tr", {},
            h("td", { class: "mono" }, x.pattern), h("td", {}, x.action),
            h("td", {}, tenantName(x.tenant_id)),
            h("td", {}, can("admin") ? h("button", { class: "btn sm", onclick: async () => {
              const a = await ask("Usuń regułę", [totpField], "Usuń");
              if (!a) return;
              try { await api("DELETE", "/activity/blocks/" + encodeURIComponent(x.id), { totp_code: a.totp_code }); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null))), "Brak reguł aplikacji.")),
        legacyWeb.length ? h("section", { class: "card" }, h("h2", {}, `Legacy WWW (pojedyncze wzorce, ${legacyWeb.length})`),
          h("p", { class: "note" }, "Starsze reguły website — preferuj listy powyżej. Nadal trafiają do agenta."),
          table(["Wzorzec", "Akcja", ""], legacyWeb.map((x) => h("tr", {},
            h("td", { class: "mono" }, x.pattern), h("td", {}, x.action),
            h("td", {}, can("admin") ? h("button", { class: "btn sm", onclick: async () => {
              const a = await ask("Usuń regułę", [totpField], "Usuń");
              if (!a) return;
              try { await api("DELETE", "/activity/blocks/" + encodeURIComponent(x.id), { totp_code: a.totp_code }); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null))), "—")) : null));
    });
  }

  async function quickAddProductivityRule(kind, pattern, categories, tid) {
    if (!tid) { info("Wybierz klienta", h("p", {}, "Ustaw kontekst Atlas.")); return false; }
    const catOpts = (categories || []).filter((c) => !tid || c.tenant_id === tid)
      .map((c) => [c.id, c.name + " (" + c.level + ")"]);
    if (!catOpts.length) { info("Najpierw kategoria", h("p", {}, "Dodaj kategorię produktywności.")); return false; }
    const a = await ask("Reguła rozpoznawania", [
      { name: "category_id", label: "Kategoria", options: catOpts },
      { name: "kind", label: "Typ", options: [["app", "Aplikacja"], ["website", "WWW"]], value: kind || "app" },
      { name: "pattern", label: "Wzorzec", value: pattern || "" },
      totpField,
    ], "Dodaj");
    if (!a) return false;
    await api("POST", "/activity/productivity/rules", {
      tenant_id: tid, category_id: a.category_id, kind: a.kind || kind || "app",
      pattern: a.pattern || pattern, totp_code: a.totp_code,
    });
    return true;
  }

  function viewActivityRecognition(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const acctSel = await activityAccountSelect(() => load());
      const tid = state.contextTenant || (state.me && state.me.tenant_id) || "";
      let categories = [];
      try {
        const prod = await api("GET", "/activity/productivity" + activityQS(fromEl.value, toEl.value));
        categories = prod.categories || [];
      } catch (_) { /* ignore */ }
      async function load() {
        body.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          const qs = activityQS(fromEl.value, toEl.value) + "&limit=60";
          const [apps, webs] = await Promise.all([
            api("GET", "/activity/unclassified-apps" + qs).catch((e) => ({ items: [], note: e.message })),
            api("GET", "/activity/unclassified-websites" + qs).catch((e) => ({ items: [], note: e.message })),
          ]);
          const appItems = apps.items || [];
          const webItems = webs.items || [];
          const addBtn = (it) => can("admin") ? h("button", {
            class: "btn sm primary", type: "button",
            onclick: async () => {
              try {
                const ok = await quickAddProductivityRule(it.kind || "app", it.suggest_pattern || it.label, categories, tid);
                if (ok) { info("Reguła", h("p", {}, "Dodano wzorzec „" + (it.suggest_pattern || it.label) + "”.")); load(); }
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            },
          }, "Dodaj regułę") : null;
          body.replaceChildren(
            (apps.note || webs.note) ? h("p", { class: "note" }, apps.note || webs.note) : null,
            h("div", { class: "kpis" },
              kpi("App bez kategorii", String(appItems.length), (apps.from || "") + " → " + (apps.to || ""), appItems.length ? "warn hero" : "ok hero"),
              kpi("WWW bez kategorii", String(webItems.length), "hosty", webItems.length ? "warn" : "ok"),
              kpi("Zakres", "", "top usage × reguły substring", "ok")),
            h("section", { class: "card" },
              h("h2", {}, "Nierozpoznane aplikacje"),
              h("p", { class: "note" }, "Top usage bez reguły produktywności. One-click tworzy wzorzec (exe/nazwa) w wybranej kategorii."),
              table(["Aplikacja", "Exe", "Czas", "Hosty", "Konta", "Sugestia", ""],
                appItems.map((it) => h("tr", {},
                  h("td", {}, it.label || "—"),
                  h("td", { class: "mono muted" }, it.exe_name || "—"),
                  h("td", {}, fmtMs(it.active_ms)),
                  h("td", {}, String(it.hosts || 0)),
                  h("td", {}, String(it.accounts || 0)),
                  h("td", { class: "mono" }, it.suggest_pattern || "—"),
                  h("td", {}, addBtn(it)))),
                "Brak nierozpoznanych aplikacji w zakresie — albo brak usage, albo wszystko ma regułę.")),
            h("section", { class: "card" },
              h("h2", {}, "Nierozpoznane WWW"),
              h("p", { class: "note" }, "Hosty bez reguły. Sugestia = domena rejestracyjna (bez www)."),
              table(["Host", "Czas", "Wizyty", "Hosty", "Konta", "Sugestia", ""],
                webItems.map((it) => h("tr", {},
                  h("td", { class: "mono" }, it.host || it.label || "—"),
                  h("td", {}, fmtMs(it.active_ms)),
                  h("td", {}, String(it.visits || 0)),
                  h("td", {}, String(it.hosts || 0)),
                  h("td", {}, String(it.accounts || 0)),
                  h("td", { class: "mono" }, it.suggest_pattern || "—"),
                  h("td", {}, addBtn(it)))),
                "Brak nierozpoznanych hostów WWW.")),
            h("p", { class: "row-actions" },
              h("a", { class: "btn sm", href: "#/users/produktywnosc" }, "Kategorie / reguły"),
              h("a", { class: "btn sm", href: "#/assets" }, "Wzorce SW (inventory)")));
        } catch (e) { body.replaceChildren(errorCard(e)); }
      }
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [
          h("a", { class: "btn sm", href: "#/users/produktywnosc" }, "Produktywność"),
          h("a", { class: "btn sm", href: "#/assets" }, "Wzorce SW"),
        ]),
        pageHead("Rozpoznawanie aplikacji", "Nierozpoznane app/WWW z Activity → one-click reguły SmartTime"),
        activityRangeBar(fromEl, toEl, () => load(), null, acctSel),
        body));
      await load();
    });
  }

  function viewActivityProductivity(tabs) {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = inp({ type: "date", value: def.from });
      const toEl = inp({ type: "date", value: def.to });
      const scoreBody = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      const unclassBody = h("div", { class: "stack" });
      const acctSel = await activityAccountSelect(() => { loadScore(); loadUnclassified(); });
      let clients = { clients: [] }, data = { categories: [], rules: [] };
      try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
      try { data = await api("GET", "/activity/productivity" + activityQS(fromEl.value, toEl.value)); } catch (_) { /* ignore */ }
      const tidProd = state.contextTenant || (state.me && state.me.tenant_id) || "";
      const tenantNameProd = (id) => {
        const c = (clients.clients || []).find((x) => x.id === id);
        return c ? c.name : (id || "—");
      };
      const addCat = can("admin") ? h("button", { class: "btn", onclick: async () => {
        if (!tidProd) { info("Wybierz klienta", h("p", {}, "Ustaw kontekst Atlas.")); return; }
        const a = await ask("Kategoria produktywności", [
          { name: "name", label: "Nazwa (własna)", placeholder: "Social media / Biuro / Dev" },
          { name: "level", label: "Poziom", options: [["productive", "Produktywne"], ["neutral", "Neutralne"], ["unproductive", "Nieproduktywne"]], value: "neutral" },
          totpField,
        ], "Zapisz");
        if (!a) return;
        try {
          await api("POST", "/activity/productivity/categories", {
            tenant_id: tidProd, name: a.name, level: a.level, totp_code: a.totp_code,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj kategorię") : null;
      const addRule = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        try {
          const ok = await quickAddProductivityRule("app", "", data.categories || [], tidProd);
          if (ok) render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj regułę") : null;
      const fmtMin = (ms) => String(Math.round((ms || 0) / 60000)) + " min";
      async function loadUnclassified() {
        unclassBody.replaceChildren(h("div", { class: "boot" }, "Ładowanie nierozpoznanych…"));
        try {
          const qs = activityQS(fromEl.value, toEl.value) + "&limit=12";
          const [apps, webs] = await Promise.all([
            api("GET", "/activity/unclassified-apps" + qs).catch(() => ({ items: [] })),
            api("GET", "/activity/unclassified-websites" + qs).catch(() => ({ items: [] })),
          ]);
          const appItems = (apps.items || []).slice(0, 12);
          const webItems = (webs.items || []).slice(0, 8);
          const mkAdd = (it) => can("admin") ? h("button", {
            class: "btn sm", type: "button",
            onclick: async () => {
              try {
                const ok = await quickAddProductivityRule(it.kind || "app", it.suggest_pattern || it.label, data.categories || [], tidProd);
                if (ok) { render(); }
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            },
          }, "+ reguła") : null;
          unclassBody.replaceChildren(
            h("section", { class: "card" },
              h("h2", {}, "Nierozpoznane (top)",
                h("a", { class: "btn sm", href: "#/users/rozpoznawanie" }, "Pełna lista")),
              h("p", { class: "note" }, "Aplikacje i WWW bez reguły — szybkie dodanie wzorca obniża KPI „Bez kategorii”."),
              h("div", { class: "cols" },
                h("div", {},
                  h("h3", {}, "Aplikacje (" + appItems.length + ")"),
                  table(["Nazwa", "Czas", ""], appItems.map((it) => h("tr", {},
                    h("td", {}, it.label, h("div", { class: "mono muted small" }, it.suggest_pattern || "")),
                    h("td", {}, fmtMs(it.active_ms)),
                    h("td", {}, mkAdd(it)))), "Brak")),
                h("div", {},
                  h("h3", {}, "WWW (" + webItems.length + ")"),
                  table(["Host", "Czas", ""], webItems.map((it) => h("tr", {},
                    h("td", { class: "mono" }, it.host || it.label),
                    h("td", {}, fmtMs(it.active_ms)),
                    h("td", {}, mkAdd(it)))), "Brak")))));
        } catch (e) { unclassBody.replaceChildren(errorCard(e)); }
      }
      async function loadScore() {
        scoreBody.replaceChildren(h("div", { class: "boot" }, "Ładowanie…"));
        try {
          data = await api("GET", "/activity/productivity" + activityQS(fromEl.value, toEl.value));
          const sc = data.score || {};
          const bl = sc.by_level || {};
          const users = sc.users || [];
          const pct = sc.productive_pct != null ? Number(sc.productive_pct).toFixed(1) : "—";
          const acct = activityAccountParam();
          scoreBody.replaceChildren(
            h("div", { class: "kpis" },
              kpi("Użytkownicy", String(users.length), acct ? fmtAccountLabel(acct) : "konta z usage", "ok hero"),
              kpi("Produktywne", pct + "%", (sc.from || "") + " → " + (sc.to || ""), Number(pct) >= 50 ? "ok hero" : "warn hero"),
              kpi("Nieproduktywne", fmtMin(bl.unproductive), "wg reguł", (bl.unproductive || 0) > 0 ? "warn" : "ok"),
              kpi("Bez kategorii", fmtMin(bl.unclassified), "brak reguły", (bl.unclassified || 0) > 0 ? "warn" : "ok")),
            h("section", { class: "card" },
              h("h2", {}, "Stacked produktywność"),
              prodBar(bl, { fmt: (ms) => fmtMin(ms) }),
              h("p", { class: "note" }, "Zielony = produktywne · szary = neutralne · różowy = nieproduktywne · jasny = bez kategorii.")),
            h("section", { class: "card" }, h("h2", {}, `Score per użytkownik (${users.length})`),
              table(["Konto", "Produktywne %", "Pasek", "Czas", "Top"],
                users.map((u) => {
                  const ub = u.by_level || {};
                  const up = u.productive_pct != null ? Number(u.productive_pct).toFixed(1) + "%" : "—";
                  const top = (u.top || []).slice(0, 2).map((t) => t.label).join(", ") || "—";
                  return h("tr", {},
                    h("td", { class: "mono" },
                      h("a", { href: userPropsHref(u.account) }, u.account || "(nieznane)")),
                    h("td", {}, up),
                    h("td", { style: "min-width:140px" }, prodBar(ub, { hideLegend: true })),
                    h("td", {}, fmtMs(u.total_ms)),
                    h("td", { class: "muted small", title: top }, top));
                }),
                "Brak usage — włącz Activity na agentach.")),
            h("section", { class: "card" }, h("h2", {}, "Top usage"),
              table(["Nazwa", "Typ", "Poziom", "Czas"], (sc.top || []).map((t) => h("tr", {},
                h("td", {}, t.label), h("td", {}, t.kind), h("td", {}, fmtProdLevel(t.level)),
                h("td", {}, fmtMs(t.active_ms)))), "Brak usage.")));
        } catch (e) { scoreBody.replaceChildren(errorCard(e)); }
      }
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [
          can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport("productivity_summary", "csv") }, "CSV") : null,
          h("a", { class: "btn sm", href: "#/users/productywnosc-trend" }, "Trend"),
          h("a", { class: "btn sm", href: "#/users/rozpoznawanie" }, "Rozpoznawanie"),
        ].filter(Boolean)),
        pageHead("Produktywność", "Poziomy: produktywne / nieproduktywne / neutralne · score per użytkownik (usage × reguły WWW/app)"),
        activityRangeBar(fromEl, toEl, () => { loadScore(); loadUnclassified(); }, null, acctSel),
        scoreBody,
        unclassBody,
        h("section", { class: "card" }, h("h2", {}, `Kategorie (${(data.categories || []).length})`, addCat),
          h("p", { class: "note" }, "Domyślne przykłady domen jak w klasycznym SmartTime (office/github vs facebook/youtube vs wikipedia). Reguły można edytować."),
          table(["Nazwa", "Poziom", "Przykłady WWW", "Klient"], (data.categories || []).map((c) => {
            const ex = (c.examples_website || []).slice(0, 8).join(", ") || "—";
            return h("tr", {},
              h("td", {}, c.name), h("td", {}, fmtProdLevel(c.level)),
              h("td", { class: "mono small", title: (c.examples_website || []).join(", ") }, ex),
              h("td", {}, tenantNameProd(c.tenant_id)));
          }), "Brak kategorii — wybierz klienta Atlas (seed domyślnych) albo dodaj własne.")),
        h("section", { class: "card" }, h("h2", {}, `Reguły (${(data.rules || []).length})`, addRule),
          table(["Typ", "Wzorzec", "Kategoria", "Poziom", ""], (data.rules || []).map((r) => h("tr", {},
            h("td", {}, r.kind === "website" ? "WWW" : (r.kind || "—")),
            h("td", { class: "mono" }, r.pattern), h("td", {}, r.category), h("td", {}, fmtProdLevel(r.level)),
            h("td", {}, can("admin") ? h("button", { class: "btn sm", onclick: async () => {
              const a = await ask("Usuń regułę", [totpField], "Usuń");
              if (!a) return;
              try { await api("DELETE", "/activity/productivity/rules/" + encodeURIComponent(r.id), { totp_code: a.totp_code }); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null))),             "Brak reguł."))));
      await loadScore();
      await loadUnclassified();
    });
  }

  function viewActivityPolicy(tabs) {
    return loadInto(async () => {
      let clients = { clients: [], branches: [] };
      try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
      const tid = state.contextTenant || (state.me && state.me.tenant_id) || "";
      let pol = {
        work_time: true, apps: true, websites: true, prints: true, bandwidth: true,
        screenshots: false, emails: false, block_apps: false, block_websites: false,
        idle_break_minutes: 5, screenshot_interval_min: 15,
        print_cost_per_page: 0.05, productivity_digest: false,
        business_hours: { days: [1, 2, 3, 4, 5], start_min: 480, end_min: 1020 },
      };
      if (tid) {
        try { pol = await api("GET", "/activity/policy?tenant_id=" + encodeURIComponent(tid)); } catch (_) { /* ignore */ }
      }
      const bh = pol.business_hours || { days: [1, 2, 3, 4, 5], start_min: 480, end_min: 1020 };
      const fmtMin = (m) => {
        const n = Number(m);
        if (!Number.isFinite(n)) return "08:00";
        return String(Math.floor(n / 60)).padStart(2, "0") + ":" + String(n % 60).padStart(2, "0");
      };
      const parseHM = (s) => {
        const m = String(s || "").trim().match(/^(\d{1,2}):(\d{2})$/);
        if (!m) return null;
        return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
      };
      const tenantSel = h("select", {
        onchange: () => {
          state.contextTenant = tenantSel.value || "";
          if (state.contextTenant) localStorage.setItem("arnet_ctx_tenant", state.contextTenant);
          else localStorage.removeItem("arnet_ctx_tenant");
          render();
        },
      },
        ...(clients.clients || []).map((c) => h("option", { value: c.id, selected: c.id === tid ? true : null }, c.name)));
      const branchSel = h("select", {},
        h("option", { value: "" }, "— polityka klienta (domyślna) —"),
        ...(clients.branches || []).filter((b) => !tid || b.tenant_id === tid)
          .map((b) => h("option", { value: b.id }, (b.tenant || b.name || "") + (b.tenant ? " / " + b.name : ""))));
      const idle = inp({ type: "number", value: String(pol.idle_break_minutes || 5), min: "1", max: "120" });
      const shotI = inp({ type: "number", value: String(pol.screenshot_interval_min || 15), min: "1", max: "120" });
      const printCost = inp({ type: "number", value: String(pol.print_cost_per_page ?? 0.05), min: "0", max: "100", step: "0.01" });
      const bhStart = inp({ type: "text", value: fmtMin(bh.start_min), placeholder: "08:00" });
      const bhEnd = inp({ type: "text", value: fmtMin(bh.end_min), placeholder: "17:00" });
      const dayLabels = [[1, "Pn"], [2, "Wt"], [3, "Śr"], [4, "Cz"], [5, "Pt"], [6, "So"], [7, "Nd"]];
      const daySet = new Set(Array.isArray(bh.days) ? bh.days.map(Number) : [1, 2, 3, 4, 5]);
      const dayBoxes = {};
      const dayChecks = dayLabels.map(([d, l]) => {
        const box = h("input", { type: "checkbox", checked: daySet.has(d) ? true : null });
        dayBoxes[d] = box;
        return h("label", { class: "chip" }, box, " " + l);
      });
      const flags = {};
      const checks = [
        ["work_time", "Czas pracy"], ["apps", "Aplikacje"], ["websites", "Strony WWW"],
        ["prints", "Wydruki"], ["bandwidth", "Łącze"],
        ["screenshots", "Screenshoty"], ["emails", "Nagłówki e-mail"],
        ["block_apps", "Blokady aplikacji"], ["block_websites", "Blokady WWW"],
        ["tcpip_filter_enabled", "Integracja ze stosem TCP/IP (blokada connect)"],
        ["uia_active_tab_enabled", "UIA: aktywna karta WWW (Chrome/Edge)"],
        ["productivity_digest", "Dzienny alarm produktywności"],
      ].map(([k, l]) => {
        const on = k === "screenshots" || k === "emails" || k.startsWith("block_") || k === "productivity_digest" || k === "uia_active_tab_enabled"
          ? pol[k] === true
          : (k === "tcpip_filter_enabled" ? pol[k] !== false : pol[k] !== false);
        const box = h("input", { type: "checkbox", checked: on ? true : null });
        flags[k] = box;
        return h("label", { class: "chip" }, box, " " + l);
      });
      const collectBusinessHours = () => {
        const days = dayLabels.map(([d]) => d).filter((d) => dayBoxes[d] && dayBoxes[d].checked);
        const start = parseHM(bhStart.value);
        const end = parseHM(bhEnd.value);
        return {
          days: days.length ? days : [1, 2, 3, 4, 5],
          start_min: start != null ? start : 480,
          end_min: end != null ? end : 1020,
        };
      };
      const payloadFlags = () => ({
        work_time: flags.work_time.checked, apps: flags.apps.checked, websites: flags.websites.checked,
        prints: flags.prints.checked, bandwidth: flags.bandwidth.checked,
        screenshots: flags.screenshots.checked, emails: flags.emails.checked,
        block_apps: flags.block_apps.checked, block_websites: flags.block_websites.checked,
        tcpip_filter_enabled: flags.tcpip_filter_enabled.checked,
        uia_active_tab_enabled: flags.uia_active_tab_enabled.checked,
        idle_break_minutes: Number(idle.value) || 5,
        screenshot_interval_min: Number(shotI.value) || 15,
      });
      const save = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Zapisz politykę Activity", [totpField], "Zapisz");
        if (!a) return;
        try {
          const branchID = branchSel.value;
          if (branchID) {
            await api("PUT", "/activity/branch-policy", {
              branch_id: branchID, tenant_id: tenantSel.value, totp_code: a.totp_code || "",
              ...payloadFlags(),
            });
            info("Polityka oddziału", h("p", {}, "Zapisano nadpisanie dla wybranego oddziału."));
          } else {
            await api("PUT", "/activity/policy", {
              tenant_id: tenantSel.value, totp_code: a.totp_code || "",
              ...payloadFlags(),
              productivity_digest: flags.productivity_digest.checked,
              print_cost_per_page: Number(printCost.value) || 0.05,
              business_hours: collectBusinessHours(),
            });
            info("Polityka", h("p", {}, "Zapisano — agenci pobiorą przy następnym heartbeat."));
          }
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz") : null;
      shell(h("div", { class: "stack" },
        activityBanner(tabs, [can("operator") ? h("button", { class: "btn sm", onclick: () => queueActivityCollect() }, "Zbierz Activity") : null]),
        pageHead("Polityka monitorowania", "Ustawienia główne Activity (tenant) lub nadpisanie per oddział"),
        h("section", { class: "card" },
          h("div", { class: "form-row" },
            field("act-tenant", "Klient", tenantSel),
            field("act-branch", "Oddział (opcjonalnie = nadpisanie)", branchSel),
            field("act-idle", "Próg przerwy (min)", idle),
            field("act-shot", "Interwał screenshot (min)", shotI),
            field("act-cost", "Koszt strony wydruku", printCost)),
          h("div", { class: "row-actions mt" }, ...checks),
          h("h3", { class: "mt" }, "Godziny pracy (after-hours)"),
          h("p", { class: "note" }, "ISO Pn–Nd · strefa Europe/Warsaw. Raport after_hours_apps używa tych godzin."),
          h("div", { class: "row-actions" }, ...dayChecks),
          h("div", { class: "form-row mt" },
            field("act-bh-start", "Od (HH:MM)", bhStart),
            field("act-bh-end", "Do (HH:MM)", bhEnd)),
          h("div", { class: "row-actions mt" }, save),
          h("p", { class: "note" },
            "To są główne ustawienia Users/SmartTime (WWW włączone domyślnie). Digest e-mail po 07:00 PL gdy włączony. HelpDesk: → menu HelpDesk."))));
    });
  }

  function accountKey(s) {
    return String(s || "").trim().toLowerCase().replace(/^.*\\/, "");
  }
  function lookGarbledAccount(s) {
    const t = String(s || "");
    let cjk = 0;
    for (let i = 0; i < t.length; i++) {
      const c = t.charCodeAt(i);
      if (c >= 0x3400 && c <= 0x9fff) cjk++;
    }
    return cjk > 0 && cjk >= t.length / 2;
  }
  function fmtAccountLabel(s) {
    if (!s) return "(nieznane)";
    if (lookGarbledAccount(s)) {
      // Best-effort repair: UTF-8 bytes misread as UTF-16LE (StraZ → 瑓慲z).
      try {
        const u16 = new Uint8Array(s.length * 2);
        for (let i = 0; i < s.length; i++) {
          const c = s.charCodeAt(i);
          u16[i * 2] = c & 0xff;
          u16[i * 2 + 1] = c >> 8;
        }
        let end = u16.length;
        while (end > 0 && u16[end - 1] === 0) end--;
        const recovered = new TextDecoder("utf-8").decode(u16.slice(0, end)).replace(/\0/g, "").trim();
        if (recovered && /^[A-Za-z0-9._\\@+-]+$/.test(recovered) && !lookGarbledAccount(recovered)) return recovered;
      } catch (_) { /* ignore */ }
      return "(błąd kodowania — agent ≥ 0.10.11)";
    }
    return s;
  }
  function viewHostUsersAccounts(tabs) {
    return loadInto(async () => {
      const r = await api("GET", "/host-users");
      let act = { by_user: [] };
      try { act = await api("GET", "/activity/summary"); } catch (_) { /* ignore */ }
      const tidKey = state.contextTenant || (state.me && state.me.tenant_id) || "";
      const actBySam = {};
      (act.by_user || []).forEach((u) => {
        if (lookGarbledAccount(u.account)) return;
        const sam = accountKey(u.account);
        if (!sam) return;
        const k = tidKey + "|" + sam;
        const prev = actBySam[k];
        if (!prev || (u.active_seconds || 0) > (prev.active_seconds || 0)) actBySam[k] = u;
      });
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
      let selectedHost = (primaries.find((u) => u.online) || primaries[0] || {}).agent_id || "";
      const mainBox = h("div");
      const sideBox = h("div", { class: "users-side" });
      const hostName = (agentId) =>
        ((others.find((x) => x.agent_id === agentId) || primaries.find((x) => x.agent_id === agentId) || {}).hostname) || "hoście";
      const actCells = (u) => {
        const sam = accountKey(u.account) || accountKey(u.name);
        const a = actBySam[tidKey + "|" + sam] || {};
        return [
          h("td", {}, a.active_seconds != null ? fmtSec(a.active_seconds) : "—"),
          h("td", {}, a.app_active_ms != null ? fmtSec(Math.round((a.app_active_ms || 0) / 1000)) : "—"),
          h("td", {}, a.print_jobs != null ? String(a.print_jobs) + " / " + (a.print_pages || 0) + " str." : "—"),
        ];
      };
      const draw = () => {
        const term = q.value.toLowerCase(), f = filter.value;
        const list = primaries.filter((u) => {
          if (term && !(u.account + " " + u.hostname + " " + u.client + " " + (u.domain || "")).toLowerCase().includes(term)) return false;
          if (f === "admin" && !u.is_admin) return false;
          if (f === "logged" && !u.logged_on) return false;
          if (f === "local" && u.kind !== "local") return false;
          return true;
        });
        if (selectedHost && !list.some((u) => u.agent_id === selectedHost)) {
          selectedHost = (list[0] && list[0].agent_id) || selectedHost;
        }
        mainBox.replaceChildren(table(
          ["Konto", "Host", "Klient", "Aktywny 24h", "Aplikacje", "Wydruki", "Admin", "Zalogowany", "Status", "Hasło", ""],
          list.map((u) => h("tr", {
            class: selectedHost === u.agent_id ? "active-row" : "",
            style: "cursor:pointer",
            onclick: () => { selectedHost = u.agent_id; draw(); },
            ondblclick: () => { location.hash = userPropsHref(u.account); },
          },
            h("td", { class: "mono" }, h("a", {
              href: userPropsHref(u.account),
              onclick: (ev) => ev.stopPropagation(),
            }, fmtAccountLabel(u.account))),
            h("td", { class: "mono" }, h("a", { href: "#/computers/" + encodeURIComponent(u.agent_id) + "/users", onclick: (ev) => ev.stopPropagation() }, u.hostname),
              u.online ? " " : null, u.online ? h("span", { class: "badge ok" }, "online") : null),
            h("td", {}, u.client),
            ...actCells(u),
            h("td", {}, u.is_admin ? h("span", { class: "badge warn" }, "admin") : "—"),
            h("td", {}, u.logged_on ? h("span", { class: "badge ok" }, u.session_state || "tak") : "—"),
            h("td", {}, userStatusBadge(u)),
            h("td", {}, u.has_password ? h("span", { class: "badge ok" }, "w panelu") : h("span", { class: "muted" }, "—")),
            h("td", {}, h("span", { class: "row-actions", onclick: (ev) => ev.stopPropagation() },
              h("a", { class: "btn sm", href: userPropsHref(u.account) }, "Właściwości"),
              h("button", { class: "btn sm", type: "button", onclick: () => navigator.clipboard.writeText(u.account).catch(() => {}) }, "Kopiuj"),
              hostCredentialActions(u))))),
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
              ["Konto", "Host", "Klient", "Typ", "Aktywny 24h", "Aplikacje", "Wydruki", "Admin", "Zalogowany", "Status", "Hasło", ""],
              sideList.map((u) => h("tr", {},
                h("td", { class: "mono" }, u.account),
                h("td", { class: "mono" }, u.hostname),
                h("td", {}, u.client || "—"),
                h("td", {}, u.kind || "—"),
                ...actCells(u),
                h("td", {}, u.is_admin ? h("span", { class: "badge warn" }, "admin") : "—"),
                h("td", {}, u.logged_on ? h("span", { class: "badge ok" }, "tak") : "—"),
                h("td", {}, userStatusBadge(u)),
                h("td", {}, u.has_password ? h("span", { class: "badge ok" }, "w panelu") : "—"),
                h("td", {}, hostCredentialActions(u)))),
              sideList.length ? null : (f === "disabled" ? "Brak wyłączonych kont." : "Brak dodatkowych kont na tym hoście."))
            : h("p", { class: "muted" }, "Kliknij wiersz głównego konta, aby zobaczyć pozostałe konta Windows na tym komputerze."));
      };
      q.oninput = draw; filter.onchange = draw; draw();
      const csvKonta = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => {
        const rows = primaries.map((u) => {
          const a = actBySam[tidKey + "|" + (accountKey(u.account) || "")] || {};
          return [u.account, u.hostname, u.client, u.is_admin ? "admin" : "", u.logged_on ? "1" : "0",
            a.active_seconds || 0, a.app_active_ms || 0, a.print_jobs || 0, a.print_pages || 0];
        });
        downloadClientCSV("host_users.csv",
          ["Konto", "Host", "Klient", "Admin", "Zalogowany", "Aktywny_s", "App_ms", "Wydruki", "Strony"], rows);
      } }, "CSV") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Users · konta hosta",
          "Konta lokalne Windows + statystyki Activity per konto (24 h). Encoding nazw: agent ≥ 0.10.9.",
          ["Konta", "Activity", "Credentials", "Event Log"],
          [h("a", { class: "btn sm", href: "#/users/podsumowanie" }, "Podsumowanie"),
           h("a", { class: "btn sm", href: "#/users/obecnosc" }, "Obecność"),
           h("a", { class: "btn sm", href: "#/users/www" }, "Strony WWW"),
           h("a", { class: "btn sm", href: "#/zdarzenia" }, "Zdarzenia bezpieczeństwa"),
           h("a", { class: "btn sm", href: "#/computers" }, "Computers")]),
        tabs,
        pageHead("Users · konta",
          `${st.primaries || primaries.length} głównych · ${st.others || others.length} dodatkowych · ${st.hosts || 0} hostów` +
          (st.logged_on ? ` · ${st.logged_on} zalogowanych` : "") +
          (st.disabled ? ` · ${st.disabled} wyłączonych` : ""),
          csvKonta),
        h("p", { class: "note" }, "Kolumny Aktywny/Aplikacje/Wydruki = Activity z ostatnich 24 h dopasowane po SAM konta. Chińskie znaki w starych rekordach = błąd UTF-16 (naprawione w 0.10.9)."),
        h("div", { class: "toolbar filters" }, q, filter),
        h("div", { class: "users-split" },
          h("section", { class: "card" }, h("h2", {}, "Główne konta (per użytkownik)"), mainBox),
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

  // Soft-hide revoked stubs when a live agent already exists for the same client+hostname.
  // API also filters by machine_guid; this is a UI safety net for default lists.
  function isSupersededStub(a, all) {
    if (!a || a.status !== "revoked") return false;
    const host = String(a.hostname || "").toLowerCase();
    if (!host) return false;
    return (all || []).some((b) => b && b.id !== a.id && b.status !== "revoked" &&
      String(b.client || "") === String(a.client || "") &&
      String(b.hostname || "").toLowerCase() === host);
  }

  // ---------- Computers (inventory) ----------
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
        const all = r.agents || [];
        const list = all.filter((a) => {
          // Computers = only hosts that enrolled; unpaired revoked stay off this list (delete on Agenci).
          if (!paired(a)) return false;
          // Default / non-revoked filters: hide superseded stubs (live twin exists).
          if (f !== "revoked" && isSupersededStub(a, all)) return false;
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
            h("td", {}, (() => {
              if (a.status !== "revoked" && can("operator")) {
                return h("span", { class: "row-actions", onclick: (ev) => ev.stopPropagation() },
                  h("button", { class: "btn sm primary", type: "button", onclick: () => openRemoteDesktop(a.id, a.hostname, false) }, "Pulpit"),
                  h("button", { class: "btn sm", type: "button", onclick: () => openRemoteDesktop(a.id, a.hostname, true) }, "Podgląd"),
                  h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(a.id) }, "Szczegóły"));
              }
              if (a.status === "revoked" && can("admin")) {
                return h("span", { class: "row-actions", onclick: (ev) => ev.stopPropagation() },
                  h("button", { class: "btn sm danger", type: "button", title: "Usuń odwołany wpis", onclick: async () => {
                    const conf = await ask("Usuń odwołanego agenta", [
                      { text: `Usunięcie kasuje wpis ${a.hostname} z listy.` },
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
              return null;
            })()))),
          list.length ? null : "Brak komputerów spełniających kryteria."));
      };
      q.oninput = draw; st.onchange = draw; draw();
      const inventory = (r.agents || []).filter((a) => paired(a) && !isSupersededStub(a, r.agents || []));
      const live = inventory.filter((a) => a.status !== "revoked");
      const revokedN = inventory.filter((a) => a.status === "revoked").length;
      const on = live.filter((a) => a.online).length;
      const kb = live.reduce((n, a) => n + (a.missing_kb || 0), 0);
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Computers",
          `${live.length} komputerów · ${on} online` + (revokedN ? ` · ${revokedN} odwołanych` : "") + (kb ? ` · ${kb} brakujących KB` : "") +
          ". Szczegóły komputera: sprzęt, oprogramowanie, historia, usługi/SMART, DataGuard na hoście, remote desktop.",
          ["HW/SW", "Historia", "SMART", "WU", "Remote", "BitLocker"],
          [h("a", { class: "btn sm", href: "#/agenci" }, "Agenci / OTA"),
           h("a", { class: "btn sm", href: "#/licencje" }, "Licencje"),
           h("a", { class: "btn sm", href: "#/aktualizacje" }, "Aktualizacje WU")]),
        h("p", { class: "note" }, "Inwentaryzacja komputerów: odwołane hosty zostają na liście (zastąpione po OTA/re-enroll są ukryte). Wpis bez rejestracji usuwasz w Agenci."),
        h("div", { class: "toolbar filters" }, q, st),
        h("section", { class: "card" }, box)));
    });
  }

  // ---------- Agenci ----------
  function viewAgents() {
    return loadInto(async () => {
      // Parallel: /agents must not wait on /agent-packages (was sequential after list).
      // Default API soft-hides superseded revoked stubs; "Odwołane" can reload with include_superseded=1.
      const [r, dlCard] = await Promise.all([
        api("GET", "/agents"),
        can("admin") ? agentDownloadCard() : Promise.resolve(null),
      ]);
      let agents = r.agents || [];
      let agentsAll = agents;
      const q = inp({ placeholder: "Szukaj hosta / klienta / IP / oddział / wersja…", type: "search" });
      const st = sel([
        ["", "Wszystkie statusy"],
        ["online", "Online"],
        ["offline", "Offline"],
        ["pending", "Oczekujące"],
        ["revoked", "Odwołane"],
        ["outdated", "Do aktualizacji"],
        ["updating", "W trakcie aktualizacji"],
        ["ota_failed", "Błąd OTA"],
        ["patches", "Z brakującymi KB"],
      ], "");
      const box = h("div");
      let revokedLoaded = false;
      const draw = () => {
        const term = q.value.toLowerCase(), f = st.value;
        const source = f === "revoked" ? agentsAll : agents;
        const list = source.filter((a) => {
          if (f !== "revoked" && isSupersededStub(a, source)) return false;
          const hay = [a.hostname, a.client, a.branch, a.last_ip, a.agent_version, a.os].filter(Boolean).join(" ").toLowerCase();
          if (term && !hay.includes(term)) return false;
          if (!f) return true;
          if (f === "online") return a.online;
          if (f === "offline") return a.status === "active" && !a.online;
          if (f === "outdated") return a.update_status === "outdated" || (!a.update_status && a.outdated);
          if (f === "updating") return a.update_status === "updating";
          if (f === "ota_failed") return a.update_status === "failed";
          if (f === "patches") return (a.missing_kb || 0) > 0;
          return a.status === f;
        });
        box.replaceChildren(table(["Klient", "Oddział", "Host", "System", "Agent", "Aktualizacja", "Heartbeat", "IP", "Brak. KB", "Status", ""], list.map((a) => h("tr", {
          style: "cursor:pointer",
          onclick: () => { location.hash = "#/agenci/" + encodeURIComponent(a.id); },
        },
          h("td", {}, a.client), h("td", {}, a.branch || "—"), h("td", { class: "mono" },
            h("a", { href: "#/agenci/" + encodeURIComponent(a.id), title: "Szczegóły", onclick: (ev) => ev.stopPropagation() }, a.hostname),
            agentRoleBadge(a)), h("td", {}, a.os || "—"),
          h("td", { class: "mono" }, a.agent_version || "—"),
          h("td", {}, updateStatusBadge(a)),
          h("td", {}, ago(a.last_heartbeat)), h("td", { class: "mono" }, a.last_ip || "—"), h("td", {}, String(a.missing_kb ?? 0)), h("td", {}, statusBadge(a.status, a.online)),
          h("td", { onclick: (ev) => ev.stopPropagation() }, (() => {
            const actions = [];
            const isScan = isScanServerAgent(a);
            if (a.status !== "revoked" && can("operator")) {
              if (!isScan) {
                actions.push(
                  h("button", { class: "btn sm primary", title: "Pulpit zdalny (sterowanie)", onclick: () => openRemoteDesktop(a.id, a.hostname, false) }, "Pulpit"),
                  h("button", { class: "btn sm", title: "Tylko podgląd", onclick: () => openRemoteDesktop(a.id, a.hostname, true) }, "Podgląd"));
              }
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
                if (a.outdated && a.update_status !== "updating") {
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
            // Revoked agents (including previously enrolled) can be purged from the list.
            if (a.status === "revoked" && can("admin")) {
              actions.push(h("button", { class: "btn sm danger", title: "Usuń odwołany wpis z panelu", onclick: async () => {
                const conf = await ask("Usuń odwołanego agenta", [
                  { text: `Usunięcie kasuje wpis ${a.hostname} (${a.client}) z listy. Aktywny agent o tej nazwie (jeśli jest) pozostaje bez zmian.` },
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
          "Brak agentów spełniających kryteria.", true));
      };
      q.addEventListener("input", draw);
      st.addEventListener("change", async () => {
        if (st.value === "revoked" && !revokedLoaded) {
          try {
            const full = await api("GET", "/agents?include_superseded=1");
            agentsAll = full.agents || agents;
            revokedLoaded = true;
          } catch (_) { /* keep soft-hidden list */ }
        }
        draw();
      });
      draw();
      const visibleAgents = agents.filter((a) => !isSupersededStub(a, agents));
      const counts = { all: visibleAgents.length, on: visibleAgents.filter((a) => a.online).length, out: visibleAgents.filter((a) => a.outdated).length };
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
      const tidBanner = effectiveTenantId();
      const clientBannerName = (() => {
        if (!tidBanner) return "";
        const c = (state._clientsCache || []).find((x) => x.id === tidBanner);
        return (c && c.name) || tidBanner.slice(0, 8);
      })();
      const bannerDl = can("admin") ? (
        tidBanner
          ? [
              h("a", {
                class: "btn sm primary",
                href: "/api/v1/clients/" + encodeURIComponent(tidBanner) + "/agent-installer.msi",
                download: true,
                title: "Spersonalizowany MSI z server_url + LICENSE_KEY",
              }, "Instalator " + (clientBannerName || "klienta") + " · MSI"),
              h("a", {
                class: "btn sm",
                href: "/api/v1/clients/" + encodeURIComponent(tidBanner) + "/agent-installer.zip",
                download: true,
                title: "Spersonalizowany ZIP z server_url + LICENSE_KEY",
              }, "Instalator " + (clientBannerName || "klienta") + " · ZIP"),
            ]
          : [
              h("a", {
                class: "btn sm",
                href: "#/agenci",
                title: "Tabela instalatorów wszystkich klientów jest poniżej",
                onclick: (ev) => {
                  ev.preventDefault();
                  const el = document.querySelector("#agenci-installers, .install-steps");
                  if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
                },
              }, "Instalatory (wszyscy klienci)"),
            ]
      ) : [];
      const parts = [moduleBanner("Platforma · Agenci",
          `${counts.all} hostów · ${counts.on} online · ${counts.out} do aktualizacji` + (r.latest_package ? ` · paczka ${r.latest_package}` : "") +
          (clientBannerName ? ` · Atlas: ${clientBannerName}` : " · instalatory: wszyscy klienci") +
          ". Widok agentów: enroll, status, OTA, revoke.",
          ["Licencja klienta", "Heartbeat", "OTA", "Revoke"],
          [h("a", { class: "btn sm", href: "#/computers" }, "Computers"),
           h("a", { class: "btn sm", href: "#/o-programie" }, "O programie"),
           h("a", { class: "btn sm", href: "#/aktualizacje/ota" }, "OTA / Aktualizacje"),
           ...(can("admin") ? [updateOutdated, ...bannerDl] : [])]),
        pageHead("Lista agentów", "Instalatory MSI/ZIP per klient poniżej · filtr statusu · OTA")];
      if (dlCard) parts.push(dlCard);
      parts.push(h("section", { class: "card" }, h("div", { class: "filters" }, q, st), box));
      if (can("admin")) {
        parts.push(productLicenseCard());
        parts.push(tokenCard(r));
      }
      if (!isClient()) {
        parts.push(h("p", { class: "note" }, r.enrollment_enabled
          ? "Rejestracja: LICENSE_KEY klienta (AR-…) wiąże host z tenantem i zjada seat z puli. Legacy ENROLL_TOKEN nadal działa. Agent: mTLS :9443."
          : "Rejestracja agentów jest wyłączona — serwer nie ma skonfigurowanego CA agentów (ARNET_AGENT_CA_*)."));
      } else {
        parts.push(h("p", { class: "note" }, "Agenci Twojej organizacji — skan WU, OTA i skrypty dostępne jak dla operatora. Globalną licencję MSP / CA ustawia administrator platformy."));
      }
      shell(h("div", { class: "stack" }, parts));
    });
  }
  async function agentDownloadCard() {
    ensureClientsCache();
    const tid = effectiveTenantId();
    const clientMeta = tid ? ((state._clientsCache || []).find((x) => x.id === tid) || {}) : {};
    const clientName = clientMeta.name || "";
    let pkg = { items: [], ca_available: false, server_pin: "", note: "" };
    try { pkg = await api("GET", "/agent-packages"); } catch (_) { /* brak paczki / endpointu */ }
    const items = pkg.items || [];
    const latestZip = items.find((p) => p.kind === "zip") || items.find((p) => /\.zip$/i.test(p.name || ""));
    const latestMsi = items.find((p) => p.kind === "msi") || items.find((p) => /^ArNetAgent-.*\.msi$/i.test(p.name || ""));
    const latestScanMsi = items.find((p) => p.kind === "scan_msi") || items.find((p) => /^ArNetScanServer-.*\.msi$/i.test(p.name || ""));
    const pin = pkg.server_pin || (latestZip && latestZip.server_pin) || (latestMsi && latestMsi.server_pin) || "";
    const sizeOf = (p) => p ? (p.size / 1e6).toFixed(1) + " MB" : "—";
    const host = location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname;
    const srv = `https://${host}:9443`;
    const msiName = (latestMsi && latestMsi.name) || "ArNetAgent-latest-x64.msi";
    const zipName = (latestZip && latestZip.name) || "ArNetAgent-latest-win-x64.zip";
    const zipDir = zipName.replace(/\.zip$/i, "");
    const pinArg = pin ? ` SERVER_PIN=${pin}` : "";
    const pinPs = pin ? ` -ServerPin ${pin}` : "";

    let licenses = [];
    try {
      const r = await api("GET", "/product-licenses");
      licenses = r.items || [];
    } catch (_) {
      licenses = (state._clientsCache || []).map((c) => ({
        tenant_id: c.id, tenant_name: c.name, tenant_slug: c.slug,
        key_revealable: false, agents_used: 0, agent_seats: 0,
      }));
    }
    if (!licenses.length && (state._clientsCache || []).length) {
      licenses = state._clientsCache.map((c) => ({
        tenant_id: c.id, tenant_name: c.name, tenant_slug: c.slug,
        key_revealable: false, agents_used: 0, agent_seats: 0,
      }));
    }

    let focusBundle = null;
    if (tid) {
      try { focusBundle = await api("GET", "/clients/" + encodeURIComponent(tid) + "/agent-installer"); } catch (_) { focusBundle = null; }
    }
    const labelClient = clientName || (focusBundle && focusBundle.license && focusBundle.license.tenant_name) || "";

    if (!latestZip && !latestMsi && !latestScanMsi && !licenses.length) {
      return h("section", { class: "card" },
        h("h2", {}, "Instalatory agentów"),
        h("div", { class: "empty" }, "Brak paczki na serwerze (/opt/arnet/downloads). Wgraj ZIP (build-linux.sh) i/lub MSI."));
    }

    const openClientInstallHelp = async (l) => {
      try {
        const b = await api("GET", "/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer");
        const msiHref = b.download_msi || ("/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.msi");
        const zipHref = b.download_zip || ("/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.zip");
        const scanHref = b.download_scan_msi || ("/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/scan-server-installer.msi");
        const name = l.tenant_name || b.tenant_slug || "klient";
        info("Instalacja agenta · " + name,
          h("p", {}, "Spersonalizowany instalator dla ", h("b", {}, name),
            " (slug ", h("code", { class: "mono" }, b.tenant_slug || l.tenant_slug || "—"),
            "). Zawiera ", h("code", {}, "server_url"), " + ", h("code", {}, "LICENSE_KEY"), "."),
          h("p", { class: "muted" }, b.note || ""),
          !b.personalized
            ? h("p", { class: "err" }, "Brak zapisanej kopii klucza — w Licencjach → Edytuj wybierz „Wygeneruj nowy klucz”, potem pobierz ponownie.")
            : h("p", { class: "muted" }, "Pobrany plik jest gotowy do instalacji bez ręcznego wpisywania klucza."),
          h("h3", {}, "1. Pobierz instalator"),
          h("p", { class: "row-actions" },
            h("a", { class: "btn sm primary", href: msiHref, download: true }, "MSI · " + name),
            " ",
            h("a", { class: "btn sm", href: zipHref, download: true }, "ZIP · " + name),
            latestScanMsi || b.scan_server_available
              ? [" ", h("a", { class: "btn sm", href: scanHref, download: true }, "Scan Server · " + name)]
              : null),
          h("h3", {}, "2. MSI (zalecane, jako Administrator)"),
          h("div", { class: "secret mono" }, b.msi_command ||
`msiexec /i "ArNetAgent-…-${b.tenant_slug || "klient"}-x64.msi" /qn`),
          (latestScanMsi || b.scan_server_available) ? h("h3", {}, "2b. Scan Server (Windows Server w LAN klienta)") : null,
          (latestScanMsi || b.scan_server_available) ? h("div", { class: "secret mono" }, b.scan_msi_command ||
`msiexec /i "ArNetScanServer-…-${b.tenant_slug || "klient"}-x64.msi" /qn`) : null,
          (latestScanMsi || b.scan_server_available) ? h("p", { class: "muted" },
            "Tylko spersonalizowany MSI klienta (server_url + LICENSE_KEY). Po instalacji host pojawia się na liście Agenci z etykietą „Skaner”. Usługa ",
            h("code", {}, "ArNetScanServer"), " · katalog ", h("code", {}, "C:\\Program Files\\ArNet\\ScanServer"),
            " · rola discovery/SNMP (bez Activity/WWW).") : null,
          h("h3", {}, "3. ZIP / PowerShell"),
          h("p", { class: "muted" }, "Rozpakuj ZIP i uruchom Install-Client.cmd (czyta install-config.json)."),
          h("div", { class: "secret mono" }, b.powershell ||
`powershell -ExecutionPolicy Bypass -File .\\Install-Client.cmd`),
          h("h3", {}, "4. Weryfikacja"),
          h("div", { class: "secret mono" },
`Get-Service ArNetAgent
& 'C:\\Program Files\\ArNet\\Agent\\ArNetAgent.exe' --version
# Panel → Agenci (heartbeat ~60 s)`));
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    };

    const clientRows = licenses.map((l) => {
      const name = l.tenant_name || l.organization || "—";
      const slug = l.tenant_slug || "—";
      const ready = !!l.key_revealable;
      const msiHref = "/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.msi";
      const zipHref = "/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.zip";
      const scanHref = "/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/scan-server-installer.msi";
      const active = tid && l.tenant_id === tid;
      return h("tr", { class: active ? "row-active" : "" },
        h("td", {}, h("b", {}, name), active ? h("span", { class: "badge ok", style: "margin-left:.5rem" }, "Atlas") : null),
        h("td", { class: "mono" }, slug),
        h("td", {}, String(l.agents_used || 0) + " / " + (l.agent_seats ? String(l.agent_seats) : "∞")),
        h("td", {}, ready
          ? h("span", { class: "badge ok" }, "gotowy")
          : h("span", { class: "badge warn" }, "brak klucza")),
        h("td", {}, h("span", { class: "row-actions" },
          ready && latestMsi
            ? h("a", { class: "btn sm primary", href: msiHref, download: true, title: "Spersonalizowany MSI · " + name }, "MSI")
            : h("button", { class: "btn sm", type: "button", disabled: true, title: ready ? "Brak bazowego MSI na serwerze" : "Najpierw rotate klucza w Licencjach" }, "MSI"),
          ready
            ? h("a", { class: "btn sm", href: zipHref, download: true, title: "Spersonalizowany ZIP · " + name }, "ZIP")
            : h("button", { class: "btn sm", type: "button", disabled: true }, "ZIP"),
          ready && latestScanMsi
            ? h("a", { class: "btn sm", href: scanHref, download: true, title: "Scan Server MSI (Windows Server w LAN) · " + name }, "Scan")
            : null,
          h("button", { class: "btn sm", type: "button", onclick: () => openClientInstallHelp(l) }, "Instrukcja"))));
    });

    const allClientsTable = licenses.length
      ? h("div", { class: "stack" },
          h("h3", {}, "Instalatory per klient"),
          h("p", { class: "muted" }, "W widoku głównym widać wszystkich klientów. Każdy MSI/ZIP ma wbudowany ",
            h("code", {}, "server_url"), " i ", h("code", {}, "LICENSE_KEY"), " tenanta — bez ręcznego dopisywania parametrów. ",
            "Przycisk ", h("b", {}, "Scan"), " = serwer skanowania w LAN klienta (Windows Server)."),
          table(["Klient", "Slug", "Agenty", "Paczka", "Pobierz"], clientRows))
      : h("p", { class: "note" }, "Brak klientów / licencji produktu.");

    const focusButtons = tid
      ? h("div", { class: "row-actions" },
          h("a", {
            class: "btn primary",
            href: (focusBundle && focusBundle.download_msi) || ("/api/v1/clients/" + encodeURIComponent(tid) + "/agent-installer.msi"),
            download: true,
          }, "Instalator " + (labelClient || "klienta") + " · MSI"),
          h("a", {
            class: "btn",
            href: (focusBundle && focusBundle.download_zip) || ("/api/v1/clients/" + encodeURIComponent(tid) + "/agent-installer.zip"),
            download: true,
          }, "Instalator " + (labelClient || "klienta") + " · ZIP"),
          latestScanMsi || (focusBundle && focusBundle.scan_server_available)
            ? h("a", {
                class: "btn",
                href: (focusBundle && focusBundle.download_scan_msi) || ("/api/v1/clients/" + encodeURIComponent(tid) + "/scan-server-installer.msi"),
                download: true,
                title: "Scan Server — discovery/SNMP na Windows Server w LAN klienta",
              }, "Scan Server · MSI")
            : null,
          pkg.ca_available ? h("a", { class: "btn", href: "/api/v1/agent-packages/caddy-local-root.crt" }, "Pobierz tylko CA") : null)
      : null;

    const baseButtons = (latestMsi || latestZip || latestScanMsi)
      ? h("details", { class: "mt" },
          h("summary", {}, "Pakiet bazowy (bez klucza) — tylko admin / OTA"),
          h("p", { class: "muted" }, "Surowy MSI/ZIP z ", h("code", {}, "/api/v1/agent-packages"),
            " — bez LICENSE_KEY klienta. Do OTA i ręcznej instalacji z tokenem enroll."),
          latestMsi
            ? h("p", {}, "MSI ", h("b", { class: "mono" }, latestMsi.name), " · ", sizeOf(latestMsi))
            : h("p", { class: "muted" }, "MSI niedostępne na serwerze — budowa: ", h("code", {}, "build-linux.sh"), "."),
          latestScanMsi
            ? h("p", {}, "Scan Server MSI ", h("b", { class: "mono" }, latestScanMsi.name), " · ", sizeOf(latestScanMsi))
            : h("p", { class: "muted" }, "Scan Server MSI niedostępne — zbuduj ArNetScanServer-…-x64.msi."),
          latestZip
            ? h("p", {}, "ZIP ", h("b", { class: "mono" }, latestZip.name), " · ", sizeOf(latestZip))
            : null,
          h("div", { class: "row-actions" },
            latestMsi ? h("a", { class: "btn sm", href: "/api/v1/agent-packages/latest.msi", download: true }, "Pakiet bazowy · MSI") : null,
            latestScanMsi ? h("a", { class: "btn sm", href: "/api/v1/agent-packages/latest.scan.msi", download: true }, "Pakiet bazowy · Scan Server") : null,
            latestZip ? h("a", { class: "btn sm", href: "/api/v1/agent-packages/latest", download: true }, "Pakiet bazowy · ZIP") : null))
      : null;

    const steps = [
      h("h3", {}, "Instrukcja instalacji (wszyscy klienci)"),
      h("ol", { class: "install-steps" },
        h("li", {}, "W tabeli powyżej wybierz wiersz klienta (np. UG, GOPS, ZEAS) i pobierz ", h("b", {}, "MSI"), " (zalecane) lub ", h("b", {}, "ZIP"), "."),
        h("li", {}, "Na komputerze Windows uruchom instalator ", h("b", {}, "jako Administrator"),
          ". Spersonalizowana paczka ma już ", h("code", {}, "server_url"), " (panel :9443) i ", h("code", {}, "LICENSE_KEY"), "."),
        h("li", {}, "MSI cichy: ", h("code", { class: "mono" }, "msiexec /i ArNetAgent-<wersja>-<slug>-x64.msi /qn")),
        h("li", {}, "Scan Server (opcjonalnie, Windows Server w LAN): ", h("code", { class: "mono" }, "msiexec /i ArNetScanServer-<wersja>-<slug>-x64.msi /qn"),
          " → usługa ", h("code", {}, "ArNetScanServer"), ", katalog ", h("code", {}, "C:\\Program Files\\ArNet\\ScanServer"), "."),
        h("li", {}, "ZIP: rozpakuj → ", h("code", { class: "mono" }, "Install-Client.cmd"),
          " (albo ", h("code", { class: "mono" }, "Install-ArNetAgent.ps1"), " — czyta ", h("code", {}, "install-config.json"), ")."),
        h("li", {}, "Po ~60 s host pojawia się w panelu → Agenci. Katalog: ", h("code", {}, "C:\\Program Files\\ArNet\\Agent"), "."),
        h("li", {}, "Wymagania: TCP 9443 do panelu, IP hosta w allowliście agentów, wolny seat w licencji klienta.")),
    ];
    if (tid && focusBundle) {
      steps.push(
        h("h3", {}, "Komendy dla kontekstu Atlas — " + (labelClient || "klient")),
        h("div", { class: "secret mono" }, focusBundle.msi_command || ""),
        focusBundle.scan_msi_command ? h("div", { class: "secret mono" }, focusBundle.scan_msi_command) : null,
        h("div", { class: "secret mono" }, focusBundle.powershell || ""));
    } else if (!licenses.length && (latestMsi || latestZip)) {
      steps.push(
        h("h3", {}, "Pakiet bazowy — przykłady (wymaga LICENSE_KEY / tokena)"),
        latestMsi ? h("div", { class: "secret mono" },
`msiexec /i "${msiName}" /qn SERVER_URL=${srv} ENROLL_TOKEN=arnet-enr-XXXX${pinArg}`) : null,
        latestZip ? h("div", { class: "secret mono" },
`cd $env:USERPROFILE\\Downloads\\${zipDir}
powershell -ExecutionPolicy Bypass -File .\\Install-ArNetAgent.ps1 \`
  -ServerUrl ${srv} -EnrollToken arnet-enr-XXXX -ServerCaFile .\\caddy-local-root.crt -SourceExe .\\ArNetAgent.exe${pinPs}`) : null);
    }
    steps.push(
      h("h3", {}, "Diagnostyka"),
      h("div", { class: "secret mono" },
`& 'C:\\Program Files\\ArNet\\Agent\\ArNetAgent.exe' --version
& 'C:\\Program Files\\ArNet\\Agent\\ArNetAgent.exe' --check-config
Get-Service ArNetAgent
# Logi: Podglad zdarzen → Dzienniki aplikacji Windows → zrodlo ArNetAgent`),
      pin ? h("p", { class: "muted mono" }, "ServerPin: " + pin) : null,
      h("p", { class: "note" }, "Preferuj instalator z tabeli klientów, nie pakiet bazowy."));

    return h("section", { class: "card", id: "agenci-installers" },
      h("h2", {}, "Instalatory agentów Windows"),
      h("div", { class: "stack" },
        h("p", {}, "Spersonalizowane instalatory dla każdego klienta (etykieta = nazwa tenanta). ",
          "W widoku głównym lista obejmuje ", h("b", {}, "wszystkich"), " klientów; kontekst Atlas tylko podświetla wiersz",
          labelClient ? (" (" + labelClient + ")") : "", "."),
        focusButtons,
        allClientsTable,
        baseButtons,
        ...steps));
  }
  async function openRemoteDesktop(agentId, hostname, viewOnly) {
    const fields = [
      { text: "Otworzy się nowa zakładka z pulpitem dopasowanym do okna przeglądarki" + (viewOnly ? " (bez sterowania)." : " — mysz i klawiatura.") },
      { name: "require_consent", label: "Wymagaj zgody użytkownika przed połączeniem", options: [["no", "Nie — połącz od razu"], ["yes", "Tak — wyślij powiadomienie do użytkownika (agent ≥ 0.10.16)"]], value: "no" },
    ];
    if (!viewOnly) {
      fields.push({ name: "block_input", label: "Zablokuj mysz/klawiaturę użytkownika (BlockInput)", options: [["no", "Nie"], ["yes", "Tak — użytkownik nie steruje podczas sesji"]], value: "no" });
    }
    fields.push({ name: "monitor_index", label: "Monitor (0 = cały pulpit wirtualny)", placeholder: "0", value: "0" });
    fields.push({ name: "multi_admin", label: "Multi-admin (nie kończ poprzedniej sesji)", options: [["no", "Nie"], ["yes", "Tak"]], value: "no" });
    const a = await ask(viewOnly ? "Podgląd pulpitu — " + hostname : "Pulpit zdalny — " + hostname, fields, "Połącz");
    if (!a) return;
    const requireConsent = a.require_consent === "yes";
    const blockInput = !viewOnly && a.block_input === "yes";
    const monitorIndex = parseInt(a.monitor_index, 10) || 0;
    const multiAdmin = a.multi_admin === "yes";
    let sessionId;
    let startRes;
    try {
      startRes = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/remote/start", {
        totp_code: a.totp_code, view_only: !!viewOnly, require_consent: requireConsent, block_input: blockInput,
        monitor_index: monitorIndex, multi_admin: multiAdmin,
      });
      sessionId = startRes.session_id;
    } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); return; }

    const relayQ = startRes && (startRes.via_relay || startRes.use_relay) ? "&via_relay=1" : "";
    const blockQ = blockInput || (startRes && startRes.block_input) ? "&block_input=1" : "";
    const url = "/remote.html?id=" + encodeURIComponent(sessionId)
      + "&host=" + encodeURIComponent(hostname)
      + "&view_only=" + (viewOnly ? "1" : "0") + relayQ + blockQ;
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
        info("Skan zlecony", h("p", {}, res.note || "OK"), h("p", { class: "muted" }, "Komenda: " + (res.command_id || "—") + " · wynik pojawi się po ~15–60 s (odśwież zakładkę)."));
      }).then((ok) => ok && setTimeout(render, 12000)) }, "Skanuj") : null;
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
      const tabs = ["podstawowe", "logowania", "sprzet", "oprogramowanie", "uslugi", "procesy", "rejestr", "exereg", "winget", "autostart", "filescan", "bezpieczenstwo", "logi", "historia", "patches", "users", "admini", "certyfikaty", "skrypty", "komendy"];
      let tab = tabName || "podstawowe";
      if (!tabs.includes(tab)) tab = "podstawowe";
      const setTab = (t) => { location.hash = "#/" + base + "/" + encodeURIComponent(id) + "/" + t; };
      const pollAgentCmd = async (cmdId, tries) => {
        tries = tries || 40;
        for (let i = 0; i < tries; i++) {
          if (i > 0) await new Promise((res) => setTimeout(res, 400));
          try {
            const cmds = await api("GET", "/agents/" + encodeURIComponent(id) + "/commands");
            const list = cmds.commands || cmds || [];
            const hit = Array.isArray(list) ? list.find((c) => c.id === cmdId) : null;
            if (hit && (hit.status === "succeeded" || hit.status === "failed")) {
              let det = hit.details || (hit.result && (hit.result.details || hit.result)) || {};
              if (typeof det === "string") { try { det = JSON.parse(det); } catch (_) { det = {}; } }
              return { cmd: hit, details: det };
            }
          } catch (_) { /* keep polling */ }
        }
        return null;
      };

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
          updateStatusBadge(d),
          d.status !== "revoked" && can("operator") ? h("span", { class: "row-actions" },
            h("button", { class: "btn primary", onclick: () => openRemoteDesktop(d.id, d.hostname, false) }, "Pulpit"),
            h("button", { class: "btn", onclick: () => openRemoteDesktop(d.id, d.hostname, true) }, "Podgląd"),
            h("button", { class: "btn sm", type: "button", onclick: async () => {
              const a = await ask("Wiadomość tray (IM) — " + d.hostname, [
                { text: "Dwukierunkowy IM do tray agenta (≥ 0.12.6). Odpowiedzi użytkownika trafiają do historii IM hosta." },
                { name: "body", label: "Treść", rows: 4, placeholder: "Dzień dobry, łączymy się w sprawie…" },
                totpField,
              ], "Wyślij");
              if (!a || !(a.body || "").trim()) return;
              try {
                const r = await api("POST", "/agents/" + encodeURIComponent(d.id) + "/im", {
                  body: a.body, totp_code: a.totp_code || "",
                });
                info("IM", h("p", {}, "Wysłano · message_id=" + (r.message_id || "") + " · cmd=" + (r.command_id || "")));
                viewAgentPage(id, "podstawowe", base);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "IM tray"),
            h("a", { class: "btn sm", href: "#/users/czas?agent_id=" + encodeURIComponent(d.id) }, "Activity"),
            h("a", { class: "btn sm", href: "#/" + base + "/" + encodeURIComponent(d.id) + "/skrypty" }, "Skrypty"),
            h("button", { class: "btn sm", type: "button", onclick: async () => {
              const a = await ask("Restart hosta — " + d.hostname, [
                { text: "Restart komputera. Opóźnienie 30 s (anuluj lokalnie: shutdown /a)." },
                totpField,
              ], "Restart");
              if (!a) return;
              try {
                const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/reboot", { totp_code: a.totp_code || "", timeout_sec: 30 });
                info("Restart zlecony", h("p", {}, "command_id=" + (res.command_id || "")));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Restart"),
            h("button", { class: "btn sm danger", type: "button", onclick: async () => {
              const a = await ask("Wyłącz hosta — " + d.hostname, [
                { text: "Shutdown Windows. Opóźnienie 60 s." },
                totpField,
              ], "Wyłącz");
              if (!a) return;
              try {
                const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/shutdown", { totp_code: a.totp_code || "", timeout_sec: 60 });
                info("Shutdown zlecony", h("p", {}, "command_id=" + (res.command_id || "")));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Wyłącz"),
            h("button", { class: "btn sm", type: "button", onclick: async () => {
              const macGuess = (inv.primary_mac || inv.mac || (inv.nics && inv.nics[0] && (inv.nics[0].mac || inv.nics[0].MacAddress)) || "");
              const a = await ask("Wake-on-LAN — " + d.hostname, [
                { text: "Magic packet z panelu (UDP/9). Host musi mieć WoL w BIOS/NIC." },
                { name: "mac", label: "MAC", placeholder: "AA:BB:CC:DD:EE:FF", value: macGuess },
                totpField,
              ], "Wyślij WoL");
              if (!a) return;
              try {
                const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/wake", { mac: a.mac || "", totp_code: a.totp_code || "" });
                info("WoL", h("p", {}, "Wysłano do " + (res.mac || a.mac)));
              } catch (e) { info("Błąd WoL", h("p", { class: "err" }, e.message)); }
            } }, "WoL"),
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
              const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
              info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
            }).then((ok) => ok && setTimeout(render, 2000)) }, "Odśwież inv.") : null,
            can("admin") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              let clients = { branches: [] };
              try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
              const opts = [["", "— bez oddziału"]].concat(
                (clients.branches || []).filter((b) => !d.tenant_id || b.tenant_id === d.tenant_id).map((b) => [b.id, b.name]));
              const ans = await ask("Przypisz oddział", [
                { text: d.hostname + " · " + (d.client || "") },
                { name: "branch_id", label: "Oddział", options: opts },
                totpField,
              ], "Zapisz");
              if (!ans) return;
              try {
                await api("POST", "/agents/" + encodeURIComponent(d.id) + "/branch", { branch_id: ans.branch_id || "", totp_code: ans.totp_code || "" });
                render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Oddział") : null,
            can("admin") && d.outdated && d.update_status !== "updating" ? h("button", { class: "btn sm primary", type: "button", onclick: () => withTotp("Aktualizuj agenta",
              `self_update → ${d.hostname} (${d.agent_version || "?"})`,
              async (code) => {
                const res = await api("POST", "/agents/" + encodeURIComponent(d.id) + "/update", { totp_code: code });
                info("Aktualizacja zlecona", h("p", {}, `${res.hostname}: ${res.from_version || "?"} → ${res.target_version}`));
              }).then((ok) => ok && setTimeout(render, 800)) }, "OTA") : null,
            can("admin") ? h("button", { class: "btn sm danger", type: "button", onclick: async () => {
              const conf = await ask("Odwołaj agenta — potwierdzenie", [
                { text: `Trwałe odwołanie ${d.hostname}. Certyfikat mTLS zostanie unieważniony.` },
                { name: "confirm", label: `Wpisz dokładnie: ${d.hostname}`, placeholder: d.hostname },
              ], "Odwołaj trwale");
              if (!conf) return;
              if ((conf.confirm || "").trim().toLowerCase() !== String(d.hostname || "").trim().toLowerCase()) {
                info("Anulowano", h("p", { class: "err" }, "Nazwa hosta nie zgadza się."));
                return;
              }
              try {
                await api("POST", "/agents/" + encodeURIComponent(d.id) + "/revoke", { totp_code: "", reason: "panel" });
                location.hash = listHref;
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Odwołaj") : null) : null,
          d.status === "revoked" && can("admin") ? h("button", { class: "btn danger", type: "button", onclick: async () => {
            const conf = await ask("Usuń odwołanego agenta", [
              { text: `Usunięcie kasuje wpis ${d.hostname} z listy. Aktywny agent o tej nazwie (jeśli jest) pozostaje bez zmian.` },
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
          } }, "Usuń") : null));

      const fmtPct = (v) => (v == null || v === "") ? "—" : (Number(v).toFixed(0) + "%");
      const fmtBps = (v) => {
        if (v == null || v === "") return "—";
        const n = Number(v);
        if (!Number.isFinite(n) || n < 0) return "—";
        if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB/s";
        if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB/s";
        if (n >= 1e3) return (n / 1e3).toFixed(0) + " KB/s";
        return n.toFixed(0) + " B/s";
      };
      const liveSub = d.live_metrics_at ? ("live · " + ago(d.live_metrics_at)) : "agent ≥ 0.12.1";
      const sparkWrap = h("div", { class: "metric-card", style: "grid-column: 1 / -1" },
        h("div", { class: "label" }, "Obciążenie 24 h (CPU / RAM / dysk)"),
        h("div", { class: "muted" }, "Ładowanie…"));
      api("GET", "/agents/" + encodeURIComponent(id) + "/live-metrics").then((res) => {
        const pts = res.points || [];
        if (!pts.length) {
          sparkWrap.replaceChildren(
            h("div", { class: "label" }, "Obciążenie 24 h"),
            h("div", { class: "muted" }, "Brak próbek — agent ≥ 0.10.7 + migracja 00025."));
          return;
        }
        const series = (key, stroke) => {
          const vals = pts.map((p) => Number(p[key] ?? 0));
          const w = 320, ht = 36, pad = 2;
          const step = vals.length > 1 ? (w - pad * 2) / (vals.length - 1) : 0;
          const poly = vals.map((v, i) => {
            const x = pad + i * step;
            const y = pad + (ht - pad * 2) * (1 - Math.max(0, Math.min(100, v)) / 100);
            return x.toFixed(1) + "," + y.toFixed(1);
          }).join(" ");
          return h("polyline", { points: poly, fill: "none", stroke, "stroke-width": "1.5" });
        };
        sparkWrap.replaceChildren(
          h("div", { class: "label" }, "Obciążenie 24 h · " + pts.length + " próbek"),
          h("svg", { viewBox: "0 0 320 36", width: "100%", height: "36", style: "display:block;max-width:480px" },
            series("cpu_pct", "#c45c26"),
            series("mem_pct", "#2a6f97"),
            series("disk_pct", "#52796f")),
          h("div", { class: "sub muted" }, "pomarańcz CPU · niebieski RAM · zieleń dysk"));
      }).catch(() => {
        sparkWrap.replaceChildren(h("div", { class: "label" }, "Obciążenie 24 h"), h("div", { class: "err" }, "Nie udało się wczytać."));
      });
      const metrics = h("div", { class: "device-metrics" },
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "CPU load"), h("div", { class: "value" }, fmtPct(d.live_cpu_pct)), h("div", { class: "sub" }, (inv.cpu_count ? inv.cpu_count + " rdzeni · " : "") + liveSub)),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "RAM load"), h("div", { class: "value" }, fmtPct(d.live_mem_pct)), h("div", { class: "sub" }, memMb != null ? ((memMb / 1024).toFixed(1) + " GB · " + liveSub) : liveSub)),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "Dysk load"), h("div", { class: "value" }, fmtPct(d.live_disk_pct)), h("div", { class: "sub" }, liveSub)),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "Sieć"), h("div", { class: "value" }, fmtBps(d.live_net_bps)), h("div", { class: "sub" }, liveSub)),
        h("div", { class: "metric-card" }, h("div", { class: "label" }, "Uptime"), h("div", { class: "value" }, up), h("div", { class: "sub" }, "od ostatniego restartu")),
        h("div", { class: "metric-card" + ((d.pending_kb_count || 0) > 0 ? " warn" : "") },
          h("div", { class: "label" }, "Brakujące KB"),
          h("div", { class: "value" }, String(d.pending_kb_count || 0)),
          h("div", { class: "sub" }, "Windows Update"),
          (d.pending_kb_count || 0) > 0
            ? h("button", { class: "btn sm", type: "button", style: "margin-top:8px", onclick: () => setTab("patches") }, "Zobacz")
            : null),
        sparkWrap);

      const invBanner = !d.inventory_at
        ? h("p", { class: "note" }, "Brak snapshotu inwentaryzacji — użyj „Odśwież inv.” (agent ≥ 0.6.5; pełne HW/SW/Users od 0.10.x). Zakładki Sprzęt/Oprogramowanie/Usługi będą puste do czasu pierwszego uploadu.")
        : h("p", { class: "muted" }, "Inwentaryzacja: " + fmtDate(d.inventory_at));

      const tabBar = h("div", { class: "tabs" }, tabs.map((t) => h("a", {
        href: "#/" + base + "/" + encodeURIComponent(id) + "/" + t,
        class: tab === t ? "active" : "",
        onclick: (ev) => { ev.preventDefault(); setTab(t); },
      }, ({
        podstawowe: "Podstawowe", logowania: "Logowania", sprzet: "Sprzęt", oprogramowanie: "Oprogramowanie", uslugi: "Usługi / SMART",
        procesy: "Procesy", rejestr: "Rejestr", exereg: "EXE / Run", winget: "WinGet", autostart: "Autostart", filescan: "Pliki",
        bezpieczenstwo: "Bezpieczeństwo", logi: "Logi Error", historia: "Historia zmian",
        patches: "Aktualizacje", users: "Users", admini: "Administratorzy", certyfikaty: "Certyfikaty",
        skrypty: "Skrypty", komendy: "Komendy",
      })[t])));

      let body;
      if (tab === "logowania") {
        const logged = Array.isArray(inv.logged_on) ? inv.logged_on : [];
        const refreshInv = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
          const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
          info("Inwentaryzacja", h("p", {}, res.note || "OK"));
        }).then((ok) => ok && setTimeout(render, 2000)) }, "Odśwież sesje") : null;
        const histBox = h("section", { class: "card" }, h("p", { class: "muted" }, "Ładowanie historii logowań…"));
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Użytkownicy zalogowani", refreshInv),
            h("p", { class: "note" }, "Snapshot z inventory (logged_on) — obecność na tym urządzeniu."),
            table(["Nazwa", "Konto", "Stan"], logged.map((s) => {
              const acct = s.account || ((s.domain || "") + "\\" + (s.name || "")) || "—";
              return h("tr", {},
                h("td", {}, s.name || acct),
                h("td", { class: "mono" }, h("a", { href: userPropsHref(acct) }, acct)),
                h("td", {}, s.state || s.session_state || "—"));
            }), "Brak aktywnych sesji — odśwież inventory.")),
          histBox);
        (async () => {
          try {
            const hostQ = encodeURIComponent(d.hostname || "");
            const ev = await api("GET", "/security-events?hours=720&host=" + hostQ).catch(() => ({ items: [] }));
            histBox.replaceChildren(
              h("h2", {}, "Historia aktywności / logowań"),
              h("p", { class: "note" }, "Event Log Security (4624 sukces · 4625 nieudane) · ostatnie 30 dni · " + (d.hostname || "")),
              table(["Czas", "Event", "Konto", "Źródło", "Wynik"], (ev.items || []).slice(0, 100).map((e) => h("tr", {},
                h("td", {}, fmtDate(e.time_created || e.created_at)),
                h("td", { class: "mono" }, String(e.event_id || "—")),
                h("td", { class: "mono" }, e.target_user || e.account || (e.message && String(e.message).slice(0, 40)) || "—"),
                h("td", { class: "mono" }, e.source_ip || e.ip || e.hostname || "—"),
                h("td", {}, e.event_id === 4625 ? h("span", { class: "badge hot" }, "fail") : h("span", { class: "badge ok" }, "ok")))),
                "Brak zdarzeń Security dla tego hosta — agent zbiera collect_events."),
              h("p", { class: "row-actions" },
                h("a", { class: "btn sm", href: "#/zdarzenia?host=" + hostQ }, "Pełne zdarzenia"),
                h("a", { class: "btn sm", href: "#/users/czas?agent_id=" + encodeURIComponent(id) }, "Activity")));
          } catch (e) {
            histBox.replaceChildren(h("p", { class: "err" }, e.message || String(e)));
          }
        })();
      } else if (tab === "sprzet") {
        const hw = inv.hardware || {};
        const cpu = hw.cpu || {};
        const mb = hw.motherboard || {};
        const refreshHw = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
          const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
          info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK · agent ≥ 0.6.5"));
        }).then((ok) => ok && setTimeout(render, 2000)) }, "Odśwież") : null;
        body = h("div", { class: "stack" },
          h("section", { class: "card" }, h("h2", {}, "CPU / płyta", refreshHw),
            h("table", { class: "kv" }, h("tbody", {},
              kv("CPU", cpu.name || inv.cpu_model), kv("Rdzenie", cpu.cores != null ? cpu.cores + " / " + (cpu.logical || "?") : inv.cpu_count),
              kv("MHz", cpu.mhz), kv("Płyta", [mb.manufacturer, mb.product].filter(Boolean).join(" ") || "—"),
              kv("S/N płyty", mb.serial), kv("BIOS", mb.bios)))),
          h("section", { class: "card" }, h("h2", {}, "Moduły RAM"),
            table(["Slot", "Rozmiar", "Prędkość", "Producent", "Part", "S/N"], (hw.memory_modules || []).map((m) => h("tr", {},
              h("td", {}, m.slot || "—"), h("td", {}, m.size_gb != null ? m.size_gb + " GB" : "—"),
              h("td", {}, m.speed_mhz != null ? m.speed_mhz + " MHz" : "—"),
              h("td", {}, m.manufacturer || "—"), h("td", { class: "mono" }, m.part || "—"),
              h("td", { class: "mono" }, m.serial || "—"))), "Brak danych (agent ≥ 0.6.5).")),
          h("section", { class: "card" }, h("h2", {}, "GPU"),
            table(["Nazwa", "VRAM", "Sterownik"], (hw.gpus || []).map((g) => h("tr", {},
              h("td", {}, g.name || "—"), h("td", {}, g.vram_mb != null ? g.vram_mb + " MB" : "—"),
              h("td", { class: "mono" }, g.driver || "—"))), "Brak GPU.")),
          h("section", { class: "card" }, h("h2", {}, "Dyski fizyczne"),
            table(["Model", "S/N", "Rozmiar", "Interfejs", "Media"], (hw.physical_disks || []).map((x) => h("tr", {},
              h("td", {}, x.model || "—"), h("td", { class: "mono" }, x.serial || "—"),
              h("td", {}, x.size_gb != null ? x.size_gb + " GB" : "—"),
              h("td", {}, x.interface || "—"), h("td", {}, x.media || "—"))), "Brak dysków.")),
          h("section", { class: "card" }, h("h2", {}, "Karty sieciowe"),
            table(["Nazwa", "MAC", "Status", "Prędkość", "IPv4"], (hw.adapters || []).map((a) => h("tr", {},
              h("td", {}, a.description || a.name || "—"), h("td", { class: "mono" }, a.mac || "—"),
              h("td", {}, a.status || "—"), h("td", {}, a.speed_mbps != null ? a.speed_mbps + " Mb/s" : "—"),
              h("td", { class: "mono" }, a.ipv4 || "—"))), "Brak adapterów.")),
          h("section", { class: "card" }, h("h2", {}, "Udziały SMB"),
            h("p", { class: "note" }, "Win32_Share — agent ≥ 0.10.4. Admin shares oznaczone jako (admin)."),
            table(["Nazwa", "Ścieżka", "Typ", "Opis", "Max"], (Array.isArray(inv.shares) ? inv.shares : []).map((s) => h("tr", {},
              h("td", { class: "mono" }, s.name || "—"),
              h("td", { class: "mono" }, s.path || "—"),
              h("td", {}, s.type || "—"),
              h("td", {}, s.description || "—"),
              h("td", {}, s.allow_maximum ? "∞" : (s.max_users != null ? String(s.max_users) : "—")))),
              "Brak udziałów (odśwież inv. · agent ≥ 0.10.4).")),
          (() => {
            const sec = inv.security || {};
            const fw = sec.firewall || {};
            const vols = Array.isArray(sec.bitlocker) ? sec.bitlocker : [];
            const usb = Array.isArray(sec.usb_devices) ? sec.usb_devices : [];
            return h("section", { class: "card" }, h("h2", {}, "DataGuard · BitLocker / Firewall / USB"),
              h("table", { class: "kv" }, h("tbody", {},
                kv("Firewall", fw.enabled === true ? "włączony" : fw.enabled === false ? "wyłączony" : String(fw.enabled ?? "—")),
                kv("Profile", ["domain=" + (fw.domain ?? "?"), "private=" + (fw.private ?? "?"), "public=" + (fw.public ?? "?")].join(" · ")))),
              table(["Dysk", "BitLocker", "Konwersja"], vols.map((v) => h("tr", {},
                h("td", { class: "mono" }, v.drive || "—"),
                h("td", {}, v.protected === true ? h("span", { class: "badge ok" }, "chroniony") : v.protected === false ? h("span", { class: "badge warn" }, "wyłączony") : String(v.protection ?? "—")),
                h("td", {}, String(v.conversion ?? "—")))), "Brak danych BitLocker (agent ≥ 0.8.0)."),
              table(["USB / removable", "Klasa", "GB"], usb.map((u) => h("tr", {},
                h("td", {}, u.device_name || u.device_id || "—"), h("td", {}, u.device_class || "—"),
                h("td", {}, u.size_gb != null ? String(u.size_gb) : "—"))), "Brak podłączonych nośników removable."));
          })());
      } else if (tab === "oprogramowanie") {
        const apps = Array.isArray(inv.software) ? inv.software : [];
        const q = inp({ placeholder: "Filtr nazwa / wydawca…", style: "max-width:280px" });
        const tbody = h("tbody");
        const renderApps = () => {
          const f = (q.value || "").trim().toLowerCase();
          const rows = apps.filter((a) => !f || String(a.name || "").toLowerCase().includes(f) || String(a.publisher || "").toLowerCase().includes(f));
          tbody.replaceChildren(...rows.slice(0, 500).map((a) => h("tr", {},
            h("td", {}, a.name || "—"), h("td", { class: "mono" }, a.version || "—"),
            h("td", {}, a.publisher || "—"), h("td", { class: "muted" }, a.install_date || "—"))));
          if (!rows.length) tbody.replaceChildren(h("tr", {}, h("td", { colspan: 4, class: "muted" }, apps.length ? "Brak wyników filtra." : "Brak listy oprogramowania (agent ≥ 0.6.5 — Odśwież).")));
        };
        q.oninput = renderApps;
        renderApps();
        body = h("section", { class: "card" },
          h("h2", {}, `Oprogramowanie (${apps.length})`, h("span", { class: "row-actions" }, q,
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
              const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
              info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
            }).then((ok) => ok && setTimeout(render, 2500)) }, "Odśwież") : null)),
          apps.length > 500 ? h("p", { class: "note" }, `Pokazano max 500 z ${apps.length} — zawęź filtr.`) : null,
          h("div", { class: "scroll" }, h("table", {},
            h("thead", {}, h("tr", {}, h("th", {}, "Nazwa"), h("th", {}, "Wersja"), h("th", {}, "Wydawca"), h("th", {}, "Instalacja"))),
            tbody)));
      } else if (tab === "uslugi") {
        const snap = inv.services_snapshot || {};
        const svcs = Array.isArray(snap.services) ? snap.services : [];
        const procs = Array.isArray(snap.processes) ? snap.processes : [];
        const smart = Array.isArray(snap.smart) ? snap.smart : [];
        const q = inp({ placeholder: "Filtr usługi…", style: "max-width:240px" });
        const refreshSvc = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
          const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
          info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
        }).then((ok) => ok && setTimeout(render, 2000)) }, "Odśwież") : null;
        const tbody = h("tbody");
        const svcCtrl = async (name, action) => {
          if (!name) return;
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/services/control", {
              service: name, action, totp_code: "",
            });
            info("Usługa", h("p", {}, action + " · " + name + " · cmd=" + (r.command_id || "")));
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        };
        const paint = () => {
          const f = (q.value || "").trim().toLowerCase();
          const rows = svcs.filter((s) => !f || String(s.name || "").toLowerCase().includes(f) || String(s.display || "").toLowerCase().includes(f));
          const actionCell = (s) => {
            if (!(can("operator") && d.status !== "revoked" && s.name)) return null;
            return h("span", { class: "row-actions" },
              h("button", { class: "btn sm", type: "button", title: "Start", onclick: () => svcCtrl(s.name, "start") }, "Start"),
              h("button", { class: "btn sm", type: "button", title: "Stop", onclick: () => svcCtrl(s.name, "stop") }, "Stop"),
              h("button", { class: "btn sm", type: "button", title: "Restart", onclick: () => svcCtrl(s.name, "restart") }, "Restart"));
          };
          tbody.replaceChildren(...rows.slice(0, 300).map((s) => h("tr", {},
            h("td", { class: "mono" }, s.name || "—"),
            h("td", {}, s.display || "—"),
            h("td", {}, s.status || "—"),
            h("td", {}, s.start || "—"),
            h("td", {}, actionCell(s)))));
          if (!rows.length) {
            tbody.replaceChildren(h("tr", {}, h("td", { colspan: 5, class: "muted" },
              svcs.length ? "Brak wyników." : "Brak danych (agent ≥ 0.7.0) — Odśwież.")));
          }
        };
        q.oninput = paint; paint();
        body = h("div", { class: "stack" },
          h("section", { class: "card" }, h("h2", {}, `Usługi Windows (${svcs.length})`, h("span", { class: "row-actions" }, q, refreshSvc)),
            h("p", { class: "note" }, "Start / Stop / Restart = service_control (agent). ArNetAgent jest chroniony."),
            svcs.length > 300 ? h("p", { class: "note" }, `Pokazano max 300 z ${svcs.length}.`) : null,
            h("div", { class: "scroll" }, h("table", {},
              h("thead", {}, h("tr", {}, h("th", {}, "Nazwa"), h("th", {}, "Wyświetlana"), h("th", {}, "Status"), h("th", {}, "Start"), h("th", {}, ""))),
              tbody))),
          h("section", { class: "card" }, h("h2", {}, "Top procesy (Working Set)"),
            table(["Nazwa", "PID", "RAM"], procs.map((p) => h("tr", {},
              h("td", {}, p.name || "—"), h("td", { class: "mono" }, String(p.pid || "")),
              h("td", {}, p.ws_mb != null ? p.ws_mb + " MB" : "—"))), "Brak.")),
          h("section", { class: "card" }, h("h2", {}, "SMART / status dysków"),
            table(["Model", "S/N", "Status", "Predykcja", "Temp", "Realloc", "POH", "Rozmiar"], smart.map((disk) => {
              const pred = disk.predict_failure === true ? "TAK" : disk.predict_failure === false ? "nie" : "—";
              const predCls = disk.predict_failure === true ? "critical" : disk.predict_failure === false ? "ok" : "muted";
              return h("tr", {},
                h("td", {}, disk.model || "—"),
                h("td", { class: "mono" }, disk.serial || "—"),
                h("td", {}, h("span", { class: "badge " + (/ok/i.test(disk.status || "") ? "ok" : "warn") }, disk.status || "—")),
                h("td", {}, h("span", { class: "badge " + predCls }, pred + (disk.predict_reason ? " (" + disk.predict_reason + ")" : ""))),
                h("td", {}, disk.smart_temperature_c != null ? disk.smart_temperature_c + " °C" : "—"),
                h("td", {}, disk.smart_reallocated != null ? String(disk.smart_reallocated) : "—"),
                h("td", {}, disk.smart_power_on_hours != null ? String(disk.smart_power_on_hours) : "—"),
                h("td", {}, disk.size_gb != null ? disk.size_gb + " GB" : "—"));
            }), "Brak danych SMART.")));
      } else if (tab === "procesy") {
        const hostEl = h("div", { class: "stack" }, h("p", { class: "muted" }, "Lista procesów z agenta (≥ 0.12.8)."));
        const paintProcs = (procs) => {
          hostEl.replaceChildren(
            h("p", { class: "note" }, "HelpDesk process manager — tasklist + kill (chronione procesy systemowe są blokowane)."),
            table(["Nazwa", "PID", "RAM", "Sesja", ""], (procs || []).map((p) => h("tr", {},
              h("td", {}, p.name || "—"),
              h("td", { class: "mono" }, String(p.pid || "")),
              h("td", {}, p.memory_bytes != null ? Math.round(Number(p.memory_bytes) / 1e6) + " MB" : "—"),
              h("td", { class: "muted" }, p.session_id != null ? String(p.session_id) : "—"),
              h("td", {}, can("operator") && p.pid ? h("button", { class: "btn sm danger", onclick: async () => {
                if (!confirm("Zakończyć proces " + (p.name || "") + " (PID " + p.pid + ")?")) return;
                try {
                  const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/processes/kill", { pid: p.pid, totp_code: "" });
                  info("process_kill", h("p", {}, "command_id=" + (r.command_id || "")));
                  setTimeout(() => setTab("procesy"), 2500);
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Kill") : null))), "Brak procesów — pobierz listę."));
        };
        const refreshBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/processes", { max: 400, totp_code: "" });
            info("process_list", h("p", {}, "command_id=" + (r.command_id || "") + " · odśwież za ~5–15 s."));
            const cmdId = r.command_id;
            if (!cmdId) return;
            for (let i = 0; i < 12; i++) {
              await new Promise((res) => setTimeout(res, 1500));
              try {
                const cmds = await api("GET", "/agents/" + encodeURIComponent(id) + "/commands");
                const hit = (cmds.commands || cmds || []).find?.((c) => c.id === cmdId)
                  || (Array.isArray(cmds.commands) ? cmds.commands.find((c) => c.id === cmdId) : null);
                if (hit && (hit.status === "succeeded" || hit.status === "failed") && hit.result) {
                  let det = hit.result.details || hit.details || {};
                  if (typeof det === "string") { try { det = JSON.parse(det); } catch (_) { det = {}; } }
                  const procs = det.processes || (hit.result.processes) || [];
                  paintProcs(procs);
                  return;
                }
              } catch (_) { /* keep polling */ }
            }
            info("Timeout", h("p", {}, "Brak wyniku process_list — sprawdź zakładkę Komendy."));
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Pobierz procesy") : null;
        paintProcs([]);
        body = h("section", { class: "card" }, h("h2", {}, "Procesy", refreshBtn), hostEl);
      } else if (tab === "rejestr") {
        const outEl = h("pre", { class: "mono", style: "white-space:pre-wrap;max-height:360px;overflow:auto" }, "Wynik registry_read pojawi się tutaj.");
        const readBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
          const a = await ask("Odczyt rejestru — " + d.hostname, [
            { text: "Agent ≥ 0.12.9 · HKLM/HKCU. Puste „Nazwa” = lista wartości klucza." },
            { name: "hive", label: "Hive", options: [["HKLM", "HKLM"], ["HKCU", "HKCU"], ["HKU", "HKU"], ["HKCR", "HKCR"]], value: "HKLM" },
            { name: "path", label: "Ścieżka", placeholder: "SOFTWARE\\ArNet" },
            { name: "name", label: "Nazwa wartości (opcjonalnie)", placeholder: "" },
            totpField,
          ], "Odczytaj");
          if (!a || !(a.path || "").trim()) return;
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/registry/read", {
              hive: a.hive || "HKLM", path: a.path.trim(), name: a.name || "", totp_code: a.totp_code || "",
            });
            info("registry_read", h("p", {}, "command_id=" + (r.command_id || "") + " · wynik w Komendach za chwilę."));
            outEl.textContent = "Zlecono " + (r.command_id || "") + " — odśwież zakładkę Komendy.";
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Odczytaj") : null;
        const writeBtn = can("admin") && d.status !== "revoked" ? h("button", { class: "btn sm", type: "button", onclick: async () => {
          const a = await ask("Zapis rejestru — " + d.hostname, [
            { text: "Uwaga: zapis chronionych ścieżek (SAM/SECURITY/LSA) jest blokowany." },
            { name: "hive", label: "Hive", options: [["HKLM", "HKLM"], ["HKCU", "HKCU"]], value: "HKLM" },
            { name: "path", label: "Ścieżka", placeholder: "SOFTWARE\\ArNet" },
            { name: "name", label: "Nazwa", placeholder: "Setting" },
            { name: "kind", label: "Typ", options: [["string", "String"], ["dword", "DWORD"], ["qword", "QWORD"]], value: "string" },
            { name: "value", label: "Wartość", placeholder: "" },
            totpField,
          ], "Zapisz");
          if (!a || !(a.path || "").trim() || !(a.name || "").trim()) return;
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/registry/write", {
              hive: a.hive || "HKLM", path: a.path.trim(), name: a.name.trim(),
              kind: a.kind || "string", value: a.value || "", totp_code: a.totp_code || "",
            });
            info("registry_write", h("p", {}, "command_id=" + (r.command_id || "")));
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Zapisz wartość") : null;
        body = h("section", { class: "card" },
          h("h2", {}, "Rejestr Windows", h("span", { class: "row-actions" }, readBtn, writeBtn)),
          h("p", { class: "note" }, "HelpDesk registry editor (Wave 6). Pełny wynik w zakładce Komendy."),
          outEl);
      } else if (tab === "exereg") {
        body = h("section", { class: "card" }, h("p", { class: "muted" }, "Ładowanie EXE / Run…"));
        try {
          const collectBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
            const a = await ask("Katalog EXE + Run — " + d.hostname, [
              { text: "Agent ≥ 0.13.0 skanuje Program Files (*.exe) oraz klucze Run (HKLM/HKCU)." },
              { name: "max_exe", label: "Max EXE", placeholder: "500", value: "500" },
              totpField,
            ], "Zbierz");
            if (!a) return;
            try {
              const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/exe-registry/collect", {
                max_exe: parseInt(a.max_exe || "500", 10) || 500,
                totp_code: a.totp_code || "",
              });
              info("collect_exe_registry", h("p", {}, "command_id=" + (r.command_id || "") + " · odśwież za ~1–2 min."));
              setTimeout(() => setTab("exereg"), 12000);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Zbierz") : null;
          const distBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const a = await ask("Dystrybucja pliku — " + d.hostname, [
              { text: "file_distribute (agent ≥ 0.13.0): URL albo UNC/local source_path → dest_path." },
              { name: "dest_path", label: "Docelowa ścieżka", placeholder: "C:\\Temp\\pakiet.exe" },
              { name: "url", label: "URL (opcjonalnie)", placeholder: "https://…" },
              { name: "source_path", label: "source_path UNC/lokalny", placeholder: "\\\\share\\pkg.exe" },
              totpField,
            ], "Wyślij");
            if (!a || !(a.dest_path || "").trim()) return;
            try {
              const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/file-distribute", {
                dest_path: a.dest_path.trim(),
                url: (a.url || "").trim(),
                source_path: (a.source_path || "").trim(),
                totp_code: a.totp_code || "",
              });
              info("file_distribute", h("p", {}, "command_id=" + (r.command_id || "")));
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Wyślij plik…") : null;
          const [ex, rg] = await Promise.all([
            api("GET", "/agents/" + encodeURIComponent(id) + "/exe-inventory").catch(() => ({ exe_files: [] })),
            api("GET", "/agents/" + encodeURIComponent(id) + "/registry-inventory").catch(() => ({ registry_entries: [] })),
          ]);
          body = h("div", { class: "stack" },
            h("section", { class: "card" },
              h("h2", {}, "EXE (" + (ex.exe_files || []).length + ")", h("span", { class: "row-actions" }, collectBtn, distBtn)),
              h("p", { class: "note" }, "Katalog plików wykonywalnych (Wave 7). Dystrybucja pliku = cienki odpowiednik WMI copy."),
              table(["Produkt", "Firma", "Wersja", "Rozmiar", "Ścieżka"],
                (ex.exe_files || []).map((row) => h("tr", {},
                  h("td", {}, row.product_name || "—"),
                  h("td", {}, row.company || "—"),
                  h("td", { class: "mono" }, row.file_version || row.product_version || "—"),
                  h("td", {}, row.size_bytes ? Math.round(Number(row.size_bytes) / 1e6) + " MB" : "—"),
                  h("td", { class: "mono small" }, (row.path || "").slice(-90)))),
                "Brak — uruchom Zbierz.")),
            h("section", { class: "card" },
              h("h2", {}, "Run keys (" + (rg.registry_entries || []).length + ")"),
              table(["Hive", "Nazwa", "Wartość", "Ścieżka"],
                (rg.registry_entries || []).map((row) => h("tr", {},
                  h("td", { class: "mono" }, row.hive || "—"),
                  h("td", {}, row.name || "—"),
                  h("td", { class: "mono small" }, (row.value_text || "").slice(0, 80)),
                  h("td", { class: "muted small" }, row.path || "—"))),
                "Brak wpisów Run.")));
        } catch (e) {
          body = h("section", { class: "card" }, h("p", { class: "err" }, e.message || String(e)));
        }
      } else if (tab === "winget") {
        body = h("section", { class: "card" }, h("p", { class: "muted" }, "Ładowanie WinGet…"));
        try {
          const collectBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
            const a = await ask("WinGet inventory — " + d.hostname, [
              { text: "Agent ≥ 0.13.4: winget list + dostępne upgrade (collect_winget)." },
              { name: "max", label: "Max pakietów", placeholder: "2000", value: "2000" },
              totpField,
            ], "Zbierz");
            if (!a) return;
            try {
              const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/winget/collect", {
                max: parseInt(a.max || "2000", 10) || 2000,
                totp_code: a.totp_code || "",
              });
              info("collect_winget", h("p", {}, "command_id=" + (r.command_id || "") + " · odśwież za ~1–2 min."));
              setTimeout(() => setTab("winget"), 12000);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Zbierz") : null;
          const upgradeBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const a = await ask("WinGet upgrade — " + d.hostname, [
              { name: "package_id", label: "Package ID", placeholder: "Microsoft.VisualStudioCode" },
              totpField,
            ], "Upgrade");
            if (!a || !(a.package_id || "").trim()) return;
            try {
              const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/winget-upgrade", {
                package_id: a.package_id, totp_code: a.totp_code || "",
              });
              info("WinGet", h("p", {}, "command_id=" + (r.command_id || "")));
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Upgrade…") : null;
          const wg = await api("GET", "/agents/" + encodeURIComponent(id) + "/winget-inventory").catch(() => ({ packages: [] }));
          const pkgs = wg.packages || [];
          body = h("section", { class: "card" },
            h("h2", {}, "WinGet (" + pkgs.length + ")", h("span", { class: "row-actions" }, collectBtn, upgradeBtn)),
            h("p", { class: "note" }, "Inventory pakietów WinGet (Wave 15). Kolumna Upgrade = dostępna nowsza wersja."),
            table(["Nazwa", "Id", "Wersja", "Dostępna", "Źródło", "Upgrade"],
              pkgs.map((row) => h("tr", {},
                h("td", {}, row.name || "—"),
                h("td", { class: "mono small" }, row.package_id || "—"),
                h("td", { class: "mono" }, row.version || "—"),
                h("td", { class: "mono" }, row.available_version || "—"),
                h("td", { class: "muted" }, row.source || "—"),
                h("td", {}, row.upgrade_available ? h("span", { class: "badge warn" }, "tak") : "—"))),
              "Brak — uruchom Zbierz (wymaga winget / App Installer)."));
        } catch (e) {
          body = h("section", { class: "card" }, h("p", { class: "err" }, e.message || String(e)));
        }
      } else if (tab === "filescan") {
        const explorerBox = h("div", { class: "stack" }, h("p", { class: "muted" }, "Explorer plików (agent ≥ 0.13.6)…"));
        const scanBox = h("div", { class: "stack" });
        const xferBox = h("div", { class: "stack" });
        let browsePath = "";
        const fmtSize = (n) => {
          n = Number(n) || 0;
          if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB";
          if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
          if (n >= 1e3) return (n / 1e3).toFixed(0) + " KB";
          return String(n) + " B";
        };
        const downloadXfer = async (xferId, filename) => {
          try {
            const headers = { "X-CSRF-Token": state.csrf };
            if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
              headers["X-ArNet-Tenant"] = state.contextTenant;
            }
            const res = await fetch("/api/v1/agents/" + encodeURIComponent(id) + "/files/transfers/" + encodeURIComponent(xferId), {
              credentials: "same-origin", headers,
            });
            if (!res.ok) throw new Error("HTTP " + res.status);
            const blob = await res.blob();
            const a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = filename || "file.bin";
            a.click();
            URL.revokeObjectURL(a.href);
          } catch (e) { info("Pobieranie", h("p", { class: "err" }, e.message)); }
        };
        const paintTransfers = async () => {
          try {
            const tr = await api("GET", "/agents/" + encodeURIComponent(id) + "/files/transfers").catch(() => ({ transfers: [] }));
            const list = tr.transfers || [];
            xferBox.replaceChildren(
              h("h3", {}, "Pobrane z hosta (" + list.length + ")"),
              table(["Plik", "Ścieżka", "Rozmiar", "Status", ""], list.map((t) => h("tr", {},
                h("td", {}, t.filename || "—"),
                h("td", { class: "mono small" }, (t.host_path || "").slice(-60) || "—"),
                h("td", {}, fmtSize(t.size_bytes)),
                h("td", {}, t.status || "—"),
                h("td", {}, t.status === "done" ? h("button", {
                  class: "btn sm primary", type: "button",
                  onclick: () => downloadXfer(t.id, t.filename),
                }, "Pobierz") : (t.error ? h("span", { class: "err small" }, t.error) : null)))),
                "Brak transferów."));
          } catch (e) { xferBox.replaceChildren(h("p", { class: "err" }, e.message)); }
        };
        const paintExplorer = (det) => {
          const entries = (det && det.entries) || [];
          const cur = (det && det.path) || browsePath || "";
          const parent = (det && det.parent) || "";
          browsePath = cur;
          const upBtn = parent || cur ? h("button", {
            class: "btn sm", type: "button",
            onclick: () => loadDir(parent || ""),
          }, "↑ W górę") : null;
          const rootBtn = h("button", { class: "btn sm", type: "button", onclick: () => loadDir("") }, "Dyski");
          const uploadBtn = (can("operator") && d.status !== "revoked" && cur)
            ? h("button", { class: "btn sm primary", type: "button", onclick: () => uploadLocal() }, "Wgraj z mojego komputera…")
            : null;
          explorerBox.replaceChildren(
            h("div", { class: "row-actions" },
              h("strong", { class: "mono" }, cur || "(dyski)"),
              upBtn, rootBtn, uploadBtn,
              can("operator") && d.status !== "revoked" ? h("button", {
                class: "btn sm", type: "button",
                onclick: () => loadDir(browsePath),
              }, "Odśwież") : null),
            h("p", { class: "note" }, "Pobierz = host→Twój PC · Wgraj z mojego komputera = lokalny→host (max 256 MiB). Agent ≥ 0.13.9."),
            table(["Nazwa", "Rozmiar", "mtime", ""], entries.map((e) => h("tr", {},
              h("td", {}, e.is_dir
                ? h("a", { href: "#", onclick: (ev) => { ev.preventDefault(); loadDir(e.path); } }, "📁 " + (e.name || e.path))
                : ("📄 " + (e.name || "—"))),
              h("td", {}, e.is_dir ? (e.free != null ? "wolne " + fmtSize(e.free) : "—") : fmtSize(e.size)),
              h("td", { class: "muted small" }, e.mtime ? fmtDate(e.mtime) : "—"),
              h("td", {}, (!e.is_dir && can("operator") && d.status !== "revoked") ? h("button", {
                class: "btn sm primary", type: "button",
                onclick: async () => {
                  try {
                    const maxBytes = 256 * 1024 * 1024;
                    if (e.size != null && Number(e.size) > maxBytes) {
                      info("Za duży plik", h("p", { class: "err" }, "Limit pobierania to 256 MiB (plik: " + fmtSize(e.size) + ")."));
                      return;
                    }
                    info("Pobieranie z hosta", h("p", {}, e.path + " → Twój PC…"));
                    const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/files/get", {
                      path: e.path, totp_code: "", wait_sec: 120,
                    });
                    await paintTransfers();
                    if (r.status === "succeeded" && r.transfer_id) {
                      await downloadXfer(r.transfer_id, e.name || r.filename);
                      return;
                    }
                    if (r.status === "failed") {
                      info("Błąd", h("p", { class: "err" }, r.message || "file_get failed"));
                      return;
                    }
                    const hit = r.command_id ? await pollAgentCmd(r.command_id, 120) : null;
                    await paintTransfers();
                    if (hit && hit.cmd && hit.cmd.status === "succeeded" && r.transfer_id) {
                      await downloadXfer(r.transfer_id, e.name || r.filename);
                    } else if (hit && hit.cmd && hit.cmd.status === "failed") {
                      info("Błąd", h("p", { class: "err" }, (hit.cmd.result && hit.cmd.result.log_tail) || "file_get failed"));
                    } else {
                      info("W toku", h("p", {}, "Transfer jeszcze niedostępny — odśwież listę poniżej."));
                    }
                  } catch (err) { info("Błąd", h("p", { class: "err" }, err.message)); }
                },
              }, "Pobierz") : null))),
              "Brak wpisów — Odśwież / wybierz dysk (wymaga agenta ≥ 0.13.6)."));
        };
        const loadDir = async (path) => {
          if (!(can("operator") && d.status !== "revoked")) {
            explorerBox.replaceChildren(h("p", { class: "muted" }, "Brak uprawnień / agent offline."));
            return;
          }
          explorerBox.replaceChildren(h("p", { class: "muted" }, "Listowanie (czekam na agenta)…"));
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/files/list", {
              path: path || "", totp_code: "", wait_sec: 25,
            });
            if (r.status === "succeeded" && (r.details || (r.result && r.result.details))) {
              paintExplorer(r.details || r.result.details || {});
              return;
            }
            if (r.status === "failed") {
              explorerBox.replaceChildren(h("p", { class: "err" }, r.message || (r.result && r.result.log_tail) || "file_list failed"));
              return;
            }
            // Fallback poll if server returned before agent finished.
            const hit = r.command_id ? await pollAgentCmd(r.command_id, 50) : null;
            if (!hit) {
              explorerBox.replaceChildren(h("p", { class: "warn" }, "Timeout file_list — agent musi być online (≥ 0.13.6). Odśwież za chwilę."));
              return;
            }
            if (hit.cmd.status === "failed") {
              explorerBox.replaceChildren(h("p", { class: "err" }, (hit.cmd.result && hit.cmd.result.log_tail) || hit.cmd.log_tail || "file_list failed"));
              return;
            }
            paintExplorer(hit.details || {});
          } catch (e) { explorerBox.replaceChildren(h("p", { class: "err" }, e.message)); }
        };
        const uploadLocal = async () => {
          if (!(can("operator") && d.status !== "revoked")) return;
          if (!browsePath) {
            info("Wgrywanie", h("p", {}, "Wejdź najpierw w katalog na hoście (nie w widok dysków)."));
            return;
          }
          const input = h("input", { type: "file", style: "display:none" });
          document.body.appendChild(input);
          input.onchange = async () => {
            const file = input.files && input.files[0];
            input.remove();
            if (!file) return;
            try {
              const maxBytes = 256 * 1024 * 1024;
              if (file.size > maxBytes) {
                info("Za duży plik", h("p", { class: "err" }, "Limit wgrywania to 256 MiB."));
                return;
              }
              info("Wgrywanie", h("p", {}, "Wysyłam " + file.name + " → " + browsePath + " …"));
              const fd = new FormData();
              fd.append("file", file, file.name);
              fd.append("dest_dir", browsePath);
              fd.append("totp_code", "");
              const headers = { "Accept": "application/json" };
              if (state.csrf) headers["X-CSRF-Token"] = state.csrf;
              if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
                headers["X-ArNet-Tenant"] = state.contextTenant;
              }
              const res = await fetch("/api/v1/agents/" + encodeURIComponent(id) + "/files/put", {
                method: "POST", credentials: "same-origin", headers, body: fd,
              });
              const data = await res.json().catch(() => ({}));
              if (!res.ok) throw new Error(((data || {}).error || {}).message || ("HTTP " + res.status));
              await paintTransfers();
              if (data.status === "succeeded") {
                info("Wgrano", h("p", {}, data.host_path || file.name));
                await loadDir(browsePath);
              } else if (data.status === "failed") {
                info("Wgrywanie — błąd", h("p", { class: "err" }, data.message || "file_put failed"));
              } else {
                info("W toku", h("p", {}, "Komenda u agenta — odśwież listę za chwilę (agent ≥ 0.13.9)."));
              }
            } catch (e) { info("Wgrywanie", h("p", { class: "err" }, e.message)); }
          };
          input.click();
        };
        const scanBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm", type: "button", onclick: async () => {
          const a = await ask("Skan plików — " + d.hostname, [
            { text: "Multimedia / archiwa / dokumenty. Agent ≥ 0.12.7." },
            totpField,
          ], "Uruchom");
          if (!a) return;
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/file-scan", { totp_code: a.totp_code || "" });
            info("Skan", h("p", {}, "command_id=" + (r.command_id || "")));
            setTimeout(() => setTab("filescan"), 8000);
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Skan multimedia") : null;
        (async () => {
          try {
            const fs = await api("GET", "/agents/" + encodeURIComponent(id) + "/file-scan-results").catch(() => ({ results: [] }));
            const results = fs.results || [];
            scanBox.replaceChildren(
              h("h3", {}, "Skan multimedia / ZIP (" + results.length + ")", scanBtn),
              table(["Ścieżka", "Typ", "Rozmiar", "mtime"],
                results.slice(0, 80).map((row) => h("tr", {},
                  h("td", { class: "mono small" }, (row.path || "").slice(-80)),
                  h("td", {}, row.kind || "file"),
                  h("td", {}, String(row.size_bytes || 0)),
                  h("td", {}, row.mtime ? fmtDate(row.mtime) : "—"))),
                "Brak wyników skanu."));
          } catch (e) { scanBox.replaceChildren(h("p", { class: "err" }, e.message)); }
          await paintTransfers();
          await loadDir("");
        })();
        body = h("div", { class: "stack" },
          h("section", { class: "card" }, h("h2", {}, "Pliki · explorer"), explorerBox),
          h("section", { class: "card" }, xferBox),
          h("section", { class: "card" }, scanBox));
      } else if (tab === "bezpieczenstwo") {
        const sec = inv.security || {};
        const fw = sec.firewall || {};
        const vols = Array.isArray(sec.bitlocker) ? sec.bitlocker : [];
        const av = Array.isArray(sec.antivirus) ? sec.antivirus : [];
        const usb = Array.isArray(sec.usb_devices) ? sec.usb_devices : [];
        const soft = Array.isArray(inv.software) ? inv.software : [];
        const avSoft = soft.filter((a) => /eset|defender|symantec|norton|kaspersky|avast|avg|bitdefender|mcafee|crowdstrike|sophos/i.test(String(a.name || "") + " " + String(a.publisher || "")));
        const refreshSec = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
          const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
          info("Inwentaryzacja", h("p", {}, res.note || "OK · AV wymaga agenta ≥ 0.13.6"));
        }).then((ok) => ok && setTimeout(render, 2500)) }, "Odśwież") : null;
        const fwProfile = (v) => v === true || v === "true" ? h("span", { class: "badge ok" }, "wł.")
          : v === false || v === "false" ? h("span", { class: "badge hot" }, "wył.")
            : h("span", { class: "muted" }, String(v ?? "—"));
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "BitLocker", refreshSec),
            table(["Dysk", "Status", "Konwersja", "Rozmiar"], vols.map((v) => h("tr", {},
              h("td", { class: "mono" }, v.drive || "—"),
              h("td", {}, v.protected === true ? h("span", { class: "badge ok" }, "zaszyfrowany")
                : v.protected === false ? h("span", { class: "badge hot" }, "niezaszyfrowany")
                  : String(v.protection ?? "—")),
              h("td", {}, String(v.conversion ?? "—")),
              h("td", {}, v.size_gb != null ? v.size_gb + " GB" : "—"))),
              "Brak danych BitLocker (agent ≥ 0.8.0).")),
          h("section", { class: "card" },
            h("h2", {}, "Oprogramowanie antywirusowe"),
            av.length
              ? table(["Nazwa", "Aktywny", "Aktualny", "Ścieżka"], av.map((a) => h("tr", {},
                h("td", {}, a.name || "—"),
                h("td", {}, a.enabled ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge warn" }, "nie")),
                h("td", {}, a.up_to_date ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge warn" }, "nie")),
                h("td", { class: "mono small" }, (a.path || "").slice(-70) || "—"))))
              : h("p", { class: "note" }, "Brak SecurityCenter2 (agent ≥ 0.13.6). Wykryte w software: ",
                avSoft.length
                  ? table(["Nazwa", "Wersja", "Wydawca"], avSoft.map((a) => h("tr", {},
                    h("td", {}, a.name || "—"),
                    h("td", { class: "mono" }, a.version || "—"),
                    h("td", {}, a.publisher || "—"))))
                  : "brak wpisów AV w inventory.")),
          h("section", { class: "card" },
            h("h2", {}, "Zapora Windows"),
            h("p", {}, "Ogółem: ", fw.enabled === true ? h("span", { class: "badge ok" }, "włączona")
              : fw.enabled === false ? h("span", { class: "badge hot" }, "wyłączona")
                : h("span", { class: "muted" }, String(fw.enabled ?? "—"))),
            h("div", { class: "cols" },
              h("div", {}, h("h3", {}, "Sieci z domeną"), fwProfile(fw.domain)),
              h("div", {}, h("h3", {}, "Sieci prywatne"), fwProfile(fw.private)),
              h("div", {}, h("h3", {}, "Sieci publiczne"), fwProfile(fw.public))),
            h("p", { class: "note" }, "Profile = EnableFirewall z rejestru (agent ≥ 0.8.0).")),
          h("section", { class: "card" },
            h("h2", {}, "Nośniki USB / removable"),
            table(["Urządzenie", "Klasa", "GB"], usb.map((u) => h("tr", {},
              h("td", {}, u.device_name || u.device_id || "—"),
              h("td", {}, u.device_class || "—"),
              h("td", {}, u.size_gb != null ? String(u.size_gb) : "—"))),
              "Brak podłączonych nośników.")));
      } else if (tab === "autostart") {
        body = h("section", { class: "card" }, h("p", { class: "muted" }, "Ładowanie autostartu…"));
        try {
          body = await loadStartupItems(id);
          if (can("operator") && d.status !== "revoked") {
            const fileScanBtn = h("button", { class: "btn sm primary", type: "button", onclick: async () => {
              const a = await ask("Skan plików (multimedia/zip)", [
                { text: "Podpisana komenda file_scan (agent ≥ 0.12.7). Wynik w zakładce Pliki (metadane + ZIP)." },
                totpField,
              ], "Uruchom skan");
              if (!a) return;
              try {
                const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/file-scan", { totp_code: a.totp_code || "" });
                info("file_scan", h("p", {}, "command_id=" + (r.command_id || "") + " · odśwież zakładkę Pliki za ~1–2 min."));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Skan plików");
            const uninstBtn = h("button", { class: "btn sm danger", type: "button", onclick: async () => {
              const a = await ask("Deinstalacja MSI — " + d.hostname, [
                { name: "product_code", label: "Product code {GUID}", placeholder: "{XXXXXXXX-…}" },
                { name: "name", label: "lub nazwa produktu", placeholder: "7-Zip" },
                totpField,
              ], "Odinstaluj");
              if (!a) return;
              try {
                const r = await api("POST", "/agents/" + encodeURIComponent(id) + "/uninstall-msi", {
                  product_code: a.product_code || "", name: a.name || "", totp_code: a.totp_code || "",
                });
                info("uninstall_msi", h("p", {}, "command_id=" + (r.command_id || "")));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Uninstall MSI");
            const refreshBtn = h("button", { class: "btn sm", type: "button", onclick: () => withTotp("Odśwież inventory", d.hostname, async () => {
              await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
            }).then((ok) => ok && setTimeout(render, 2000)) }, "Odśwież inv.");
            body = h("div", { class: "stack" }, body, h("div", { class: "row-actions" }, fileScanBtn, uninstBtn, refreshBtn));
          }
        } catch (e) {
          body = h("p", { class: "err" }, e.message);
        }
      } else if (tab === "logi") {
        let se = { items: [] };
        try { se = await api("GET", "/system-errors?agent_id=" + encodeURIComponent(id) + "&hours=168"); } catch (_) { /* ignore */ }
        body = h("section", { class: "card" },
          h("h2", {}, "Event Log · System / Application (7 dni)"),
          h("p", { class: "muted" }, "Error + Critical z Event Log (Application/System, poza Security)."),
          table(["Czas", "Log", "Źródło", "ID", "Poziom", "Komunikat"], (se.items || []).map((e) => h("tr", {},
            h("td", {}, fmtDate(e.time_created)), h("td", {}, e.log_name), h("td", { class: "mono" }, e.provider),
            h("td", { class: "mono" }, String(e.event_id)),
            h("td", {}, h("span", { class: "badge " + (/crit/i.test(e.level) ? "critical" : "high") }, e.level || "Error")),
            h("td", {}, e.message || "—"))), "Brak błędów — agent zbiera System/Application Error+Critical."));
      } else if (tab === "historia") {
        body = h("section", { class: "card" }, h("h2", {}, "Historia zmian inwentaryzacji"), h("p", { class: "muted" }, "Ładowanie…"));
        api("GET", "/agents/" + encodeURIComponent(id) + "/inventory-changes").then((res) => {
          const rows = (res.changes || []).map((c) => {
            const det = c.details && typeof c.details === "object" ? c.details : null;
            const detail = det && (det.before != null || det.after != null)
              ? h("div", { class: "muted mono" },
                  (det.before != null ? "było: " + (typeof det.before === "object" ? JSON.stringify(det.before) : det.before) : "") +
                  (det.after != null ? " → " + (typeof det.after === "object" ? JSON.stringify(det.after) : det.after) : ""))
              : null;
            return h("tr", {},
              h("td", {}, fmtDate(c.observed_at)),
              h("td", {}, c.category),
              h("td", {}, h("span", { class: "badge " + (c.change_type === "added" ? "ok" : c.change_type === "removed" ? "hot" : "warn") }, c.change_type)),
              h("td", {}, h("div", {}, c.summary || c.item_key || "—", detail)));
          });
          body.replaceChildren(
            h("h2", {}, `Historia zmian (${(res.changes || []).length})`),
            h("p", { class: "note" }, "Software: dodanie / usunięcie / zmiana wersji · SMART: status i predict_failure."),
            table(["Czas", "Kategoria", "Typ", "Opis"], rows, "Brak zmian — pojawią się po kolejnych snapshotach inwentaryzacji."));
        }).catch((e) => { body.replaceChildren(h("p", { class: "err" }, e.message)); });
      } else if (tab === "patches") {
        const patches = d.pending_patches || [];
        const lastScan = (d.commands || []).find((c) => c.type === "wu_scan");
        const scanNote = lastScan
          ? h("p", { class: "note" },
              `Ostatni skan: ${lastScan.status}` +
              (lastScan.finished_at ? " · " + fmtDate(lastScan.finished_at) : "") +
              (lastScan.log_tail ? " — " + lastScan.log_tail : "") +
              (lastScan.result_count != null && lastScan.result_count !== "" ? ` (details.count=${lastScan.result_count})` : ""))
          : h("p", { class: "note" }, "Brak zakończonego skanu WU dla tego hosta — kliknij „Skanuj”.");
        const emptyMsg = !lastScan
          ? "Brak skanu WU — kliknij „Skanuj”, poczekaj na wynik w zakładce Komendy."
          : "Skan zakończony: 0 brakujących KB.";
        body = h("section", { class: "card" },
          h("h2", {}, `Brakujące poprawki (${patches.length})`, wuActions(d.id, d.hostname, null, "host")),
          scanNote,
          table(["KB", "Tytuł", "Ważność", "Restart", "Wykryto", ""],
            patches.map((p) => h("tr", {},
              h("td", { class: "mono" }, p.kb), h("td", {}, p.title), h("td", {}, sevBadge(p.severity)),
              h("td", {}, p.reboot_required ? h("span", { class: "badge warn" }, "tak") : "—"),
              h("td", { class: "muted" }, ago(p.detected_at)),
              h("td", {}, wuActions(d.id, d.hostname, p.kb, "kb")))),
            patches.length ? null : emptyMsg));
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
        const puCred = pu ? hostCredentialActions({
          ...pu, agent_id: d.id,
          name: pu.name || (pu.account || "").split("\\").pop(),
          domain: pu.domain || ((pu.account || "").includes("\\") ? (pu.account || "").split("\\")[0] : ""),
        }) : null;
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Główne konto", h("span", { class: "row-actions" },
              h("a", { class: "btn sm", href: "#/users" }, "Widok Users"), refreshInv, puCred)),
            pu
              ? h("table", { class: "kv" }, h("tbody", {},
                kv("Konto", pu.account),
                kv("Status", pu.disabled ? "wyłączone" : (pu.locked ? "zablokowane" : "aktywne")),
                kv("Admin", pu.is_admin ? "tak" : "nie"),
                kv("Zalogowany", pu.logged_on ? (pu.session_state || "tak") : "nie"),
                kv("Hasło w panelu", pu.has_password ? "tak" : "nie")))
              : h("p", { class: "muted" }, "Brak głównego konta w inwentaryzacji — uruchom Odśwież.")),
          h("section", { class: "card" },
            h("h2", {}, "Pozostałe konta lokalne"),
            table(["Konto", "Status", ""], extra.map((u) => {
              const acct = u.account || ((u.domain || "") + "\\" + (u.name || ""));
              const st = u.disabled === true ? "wyłączone" : (u.locked === true ? "zablokowane" : "aktywne");
              const row = { ...u, account: acct, agent_id: d.id, name: u.name || acct.split("\\").pop(), domain: u.domain || "" };
              return h("tr", {}, h("td", { class: "mono" }, acct), h("td", {}, st),
                h("td", {}, hostCredentialActions(row)));
            }), "Brak innych kont lokalnych.")),
          logged.length ? h("section", { class: "card" },
            h("h2", {}, "Sesje"),
            table(["Konto", "Stan"], logged.map((s) => h("tr", {},
              h("td", { class: "mono" }, s.account || ((s.domain || "") + "\\" + (s.name || ""))),
              h("td", {}, s.state || "—"))), "—")) : null);
      } else if (tab === "admini") {
        const admins = Array.isArray(inv.local_admins) ? inv.local_admins : [];
        const refreshAdm = can("operator") ? h("button", {
          class: "btn sm", type: "button",
          onclick: () => withTotp("Odśwież inwentaryzację", d.hostname, async () => {
            const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/inventory-refresh", {});
            info("Inwentaryzacja zlecona", h("p", {}, res.note || "OK"));
          }).then((ok) => ok && setTimeout(render, 1500)),
        }, "Odśwież") : null;
        body = h("section", { class: "card" },
          h("h2", {}, "Administratorzy lokalni", refreshAdm),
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
      } else if (tab === "skrypty") {
        adoptTenantFromAgent(d);
        ensureClientsCache();
        const hostTenant = d.tenant_id || effectiveTenantId() || "";
        const outBox = h("pre", { class: "mono script-out", style: "max-height:320px;overflow:auto;white-space:pre-wrap" }, "Wybierz skrypt z biblioteki wbudowanej lub wklej własny (cmd / PowerShell).");
        let lib = { scripts: [] };
        try { lib = await api("GET", "/scripts"); } catch (_) { /* ignore */ }
        const scripts = lib.scripts || [];
        const sel = h("select", { style: "min-width:280px" },
          h("option", { value: "" }, "— biblioteka wbudowana / własne —"),
          ...scripts.map((s) => h("option", { value: s.slug }, (s.builtin ? "★ " : "") + s.name + " (" + s.engine + ")")));
        const eng = h("select", {},
          h("option", { value: "cmd" }, "cmd"),
          h("option", { value: "powershell" }, "PowerShell"));
        const bodyArea = h("textarea", { rows: "8", class: "mono", style: "width:100%;font-size:12px",
          placeholder: "np. systeminfo\nlub Get-Service | Where Status -eq Running" });
        sel.onchange = () => {
          const s = scripts.find((x) => x.slug === sel.value);
          if (!s) return;
          eng.value = s.engine || "cmd";
          bodyArea.value = s.body || "";
          outBox.textContent = (s.description || s.name) + "\n\n" + (s.body || "");
        };
        const runBtn = can("operator") && d.status !== "revoked" ? h("button", { class: "btn primary", type: "button", onclick: async () => {
          const a = await ask("Uruchom skrypt — " + d.hostname, [
            { text: "Zdalny PowerShell / cmd. Podpisana komenda run_script (agent ≥ 0.11.0)." },
            totpField,
          ], "Uruchom");
          if (!a) return;
          try {
            outBox.textContent = "Kolejkowanie…";
            const r = await api("POST", "/scripts/run", {
              agent_id: id, slug: sel.value || "", engine: eng.value, body: bodyArea.value,
              totp_code: a.totp_code || "",
            });
            const cid = r.command_id || (r.runs && r.runs[0] && r.runs[0].command_id) || "?";
            outBox.textContent = "Wysłano command_id=" + cid + " · odśwież zakładkę Komendy za ~30–60 s, aby zobaczyć wynik.";
            info("Skrypt", h("p", {}, "Komenda ", h("code", {}, cid), " w kolejce. Wynik w Komendy / log_tail."));
          } catch (e) { outBox.textContent = e.message; info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Uruchom na hoście") : h("p", { class: "muted" }, "Wymagana rola operatora i aktywny agent.");
        const addLib = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
          const tidSave = hostTenant || effectiveTenantId();
          if (!tidSave) {
            info("Klient", h("p", {}, "Ustaw klienta w Atlas (pasek u góry) albo otwórz host przypisany do tenanta — wtedy zapisze się do jego biblioteki."));
            return;
          }
          const a = await ask("Dodaj skrypt do biblioteki klienta", [
            { name: "slug", label: "Slug", placeholder: "moj-skrypt" },
            { name: "name", label: "Nazwa", placeholder: "Mój skrypt" },
            { name: "engine", label: "Silnik", options: [["cmd", "cmd"], ["powershell", "PowerShell"]], value: eng.value },
            { name: "description", label: "Opis", placeholder: "Opcjonalnie" },
            { text: "Treść skryptu = aktualne pole poniżej." },
            totpField,
          ], "Zapisz");
          if (!a) return;
          try {
            await api("POST", "/scripts", {
              slug: a.slug, name: a.name, engine: a.engine || eng.value, description: a.description || "",
              body: bodyArea.value, totp_code: a.totp_code || "",
              tenant_id: tidSave,
            });
            info("Zapisano", h("p", {}, "Skrypt dodany do biblioteki tenanta."));
            setTab("skrypty");
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Zapisz w bibliotece klienta") : null;
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Biblioteka skryptów"),
            h("p", { class: "note" }, "Gotowe polecenia operatorskie (systeminfo, ipconfig, tasklist, BitLocker, DNS…) + własne skrypty per klient SaaS."),
            h("div", { class: "row-actions", style: "flex-wrap:wrap;gap:8px" }, sel, eng, runBtn, addLib),
            h("label", {}, "Treść"), bodyArea,
            h("h3", {}, "Podgląd / wynik"), outBox),
          h("section", { class: "card" },
            h("h2", {}, "Ostatnie run_script"),
            table(["Status", "Wynik", "Utworzono", "Zakończono"],
              (d.commands || []).filter((c) => c.type === "run_script" || c.type === "run_command").slice(0, 15).map((c) => h("tr", {},
                h("td", {}, c.status),
                h("td", { class: "muted small" }, c.log_tail || "—"),
                h("td", {}, fmtDate(c.created_at)), h("td", {}, fmtDate(c.finished_at)))),
              "Brak uruchomień skryptów.")));
      } else if (tab === "komendy") {
        const collectBtn = can("operator") && d.status !== "revoked"
          ? h("button", { class: "btn sm primary", type: "button", onclick: () => queueAgentActivityCollect(d.id, d.hostname) }, "Zbierz Activity")
          : null;
        body = h("section", { class: "card" }, h("h2", {}, "Ostatnie komendy", collectBtn),
          table(["Typ", "Status", "Wynik", "Utworzono", "Zakończono"], (d.commands || []).map((c) => h("tr", {},
            h("td", { class: "mono" }, c.type), h("td", {}, c.status),
            h("td", { class: "muted small" }, c.log_tail || (c.result_count != null && c.result_count !== "" ? "count=" + c.result_count : "—")),
            h("td", {}, fmtDate(c.created_at)), h("td", {}, fmtDate(c.finished_at)))),
            "Brak komend."));
      } else {
        const skip = new Set(["cpu_count", "memory_mb", "cpu_model"]);
        const scalarRows = Object.entries(inv)
          .filter(([k, v]) => typeof v !== "object" && !skip.has(k))
          .slice(0, 24)
          .map(([k, v]) => kv(k, v));
        const deployMsi = can("operator") && d.status !== "revoked" ? h("button", { class: "btn sm", type: "button", onclick: async () => {
          let pkgs = { packages: [] };
          try { pkgs = await api("GET", "/msi-packages"); } catch (_) { /* ignore */ }
          const opts = (pkgs.packages || []).map((p) => [p.name, `${p.name} (${Math.round((p.size || 0) / 1e6)} MB)`]);
          if (!opts.length) {
            info("MSI", h("p", {}, "Brak pakietów .msi/.exe w /opt/arnet/downloads (poza ArNetAgent). Wgraj instalator na serwer."));
            return;
          }
          const a = await ask("Zainstaluj oprogramowanie — " + d.hostname, [
            { text: "Wymaga agenta ≥ 0.7.0. Pakiet zostanie pobrany z panelu i zainstalowany (msiexec /qn). Offline → automatycznie odłóż do online." },
            { name: "package", label: "Pakiet", options: opts },
            { name: "args", label: "Dodatkowe argumenty (opcjonalnie)", placeholder: "PROPERTY=value" },
            { name: "defer", label: "Odłóż do online (nawet gdy host online)", options: [["no", "Teraz"], ["yes", "Odłóż do kolejnego online"]], value: "no" },
            { name: "confirm", label: "Wpisz: INSTALUJ", placeholder: "INSTALUJ" },
          ], "Zainstaluj");
          if (!a) return;
          if ((a.confirm || "").trim().toUpperCase() !== "INSTALUJ") {
            info("Anulowano", h("p", { class: "err" }, "Potwierdzenie nie zgadza się."));
            return;
          }
          try {
            const res = await api("POST", "/agents/" + encodeURIComponent(id) + "/deploy-msi", {
              package: a.package, args: a.args || "", totp_code: "",
              defer_until_online: a.defer === "yes",
            });
            info("Deploy MSI", h("p", {}, res.note || "OK"),
              h("p", { class: "mono" }, res.command_id || res.deferred_id || ""));
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Zainstaluj MSI…") : null;
        const imBox = h("section", { class: "card" }, h("h2", {}, "Tray IM"), h("p", { class: "muted" }, "Ładowanie…"));
        api("GET", "/agents/" + encodeURIComponent(id) + "/im").then((res) => {
          const msgs = res.messages || res.items || [];
          imBox.replaceChildren(
            h("h2", {}, `Tray IM (${msgs.length})`),
            table(["Czas", "Kierunek", "Treść", "Status"],
              msgs.map((m) => h("tr", {},
                h("td", { class: "muted" }, fmtDate(m.created_at || m.sent_at)),
                h("td", {}, m.direction || m.from_role || m.author_role || "—"),
                h("td", {}, m.body || m.message || "—"),
                h("td", { class: "muted" }, m.status || "—"))),
              "Brak wiadomości IM — użyj „IM tray”."));
        }).catch((e) => { imBox.replaceChildren(h("h2", {}, "Tray IM"), h("p", { class: "err" }, e.message || String(e))); });
        body = h("div", { class: "stack" },
          h("section", { class: "card" }, h("h2", {}, "Dyski"), diskCards(inv.disks)),
          imBox,
          h("section", { class: "card" }, h("h2", {}, "Podstawowe", h("span", { class: "row-actions" }, deployMsi)),
            h("table", { class: "kv" }, h("tbody", {},
              kv("Klient", d.client), kv("Oddział", d.branch || "—"), kv("System", d.os),
              kv("MachineGuid", d.machine_guid), kv("Zarejestrowany", d.enrolled_at ? fmtDate(d.enrolled_at) : "—"),
              kv("Heartbeat", d.last_heartbeat ? fmtDate(d.last_heartbeat) : "—"),
              kv("Windows Product ID", inv.windows_product_id || "—"),
              kv("Klucz Windows (OEM/Digital)", inv.windows_product_key || "—"),
              kv("ID", d.id),
              d.primary_user ? kv("Główny użytkownik", d.primary_user.account) : null))),
          Array.isArray(inv.office_keys) && inv.office_keys.length
            ? h("section", { class: "card" }, h("h2", {}, "Klucze Office / M365 (partial)"),
              table(["Produkt", "Klucz (ostatnie 5)", "Status"], inv.office_keys.map((o) => h("tr", {},
                h("td", {}, o.name || "—"),
                h("td", { class: "mono" }, o.partial_key || "—"),
                h("td", {}, h("span", { class: "badge " + (o.licensed ? "ok" : "warn") },
                  o.licensed ? "licensed" : ("status " + (o.license_status ?? "—"))))
              )), "Brak."))
            : null,
          Array.isArray(inv.vendor_keys) && inv.vendor_keys.length
            ? h("section", { class: "card" }, h("h2", {}, "Klucze Uninstall (Adobe/Autodesk)"),
              table(["Produkt", "Product ID", "Partial"], inv.vendor_keys.map((o) => h("tr", {},
                h("td", {}, o.name || "—"),
                h("td", { class: "mono" }, o.product_id || "—"),
                h("td", { class: "mono" }, o.partial_key || "—"))), "Brak."))
            : null,
          scalarRows.length ? h("section", { class: "card" },
            h("h2", {}, "Inwentaryzacja" + (d.inventory_at ? " (" + fmtDate(d.inventory_at) + ")" : "")),
            h("table", { class: "kv" }, h("tbody", {}, scalarRows))) : null);
      }

      shell(h("div", { class: "stack device-page" }, header, metrics, invBanner, tabBar, body));
    });
  }
  function productLicenseCard() {
    const wrap = h("div", { class: "muted" }, "Ładowanie licencji…");
    (async () => {
      try {
        const r = await api("GET", "/product-licenses");
        const items = r.items || [];
        wrap.replaceChildren(
          h("p", { class: "note" }, "Jeden klucz produktu (AR-…) na klienta — pula agentów. Instalator z LICENSE_KEY przypina host do tenanta. Pobierz MSI/ZIP z etykietą klienta lub otwórz instrukcję."),
          table(["Klient", "Klucz", "Agenty", "Moduły", "Status", "Instalator"], items.map((l) => h("tr", {},
            h("td", {}, l.tenant_name || l.organization || "—"),
            h("td", { class: "mono" }, l.license_key_masked || "—"),
            h("td", {}, String(l.agents_used || 0) + " / " + (l.agent_seats ? String(l.agent_seats) : "∞")),
            h("td", {}, (l.modules || []).join(", ") || "—"),
            h("td", {}, h("span", { class: "badge " + (l.status === "active" ? "ok" : "warn") }, l.status || "—")),
            h("td", {}, h("span", { class: "row-actions" },
              l.key_revealable
                ? h("a", {
                    class: "btn sm primary",
                    href: "/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.msi",
                    download: true,
                    title: "MSI · " + (l.tenant_name || ""),
                  }, "MSI")
                : null,
              l.key_revealable
                ? h("a", {
                    class: "btn sm",
                    href: "/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.zip",
                    download: true,
                    title: "ZIP · " + (l.tenant_name || ""),
                  }, "ZIP")
                : null,
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                try {
                  if (!l.key_revealable) {
                    info("Podgląd klucza",
                      h("p", {}, "Klucz „" + (l.license_key_masked || "—") + "” nie ma zapisanej kopii do podglądu (wydany wcześniej)."),
                      h("p", { class: "muted" }, "W Edytuj wybierz „Wygeneruj nowy klucz”, żeby zapisać kopię i móc ją podglądać."));
                    return;
                  }
                  const a = await ask("Podgląd klucza · " + (l.tenant_name || ""), [
                    { text: "Pełny klucz AR-… zostanie pokazany w oknie. Nie udostępniaj go poza instalacją agenta." },
                    totpField,
                  ], "Pokaż klucz");
                  if (!a) return;
                  const res = await api("POST", "/clients/" + encodeURIComponent(l.tenant_id) + "/product-license/reveal", { totp_code: a.totp_code || "" });
                  info("Klucz licencji · " + (l.tenant_name || ""),
                    h("p", { class: "muted" }, "Skopiuj i wklej jako LICENSE_KEY przy instalacji agenta."),
                    h("div", { class: "secret mono", id: "lic-key-reveal" }, res.license_key || "—"),
                    h("p", { class: "row-actions" },
                      h("button", { class: "btn sm", type: "button", onclick: async () => {
                        try {
                          await navigator.clipboard.writeText(res.license_key || "");
                          info("Skopiowano", h("p", {}, "Klucz jest w schowku."));
                        } catch (_) {
                          info("Kopiowanie", h("p", {}, "Zaznacz klucz i skopiuj ręcznie (Ctrl+C)."));
                        }
                      } }, "Kopiuj")));
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Podgląd klucza"),
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                try {
                  const b = await api("GET", "/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer");
                  const msiHref = b.download_msi || ("/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.msi");
                  const zipHref = b.download_zip || ("/api/v1/clients/" + encodeURIComponent(l.tenant_id) + "/agent-installer.zip");
                  info("Instalator klienta · " + (l.tenant_name || ""),
                    h("p", {}, "Agenty: " + l.agents_used + " / " + (l.agent_seats || "∞") + " · klucz: " + (b.license && b.license.license_key_masked)),
                    h("p", { class: "muted" }, b.note || "Spersonalizowane MSI/ZIP mają już server_url i license_key."),
                    b.personalized
                      ? h("p", { class: "muted" }, "Pobrany plik jest gotowy do instalacji bez ręcznego wpisywania klucza.")
                      : h("p", { class: "muted" }, "Najpierw wygeneruj nowy klucz (Edytuj → rotate), potem pobierz paczkę."),
                    h("p", { class: "muted" }, "Silent MSI (po pobraniu paczki klienta):"),
                    h("div", { class: "secret mono" }, b.msi_command || ""),
                    h("p", { class: "muted" }, "ZIP / PowerShell:"),
                    h("div", { class: "secret mono" }, b.powershell || ""),
                    h("p", { class: "row-actions" },
                      h("a", { class: "btn sm primary", href: msiHref, download: true }, "Pobierz MSI dla klienta"),
                      " ",
                      h("a", { class: "btn sm", href: zipHref, download: true }, "Pobierz ZIP dla klienta")));
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Instalator"),
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                const a = await ask("Edytuj licencję · " + (l.tenant_name || ""), [
                  { name: "issued_to_name", label: "Wystawiona dla (osoba)", value: l.issued_to_name || "" },
                  { name: "issued_to_email", label: "E-mail", value: l.issued_to_email || "" },
                  { name: "organization", label: "Organizacja", value: l.organization || l.tenant_name || "" },
                  { name: "agent_seats", label: "Limit agentów (0=∞)", value: String(l.agent_seats || 0) },
                  { name: "support_until", label: "Wsparcie do (YYYY-MM-DD)", value: l.support_until || "" },
                  { name: "rotate_key", label: "Wygeneruj nowy klucz (rotate)", options: [["", "Nie"], ["1", "Tak — unieważnia stary"]] },
                  totpField,
                ], "Zapisz");
                if (!a) return;
                try {
                  const body = {
                    tenant_id: l.tenant_id,
                    issued_to_name: a.issued_to_name || "",
                    issued_to_email: a.issued_to_email || "",
                    organization: a.organization || "",
                    agent_seats: parseInt(a.agent_seats || "0", 10) || 0,
                    support_until: a.support_until || null,
                    rotate_key: a.rotate_key === "1",
                    totp_code: a.totp_code,
                  };
                  const res = await api("PUT", "/clients/" + encodeURIComponent(l.tenant_id) + "/product-license", body);
                  if (res.license_key) {
                    info("Nowy klucz licencji", h("p", {}, "Klucz zapisany — możesz go też później otworzyć przez „Podgląd klucza”."), h("div", { class: "secret mono" }, res.license_key));
                  }
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Edytuj")))),
          ), "Brak klientów."));
      } catch (e) {
        wrap.replaceChildren(h("p", { class: "err" }, e.message));
      }
    })();
    return h("section", { class: "card" }, h("h2", {}, "Licencje produktu (per klient)"), wrap);
  }

  async function viewAbout() {
    return loadInto(async () => {
      const about = await api("GET", "/about" + (state.contextTenant ? ("?tenant_id=" + encodeURIComponent(state.contextTenant)) : ""));
      const lic = about.license;
      const seatsLine = lic
        ? (lic.agents_used + " / " + (lic.agent_seats ? lic.agent_seats : "∞"))
        : ((about.agents_used != null) ? (about.agents_used + " / " + (about.agent_seats_total || "∞")) : "—");
      shell(h("div", { class: "stack" },
        moduleBanner("O programie",
          about.product + " · panel v" + (about.server_version || (state.me && state.me.version) || "—"),
          ["Licencja", "Agenty", "Moduły"],
          [h("a", { class: "btn sm", href: "#/agenci" }, "Agenci"),
           h("a", { class: "btn sm", href: "#/produkt" }, "O produkcie")]),
        h("section", { class: "card about-license" },
          h("h2", {}, "Licencja"),
          lic ? h("table", { class: "kv" }, h("tbody", {},
            h("tr", {}, h("th", {}, "Wystawiona dla"), h("td", {}, (lic.issued_to_name || "—") + (lic.issued_to_email ? " · " + lic.issued_to_email : ""))),
            h("tr", {}, h("th", {}, "Organizacja"), h("td", {}, lic.organization || lic.tenant_name || "—")),
            h("tr", {}, h("th", {}, "Klucz licencji"), h("td", { class: "mono" }, lic.license_key_masked || "—")),
            h("tr", {}, h("th", {}, "Moduły"), h("td", {}, (lic.modules || []).map((m) => m.charAt(0).toUpperCase() + m.slice(1)).join(", ") || "—")),
            h("tr", {}, h("th", {}, "Agenty"), h("td", {}, seatsLine)),
            h("tr", {}, h("th", {}, "Wsparcie do"), h("td", {}, lic.support_until || "—")),
            h("tr", {}, h("th", {}, "Status"), h("td", {}, h("span", { class: "badge " + (lic.status === "active" ? "ok" : "warn") }, lic.status || "—")))))
            : h("p", { class: "note" }, "Wybierz klienta w przełączniku kontekstu (MSP), aby zobaczyć licencję tenanta. Agenty łącznie: " + seatsLine),
          can("admin") ? h("p", { class: "row-actions" },
            lic && lic.tenant_id ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              try {
                if (!lic.key_revealable) {
                  info("Podgląd klucza", h("p", {}, "Brak zapisanej kopii klucza. Na stronie Agenci → Edytuj wygeneruj nowy klucz."));
                  return;
                }
                const a = await ask("Podgląd klucza", [{ text: "Pełny klucz AR-… zostanie pokazany." }, totpField], "Pokaż klucz");
                if (!a) return;
                const res = await api("POST", "/clients/" + encodeURIComponent(lic.tenant_id) + "/product-license/reveal", { totp_code: a.totp_code || "" });
                info("Klucz licencji", h("div", { class: "secret mono" }, res.license_key || "—"));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Podgląd klucza") : null,
            lic && lic.tenant_id ? h("a", { class: "btn sm primary", href: "/api/v1/clients/" + encodeURIComponent(lic.tenant_id) + "/agent-installer.msi", download: true }, "Pobierz MSI dla klienta") : null,
            lic && lic.tenant_id ? h("a", { class: "btn sm", href: "/api/v1/clients/" + encodeURIComponent(lic.tenant_id) + "/agent-installer.zip", download: true }, "Pobierz ZIP dla klienta") : null,
            h("a", { class: "btn sm", href: "#/agenci" }, "Zarządzaj licencjami / instalatorami")) : null),
        h("section", { class: "card" },
          h("h2", {}, "Zalogowany użytkownik"),
          h("p", {}, roleLabel() + " · " + ((state.me && (state.me.display_name || state.me.email)) || "—")))));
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
        const srv = `https://${location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname}:9443`;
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
            h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(t.used_by_agent_id) }, "Otwórz komputer"))));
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
    return h("section", { class: "card" }, h("h2", {}, "Legacy: tokeny jednorazowe (enroll)"), form,
      h("p", { class: "note" }, "Zastąpione kluczem produktu per klient. Tokeny nadal działają (compat). Preferuj LICENSE_KEY z karty licencji powyżej."),
      table(["Utworzono", "Klient", "Opis", "Wygasa", "Użyty przez", "Utworzył", "Status", ""], (r.tokens || []).map((t) => h("tr", {},
        h("td", {}, fmtDate(t.created_at)),
        h("td", {}, t.tenant),
        h("td", {}, t.description || "—"),
        h("td", {}, fmtDate(t.expires_at)),
        h("td", {}, t.used_at
          ? h("span", {}, t.used_by_hostname
            ? h("a", { class: "mono", href: "#/computers/" + encodeURIComponent(t.used_by_agent_id || "") }, t.used_by_hostname)
            : "—",
            h("div", { class: "muted" }, ago(t.used_at)))
          : "—"),
        h("td", { class: "muted" }, t.created_by),
        h("td", {}, st(t)),
        h("td", {}, tokenActions(t)))), "Brak tokenów."));
  }

  // ---------- Network module landing ----------
  function viewNetworkLanding() {
    return loadInto(async () => {
      const [overview, sitesRes, netflowRes, syslogRes, trapsRes] = await Promise.all([
        api("GET", "/dashboard/overview").catch(() => ({})),
        api("GET", "/network/sites").catch(() => ({ sites: [] })),
        api("GET", "/network/netflow?days=7").catch(() => ({ collector: {}, records: [] })),
        api("GET", "/network/syslog?limit=1").catch(() => ({ events: [] })),
        api("GET", "/network/traps").catch(() => ({ traps: [] })),
      ]);
      const net = overview.network || {};
      const siteN = (sitesRes.sites || []).length;
      const coll = netflowRes.collector || {};
      const collLine = (on, label, env) => on
        ? (label + ": aktywny (" + env + ")")
        : (label + ": wyłączony — " + env);
      const collectorCard = h("section", { class: "card" },
        h("h2", {}, "Kolektory na panelu"),
        h("p", { class: "note" },
          "Syslog, SNMP traps i NetFlow/IPFIX/sFlow to odbiorniki UDP/TCP na serwerze panelu — urządzenia sieciowe wysyłają tam telemetrię bez agenta na hoście docelowym. " +
          "Tenant netflow można wskazać przez " + (coll.tenant_env || "ARNET_NETFLOW_TENANT") + " lub dopasowanie CIDR lokalizacji."),
        h("ul", { class: "muted small", style: "margin:8px 0 0 18px;line-height:1.5" },
          h("li", {}, "Syslog: " + "ARNET_SYSLOG_LISTEN" + (syslogRes.events && syslogRes.events.length ? " · zdarzenia w bazie" : " · brak wpisów (sprawdź listener)")),
          h("li", {}, "SNMP traps: ARNET_SNMP_TRAP_*" + (trapsRes.traps && trapsRes.traps.length ? " · trapy w bazie" : " · brak wpisów (sprawdź listener)")),
          h("li", {}, collLine(!!coll.v5_enabled, "NetFlow v5", coll.env || "ARNET_NETFLOW_LISTEN")),
          h("li", {}, collLine(!!coll.ipfix_enabled, "IPFIX v10", coll.ipfix_env || "ARNET_IPFIX_LISTEN")),
          h("li", {}, collLine(!!coll.sflow_enabled, "sFlow v5", coll.sflow_env || "ARNET_SFLOW_LISTEN"))));
      shell(h("div", { class: "stack" },
        moduleBanner("Network",
          "Network: lokalizacje i mapa, discovery, checki, alerty oraz głęboka telemetria (syslog, traps, NetFlow, MIB).",
          ["Discovery", "Mapa", "Kolektory", "SNMP", "Alerty"],
          [h("a", { class: "btn sm primary", href: "#/siec" }, "Otwórz mapę sieci")]),
        nextSteps("Co dalej",
          "Otwórz mapę lokalizacji, skonfiguruj checki ICMP/TCP/SNMP, potem kolektory syslog/traps/NetFlow na panelu."),
        h("div", { class: "kpis" },
          kpiLink("#/siec", "Sieć / mapa", String(siteN), (net.up || 0) + " up · " + (net.down || 0) + " down", (net.down || 0) > 0 ? "hot" : "ok"),
          kpiLink("#/siec/netflow", "NetFlow", String((netflowRes.records || []).length), "agregaty 7 dni", coll.v5_enabled || coll.ipfix_enabled || coll.sflow_enabled ? "ok" : ""),
          kpiLink("#/siec/syslog", "Syslog", syslogRes.events && syslogRes.events.length ? "●" : "—", "komunikaty RFC 3164/5424", ""),
          kpiLink("#/siec/traps", "SNMP traps", trapsRes.traps && trapsRes.traps.length ? "●" : "—", "pułapki UDP", ""),
          kpiLink("#/siec/uptime-report", "Uptime", "7–30 dni", "raport dostępności", ""),
          kpiLink("#/siec/mib-browser", "MIB browser", "OID", "drzewo SMIv2 (JSON)", "")),
        collectorCard,
        moduleLanding("Network — przejścia",
          "Wybierz widok. Mapa i discovery: Sieć. Telemetria masowa: kolektory UDP na panelu (patrz wyżej).",
          [
            featureTile("#/siec", "Sieć", "Lokalizacje CIDR, mapa, discovery, checki ICMP/TCP/HTTP/SNMP, alerty"),
            featureTile("#/siec/netflow", "NetFlow / IPFIX / sFlow", "Agregaty ruchu, status kolektorów"),
            featureTile("#/siec/syslog", "Syslog", "Ostatnie komunikaty z urządzeń sieciowych"),
            featureTile("#/siec/traps", "SNMP traps", "Pułapki SNMP v1/v2c"),
            featureTile("#/siec/uptime-report", "Raport dostępności", "Procent uptime urządzeń z historii checków"),
            featureTile("#/siec/mib-browser", "MIB browser", "Przeglądarka OID (eksport JSON)"),
            featureTile("#/siec/port-maps", "Port mapping", "Mapowanie portów switchy"),
            featureTile("#/siec/snmpv3", "SNMP v3", "Dane USM na urządzeniach"),
            featureTile("#/raporty", "Raport sieci", "Eksport CSV/PDF network_uptime"),
          ])));
    });
  }

  // ---------- Sieć ----------
  function viewNetwork() {
    return loadInto(async () => {
      const [sites, devices, alerts, agentsRes, discovery, netTree] = await Promise.all([
        api("GET", "/network/sites"),
        api("GET", "/network/devices?include=check_summary"),
        api("GET", "/network/alerts"),
        api("GET", "/agents").catch(() => ({ agents: [] })),
        api("GET", "/network/discovery").catch(() => ({ agents_with_agent: [], hosts_without_agent: [] })),
        api("GET", "/network/tree").catch(() => ({ sites: [], maps_private: [], maps_public: [] })),
      ]);
      const siteList = sites.sites || [];
      const routeParts = state.route.split("?")[0].split("/").filter(Boolean);
      const atlasMode = (() => {
        const q = new URLSearchParams((location.hash.split("?")[1] || ""));
        const v = (q.get("atlas") || "urzadzenia").toLowerCase();
        return ["urzadzenia", "uzytkownicy", "zasoby"].includes(v) ? v : "urzadzenia";
      })();
      const selected = (routeParts[1] && /^[0-9a-f-]{36}$/i.test(routeParts[1]) ? routeParts[1] : "") || (siteList[0] && siteList[0].id) || "";
      const siteTabRaw = (routeParts[2] || "mapa").toLowerCase();
      const siteTab = ["mapa", "lista", "agenty", "sprzet", "historia", "bezpieczenstwo"].includes(siteTabRaw) ? siteTabRaw : "mapa";
      let atlasUsers = [];
      let atlasAssets = [];
      let atlasPresence = {}; // accountKey → { logged_on, hostname, online, session_state }
      if (atlasMode === "uzytkownicy") {
        try {
          const [ar, hu] = await Promise.all([
            api("GET", "/activity/accounts").catch(() => ({ accounts: [] })),
            api("GET", "/host-users").catch(() => ({ primaries: [], users: [] })),
          ]);
          atlasUsers = ar.accounts || ar.items || [];
          const hosts = hu.primaries || hu.users || [];
          hosts.forEach((u) => {
            const k = (typeof accountKey === "function" ? accountKey(u.account || u.name || "") : String(u.account || u.name || "").toLowerCase());
            if (!k) return;
            const prev = atlasPresence[k];
            if (!prev || (u.logged_on && !prev.logged_on) || (u.online && !prev.online)) {
              atlasPresence[k] = {
                logged_on: !!u.logged_on,
                online: !!u.online,
                hostname: u.hostname || "",
                session_state: u.session_state || "",
                is_admin: !!u.is_admin,
              };
            }
          });
        } catch (_) { atlasUsers = []; }
      }
      if (atlasMode === "zasoby") {
        try {
          const ar = await api("GET", "/assets");
          atlasAssets = ar.assets || [];
        } catch (_) { atlasAssets = []; }
      }
      let map = { devices: [], layout: {} };
      let workspace = null;
      if (selected) {
        try { map = await api("GET", "/network/sites/" + selected + "/map"); } catch (_) { /* ignore */ }
        if (siteTab === "agenty" || siteTab === "sprzet" || siteTab === "historia" || siteTab === "bezpieczenstwo") {
          try { workspace = await api("GET", "/network/sites/" + selected + "/workspace"); } catch (_) { workspace = null; }
        }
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
          { name: "ip", label: "Adres IP / DNS", placeholder: "192.168.10.1" },
          { name: "hostname", label: "Hostname / DNS", placeholder: "gw-biuro" },
          { name: "device_type", label: "Typ", options: [
            ["unknown", "unknown"], ["host", "host"], ["server", "server"], ["router", "router"],
            ["firewall", "firewall"], ["switch", "switch"], ["printer", "printer"], ["nas", "nas"],
            ["ap", "ap"], ["camera", "camera"], ["ups", "ups"],
          ], value: "host" },
          { name: "importance", label: "Ważność", options: [
            ["critical", "Krytyczna"], ["important", "Ważna"], ["normal", "Normalna"], ["low", "Niska"],
          ], value: "normal" },
          { name: "is_server", label: "Flaga Server", options: [["0", "Nie"], ["1", "Tak"]], value: "0" },
          { name: "is_router", label: "Flaga Router", options: [["0", "Nie"], ["1", "Tak"]], value: "0" },
          totpField,
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/network/devices", {
            site_id: selected, ip: a.ip, hostname: a.hostname || "",
            device_type: a.device_type || "host",
            importance: a.importance || "normal",
            is_server: a.is_server === "1",
            is_router: a.is_router === "1",
            totp_code: a.totp_code,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj urządzenie") : null;
      const siteRows = siteList.map((s) => h("tr", { class: s.id === selected ? "active-row" : "" },
        h("td", {}, h("a", { href: "#/siec/" + s.id }, s.name),
          h("div", { class: "atlas-badges-wrap" }, atlasStatusBadges(s))),
        h("td", {}, s.branch || "—"), h("td", { class: "mono" }, (s.cidrs || []).join(", ") || "—"),
        h("td", {}, String(s.up_count != null ? s.up_count : 0) + " / " + String(s.device_count != null ? s.device_count : 0)),
        h("td", {}, String(s.open_alerts || 0)),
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
          } }, "Sonda") : null,
          can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const a = await ask("Wykryj serwisy — lokalizacja " + s.name, [
              { text: "Skanuje typowe porty (tcp_services) na urządzeniach up/unknown (domyślnie do 20, równolegle, limit czasu ~55 s) i tworzy checki + chipy na mapie." },
              totpField,
            ], "Wykryj");
            if (!a) return;
            try {
              const r = await api("POST", "/network/sites/" + encodeURIComponent(s.id) + "/detect-services", {
                totp_code: a.totp_code || "", limit: 20,
              });
              info("Wykrywanie serwisów · " + s.name,
                h("p", {}, "Urządzenia: " + (r.devices || 0) + (r.queued && r.queued !== r.devices ? " / " + r.queued : "") +
                  " · otwarte: " + (r.open || 0) +
                  " · checków +" + (r.created || 0) + " / ~" + (r.updated || 0)),
                r.truncated ? h("p", { class: "muted" }, "Skan przerwany limitem czasu — odśwież i uruchom ponownie, by objąć kolejne hosty.") : null);
              render();
            } catch (e) {
              const msg = e.status === 502 || e.status === 504
                ? "Skan lokalizacji przekroczył limit proxy — spróbuj ponownie (skrócony limit) albo wykrywaj serwisy per urządzenie."
                : e.message;
              info("Błąd", h("p", { class: "err" }, msg));
            }
          } }, "Wykryj serwisy") : null,
          can("admin") ? h("button", { class: "btn sm danger", onclick: async () => {
            const a = await ask("Usuń lokalizację " + s.name, [
              { text: "Usunie urządzenia, checki, alerty i mapę (CASCADE)." },
              { name: "confirm", label: "Wpisz nazwę lokalizacji", placeholder: s.name },
              totpField,
            ], "Usuń");
            if (!a) return;
            if ((a.confirm || "").trim() !== s.name) { info("Anulowano", h("p", { class: "err" }, "Nazwa nie zgadza się.")); return; }
            try {
              await api("DELETE", "/network/sites/" + encodeURIComponent(s.id), { totp_code: a.totp_code || "" });
              location.hash = "#/siec";
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Usuń") : null))));
      const mapNodes = {};
      const mapDevs = map.devices || [];
      const canEditMap = can("operator") && !!selected;
      const GRID = 5; // percent — matches CSS background grid
      const snap = (v, min, max) => {
        const s = Math.round(v / GRID) * GRID;
        return Math.max(min, Math.min(max, s));
      };
      const isGateway = (d) => {
        const ip = String(d.ip || "");
        return d.device_type === "router" || /^gateway$/i.test(d.hostname || "") || /\.1$/.test(ip);
      };
      const sameSubnet24 = (a, b) => {
        const pa = String(a || "").split("."), pb = String(b || "").split(".");
        return pa.length === 4 && pb.length === 4 && pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2];
      };
      const gateways = mapDevs.filter(isGateway);
      const mapCompactDefault = mapDevs.length >= 10;
      let mapCompact = mapCompactDefault;
      let mapZoom = mapDevs.length >= 18 ? 0.85 : (mapDevs.length >= 12 ? 0.92 : 1);
      const layoutOnGrid = (devs) => {
        const gws = devs.filter(isGateway);
        const hosts = devs.filter((d) => !isGateway(d));
        const out = {};
        const n = hosts.length;
        // Adaptive grid: fewer columns + taller rows → less label collision.
        const cols = Math.max(3, Math.min(7, Math.ceil(Math.sqrt(Math.max(1, n) * 1.1))));
        const rows = Math.max(1, Math.ceil(n / cols));
        gws.forEach((d, i) => {
          const gn = gws.length;
          const x = gn === 1 ? 50 : snap(20 + (i * 60) / Math.max(1, gn - 1), 12, 88);
          out[d.id] = { x, y: 12 };
        });
        hosts.forEach((d, i) => {
          const col = i % cols;
          const row = Math.floor(i / cols);
          const x = cols <= 1 ? 50 : snap(10 + (col / (cols - 1)) * 80, 6, 94);
          const y = rows <= 1 ? 55 : snap(28 + (row / Math.max(1, rows - 1)) * 60, 22, 92);
          out[d.id] = { x, y };
        });
        return out;
      };
      const layoutRadial = (devs) => {
        const gws = devs.filter(isGateway);
        const hosts = devs.filter((d) => !isGateway(d));
        const out = {};
        const gwCenter = { x: 50, y: 18 };
        gws.forEach((d, i) => {
          const gn = gws.length;
          out[d.id] = gn === 1
            ? { ...gwCenter }
            : { x: snap(28 + (i * 44) / Math.max(1, gn - 1), 14, 86), y: 14 };
        });
        const n = hosts.length;
        if (!n) return out;
        // Cluster rings around gateway: infra (switch/nas/printer) inner, hosts outer.
        const infra = [];
        const rest = [];
        hosts.forEach((d) => {
          const t = String(d.device_type || d.group || "").toLowerCase();
          if (/switch|nas|printer|firewall|router|ap|ups|camera|server/.test(t)) infra.push(d);
          else rest.push(d);
        });
        const placeRing = (list, radiusPct, yBias) => {
          const m = list.length;
          if (!m) return;
          list.forEach((d, i) => {
            const angle = (-Math.PI * 0.85) + (Math.PI * 1.7) * (m === 1 ? 0.5 : (i / (m - 1)));
            const x = snap(50 + Math.cos(angle) * radiusPct, 6, 94);
            const y = snap(yBias + Math.sin(angle) * (radiusPct * 0.72), 20, 94);
            out[d.id] = { x, y };
          });
        };
        placeRing(infra, Math.min(28, 14 + infra.length), 42);
        placeRing(rest, Math.min(42, 26 + Math.ceil(rest.length / 4) * 2), 58);
        return out;
      };
      const layoutTooDense = (nodes, ids) => {
        if (ids.length < 6) return false;
        let close = 0;
        for (let i = 0; i < ids.length; i++) {
          const a = nodes[ids[i]];
          if (!a) continue;
          for (let j = i + 1; j < ids.length; j++) {
            const b = nodes[ids[j]];
            if (!b) continue;
            const dx = a.x - b.x, dy = a.y - b.y;
            if ((dx * dx + dy * dy) < 8 * 8) close++;
          }
        }
        return close > ids.length * 0.35;
      };
      const autoGrid = mapDevs.length >= 8 ? layoutRadial(mapDevs) : layoutOnGrid(mapDevs);
      const hasSaved = mapDevs.some((d) => layout[d.id] && layout[d.id].x != null && layout[d.id].y != null);
      mapDevs.forEach((d) => {
        const saved = layout[d.id] || {};
        if (hasSaved && saved.x != null && saved.y != null) {
          mapNodes[d.id] = { x: snap(saved.x, 5, 95), y: snap(saved.y, 5, 95) };
        } else if (autoGrid[d.id]) {
          mapNodes[d.id] = autoGrid[d.id];
        } else {
          mapNodes[d.id] = { x: 50, y: 50 };
        }
      });
      // Saved layouts that pack nodes on top of each other → fall back to fresh auto layout.
      if (hasSaved && layoutTooDense(mapNodes, mapDevs.map((d) => d.id))) {
        Object.keys(autoGrid).forEach((id) => { mapNodes[id] = autoGrid[id]; });
      }
      const linkPairs = (() => {
        const pairs = [];
        const seen = new Set();
        // Sparse links: only gateway→host (no host–host). Cap spokes when very dense.
        const maxSpokes = mapDevs.length > 24 ? 24 : 999;
        let spoke = 0;
        mapDevs.forEach((d) => {
          if (isGateway(d)) return;
          if (spoke >= maxSpokes) return;
          let gw = gateways.find((g) => sameSubnet24(g.ip, d.ip));
          if (!gw && gateways.length) gw = gateways[0];
          if (!gw) return;
          const key = gw.id < d.id ? gw.id + "|" + d.id : d.id + "|" + gw.id;
          if (seen.has(key)) return;
          seen.add(key);
          spoke++;
          pairs.push({ from: gw.id, to: d.id, down: d.status === "down" || gw.status === "down", agent: !!(d.has_agent || gw.has_agent) });
        });
        for (let i = 0; i < gateways.length; i++) {
          for (let j = i + 1; j < gateways.length; j++) {
            pairs.push({ from: gateways[i].id, to: gateways[j].id, down: false, agent: false });
          }
        }
        return pairs;
      })();
      const svgNS = "http://www.w3.org/2000/svg";
      const linksEl = document.createElementNS(svgNS, "svg");
      linksEl.setAttribute("class", "net-links");
      linksEl.setAttribute("viewBox", "0 0 100 100");
      linksEl.setAttribute("preserveAspectRatio", "none");
      const lineEls = {};
      linkPairs.forEach((p) => {
        const line = document.createElementNS(svgNS, "line");
        line.setAttribute("class", "net-link" + (p.down ? " down" : "") + (p.agent ? " agent" : ""));
        line.setAttribute("data-from", p.from);
        line.setAttribute("data-to", p.to);
        linksEl.appendChild(line);
        lineEls[p.from + "|" + p.to] = line;
      });
      const redrawLinks = () => {
        linkPairs.forEach((p) => {
          const a = mapNodes[p.from], b = mapNodes[p.to];
          const line = lineEls[p.from + "|" + p.to];
          if (!a || !b || !line) return;
          line.setAttribute("x1", String(a.x));
          line.setAttribute("y1", String(a.y));
          line.setAttribute("x2", String(b.x));
          line.setAttribute("y2", String(b.y));
        });
      };
      const applyNodePos = (el, pos) => {
        if (!el || !pos) return;
        el.style.left = pos.x + "%";
        el.style.top = pos.y + "%";
      };
      const nodeEls = {};
      const mapBox = h("div", {
        class: "net-map" + (canEditMap ? "" : " readonly") + (mapCompact ? " compact" : ""),
        style: "--map-zoom:" + mapZoom,
      });
      let mapTools = { tools: [] };
      try { mapTools = await api("GET", "/network/map-tools"); } catch (_) { /* ignore */ }
      const applyMapChrome = () => {
        mapBox.classList.toggle("compact", mapCompact);
        mapBox.style.setProperty("--map-zoom", String(mapZoom));
      };
      const runMapTool = async (tool, device) => {
        const ip = device.ip || "";
        const host = deviceDisplayName(device) || ip;
        const fill = (s) => String(s || "")
          .replaceAll("{ip}", ip)
          .replaceAll("{hostname}", host)
          .replaceAll("{id}", device.id || "");
        if (tool.tool_kind === "url") {
          const url = fill(tool.url_template);
          if (url) window.open(url, "_blank", "noopener");
          return;
        }
        if (tool.tool_kind === "builtin") {
          if (tool.builtin_action === "run_icmp" && can("operator")) {
            try {
              await api("POST", "/network/devices/" + encodeURIComponent(device.id) + "/checks", {
                kind: "icmp", name: "PING (map tool)", params: {}, interval_sec: 60, totp_code: "",
              });
              info("Map tool", h("p", {}, "Dodano check ICMP dla " + host));
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            return;
          }
          if (tool.builtin_action === "rdp_hint") {
            info("RDP", h("p", {}, "mstsc /v:" + (ip || host)), h("p", { class: "muted" }, "Lub użyj Pulpitu zdalnego Ar-Net na hoście z agentem."));
            return;
          }
        }
        if (tool.tool_kind === "script" && tool.script_slug) {
          info("Skrypt", h("p", {}, "Slug: " + tool.script_slug + " · uruchom z biblioteki skryptów na powiązanym agencie."));
        }
      };
      const showMapToolMenu = (ev, device) => {
        ev.preventDefault();
        const tools = mapTools.tools || [];
        if (!tools.length) {
          info("Narzędzia mapy", h("p", {}, "Brak zdefiniowanych narzędzi kontekstowych."));
          return;
        }
        info("Narzędzia · " + deviceDisplayName(device),
          h("div", { class: "stack" },
            h("p", { class: "muted" }, (device.ip || "—") + " · PPM menu Wave 5"),
            ...tools.map((t) => h("button", {
              class: "btn sm", type: "button", style: "display:block;width:100%;text-align:left",
              onclick: () => runMapTool(t, device),
            }, t.name || t.tool_kind))));
      };
      const rebuildNodeContent = (node, d) => {
        while (node.firstChild) node.removeChild(node.firstChild);
        node.appendChild(deviceIconEl(d, { map: true, class: mapCompact ? "map-sm" : "" }));
        mapNodeMeta(d, { compact: mapCompact }).forEach((el) => node.appendChild(el));
      };
      if (mapDevs.length) {
        mapBox.appendChild(linksEl);
        mapDevs.forEach((d) => {
          const pos = mapNodes[d.id];
          const gw = isGateway(d);
          const down = d.status === "down";
          const lat = latencyLabel(d);
          const titleBits = [
            deviceDisplayName(d),
            d.ip && d.ip !== deviceDisplayName(d) ? d.ip : "",
            d.group || d.device_type || "",
            lat || "",
            gw ? "gateway" : "",
            d.has_agent ? "agent" : "bez agenta",
            "klik = właściwości",
            canEditMap ? "przeciągnij" : "",
            "PPM = narzędzia",
          ].filter(Boolean);
          const node = h("div", {
            class: "net-node" + (d.has_agent ? " has-agent" : "") + (gw ? " gateway" : "") + (down ? " down" : "") + (canEditMap ? "" : " locked") + (mapCompact ? " mini" : ""),
            "data-id": d.id,
            title: titleBits.join(" · "),
            style: `left:${pos.x}%;top:${pos.y}%`,
            oncontextmenu: (ev) => showMapToolMenu(ev, d),
            ondblclick: (ev) => { ev.preventDefault(); openNetworkDevice(d); },
          });
          rebuildNodeContent(node, d);
          nodeEls[d.id] = node;
          mapBox.appendChild(node);
        });
        redrawLinks();
      } else {
        mapBox.appendChild(h("div", { class: "net-map-empty" },
          h("p", {}, "Mapa jest pusta — brak urządzeń w tej lokalizacji."),
          h("p", { class: "muted" }, "Dodaj lokalizację z CIDR (automatycznie pojawia się gateway .1), uruchom ", h("b", {}, "Sondę"), " z przypisanym agentem albo ", h("b", {}, "Dodaj urządzenie"), " ręcznie.")));
      }
      if (mapDevs.length) {
        let drag = null;
        const byId = Object.fromEntries(mapDevs.map((d) => [d.id, d]));
        const clampPos = (clientX, clientY) => {
          const box = mapBox.getBoundingClientRect();
          if (box.width < 1 || box.height < 1) return null;
          return {
            x: snap(((clientX - box.left) / box.width) * 100, 5, 95),
            y: snap(((clientY - box.top) / box.height) * 100, 5, 95),
          };
        };
        mapBox.addEventListener("pointerdown", (ev) => {
          if (ev.button != null && ev.button !== 0) return;
          const node = ev.target.closest(".net-node");
          if (!node || !mapBox.contains(node)) return;
          const id = node.getAttribute("data-id");
          if (canEditMap) {
            ev.preventDefault();
            node.setPointerCapture(ev.pointerId);
            drag = { el: node, id, moved: false, x0: ev.clientX, y0: ev.clientY };
            node.classList.add("dragging");
          } else {
            drag = { el: node, id, moved: false, clickOnly: true };
          }
        });
        mapBox.addEventListener("pointermove", (ev) => {
          if (!drag || drag.clickOnly) return;
          const dx = Math.abs(ev.clientX - (drag.x0 || 0));
          const dy = Math.abs(ev.clientY - (drag.y0 || 0));
          if (dx < 4 && dy < 4 && !drag.moved) return;
          const pos = clampPos(ev.clientX, ev.clientY);
          if (!pos || !drag.id) return;
          drag.moved = true;
          mapNodes[drag.id] = pos;
          applyNodePos(drag.el, pos);
          redrawLinks();
          mapBox.classList.add("dirty");
        });
        const endDrag = (ev) => {
          if (!drag) return;
          const id = drag.id;
          const moved = drag.moved;
          drag.el.classList.remove("dragging");
          drag = null;
          if (!moved && id && byId[id]) openNetworkDevice(byId[id]);
        };
        mapBox.addEventListener("pointerup", endDrag);
        mapBox.addEventListener("pointercancel", () => { if (drag) { drag.el.classList.remove("dragging"); drag = null; } });
        mapBox.addEventListener("lostpointercapture", () => { /* pointerup handles click */ });
      }
      const saveMap = canEditMap ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        try {
          await api("PUT", "/network/sites/" + selected + "/map", { nodes: mapNodes });
          mapBox.classList.remove("dirty");
          info("Mapa", h("p", {}, "Układ zapisany."));
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz układ mapy") : null;
      const refreshMapPositions = () => {
        Object.keys(mapNodes).forEach((id) => {
          if (nodeEls[id]) applyNodePos(nodeEls[id], mapNodes[id]);
        });
        redrawLinks();
        mapBox.classList.add("dirty");
      };
      const gridLayoutBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Gateway u góry, hosty w rzędach", onclick: () => {
        const next = layoutOnGrid(mapDevs);
        Object.keys(next).forEach((id) => { mapNodes[id] = next[id]; });
        refreshMapPositions();
      } }, "Siatka") : null;
      const radialLayoutBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Klaster radialny wokół gateway (infra bliżej)", onclick: () => {
        const next = layoutRadial(mapDevs);
        Object.keys(next).forEach((id) => { mapNodes[id] = next[id]; });
        refreshMapPositions();
      } }, "Radial") : null;
      const alignHBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Wyrównaj węzły w poziomie (średnia Y)", onclick: () => {
        const ys = Object.values(mapNodes).map((p) => p.y);
        if (!ys.length) return;
        const y = snap(ys.reduce((a, b) => a + b, 0) / ys.length, 5, 95);
        Object.keys(mapNodes).forEach((id) => { mapNodes[id] = { x: mapNodes[id].x, y }; });
        refreshMapPositions();
      } }, "Wyrównaj ↔") : null;
      const alignVBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Wyrównaj węzły w pionie (średnia X)", onclick: () => {
        const xs = Object.values(mapNodes).map((p) => p.x);
        if (!xs.length) return;
        const x = snap(xs.reduce((a, b) => a + b, 0) / xs.length, 5, 95);
        Object.keys(mapNodes).forEach((id) => { mapNodes[id] = { x, y: mapNodes[id].y }; });
        refreshMapPositions();
      } }, "Wyrównaj ↕") : null;
      const centerMapBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Wyśrodkuj układ względem 50/50", onclick: () => {
        const ids = Object.keys(mapNodes);
        if (!ids.length) return;
        const xs = ids.map((id) => mapNodes[id].x);
        const ys = ids.map((id) => mapNodes[id].y);
        const cx = xs.reduce((a, b) => a + b, 0) / xs.length;
        const cy = ys.reduce((a, b) => a + b, 0) / ys.length;
        ids.forEach((id) => {
          mapNodes[id] = {
            x: snap(mapNodes[id].x + (50 - cx), 5, 95),
            y: snap(mapNodes[id].y + (50 - cy), 5, 95),
          };
        });
        refreshMapPositions();
      } }, "Wyśrodkuj") : null;
      const compactMapBtn = canEditMap && mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Rozłóż węzły (więcej odstępu)", onclick: () => {
        Object.keys(mapNodes).forEach((id) => {
          const p = mapNodes[id];
          mapNodes[id] = {
            x: snap(50 + (p.x - 50) * 1.28, 5, 95),
            y: snap(50 + (p.y - 50) * 1.28, 5, 95),
          };
        });
        refreshMapPositions();
      } }, "Rozłóż") : null;
      const miniNodesBtn = mapDevs.length ? h("button", {
        class: "btn sm" + (mapCompact ? " primary" : ""),
        type: "button",
        title: "Miniatury: tylko ikona + krótka nazwa (IP/latency w podpowiedzi)",
        onclick: () => {
          mapCompact = !mapCompact;
          mapDevs.forEach((d) => {
            const el = nodeEls[d.id];
            if (!el) return;
            el.classList.toggle("mini", mapCompact);
            rebuildNodeContent(el, d);
          });
          applyMapChrome();
          miniNodesBtn.classList.toggle("primary", mapCompact);
        },
      }, mapCompact ? "Mini ON" : "Mini") : null;
      const zoomOutBtn = mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Pomniejsz mapę", onclick: () => {
        mapZoom = Math.max(0.65, Math.round((mapZoom - 0.08) * 100) / 100);
        applyMapChrome();
      } }, "−") : null;
      const zoomInBtn = mapDevs.length ? h("button", { class: "btn sm", type: "button", title: "Powiększ mapę", onclick: () => {
        mapZoom = Math.min(1.25, Math.round((mapZoom + 0.08) * 100) / 100);
        applyMapChrome();
      } }, "+") : null;
      const discAgents = discovery.agents_with_agent || [];
      const discMissing = (discovery.hosts_without_agent || []).filter((d) => !selected || d.site_id === selected);
      const host = location.hostname.includes(":") ? "[" + location.hostname + "]" : location.hostname;
      const srv = `https://${host}:9443`;
      const atlasModeTabs = h("nav", { class: "tabs atlas-root-tabs", role: "tablist" },
        [["urzadzenia", "Urządzenia"], ["uzytkownicy", "Użytkownicy"], ["zasoby", "Zasoby"]].map(([id, label]) =>
          h("a", {
            class: "tab" + (atlasMode === id ? " active" : ""),
            href: "#/siec?atlas=" + id,
            role: "tab",
            "aria-selected": atlasMode === id ? "true" : "false",
          }, label)));
      shell(h("div", { class: "stack" },
        moduleBanner("Network · Sieć",
          "Moduł Network: lokalizacje (oddziały/CIDR), discovery, mapa interaktywna, checki (PING/TCP/HTTP/SNMP), trendy ifIn/ifOut, alerty. SNMP v3 / traps / NetFlow — wdrażane.",
          ["Discovery", "Mapa", "Checki", "SNMP", "Alerty"],
          [create, addDev,
           h("a", { class: "btn sm", href: "#/network" }, "Centrum modułu"),
           h("a", { class: "btn sm", href: "#/raporty" }, "Raport sieci")].filter(Boolean)),
        atlasModeTabs,
        atlasMode === "uzytkownicy" ? (() => {
          const q = (_atlasUsersQ || "").trim().toLowerCase();
          const enriched = atlasUsers.map((u) => {
            const acct = u.account || u.username || u.name || "";
            const k = (typeof accountKey === "function" ? accountKey(acct) : String(acct).toLowerCase());
            const pres = atlasPresence[k] || {};
            const domain = (acct.includes("\\") ? acct.split("\\")[0] : (acct.includes("@") ? acct.split("@")[1] : "LOKALNE")) || "LOKALNE";
            return { u, acct, k, pres, domain: String(domain).toUpperCase() };
          }).filter((row) => {
            if (!q) return true;
            const hay = [row.acct, row.domain, row.pres.hostname, row.u.active_ms].join(" ").toLowerCase();
            return hay.includes(q);
          });
          const byDomain = {};
          const order = [];
          enriched.forEach((row) => {
            if (!byDomain[row.domain]) { byDomain[row.domain] = []; order.push(row.domain); }
            byDomain[row.domain].push(row);
          });
          order.sort((a, b) => a.localeCompare(b, "pl"));
          const loggedN = enriched.filter((r) => r.pres.logged_on).length;
          return h("section", { class: "card" },
            h("h2", {}, "Atlas · Użytkownicy"),
            h("p", { class: "note" }, "Activity + obecność z agentów (host-users). Pełny moduł: ", h("a", { href: "#/users/konta" }, "#/users")),
            h("div", { class: "filter-row atlas-filter" },
              h("input", {
                type: "search", class: "search", placeholder: "Szukaj konta / domeny / hosta…",
                value: _atlasUsersQ,
                oninput: (ev) => { _atlasUsersQ = ev.target.value; render(); },
              }),
              h("span", { class: "badge ok" }, "Zalogowani " + loggedN),
              h("span", { class: "muted" }, enriched.length + " / " + atlasUsers.length)),
            order.length ? order.map((dom) => h("div", { class: "atlas-branch" },
              h("div", { class: "atlas-branch-title muted" }, dom + " · " + byDomain[dom].length),
              table(["Konto", "Obecność", "Host", "Aktywność (ms)", ""],
                byDomain[dom].slice(0, 120).map((row) => h("tr", {},
                  h("td", {}, h("a", { href: "#/users/uzytkownik/" + encodeURIComponent(row.acct) }, row.acct),
                    row.pres.is_admin ? " " : null,
                    row.pres.is_admin ? h("span", { class: "badge warn" }, "admin") : null),
                  h("td", {}, row.pres.logged_on
                    ? h("span", { class: "badge ok" }, row.pres.session_state || "zalogowany")
                    : h("span", { class: "muted" }, "—")),
                  h("td", { class: "mono" }, row.pres.hostname || "—"),
                  h("td", { class: "mono" }, row.u.active_ms != null ? String(row.u.active_ms) : "—"),
                  h("td", {}, h("a", { class: "btn sm", href: "#/users/podsumowanie?account=" + encodeURIComponent(row.acct) }, "Activity")))),
                null))) : h("p", { class: "empty" }, q ? "Brak wyników wyszukiwania." : "Brak kont Activity w zakresie."));
        })() : null,
        atlasMode === "zasoby" ? (() => {
          const q = (_atlasAssetsQ || "").trim().toLowerCase();
          const filtered = atlasAssets.filter((a) => {
            if (!q) return true;
            const hay = [a.name, a.category, a.serial, a.location, a.owner, a.status].join(" ").toLowerCase();
            return hay.includes(q);
          });
          const byLoc = {};
          const order = [];
          filtered.forEach((a) => {
            const loc = (a.location || "").trim() || "Bez lokalizacji";
            if (!byLoc[loc]) { byLoc[loc] = []; order.push(loc); }
            byLoc[loc].push(a);
          });
          order.sort((a, b) => a.localeCompare(b, "pl"));
          return h("section", { class: "card" },
            h("h2", {}, "Atlas · Zasoby"),
            h("p", { class: "note" }, "Ewidencja CMDB pogrupowana po lokalizacji — pełny rejestr: ", h("a", { href: "#/assets" }, "#/assets")),
            h("div", { class: "filter-row atlas-filter" },
              h("input", {
                type: "search", class: "search", placeholder: "Szukaj nazwy / S/N / lokalizacji / właściciela…",
                value: _atlasAssetsQ,
                oninput: (ev) => { _atlasAssetsQ = ev.target.value; render(); },
              }),
              h("span", { class: "muted" }, filtered.length + " / " + atlasAssets.length + " · " + order.length + " lokalizacji")),
            order.length ? order.map((loc) => h("div", { class: "atlas-branch" },
              h("div", { class: "atlas-branch-title muted" }, loc + " · " + byLoc[loc].length),
              table(["Nazwa", "Kategoria", "S/N", "Właściciel", "Status", ""],
                byLoc[loc].slice(0, 120).map((a) => h("tr", {},
                  h("td", {}, h("a", { href: "#/assets/" + encodeURIComponent(a.id) }, a.name || "—")),
                  h("td", {}, a.category || "—"),
                  h("td", { class: "mono" }, a.serial || "—"),
                  h("td", {}, a.owner || "—"),
                  h("td", {}, a.status || "—"),
                  h("td", {}, h("a", { class: "btn sm", href: "#/assets/" + encodeURIComponent(a.id) }, "Otwórz")))),
                null))) : h("p", { class: "empty" }, q ? "Brak wyników wyszukiwania." : "Brak zasobów (wybierz kontekst klienta, jeśli Atlas MSP)."));
        })() : null,
        atlasMode === "urzadzenia" ? h("section", { class: "card" }, h("h2", {}, "Lokalizacje"),
          h("p", { class: "note" }, "Odkrywanie ciągłe: panel/agent skanuje cały CIDR (nie tylko znane IP), domyślnie co 5 min. Badge’e: niebieski=up · pomarańczowy=unknown · czerwony=down."),
          table(["Nazwa", "Oddział", "CIDR", "Up / wszystkie", "Alerty", "Sonda", "Ostatni skan", "Status", ""], siteRows, "Brak lokalizacji — dodaj pierwszą."),
          siteList.length ? h("div", { class: "atlas-tree mt" },
            h("h3", {}, "Atlas · Oddziały"),
            (() => {
              const byBranch = {};
              const order = [];
              siteList.forEach((s) => {
                const br = (s.branch || "").trim() || "Bez oddziału";
                if (!byBranch[br]) { byBranch[br] = []; order.push(br); }
                byBranch[br].push(s);
              });
              order.sort((a, b) => a.localeCompare(b, "pl"));
              return order.map((br) => h("div", { class: "atlas-branch" },
                h("div", { class: "atlas-branch-title muted" }, br + " · " + byBranch[br].length),
                ...byBranch[br].map((s) => h("a", {
                  class: "atlas-tree-row" + (s.id === selected ? " active" : ""),
                  href: "#/siec/" + encodeURIComponent(s.id) + "?atlas=urzadzenia",
                },
                  h("span", { class: "atlas-tree-name" }, s.name),
                  atlasStatusBadges(s)))));
            })()) : null) : null,
        atlasMode === "urzadzenia" ? h("p", { class: "row-actions" },
          h("a", { class: "btn sm", href: "#/siec/mapy" }, "Mapy / smart"),
          h("a", { class: "btn sm", href: "#/siec/mapy" }, "Podłączone agenty · Brak agenta")) : null,
        atlasMode === "urzadzenia" && selected ? h("nav", { class: "tabs site-workspace-tabs", role: "tablist" },
          [["mapa", "Mapa"], ["lista", "Lista"], ["agenty", "Agenty"], ["sprzet", "Sprzęt"], ["historia", "Historia"], ["bezpieczenstwo", "Bezpieczeństwo"]].map(([id, label]) =>
            h("a", {
              class: "tab" + (siteTab === id ? " active" : ""),
              href: "#/siec/" + encodeURIComponent(selected) + (id === "mapa" ? "" : "/" + id),
              role: "tab",
              "aria-selected": siteTab === id ? "true" : "false",
            }, label))) : null,
        atlasMode === "urzadzenia" && siteTab === "mapa" ? h("section", { class: "card mt" }, h("h2", {}, "Mapa", h("span", { class: "net-map-toolbar" },
          gridLayoutBtn, radialLayoutBtn, alignHBtn, alignVBtn, centerMapBtn, compactMapBtn, miniNodesBtn, zoomOutBtn, zoomInBtn, saveMap)), mapBox,
          h("p", { class: "note" }, canEditMap
            ? "Linie = gateway → host. Mini = kompaktowe węzły. Toolbar: Siatka · Radial · Rozłóż · Mini · ± zoom · Zapisz."
            : "Podgląd mapy (tylko odczyt). Miniatury i zoom dostępne bez edycji. Zielona obwódka = agent.")) : null,
        atlasMode === "urzadzenia" && siteTab === "mapa" ? h("section", { class: "card mt" }, h("h2", {}, "Discovery — agenci vs hosty bez agenta"),
          h("p", { class: "muted" }, "Porównanie agentów zapisanych w panelu z hostami odkrytymi w lokalizacjach (sonda / ręczne IP). Na hostach bez agenta zainstaluj MSI z zakładki Agenci."),
          h("div", { class: "cols" },
            h("div", {},
              h("h3", {}, `Agenci zainstalowani (${discAgents.length})`),
              table(["Host", "IP", "Status", "Wersja"], discAgents.map((a) => h("tr", {},
                h("td", {}, a.hostname || "—"), h("td", { class: "mono" }, a.last_ip || "—"),
                h("td", {}, a.online ? h("span", { class: "badge ok" }, "online") : h("span", { class: "badge" }, a.status || "offline")),
                h("td", { class: "mono" }, a.agent_version || "—"))), "Brak agentów.", true)),
            h("div", {},
              h("h3", {}, `Hosty bez agenta (${discMissing.length})`),
              table(["IP", "Host", "Lokalizacja", "Status", ""], discMissing.map((d) => h("tr", {},
                h("td", { class: "mono" }, d.ip), h("td", {}, d.hostname || "—"), h("td", {}, d.site || "—"),
                h("td", {}, h("span", { class: "badge warn" }, d.status || "unknown")),
                h("td", {}, can("admin") ? h("a", { class: "btn sm", href: "#/agenci", title: "Pobierz MSI i zainstaluj na tym IP" }, "Instaluj") : null))),
                "Brak hostów bez agenta (uruchom Sondę albo dodaj urządzenia).", true))),
          h("div", { class: "secret mono" },
`# Przyklad instalacji na hoscie bez agenta (Administrator):
msiexec /i ArNetAgent-0.5.0-x64.msi /qn SERVER_URL=${srv} ENROLL_TOKEN=arnet-enr-XXXX`)) : null,
        atlasMode === "urzadzenia" && (siteTab === "lista" || siteTab === "mapa") ? h("section", { class: "card mt dense" },
          h("h2", {}, "Urządzenia",
            h("a", { class: "btn sm", href: "#/siec/mapy" }, "Mapy"),
            h("a", { class: "btn sm", href: "#/siec/duplikaty" }, "Duplikaty"),
            can("operator") ? h("button", { class: "btn sm primary", type: "button", title: "Drukarki (tonery) + switche/porty IF-MIB", onclick: async () => {
              const r = await ensureGlobalSnmpPack({ siteId: selected || undefined });
              if (r) render();
            } }, "Pakiet SNMP") : null,
            (can("operator") && selected) ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              const site = (sites.sites || []).find((s) => s.id === selected);
              const ids = (devices.devices || []).filter((d) => d.site_id === selected).map((d) => d.id);
              if (!ids.length) { info("Brak urządzeń", h("p", {}, "Najpierw dodaj / odkryj urządzenia w lokalizacji.")); return; }
              const a = await ask("Smart mapa z lokalizacji", [
                { text: "Utworzy smart mapę z grupowaniem po typie (Firewall/NAS/Switch/Printer) i przypisze urządzenia tej lokalizacji." },
                { name: "name", label: "Nazwa", value: (site && site.name ? site.name + " · smart" : "Smart mapa lokalizacji") },
                totpField,
              ], "Utwórz");
              if (!a) return;
              try {
                const created = await api("POST", "/network/maps", {
                  name: a.name || "Smart mapa lokalizacji",
                  kind: "smart", visibility: "private",
                  description: "Urządzenia lokalizacji pogrupowane wg device_type",
                  filter: { source: "devices", group_by: "device_type", site_id: selected },
                  device_ids: ids,
                  totp_code: a.totp_code || "",
                  tenant_id: (site && site.tenant_id) || state.contextTenant || undefined,
                });
                if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
                else render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Smart mapa z lokalizacji") : null),
          (() => {
            const scoped = (devices.devices || []).filter((d) => !selected || d.site_id === selected);
            const up = scoped.filter((d) => d.status === "up").length;
            const down = scoped.filter((d) => d.status === "down").length;
            const stale = scoped.filter((d) => {
              if (!d.last_seen_at) return true;
              return (Date.now() - new Date(d.last_seen_at).getTime()) > 14 * 864e5;
            }).length;
            return h("div", { class: "summary-strip" },
              h("span", { class: "badge ok" }, "Połączony " + up),
              h("span", { class: "badge hot" }, "Rozłączony " + down),
              h("span", { class: "badge warn" }, "Nieaktywny >14d " + stale),
              h("span", { class: "muted" }, "Drzewo: " + ((netTree.sites || []).length) + " lokalizacji · " +
                ((netTree.maps_private || []).length + (netTree.maps_public || []).length) + " map"));
          })(),
          table(["", "Nazwa", "IP", "Typ", "Latency", "Usługi", "Status", "Ostatnio", ""], (devices.devices || []).filter((d) => !selected || d.site_id === selected).map((d) => h("tr", {},
            h("td", {}, deviceIconEl(d, { class: "sm" })),
            h("td", {},
              h("a", { href: "#/siec/urzadzenie/" + encodeURIComponent(d.id) }, deviceDisplayName(d)),
              deviceSecondaryIP(d) ? h("div", { class: "mono muted tiny" }, deviceSecondaryIP(d)) : null),
            h("td", { class: "mono" }, d.ip || "—"),
            h("td", {}, d.group || d.device_type || "—"),
            h("td", { class: "mono muted" }, latencyLabel(d) || "—"),
            h("td", {}, svcChipRow(d.services, { hasAgent: !!d.has_agent })),
            h("td", {}, h("span", { class: "badge " + (d.status === "up" ? "ok" : d.status === "down" ? "hot" : "warn") }, d.status)),
            h("td", {}, fmtDate(d.last_seen_at)),
            h("td", {}, h("span", { class: "row-actions" },
              h("a", { class: "btn sm", href: "#/siec/urzadzenie/" + encodeURIComponent(d.id) }, "Właściwości"),
              h("button", { class: "btn sm", onclick: () => showDeviceChecks(d) }, "Checki"),
              can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
                const r = await detectDeviceServices(d.id);
                if (r) render();
              } }, "Wykryj serwisy") : null,
              can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                const a = await ask("Usuń urządzenie " + deviceDisplayName(d), [totpField], "Usuń");
                if (!a) return;
                try {
                  await api("DELETE", "/network/devices/" + encodeURIComponent(d.id), { totp_code: a.totp_code || "" });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null)))), "Brak urządzeń.", true)) : null,
        atlasMode === "urzadzenia" && siteTab === "agenty" ? h("section", { class: "card mt" },
          h("h2", {}, "Agenty w lokalizacji"),
          h("p", { class: "note" }, "Agenty powiązane z urządzeniami lokalizacji lub z IP w CIDR lokalizacji."),
          table(["Host", "IP", "OS", "Wersja", "Status", "Dopasowanie", ""],
            ((workspace && workspace.agents) || []).map((a) => h("tr", {},
              h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(a.id) }, a.hostname || "—")),
              h("td", { class: "mono" }, a.ip || "—"),
              h("td", {}, a.os || "—"),
              h("td", { class: "mono" }, a.agent_version || "—"),
              h("td", {}, a.online ? h("span", { class: "badge ok" }, "online") : h("span", { class: "badge" }, a.status || "offline")),
              h("td", { class: "muted" }, [
                a.match && a.match.linked_device ? "urządzenie" : null,
                a.match && a.match.in_cidr ? "CIDR" : null,
              ].filter(Boolean).join(" · ") || "—"),
              h("td", {}, h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(a.id) }, "Host")))),
            workspace ? "Brak agentów w zakresie lokalizacji." : "Nie udało się wczytać workspace.")) : null,
        atlasMode === "urzadzenia" && siteTab === "sprzet" ? h("section", { class: "card mt" },
          h("h2", {}, "Sprzęt (rollup inventory)"),
          h("p", { class: "note" }, "CPU / RAM / dysk z ostatniego inventory agentów lokalizacji."),
          table(["Host", "CPU", "RAM GB", "Dysk GB", ""],
            ((workspace && workspace.hardware) || []).map((x) => h("tr", {},
              h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(x.agent_id) + "/sprzet" }, x.hostname || "—")),
              h("td", {}, x.cpu || "—"),
              h("td", { class: "mono" }, x.ram_gb != null ? String(x.ram_gb) : "—"),
              h("td", { class: "mono" }, x.disk_gb != null ? String(x.disk_gb) : "—"),
              h("td", {}, h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(x.agent_id) + "/sprzet" }, "Szczegóły")))),
            workspace ? "Brak danych sprzętowych." : "Nie udało się wczytać workspace.")) : null,
        atlasMode === "urzadzenia" && siteTab === "historia" ? h("section", { class: "card mt" },
          h("h2", {}, "Historia checków (7 dni)"),
          table(["Czas", "Host", "IP", "Check", "OK", "Latency", "Komunikat"],
            ((workspace && workspace.history) || []).map((x) => h("tr", {},
              h("td", {}, fmtDate(x.observed_at)),
              h("td", {}, x.hostname || "—"),
              h("td", { class: "mono" }, x.ip || "—"),
              h("td", {}, (x.kind || "") + (x.check ? " · " + x.check : "")),
              h("td", {}, x.ok ? h("span", { class: "badge ok" }, "ok") : h("span", { class: "badge hot" }, "fail")),
              h("td", { class: "mono muted" }, x.latency_ms != null ? String(Math.round(x.latency_ms)) + " ms" : "—"),
              h("td", { class: "muted" }, (x.message || "").slice(0, 80)))),
            workspace ? "Brak wyników checków w ostatnich 7 dniach." : "Nie udało się wczytać workspace.")) : null,
        atlasMode === "urzadzenia" && siteTab === "bezpieczenstwo" ? h("div", { class: "stack mt" },
          h("section", { class: "card" }, h("h2", {}, "BitLocker / Firewall / AV"),
            table(["Host", "BitLocker", "Firewall", "AV"],
              (() => {
                const bl = ((workspace && workspace.security && workspace.security.bitlocker) || []);
                const fwBy = {};
                const avBy = {};
                ((workspace && workspace.security && workspace.security.firewall) || []).forEach((f) => { fwBy[f.agent_id] = f.firewall; });
                ((workspace && workspace.security && workspace.security.antivirus) || []).forEach((a) => { avBy[a.agent_id] = a.antivirus; });
                return bl.map((b) => h("tr", {},
                  h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(b.agent_id) + "/sprzet" }, b.hostname || "—")),
                  h("td", {}, b.bitlocker === "włączony" ? h("span", { class: "badge ok" }, b.bitlocker)
                    : b.bitlocker === "wyłączony" ? h("span", { class: "badge warn" }, b.bitlocker)
                    : b.bitlocker),
                  h("td", {}, fwBy[b.agent_id] === true ? h("span", { class: "badge ok" }, "włączony")
                    : fwBy[b.agent_id] === false ? h("span", { class: "badge warn" }, "wyłączony")
                    : (fwBy[b.agent_id] != null ? String(fwBy[b.agent_id]) : "—")),
                  h("td", {}, avBy[b.agent_id] || "—")));
              })(),
              workspace ? "Brak agentów z inventory security." : "Nie udało się wczytać workspace.")),
          h("section", { class: "card" }, h("h2", {}, "Alerty lokalizacji"),
            table(["Czas", "Ważność", "Tytuł", "Status", ""],
              ((workspace && workspace.security && workspace.security.alerts) || []).map((a) => h("tr", {},
                h("td", {}, fmtDate(a.created_at)), h("td", {}, a.severity), h("td", {}, a.title), h("td", {}, a.status),
                h("td", {}, can("operator") && a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/network/alerts/" + a.id + "/ack", {})) }, "Ack") : null))),
              "Brak alertów."))) : null,
        atlasMode === "urzadzenia" && (siteTab === "mapa" || siteTab === "lista") ? h("section", { class: "card mt" }, h("h2", {}, "Alerty sieci"),
          table(["Czas", "Ważność", "Tytuł", "Status", ""], (alerts.alerts || []).filter((a) => !selected || a.site_id === selected).map((a) => h("tr", {},
            h("td", {}, fmtDate(a.created_at)), h("td", {}, a.severity), h("td", {}, a.title), h("td", {}, a.status),
            h("td", {}, can("operator") && a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/network/alerts/" + a.id + "/ack", {})) }, "Ack") : null))), "Brak otwartych alertów.", true)) : null));
    });
  }

  function viewNetworkDevice(deviceId, tabName) {
    return loadInto(async () => {
      let d;
      try { d = await api("GET", "/network/devices/" + encodeURIComponent(deviceId)); }
      catch (e) {
        shell(h("div", { class: "stack" }, pageHead("Urządzenie", "Błąd"),
          h("p", { class: "err" }, e.message),
          h("a", { class: "btn", href: "#/siec" }, "← Sieć")));
        return;
      }
      const tabs = [
        ["ogolne", "Ogólne"],
        ["podstawowe", "Podstawowe"],
        ["wydajnosc", "Wydajność"],
        ["snmp", "SNMP"],
        ["checki", "Checki"],
        ["zdarzenia", "Zdarzenia"],
      ];
      let tab = tabName || "ogolne";
      if (!tabs.some((t) => t[0] === tab)) tab = "ogolne";
      const setTab = (t) => { location.hash = "#/siec/urzadzenie/" + encodeURIComponent(deviceId) + "/" + t; };
      const agent = d.agent || null;
      const inv = (agent && agent.inventory) || {};
      const meta = d.meta || {};
      const name = deviceDisplayName(d);
      const statusOk = d.status === "up";
      const statusDown = d.status === "down";
      const agentOnline = !!(agent && agent.online);
      const backHref = d.site_id ? ("#/siec/" + d.site_id) : "#/siec";

      const header = h("div", { class: "device-header" },
        h("div", { class: "row-actions", style: "align-items:flex-start;gap:12px" },
          deviceIconEl(d, { class: "lg" }),
          h("div", {},
            h("a", { class: "btn sm", href: backHref }, "← Mapa"),
            h("h1", { class: "device-title" }, name),
            h("div", { class: "muted" },
              (d.ip || "—") +
              (d.hostname && d.hostname !== name ? " · DNS: " + d.hostname : "") +
              (d.site_name ? " · " + d.site_name : "") +
              (d.group ? " · " + d.group : "")))),
        h("div", { class: "device-header-actions" },
          h("span", { class: "badge " + (statusOk ? "ok" : statusDown ? "hot" : "warn") },
            "Stan: " + (d.status || "unknown").toUpperCase()),
          agent
            ? h("span", { class: "badge " + (agentOnline ? "ok" : "") },
                agentOnline ? "Agent połączony" : "Agent niedostępny")
            : h("span", { class: "badge warn" }, "Bez agenta"),
          latencyLabel(d) ? h("span", { class: "badge" }, latencyLabel(d)) : null,
          agent && can("operator")
            ? h("button", { class: "btn primary", onclick: () => openRemoteDesktop(agent.id, agent.hostname || name, false) }, "Zdalny dostęp")
            : null,
          agent ? h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agent.id) }, "Komputer") : null,
          can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
            const r = await detectDeviceServices(deviceId);
            if (r) viewNetworkDevice(deviceId, tab);
          } }, "Wykryj serwisy") : null,
          h("button", { class: "btn sm", type: "button", onclick: () => showDeviceChecks(d) }, "Checki")));

      const side = h("nav", { class: "device-side-nav" },
        tabs.map(([id, label]) => h("a", {
          href: "#/siec/urzadzenie/" + encodeURIComponent(deviceId) + "/" + id,
          class: tab === id ? "active" : "",
        }, label)));

      const metricCard = (label, value, sub, pct) => {
        const p = pct == null ? null : Math.max(0, Math.min(100, Number(pct)));
        return h("div", { class: "metric-card" + (p != null && p >= 90 ? " warn" : "") },
          h("div", { class: "label" }, label),
          h("div", { class: "value" }, value == null || value === "" ? "—" : String(value)),
          sub ? h("div", { class: "sub" }, sub) : null,
          p != null ? h("div", { class: "bar" + (p >= 90 ? " hot" : "") }, h("i", { style: "width:" + p + "%" })) : null);
      };

      let body;
      if (tab === "ogolne") {
        // Rebuild ogolne with proper services chips (previous block already built core).
        const cpu = agent && agent.live_cpu_pct != null ? Math.round(agent.live_cpu_pct) : null;
        const mem = agent && agent.live_mem_pct != null ? Math.round(agent.live_mem_pct) : null;
        const disk = agent && agent.live_disk_pct != null ? Math.round(agent.live_disk_pct) : null;
        const memTotal = inv.memory_mb != null ? (Number(inv.memory_mb) / 1024).toFixed(2) + " GB" : null;
        const cpuModel = inv.cpu_model || inv.cpu || null;
        const uptime = agent && agent.uptime_sec
          ? (Math.floor(agent.uptime_sec / 86400) + " d " + Math.floor((agent.uptime_sec % 86400) / 3600) + " h")
          : "—";
        let hist = { history: [] };
        try { hist = await api("GET", "/network/devices/" + encodeURIComponent(deviceId) + "/status-history"); } catch (_) { /* ignore */ }
        const histRows = (hist.history || []).slice(0, 40);
        const nics = Array.isArray(inv.nics) ? inv.nics : (Array.isArray(inv.network_adapters) ? inv.network_adapters : []);
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Wydajność i zasoby"),
            agent
              ? h("div", { class: "device-metrics" },
                  metricCard("CPU", cpu != null ? cpu + "%" : "—", cpuModel || "—", cpu),
                  metricCard("RAM", mem != null ? mem + "%" : "—", memTotal ? ("Razem " + memTotal) : "—", mem),
                  metricCard("Dysk", disk != null ? disk + "%" : "—", "System", disk),
                  metricCard("Uptime", uptime, agentOnline ? "online" : "offline", null))
              : h("p", { class: "muted" }, "Brak powiązanego agenta — metryki hosta niedostępne."),
            h("div", { class: "mt" }, h("span", { class: "muted" }, "Usługi: "), svcChipRow(d.services, { hasAgent: !!d.has_agent }))),
          h("section", { class: "card" },
            h("h2", {}, "Podstawowe informacje"),
            h("table", { class: "kv" },
              h("tr", {}, h("th", {}, "Nazwa urządzenia"), h("td", {}, name)),
              h("tr", {}, h("th", {}, "Hostname / DNS"), h("td", {}, d.hostname || "—")),
              h("tr", {}, h("th", {}, "Typ"), h("td", {}, d.device_type || "unknown")),
              h("tr", {}, h("th", {}, "Rola / grupa"), h("td", {}, d.group || "—")),
              h("tr", {}, h("th", {}, "Info 1"), h("td", {}, meta.info1 || "—")),
              h("tr", {}, h("th", {}, "Info 2"), h("td", {}, meta.info2 || "—")),
              h("tr", {}, h("th", {}, "Ważność"), h("td", {}, importanceLabel(meta.importance))),
              h("tr", {}, h("th", {}, "Uwagi"), h("td", {}, meta.notes || "—")),
              h("tr", {}, h("th", {}, "Monitoring"), h("td", {}, meta.monitor_enabled === false ? "wyłączony" : "włączony"))),
            can("operator") ? h("button", { class: "btn sm primary mt", type: "button", onclick: async () => {
              const a = await ask("Edytuj urządzenie — " + name, [
                { name: "hostname", label: "Nazwa / hostname", value: d.hostname || "" },
                { name: "device_type", label: "Typ", options: [
                  ["unknown", "unknown"], ["host", "host"], ["server", "server"], ["router", "router"],
                  ["firewall", "firewall"], ["switch", "switch"], ["printer", "printer"], ["nas", "nas"],
                  ["ap", "ap"], ["camera", "camera"], ["ups", "ups"],
                ], value: d.device_type || "unknown" },
                { name: "vendor", label: "Vendor", value: d.vendor || "" },
                { name: "importance", label: "Ważność", options: [
                  ["critical", "Krytyczna"], ["important", "Ważna"], ["normal", "Normalna"], ["low", "Niska"],
                ], value: meta.importance || "normal" },
                { name: "info1", label: "Info 1", value: meta.info1 || "" },
                { name: "info2", label: "Info 2", value: meta.info2 || "" },
                { name: "notes", label: "Uwagi", value: meta.notes || "", rows: 3 },
                { name: "monitor_enabled", label: "Monitoring", options: [["1", "Włączony"], ["0", "Wyłączony"]], value: meta.monitor_enabled === false ? "0" : "1" },
                totpField,
              ], "Zapisz");
              if (!a) return;
              try {
                await api("PATCH", "/network/devices/" + encodeURIComponent(deviceId), {
                  hostname: a.hostname, device_type: a.device_type, vendor: a.vendor,
                  importance: a.importance || "normal",
                  info1: a.info1, info2: a.info2, notes: a.notes,
                  monitor_enabled: a.monitor_enabled !== "0",
                  totp_code: a.totp_code || "",
                });
                viewNetworkDevice(deviceId, "ogolne");
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Edytuj…") : null),
          h("section", { class: "card" },
            h("h2", {}, "Adresy i interfejsy"),
            nics.length
              ? table(["Stan", "IP", "Nazwa DNS", "MAC", "Opis", "Producent"], nics.map((n) => h("tr", {},
                  h("td", {}, h("span", { class: "badge " + ((n.status || n.Status || "up") === "up" || (n.status || "") === "Up" ? "ok" : "") }, "·")),
                  h("td", { class: "mono" }, n.ip || n.IPv4 || n.ipv4 || d.ip || "—"),
                  h("td", {}, n.dns || n.DnsHostname || d.hostname || "—"),
                  h("td", { class: "mono" }, n.mac || n.MacAddress || n.mac_address || d.mac || "—"),
                  h("td", {}, n.description || n.Description || n.name || n.Name || "—"),
                  h("td", {}, n.vendor || n.Manufacturer || d.vendor || "—")))
                , "Brak NIC w inwentarzu.")
              : table(["Stan", "IP", "Nazwa DNS", "MAC", "Opis", "Producent"], [
                  h("tr", {},
                    h("td", {}, h("span", { class: "badge " + (statusOk ? "ok" : statusDown ? "hot" : "") }, "·")),
                    h("td", { class: "mono" }, d.ip || "—"),
                    h("td", {}, d.hostname || "—"),
                    h("td", { class: "mono" }, d.mac || "—"),
                    h("td", {}, d.snmp_sysdescr || d.group || "—"),
                    h("td", {}, d.vendor || "—")),
                ]),
          h("section", { class: "card" },
            h("h2", {}, "Historia statusu"),
            table(["Czas", "Status", "Źródło"], histRows.map((x) => h("tr", {},
              h("td", {}, fmtDate(x.observed_at)), h("td", {}, x.status), h("td", {}, x.source || "—"))), "Brak historii."))));
      } else if (tab === "podstawowe") {
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Podstawowe"),
            h("table", { class: "kv" },
              h("tr", {}, h("th", {}, "ID"), h("td", { class: "mono" }, d.id)),
              h("tr", {}, h("th", {}, "Lokalizacja"), h("td", {}, d.site_name || d.site_id || "—")),
              h("tr", {}, h("th", {}, "Pierwszy raz"), h("td", {}, fmtDate(d.first_seen_at))),
              h("tr", {}, h("th", {}, "Ostatnio"), h("td", {}, fmtDate(d.last_seen_at))),
              h("tr", {}, h("th", {}, "sysDescr"), h("td", { class: "mono" }, d.snmp_sysdescr || "—"))),
            can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: () => setTab("ogolne") }, "Edytuj w Ogólne") : null));
      } else if (tab === "wydajnosc") {
        const cpu = agent && agent.live_cpu_pct != null ? Math.round(agent.live_cpu_pct) : null;
        const mem = agent && agent.live_mem_pct != null ? Math.round(agent.live_mem_pct) : null;
        const disk = agent && agent.live_disk_pct != null ? Math.round(agent.live_disk_pct) : null;
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Wydajność"),
            agent
              ? h("div", { class: "device-metrics" },
                  metricCard("CPU", cpu != null ? cpu + "%" : "—", inv.cpu_model || "—", cpu),
                  metricCard("RAM", mem != null ? mem + "%" : "—", inv.memory_mb != null ? ((Number(inv.memory_mb) / 1024).toFixed(2) + " GB") : "—", mem),
                  metricCard("Dysk", disk != null ? disk + "%" : "—", "system", disk),
                  metricCard("Sieć", agent.live_net_bps != null ? (Math.round(agent.live_net_bps / 1024) + " KB/s") : "—", "live", null))
              : h("p", { class: "muted" }, "Wymagany agent na hoście."),
            h("p", { class: "mt" }, "Latency urządzenia: ", h("b", {}, latencyLabel(d) || "—")),
            h("div", { class: "row-actions mt" },
              can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
                const r = await openDeviceCounterWizard(d);
                if (r) showDeviceChecks(d);
              } }, "Utwórz licznik…") : null,
              can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => showDeviceChecks(d) }, "Checki") : null,
              agent ? h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agent.id) + "/podstawowe" }, "Pełny widok komputera") : null)));
      } else if (tab === "snmp") {
        let ifaces = [];
        let note = "";
        let tonerSlots = [];
        try {
          const r = await api("GET", "/network/devices/" + encodeURIComponent(deviceId) + "/snmp-interfaces?hours=24");
          ifaces = r.interfaces || [];
          note = r.note || "";
        } catch (e) { note = e.message; }
        try {
          const chk = await api("GET", "/network/devices/" + encodeURIComponent(deviceId) + "/checks");
          tonerSlots = parseTonerSlots(chk.checks || []);
        } catch (_) { /* ignore */ }
        const fmtBps = (v) => v == null ? "—" : v >= 1e9 ? (v / 1e9).toFixed(1) + " Gbps" : v >= 1e6 ? (v / 1e6).toFixed(1) + " Mbps" : v >= 1e3 ? (v / 1e3).toFixed(1) + " kbps" : Math.round(v) + " bps";
        const operLabel = (n) => ({ 1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown" }[n] || (n ? String(n) : "—"));
        body = h("div", { class: "stack" },
          tonerSlots.length ? h("section", { class: "card" },
            h("h2", {}, "Tonery / materiały"),
            h("div", { class: "toner-grid" }, ...tonerSlots.map((t) => {
              const pct = t.pct;
              const cls = pct == null ? "" : pct <= 15 ? "crit" : pct <= 30 ? "warn" : "ok";
              return h("div", { class: "toner-card " + cls },
                h("div", { class: "toner-name" }, t.name),
                h("div", { class: "toner-bar" }, h("div", { class: "toner-fill", style: "width:" + (pct != null ? Math.max(0, Math.min(100, pct)) : 0) + "%" })),
                h("div", { class: "toner-meta mono" },
                  pct != null ? (Math.round(pct) + "%") : "—",
                  t.level != null && t.max != null ? " · " + t.level + "/" + t.max : (t.level != null ? " · " + t.level : "")));
            }))) : null,
          h("section", { class: "card" },
            h("h2", {}, "SNMP — interfejsy / porty"),
            h("p", { class: "muted" }, d.snmp_sysdescr || note || "Interfejsy z sondy SNMP (ifIn/ifOut + ifOperStatus)."),
            table(["#", "Interfejs", "Status", "Prędkość", "IN", "OUT", "Kiedy"], ifaces.map((ifc) => {
              const pts = ifc.points || [];
              const last = pts.length ? pts[pts.length - 1] : null;
              const st = ifc.if_oper_status;
              return h("tr", {},
                h("td", { class: "mono" }, String(ifc.if_index)),
                h("td", {}, ifc.if_name || ifc.if_descr || "—"),
                h("td", {}, h("span", { class: "badge " + (st === 1 ? "ok" : st === 2 ? "hot" : "warn") }, operLabel(st))),
                h("td", {}, ifc.if_speed ? fmtBps(ifc.if_speed) : "—"),
                h("td", {}, last ? fmtBps(last.in_bps) : "—"),
                h("td", {}, last ? fmtBps(last.out_bps) : "—"),
                h("td", { class: "muted" }, last ? ago(last.t) : "—"));
            }), "Brak danych SNMP — wdróż pakiet SNMP / uruchom sondę.")),
          h("div", { class: "row-actions" },
            can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
              const a = await ask("Pakiet SNMP — " + deviceDisplayName(d), [
                { text: "Wykryje klasę (drukarka/switch/firewall/UPS) i doda OID tonera lub IF-MIB." },
                { name: "community", label: "Community", value: "public" },
                totpField,
              ], "Wdróż");
              if (!a) return;
              try {
                const r = await api("POST", "/network/snmp-packs/ensure", {
                  device_id: d.id, community: (a.community || "public").trim() || "public",
                  totp_code: a.totp_code || "",
                });
                info("Pakiet SNMP", h("p", {}, "Zastosowano: " + (r.applied || 0) + " · nowe checki: " + (r.created_checks || 0)));
                render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Pakiet SNMP") : null,
            h("button", { class: "btn sm", type: "button", onclick: () => showDeviceChecks(d) }, "Zarządzaj checkami SNMP")));
      } else if (tab === "checki") {
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Checki monitoringu"),
            h("p", { class: "muted" }, "PING / TCP / HTTP / SNMP — pełny panel checków."),
            h("button", { class: "btn primary", type: "button", onclick: () => showDeviceChecks(d) }, "Otwórz checki")));
      } else if (tab === "zdarzenia") {
        let hist = { history: [] };
        try { hist = await api("GET", "/network/devices/" + encodeURIComponent(deviceId) + "/status-history"); } catch (_) { /* ignore */ }
        body = h("div", { class: "stack" },
          h("section", { class: "card" },
            h("h2", {}, "Zdarzenia statusu"),
            table(["Czas", "Status", "Źródło"], (hist.history || []).map((x) => h("tr", {},
              h("td", {}, fmtDate(x.observed_at)), h("td", {}, x.status), h("td", {}, x.source || "—"))), "Brak zdarzeń.")));
      }

      shell(h("div", { class: "stack device-page net-device-page" },
        header,
        h("div", { class: "device-split" },
          side,
          h("div", { class: "device-main" }, body))));
    });
  }

  async function showDeviceChecks(dev) {
    try {
      const [chk, hist] = await Promise.all([
        api("GET", "/network/devices/" + encodeURIComponent(dev.id) + "/checks"),
        api("GET", "/network/devices/" + encodeURIComponent(dev.id) + "/status-history").catch(() => ({ history: [] })),
      ]);
      const checks = chk.checks || [];
      const addBtn = can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
        const a = await ask("Nowy check — " + (dev.hostname || dev.ip), [
          { name: "kind", label: "Typ", options: [
            ["icmp", "PING (ICMP)"], ["tcp_port", "TCP port"], ["http", "HTTP"],
            ["smb", "SMB (TCP 445)"], ["pop3", "POP3"], ["imap", "IMAP"], ["sql", "SQL (TCP dial)"],
            ["snmp", "SNMP sysDescr"], ["snmp_oid", "SNMP OID GET"],
          ], value: "icmp" },
          { name: "name", label: "Nazwa", placeholder: "np. HTTPS" },
          { name: "port", label: "Port (TCP/HTTP/POP3/IMAP/SQL)", placeholder: "443" },
          { name: "url", label: "URL (HTTP)", placeholder: "https://host/" },
          { name: "community", label: "SNMP community", placeholder: "public", value: "public" },
          { name: "oid", label: "OID (snmp_oid)", placeholder: "1.3.6.1.2.1.1.5.0" },
          { name: "interval", label: "Interwał (s)", placeholder: "60", value: "60" },
          { name: "threshold", label: "Próg latency (ms, puste=brak)", placeholder: "500" },
        ], "Dodaj");
        if (!a) return;
        const params = {};
        const portKinds = new Set(["tcp_port", "http", "pop3", "imap", "sql", "smb"]);
        if (portKinds.has(a.kind)) {
          const defaults = { smb: 445, pop3: 110, imap: 143, sql: 1433, http: 80 };
          const port = parseInt(a.port || String(defaults[a.kind] || "0"), 10);
          if (port > 0) params.port = port;
        }
        if (a.kind === "http" && (a.url || "").trim()) params.url = a.url.trim();
        if (a.kind === "snmp" || a.kind === "snmp_oid") params.community = (a.community || "public").trim() || "public";
        if (a.kind === "snmp_oid" && (a.oid || "").trim()) params.oid = a.oid.trim();
        const thr = parseFloat(a.threshold);
        try {
          await api("POST", "/network/devices/" + encodeURIComponent(dev.id) + "/checks", {
            kind: a.kind, name: a.name || "", params,
            interval_sec: Math.max(15, parseInt(a.interval || "60", 10) || 60),
            threshold_ms: Number.isFinite(thr) && thr > 0 ? thr : null,
            totp_code: "",
          });
          showDeviceChecks(dev);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj check") : null;
      const rows = checks.map((c) => {
        const p = c.params || {};
        const detail = c.kind === "tcp_port" || c.kind === "smb" || c.kind === "pop3" || c.kind === "imap" || c.kind === "sql"
          ? ("port " + (p.port || "?"))
          : c.kind === "http" ? (p.url || ("port " + (p.port || 80)))
          : c.kind === "snmp" ? ("community " + (p.community || "public"))
          : c.kind === "snmp_oid" ? ("OID " + (p.oid || "?") + " / " + (p.community || "public"))
          : "PING";
        return h("tr", {},
          h("td", {}, c.name || c.kind),
          h("td", { class: "mono" }, c.kind),
          h("td", {}, detail),
          h("td", {}, c.interval_sec + "s"),
          h("td", {}, c.last_ok == null ? "—" : (c.last_ok ? h("span", { class: "badge ok" }, "OK") : h("span", { class: "badge hot" }, "FAIL"))),
          h("td", {}, c.last_latency_ms != null ? Math.round(c.last_latency_ms) + " ms" : "—"),
          h("td", {}, c.last_packet_loss_pct != null ? Math.round(Number(c.last_packet_loss_pct)) + "%" : (c.kind === "icmp" ? "—" : "·")),
          h("td", { class: "muted" }, c.last_run_at ? ago(c.last_run_at) : "nigdy"),
          h("td", {}, h("span", { class: "row-actions" },
            can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              try {
                await api("POST", "/network/checks/" + encodeURIComponent(c.id) + "/run", { totp_code: "" });
                info("Check", h("p", {}, "Uruchomiono — odśwież za chwilę."));
                setTimeout(() => showDeviceChecks(dev), 2500);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Run") : null,
            can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              try {
                const res = await api("GET", "/network/checks/" + encodeURIComponent(c.id) + "/results");
                info("Historia: " + (c.name || c.kind),
                  table(["Czas", "OK", "Latency", "Loss", "Msg"], (res.results || []).map((r) => h("tr", {},
                    h("td", {}, fmtDate(r.observed_at)),
                    h("td", {}, r.ok ? "✓" : "✗"),
                    h("td", {}, r.latency_ms != null ? Math.round(r.latency_ms) + " ms" : "—"),
                    h("td", {}, r.packet_loss_pct != null ? Math.round(Number(r.packet_loss_pct)) + "%" : "—"),
                    h("td", { class: "mono" }, r.message || ""))), "Brak wyników."));
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Historia") : null,
            can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              if (!confirm("Usunąć check " + (c.name || c.kind) + "?")) return;
              try {
                await api("DELETE", "/network/checks/" + encodeURIComponent(c.id), { totp_code: "" });
                showDeviceChecks(dev);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null)));
      });
      const hasSnmp = checks.some((c) => c.kind === "snmp" || c.kind === "snmp_oid");
      const counterBtn = can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
        const r = await openDeviceCounterWizard(dev);
        if (r) showDeviceChecks(dev);
      } }, "Utwórz licznik…") : null;
      const snmpProfileBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        try {
          const pr = await api("GET", "/network/snmp-oid-profiles");
          const profiles = pr.profiles || [];
          if (!profiles.length) {
            info("Profile SNMP", h("p", { class: "muted" }, "Brak profili (migracja 00074)."));
            return;
          }
          const a = await ask("Profil OID środowiskowy — " + (dev.hostname || dev.ip), [
            { text: "Tworzy checki snmp_oid (toner/UPS/środowisko) z gotowego profilu." },
            { name: "profile_id", label: "Profil", options: profiles.map((p) => [p.id, (p.device_class || "") + ": " + p.name]) },
            { name: "community", label: "Community", placeholder: "public", value: "public" },
            { name: "interval", label: "Interwał (s)", placeholder: "300", value: "300" },
            totpField,
          ], "Zastosuj");
          if (!a || !a.profile_id) return;
          const r = await api("POST", "/network/snmp-oid-profiles/" + encodeURIComponent(a.profile_id) + "/apply", {
            device_id: dev.id,
            community: (a.community || "public").trim() || "public",
            interval_sec: Math.max(15, parseInt(a.interval || "300", 10) || 300),
            totp_code: a.totp_code || "",
          });
          info("Profil SNMP", h("p", {}, "Utworzono " + (r.created || 0) + " checków · " + (r.profile || "")));
          showDeviceChecks(dev);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Profil OID…") : null;
      const snmpTrendBtn = hasSnmp ? h("button", { class: "btn sm", onclick: async () => {
        try {
          const r = await api("GET", "/network/devices/" + encodeURIComponent(dev.id) + "/snmp-interfaces?hours=24");
          const ifaces = r.interfaces || [];
          if (!ifaces.length) {
            info("Trendy SNMP ifIn/ifOut", h("p", { class: "muted" }, r.note || "Brak danych — wymagany agent sondy ≥ 0.10.16 (snmp_poll_interfaces)."));
            return;
          }
          const rows2 = ifaces.map((ifc) => {
            const pts = ifc.points || [];
            const last = pts.length ? pts[pts.length - 1] : null;
            const fmtBps = (v) => v == null ? "—" : v >= 1e9 ? (v / 1e9).toFixed(1) + " Gbps" : v >= 1e6 ? (v / 1e6).toFixed(1) + " Mbps" : v >= 1e3 ? (v / 1e3).toFixed(1) + " kbps" : v.toFixed(0) + " bps";
            return h("tr", {},
              h("td", { class: "mono" }, String(ifc.if_index)),
              h("td", {}, ifc.if_name || ifc.if_descr || "—"),
              h("td", {}, ifc.if_speed ? fmtBps(ifc.if_speed) : "—"),
              h("td", {}, last ? fmtBps(last.in_bps) : "—"),
              h("td", {}, last ? fmtBps(last.out_bps) : "—"),
              h("td", { class: "muted" }, last ? ago(last.t) : "—"),
              h("td", {}, pts.length > 1 ? (() => {
                const maxV = Math.max(...pts.map((p) => Math.max(p.in_bps, p.out_bps)), 1);
                const W = 120, H = 30;
                const spark = h("svg:svg", { width: W, height: H, viewBox: "0 " + (-H) + " " + W + " " + H, style: "overflow:visible" });
                const toX = (i) => Math.round(i * (W - 1) / (pts.length - 1));
                const toY = (v) => -Math.round(v / maxV * H);
                const inPts = pts.map((p, i) => toX(i) + "," + toY(p.in_bps)).join(" ");
                const outPts = pts.map((p, i) => toX(i) + "," + toY(p.out_bps)).join(" ");
                spark.append(
                  h("svg:polyline", { points: inPts, fill: "none", stroke: "#0078d4", "stroke-width": "1.5" }),
                  h("svg:polyline", { points: outPts, fill: "none", stroke: "#107c10", "stroke-width": "1.5" }));
                return spark;
              })() : h("span", { class: "muted" }, "—")));
          });
          info("SNMP trendy ifIn/ifOut — " + (dev.hostname || dev.ip),
            h("p", { class: "muted" }, "Niebieski = ifIn (pobieranie), zielony = ifOut (wysyłanie). Próbkowanie co 5 min."),
            table(["#", "Interfejs", "Prędkość", "Teraz IN", "Teraz OUT", "Kiedy", "24h"], rows2, "Brak interfejsów."));
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Trendy SNMP") : null;
      const detectBtn = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const r = await detectDeviceServices(dev.id);
        if (r) showDeviceChecks(dev);
      } }, "Wykryj serwisy") : null;
      info("Checki — " + (dev.hostname || dev.ip),
        h("p", { class: "muted" }, "Agent ≥ 0.6.0: ICMP/SNMP; TCP/HTTP także z panelu. „Utwórz licznik” = snmp_oid z presetu IF-MIB/HOST-RESOURCES."),
        h("div", { class: "row-actions" }, detectBtn, addBtn, counterBtn, snmpProfileBtn, snmpTrendBtn),
        table(["Nazwa", "Typ", "Parametry", "Interwał", "Ostatni", "Latency", "Loss", "Kiedy", ""], rows, "Brak checków — wykryj serwisy albo dodaj PING/TCP/HTTP/SNMP."),
        h("h3", {}, "Historia statusu hosta"),
        table(["Czas", "Status", "Źródło"], (hist.history || []).map((x) => h("tr", {},
          h("td", {}, fmtDate(x.observed_at)), h("td", {}, x.status), h("td", {}, x.source))), "Brak zmian statusu."));
    } catch (e) {
      info("Błąd", h("p", { class: "err" }, e.message));
    }
  }

  function alarmowanieModuleTabs(active) {
    const tabs = [["alarmowanie", "Przegląd"], ["zdarzenia", "Zdarzenia"], ["powiadomienia", "Powiadomienia"], ["raporty", "Raporty"]];
    return h("div", { class: "tabs" }, tabs.map(([id, l]) =>
      h("a", { href: "#/" + id, class: active === id ? "active" : "" }, l)));
  }

  function viewAlarmowanieLanding() {
    return loadInto(async () => {
      const [al, ev, rulesRes] = await Promise.all([
        api("GET", "/alerts?status=").catch(() => ({ items: [] })),
        api("GET", "/security-events?hours=24&event_id=0&host=").catch(() => ({ total: 0 })),
        api("GET", "/alert-rules").catch(() => ({ rules: [] })),
      ]);
      const alItems = al.items || [];
      const openN = alItems.filter((a) => a.status === "open").length;
      const ackN = alItems.filter((a) => a.status === "ack").length;
      const rulesN = (rulesRes.rules || []).length;
      const tiles = [
        featureTile("#/zdarzenia", "Zdarzenia", "Security + System/Application Error, alerty, potwierdzanie"),
        featureTile("#/powiadomienia", "Powiadomienia", "SMTP, webhook, reguły event→kanał, test wysyłki"),
        featureTile("#/raporty", "Raporty", "Szablony CSV/PDF ad-hoc i harmonogramy cykliczne"),
        featureTile("#/ustawienia/raporty", "Harmonogramy", "Cron + e-mail dla raportów"),
        featureTile("#/users/podsumowanie", "Users / Activity", "Korelacja z produktywnością i naruszeniami"),
      ];
      shell(h("div", { class: "stack" },
        moduleBanner("Alarmowanie",
          "Alarmowanie: zdarzenia bezpieczeństwa i systemowe, workflow alertów, kanały powiadomień oraz raporty operacyjne.",
          ["Security", "Alerty", "SMTP", "Raporty"],
          [h("a", { class: "btn sm primary", href: "#/zdarzenia" }, "Otwórz zdarzenia")]),
        alarmowanieModuleTabs("alarmowanie"),
        nextSteps("Co dalej",
          "Potwierdź otwarte alerty, ustaw delay/repeat w regułach, dopracuj SMTP (hasło lub OAuth2) i wygeneruj raport z hubu."),
        h("div", { class: "kpis" },
          kpiLink("#/zdarzenia", "Alerty otwarte", String(openN), ackN ? ackN + " potwierdzone" : "workflow alertów", openN > 0 ? "hot" : "ok"),
          kpiLink("#/zdarzenia", "Zdarzenia 24 h", String(ev.total || 0), "Security Event Log", ""),
          kpiLink("#/powiadomienia", "Powiadomienia", String(rulesN) + " reguł", "SMTP / webhook", ""),
          kpiLink("#/raporty", "Raporty", "CSV/PDF", "szablony raportów", "")),
        moduleLanding("Alarmowanie — przejścia",
          "Zdarzenia i alerty to codzienna praca operatora; powiadomienia i raporty to konfiguracja oraz eksport.",
          tiles)));
    });
  }

  // ---------- Zdarzenia ----------
  const evState = { event_id: "", host: "", hours: "24", alerts: "" };
  function viewEvents() {
    return loadInto(async () => {
      const qs = new URLSearchParams({ hours: evState.hours, event_id: evState.event_id || "0", host: evState.host });
      const [ev, al, agentsRes, sysErr] = await Promise.all([
        api("GET", "/security-events?" + qs),
        api("GET", "/alerts?status=" + (evState.alerts || "")),
        api("GET", "/agents").catch(() => ({ agents: [] })),
        api("GET", "/system-errors?" + new URLSearchParams({ hours: evState.hours, host: evState.host || "" })).catch(() => ({ items: [] })),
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
      const evItems = ev.items || [];
      const evStats = ev.stats || [];
      const evTop = ev.top_sources || [];
      const alItems = al.items || [];
      const chips = h("div", { class: "chips" }, evStats.length ? evStats.map((s) => h("button", { class: "chip" + (String(s.event_id) === evState.event_id ? " active" : "") + ([1102, 4740, 4720, 4732].includes(s.event_id) ? " hot" : ""),
        onclick: () => { evState.event_id = String(s.event_id) === evState.event_id ? "" : String(s.event_id); render(); } }, h("b", {}, String(s.count)), " ", s.event_id + " " + (EVENT_NAMES[s.event_id] || ""))) : h("span", { class: "muted" }, "Brak zdarzeń w okresie."));
      const top = h("section", { class: "card" }, h("h2", {}, "Najczęstsze źródła nieudanych logowań"),
        table(["Adres IP", "Liczba 4625"], evTop.map((t) => h("tr", {}, h("td", { class: "mono" }, t.ip), h("td", {}, String(t.count)))), "Brak nieudanych logowań.", true));
      const alertTabs = h("div", { class: "tabs" }, [["", "Aktywne"], ["closed", "Zamknięte"], ["all", "Wszystkie"]].map(([v, l]) =>
        h("a", { href: "#/zdarzenia", class: evState.alerts === v ? "active" : "", onclick: (e) => { e.preventDefault(); evState.alerts = v; render(); } }, l)));
      const evWritesBlocked = needsContextTenant();
      const evGate = evWritesBlocked
        ? h("section", { class: "card tenant-gate" },
            h("p", { class: "note" }, "Potwierdzanie i zamykanie alertów wymaga wybranego klienta w Atlas (izolacja zapisu)."))
        : null;
      const alerts = h("section", { class: "card" }, h("h2", {}, "Alerty", alertTabs),
        table(["Czas", "Ważność", "Tytuł", "Host", "Status", "Potwierdził", ""], alItems.map((a) => h("tr", {}, h("td", {}, fmtDate(a.created_at)), h("td", {}, sevBadge(a.severity)),
          h("td", {}, a.title), h("td", { class: "mono" }, a.host), h("td", {}, h("span", { class: "badge " + (a.status === "open" ? "hot" : a.status === "ack" ? "warn" : "") }, { open: "otwarty", ack: "potwierdzony", closed: "zamknięty" }[a.status])),
          h("td", { class: "muted" }, a.ack_by || "—"),
          h("td", {}, can("operator") && a.status !== "closed" && !evWritesBlocked ? h("span", {}, a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/alerts/" + a.id + "/ack", {})) }, "Potwierdź") : null, " ",
            h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/alerts/" + a.id + "/close", {})) }, "Zamknij")) : null))), "Brak alertów.", true));
      const evTable = h("section", { class: "card" }, h("h2", {}, `Zdarzenia bezpieczeństwa (${ev.total || 0}${(ev.total || 0) > evItems.length ? ", pokazano " + evItems.length : ""})`), filt, chips,
        h("div", { class: "scroll" }, table(["Czas", "Klient", "Host", "Zdarzenie", "Konto", "Źródło", "Typ logowania"], evItems.map((e) => h("tr", {}, h("td", {}, fmtDate(e.time_created)), h("td", {}, e.client), h("td", { class: "mono" }, e.host),
          h("td", {}, h("span", { class: "badge " + ([1102].includes(e.event_id) ? "critical" : [4740, 4720, 4732].includes(e.event_id) ? "high" : e.event_id === 4625 ? "warn" : "info") }, String(e.event_id)), " ", EVENT_NAMES[e.event_id] || ""),
          h("td", { class: "mono" }, e.account || "—"), h("td", { class: "mono" }, e.source_ip || "—"), h("td", {}, e.logon_type ? (LOGON_TYPES[e.logon_type] || e.logon_type) + " (" + e.logon_type + ")" : "—"))),
          "Brak zdarzeń dla wybranych filtrów. Telemetria Event Log pochodzi z agentów Windows (F2/F3).", true)));
      const sysItems = sysErr.items || [];
      const sysTable = h("section", { class: "card" }, h("h2", {}, `System / Application Error (${sysItems.length})`),
        h("p", { class: "muted" }, "Event Log Error+Critical z agentów (Application/System, poza Security)."),
        h("div", { class: "scroll" }, table(["Czas", "Klient", "Host", "Log", "Źródło", "ID", "Poziom", "Komunikat"], sysItems.map((e) => h("tr", {},
          h("td", {}, fmtDate(e.time_created)), h("td", {}, e.client || "—"), h("td", { class: "mono" }, e.host),
          h("td", {}, e.log_name), h("td", { class: "mono" }, e.provider), h("td", { class: "mono" }, String(e.event_id)),
          h("td", {}, h("span", { class: "badge " + (/crit/i.test(e.level) ? "critical" : "high") }, e.level || "Error")),
          h("td", {}, e.message || "—"))), "Brak błędów System/Application w okresie.", true)));
      shell(h("div", { class: "stack" },
        moduleBanner("Alarmowanie · Zdarzenia",
          "Security Event Log (4624/4625/4740/4672/4720/4732/1102) + System/Application Error/Critical oraz otwarte alerty. Reguły event→e-mail w Powiadomieniach.",
          ["Security", "System/App", "Alerty", "Filtry"],
          [h("a", { class: "btn sm", href: "#/alarmowanie" }, "Centrum modułu"),
           h("a", { class: "btn sm", href: "#/powiadomienia" }, "SMTP / kanały"),
           h("a", { class: "btn sm", href: "#/users/podsumowanie" }, "Users")]),
        alarmowanieModuleTabs("zdarzenia"),
        evGate, alerts, h("div", { class: "cols" }, evTable, top), sysTable));
    });
  }

  // ---------- Nakivo (extra product — read-only backup monitoring) ----------
  function fmtDur(min) { if (min >= 999999) return "nigdy"; if (min < 60) return min + " min"; if (min < 2880) return Math.round(min / 60) + " h"; return Math.round(min / 1440) + " dni"; }
  function viewNakivo() {
    const tab = state.route.split("/")[1] || "kopie";
    const tabs = subTabs("nakivo", [
      ["kopie", "Ostatnie kopie"],
      ["polaczenie", "Połączenie API"],
      ["raporty", "Raport"],
    ], tab === "joby" || tab === "director" ? (tab === "director" ? "polaczenie" : "kopie") : tab);
    return loadInto(async () => {
      const r = await api("GET", "/backups/jobs");
      let body;
      const active = (tab === "director" || tab === "polaczenie") ? "polaczenie" : (tab === "raporty" ? "raporty" : "kopie");
      if (active === "polaczenie") body = await nakivoConnectionPane(r.nakivo);
      else if (active === "raporty") body = nakivoReportPane();
      else body = nakivoRecentBackupsPane(r);
      shell(h("div", { class: "stack" },
        moduleBanner("Backup · Nakivo",
          "Dodatkowy produkt: czysty podgląd ostatnich kopii z API Directora. Bez zmiany ustawień / parametrów jobów w Nakivo. Restore i testy — później.",
          ["Read-only", "Ostatnie kopie", "API"],
          [h("a", { class: "btn sm", href: "#/raporty" }, "Raporty panelu"),
           h("a", { class: "btn sm", href: "#/powiadomienia" }, "Alerty")]),
        pageHead("Nakivo", r.connector_status || "Podgląd kopii"),
        tabs, body));
    });
  }
  const viewBackups = viewNakivo;
  function nakivoStatusBadge(st) {
    const s = (st || "").toLowerCase();
    const ok = s === "successful" || s === "success" || s === "ok";
    const warn = s === "running" || s === "waiting" || s === "queued";
    return h("span", { class: "badge " + (ok ? "ok" : warn ? "warn" : s ? "hot" : "") }, st || "—");
  }
  function nakivoRecentBackupsPane(r) {
    const jobs = (r.jobs || []).slice().sort((a, b) => String(b.last_run_at || "").localeCompare(String(a.last_run_at || "")));
    const ok = jobs.filter((j) => String(j.last_status || "").toLowerCase() === "successful").length;
    const fail = jobs.length - ok;
    const rows = jobs.map((j) => h("tr", {},
      h("td", {}, j.name || "—"),
      h("td", { class: "mono" }, j.type || "—"),
      h("td", {}, fmtDate(j.last_run_at)),
      h("td", {}, fmtDate(j.last_success_at)),
      h("td", {}, nakivoStatusBadge(j.last_status)),
      h("td", { class: "muted" }, j.in_rpo === false ? "poza oknem RPO" : (j.in_rpo ? "w oknie RPO" : "—"))));
    return h("div", { class: "stack" },
      h("div", { class: "kpis" },
        kpi("Joby", String(r.total || jobs.length || 0), "zsynchronizowane z API (auto ~10 min)", "ok"),
        kpi("Ostatni sukces", String(ok), "status successful", ok === jobs.length && jobs.length ? "ok" : "warn"),
        kpi("Inne statusy", String(fail), "wymaga sprawdzenia w Directorze", fail ? "hot" : "ok")),
      h("section", { class: "card" },
        h("h2", {}, "Ostatnie kopie"),
        h("p", { class: "note" }, "Tylko odczyt — panel nie zmienia jobów w Nakivo. Dane przychodzą ze skanera LAN (komenda nakivo_sync), nie z bezpośredniego połączenia MDR→Director."),
        table(["Job", "Typ", "Ostatnie uruchomienie", "Ostatni sukces", "Status", "RPO (info)"], rows,
          "Brak jobów. Admin: Połączenie API → wybierz skaner LAN → Zapisz → Synchronizuj przez skaner.")));
  }
  async function nakivoConnectionPane(conn) {
    const c = conn || {};
    let clients = { clients: [] };
    let cands = [];
    try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
    try {
      const nk = await api("GET", "/settings/nakivo" + (state.contextTenant ? ("?tenant_id=" + encodeURIComponent(state.contextTenant)) : ""));
      cands = nk.probe_candidates || [];
      if (nk.connection) Object.assign(c, nk.connection);
    } catch (_) { /* ignore */ }
    const tenantSel = h("select", { id: "nk-tenant" },
      h("option", { value: "" }, "— domyślny tenant —"),
      ...(clients.clients || []).map((cl) => h("option", { value: cl.id, selected: state.contextTenant === cl.id ? true : null }, cl.name)));
    const pending = c.pending_command_id
      ? (" · sync w toku" + (c.probe_hostname ? (" przez " + c.probe_hostname) : ""))
      : "";
    const status = h("p", { class: "note" }, conn || c.base_url
      ? ("Połączenie: " + fmtDate(c.updated_at) + " · secret: " + (c.secret_set ? "ustawiony" : "brak")
        + (c.probe_hostname ? (" · skaner: " + c.probe_hostname + (c.probe_online ? " (online)" : " (offline)")) : "")
        + pending + (c.last_error ? (" · " + c.last_error) : ""))
      : "Brak połączenia — potrzebne wyłącznie do odczytu listy jobów z API (przez skaner LAN).");
    const lanNote = h("p", { class: "note" },
      "Panel MDR nie łączy się bezpośrednio z Directorem w LAN klienta (np. 192.168.x.x:4443). ",
      "Synchronizacja idzie przez Scan Server / sondę w LAN: skaner loguje się do API Nakivo (read-only), pobiera statusy jobów i odsyła je do panelu.");
    if (!can("admin")) {
      return h("section", { class: "card" }, h("h2", {}, "Połączenie API (Director)"), lanNote, status,
        conn || c.base_url ? h("p", { class: "mono" }, (c.base_url || "") + " · " + (c.username || "")) : h("p", { class: "muted" }, "Skontaktuj się z adminem MSP."));
    }
    const url = inp({ placeholder: "https://192.168.2.82:4443", value: c.base_url || "" });
    const user = inp({ placeholder: "konto serwisowe (read)", value: c.username || "", autocomplete: "off" });
    const pass = inp({ type: "password", placeholder: c.secret_set ? "•••••• (puste = bez zmian)" : "hasło", autocomplete: "new-password" });
    const fp = inp({ placeholder: "AA:BB:… (opcjonalny pin TLS)", value: c.tls_fingerprint || "" });
    const probeSel = h("select", { id: "nk-probe" },
      h("option", { value: "" }, "— auto (preferuj Scan Server online) —"),
      ...cands.map((a) => h("option", {
        value: a.id,
        selected: c.probe_agent_id === a.id ? true : null,
      }, (a.is_scan_server ? "Skaner · " : "Sonda · ") + (a.hostname || a.id.slice(0, 8))
        + (a.online ? " · online" : "")
        + (a.last_ip ? (" · " + a.last_ip) : "")
        + (a.client ? (" · " + a.client) : ""))));
    const form = h("form", { class: "grid2", onsubmit: async (e) => {
      e.preventDefault();
      const tid = tenantSel.value || state.contextTenant || "";
      const ok = await withTotp("Połączenie API Nakivo (odczyt)", "Zapisujemy dane dostępu i skaner LAN — panel nie łączy się z Directorem po internecie.",
        (code) => api("PUT", "/settings/nakivo", {
          tenant_id: tid, base_url: url.value.trim(), username: user.value.trim(), password: pass.value,
          tls_fingerprint: fp.value.trim(), probe_agent_id: probeSel.value || "", totp_code: code,
        }), "Zapisz");
      if (ok) render();
    } }, field("nk-tenant", "Klient (tenant)", tenantSel),
      field("nk-url", "Adres Director (HTTPS, LAN)", url), field("nk-user", "Konto API", user),
      field("nk-pass", "Hasło (write-only w panelu)", pass), field("nk-fp", "Odcisk TLS", fp),
      field("nk-probe", "Skaner / sonda LAN", probeSel),
      h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Zapisz połączenie")));
    const sync = (conn || c.base_url) && c.secret_set ? h("button", { class: "btn", onclick: async () => {
      const ok = await withTotp("Synchronizacja przez skaner LAN",
        "Kolejkuje podpisaną komendę nakivo_sync do skanera — on odczyta API Directora i prześle statusy do panelu (bez PATCH/restore).",
        (code) => api("POST", "/settings/nakivo/sync", {
          totp_code: code,
          tenant_id: tenantSel.value || state.contextTenant || "",
          probe_agent_id: probeSel.value || "",
        }), "Synchronizuj");
      if (ok) {
        info("Sync w kolejce", h("p", {}, "Komenda poszła do skanera LAN. Odśwież zakładkę „Ostatnie kopie” za chwilę."));
        render();
      }
    } }, c.pending_command_id ? "Sync w toku…" : "Synchronizuj przez skaner") : null;
    return h("section", { class: "card" }, h("h2", {}, "Połączenie API Directora"), lanNote, status, form,
      h("div", { class: "row-actions mt" }, sync),
      h("p", { class: "note" }, "Sync = import statusów do panelu przez skaner. Żadnych PATCH jobów / restore z tej konsoli."));
  }
  function nakivoReportPane() {
    return h("section", { class: "card" }, h("h2", {}, "Raport statusu kopii"),
      h("p", { class: "note" }, "Eksport bieżącego podglądu jobów (CSV/PDF). Nie zmienia ustawień w Nakivo."),
      h("div", { class: "row-actions" },
        can("operator") ? h("button", { class: "btn primary", onclick: () => downloadReport("backup_rpo", "csv") }, "CSV") : null,
        can("operator") ? h("button", { class: "btn", onclick: () => downloadReport("backup_rpo", "pdf") }, "PDF") : null,
        h("a", { class: "btn sm", href: "#/raporty" }, "Wszystkie raporty")));
  }

  // ---------- O produkcie (opis Ar-Net Control Panel) ----------
  function viewProduct() {
    const ver = (state.me && state.me.version) || "—";
    const mods = [
      ["Network", "Discovery CIDR, mapa, checki ICMP/TCP/HTTP/SNMP/OID/v3, Syslog/traps, NetFlow v5 UDP, MIB browser (JSON), alerty."],
      ["Inventory", "HW/SW, SMART, usługi, historia zmian, licencje, MSI, WU, remote desktop HTML5, OTA, rejestr zasobów IT, QR, skaner offline."],
      ["Users / SmartTime", "Czas pracy, aplikacje, WWW, wydruki+koszt, łącze, screenshoty, e-mail headers, blokady, produktywność, AD tree + LDAP sync."],
      ["DataGuard", "USB audit/block, file-audit, ACL, device classes, BitLocker/Firewall, polityki per oddział/grupa AD."],
      ["HelpDesk", "Tickety + host/IM/RD, SLA/KPI, pola własne, zastępstwa, KB, chat, broadcast, IMAP→ticket, sygnalista."],
      ["Alarmy / Raporty", "Reguły event→akcja, SMTP/webhook (test-send), szablony CSV/PDF, harmonogramy cron."],
      ["MSP / Admin", "Tenant+oddziały, RBAC, audyt, allowlist IP, TOTP, konektory AD LDAP."],
      ["Nakivo (extra)", "Read-only monitoring ostatnich kopii z API Directora — bez zmiany ustawień jobów; restore później."],
    ];
    shell(h("div", { class: "stack" },
      moduleBanner("Platforma · O produkcie",
        "Ar-Net Control Panel — konsola MSP utrzymania IT z modułem HelpDesk.",
        ["Network", "Inventory", "Users", "DataGuard", "SmartTime", "Nakivo"],
        [h("a", { class: "btn sm", href: "https://ar-net.info/", target: "_blank", rel: "noopener" }, "ar-net.info"),
         h("a", { class: "btn sm", href: "/dokumentacja", target: "_blank", rel: "noopener" }, "Dokumentacja"),
         h("a", { class: "btn sm", href: "#/przeglad" }, "Przegląd")]),
      h("section", { class: "card" },
        h("h2", {}, "Czym jest Ar-Net Control"),
        h("p", {}, "Panel MSP utrzymania IT: agenci Windows mTLS, sieć, patche, Inventory, Users/SmartTime, DataGuard, HelpDesk, Nakivo (podgląd kopii)."),
        h("p", { class: "muted" }, "Panel v" + ver + " · Agent Windows ≥ 0.12.1 · Okno serwisowe zwykle 20:00–2:00."),
        h("p", {}, "Marka: ", h("strong", {}, "Ar-Net"), " · ", h("strong", {}, ""), " (Szczecin).")),
      h("section", { class: "card" },
        h("h2", {}, "Moduły"),
        h("div", { class: "cols" }, ...mods.map(([t, d]) => h("div", { class: "card" }, h("h3", {}, t), h("p", { class: "muted" }, d))))),
      h("section", { class: "card" },
        h("h2", {}, "Odpowiedniki produktowe (honesty)"),
        h("ul", {},
          h("li", {}, "IPFIX v10 + sFlow v5 UDP w panelu; MIB: importer SMIv2 subset (.mib), nie pełny RFC 2578"),
          h("li", {}, "RSoP + lokalne LGPO/registry (bez zapisu na Domain Controller)"),
          h("li", {}, "Cloud Relay dial-out; PAC + lokalny proxy + WFP deny-default (bez kernel MITM)"),
          h("li", {}, "UIA active-tab (nie sniffer DPI); agent-android w repo (listing Play poza hostingiem)")),
        h("p", { class: "note" }, "Publiczna dokumentacja: /dokumentacja · /changelog.")),
      h("p", { class: "note" }, "Kontakt: biuro@ar-net.info")));
  }

  const REPORT_KINDS = [
    ["patch_compliance", "Brakujące KB / zgodność patchy", "Lista KB per host"],
    ["agent_outdated", "Agenci outdated (OTA)", "Wersja vs najnowszy release"],
    ["network_uptime", "Sieć — uptime %", "Historia statusu urządzeń (zakres dat poniżej)"],
    ["backup_rpo", "Nakivo — status kopii", "Ostatnie joby / sukces z API (read-only)"],
    ["license_compliance", "Licencje", "Seats vs zainstalowane (delta)"],
    ["security_summary", "Aktywność logowań", "4624/4625 z Event Log (ops)"],
    ["inventory_snapshot", "Inwentaryzacja — snapshot", "Hosty, wersja agenta, liczba pakietów"],
    ["inventory_changes", "Zmiany inwentaryzacji", "Dodane/usunięte oprogramowanie"],
    ["usb_events", "USB / DataGuard", "Podłączenia nośników"],
    ["visited_websites", "Odwiedzone strony WWW", "Domeny DNS Activity"],
    ["app_usage", "Użycie aplikacji", "Czas aktywny / running"],
    ["app_usage_by_group", "Użycie wg grupy", "Document editing / Web Browsing / E-mail…"],
    ["work_time", "Czas pracy", "Sesje aktywne / idle"],
    ["print_audit", "Audyt wydruków", "Drukarka · strony · dokument"],
    ["email_headers", "Nagłówki e-mail", "From/To/Subject"],
    ["productivity_summary", "Produktywność", "Kategorie app/WWW"],
    ["usb_file_audit", "DataGuard file-audit", "Operacje na nośnikach"],
    ["block_violations", "Blokady app/WWW", "Próby obejścia polityk"],
    ["bandwidth_summary", "Łącze / bandwidth", "Ruch LAN i Internet per dzień"],
    ["alerts_summary", "Alerty", "Otwarte i historyczne alerty panelu"],
    ["helpdesk_sla", "HelpDesk SLA", "Zgłoszenia i naruszenia resolve_due"],
    ["asset_relations", "Relacje zasobów (CMDB)", "Zależności asset↔asset/user/license"],
    ["asset_ops", "Operacje zasobów / ticket↔asset", "Powiązania HelpDesk ↔ Assets"],
    ["login_audit", "Audyt logowań (Users)", "4624/4625 — dedykowany kind"],
    ["network_map_uptime", "Uptime mapy sieci", "Urządzenia z network_maps"],
    ["exe_inventory", "Katalog EXE (hosty)", "Program Files + metadane plików"],
    ["snmp_oid_status", "SNMP OID / profile", "Checki snmp_oid i sysDescr"],
    ["mobile_inventory_audit", "Audyt skanów mobile", "Barcode inventory + match"],
    ["port_map_summary", "Port mapping", "Switch if ↔ peer"],
    ["helpdesk_aging", "HelpDesk aging", "Otwarte zgłoszenia wg wieku"],
    ["software_seats", "Licencje seats", "Seats vs installed"],
    ["traps_summary", "SNMP traps", "Agregat trapów per dzień"],
    ["dataguard_acl_summary", "DataGuard ACL", "ACL R/W/X + apply-on-logon"],
    ["smarttime_top_users", "SmartTime top users", "Najbardziej aktywni użytkownicy"],
    ["port_traffic", "Port traffic", "SNMP if counters na zmapowanych portach"],
    ["deploy_msi_status", "Dystrybucja MSI", "Status komend deploy_msi"],
    ["usb_temp_history", "USB temp unblock", "Historia tymczasowych odblokowań"],
    ["deferred_deploys", "Defer deploy", "Kolejka offline → online"],
    ["agent_online_summary", "Agenci online", "Heartbeat / online summary"],
    ["syslog_summary", "Syslog summary", "Facility/severity aggregates"],
    ["netflow_summary", "NetFlow summary", "Agregaty day-level"],
    ["file_scan_summary", "File scan", "Wyniki skanu plików"],
    ["hd_approvals_pending", "HD approvals", "Oczekujące akceptacje"],
    ["script_runs_summary", "Script runs", "Batchy PowerShell"],
    ["compliance_acks", "Compliance acks", "Potwierdzenia notices"],
    ["whistleblower_inbox", "Whistleblower", "Skrzynka zgłoszeń"],
    ["startup_items", "Startup items", "Run keys / login items"],
    ["registry_inventory", "Registry inventory", "Skan kluczy rejestru"],
    ["screenshot_summary", "Screenshots", "Agregat zrzutów ekranu"],
    ["hd_broadcasts", "HD broadcasts", "Komunikaty i ACK"],
    ["hd_chat_summary", "HD chat", "Wątki chat HelpDesk"],
    ["mobile_mdm_summary", "Mobile MDM", "Urządzenia mobile"],
    ["agent_rollouts", "Agent rollouts", "OTA canary/staged"],
    ["check_failures", "Check failures", "Nieudane checki sieci"],
    ["msi_catalog", "MSI catalog", "Pakiety w katalogu"],
    ["offline_scans", "Offline scans", "Sesje offline scanner"],
    ["remote_sessions", "Remote sessions", "Sesje RD"],
    ["im_messages", "Tray IM", "Wiadomości tray IM"],
    ["map_devices_by_group", "Mapa wg grupy", "Firewall/NAS/Switch/Printer"],
    ["asset_attributes", "Asset attributes", "Własne atrybuty assets"],
    ["asset_types_catalog", "Asset types", "Typy + schemat atrybutów"],
    ["hd_custom_fields", "HD custom fields", "Pola własne ticketów"],
    ["winget_commands", "WinGet upgrades", "Komendy winget_upgrade"],
    ["trap_oid_detail", "Trap OID detail", "SNMP traps szczegóły"],
    ["after_hours_apps", "After hours", "Sesje poza godzinami"],
    ["software_patterns", "Software patterns", "Wzorce licencyjne"],
    ["ad_group_members", "AD group members", "Członkowie grup AD"],
    ["network_sites_summary", "Sites summary", "Lokalizacje sieci"],
    ["license_keys", "License keys", "Licencje (has_key)"],
    ["print_cost_summary", "Print cost", "Koszt wydruków"],
    ["productivity_rules", "Productivity rules", "Reguły kategorii"],
    ["mobile_mdm_commands", "MDM commands", "Lock/wipe/unlock"],
    ["quiet_hours_rules", "Quiet hours", "Reguły z quiet hours"],
    ["map_context_tools", "Map tools", "Narzędzia PPM mapy"],
    ["local_policy_apply", "Local policy", "Historia apply_local_policy"],
    ["alert_rules_catalog", "Alert rules", "Katalog reguł alertów"],
    ["remote_file_transfers", "RD file transfer", "Transfer plików w sesji"],
    ["hd_broadcast_gaps", "Broadcast gaps", "Dostarczone vs ACK"],
    ["hd_time_log", "HD time log", "Czas pracy na ticketach"],
    ["hd_category_backlog", "HD backlog", "Open wg kategorii"],
    ["hd_substitutions", "HD substitutions", "Zastępstwa"],
    ["asset_by_type", "Assets by type", "Agregat typów"],
    ["mobile_barcode_scans", "Barcode scans", "Match status"],
    ["system_errors_summary", "System errors", "Event log errors"],
    ["commands_ops_summary", "Commands ops", "Ops command mix"],
    ["bandwidth_by_process", "Bandwidth process", "Ruch per proces"],
    ["alert_action_log", "Alert actions", "Log akcji alertów"],
    ["ad_sync_health", "AD sync", "Connector health"],
    ["dataguard_device_policy", "DG device policy", "Klasy urządzeń"],
    ["mib_oid_catalog", "MIB OID catalog", "Spłaszczone OID"],
    ["audit_log_export", "Audit export", "Audit log CSV"],
    ["winget_inventory", "WinGet inventory", "Pakiety + dostępne upgrade"],
    ["dataguard_ntfs_paths", "DG NTFS paths", "ACL z path_prefix / deny_paths"],
    ["business_hours_config", "Business hours", "Godziny pracy Activity"],
    ["winget_upgrades_due", "WinGet upgrades due", "Dostępne aktualizacje"],
    ["smtp_server_status", "SMTP serwera", "Status global SMTP"],
    ["trap_oid_labeled", "Traps OID+label", "Trapy z etykietą MIB"],
    ["productivity_by_day", "Produktywność wg dnia", "Score / levels per dzień"],
    ["work_time_by_day", "Czas pracy wg dnia", "Aktywny/idle per dzień"],
    ["app_usage_top", "Top aplikacje", "Najczęściej używane exe"],
    ["website_top", "Top WWW", "Najczęściej odwiedzane domeny"],
    ["idle_time_summary", "Podsumowanie idle", "Przerwy per konto"],
    ["print_by_user", "Wydruki per użytkownik", "Strony / koszt per konto"],
    ["screenshot_by_user", "Screenshoty per użytkownik", "Liczba zrzutów"],
    ["email_volume_summary", "Wolumen e-mail", "Nagłówki per dzień/konto"],
    ["block_violations_by_day", "Blokady wg dnia", "Naruszenia app/WWW"],
    ["after_hours_www", "WWW po godzinach", "Domeny poza business hours"],
    ["devices_by_site", "Urządzenia wg lokalizacji", "Licznik urządzeń"],
    ["checks_by_kind", "Checki wg typu", "ICMP/TCP/HTTP/SNMP…"],
    ["alerts_open_aging", "Otwarte alerty — aging", "Wiek otwartych alertów"],
    ["snmp_interface_summary", "SNMP if counters", "Agregat liczników"],
    ["netflow_top_talkers", "NetFlow top talkers", "Top src/dst"],
    ["discovery_hosts_summary", "Discovery hosts", "Hosty z/bez agenta"],
    ["map_uptime_by_device", "Uptime per urządzenie", "Historia checków"],
    ["agents_by_version", "Agenci wg wersji", "Rozkład wersji OTA"],
    ["software_install_delta", "Delta oprogramowania", "Dodane/usunięte SW"],
    ["hardware_summary", "Sprzęt — summary", "CPU/RAM/dysk snapshot"],
    ["patch_missing_by_kb", "Brakujące KB (agregat)", "KB × hosty"],
    ["license_overuse", "Licencje — overuse", "Installed > seats"],
    ["winget_source_summary", "WinGet sources", "Źródła pakietów"],
    ["asset_relations_count", "Relacje assets — count", "Typ relacji × liczba"],
    ["usb_events_by_day", "USB events wg dnia", "Podłączenia nośników"],
    ["usb_file_ops_summary", "USB file ops", "Operacje file-audit"],
    ["dataguard_acl_principals", "DataGuard ACL principals", "Lista principal/SID"],
    ["device_policy_principals", "Device policy per SID", "Klasy urządzeń per principal"],
    ["login_failures_summary", "Nieudane logowania", "4625 agregat"],
    ["alert_rules_fire_rate", "Alert rules fire rate", "Akcje alertów"],
    ["notify_channel_health", "Kanały powiadomień", "Enabled / kind"],
    ["hd_tickets_by_status", "HD tickety wg statusu", "Open/closed…"],
    ["hd_sla_breaches", "HD SLA breaches", "Naruszenia resolve_due"],
    ["hd_agent_workload", "HD workload", "Tickety per assignee"],
  ];

  function reportRangeDefaults() {
    const to = new Date();
    const from = new Date(to);
    from.setDate(from.getDate() - 30);
    return { from: from.toISOString().slice(0, 10), to: to.toISOString().slice(0, 10) };
  }

  async function reportAccountSelect() {
    const sel = h("select", { id: "report-account", class: "sm" });
    sel.appendChild(h("option", { value: "" }, "Wszyscy użytkownicy"));
    const cur = activityAccountParam();
    try {
      const def = reportRangeDefaults();
      const r = await api("GET", "/activity/accounts" + activityQS(def.from, def.to, { account: "" }));
      (r.accounts || []).forEach((a) => {
        const v = a.account || "";
        if (!v || lookGarbledAccount(v)) return;
        sel.appendChild(h("option", { value: v, selected: v === cur ? true : null }, fmtAccountLabel(v)));
      });
      if (cur && ![...sel.options].some((o) => o.value === cur)) {
        sel.appendChild(h("option", { value: cur, selected: true }, fmtAccountLabel(cur)));
      }
    } catch (_) { /* ignore — lista opcjonalna */ }
    if (cur) sel.value = cur;
    return sel;
  }

  async function reportFiltersCard() {
    const def = reportRangeDefaults();
    const accountSel = await reportAccountSelect();
    const branchSel = h("select", { id: "report-branch", class: "sm" }, h("option", { value: "" }, "Wszystkie oddziały"));
    const mapSel = h("select", { id: "report-map", class: "sm" }, h("option", { value: "" }, "Wszystkie mapy"));
    try {
      const clients = await api("GET", "/clients").catch(() => ({ branches: [] }));
      (clients.branches || []).forEach((b) => {
        branchSel.appendChild(h("option", { value: b.id }, (b.tenant || "") + " / " + b.name));
      });
    } catch (_) { /* ignore */ }
    try {
      const maps = await api("GET", "/network/maps").catch(() => ({ maps: [] }));
      (maps.maps || []).forEach((m) => {
        mapSel.appendChild(h("option", { value: m.id }, m.name || m.id));
      });
    } catch (_) { /* ignore */ }
    return h("section", { class: "card" },
      h("h2", {}, "Zakres i format"),
      h("p", { class: "note" }, "Daty/konto → Activity, login_audit i security_summary. Oddział → inventory/logowania. Mapa → network_map_uptime."),
      h("div", { class: "form-row row-actions", style: "flex-wrap:wrap;gap:.75rem;align-items:end" },
        h("label", {}, "Od", h("input", { type: "date", id: "report-from", value: def.from })),
        h("label", {}, "Do", h("input", { type: "date", id: "report-to", value: def.to })),
        h("label", {}, "Użytkownik Windows", accountSel),
        h("label", {}, "Oddział", branchSel),
        h("label", {}, "Mapa sieci", mapSel),
        h("label", {}, "Format",
          h("select", { id: "report-format" },
            h("option", { value: "csv" }, "CSV"),
            h("option", { value: "pdf" }, "PDF")))));
  }

  function reportScopeParams(opts) {
    const fromEl = document.getElementById("report-from");
    const toEl = document.getElementById("report-to");
    const acctEl = document.getElementById("report-account");
    const branchEl = document.getElementById("report-branch");
    const mapEl = document.getElementById("report-map");
    return {
      from: (opts && opts.from) || (fromEl && fromEl.value) || "",
      to: (opts && opts.to) || (toEl && toEl.value) || "",
      account: (opts && opts.account) || (acctEl && acctEl.value) || activityAccountParam() || "",
      branch_id: (opts && opts.branch_id) || (branchEl && branchEl.value) || "",
      network_map_id: (opts && opts.network_map_id) || (mapEl && mapEl.value) || "",
    };
  }

  function selectedReportFormat(override) {
    if (override) return override;
    const el = document.getElementById("report-format");
    return (el && el.value) || "csv";
  }

  // ---------- Raporty (first-class, nie tylko w Ustawieniach) ----------
  function reportClientLabel() {
    if (state.me && state.me.tenant_name) return state.me.tenant_name;
    if (state.contextTenant && state._clientsCache) {
      const c = state._clientsCache.find((x) => x.id === state.contextTenant);
      if (c && c.name) return c.name;
    }
    return "Wszyscy klienci";
  }

  function reportMsLabel(ms) {
    const n = Number(ms) || 0;
    if (n < 1000) return n + " ms";
    const sec = Math.round(n / 1000);
    if (sec < 60) return sec + " s";
    const min = Math.floor(sec / 60);
    if (min < 60) return min + " min " + (sec % 60) + " s";
    const hr = Math.floor(min / 60);
    return hr + " h " + (min % 60) + " min";
  }

  function reportLevelLabel(lvl) {
    const m = {
      productive: "Produktywny",
      unproductive: "Nieproduktywny",
      neutral: "Neutralny",
      unclassified: "Bez kategorii",
    };
    return m[lvl] || lvl || "—";
  }

  function buildReportDocument(data, kind, label) {
    const title = (data && data.title) || label || kind;
    const client = reportClientLabel();
    const from = (data && data.from) || "—";
    const to = (data && data.to) || "—";
    const account = (data && data.account) || "Wszyscy użytkownicy";
    const generated = (data && data.generated_at) ? fmtDate(data.generated_at) : "—";
    const headers = (data && data.headers) || [];
    const rows = (data && data.rows) || [];
    const meta = h("div", { class: "rp-meta" },
      h("div", {}, h("span", { class: "rp-meta-k" }, "Klient"), h("strong", {}, client)),
      h("div", {}, h("span", { class: "rp-meta-k" }, "Okres"), h("strong", {}, from + " — " + to)),
      h("div", {}, h("span", { class: "rp-meta-k" }, "Użytkownik"), h("strong", {}, account === "Wszyscy użytkownicy" ? account : (fmtAccountLabel(account) || account))),
      h("div", {}, h("span", { class: "rp-meta-k" }, "Wygenerowano"), h("strong", {}, generated)));
    const head = h("header", { class: "rp-doc-head" },
      h("div", { class: "rp-brand" },
        h("div", { class: "rp-logo" }, "Ar-Net"),
        h("div", { class: "rp-brand-sub" }, "Control Panel · Raport")),
      h("h1", { class: "rp-title" }, title),
      meta);

    if (kind === "productivity_summary") {
      const summaries = rows.filter((r) => r[0] === "user_summary");
      const levels = rows.filter((r) => r[0] === "user_level");
      const overallLevels = rows.filter((r) => r[0] === "overall_level");
      const taxo = rows.filter((r) => r[0] === "taxonomy_example");
      const details = rows.filter((r) => r[0] === "detail").slice(0, 80);
      const bars = summaries.slice(0, 12).map((s) => {
        const acct = s[1] || "";
        const pct = Number(s[6]) || 0;
        const byLvl = {};
        levels.filter((l) => l[1] === acct).forEach((l) => { byLvl[l[2] || l[4]] = Number(l[6]) || 0; });
        return h("div", { class: "rp-prod-row" },
          h("div", { class: "rp-prod-name" }, fmtAccountLabel(acct) || acct),
          h("div", { class: "rp-prod-bar" },
            h("i", { class: "ok", style: "width:" + Math.max(0, Math.min(100, byLvl.productive || 0)) + "%" }),
            h("i", { class: "neu", style: "width:" + Math.max(0, Math.min(100, byLvl.neutral || 0)) + "%" }),
            h("i", { class: "bad", style: "width:" + Math.max(0, Math.min(100, byLvl.unproductive || 0)) + "%" }),
            h("i", { class: "unk", style: "width:" + Math.max(0, Math.min(100, byLvl.unclassified || 0)) + "%" })),
          h("div", { class: "rp-prod-pct" }, pct.toFixed(1) + "%"));
      });
      const overallBox = overallLevels.length ? h("div", { class: "rp-kpis" },
        ...overallLevels.map((l) => h("div", { class: "rp-kpi" },
          h("div", { class: "rp-kpi-l" }, reportLevelLabel(l[4] || l[2])),
          h("div", { class: "rp-kpi-v" }, reportMsLabel(l[5])),
          h("div", { class: "rp-kpi-s" }, (Number(l[6]) || 0).toFixed(1) + "%")))) : null;
      const taxoTable = taxo.length ? h("table", { class: "rp-table" },
        h("thead", {}, h("tr", {}, ["Poziom", "Kategoria", "Przykłady domen"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...taxo.map((r) => h("tr", {},
          h("td", {}, reportLevelLabel(r[4])),
          h("td", {}, r[7] || "—"),
          h("td", { class: "mono" }, r[2] || "—"))))) : null;
      const detTable = details.length ? h("table", { class: "rp-table" },
        h("thead", {}, h("tr", {}, ["Konto", "Pozycja", "Typ", "Poziom", "Czas", "Kategoria"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...details.map((r) => h("tr", {},
          h("td", {}, fmtAccountLabel(r[1]) || r[1] || "—"),
          h("td", {}, r[2] || "—"),
          h("td", {}, r[3] || "—"),
          h("td", {}, reportLevelLabel(r[4])),
          h("td", { class: "mono" }, reportMsLabel(r[5])),
          h("td", {}, r[7] || "—"))))) : h("p", { class: "rp-empty" }, "Brak szczegółów aplikacji/WWW w okresie.");
      return h("article", { class: "rp-doc" }, head,
        taxoTable ? h("section", { class: "rp-section" },
          h("h2", {}, "Klasyfikacja stron (przykłady)"),
          h("p", { class: "note" }, "Poziomy produktywne / nieproduktywne / neutralne z przykładowymi domenami."),
          taxoTable) : null,
        h("section", { class: "rp-section" },
          h("h2", {}, "Produktywność użytkowników"),
          h("p", { class: "rp-legend" },
            h("span", { class: "rp-lg ok" }, "Produktywny"),
            h("span", { class: "rp-lg neu" }, "Neutralny"),
            h("span", { class: "rp-lg bad" }, "Nieproduktywny"),
            h("span", { class: "rp-lg unk" }, "Bez kategorii")),
          overallBox,
          bars.length ? h("div", { class: "rp-prod-list" }, ...bars) : h("p", { class: "rp-empty" }, "Brak danych produktywności.")),
        h("section", { class: "rp-section" },
          h("h2", {}, "Szczegóły (aplikacje / WWW)"),
          detTable));
    }

    if (kind === "visited_websites") {
      const taxo = rows.filter((r) => r[0] === "taxonomy_example");
      const summaries = rows.filter((r) => r[0] === "level_summary");
      const tops = rows.filter((r) => r[0] === "top_example");
      const details = rows.filter((r) => r[0] === "detail").slice(0, 120);
      // Backward-compatible: flat CSV without section column.
      const flat = (!taxo.length && !summaries.length && !details.length)
        ? rows.filter((r) => r[0] !== "section").slice(0, 120) : [];
      const secLabel = (sec) => {
        const n = Number(sec) || 0;
        if (n < 60) return n + " s";
        const m = Math.floor(n / 60);
        return m < 60 ? m + " min" : Math.floor(m / 60) + " h " + (m % 60) + " min";
      };
      const sumBox = summaries.length ? h("div", { class: "rp-kpis" },
        ...summaries.map((s) => h("div", { class: "rp-kpi" },
          h("div", { class: "rp-kpi-l" }, reportLevelLabel(s[7])),
          h("div", { class: "rp-kpi-v" }, secLabel(s[6])),
          h("div", { class: "rp-kpi-s" }, (s[9] || s[4] || "—"))))) : null;
      const taxoTable = taxo.length ? h("table", { class: "rp-table" },
        h("thead", {}, h("tr", {}, ["Poziom", "Kategoria", "Przykłady domen"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...taxo.map((r) => h("tr", {},
          h("td", {}, reportLevelLabel(r[7])),
          h("td", {}, r[8] || "—"),
          h("td", { class: "mono" }, r[9] || "—"))))) : null;
      const topTable = tops.length ? h("table", { class: "rp-table" },
        h("thead", {}, h("tr", {}, ["Poziom", "Domena", "Czas"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...tops.slice(0, 30).map((r) => h("tr", {},
          h("td", {}, reportLevelLabel(r[7])),
          h("td", { class: "mono" }, r[4] || "—"),
          h("td", { class: "mono" }, secLabel(r[6])))))) : null;
      const detTable = (details.length || flat.length) ? h("table", { class: "rp-table" },
        h("thead", {}, h("tr", {},
          (details.length
            ? ["Dzień", "Host", "Konto", "Domena", "Wizyty", "Czas", "Poziom", "Kategoria"]
            : ["Dzień", "Host", "Konto", "Domena", "Wizyty", "Czas", "Poziom", "Kategoria"]
          ).map((x) => h("th", {}, x)))),
        h("tbody", {}, ...(details.length ? details : flat).map((r) => {
          if (details.length) {
            return h("tr", {},
              h("td", {}, r[1] || "—"), h("td", {}, r[2] || "—"),
              h("td", {}, fmtAccountLabel(r[3]) || r[3] || "—"),
              h("td", { class: "mono" }, r[4] || "—"),
              h("td", {}, r[5] || "—"), h("td", { class: "mono" }, secLabel(r[6])),
              h("td", {}, reportLevelLabel(r[7])), h("td", {}, r[8] || "—"));
          }
          return h("tr", {},
            h("td", {}, r[0] || "—"), h("td", {}, r[1] || "—"),
            h("td", {}, fmtAccountLabel(r[2]) || r[2] || "—"),
            h("td", { class: "mono" }, r[3] || "—"),
            h("td", {}, r[4] || "—"), h("td", { class: "mono" }, secLabel(r[5])),
            h("td", {}, reportLevelLabel(r[6])), h("td", {}, r[7] || "—"));
        }))) : h("p", { class: "rp-empty" }, "Brak odwiedzin WWW w okresie.");
      return h("article", { class: "rp-doc" }, head,
        taxoTable ? h("section", { class: "rp-section" },
          h("h2", {}, "Klasyfikacja stron (przykłady)"), taxoTable) : null,
        h("section", { class: "rp-section" },
          h("h2", {}, "Czas wg poziomu"),
          h("p", { class: "rp-legend" },
            h("span", { class: "rp-lg ok" }, "Produktywny"),
            h("span", { class: "rp-lg neu" }, "Neutralny"),
            h("span", { class: "rp-lg bad" }, "Nieproduktywny"),
            h("span", { class: "rp-lg unk" }, "Bez kategorii")),
          sumBox || h("p", { class: "rp-empty" }, "Brak podsumowania czasu.")),
        topTable ? h("section", { class: "rp-section" },
          h("h2", {}, "Top domeny per poziom"), topTable) : null,
        h("section", { class: "rp-section" },
          h("h2", {}, "Odwiedzone domeny"), detTable));
    }

    const colCount = Math.max(headers.length, ...(rows.slice(0, 1).map((r) => r.length)), 1);
    const ths = (headers.length ? headers : Array.from({ length: colCount }, (_, i) => "Kolumna " + (i + 1)))
      .map((x) => h("th", {}, String(x)));
    const maxRows = 250;
    const bodyRows = rows.slice(0, maxRows).map((r) => h("tr", {},
      ...Array.from({ length: colCount }, (_, i) => h("td", {}, r[i] == null || r[i] === "" ? "—" : String(r[i])))));
    return h("article", { class: "rp-doc" }, head,
      h("section", { class: "rp-section" },
        h("h2", {}, "Dane raportu"),
        h("p", { class: "rp-count" }, String((data && data.row_count) || rows.length) + " wierszy"
          + (rows.length > maxRows ? " (podgląd: pierwsze " + maxRows + ")" : "")),
        rows.length
          ? h("div", { class: "rp-table-wrap" }, h("table", { class: "rp-table" }, h("thead", {}, h("tr", {}, ...ths)), h("tbody", {}, ...bodyRows)))
          : h("p", { class: "rp-empty" }, "Brak danych dla wybranych parametrów.")));
  }

  function closeReportPreview() {
    const el = document.getElementById("report-preview");
    if (el) el.remove();
  }

  async function openReportPreview(kind, label) {
    closeReportPreview();
    const def = reportRangeDefaults();
    const scope = reportScopeParams({});
    const initFrom = scope.from || def.from;
    const initTo = scope.to || def.to;
    const initAcct = scope.account || "";
    const initBranch = scope.branch_id || "";
    const initMap = scope.network_map_id || "";

    const previewPane = h("div", { class: "rp-preview-pane" },
      h("div", { class: "rp-waiting" },
        h("h2", {}, "Oczekiwanie na wartości parametrów"),
        h("p", {}, "Ustaw zakres dat i użytkownika w panelu po prawej, potem kliknij „Pobierz dane”.")));
    const errBox = h("p", { class: "err rp-side-err", role: "alert" });
    const fromInput = h("input", { type: "date", id: "rp-from", value: initFrom });
    const toInput = h("input", { type: "date", id: "rp-to", value: initTo });
    const acctSel = h("select", { id: "rp-account", class: "sm" });
    acctSel.appendChild(h("option", { value: "" }, "Wszyscy użytkownicy"));
    const branchSel = h("select", { id: "rp-branch", class: "sm" }, h("option", { value: "" }, "Wszystkie oddziały"));
    const mapSel = h("select", { id: "rp-map", class: "sm" }, h("option", { value: "" }, "Wszystkie mapy"));
    try {
      const r = await api("GET", "/activity/accounts" + activityQS(initFrom, initTo, { account: "" }));
      (r.accounts || []).forEach((a) => {
        const v = a.account || "";
        if (!v || lookGarbledAccount(v)) return;
        acctSel.appendChild(h("option", { value: v, selected: v === initAcct ? true : null }, fmtAccountLabel(v)));
      });
      if (initAcct && ![...acctSel.options].some((o) => o.value === initAcct)) {
        acctSel.appendChild(h("option", { value: initAcct, selected: true }, fmtAccountLabel(initAcct)));
      }
    } catch (_) { /* optional */ }
    if (initAcct) acctSel.value = initAcct;
    try {
      const clients = await api("GET", "/clients").catch(() => ({ branches: [] }));
      (clients.branches || []).forEach((b) => {
        branchSel.appendChild(h("option", { value: b.id, selected: b.id === initBranch ? true : null }, (b.tenant || "") + " / " + b.name));
      });
      if (initBranch) branchSel.value = initBranch;
    } catch (_) { /* ignore */ }
    try {
      const maps = await api("GET", "/network/maps").catch(() => ({ maps: [] }));
      (maps.maps || []).forEach((m) => {
        mapSel.appendChild(h("option", { value: m.id, selected: m.id === initMap ? true : null }, m.name || m.id));
      });
      if (initMap) mapSel.value = initMap;
    } catch (_) { /* ignore */ }

    const fetchBtn = h("button", { class: "btn primary", type: "button" }, "Pobierz dane");
    const csvBtn = h("button", { class: "btn", type: "button", disabled: true }, "Eksport CSV");
    const pdfBtn = h("button", { class: "btn", type: "button", disabled: true }, "Eksport PDF");
    let lastOpts = null;

    const doFetch = async () => {
      errBox.textContent = "";
      fetchBtn.disabled = true;
      fetchBtn.textContent = "Ładowanie…";
      previewPane.replaceChildren(h("div", { class: "rp-waiting" }, h("p", {}, "Generowanie podglądu…")));
      const opts = {
        from: fromInput.value || "", to: toInput.value || "", account: acctSel.value || "",
        branch_id: branchSel.value || "", network_map_id: mapSel.value || "",
      };
      try {
        const data = await api("POST", "/reports", {
          kind, format: "json",
          tenant_id: state.contextTenant || undefined,
          from: opts.from, to: opts.to, account: opts.account,
          branch_id: opts.branch_id || undefined,
          network_map_id: opts.network_map_id || undefined,
        });
        lastOpts = opts;
        csvBtn.disabled = false;
        pdfBtn.disabled = false;
        previewPane.replaceChildren(buildReportDocument(data, kind, label));
      } catch (e) {
        errBox.textContent = e.message || String(e);
        previewPane.replaceChildren(h("div", { class: "rp-waiting" },
          h("h2", {}, "Nie udało się pobrać danych"),
          h("p", {}, e.message || "Błąd API")));
        csvBtn.disabled = true;
        pdfBtn.disabled = true;
        lastOpts = null;
      } finally {
        fetchBtn.disabled = false;
        fetchBtn.textContent = "Pobierz dane";
      }
    };
    fetchBtn.onclick = () => { doFetch(); };
    csvBtn.onclick = () => { if (lastOpts) downloadReport(kind, "csv", lastOpts); };
    pdfBtn.onclick = () => { if (lastOpts) downloadReport(kind, "pdf", lastOpts); };

    const side = h("aside", { class: "rp-side" },
      h("h3", {}, "Parametry"),
      h("p", { class: "note" }, "Uzupełnij filtry i pobierz dane, aby zobaczyć podgląd dokumentu. Eksport używa tych samych parametrów."),
      h("label", {}, "Od", fromInput),
      h("label", {}, "Do", toInput),
      h("label", {}, "Użytkownik Windows", acctSel),
      h("label", {}, "Oddział", branchSel),
      h("label", {}, "Mapa sieci", mapSel),
      h("div", { class: "rp-side-actions" }, fetchBtn,
        h("button", { class: "btn ghost", type: "button", onclick: () => {
          fromInput.value = def.from; toInput.value = def.to; acctSel.value = "";
          errBox.textContent = "";
          csvBtn.disabled = true; pdfBtn.disabled = true; lastOpts = null;
          previewPane.replaceChildren(h("div", { class: "rp-waiting" },
            h("h2", {}, "Oczekiwanie na wartości parametrów"),
            h("p", {}, "Parametry zresetowane. Kliknij „Pobierz dane”.")));
        } }, "Resetuj")),
      h("h3", {}, "Eksport"),
      h("div", { class: "rp-side-actions" }, csvBtn, pdfBtn),
      errBox);

    const shellEl = h("div", { id: "report-preview", class: "rp-overlay", role: "dialog", "aria-modal": "true", "aria-label": "Podgląd raportu" },
      h("div", { class: "rp-toolbar" },
        h("div", { class: "rp-toolbar-title" },
          h("span", { class: "muted" }, "Podgląd raportu"),
          h("strong", {}, label || kind)),
        h("div", { class: "row-actions" },
          h("a", { class: "btn sm", href: "#/ustawienia/raporty" }, "Harmonogramy"),
          h("button", { class: "btn sm", type: "button", onclick: closeReportPreview }, "Zamknij"))),
      h("div", { class: "rp-layout" }, previewPane, side));
    document.body.appendChild(shellEl);
  }

  function viewReports() {
    return loadInto(async () => {
      const filters = await reportFiltersCard();
      let favorites = { favorites: [] }, history = { history: [] }, spaces = { spaces: [] };
      try { favorites = await api("GET", "/reports/favorites"); } catch (_) { /* ignore */ }
      try { history = await api("GET", "/reports/history"); } catch (_) { /* ignore */ }
      try { spaces = await api("GET", "/reports/spaces"); } catch (_) { /* ignore */ }
      // First visit: seed 5 category spaces + core favorites (last 30 days, PDF).
      if (can("operator") && (!(spaces.spaces || []).length || !(favorites.favorites || []).length)) {
        try {
          await api("POST", "/reports/ensure-defaults", { totp_code: "" });
          favorites = await api("GET", "/reports/favorites").catch(() => favorites);
          spaces = await api("GET", "/reports/spaces").catch(() => spaces);
        } catch (_) { /* ignore — button below still available */ }
      }

      const categories = [
        ["activity", "Activity / SmartTime", ["login_audit", "security_summary", "work_time", "app_usage", "app_usage_by_group", "visited_websites", "print_audit", "print_cost_summary", "email_headers", "productivity_summary", "productivity_rules", "productivity_by_day", "work_time_by_day", "app_usage_top", "website_top", "idle_time_summary", "print_by_user", "screenshot_by_user", "email_volume_summary", "block_violations", "block_violations_by_day", "bandwidth_summary", "bandwidth_by_process", "smarttime_top_users", "screenshot_summary", "compliance_acks", "whistleblower_inbox", "after_hours_apps", "after_hours_www", "ad_group_members", "business_hours_config"]],
        ["network", "Sieć", ["network_uptime", "network_map_uptime", "alerts_summary", "alert_rules_catalog", "alert_action_log", "quiet_hours_rules", "snmp_oid_status", "port_map_summary", "port_traffic", "traps_summary", "syslog_summary", "netflow_summary", "check_failures", "map_devices_by_group", "trap_oid_detail", "trap_oid_labeled", "network_sites_summary", "map_context_tools", "mib_oid_catalog", "devices_by_site", "checks_by_kind", "alerts_open_aging", "snmp_interface_summary", "netflow_top_talkers", "discovery_hosts_summary", "map_uptime_by_device"]],
        ["security", "Security / DataGuard", ["usb_events", "usb_file_audit", "dataguard_acl_summary", "usb_temp_history", "dataguard_device_policy", "dataguard_ntfs_paths", "usb_events_by_day", "usb_file_ops_summary", "dataguard_acl_principals", "device_policy_principals", "audit_log_export", "login_failures_summary", "alert_rules_fire_rate", "notify_channel_health", "smtp_server_status"]],
        ["inventory", "Inventory / CMDB", ["patch_compliance", "inventory_snapshot", "inventory_changes", "asset_relations", "asset_ops", "license_compliance", "software_seats", "exe_inventory", "mobile_inventory_audit", "startup_items", "registry_inventory", "msi_catalog", "offline_scans", "mobile_mdm_summary", "asset_attributes", "asset_types_catalog", "software_patterns", "license_keys", "asset_by_type", "mobile_barcode_scans", "winget_inventory", "winget_upgrades_due", "agents_by_version", "software_install_delta", "hardware_summary", "patch_missing_by_kb", "license_overuse", "winget_source_summary", "asset_relations_count"]],
        ["helpdesk", "HelpDesk / Ops", ["agent_outdated", "agent_online_summary", "agent_rollouts", "backup_rpo", "helpdesk_sla", "helpdesk_aging", "hd_approvals_pending", "hd_broadcasts", "hd_broadcast_gaps", "hd_chat_summary", "hd_custom_fields", "hd_time_log", "hd_category_backlog", "hd_substitutions", "hd_tickets_by_status", "hd_sla_breaches", "hd_agent_workload", "deploy_msi_status", "deferred_deploys", "script_runs_summary", "file_scan_summary", "remote_sessions", "remote_file_transfers", "im_messages", "winget_commands", "mobile_mdm_commands", "local_policy_apply", "commands_ops_summary", "system_errors_summary", "ad_sync_health"]],
      ];
      const kindMeta = Object.fromEntries(REPORT_KINDS.map(([k, l, h]) => [k, { label: l, hint: h }]));
      let wizStep = 1, wizCat = null, wizKind = null;
      const wizHost = h("div", { class: "stack" });
      const renderWizard = () => {
        if (wizStep === 1) {
          wizHost.replaceChildren(
            h("p", { class: "note" }, "Krok 1/3 — wybierz kategorię raportu."),
            h("div", { class: "row-actions", style: "flex-wrap:wrap;gap:8px" },
              ...categories.map(([id, label]) => h("button", {
                class: "btn" + (wizCat === id ? " primary" : ""),
                type: "button",
                onclick: () => { wizCat = id; wizStep = 2; renderWizard(); },
              }, label))));
          return;
        }
        if (wizStep === 2) {
          const cat = categories.find((c) => c[0] === wizCat) || categories[0];
          const kinds = (cat[2] || []).filter((k) => kindMeta[k]);
          wizHost.replaceChildren(
            h("p", { class: "note" }, "Krok 2/3 — szablon w kategorii „" + cat[1] + "”."),
            h("div", { class: "row-actions" },
              h("button", { class: "btn sm", type: "button", onclick: () => { wizStep = 1; renderWizard(); } }, "← Kategorie")),
            table(["Raport", "Id", ""], kinds.map((kind) => h("tr", {},
              h("td", {}, h("strong", {}, kindMeta[kind].label), h("div", { class: "muted", style: "font-size:12px" }, kindMeta[kind].hint)),
              h("td", { class: "mono muted" }, kind),
              h("td", {}, h("button", { class: "btn sm primary", type: "button", onclick: () => {
                wizKind = kind; wizStep = 3; renderWizard();
              } }, "Wybierz")))), "Brak szablonów w kategorii."));
          return;
        }
        const meta = kindMeta[wizKind] || { label: wizKind, hint: "" };
        wizHost.replaceChildren(
          h("p", { class: "note" }, "Krok 3/3 — parametry i eksport: " + meta.label),
          h("div", { class: "row-actions" },
            h("button", { class: "btn sm", type: "button", onclick: () => { wizStep = 2; renderWizard(); } }, "← Szablony"),
            can("operator") ? h("button", { class: "btn primary", type: "button", onclick: () => openReportPreview(wizKind, meta.label) }, "Podgląd / parametry") : null,
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => downloadReport(wizKind, "csv") }, "CSV") : null,
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => downloadReport(wizKind, "pdf") }, "PDF") : null,
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              try {
                await api("POST", "/reports/favorites", { kind: wizKind, label: meta.label });
                info("Ulubione", h("p", {}, "Dodano " + meta.label));
                render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "★ Ulubione") : null),
          h("p", { class: "muted" }, meta.hint || ""));
      };
      renderWizard();

      const addSpaceBtn = can("admin") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Nowa przestrzeń raportów", [
          { name: "name", label: "Nazwa", placeholder: "Compliance Q1" },
          { name: "description", label: "Opis", placeholder: "opcjonalnie" },
        ], "Utwórz");
        if (!a || !(a.name || "").trim()) return;
        try {
          await api("POST", "/reports/spaces", { name: a.name.trim(), description: a.description || "", totp_code: "" });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Przestrzeń") : null;
      const seedDefaultsBtn = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        try {
          const r = await api("POST", "/reports/ensure-defaults", { totp_code: "" });
          info("Szablony", h("p", {},
            "Przestrzenie +" + (r.spaces_created || 0) + " · ulubione +" + (r.favorites_created || 0)
            + (r.params ? (" · zakres " + r.params.from + " → " + r.params.to + " · " + (r.params.format || "pdf").toUpperCase()) : "")));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Wstaw podstawowe szablony") : null;

      const favBySpace = {};
      (favorites.favorites || []).forEach((f) => {
        const key = f.space_id || "";
        if (!favBySpace[key]) favBySpace[key] = [];
        favBySpace[key].push(f);
      });

      shell(h("div", { class: "stack" },
        moduleBanner("Alarmowanie · Raporty",
          "Hub raportów ≥130 szablonów: Activity / Sieć / Security / Inventory / HD · wizard · ulubione.",
          ["Activity", "Sieć", "Security", "HD"],
          [h("a", { class: "btn sm", href: "#/alarmowanie" }, "Centrum modułu"),
           h("a", { class: "btn sm", href: "#/ustawienia/raporty" }, "Harmonogramy"),
           h("a", { class: "btn sm", href: "#/powiadomienia" }, "Kanały e-mail"),
           h("a", { class: "btn sm", href: "#/helpdesk/raporty" }, "HelpDesk SLA")]),
        alarmowanieModuleTabs("raporty"),
        pageHead("Raporty", "Wizard 3-krokowy · przestrzenie · ulubione · historia", seedDefaultsBtn),
        filters,
        h("section", { class: "card" }, h("h2", {}, "Wizard raportu"), wizHost),
        h("section", { class: "card" },
          h("h2", {}, "Przestrzenie", h("span", { class: "row-actions" }, seedDefaultsBtn, addSpaceBtn)),
          table(["Nazwa", "Opis", "Szablony", ""], (spaces.spaces || []).map((sp) => {
            const linked = (favBySpace[sp.id] || []).map((f) => f.label || f.kind).slice(0, 8).join(" · ") || "—";
            const del = can("admin") ? h("button", { class: "btn sm danger", onclick: async () => {
              if (!confirm("Usunąć przestrzeń " + sp.name + "?")) return;
              try { await api("DELETE", "/reports/spaces/" + encodeURIComponent(sp.id), { totp_code: "" }); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null;
            return h("tr", {},
              h("td", {}, h("strong", {}, sp.name)),
              h("td", { class: "muted" }, sp.description || "—"),
              h("td", { class: "muted small" }, linked),
              h("td", {}, del));
          }), "Brak przestrzeni — kliknij „Wstaw podstawowe szablony”.")),
        h("section", { class: "card" },
          h("h2", {}, "Ulubione"),
          table(["Przestrzeń", "Etykieta", "Typ", "Zakres", ""], (favorites.favorites || []).map((f) => {
            const p = f.params || {};
            const range = (p.from || p.to) ? ((p.from || "…") + " → " + (p.to || "…") + (p.format ? " · " + String(p.format).toUpperCase() : "")) : "—";
            const actions = h("div", { class: "row-actions" },
              can("operator") ? h("button", { class: "btn sm primary", onclick: () => openReportPreview(f.kind, f.label || f.title) }, "Podgląd") : null,
              can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport(f.kind, (p.format || "pdf")) }, (p.format || "pdf").toUpperCase()) : null,
              can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                try { await api("DELETE", "/reports/favorites/" + encodeURIComponent(f.id)); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null);
            return h("tr", {},
              h("td", { class: "muted" }, f.space_name || "—"),
              h("td", {}, f.label || f.title || f.kind),
              h("td", { class: "mono muted" }, f.kind),
              h("td", { class: "muted small" }, range),
              h("td", {}, actions));
          }), "Brak ulubionych — kliknij „Wstaw podstawowe szablony”.")),
        h("section", { class: "card" },
          h("h2", {}, "Historia generacji"),
          table(["Czas", "Raport", "Format", "Status"], (history.history || []).map((j) => h("tr", {},
            h("td", {}, fmtDate(j.created_at)),
            h("td", {}, j.title || j.kind),
            h("td", {}, j.format),
            h("td", {}, j.status))), "Brak historii.")),
        h("section", { class: "card" },
          h("h2", {}, "Wszystkie szablony"),
          table(["Raport", "Identyfikator", ""],
            REPORT_KINDS.map(([kind, label, hint]) => {
              const actions = h("div", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn primary sm", onclick: () => openReportPreview(kind, label) }, "Podgląd") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport(kind, "csv") }, "CSV") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: () => downloadReport(kind, "pdf") }, "PDF") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  try {
                    await api("POST", "/reports/favorites", { kind, label });
                    info("Ulubione", h("p", {}, "Dodano " + label));
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "★") : null);
              return h("tr", {},
                h("td", {}, h("strong", {}, label), h("div", { class: "muted", style: "font-size:12px" }, hint)),
                h("td", { class: "mono muted" }, kind),
                h("td", {}, actions));
            }),
            "Brak szablonów."))));
    });
  }

  // ---------- DataGuard (F3 light) ----------
  function viewDataGuard() {
    return loadInto(async () => {
      let policies = { policies: [] }, events = { events: [] }, hosts = { agents: [] };
      try { policies = await api("GET", "/dataguard/policies"); } catch (_) { /* table may be new */ }
      try { events = await api("GET", "/dataguard/usb-events"); } catch (_) { /* ignore */ }
      let fileEv = { events: [] };
      try {
        const feQS = dgFilePathPrefix ? ("?path_prefix=" + encodeURIComponent(dgFilePathPrefix)) : "";
        fileEv = await api("GET", "/dataguard/file-events" + feQS);
      } catch (_) { /* ignore */ }
      try { hosts = await api("GET", "/agents"); } catch (_) { /* ignore */ }
      let tempUnblocks = { unblocks: [] };
      try { tempUnblocks = await api("GET", "/dataguard/usb-temp-unblocks"); } catch (_) { /* ignore */ }
      const bitlockerRows = [];
      for (const a of (hosts.agents || []).filter((x) => x.status !== "revoked").slice(0, 12)) {
        let bl = "—", fw = "—";
        try {
          const d = await api("GET", "/agents/" + encodeURIComponent(a.id));
          const sec = (d.inventory && d.inventory.security) || {};
          const vols = sec.bitlocker || [];
          if (vols.length) {
            const on = vols.filter((v) => v.protected === true || v.protection === "1").length;
            bl = on + "/" + vols.length + " chronione";
          } else bl = "brak danych (agent ≥ 0.8.0)";
          if (sec.firewall) {
            const e = sec.firewall.enabled;
            fw = e === true ? "włączony" : e === false ? "wyłączony" : String(e ?? "—");
          }
        } catch (_) { bl = "—"; }
        bitlockerRows.push(h("tr", {},
          h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(a.id) + "/sprzet" }, a.hostname)),
          h("td", {}, a.client || "—"), h("td", {}, bl), h("td", {}, fw)));
      }
      const addPol = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        let clients = { clients: [], branches: [] };
        try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
        const tenantOpts = (clients.clients || []).map((c) => [c.id, c.name]);
        if (!tenantOpts.length) { info("Brak klientów", h("p", {}, "Dodaj klienta w Administracji.")); return; }
        const branchOpts = [["", "Cały klient (wszystkie oddziały)"]].concat(
          (clients.branches || []).map((b) => [b.id, (b.tenant || "") + " / " + b.name]));
        const adGr = await api("GET", "/ad/groups").catch(() => ({ groups: [] }));
        const usbGroupOpts = [["", "— cały zakres (oddział/klient) —"]].concat((adGr.groups || []).map((g) => [g.id, g.name]));
        const maps = await api("GET", "/network/maps").catch(() => ({ maps: [] }));
        const mapOpts = [["", "— bez mapy Atlas —"]].concat((maps.maps || []).map((m) => [m.id, m.name || m.id]));
        const agents = await api("GET", "/agents?limit=500").catch(() => ({ agents: [] }));
        const agentOpts = [["", "— bez hosta —"]].concat((agents.agents || []).filter((x) => x.status !== "revoked").map((x) => [x.id, x.hostname + (x.client ? " · " + x.client : "")]));
        const a = await ask("Polityka USB (Atlas)", [
          { text: "Hierarchia: host > mapa > oddział > klient. Najbardziej szczegółowa wygrywa w heartbeat." },
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "branch_id", label: "Oddział", options: branchOpts },
          { name: "network_map_id", label: "Mapa sieci (Atlas)", options: mapOpts },
          { name: "agent_id", label: "Host (najwyższy priorytet)", options: agentOpts },
          { name: "ad_group_id", label: "Grupa AD (opcjonalnie — push tylko na hosty z sesją)", options: usbGroupOpts },
          { name: "mode", label: "Tryb", options: [["audit", "Tylko audyt"], ["block", "Blokuj zapis removable"]], value: "audit" },
          { name: "allow_encrypted", label: "Zezwól na zaszyfrowane USB (org)", options: [["no", "Nie"], ["yes", "Tak — BitLocker To Go / encrypted"]], value: "no" },
          { name: "block_unencrypted", label: "Blokuj nieszyfrowane USB", options: [["no", "Nie"], ["yes", "Tak — Deny_Write bez BitLocker"]], value: "no" },
          { name: "cert_thumbs", label: "Cert thumbprints (opcjonalnie, przecinki)", placeholder: "AABBCC…, 11:22:33…" },
          { name: "exclude_printers", label: "Wyklucz drukarki z audytu USB", options: [["no", "Nie"], ["yes", "Tak"]], value: "no" },
          { name: "name", label: "Nazwa", placeholder: "USB biuro", value: "USB policy" },
          { name: "allow_list", label: "Allow-list Hardware ID (przecinki)", placeholder: "USB\\VID_0781&PID_5567" },
        ], "Zapisz");
        if (!a) return;
        try {
          const allow = (a.allow_list || "").split(",").map((x) => x.trim()).filter(Boolean);
          const thumbs = (a.cert_thumbs || "").split(",").map((x) => x.trim()).filter(Boolean);
          await api("POST", "/dataguard/policies", {
            tenant_id: a.tenant_id, branch_id: a.branch_id || "", ad_group_id: a.ad_group_id || "",
            network_map_id: a.network_map_id || "", agent_id: a.agent_id || "",
            name: a.name || "USB policy", mode: a.mode || "audit",
            allow_list: allow, allow_encrypted_removable: a.allow_encrypted === "yes",
            block_unencrypted: a.block_unencrypted === "yes",
            encrypted_cert_thumbprints: thumbs,
            exclude_printers: a.exclude_printers === "yes", totp_code: "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj politykę") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("DataGuard",
          "DataGuard: audyt USB, polityki audit/block, file-audit, BitLocker/Firewall. ACL R/W/X i klasy urządzeń — osobne zakładki.",
          ["USB audit", "File-audit", "ACL", "BitLocker", "Firewall"],
          [h("a", { class: "btn sm", href: "#/dataguard/acls" }, "ACL R/W/X"),
           h("a", { class: "btn sm", href: "#/dataguard/device-policy" }, "Klasy urządzeń"),
           h("a", { class: "btn sm", href: "#/raporty" }, "Raport USB"),
           h("a", { class: "btn sm", href: "#/powiadomienia" }, "Reguły alertów")]),
        pageHead("Polityki i zdarzenia", "Atlas: host > mapa > oddział > klient · file-audit ≥ 0.10 · temp unblock ≥ 0.12.6"),
        h("section", { class: "card" }, h("h2", {}, `Polityki USB (${(policies.policies || []).length})`, addPol),
          h("p", { class: "note" }, "Heartbeat wybiera najbardziej szczegółową politykę (host → mapa urządzeń → oddział → tenant). Block bez allow-list → Deny_Write; z allow-list → AllowDeviceIDs (≥ 0.10.4)."),
          table(["Klient", "Zakres Atlas", "Grupa AD", "Nazwa", "Tryb", "Encrypted", "Block plain", "Certs", "Allow-list", "Status", ""], (policies.policies || []).map((p) => {
            const scope = p.agent_hostname
              ? ("host: " + p.agent_hostname)
              : (p.network_map_name ? ("mapa: " + p.network_map_name)
                : (p.branch || (p.branch_id ? p.branch_id.slice(0, 8) : "cały klient")));
            const thumbs = Array.isArray(p.encrypted_cert_thumbprints) ? p.encrypted_cert_thumbprints : [];
            return h("tr", {},
            h("td", {}, p.tenant || "—"),
            h("td", {}, scope),
            h("td", { class: "muted" }, p.ad_group_name || "—"),
            h("td", {}, p.name),
            h("td", {}, p.mode),
            h("td", {}, p.allow_encrypted_removable ? h("span", { class: "badge ok" }, "tak") : "nie"),
            h("td", {}, p.block_unencrypted ? h("span", { class: "badge warn" }, "tak") : "nie"),
            h("td", { class: "mono muted" }, thumbs.length ? thumbs.length + " thumb" : "—"),
            h("td", { class: "mono muted" }, Array.isArray(p.allow_list) && p.allow_list.length ? p.allow_list.join(", ") : "—"),
            h("td", {}, p.enabled ? h("span", { class: "badge ok" }, "on") : "off"),
            h("td", { class: "row-actions" },
              can("admin") ? h("button", { class: "btn sm", onclick: async () => {
                const thumbs = Array.isArray(p.encrypted_cert_thumbprints) ? p.encrypted_cert_thumbprints.join(", ") : "";
                const allow = Array.isArray(p.allow_list) ? p.allow_list.join(", ") : "";
                const a = await ask("Edytuj politykę USB", [
                  { name: "name", label: "Nazwa", value: p.name || "USB policy" },
                  { name: "mode", label: "Tryb", options: [["audit", "Tylko audyt"], ["block", "Blokuj zapis removable"]], value: p.mode || "audit" },
                  { name: "enabled", label: "Włączona", options: [["yes", "Tak"], ["no", "Nie"]], value: p.enabled ? "yes" : "no" },
                  { name: "allow_encrypted", label: "Zezwól zaszyfrowane USB", options: [["no", "Nie"], ["yes", "Tak"]], value: p.allow_encrypted_removable ? "yes" : "no" },
                  { name: "block_unencrypted", label: "Blokuj nieszyfrowane", options: [["no", "Nie"], ["yes", "Tak"]], value: p.block_unencrypted ? "yes" : "no" },
                  { name: "exclude_printers", label: "Wyklucz drukarki", options: [["no", "Nie"], ["yes", "Tak"]], value: p.exclude_printers ? "yes" : "no" },
                  { name: "cert_thumbs", label: "Cert thumbprints (przecinki)", value: thumbs },
                  { name: "allow_list", label: "Allow-list Hardware ID", value: allow },
                  totpField,
                ], "Zapisz");
                if (!a) return;
                try {
                  await api("PATCH", "/dataguard/policies/" + encodeURIComponent(p.id), {
                    name: a.name, mode: a.mode, enabled: a.enabled === "yes",
                    allow_encrypted_removable: a.allow_encrypted === "yes",
                    block_unencrypted: a.block_unencrypted === "yes",
                    exclude_printers: a.exclude_printers === "yes",
                    encrypted_cert_thumbprints: (a.cert_thumbs || "").split(",").map((x) => x.trim()).filter(Boolean),
                    allow_list: (a.allow_list || "").split(",").map((x) => x.trim()).filter(Boolean),
                    totp_code: a.totp_code || "",
                  });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Edytuj") : null,
              can("admin") ? h("button", { class: "btn sm", onclick: async () => {
                try { await api("DELETE", "/dataguard/policies/" + encodeURIComponent(p.id), { totp_code: "" }); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null));
          }), "Brak polityk — bez reguły USB alert nie powstaje; włącz politykę audit/block.")),
        h("section", { class: "card" }, h("h2", {}, `Tymczasowe odblokowanie USB (${(tempUnblocks.unblocks || []).length})`,
          can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
            const opts = (hosts.agents || []).filter((x) => x.status !== "revoked").map((a) => [a.id, a.hostname + (a.client ? " · " + a.client : "")]);
            if (!opts.length) { info("Brak agentów", h("p", {}, "Brak hostów do odblokowania.")); return; }
            const a = await ask("Tymczasowe odblokowanie USB", [
              { text: "nVision 17.5 — TTL unblock z audytem. Puste Device ID = pełne tymczasowe zniesienie Deny_Write." },
              { name: "agent_id", label: "Host", options: opts },
              { name: "device_id", label: "Hardware ID (opcjonalnie)", placeholder: "USB\\VID_…&PID_…" },
              { name: "minutes", label: "Czas (minuty)", placeholder: "60", value: "60" },
              { name: "reason", label: "Powód", placeholder: "Serwis / instalacja" },
              totpField,
            ], "Odblokuj");
            if (!a) return;
            try {
              await api("POST", "/dataguard/usb-temp-unblocks", {
                agent_id: a.agent_id, device_id: a.device_id || "", reason: a.reason || "",
                minutes: parseInt(a.minutes, 10) || 60, totp_code: a.totp_code || "",
              });
              info("OK", h("p", {}, "Tymczasowe odblokowanie aktywne."));
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Odblokuj tymczasowo…") : null),
          table(["Host", "Device ID", "Powód", "Wygasa", ""], (tempUnblocks.unblocks || []).map((u) => h("tr", {},
            h("td", {}, u.hostname || u.agent_id),
            h("td", { class: "mono muted" }, u.device_id || "(wszystkie)"),
            h("td", {}, u.reason || "—"),
            h("td", {}, fmtDate(u.expires_at)),
            h("td", {}, can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              try { await api("POST", "/dataguard/usb-temp-unblocks/" + encodeURIComponent(u.id) + "/revoke", {}); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Odwołaj") : null))), "Brak aktywnych odblokowań.")),
        h("section", { class: "card" }, h("h2", {}, `Zdarzenia USB (${(events.events || []).length})`),
          table(["Czas", "Host", "Urządzenie", "Klasa", "Akcja", ""], (events.events || []).map((e) => h("tr", {},
            h("td", {}, fmtDate(e.observed_at)), h("td", { class: "mono" }, e.hostname || "—"),
            h("td", {}, e.device_name || e.device_id || "—"), h("td", {}, e.device_class || "—"),
            h("td", {}, e.action || "connect"),
            h("td", {}, (can("operator") && e.agent_id) ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              const a = await ask("Tymczasowe odblokowanie USB", [
                { text: "Host: " + (e.hostname || e.agent_id) },
                { name: "device_id", label: "Hardware ID", value: e.device_id || "" },
                { name: "minutes", label: "Czas (minuty)", value: "60" },
                { name: "reason", label: "Powód", value: "Zdarzenie USB · " + (e.device_name || e.device_id || "") },
                totpField,
              ], "Odblokuj 60 min");
              if (!a) return;
              try {
                await api("POST", "/dataguard/usb-temp-unblocks", {
                  agent_id: e.agent_id, device_id: a.device_id || "", reason: a.reason || "",
                  minutes: parseInt(a.minutes, 10) || 60, totp_code: a.totp_code || "",
                });
                info("OK", h("p", {}, "Tymczasowe odblokowanie aktywne."));
                render();
              } catch (err) { info("Błąd", h("p", { class: "err" }, err.message)); }
            } }, "Odblokuj 60 min") : null))), "Brak zdarzeń USB.")),
        h("section", { class: "card" }, h("h2", {}, `File-audit na nośnikach (${(fileEv.events || []).length})` +
            (dgFilePathPrefix ? " · filtr: " + dgFilePathPrefix : ""),
            can("operator") ? h("span", { class: "row-actions" },
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                const a = await ask("Filtr ścieżki file-audit", [
                  { name: "path_prefix", label: "Path prefix (puste = wyczyść)", placeholder: "E:\\\\USB\\\\", value: dgFilePathPrefix || "" },
                ], "Filtruj");
                if (!a) return;
                dgFilePathPrefix = (a.path_prefix || "").trim();
                render();
              } }, "Filtr ścieżki"),
              h("button", { class: "btn sm", onclick: () => downloadReport("usb_file_audit", "csv") }, "CSV")) : null),
          table(["Czas", "Host", "Nośnik", "Operacja", "Ścieżka", "Bajty"], (fileEv.events || []).map((e) => h("tr", {},
            h("td", {}, fmtDate(e.observed_at)), h("td", { class: "mono" }, e.hostname || "—"),
            h("td", { class: "mono" }, e.device_id || "—"), h("td", {}, e.operation || "—"),
            h("td", { class: "mono" }, e.path || "—"), h("td", {}, String(e.bytes || 0)))),
            "Brak operacji plikowych — podłącz USB i użyj agenta ≥ 0.10.0.")),
        h("section", { class: "card" }, h("h2", {}, "BitLocker / Firewall (z inventory)"),
          table(["Host", "Klient", "BitLocker", "Firewall"], bitlockerRows, "Brak agentów."))));
    });
  }

  // ---------- Licencje ----------
  function viewLicenses() {
    return loadInto(async () => {
      const [lic, clients, pkgs, catalog, patterns] = await Promise.all([
        api("GET", "/licenses"),
        api("GET", "/clients").catch(() => ({ clients: [] })),
        api("GET", "/msi-packages").catch(() => ({ packages: [] })),
        api("GET", "/msi-catalog").catch(() => ({ catalog: [] })),
        api("GET", "/assets/software-patterns").catch(() => ({ patterns: [] })),
      ]);
      const patternOpts = [["", "— ręczny substring/regex —"],
        ...(patterns.patterns || []).map((p) => [p.id, (p.name || p.id) + (p.product_regex ? " · " + p.product_regex : "")])];
      const add = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        const tenantOpts = (clients.clients || []).map((c) => [c.id, c.name]);
        if (!tenantOpts.length) { info("Brak klientów", h("p", {}, "Najpierw dodaj klienta w Administracji.")); return; }
        const a = await ask("Nowa licencja", [
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "name", label: "Nazwa", placeholder: "Microsoft Office" },
          { name: "pattern_id", label: "Wzorzec z katalogu (opcjonalnie)", options: patternOpts },
          { name: "product_pattern", label: "Wzorzec nazwy (substring lub regex)", placeholder: "microsoft 365|Office" },
          { name: "seats", label: "Liczba stanowisk (0=bez limitu)", placeholder: "10", value: "0" },
          { name: "license_key", label: "Klucz / SN (opcjonalnie)", placeholder: "XXXXX-…" },
          { name: "notes", label: "Notatki", placeholder: "umowa #…" },
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/licenses", {
            tenant_id: a.tenant_id, name: a.name, product_pattern: a.product_pattern || a.name,
            pattern_id: a.pattern_id || "",
            seats: parseInt(a.seats || "0", 10) || 0, license_key: a.license_key || "",
            notes: a.notes || "", totp_code: "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj licencję") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Licencje",
          "Seats vs instalacje (regex z katalogu wzorców lub ręczny substring). MSI — dystrybucja pakietów.",
          ["Seats", "Wzorce", "Compliance", "MSI"],
          [h("a", { class: "btn sm", href: "#/computers" }, "Computers"),
           h("a", { class: "btn sm", href: "#/inventory/dystrybucja" }, "Dystrybucja MSI"),
           h("a", { class: "btn sm", href: "#/raporty" }, "Raport compliance")]),
        pageHead("Lista licencji", "Zainstalowane vs zakupione · katalog wzorców / regex"),
        h("section", { class: "card" }, h("h2", {}, `Licencje (${(lic.licenses || []).length})`, add),
          table(["Klient", "Nazwa", "Wzorzec", "Seats", "Klucz", "Zainstalowane", "Status", ""], (lic.licenses || []).map((l) => {
            const ok = !l.compliance || l.compliance.ok;
            const patLabel = l.pattern_name
              ? (l.pattern_name + (l.product_pattern ? " · " + l.product_pattern : ""))
              : (l.product_pattern || "—");
            return h("tr", {},
              h("td", {}, l.tenant), h("td", {}, l.name), h("td", { class: "mono" }, patLabel),
              h("td", {}, String(l.seats || "∞")),
              h("td", { class: "mono muted" }, l.has_key ? "••••" : "—"),
              h("td", {}, String(l.installed || 0)),
              h("td", {}, ok ? h("span", { class: "badge ok" }, "OK") : h("span", { class: "badge hot" }, "przekroczone +" + (l.compliance.delta || 0))),
              h("td", { class: "row-actions" },
                can("admin") ? h("button", { class: "btn sm", onclick: async () => {
                  const a = await ask("Edytuj licencję: " + l.name, [
                    { name: "name", label: "Nazwa", value: l.name },
                    { name: "pattern_id", label: "Wzorzec z katalogu", options: patternOpts, value: l.pattern_id || "" },
                    { name: "product_pattern", label: "Wzorzec (substring/regex)", value: l.product_pattern || "" },
                    { name: "seats", label: "Seats (0=∞)", value: String(l.seats || 0) },
                    { name: "license_key", label: "Klucz / SN", value: l.license_key || "", placeholder: "zostaw puste = bez zmiany" },
                    { name: "notes", label: "Notatki", value: l.notes || "" },
                  ], "Zapisz");
                  if (!a) return;
                  const body = {
                    name: a.name, product_pattern: a.product_pattern, pattern_id: a.pattern_id || "",
                    notes: a.notes || "",
                    seats: parseInt(a.seats || "0", 10) || 0, totp_code: "",
                  };
                  if ((a.license_key || "").trim() !== "" || !l.has_key) body.license_key = a.license_key || "";
                  try { await api("PATCH", "/licenses/" + encodeURIComponent(l.id), body); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Edytuj") : null,
                can("admin") ? h("button", { class: "btn sm", onclick: async () => {
                  if (!confirm("Usunąć licencję " + l.name + "?")) return;
                  try { await api("DELETE", "/licenses/" + encodeURIComponent(l.id), { totp_code: "" }); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null));
          }), "Brak licencji.")),
        needsContextTenant()
          ? h("section", { class: "card tenant-gate" },
              h("h2", {}, "Dystrybucja MSI"),
              h("p", { class: "note" }, "Wybierz klienta w Atlas, aby wgrywać paczki i deployować na hosty tej organizacji."),
              h("a", { class: "btn sm", href: "#/inventory/dystrybucja" }, "Dystrybucja MSI"))
          : h("section", { class: "card" }, h("h2", {}, `Dystrybucja MSI/EXE (${(pkgs.packages || []).length})`,
            can("admin") ? h("button", { class: "btn sm primary", onclick: () => {
              const input = h("input", { type: "file", accept: ".msi,.exe,application/octet-stream", style: "display:none" });
              input.onchange = async () => {
                const f = input.files && input.files[0];
                if (!f) return;
                try {
                  const res = await apiUpload("/msi-packages/upload", f);
                  info("Wgrano paczkę", h("p", {}, res.name || f.name, " · ", String(Math.round((res.size || f.size) / 1e6)) + " MB"));
                  render();
                } catch (e) { info("Błąd uploadu", h("p", { class: "err" }, e.message)); }
              };
              document.body.appendChild(input); input.click(); input.remove();
            } }, "Wgraj paczkę") : null,
            can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              const list = pkgs.packages || [];
              if (!list.length) { info("Brak paczek", h("p", {}, "Najpierw wgraj .msi/.exe.")); return; }
              let agents = { agents: [] };
              try { agents = await api("GET", "/agents"); } catch (_) { /* ignore */ }
              const alive = agentsForContextTenant(agents.agents || []);
              if (!alive.length) { info("Brak agentów", h("p", {}, "Brak aktywnych hostów w kontekście klienta.")); return; }
              const a = await ask("Deploy bulk MSI/EXE", [
                { name: "package", label: "Paczka", options: list.map((p) => [p.name, p.name + (p.size != null ? ` (${Math.round(p.size / 1e6)} MB)` : "")]) },
                { name: "args", label: "Argumenty (opcjonalnie)", placeholder: "/qn /norestart" },
                { text: `Zostanie zlecone na ${alive.length} host(ów) (agent ≥ 0.7.0).` },
              ], "Zleć wszystkim");
              if (!a) return;
              try {
                const res = await api("POST", "/agents/deploy-msi-bulk", {
                  package: a.package, args: a.args || "", agent_ids: alive.map((x) => x.id), totp_code: "",
                });
                info("Deploy bulk", h("p", {}, res.note || "OK"),
                  (res.skipped || []).length ? h("p", { class: "muted" }, "Pominięte: " + res.skipped.length) : null);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Deploy bulk") : null),
          h("p", { class: "note" }, "Katalog operatorski w /opt/arnet/downloads (bez ArNetAgent). Upload z panelu · bulk na aktywne hosty · instalacja 1:1 z karty komputera (agent ≥ 0.7.0). Katalog kiosk = paczki oznaczone znacznikiem kiosk."),
          table(["Nazwa", "Rozmiar", "Zmodyfikowano", ""], (pkgs.packages || []).map((p) => {
            const inCatalog = (catalog.catalog || []).some((c) => c.pkg_name === p.name);
            return h("tr", {},
              h("td", { class: "mono" }, p.name, inCatalog ? h("span", { class: "badge ok ml" }, "kiosk") : null),
              h("td", {}, p.size != null ? Math.round(p.size / 1e6) + " MB" : "—"),
              h("td", {}, fmtDate(p.modified_at)),
              h("td", { class: "row-actions" },
                can("admin") && !inCatalog ? h("button", { class: "btn sm", onclick: async () => {
                  const a = await ask("Dodaj do katalogu kiosk: " + p.name, [
                    { name: "display_name", label: "Nazwa wyświetlana", placeholder: p.name },
                    { name: "description", label: "Opis", placeholder: "Opcjonalny opis dla uzytkownikow" },
                    { name: "version", label: "Wersja", placeholder: "1.0.0" },
                    { name: "default_args", label: "Domyslne argumenty", placeholder: "/qn /norestart" },
                  ], "Dodaj do katalogu");
                  if (!a) return;
                  try {
                    await api("POST", "/msi-catalog", { pkg_name: p.name, display_name: a.display_name || p.name,
                      description: a.description || "", version: a.version || "", default_args: a.default_args || "", totp_code: "" });
                    render();
                  } catch (e) { info("Blad", h("p", { class: "err" }, e.message)); }
                } }, "Dodaj do katalogu") : null,
                can("admin") && inCatalog ? h("button", { class: "btn sm", onclick: async () => {
                  const ci = (catalog.catalog || []).find((c) => c.pkg_name === p.name);
                  if (!ci || !confirm("Usunac z katalogu kiosk?")) return;
                  try { await api("DELETE", "/msi-catalog/" + encodeURIComponent(ci.id), { totp_code: "" }); render(); }
                  catch (e) { info("Blad", h("p", { class: "err" }, e.message)); }
                } }, "Usun z katalogu") : null,
                can("admin") ? h("button", { class: "btn sm danger", onclick: async () => {
                  if (!confirm("Usunac paczke " + p.name + " z serwera?")) return;
                  try { await api("DELETE", "/msi-packages/" + encodeURIComponent(p.name), { totp_code: "" }); render(); }
                  catch (e) { info("Blad", h("p", { class: "err" }, e.message)); }
                } }, "Usun") : null));
          }), "Brak pakietow operatorskich — wgraj .msi/.exe.")),
        isClient() && !needsContextTenant() && (catalog.catalog || []).length > 0
          ? h("section", { class: "card mt" }, h("h2", {}, "Katalog samoinstalacji (kiosk)"),
              h("p", { class: "note" }, "Paczki zatwierdzone przez operatora — instalacja na wlasnym komputerze bez TOTP."),
              table(["Nazwa", "Wersja", "Opis", ""], (catalog.catalog || []).map((c) =>
                h("tr", {},
                  h("td", {}, c.display_name || c.pkg_name),
                  h("td", { class: "mono muted" }, c.version || "—"),
                  h("td", { class: "muted" }, c.description || ""),
                  h("td", {}, h("button", { class: "btn sm primary", onclick: async () => {
                    let agents2 = { agents: [] };
                    try { agents2 = await api("GET", "/agents"); } catch (_) { /* ignore */ }
                    const mine = (agents2.agents || []).filter((a) => a.status !== "revoked");
                    if (!mine.length) { info("Brak komputerow", h("p", {}, "Brak aktywnych hostow.")); return; }
                    const agentOpts = mine.map((a) => [a.id, a.hostname + (a.os ? " (" + a.os + ")" : "")]);
                    const a = await ask("Zainstaluj: " + (c.display_name || c.pkg_name), [
                      { name: "agent_id", label: "Komputer", options: agentOpts },
                      { text: "Instalacja nastapi przy nastepnym cyklu agenta (~60 s)." },
                    ], "Instaluj");
                    if (!a) return;
                    try {
                      const res = await api("POST", "/agents/" + encodeURIComponent(a.agent_id) + "/catalog-deploy", { catalog_id: c.id });
                      info("Zlecono instalacje", h("p", {}, res.note || "OK"));
                    } catch (e) { info("Blad", h("p", { class: "err" }, e.message)); }
                  } }, "Instaluj")))))
            )
          : null
      ));
    });
  }

  function viewInventoryWinget() {
    return loadInto(async () => {
      const data = await api("GET", "/inventory/winget-upgrades").catch(() => ({ upgrades: [] }));
      const upgrades = data.upgrades || [];
      const selected = new Set();
      const checkAll = h("input", { type: "checkbox", title: "Zaznacz wszystkie", onchange: () => {
        const on = checkAll.checked;
        upgrades.forEach((u, i) => {
          const box = document.getElementById("wg-up-" + i);
          if (box) box.checked = on;
          const key = u.agent_id + "|" + u.package_id;
          if (on) selected.add(key); else selected.delete(key);
        });
      } });
      const bulkBtn = can("operator") ? h("button", { class: "btn primary", type: "button", onclick: async () => {
        const rows = upgrades.filter((u, i) => {
          const box = document.getElementById("wg-up-" + i);
          return box && box.checked;
        });
        if (!rows.length) { info("WinGet", h("p", {}, "Zaznacz pakiety do upgrade.")); return; }
        const a = await ask("Bulk WinGet upgrade", [
          { text: "Kolejkowanie winget_upgrade na " + rows.length + " pozycji — wspólny batch widoczny w Dystrybucji." },
          { name: "task_name", label: "Nazwa zadania", value: "WinGet upgrade · " + rows.length + " pkg" },
          totpField,
        ], "Upgrade");
        if (!a) return;
        const batchId = (crypto.randomUUID ? crypto.randomUUID() : ("wg" + Date.now())).replace(/-/g, "");
        let ok = 0, fail = 0;
        const lines = [];
        for (const u of rows) {
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(u.agent_id) + "/winget-upgrade", {
              package_id: u.package_id, batch_id: batchId, task_name: a.task_name || "WinGet upgrade",
              totp_code: a.totp_code || "",
            });
            ok++;
            lines.push((u.hostname || u.agent_id) + " · " + u.package_id + " → " + (r.command_id || "ok"));
          } catch (e) {
            fail++;
            lines.push((u.hostname || u.agent_id) + " · " + u.package_id + " → ERR " + e.message);
          }
        }
        info("WinGet fleet",
          h("p", {}, "OK=" + ok + " FAIL=" + fail + " · batch " + batchId.slice(0, 12)),
          h("p", {}, h("a", { href: "#/inventory/dystrybucja" }, "Zobacz w Zadaniach dystrybucji")),
          h("pre", { class: "mono", style: "white-space:pre-wrap" }, lines.join("\n")));
      } }, "Upgrade zaznaczone") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · WinGet fleet",
          "Pakiety z dostępnym upgrade (collect_winget). Bulk jak dystrybucja MSI.",
          ["winget", "upgrade", "fleet"],
          [h("a", { class: "btn sm", href: "#/inventory/dystrybucja" }, "Dystrybucja MSI"),
           h("a", { class: "btn sm", href: "#/raporty" }, "Raport winget_upgrades_due")]),
        pageHead("WinGet — dostępne upgrade", String(upgrades.length), h("span", { class: "row-actions" }, bulkBtn)),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Dane z inventory_winget_packages (upgrade_available). Najpierw Zbierz WinGet na hoście (#/computers/…/winget)."),
          table(
            [checkAll, "Host", "Klient", "Pakiet", "Wersja", "Dostępna", "Źródło", "Skan", ""],
            upgrades.map((u, i) => h("tr", {},
              h("td", {}, h("input", { type: "checkbox", id: "wg-up-" + i })),
              h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(u.agent_id) + "/winget" }, u.hostname || u.agent_id)),
              h("td", { class: "muted" }, u.client || "—"),
              h("td", {}, h("span", {}, u.name || "—"), h("div", { class: "mono muted small" }, u.package_id)),
              h("td", { class: "mono" }, u.version || "—"),
              h("td", { class: "mono" }, u.available_version || "—"),
              h("td", { class: "muted" }, u.source || "—"),
              h("td", { class: "muted" }, fmtDate(u.scanned_at)),
              h("td", {}, can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
                const a = await ask("WinGet upgrade — " + (u.hostname || ""), [
                  { text: u.package_id + " · " + (u.version || "?") + " → " + (u.available_version || "?") },
                  totpField,
                ], "Upgrade");
                if (!a) return;
                try {
                  const r = await api("POST", "/agents/" + encodeURIComponent(u.agent_id) + "/winget-upgrade", {
                    package_id: u.package_id, totp_code: a.totp_code || "",
                  });
                  info("OK", h("p", {}, "command_id=" + (r.command_id || "")));
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Upgrade") : null))),
            "Brak dostępnych upgrade — zbierz WinGet na agentach ≥ 0.13.4."))));
    });
  }

  function viewInventoryDystrybucja() {
    if (needsContextTenant()) {
      return requireContextTenant("Dystrybucja MSI", "Deploy i katalog kiosk są przypisane do jednego klienta SaaS.", [
        moduleBanner("Inventory · Dystrybucja MSI", "Paczki .msi/.exe, katalog kiosk, bulk deploy.", ["MSI", "kiosk"], []),
      ]);
    }
    return loadInto(async () => {
      const [pkgs, catalog, tasksRes, deferredRes] = await Promise.all([
        api("GET", "/msi-packages").catch(() => ({ packages: [] })),
        api("GET", "/msi-catalog").catch(() => ({ catalog: [] })),
        api("GET", "/msi-distribution-tasks").catch(() => ({ tasks: [] })),
        api("GET", "/deploy/deferred").catch(() => ({ deferred: [] })),
      ]);
      let agents = { agents: [] };
      try { agents = await api("GET", "/agents?limit=500"); } catch (_) { /* ignore */ }
      const alive = agentsForContextTenant(agents.agents || []);
      const ctxLabel = effectiveTenantId() ? (alive.length + " hostów w kontekście") : alive.length + " hostów";
      const defaultArgsFor = (pkgName) => {
        const cat = (catalog.catalog || []).find((c) => c.pkg_name === pkgName);
        if (cat && cat.default_args) return cat.default_args;
        return /\.msi$/i.test(pkgName || "") ? "/qn /norestart" : "/S";
      };
      const uploadBtn = can("admin") ? h("button", { class: "btn sm primary", onclick: () => {
        const input = h("input", { type: "file", accept: ".msi,.exe,application/octet-stream", style: "display:none" });
        input.onchange = async () => {
          const f = input.files && input.files[0];
          if (!f) return;
          try {
            const res = await apiUpload("/msi-packages/upload", f);
            info("Wgrano paczkę", h("p", {}, res.name || f.name));
            render();
          } catch (e) { info("Błąd uploadu", h("p", { class: "err" }, e.message)); }
        };
        document.body.appendChild(input); input.click(); input.remove();
      } }, "Dodaj") : null;
      const bulkBtn = can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
        const list = pkgs.packages || [];
        if (!list.length) { info("Brak paczek", h("p", {}, "Najpierw wgraj .msi/.exe.")); return; }
        if (!alive.length) { info("Brak agentów", h("p", {}, "Brak hostów w kontekście klienta.")); return; }
        const first = list[0].name;
        const a = await ask("Nowe zadanie dystrybucji", [
          { name: "task_name", label: "Nazwa zadania", placeholder: "Wdrożenie " + first, value: "Wdrożenie " + first },
          { name: "package", label: "Paczka", options: list.map((p) => [p.name, p.name + (/\.exe$/i.test(p.name) ? " (EXE)" : " (MSI)")]) },
          { name: "args", label: "Argumenty (MSI: /qn · EXE: /S /quiet /VERYSILENT)", value: defaultArgsFor(first) },
          { name: "host_scope", label: "Hosty", options: [
            ["all", "Wszystkie w kontekście (" + alive.length + ")"],
            ["pick", "Wybór ręczny (lista poniżej)"],
          ], value: "all" },
          { name: "agent_ids", label: "ID hostów (przecinki, gdy wybór ręczny)", placeholder: alive.slice(0, 3).map((x) => x.id).join(",") },
          { name: "defer_offline", label: "Odłóż offline do online", options: [["yes", "Tak"], ["no", "Nie — tylko online"]], value: "yes" },
          { name: "defer_hours", label: "TTL odłożenia (godziny)", value: "72" },
          totpField,
        ], "Zleć");
        if (!a) return;
        let ids = alive.map((x) => x.id);
        if (a.host_scope === "pick") {
          ids = String(a.agent_ids || "").split(",").map((x) => x.trim()).filter(Boolean);
          if (!ids.length) { info("Hosty", h("p", { class: "err" }, "Podaj ID hostów albo wybierz „Wszystkie”.")); return; }
        }
        const args = (a.args || "").trim() || defaultArgsFor(a.package);
        try {
          const res = await api("POST", "/agents/deploy-msi-bulk", {
            package: a.package, args, task_name: a.task_name || a.package,
            agent_ids: ids, defer_offline: a.defer_offline === "yes",
            defer_hours: parseInt(a.defer_hours, 10) || 72, totp_code: a.totp_code || "",
          });
          info("Zadanie dystrybucji", h("p", {}, res.note || "OK"),
            h("p", { class: "muted mono" }, "batch " + (res.batch_id || "—")));
          setTimeout(render, 800);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowe zadanie") : null;
      const refreshBtn = h("button", { class: "btn sm", type: "button", onclick: () => render() }, "Odśwież");
      const tasks = tasksRes.tasks || [];
      const deferred = (deferredRes.deferred || []).filter((d) => d.status === "waiting");
      const inProgress = tasks.filter((t) => t.state === "in_progress");
      const done = tasks.filter((t) => t.state !== "in_progress");
      const taskRows = (list) => list.map((t) => h("tr", {},
        h("td", {},
          h("div", {}, t.name || t.package || "—"),
          h("div", { class: "mono muted small" }, (t.kind === "winget" ? "WinGet · " : "") + (t.package || "") + (t.args ? " · " + t.args : ""))),
        h("td", {}, distProgressBar(t.progress, t.state)),
        h("td", {}, fmtDate(t.created_at)),
        h("td", {}, h("span", {
          class: "badge " + (t.state === "in_progress" ? "warn" : (t.state === "failed" || t.state === "partial") ? "hot" : "ok"),
          title: (t.succeeded || 0) + " OK · " + (t.failed || 0) + " fail · " + (t.queued || 0) + " kolejka · " + (t.cancelled || 0) + " anul.",
        }, t.state_label || t.state)),
        h("td", { class: "row-actions" },
          h("button", { class: "btn sm", type: "button", onclick: () => {
            info("Status · " + (t.name || ""),
              h("p", { class: "muted" }, (t.succeeded || 0) + " / " + (t.total || 0) + " hostów · batch " + (t.id || "").slice(0, 8)),
              table(["Host", "IP", "Status"], (t.hosts || []).map((x) => h("tr", {},
                h("td", {}, x.hostname || "—"),
                h("td", { class: "mono" }, x.ip || "—"),
                h("td", {}, x.status || "—"))), "Brak hostów."));
          } }, "Status"),
          (can("operator") && (t.queued || 0) > 0) ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            if (!confirm("Anulować kolejkę w zadaniu „" + (t.name || "") + "”?")) return;
            try {
              const r = await api("POST", "/msi-distribution-tasks/" + encodeURIComponent(t.id) + "/cancel-queued", { totp_code: "" });
              info("Anulowano", h("p", {}, "cancelled=" + (r.cancelled || 0)));
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Anuluj kolejkę") : null,
          (can("operator") && t.kind !== "winget" && (t.failed || 0) > 0) ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const a = await ask("Ponów nieudane hosty", [
              { text: "Re-enqueue failed/expired z batch " + (t.id || "").slice(0, 8) },
              { name: "new_batch", label: "Nowy batch?", options: [["yes", "Tak — osobne zadanie"], ["no", "Nie — ten sam batch"]], value: "yes" },
              totpField,
            ], "Ponów");
            if (!a) return;
            try {
              const r = await api("POST", "/msi-distribution-tasks/" + encodeURIComponent(t.id) + "/retry-failed", {
                new_batch: a.new_batch === "yes", totp_code: a.totp_code || "",
              });
              info("Retry", h("p", {}, r.note || "OK"), h("p", { class: "muted mono" }, "batch " + (r.batch_id || "—")));
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Ponów failed") : null)));
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Dystrybucja",
          "Zadania MSI/EXE (+ WinGet z batch), defer offline, retry/cancel, katalog kiosk.",
          ["Zadania", "MSI", "EXE", "defer", "kiosk"],
          [h("a", { class: "btn sm", href: "#/inventory/winget" }, "WinGet fleet"),
           h("a", { class: "btn sm", href: "#/licencje" }, "Licencje"),
           h("a", { class: "btn sm", href: "#/computers" }, "Computers")]),
        pageHead("Zadania dystrybucji", ctxLabel, h("span", { class: "row-actions" }, refreshBtn, uploadBtn, bulkBtn)),
        h("section", { class: "card dense" },
          h("p", { class: "note" }, "Postęp = zakończone / wszystkie. MSI: silent /qn; EXE: /S lub /quiet. Offline → deploy_deferred (TTL)."),
          inProgress.length
            ? h("div", {},
                h("h3", { class: "dist-group-title" }, "W trakcie"),
                table(["Nazwa", "Postęp", "Utworzono", "Stan", ""], taskRows(inProgress), "—"))
            : null,
          h("h3", { class: "dist-group-title done" }, "Ukończone"),
          table(["Nazwa", "Postęp", "Utworzono", "Stan", ""], taskRows(done),
            tasks.length ? "Brak ukończonych zadań." : "Brak zadań — wgraj paczkę i utwórz zadanie.")),
        h("section", { class: "card" }, h("h2", {}, "Odłożone do online (" + deferred.length + ")"),
          table(["Zadanie", "Host", "Paczka", "Wygasa", ""], deferred.map((d) => h("tr", {},
            h("td", {}, d.task_name || d.package || "—"),
            h("td", {}, d.hostname || d.agent_id),
            h("td", { class: "mono" }, d.package),
            h("td", {}, fmtDate(d.expires_at)),
            h("td", {}, can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              try { await api("POST", "/deploy/deferred/" + encodeURIComponent(d.id) + "/cancel", {}); render(); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Anuluj") : null))),
            "Brak odłożonych deployów.")),
        h("section", { class: "card" },
          h("h2", {}, "Paczki"),
          h("p", { class: "note" }, "Wybór hostów w zadaniu — kontekst Atlas. Kiosk = self-service katalog."),
          table(["Nazwa", "Rozmiar", "Zmodyfikowano", ""], (pkgs.packages || []).map((p) => {
            const inCatalog = (catalog.catalog || []).some((c) => c.pkg_name === p.name);
            return h("tr", {},
              h("td", { class: "mono" }, p.name, inCatalog ? h("span", { class: "badge ok ml" }, "kiosk") : null),
              h("td", {}, p.size != null ? Math.round(p.size / 1e6) + " MB" : "—"),
              h("td", {}, fmtDate(p.modified_at)),
              h("td", {}, can("admin") && !inCatalog ? h("button", { class: "btn sm", onclick: async () => {
                const a = await ask("Dodaj do katalogu kiosk: " + p.name, [
                  { name: "display_name", label: "Nazwa", placeholder: p.name },
                  { name: "description", label: "Opis", placeholder: "" },
                  { name: "default_args", label: "Domyślne argumenty", value: defaultArgsFor(p.name) },
                ], "Dodaj");
                if (!a) return;
                try {
                  await api("POST", "/msi-catalog", {
                    pkg_name: p.name, display_name: a.display_name || p.name,
                    description: a.description || "", version: "", default_args: a.default_args || "", totp_code: "",
                  });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Kiosk") : null));
          }), "Brak pakietów — wgraj .msi/.exe.")),
        (catalog.catalog || []).length
          ? h("section", { class: "card" }, h("h2", {}, "Katalog kiosk"),
              table(["Nazwa", "Wersja", "Args", "Opis"], (catalog.catalog || []).map((c) => h("tr", {},
                h("td", {}, c.display_name || c.pkg_name),
                h("td", { class: "mono muted" }, c.version || "—"),
                h("td", { class: "mono muted" }, c.default_args || "—"),
                h("td", { class: "muted" }, c.description || ""))),
                "Brak pozycji w katalogu."))
          : null));
    });
  }

  // ---------- Aktualizacje ----------
  function viewUpdates() {
    const tab = state.route.split("/")[1] || "kb";
    const updTabs = [["kb", "Brakujące KB"], ["plany", "Plany aktualizacji"], ["harmonogramy", "Harmonogramy"], ["ota", "Agenci (OTA)"]];
    const tabs = subTabs("aktualizacje", updTabs, tab);
    return loadInto(async () => {
      let body;
      if (tab === "plany") body = await updPlans();
      else if (tab === "harmonogramy") body = await updSchedules();
      else if (tab === "ota") body = await updOTA();
      else body = await updKB();
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Aktualizacje",
          "Windows Update: skan/instalacja per host i bulk, plany w oknie serwisowym, OTA agentów. Zakres = Twoja organizacja (admin klienta) lub Atlas (MSP). Podpisane komendy · Europe/Warsaw.",
          ["WU scan", "Bulk install", "Plany", "Harmonogramy", "OTA"],
          [h("a", { class: "btn sm", href: "#/computers" }, "Computers"),
           h("a", { class: "btn sm", href: "#/agenci" }, "Agenci")]),
        pageHead("Windows Update / OTA", "Okno serwisowe · maks. 12 h · podpisane komendy"),
        tabs, body));
    });
  }
  async function updKB() {
    const r = await api("GET", "/patches?missing=1");
    const byHost = {}; const byAgent = {};
    (r.items || []).forEach((p) => {
      byHost[p.host] = (byHost[p.host] || 0) + 1;
      byAgent[p.host] = p.agent_id;
    });
    const hostNames = Object.keys(byHost).sort((a, b) => a.localeCompare(b, "pl"));
    const c = r.compliance || {};
    const pct = c.compliance_pct != null ? Number(c.compliance_pct) : null;
    const pctCls = pct == null ? "ok" : (pct >= 95 ? "ok" : (pct >= 80 ? "warn" : "hot"));
    const showBulkResult = (title, res) => {
      const q = res.queued || [], sk = res.skipped || [];
      info(title,
        h("p", {}, res.note || "OK"),
        q.length ? h("ul", {}, q.slice(0, 20).map((x) => h("li", { class: "mono" }, `${x.hostname}: ${x.command_id}`))) : null,
        sk.length ? h("p", { class: "muted" }, "Pominięte: " + sk.map((x) => `${x.hostname} (${x.reason})`).join("; ")) : null);
    };
    const scanAll = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
      const a = await ask("Skanuj wszystkie", [
        { text: "Zleć wu_scan na hostach (agent ≥ 0.5.28)." },
        { name: "scope", label: "Zakres", options: [["missing", "Tylko z brakującymi KB"], ["all", "Wszystkie aktywne hosty"]], value: hostNames.length ? "missing" : "all" },
      ], "Skanuj");
      if (!a) return;
      try {
        const res = await api("POST", "/updates/scan-all", { scope: a.scope || "all", totp_code: "" });
        showBulkResult("Skan zbiorczy", res);
        setTimeout(render, 12000);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Skanuj wszystkie") : null;
    const installAll = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
      if (!hostNames.length) {
        info("Brak KB", h("p", {}, "Nie ma hostów z brakującymi poprawkami — najpierw „Skanuj wszystkie”."));
        return;
      }
      const a = await ask("Aktualizuj wszystkie", [
        { text: `Instalacja WU na ${hostNames.length} host(ach): ${hostNames.join(", ")}.` },
        { name: "reboot", label: "Zezwól na restart (tak/nie)", placeholder: "nie" },
        { name: "confirm", label: "Aby potwierdzić, wpisz dokładnie: AKTUALIZUJ", placeholder: "AKTUALIZUJ" },
      ], "Aktualizuj wszystkie");
      if (!a) return;
      if ((a.confirm || "").trim().toUpperCase() !== "AKTUALIZUJ") {
        info("Anulowano", h("p", { class: "err" }, "Potwierdzenie nie zgadza się — przerwano."));
        return;
      }
      try {
        const res = await api("POST", "/updates/install-missing", {
          scope: "missing",
          allow_reboot: /^(t|y|1)/i.test(a.reboot || ""),
          totp_code: "",
        });
        showBulkResult("Aktualizacja zbiorcza", res);
        setTimeout(render, 15000);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Aktualizuj wszystkie") : null;
    const byClient = c.by_client || [];
    return h("div", { class: "stack" },
      h("div", { class: "kpis" },
        kpi("Zgodność", pct != null ? (pct.toFixed(0) + "%") : "—",
          (c.hosts_ok || 0) + " / " + (c.hosts_total || 0) + " hostów OK", pctCls, pct, pct != null && pct < 80),
        kpi("Hosty z lukami", String(c.hosts_missing || hostNames.length || 0),
          (c.kb_missing || (r.items || []).length) + " brakujących KB", (c.hosts_missing || hostNames.length) ? "warn" : "ok"),
        kpi("Krytyczne / Important", String(c.kb_critical || 0), "severity Critical|Important", c.kb_critical ? "hot" : "ok"),
        kpi("Restart wymagany", String(c.reboot_pending || 0), "hosty z reboot_required", c.reboot_pending ? "warn" : "ok")),
      byClient.length > 1 ? h("section", { class: "card" }, h("h2", {}, "Zgodność per klient"),
        table(["Klient", "Hosty OK", "Z lukami", "KB", "Krytyczne", "Zgodność %"],
          byClient.map((x) => h("tr", {},
            h("td", {}, x.client),
            h("td", {}, String(x.hosts_ok || 0) + " / " + String(x.hosts_total || 0)),
            h("td", {}, String(x.hosts_missing || 0)),
            h("td", {}, String(x.kb_missing || 0)),
            h("td", {}, String(x.kb_critical || 0)),
            h("td", {}, x.compliance_pct != null ? Number(x.compliance_pct).toFixed(0) + "%" : "—"))),
          "Brak danych per klient.")) : null,
      h("div", { class: "chips" }, Object.entries(byHost).map(([k, v]) => h("span", {
        class: "chip", title: "Otwórz komputer",
        onclick: () => { if (byAgent[k]) location.hash = "#/computers/" + encodeURIComponent(byAgent[k]) + "/patches"; },
      }, h("b", {}, String(v)), " " + k))),
      h("section", { class: "card" }, h("h2", {}, `Brakujące aktualizacje (${(r.items || []).length})`,
        can("operator") ? h("span", { class: "row-actions" },
          scanAll, installAll,
          h("a", { class: "btn sm", href: "#/aktualizacje/plany" }, "Zaplanuj instalację"),
          h("a", { class: "btn sm", href: "#/raporty" }, "Raport compliance")) : null),
        table(["Klient", "Host", "KB", "Tytuł", "Klasyfikacja", "Ważność", "Restart", "Wykryto", ""], (r.items || []).map((p) => h("tr", {},
          h("td", {}, p.client),
          h("td", { class: "mono" }, h("a", { href: "#/computers/" + encodeURIComponent(p.agent_id) + "/patches" }, p.host)),
          h("td", { class: "mono" }, p.kb), h("td", {}, p.title), h("td", {}, p.classification),
          h("td", {}, sevBadge(p.severity)),
          h("td", {}, p.reboot_required ? h("span", { class: "badge warn" }, "wymagany") : "—"),
          h("td", { class: "muted" }, ago(p.detected_at)),
          h("td", {}, wuActions(p.agent_id, p.host, p.kb, "kb")))),
          "Wszystkie hosty są aktualne (lub brak danych z agentów — użyj „Skanuj wszystkie”).")));
  }
  async function updPlans() {
    const [plans, ag] = await Promise.all([api("GET", "/updates/plans"), api("GET", "/agents")]);
    const live = (ag.agents || []).filter((a) => a.status !== "revoked");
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
    const rows = (plans.items || []).map((p) => h("tr", {}, h("td", {}, fmtDate(p.created_at)), h("td", {}, { scan: "skan", dry_run: "dry-run", install: "instalacja" }[p.mode]),
      h("td", { class: "mono" }, (p.hosts || []).join(", ")), h("td", {}, `${p.window_date} ${p.window_start}–${p.window_end}`), h("td", {}, p.allow_reboot ? "tak" : "nie"),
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
          h("td", {}, fmtDate(s.last_run_at)),
          h("td", {}, h("span", { class: "row-actions" },
            s.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge" }, "off"),
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: () => withTotp(
              s.enabled ? "Wyłącz harmonogram" : "Włącz harmonogram", s.name,
              (code) => api("PATCH", "/updates/schedules/" + encodeURIComponent(s.id), {
                enabled: !s.enabled, totp_code: code,
              }), "Zapisz").then((ok) => ok && render()) }, s.enabled ? "Wyłącz" : "Włącz") : null,
            can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
              const a = await ask("Edytuj harmonogram — " + s.name, [
                { name: "cron_expr", label: "Cron", value: s.cron_expr },
                { name: "mode", label: "Tryb (scan|install)", value: s.mode },
                totpField,
              ], "Zapisz");
              if (!a) return;
              try {
                await api("PATCH", "/updates/schedules/" + encodeURIComponent(s.id), {
                  cron_expr: a.cron_expr || s.cron_expr, mode: a.mode || s.mode, totp_code: a.totp_code || "",
                });
                render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Edytuj") : null,
            can("admin") ? h("button", { class: "btn sm danger", type: "button", onclick: () => withTotp(
              "Usuń harmonogram", s.name,
              (code) => api("DELETE", "/updates/schedules/" + encodeURIComponent(s.id), { totp_code: code }),
              "Usuń").then((ok) => ok && render()) }, "Usuń") : null)))),
          "Brak harmonogramów."),
        h("p", { class: "note" }, "Worker sprawdza cron co minutę (Europe/Warsaw) i w oknie czasowym kolejkuje wu_scan / wu_install.")));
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
    const updateAll = can("admin") && outdated.length ? h("button", { class: "btn primary", onclick: () => withTotp("Aktualizuj wszystkie (OTA)",
      `Zleć self_update dla ${outdated.length} agent(ów) → ${target}. Hosty < 0.4.3 zostaną pominięte.`,
      async (code) => {
        const res = await api("POST", "/agents/update-outdated", { totp_code: code });
        const qn = (res.queued || []).length, sk = (res.skipped || []).length;
        info("Aktualizuj wszystkie (OTA)",
          h("p", {}, `Cel: ${res.target_version || "—"} · zlecono: ${qn} · pominięto: ${sk}`),
          qn ? h("ul", {}, res.queued.map((x) => h("li", { class: "mono" }, `${x.hostname}: ${x.from_version} → ${x.target_version}`))) : null,
          sk ? h("p", { class: "muted" }, "Pominięte: " + res.skipped.map((x) => `${x.hostname} (${x.reason})`).join("; ")) : null);
      }).then((ok) => ok && setTimeout(render, 800)) }, `Aktualizuj wszystkie (${outdated.length})`) : null;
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

  // ---------- Przywracanie (planned later — not in monitoring MVP) ----------
  function viewRestore() {
    shell(h("div", { class: "stack" },
      pageHead("Przywracanie", "W przygotowaniu"),
      h("section", { class: "card" },
        h("p", {}, "Testy restore Nakivo przygotujemy później. Teraz dostępny jest tylko podgląd ostatnich kopii."),
        h("p", {}, h("a", { class: "btn primary", href: "#/nakivo" }, "Przejdź do Nakivo")))));
  }

  function errorCard(e) { return h("section", { class: "card" }, h("h2", {}, "Błąd"), h("p", { class: "err" }, e.message)); }

  // ---------- settings ----------
  // Legacy settings deep-links → first-class admin views.
  const SETTINGS_REDIRECT = {
    allowlist: "bezpieczenstwo", klienci: "klienci", uzytkownicy: "uzytkownicy", audyt: "audyt",
  };
  // Panel options tabs (+ system/reports/account).
  const TABS = [
    ["ogolne", "Ogólne"],
    ["monitorowanie", "Monitorowanie"],
    ["akcje", "Akcje"],
    ["konserwacja", "Konserwacja"],
    ["komunikaty", "Komunikaty blokady"],
    ["agent", "Agent / tray"],
    ["aktywnosc", "Aktywność użytkowników"],
    ["skaner", "Skaner plików"],
    ["zasoby", "Zasoby"],
    ["raporty", "Raporty"],
    ["konto", "Moje konto"],
    ["system", "System"],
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

  function viewNotifications() {
    return loadInto(async () => {
      const notifyOn = localStorage.getItem("arnet_alert_notify") === "1";
      const soundOn = localStorage.getItem("arnet_alert_sound") !== "0";
      const browserCard = h("section", { class: "card" },
        h("h2", {}, "Powiadomienia w przeglądarce"),
        h("p", { class: "note" }, "Alerty krytyczne (poll 60 s): Notification API + opcjonalny sygnał dźwiękowy."),
        h("div", { class: "row-actions" },
          h("button", { class: "btn sm" + (notifyOn ? " primary" : ""), type: "button", onclick: async () => {
            if (notifyOn) {
              localStorage.setItem("arnet_alert_notify", "0");
              render();
              return;
            }
            if (!("Notification" in window)) {
              info("Powiadomienia", h("p", { class: "err" }, "Ta przeglądarka nie obsługuje Notification API."));
              return;
            }
            const perm = await Notification.requestPermission();
            if (perm !== "granted") {
              localStorage.setItem("arnet_alert_notify", "0");
              info("Powiadomienia", h("p", { class: "err" }, "Brak zgody przeglądarki."));
              render();
              return;
            }
            localStorage.setItem("arnet_alert_notify", "1");
            if (localStorage.getItem("arnet_alert_sound") == null) localStorage.setItem("arnet_alert_sound", "1");
            new Notification("Ar-Net", { body: "Powiadomienia o alertach krytycznych włączone.", icon: "/favicon.ico" });
            playAlertBeep();
            render();
          } }, notifyOn ? "Wyłącz powiadomienia" : "Włącz powiadomienia + dźwięk"),
          h("button", { class: "btn sm" + (soundOn ? " primary" : ""), type: "button", onclick: () => {
            localStorage.setItem("arnet_alert_sound", soundOn ? "0" : "1");
            if (!soundOn) playAlertBeep();
            render();
          } }, soundOn ? "Dźwięk: włączony" : "Dźwięk: wyłączony")));

      const alarmBanner = moduleBanner("Alarmowanie · Powiadomienia",
        "Kanały SMTP / HTTPS webhook, reguły alertów oraz powiadomienia w przeglądarce (poll 60 s).",
        ["SMTP", "Webhook", "Reguły", "Browser"],
        [h("a", { class: "btn sm", href: "#/alarmowanie" }, "Centrum modułu"),
         h("a", { class: "btn sm", href: "#/zdarzenia" }, "Zdarzenia")]);
      if (!can("admin")) {
        shell(h("div", { class: "stack" },
          alarmBanner,
          alarmowanieModuleTabs("powiadomienia"),
          pageHead("Powiadomienia", "Alerty w przeglądarce (kanały SMTP wymagają admina)."),
          browserCard,
          h("section", { class: "card" }, h("p", { class: "err" }, "Konfiguracja kanałów wymaga roli administratora."))));
        return;
      }
      const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
      shell(h("div", { class: "stack" },
        alarmBanner,
        alarmowanieModuleTabs("powiadomienia"),
        pageHead("Powiadomienia", "SMTP serwera · kanały · reguły alertów · test wysyłki"),
        body,
        browserCard));
      try { await tabNotify(body); }
      catch (e) { body.replaceChildren(errorCard(e)); }
    });
  }

  function viewSettings() {
    const raw = state.route.split("/")[1] || "";
    if (SETTINGS_REDIRECT[raw]) {
      location.hash = "#/" + SETTINGS_REDIRECT[raw];
      return;
    }
    if (raw === "powiadomienia") {
      location.hash = "#/powiadomienia";
      return;
    }
    const tab = raw || (isClient() ? "konto" : (can("admin") ? "ogolne" : "konto"));
    const adminOptTabs = new Set(["ogolne", "monitorowanie", "akcje", "konserwacja", "komunikaty", "agent", "aktywnosc", "skaner", "zasoby", "system"]);
    const tabs = h("div", { class: "tabs" },
      ...TABS.filter(([id]) => {
        if (id === "konto") return true;
        if (isClient()) return false;
        if (id === "raporty") return can("operator");
        if (adminOptTabs.has(id)) return can("admin");
        return false;
      }).map(([id, l]) => h("a", { href: "#/ustawienia/" + id, class: tab === id ? "active" : "" }, l)),
      !isClient() && can("admin")
        ? h("a", { href: "#/powiadomienia", class: "btn sm" }, "SMTP / Powiadomienia →")
        : null,
      !isClient()
        ? h("a", { href: "#/users/blokady", class: "btn sm" }, "Blokady Users →")
        : null);
    const body = h("div", { class: "stack" }, h("div", { class: "boot" }, "Ładowanie…"));
    shell(h("div", { class: "stack" },
      pageHead("Ustawienia", isClient()
        ? "Konto portalu klienta."
        : "Opcje panelu: ogólne, monitoring, akcje, konserwacja, komunikaty, agent/tray, aktywność, skaner plików, zasoby. HelpDesk: osobny moduł."),
      tabs, body));
    const fns = {
      ogolne: tabOptionsGeneral, monitorowanie: tabOptionsMonitoring, akcje: tabOptionsActions,
      konserwacja: tabOptionsMaintenance, komunikaty: tabOptionsBlockMessages, agent: tabOptionsAgentTray,
      aktywnosc: tabOptionsUserActivity, skaner: tabOptionsFileScanner, zasoby: tabOptionsInventory,
      raporty: tabReports, konto: tabAccount, system: tabSystem,
    };
    (fns[tab] || tabAccount)(body).catch((e) => body.replaceChildren(errorCard(e)));
  }

  async function loadPanelOptions() {
    const r = await api("GET", "/settings/options");
    return r.options || {};
  }
  async function savePanelOptions(patch, body, reload) {
    const cur = await loadPanelOptions();
    const next = { ...cur };
    for (const [sec, vals] of Object.entries(patch)) {
      next[sec] = { ...(cur[sec] || {}), ...vals };
    }
    const a = await ask("Zapisz opcje panelu", [totpField], "Zapisz");
    if (!a) return;
    try {
      await api("PUT", "/settings/options", { options: next, totp_code: a.totp_code || "" });
      info("Zapisano", h("p", {}, "Opcje panelu zaktualizowane. Agenci pobiorą sieci lokalne / komunikaty przy kolejnym heartbeat."));
      if (reload) reload(body);
    } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
  }

  async function tabOptionsGeneral(body) {
    const o = await loadPanelOptions();
    const g = o.general || {};
    const treeDev = h("input", { type: "checkbox", checked: g.tree_device_status !== false ? true : null });
    const treeAl = h("input", { type: "checkbox", checked: g.tree_alerts !== false ? true : null });
    const idleOn = h("input", { type: "checkbox", checked: g.logout_idle_enabled !== false ? true : null });
    const idle = inp({ type: "number", min: "5", max: "240", value: String(g.logout_idle_min || 15) });
    const sys = await api("GET", "/system/info").catch(() => ({}));
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Ogólne"),
        h("p", { class: "note" }, "Dodatkowe informacje w drzewie Atlas / wylogowanie przy bezczynności. Twardy limit sesji panelu: ",
          h("b", {}, String(sys.session_idle_min || 15) + " min"), " (konfiguracja serwera)."),
        h("h3", {}, "Dodatkowe informacje w drzewie Atlas"),
        h("div", { class: "form-row" },
          h("label", { class: "chip" }, treeDev, " Pokaż stany urządzeń"),
          h("label", { class: "chip" }, treeAl, " Pokaż alarmy")),
        h("h3", {}, "Wylogowanie"),
        h("div", { class: "form-row" },
          h("label", { class: "chip" }, idleOn, " Wyloguj po bezczynności"),
          field("opt-idle", "Minuty bezczynności (preferencja UI)", idle)),
        can("admin") ? h("button", { class: "btn primary", onclick: () => savePanelOptions({
          general: {
            tree_device_status: treeDev.checked,
            tree_alerts: treeAl.checked,
            logout_idle_enabled: idleOn.checked,
            logout_idle_min: Number(idle.value) || 15,
          },
        }, body, tabOptionsGeneral) }, "Zapisz") : null));
  }

  async function tabOptionsMonitoring(body) {
    const o = await loadPanelOptions();
    const m = o.monitoring || {};
    const svc = h("textarea", { rows: "4", class: "mono", style: "width:100%" },
      Array.isArray(m.tcp_services) ? m.tcp_services.join(", ") : "22, 80, 443, 445, 3389, 161, 9100");
    const allIf = h("input", { type: "checkbox", checked: m.detect_all_interfaces !== false ? true : null });
    const dns = inp({ type: "number", min: "1", max: "1440", value: String(m.dns_resolve_minutes || 15) });
    const maxIn = inp({ type: "number", min: "1", max: "500", value: String(m.max_agent_inbound || 50) });
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Monitorowanie"),
        h("p", { class: "note" }, "Domyślne porty TCP do discovery / checków. Limit połączeń agentów — wskazówka operacyjna (faktyczny limit to Caddy/worker)."),
        field("opt-svc", "Serwisy TCP (przecinki)", svc),
        h("label", { class: "chip" }, allIf, " Wykrywaj serwisy na każdym interfejsie"),
        h("div", { class: "form-row" },
          field("opt-dns", "Rozwiązuj adresy co X minut", dns),
          field("opt-max", "Maks. jednoczesne połączenia agentów", maxIn)),
        can("admin") ? h("button", { class: "btn primary", onclick: () => savePanelOptions({
          monitoring: {
            tcp_services: String(svc.value || "").split(/[,\s]+/).map((x) => x.trim()).filter(Boolean),
            detect_all_interfaces: allIf.checked,
            dns_resolve_minutes: Number(dns.value) || 15,
            max_agent_inbound: Number(maxIn.value) || 50,
          },
        }, body, tabOptionsMonitoring) }, "Zapisz") : null));
  }

  async function tabOptionsActions(body) {
    const smtpCard = await renderServerSMTPCard(() => tabOptionsActions(body));
    body.replaceChildren(
      smtpCard,
      h("section", { class: "card" }, h("h2", {}, "Kanały i reguły"),
        h("p", { class: "note" }, "Po zapisaniu SMTP serwera powstaje kanał „Serwer SMTP (domyślny)” — przypisz go do reguł alertów. Webhook / Teams / SMS: osobne kanały."),
        h("div", { class: "row-actions" },
          h("a", { class: "btn primary", href: "#/powiadomienia" }, "Kanały i reguły alertów"),
          h("a", { class: "btn sm", href: "#/computers" }, "Skrypty na hostach"),
          h("a", { class: "btn sm", href: "/dokumentacja" }, "Dokumentacja"))));
  }

  async function renderServerSMTPCard(onReload) {
    const data = await api("GET", "/settings/smtp").catch(() => ({ smtp: {} }));
    const s = data.smtp || {};
    const enabled = h("input", { type: "checkbox", checked: s.enabled ? true : null });
    const host = inp({ value: s.host || "", placeholder: "smtp.firma.pl" });
    const port = inp({ type: "number", min: "1", max: "65535", value: String(s.port || 587) });
    const user = inp({ value: s.username || "", placeholder: "panel@firma.pl" });
    const pass = inp({ type: "password", placeholder: s.has_password ? "•••••••• (zostaw puste = bez zmiany)" : "hasło SMTP" });
    const from = inp({ value: s.from || "", placeholder: "panel@firma.pl (Return address)" });
    const fromName = inp({ value: s.from_name || "Ar-Net Control Panel" });
    const to = inp({ value: Array.isArray(s.default_to) ? s.default_to.join(", ") : "", placeholder: "soc@firma.pl, noc@firma.pl" });
    const tls = h("input", { type: "checkbox", checked: s.tls !== false ? true : null });
    const authMode = sel([["password", "Hasło SMTP"], ["oauth2", "Microsoft OAuth2 (XOAUTH2)"]], s.auth_mode || "password");
    const oauthTenant = inp({ value: s.oauth_tenant || "", placeholder: "tenant-id lub common" });
    const oauthClient = inp({ value: s.oauth_client_id || "", placeholder: "Application (client) ID" });
    const oauthSecret = inp({ type: "password", placeholder: s.has_oauth_client_secret ? "•••• (zostaw puste = bez zmiany)" : "client secret" });
    const oauthRefresh = inp({ type: "password", placeholder: s.has_oauth_refresh_token ? "•••• refresh (zostaw puste)" : "refresh token" });
    const saveBtn = can("admin") ? h("button", { class: "btn primary", type: "button", onclick: async () => {
      const a = await ask("Zapisz SMTP serwera", [totpField], "Zapisz");
      if (!a) return;
      const payload = {
        enabled: !!enabled.checked,
        host: host.value.trim(),
        port: parseInt(port.value, 10) || 587,
        username: user.value.trim(),
        from: from.value.trim(),
        from_name: fromName.value.trim() || "Ar-Net Control Panel",
        default_to: String(to.value || "").split(",").map((x) => x.trim()).filter(Boolean),
        tls: !!tls.checked,
        auth_mode: authMode.value || "password",
        oauth_tenant: oauthTenant.value.trim(),
        oauth_client_id: oauthClient.value.trim(),
        totp_code: a.totp_code || "",
      };
      if (pass.value) payload.password = pass.value;
      if (oauthSecret.value) payload.oauth_client_secret = oauthSecret.value;
      if (oauthRefresh.value) payload.oauth_refresh_token = oauthRefresh.value;
      try {
        await api("PUT", "/settings/smtp", payload);
        info("SMTP zapisany", h("p", {}, "Kanał „Serwer SMTP (domyślny)” zsynchronizowany. Przypisz go do reguł w Powiadomieniach."));
        if (onReload) onReload();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Zapisz SMTP") : null;
    const testBtn = can("admin") ? h("button", { class: "btn", type: "button", onclick: async () => {
      const a = await ask("Test SMTP serwera", [
        { name: "to", label: "Odbiorca testu", placeholder: "ty@firma.pl", value: Array.isArray(s.default_to) && s.default_to[0] ? s.default_to[0] : "" },
        totpField,
      ], "Wyślij");
      if (!a) return;
      try {
        const r = await api("POST", "/settings/smtp/test", { to: a.to || "", totp_code: a.totp_code || "" });
        info("Test OK", h("p", {}, "Wysłano do: " + (Array.isArray(r.sent_to) ? r.sent_to.join(", ") : a.to)));
      } catch (e) { info("Test nieudany", h("p", { class: "err" }, e.message)); }
    } }, "Test wysyłki") : null;
    return h("section", { class: "card" },
      h("h2", {}, "E-mail serwera (SMTP)", h("span", { class: "row-actions" }, saveBtn, testBtn)),
      h("p", { class: "note" }, "Jak Options → Actions → Email: Return address + zewnętrzny SMTP. Hasło AES-GCM (write-only). Port 465 = TLS implicit; 587 = STARTTLS. Host musi zgadzać się z certyfikatem TLS.",
        s.default_channel_id ? h("span", {}, " · kanał ", h("code", {}, s.default_channel_id.slice(0, 8) + "…")) : null),
      h("div", { class: "form-row", style: "flex-wrap:wrap;gap:12px" },
        h("label", { class: "chip" }, enabled, " Włącz wysyłkę"),
        h("label", { class: "chip" }, tls, " TLS / STARTTLS")),
      field("smtp-host", "Serwer SMTP", host),
      field("smtp-port", "Port", port),
      field("smtp-user", "Login (opcjonalnie)", user),
      field("smtp-pass", "Hasło", pass),
      field("smtp-from", "Return address (From)", from),
      field("smtp-from-name", "Nazwa nadawcy", fromName),
      field("smtp-to", "Domyślni odbiorcy (przecinki)", to),
      field("smtp-auth-mode", "Tryb auth", authMode),
      field("smtp-oauth-tenant", "OAuth tenant", oauthTenant),
      field("smtp-oauth-client", "OAuth client ID", oauthClient),
      field("smtp-oauth-secret", "OAuth client secret", oauthSecret),
      field("smtp-oauth-refresh", "OAuth refresh token", oauthRefresh),
      h("p", { class: "note" }, "OAuth2: wklej refresh token z Entra (SMTP.Send). Bez pełnego browser consent w tej iteracji."));
  }

  async function tabOptionsMaintenance(body) {
    const o = await loadPanelOptions();
    const m = o.maintenance || {};
    const act = inp({ type: "number", min: "7", max: "3650", value: String(m.retain_activity_days || 90) });
    const shot = inp({ type: "number", min: "1", max: "365", value: String(m.retain_screenshots_days || 30) });
    const al = inp({ type: "number", min: "7", max: "3650", value: String(m.retain_alerts_days || 180) });
    const aud = inp({ type: "number", min: "30", max: "3650", value: String(m.retain_audit_days || 365) });
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Konserwacja"),
        h("p", { class: "note" }, "Retencja danych (polityka). Faktyczne czyszczenie: worker / cron — wartości zapisujemy jako cel operacyjny. Backup: ",
          h("code", {}, "arnetctl backup"), "."),
        h("div", { class: "form-row" },
          field("ret-act", "Activity (dni)", act),
          field("ret-shot", "Screenshoty (dni)", shot),
          field("ret-al", "Alerty (dni)", al),
          field("ret-aud", "Audyt (dni)", aud)),
        h("p", { class: "muted" }, m.auto_backup_note || "Użyj arnetctl backup / systemd timer arnet-backup."),
        can("admin") ? h("button", { class: "btn primary", onclick: () => savePanelOptions({
          maintenance: {
            retain_activity_days: Number(act.value) || 90,
            retain_screenshots_days: Number(shot.value) || 30,
            retain_alerts_days: Number(al.value) || 180,
            retain_audit_days: Number(aud.value) || 365,
            auto_backup_note: m.auto_backup_note || "Użyj arnetctl backup / systemd timer arnet-backup.",
          },
        }, body, tabOptionsMaintenance) }, "Zapisz") : null));
  }

  async function tabOptionsAgentTray(body) {
    const o = await loadPanelOptions();
    const u = o.agent_ui || {};
    const mode = u.tray_mode || (u.show_tray === false ? "hidden" : "always");
    const trayAlways = h("input", { type: "radio", name: "tray_mode", value: "always", checked: mode === "always" ? true : null });
    const trayAlarms = h("input", { type: "radio", name: "tray_mode", value: "alarms", checked: mode === "alarms" ? true : null });
    const trayMin = h("input", { type: "radio", name: "tray_mode", value: "minimized", checked: mode === "minimized" ? true : null });
    const minToTray = h("input", { type: "checkbox", checked: u.minimize_to_tray !== false ? true : null });
    const showNotice = h("input", { type: "checkbox", checked: u.show_monitoring_notice !== false ? true : null });
    const allowMute = h("input", { type: "checkbox", checked: u.allow_mute_notice ? true : null });
    const showRemote = h("input", { type: "checkbox", checked: u.show_remote_balloon !== false ? true : null });
    const showBlock = h("input", { type: "checkbox", checked: u.show_block_toasts !== false ? true : null });
    const notice = h("textarea", { rows: "4", style: "width:100%" },
      u.notice_text_pl || "Ta stacja jest monitorowana przez Ar-Net Control Panel. Aktywność, WWW, aplikacje, USB i zdalny dostęp mogą być rejestrowane.");
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Agent / tray"),
        h("p", { class: "note" }, "Ikona w zasobniku (ArNetAgentTray ≥ 0.11.0). Tryby jak w Opcjach konsoli — agent odczytuje agent_ui.tray_mode."),
        h("h3", {}, "Ikona programu w zasobniku"),
        h("div", { class: "stack" },
          h("label", { class: "chip" }, trayAlways, " Pokaż zawsze"),
          h("label", { class: "chip" }, trayAlarms, " Pokaż tylko gdy są nierozwiązane alarmy"),
          h("label", { class: "chip" }, trayMin, " Pokaż tylko gdy program jest zminimalizowany")),
        h("h3", {}, "Minimalizacja"),
        h("label", { class: "chip" }, minToTray, " Zminimalizowanie przenosi ikonę do zasobnika"),
        h("h3", {}, "Powiadomienia tray"),
        h("div", { class: "form-row" },
          h("label", { class: "chip" }, showNotice, " Ostrzeżenie o monitorowaniu"),
          h("label", { class: "chip" }, allowMute, " Zezwól na wyciszenie tipów"),
          h("label", { class: "chip" }, showRemote, " Balloon przy remote"),
          h("label", { class: "chip" }, showBlock, " Toasty blokad app/USB")),
        h("h3", {}, "Tekst ostrzeżenia (PL)"), notice,
        can("admin") ? h("button", { class: "btn primary", onclick: () => {
          const tray_mode = trayAlarms.checked ? "alarms" : (trayMin.checked ? "minimized" : "always");
          savePanelOptions({
            agent_ui: {
              tray_mode,
              show_tray: tray_mode !== "hidden",
              minimize_to_tray: minToTray.checked,
              show_monitoring_notice: showNotice.checked,
              allow_mute_notice: allowMute.checked,
              show_remote_balloon: showRemote.checked,
              show_block_toasts: showBlock.checked,
              notice_text_pl: notice.value,
            },
          }, body, tabOptionsAgentTray);
        } }, "Zapisz") : null));
  }

  async function tabOptionsFileScanner(body) {
    if (needsContextTenant()) {
      body.replaceChildren(
        h("section", { class: "card" },
          h("h2", {}, "Skaner plików"),
          h("p", { class: "note" }, "Polityka skanu plików jest per klient SaaS — wybierz kontekst Atlas."),
          h("a", { class: "btn sm", href: "#/przeglad" }, "Wybierz klienta")));
      return;
    }
    const pol = await api("GET", "/inventory/file-scan-policy").catch(() => ({}));
    const enabled = h("input", { type: "checkbox", checked: pol.enabled ? true : null });
    const profiles = h("input", { type: "checkbox", checked: pol.scan_user_profiles !== false ? true : null });
    const prog = h("input", { type: "checkbox", checked: pol.scan_program_files ? true : null });
    const paths = h("textarea", { rows: "4", class: "mono", style: "width:100%" },
      Array.isArray(pol.extra_paths) ? pol.extra_paths.join("\n") : "");
    const exts = h("textarea", { rows: "3", class: "mono", style: "width:100%" },
      Array.isArray(pol.include_extensions) ? pol.include_extensions.join(",") : "mp3,mp4,avi,mkv,zip,rar,7z,tar,gz");
    const maxMB = inp({ type: "number", min: "1", max: "1000", value: String(pol.max_file_size_mb || 100) });
    const maxRes = inp({ type: "number", min: "10", max: "10000", value: String(pol.max_results || 2000) });
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Skaner plików"),
        h("p", { class: "note" }, "Polityka tenantowa dla komendy ", h("code", {}, "file_scan"),
          " (agent ≥ 0.12.7). Uruchomienie skanu: Computers → host → Pliki."),
        h("div", { class: "form-row" },
          h("label", { class: "chip" }, enabled, " Włącz politykę skanu"),
          h("label", { class: "chip" }, profiles, " Skanuj profile użytkowników"),
          h("label", { class: "chip" }, prog, " Skanuj Program Files")),
        field("fs-paths", "Dodatkowe ścieżki (po linii)", paths),
        field("fs-ext", "Rozszerzenia (przecinki, bez kropki)", exts),
        h("div", { class: "form-row" },
          field("fs-mb", "Maks. rozmiar pliku (MB)", maxMB),
          field("fs-max", "Maks. wyników", maxRes)),
        can("admin") ? h("button", { class: "btn primary", onclick: async () => {
          const a = await ask("Zapisz politykę skanera plików", [totpField], "Zapisz");
          if (!a) return;
          try {
            await api("PUT", "/inventory/file-scan-policy", {
              enabled: !!enabled.checked,
              scan_user_profiles: !!profiles.checked,
              scan_program_files: !!prog.checked,
              extra_paths: String(paths.value || "").split("\n").map((x) => x.trim()).filter(Boolean),
              include_extensions: String(exts.value || "").split(/[,\s]+/).map((x) => x.replace(/^\./, "").trim()).filter(Boolean),
              max_file_size_mb: Number(maxMB.value) || 100,
              max_results: Number(maxRes.value) || 2000,
              totp_code: a.totp_code || "",
            });
            info("Zapisano", h("p", {}, "Polityka skanera plików zaktualizowana."));
            tabOptionsFileScanner(body);
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Zapisz") : null,
        h("p", {}, h("a", { class: "btn sm", href: "#/computers" }, "Computers → uruchom skan"))));
  }

  async function tabOptionsBlockMessages(body) {
    const o = await loadPanelOptions();
    const b = o.block_messages || {};
    const web = h("textarea", { rows: "10", class: "mono", style: "width:100%;font-size:12px" }, b.website_html || defaultBlockPageHTML());
    const app = h("textarea", { rows: "3", style: "width:100%" }, b.app_message || "");
    const dg = h("textarea", { rows: "3", style: "width:100%" }, b.dataguard_message || "");
    const fe = h("textarea", { rows: "3", style: "width:100%" }, b.file_ext_message || "");
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Komunikaty blokady"),
        h("p", { class: "note" }, "HTML strony WWW (hosts → adres LAN hosta :80, agent ≥ 0.10.14). Per-klient nadpisanie: Users → Blokady. App/DataGuard/file-ext → tray ≥ 0.11.0."),
        h("h3", {}, "Zablokowana strona WWW (HTML)"), web,
        h("h3", {}, "Zablokowana aplikacja"), app,
        h("h3", {}, "DataGuard (nośnik)"), dg,
        h("h3", {}, "Zablokowane rozszerzenie pliku"), fe,
        h("div", { class: "row-actions", style: "margin-top:.75rem" },
          h("button", { class: "btn sm", type: "button", onclick: () => { web.value = defaultBlockPageHTML(); } }, "Szablon HTML WWW"),
          can("admin") ? h("button", { class: "btn primary", onclick: () => savePanelOptions({
            block_messages: {
              website_html: web.value,
              app_message: app.value,
              dataguard_message: dg.value,
              file_ext_message: fe.value,
            },
          }, body, tabOptionsBlockMessages) }, "Zapisz") : null,
          h("a", { class: "btn sm", href: "#/users/blokady" }, "Reguły blokad →"))));
  }

  async function tabOptionsUserActivity(body) {
    const o = await loadPanelOptions();
    const u = o.user_activity || {};
    const nets = h("textarea", { rows: "4", class: "mono", style: "width:100%" },
      Array.isArray(u.local_networks) ? u.local_networks.join("\n") : "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16");
    const proxy = inp({ value: u.proxy_ports || "8080,3128,8888", class: "mono" });
    const apps = h("textarea", { rows: "4", class: "mono", style: "width:100%", placeholder: "grupa|wzorzec.exe,np. Biuro|winword.exe" },
      (u.app_groups || []).map((g) => (g.name || "") + "|" + (g.patterns || g.pattern || "")).join("\n"));
    const doms = h("textarea", { rows: "4", class: "mono", style: "width:100%", placeholder: "grupa|domena.com" },
      (u.domain_groups || []).map((g) => (g.name || "") + "|" + (g.patterns || g.pattern || "")).join("\n"));
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Aktywność użytkowników"),
        h("p", { class: "note" }, "Sieci lokalne → klasyfikacja łącza LAN/Internet u agenta. Grupy app/domen — definicje jak w SmartTime (produktywność też w Users → Produktywność)."),
        field("opt-lan", "Sieci lokalne (CIDR, po linii)", nets),
        field("opt-proxy", "Porty proxy (przecinki)", proxy),
        field("opt-appg", "Grupy aplikacji (nazwa|wzorzec)", apps),
        field("opt-domg", "Grupy domen (nazwa|wzorzec)", doms),
        can("admin") ? h("button", { class: "btn primary", onclick: () => {
          const parseGroups = (text) => String(text || "").split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
            const i = l.indexOf("|");
            if (i < 0) return { name: l, patterns: l };
            return { name: l.slice(0, i).trim(), patterns: l.slice(i + 1).trim() };
          });
          savePanelOptions({
            user_activity: {
              local_networks: String(nets.value || "").split(/[\n,]+/).map((x) => x.trim()).filter(Boolean),
              proxy_ports: proxy.value || "",
              app_groups: parseGroups(apps.value),
              domain_groups: parseGroups(doms.value),
            },
          }, body, tabOptionsUserActivity);
        } }, "Zapisz") : null,
        h("p", {}, h("a", { class: "btn sm", href: "#/users/produktywnosc" }, "Kategorie produktywności →"))));
  }

  async function tabOptionsInventory(body) {
    const o = await loadPanelOptions();
    const inv = o.inventory || {};
    const paths = h("textarea", { rows: "5", class: "mono", style: "width:100%" },
      Array.isArray(inv.exclude_paths) ? inv.exclude_paths.join("\n") : "");
    const cats = h("textarea", { rows: "5", class: "mono", style: "width:100%", placeholder: "Nazwa|.ext1,.ext2" },
      (inv.extension_categories || []).map((c) => (c.name || "") + "|" + (c.exts || "")).join("\n"));
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Zasoby / Inventory"),
        h("p", { class: "note" }, "Katalogi wyłączone ze skanowania zasobów oraz kategorie rozszerzeń wykrywanych przez agentów."),
        field("opt-excl", "Wykluczone ścieżki (po linii)", paths),
        field("opt-ext", "Kategorie rozszerzeń (Nazwa|.ext,…)", cats),
        can("admin") ? h("button", { class: "btn primary", onclick: () => {
          const extension_categories = String(cats.value || "").split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
            const i = l.indexOf("|");
            if (i < 0) return { name: l, exts: "" };
            return { name: l.slice(0, i).trim(), exts: l.slice(i + 1).trim() };
          });
          savePanelOptions({
            inventory: {
              exclude_paths: String(paths.value || "").split("\n").map((x) => x.trim()).filter(Boolean),
              extension_categories,
            },
          }, body, tabOptionsInventory);
        } }, "Zapisz") : null));
  }

  async function tabNotify(body) {
    const [r, rules] = await Promise.all([
      api("GET", "/notifications/channels"),
      api("GET", "/alert-rules").catch(() => ({ rules: [], event_types: [] })),
    ]);
    const smtpCard = can("admin")
      ? await renderServerSMTPCard(() => tabNotify(body)).catch(() => h("section", { class: "card" }, h("p", { class: "err" }, "Nie udało się wczytać SMTP serwera (migracja 00083?).")))
      : null;
    const add = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
      const a = await ask("Nowy kanał powiadomień", [
        { name: "kind", label: "Typ", options: [
          ["email", "E-mail (SMTP)"], ["webhook", "Webhook HTTPS"], ["teams", "Microsoft Teams"],
          ["slack", "Slack (Incoming Webhook)"],
          ["sms_gateway", "SMS gateway (HTTPS webhook)"], ["snmp_trap", "SNMP trap (UDP out)"],
        ], value: "email" },
        { name: "name", label: "Nazwa", placeholder: "NOC e-mail" },
        { name: "host", label: "SMTP host / URL / trap host", placeholder: "smtp.firma.pl lub https://… lub 192.168.1.10" },
        { name: "port", label: "Port (SMTP / trap UDP)", placeholder: "587", value: "587" },
        { name: "username", label: "Login SMTP (opcjonalnie)", placeholder: "panel@firma.pl" },
        { name: "password", label: "Hasło SMTP", type: "password", placeholder: "••••••••" },
        { name: "tls", label: "STARTTLS (tak/nie; port 465 = TLS implicit)", placeholder: "tak", value: "tak" },
        { name: "from", label: "From (tylko e-mail)", placeholder: "panel@firma.pl" },
        { name: "to", label: "Do (przecinki, tylko e-mail)", placeholder: "soc@firma.pl" },
        { name: "community", label: "SNMP community (snmp_trap)", placeholder: "public", value: "public" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      const kind = (a.kind || "email").toLowerCase();
      const useTLS = /^(t|y|1|tak|true)/i.test(a.tls || "tak");
      const port = parseInt(a.port, 10) || (kind === "snmp_trap" ? 162 : (useTLS ? 587 : 25));
      let config;
      if (kind === "webhook" || kind === "teams" || kind === "slack" || kind === "sms_gateway") {
        config = { url: a.host };
      } else if (kind === "snmp_trap") {
        config = { host: a.host, port: port || 162, community: (a.community || "public").trim() || "public" };
      } else {
        config = {
          host: a.host, port, username: a.username || "", password: a.password || "",
          from: a.from, to: (a.to || "").split(",").map((x) => x.trim()).filter(Boolean), tls: useTLS,
        };
      }
      try {
        await api("POST", "/notifications/channels", { kind, name: a.name, config, totp_code: a.totp_code || "" });
        tabNotify(body);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj kanał SMTP / webhook") : null;
    const evOpts = (rules.event_types || [
      "agent_offline", "check_down", "network_down", "missing_kb", "wu_failed",
      "usb_connect", "productivity_daily", "report_ready",
    ]).map((e) => [e, e]);
    const chOpts = [["", "— subskrypcje kanału —"], ...(r.channels || []).map((c) => [c.id, c.name])];
    const addRule = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
      let clients = { clients: [] };
      try { clients = await api("GET", "/clients"); } catch (_) { /* ignore */ }
      const tenantOpts = [["", "Wszyscy / global"], ...(clients.clients || []).map((c) => [c.id, c.name])];
      const a = await ask("Reguła zdarzenie→akcja", [
        { name: "name", label: "Nazwa", placeholder: "check_down → email" },
        { name: "event_type", label: "Zdarzenie", options: evOpts },
        { name: "tenant_id", label: "Klient (opcjonalnie)", options: tenantOpts },
        { name: "channel_id", label: "Kanał e-mail / webhook / Teams", options: chOpts },
        { name: "actions", label: "Akcje (przecinki)", placeholder: "create_alert, email, desktop_notify, sms, write_to_file, send_snmp_trap, reboot_host…", value: "create_alert, email" },
        { name: "threshold", label: "Próg (KB count / % live CPU·RAM·dysk)", placeholder: "0 = domyślnie 90% dla live_*", value: "0" },
        { name: "quiet_start", label: "Cicha godzina od (HH:MM, puste = brak)", placeholder: "22:00" },
        { name: "quiet_end", label: "Cicha godzina do (HH:MM)", placeholder: "06:00" },
        { name: "quiet_days", label: "Dni ciche (0=Nd…6=Sb, przecinki)", placeholder: "0,1,2,3,4,5,6", value: "0,1,2,3,4,5,6" },
        { name: "match_oid_prefix", label: "OID prefix (tylko snmp_trap)", placeholder: "1.3.6.1.4.1…" },
        { name: "delay_sec", label: "Opóźnienie akcji (sekundy)", placeholder: "0", value: "0" },
        { name: "repeat_every_min", label: "Powtarzaj co N min (0 = wyłącz)", placeholder: "0", value: "0" },
        { name: "on_end", label: "Akcja na koniec zdarzenia", options: [["no", "Nie"], ["yes", "Tak"]], value: "no" },
        { name: "email_subject_tpl", label: "Szablon tematu ({{host}} {{rule}} {{message}})", placeholder: "Alert: {{message}}" },
        { name: "email_body_html", label: "Szablon HTML body", placeholder: "<p>{{message}} na {{host}}</p>" },
        { name: "network_map_id", label: "Zakres mapa (UUID, puste = tenant)", placeholder: "network_maps.id" },
        { name: "site_id", label: "Zakres lokalizacja (UUID)", placeholder: "network_sites.id" },
        { name: "device_id", label: "Zakres urządzenie (UUID)", placeholder: "network_devices.id" },
        { name: "inherit_children", label: "Dziedzicz na dzieci (mapa→site→host)", options: [["yes", "Tak"], ["no", "Nie"]], value: "yes" },
        totpField,
      ], "Utwórz");
      if (!a) return;
      const actions = String(a.actions || "create_alert, email").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
      const parseHM = (s) => {
        const m = String(s || "").trim().match(/^(\d{1,2}):(\d{2})$/);
        if (!m) return null;
        return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
      };
      const qs = parseHM(a.quiet_start), qe = parseHM(a.quiet_end);
      let quiet_hours = {};
      if (qs != null && qe != null) {
        quiet_hours = {
          start_min: qs, end_min: qe, tz: "Europe/Warsaw",
          days: String(a.quiet_days || "0,1,2,3,4,5,6").split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n)),
        };
      }
      try {
        await api("POST", "/alert-rules", {
          name: a.name, event_type: a.event_type, tenant_id: a.tenant_id || "",
          channel_id: a.channel_id || "", actions: actions.length ? actions : ["create_alert", "email"],
          threshold: parseInt(a.threshold, 10) || 0, quiet_hours,
          match_oid_prefix: a.match_oid_prefix || "",
          delay_sec: parseInt(a.delay_sec, 10) || 0,
          repeat_every_min: parseInt(a.repeat_every_min, 10) || 0,
          on_end: a.on_end === "yes",
          email_subject_tpl: a.email_subject_tpl || "",
          email_body_html: a.email_body_html || "",
          network_map_id: a.network_map_id || "",
          site_id: a.site_id || "",
          device_id: a.device_id || "",
          inherit_children: a.inherit_children !== "no",
          totp_code: a.totp_code || "",
        });
        tabNotify(body);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj regułę") : null;
    const metaLine = (c) => {
      const m = c.config_meta || {};
      if (c.kind === "email" || c.kind === "smtp") {
        return [m.host, m.port ? ":" + m.port : "", m.auth ? " · auth" : " · bez auth", m.tls ? " · TLS" : ""].join("");
      }
      if (c.kind === "teams") return "Teams · " + (m.url ? m.url.replace(/^https:\/\/[^/]+/, "…") : "—");
      if (c.kind === "slack") return "Slack · " + (m.url ? m.url.replace(/^https:\/\/[^/]+/, "…") : "—");
      if (c.kind === "sms_gateway") return "SMS · " + (m.url || m.host || "—");
      if (c.kind === "snmp_trap") return "trap · " + (m.host || "") + (m.port ? ":" + m.port : "");
      return m.url || m.host || "—";
    };
    const kindLabel = (k) => ({ email: "e-mail", smtp: "e-mail", webhook: "webhook", teams: "Teams", slack: "Slack", sms_gateway: "SMS", snmp_trap: "SNMP trap" }[k] || k);
    body.replaceChildren(
      smtpCard,
      h("section", { class: "card" }, h("h2", {}, "Kanały powiadomień", add),
        h("p", { class: "note" }, "SMTP serwera (powyżej) + webhook / Teams / Slack / SMS / SNMP trap. Sekrety AES-GCM. Subskrypcje kanału wysyłają także bez reguł; reguły dodają create_alert i akcje naprawcze."),
        table(["Nazwa", "Typ", "Meta", "Status", ""], (r.channels || []).map((c) => h("tr", {},
          h("td", {}, c.name), h("td", {}, kindLabel(c.kind)), h("td", { class: "mono muted" }, metaLine(c)),
          h("td", {}, c.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge" }, "off")),
          h("td", {}, can("admin") ? h("span", { class: "row-actions" },
            h("button", { class: "btn sm primary", onclick: async () => {
              try {
                await api("POST", "/notifications/channels/" + encodeURIComponent(c.id) + "/test", { totp_code: "" });
                info("Test OK", h("p", {}, "Wiadomość testowa wysłana — sprawdź skrzynkę / webhook."));
              } catch (e) { info("Test nieudany", h("p", { class: "err" }, e.message)); }
            } }, "Test"),
            h("button", { class: "btn sm", onclick: async () => {
              const ok = await ask("Usuń kanał", [{ text: "Usunąć „" + c.name + "”?" }, totpField], "Usuń");
              if (!ok) return;
              try {
                await api("DELETE", "/notifications/channels/" + encodeURIComponent(c.id), { totp_code: "" });
                tabNotify(body);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń")) : null))),
          "Brak kanałów — dodaj SMTP (host, port, login, hasło, from/to).")),
      h("section", { class: "card" }, h("h2", {}, "Reguły alertów (zdarzenie→akcja)", addRule),
        h("p", { class: "note" }, "Akcje: create_alert, email, webhook, teams, restart_service, service_control, run_command, reboot_host, shutdown_host, write_event_log. Skrypty: Computers → Skrypty. Agent ≥ 0.11.2."),
        table(["Nazwa", "Zdarzenie", "Klient", "Kanał", "Próg", "Ciche godziny", ""], (rules.rules || []).map((rule) => {
          const qh = rule.quiet_hours || {};
          const fmtMin = (m) => (m == null || m === "") ? "" : (String(Math.floor(m / 60)).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0"));
          const daysLabel = Array.isArray(qh.days) && qh.days.length ? (" · d:" + qh.days.join(",")) : "";
          const qLabel = (qh.start_min != null && qh.end_min != null && (qh.start_min || qh.end_min))
            ? (fmtMin(qh.start_min) + "–" + fmtMin(qh.end_min) + (qh.tz ? " " + qh.tz : "") + daysLabel) : "—";
          const editBtn = can("admin") ? h("button", { class: "btn sm", onclick: async () => {
            const parseHM = (s) => {
              const m = String(s || "").trim().match(/^(\d{1,2}):(\d{2})$/);
              if (!m) return null;
              return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
            };
            const a = await ask("Edytuj regułę — " + rule.name, [
              { name: "name", label: "Nazwa", value: rule.name || "" },
              { name: "channel_id", label: "Kanał", options: chOpts, value: rule.channel_id || "" },
              { name: "actions", label: "Akcje (przecinki)", value: Array.isArray(rule.actions) ? rule.actions.join(", ") : "create_alert, email" },
              { name: "threshold", label: "Próg", value: String(rule.threshold || 0) },
              { name: "enabled", label: "Włączona", options: [["yes", "Tak"], ["no", "Nie"]], value: rule.enabled === false ? "no" : "yes" },
              { name: "delay_sec", label: "Opóźnienie (s)", value: String(rule.delay_sec || 0) },
              { name: "repeat_every_min", label: "Powtarzaj co min", value: String(rule.repeat_every_min || 0) },
              { name: "on_end", label: "On end", options: [["no", "Nie"], ["yes", "Tak"]], value: rule.on_end ? "yes" : "no" },
              { name: "email_subject_tpl", label: "Szablon tematu", value: rule.email_subject_tpl || "" },
              { name: "email_body_html", label: "Szablon HTML", value: rule.email_body_html || "" },
              { name: "network_map_id", label: "Zakres mapa (UUID)", value: rule.network_map_id || "" },
              { name: "site_id", label: "Zakres lokalizacja (UUID)", value: rule.site_id || "" },
              { name: "device_id", label: "Zakres urządzenie (UUID)", value: rule.device_id || "" },
              { name: "inherit_children", label: "Dziedzicz dzieci", options: [["yes", "Tak"], ["no", "Nie"]], value: rule.inherit_children === false ? "no" : "yes" },
              { name: "quiet_start", label: "Cicha od (HH:MM)", placeholder: "22:00", value: fmtMin(qh.start_min) },
              { name: "quiet_end", label: "Cicha do (HH:MM)", placeholder: "06:00", value: fmtMin(qh.end_min) },
              { name: "quiet_days", label: "Dni ciche", value: Array.isArray(qh.days) ? qh.days.join(",") : "0,1,2,3,4,5,6" },
              { name: "clear_quiet", label: "Wyczyść ciche godziny", options: [["no", "Nie"], ["yes", "Tak"]], value: "no" },
              totpField,
            ], "Zapisz");
            if (!a) return;
            const actions = String(a.actions || "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
            const qs = parseHM(a.quiet_start), qe = parseHM(a.quiet_end);
            let quiet_hours = undefined;
            if (qs != null && qe != null) {
              quiet_hours = {
                start_min: qs, end_min: qe, tz: qh.tz || "Europe/Warsaw",
                days: String(a.quiet_days || "0,1,2,3,4,5,6").split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n)),
              };
            }
            try {
              await api("PATCH", "/alert-rules/" + encodeURIComponent(rule.id), {
                name: a.name, channel_id: a.channel_id || "",
                actions: actions.length ? actions : undefined,
                threshold: parseInt(a.threshold, 10) || 0,
                enabled: a.enabled !== "no",
                delay_sec: parseInt(a.delay_sec, 10) || 0,
                repeat_every_min: parseInt(a.repeat_every_min, 10) || 0,
                on_end: a.on_end === "yes",
                email_subject_tpl: a.email_subject_tpl || "",
                email_body_html: a.email_body_html || "",
                network_map_id: a.network_map_id || "",
                site_id: a.site_id || "",
                device_id: a.device_id || "",
                inherit_children: a.inherit_children !== "no",
                quiet_hours, clear_quiet_hours: a.clear_quiet === "yes",
                totp_code: a.totp_code || "",
              });
              tabNotify(body);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Edytuj") : null;
          return h("tr", {},
          h("td", {}, rule.name), h("td", { class: "mono" }, rule.event_type),
          h("td", {}, rule.tenant || "—"), h("td", { class: "mono muted" }, rule.channel_id ? rule.channel_id.slice(0, 8) + "…" : "—"),
          h("td", {}, String(rule.threshold || 0)),
          h("td", { class: "muted" }, qLabel),
          h("td", {}, h("div", { class: "row-actions" },
            editBtn,
            can("admin") ? h("button", { class: "btn sm", onclick: async () => {
              try { await api("DELETE", "/alert-rules/" + encodeURIComponent(rule.id), { totp_code: "" }); tabNotify(body); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null)));
        }), "Brak reguł — używane są subskrypcje kanałów.")));
  }

  async function tabReports(body) {
    const kinds = REPORT_KINDS.map(([k, label]) => [k, label]);
    const [sched, channels, clients] = await Promise.all([
      api("GET", "/reports/schedules").catch(() => ({ schedules: [] })),
      api("GET", "/notifications/channels").catch(() => ({ channels: [] })),
      api("GET", "/clients").catch(() => ({ clients: [] })),
    ]);
    const cards = kinds.map(([kind, label]) => h("div", { class: "card" },
      h("h2", {}, label),
      h("div", { class: "row-actions" },
        h("button", { class: "btn primary", onclick: () => openReportPreview(kind, label) }, "Podgląd"),
        h("button", { class: "btn", onclick: () => downloadReport(kind, "csv") }, "CSV"),
        h("button", { class: "btn", onclick: () => downloadReport(kind, "pdf") }, "PDF"))));
    const addSched = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
      const tenantOpts = (clients.clients || []).map((c) => [c.id, c.name]);
      if (!tenantOpts.length) { info("Brak klientów", h("p", {}, "Dodaj klienta.")); return; }
      const kindOpts = kinds;
      const chOpts = [["", "Bez wysyłki e-mail"], ...(channels.channels || []).map((c) => [c.id, c.name])];
      const a = await ask("Harmonogram raportu", [
        { name: "tenant_id", label: "Klient", options: tenantOpts },
        { name: "kind", label: "Szablon", options: kindOpts },
        { name: "format", label: "Format", options: [["csv", "CSV"], ["pdf", "PDF"]], value: "csv" },
        { name: "cron_expr", label: "Cron (min hour * * dow)", placeholder: "0 7 * * 1", value: "0 7 * * 1" },
        { name: "channel_id", label: "Kanał e-mail", options: chOpts },
      ], "Zapisz");
      if (!a) return;
      try {
        await api("POST", "/reports/schedules", {
          tenant_id: a.tenant_id, kind: a.kind, format: a.format || "csv",
          cron_expr: a.cron_expr || "0 7 * * 1", channel_id: a.channel_id || "",
        });
        tabReports(body);
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Dodaj harmonogram") : null;
    body.replaceChildren(
      h("p", { class: "note" }, "Raporty ad-hoc + cykliczne (cron, np. KB w poniedziałek 7:00). Pełna lista też w #/raporty."),
      h("div", { class: "cols" }, ...cards),
      h("section", { class: "card" }, h("h2", {}, "Harmonogramy cykliczne", addSched),
        table(["Klient", "Szablon", "Format", "Cron", "Kanał", "Ostatnio", ""], (sched.schedules || []).map((s) => h("tr", {},
          h("td", {}, s.tenant || "—"), h("td", { class: "mono" }, s.kind), h("td", {}, s.format),
          h("td", { class: "mono" }, s.cron_expr), h("td", { class: "mono muted" }, s.channel_id ? s.channel_id.slice(0, 8) + "…" : "—"),
          h("td", {}, s.last_run_at ? fmtDate(s.last_run_at) : "—"),
          h("td", {}, can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
            if (!confirm("Usunąć harmonogram " + s.kind + "?")) return;
            try {
              await api("DELETE", "/reports/schedules/" + encodeURIComponent(s.id));
              tabReports(body);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Usuń") : null))), "Brak harmonogramów.")));
  }

  async function downloadReport(kind, format, opts) {
    try {
      const headers = { "Content-Type": "application/json", "X-CSRF-Token": state.csrf };
      if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
        headers["X-ArNet-Tenant"] = state.contextTenant;
      }
      const scope = reportScopeParams(opts || {});
      const res = await fetch("/api/v1/reports", {
        method: "POST", credentials: "same-origin",
        headers,
        body: JSON.stringify({
          kind, format: format || "csv",
          tenant_id: state.contextTenant || undefined,
          from: scope.from, to: scope.to, account: scope.account,
          branch_id: scope.branch_id || undefined,
          network_map_id: scope.network_map_id || undefined,
        }),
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
  function downloadClientCSV(filename, headers, rows) {
    const esc = (v) => {
      const s = v == null ? "" : String(v);
      return /[",\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = [headers.map(esc).join(";")].concat(rows.map((r) => r.map(esc).join(";")));
    const blob = new Blob(["\ufeff" + lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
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
    const alItems = r.items || [];
    const rows = alItems.map((it) => h("tr", {}, h("td", {}, h("span", { class: "badge info" }, it.scope)), h("td", { class: "mono" }, it.cidr), h("td", {}, it.description),
      h("td", { class: "muted" }, it.created_by), h("td", { class: "muted" }, fmtDate(it.created_at)),
      h("td", {}, h("button", { class: "btn sm danger", onclick: async () => {
        const a = await ask("Usuń wpis allowlist", [{ text: `Usunięcie ${it.cidr} (${it.scope}). Zmiana działa w ciągu ~${r.cache_ttl_sec} s.` }, totpField], "Usuń");
        if (!a) return;
        try { await api("DELETE", "/settings/ip-allowlist/" + encodeURIComponent(it.id), { totp_code: a.totp_code }); viewSettings(); }
        catch (e) { err.textContent = e.message; }
      } }, "Usuń"))));
    body.replaceChildren(
      h("section", { class: "card" }, h("h2", {}, "Lista dozwolonych adresów IP", h("span", { class: "badge ok" }, "Twój adres: " + (r.your_ip || "—"))),
        h("p", { class: "note" }, "Fail-closed: pusta lista lub błąd bazy = brak dostępu. Zakres „panel” chroni panel WWW, „agent” — API agentów (9443). Zmiany trafiają do audytu."),
        h("p", { class: "note hot" }, "Warstwa zewnętrzna (Caddy / DOCKER-USER / nftables) ma własną listę z instalatora (.env → ARNET_ALLOWLIST_CIDRS). Nowy adres musi być dozwolony w obu warstwach."),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Zakres", "CIDR", "Opis", "Dodał", "Data", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows))),
        alItems.length ? null : h("div", { class: "empty" }, "Lista pusta — panel jest zablokowany dla wszystkich adresów.")),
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
        const mailNote = res.email_sent
          ? "Login i hasło jednorazowe zostały wysłane e-mailem na adres klienta."
          : ("E-mail z danymi nie został wysłany" + (res.email_error ? ": " + res.email_error : ". Skonfiguruj SMTP serwera w Ustawieniach.") + " Poniżej kopia hasła — przekaż ją bezpiecznym kanałem.");
        info("Konto klienta utworzone",
          h("p", {}, mailNote),
          h("p", {}, "Po zalogowaniu klient ustawi własne hasło i (gdy wymagane) TOTP. Widzi tylko dane swojego klienta."),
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
        const mailNote = res.email_sent
          ? "Login i hasło jednorazowe zostały wysłane e-mailem na adres użytkownika."
          : (res.email_error
            ? ("E-mail z danymi nie został wysłany: " + res.email_error)
            : "Przekaż hasło użytkownikowi bezpiecznym kanałem (SMTP serwera nie wysłał wiadomości).");
        info("Konto utworzone",
          h("p", {}, mailNote),
          h("p", {}, "Przy pierwszym logowaniu użytkownik skonfiguruje TOTP (gdy wymagane) i ustawi własne hasło."),
          h("div", { class: "secret mono" }, res.one_time_password));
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
    const resetPassword = (u) => async () => {
      const a = await ask("Reset hasła", [
        { text: u.email + " · " + (u.role || "") },
        { text: "Wygeneruje nowe hasło jednorazowe, wyloguje aktywne sesje i (gdy SMTP jest włączone) wyśle login + hasło e-mailem." },
        totpField,
      ], "Resetuj hasło");
      if (!a) return;
      try {
        const res = await api("PATCH", "/users/" + encodeURIComponent(u.id), { reset_password: true, totp_code: a.totp_code });
        const mailNote = res.email_sent
          ? "Nowe hasło zostało wysłane e-mailem na adres użytkownika."
          : ("E-mail nie został wysłany" + (res.email_error ? ": " + res.email_error : ".") + " Poniżej kopia hasła — przekaż bezpiecznym kanałem.");
        info("Hasło zresetowane",
          h("p", {}, mailNote),
          h("p", {}, "Przy następnym logowaniu użytkownik musi ustawić własne hasło."),
          h("div", { class: "secret mono" }, res.one_time_password || "—"));
        tabUsers(body);
      } catch (e) { err.textContent = e.message; }
    };
    const items = r.items || [];
    const setWinAccts = (u) => async () => {
      const cur = Array.isArray(u.windows_accounts) ? u.windows_accounts.join(", ") : "";
      const a = await ask("Konta Windows (Activity self-scope)", [
        { text: u.email + " · " + (u.role || "") },
        { name: "accounts", label: "SAM / DOMAIN\\user (przecinki)", value: cur, placeholder: "jkowalski, FIRMA\\jkowalski" },
        totpField,
      ], "Zapisz");
      if (!a) return;
      const list = (a.accounts || "").split(",").map((x) => x.trim()).filter(Boolean);
      try {
        await api("PATCH", "/users/" + encodeURIComponent(u.id), { windows_accounts: list, totp_code: a.totp_code });
        tabUsers(body);
      } catch (e) { err.textContent = e.message; }
    };
    const rows = items.map((u) => h("tr", {}, h("td", {}, u.email), h("td", {}, u.display_name),
      h("td", {}, h("span", { class: "badge info" }, u.role)),
      h("td", {}, u.tenant_name || (u.role === "client" ? "—" : "MSP")),
      h("td", {}, u.branch_name || "—"),
      h("td", { class: "mono muted" }, Array.isArray(u.windows_accounts) && u.windows_accounts.length ? u.windows_accounts.join(", ") : "—"),
      h("td", {}, u.totp_enabled ? h("span", { class: "badge ok" }, "TOTP") : h("span", { class: "badge warn" }, "brak")),
      h("td", {}, u.disabled ? h("span", { class: "badge hot" }, "wyłączony") : "aktywny"), h("td", { class: "muted" }, fmtDate(u.last_login_at)),
      h("td", {}, h("span", { class: "row-actions" },
        h("button", { class: "btn sm", onclick: setWinAccts(u) }, "Windows"),
        u.id === state.me.id ? h("span", { class: "muted" }, "to Ty") : h("span", {},
          h("button", { class: "btn sm", onclick: resetPassword(u) }, "Reset hasła"), " ",
          h("button", { class: "btn sm", onclick: act(u, { disabled: !u.disabled }, u.disabled ? "Włącz konto" : "Wyłącz konto") }, u.disabled ? "Włącz" : "Wyłącz"), " ",
          h("button", { class: "btn sm danger", onclick: act(u, { reset_mfa: true }, "Reset TOTP") }, "Reset TOTP"))))));
    const byRole = (role) => items.filter((u) => u.role === role).length;
    body.replaceChildren(
      h("div", { class: "kpis" },
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Razem"), h("div", { class: "value" }, String(items.length))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Admin"), h("div", { class: "value" }, String(byRole("admin")))),
        h("div", { class: "card kpi" }, h("div", { class: "label" }, "Operator / RO"), h("div", { class: "value" }, String(byRole("operator") + byRole("readonly")))),
        h("div", { class: "card kpi ok" }, h("div", { class: "label" }, "Klienci"), h("div", { class: "value" }, String(byRole("client"))))),
      h("section", { class: "card" }, h("h2", {}, "Użytkownicy i role", h("a", { class: "btn sm", href: "#/klienci" }, "Klienci i oddziały")),
        h("p", { class: "note" }, "Dla roli client: „Windows” mapuje konta SAM — Activity (czas/app/WWW/wydruki) filtruje do tych kont."),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["E-mail", "Nazwa", "Rola", "Klient", "Oddział", "Windows", "MFA", "Status", "Ostatnie logowanie", ""].map((x) => h("th", {}, x)))), h("tbody", {}, rows)))),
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
    const rows = (r.items || []).map((e) => h("tr", {}, h("td", { class: "mono" }, String(e.seq)), h("td", {}, fmtDate(e.ts)), h("td", { class: "mono" }, e.action),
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
        h("tr", {}, h("td", { class: "muted" }, "Rola"), h("td", {}, roleLabel() + (me.role === "client" ? " (modyfikacje w swoim tenancie)" : ""))),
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
      row("Sesja: bezczynność / maks.", `${s.session_idle_min} min / ${s.session_max_h} h`),
        row("Blokada konta", "wyłączona dla kont panelu (known users); rate limit tylko dla nieznanych e-maili")))),
      h("section", { class: "card" }, h("h2", {}, "Moduły Ar-Net Control Panel"), h("ul", {},
        ["Network — mapa, discovery, checki, SNMP OID, alerty",
          "Inventory — HW/SW, SMART, WU, licencje, MSI, remote HTML5, Zasoby IT",
          "Users/SmartTime — czas pracy, app/WWW, druk, screenshoty, e-mail, blokady, digest",
          "DataGuard — USB, file-audit, BitLocker/Firewall",
          "HelpDesk — tickety, SLA, KB, chat, komunikaty (broadcasts)",
          "Nakivo — podgląd ostatnich kopii (API read-only; restore później)",
          "Alarmowanie — SMTP/webhook, reguły (w tym patch_critical), raporty CSV/PDF",
          "Network deep — NetFlow v5/IPFIX/sFlow, MIB SMIv2, Syslog/traps, SNMP v3",
          "Access — Cloud Relay dial-out, RSoP/LGPO local, agent-android MDM"].map((x) => h("li", {}, x)))));
  }

  function viewInventoryLanding() {
    shell(h("div", { class: "stack" },
      moduleBanner("Inventory",
        "Inventory: komputery, licencje, dystrybucja pakietów, rejestr zasobów i aktualizacje.",
        ["Computers", "Licencje", "MSI", "Assets", "WU"],
        [h("a", { class: "btn sm primary", href: "#/computers" }, "Computers")]),
      nextSteps("Co dalej",
        "Zacznij od Computers (stan hostów), potem licencje/seats, dystrybucja MSI i Assets CMDB."),
      moduleLanding("Inventory — centrum modułu",
        "Wybierz obszar pracy. MSP: użyj przełącznika Atlas dla danych per klient (Assets, Dystrybucja MSI, wzorce SW).",
        [
          featureTile("#/computers", "Computers", "HW/SW, historia, SMART, remote desktop, skrypty na hoście"),
          featureTile("#/licencje", "Licencje", "Seats vs instalacje, wzorce regex, compliance"),
          featureTile("#/inventory/dystrybucja", "Dystrybucja MSI", "Paczki operatorskie, katalog kiosk, bulk deploy"),
          featureTile("#/assets", "Zasoby (Assets)", "Ewidencja sprzętu, CSV, wzorce oprogramowania"),
          featureTile("#/assets/graf", "Graf relacji CMDB", "Zależności asset↔asset / user / license"),
          featureTile("#/aktualizacje", "Aktualizacje", "Windows Update bulk, plany, OTA agentów"),
          featureTile("#/inventory/offline", "Skaner offline", "Import inwentaryzacji bez sieci"),
        ])));
  }

  function viewHelpdeskLanding() {
    const tiles = [
      featureTile("#/helpdesk/tickety", "Tickety", "Lista · SLA · host · załączniki"),
      featureTile("#/helpdesk/kpi", "KPI HD", "SLA breach, starzenie ticketów"),
      featureTile("#/helpdesk/pola", "Pola własne", "Schemat pól na ticketach"),
      featureTile("#/helpdesk/zastepstwa", "Zastępstwa", "Urlopy · auto-assign"),
      featureTile("#/helpdesk/komunikaty", "Komunikaty", "Broadcast do agentów z ACK"),
      featureTile("#/helpdesk/raporty", "Raporty HD", "Statusy i priorytety"),
      featureTile("#/helpdesk/sla", "Polityki SLA", "Czasy odpowiedzi"),
      featureTile("#/helpdesk/kb", "Baza wiedzy", "Artykuły · tagi"),
      featureTile("#/helpdesk/chat", "Chat", "Wątki z użytkownikami"),
      featureTile("#/sygnalista", "Sygnalista", "Anonimowe zgłoszenia"),
      featureTile("#/helpdesk/nowy", "Nowe zgłoszenie", "Formularz zgłoszenia"),
    ];
    shell(h("div", { class: "stack" },
      moduleBanner("HelpDesk",
        "Centrum zgłoszeń — tickety, KPI, komunikaty i raporty. Dane izolowane per klient SaaS.",
        ["Tickety", "SLA", "KB", "Broadcast"],
        [h("a", { class: "btn sm primary", href: "#/helpdesk/tickety" }, "Otwórz tickety"),
         hdSeedDefaultsBtn()]),
      hdModuleTabs(""),
      nextSteps("Co dalej",
        "Wstaw wzorce domyślne (kategorie/SLA/pola), potem przejrzyj tickety albo KB."),
      moduleLanding("HelpDesk — przejścia",
        "Wybierz narzędzie. Operator MSP: najpierw wybierz klienta w Atlas dla komunikatów i KPI.",
        tiles)));
  }

  function viewSkryptyHub() {
    return loadInto(async () => {
      if (requireContextTenant("Skrypty", "Biblioteka i uruchomienia są per klient SaaS — wybierz kontekst Atlas.")) return;
      let lib = { scripts: [] };
      try { lib = await api("GET", "/scripts"); } catch (_) { /* ignore */ }
      const scripts = lib.scripts || [];
      let agentsRes = { agents: [] };
      try { agentsRes = await api("GET", "/agents?limit=500"); } catch (_) { /* ignore */ }
      const alive = agentsForContextTenant(agentsRes.agents || []);
      const agentOpts = alive.map((a) => [a.id, (a.hostname || a.id) + (a.client ? " · " + a.client : "")]);
      const outBox = h("pre", { class: "mono script-out", style: "max-height:280px;overflow:auto;white-space:pre-wrap" },
        "Centralna biblioteka — wybierz skrypt, host i uruchom.");
      const scriptSel = h("select", { style: "min-width:240px" },
        h("option", { value: "" }, "— biblioteka —"),
        ...scripts.map((s) => h("option", { value: s.slug }, (s.builtin ? "★ " : "") + s.name + " (" + s.engine + ")")));
      const eng = h("select", {}, h("option", { value: "cmd" }, "cmd"), h("option", { value: "powershell" }, "PowerShell"));
      const agentSel = h("select", { style: "min-width:220px" },
        h("option", { value: "" }, agentOpts.length ? "— host docelowy —" : "— brak agentów w kontekście —"),
        ...agentOpts.map(([id, label]) => h("option", { value: id }, label)));
      const multiHosts = h("select", { multiple: true, size: Math.min(8, Math.max(3, agentOpts.length || 3)),
        style: "min-width:280px;min-height:96px" },
        ...agentOpts.map(([id, label]) => h("option", { value: id }, label)));
      const bodyArea = h("textarea", { rows: "7", class: "mono", style: "width:100%;font-size:12px",
        placeholder: "systeminfo lub Get-Service" });
      scriptSel.onchange = () => {
        const s = scripts.find((x) => x.slug === scriptSel.value);
        if (!s) return;
        eng.value = s.engine || "cmd";
        bodyArea.value = s.body || "";
        outBox.textContent = (s.description || s.name) + "\n\n" + (s.body || "");
      };
      let runHistory = { runs: [] };
      try { runHistory = await api("GET", "/scripts/runs"); } catch (_) { /* ignore */ }
      const selectedMulti = () => Array.from(multiHosts.selectedOptions || []).map((o) => o.value).filter(Boolean);
      const runBtn = can("operator") && agentOpts.length ? h("button", { class: "btn primary", type: "button", onclick: async () => {
        const ids = selectedMulti();
        if (!ids.length && agentSel.value) ids.push(agentSel.value);
        if (!ids.length) { info("Host", h("p", { class: "err" }, "Wybierz jednego lub wielu agentów (Ctrl/Cmd + lista).")); return; }
        const a = await ask("Uruchom skrypt", [
          { text: "Podpisana komenda run_script (agent ≥ 0.11.0). Multi-host: do 50 hostów, wspólny batch_id." },
          { text: "Hosty: " + ids.length },
          totpField,
        ], "Uruchom");
        if (!a) return;
        try {
          outBox.textContent = "Kolejkowanie na " + ids.length + " host(ów)…";
          const r = await api("POST", "/scripts/run", {
            agent_ids: ids, agent_id: ids[0], slug: scriptSel.value || "", engine: eng.value, body: bodyArea.value,
            totp_code: a.totp_code || "",
          });
          const lines = ["batch_id=" + (r.batch_id || "—"), "count=" + (r.count || ids.length)];
          (r.runs || []).forEach((x) => lines.push((x.agent_id || "").slice(0, 8) + " → " + (x.command_id || "?")));
          if (r.command_id && !(r.runs || []).length) lines.push("command_id=" + r.command_id);
          outBox.textContent = lines.join("\n");
        } catch (e) { outBox.textContent = e.message; }
      } }, "Uruchom (1 lub multi)") : null;
      const addLib = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Dodaj skrypt do biblioteki klienta", [
          { name: "slug", label: "Slug", placeholder: "moj-skrypt" },
          { name: "name", label: "Nazwa", placeholder: "Mój skrypt" },
          { name: "engine", label: "Silnik", options: [["cmd", "cmd"], ["powershell", "PowerShell"]], value: eng.value },
          { name: "description", label: "Opis", placeholder: "Opcjonalnie" },
          totpField,
        ], "Zapisz");
        if (!a) return;
        try {
          await api("POST", "/scripts", {
            slug: a.slug, name: a.name, engine: a.engine || eng.value, description: a.description || "",
            body: bodyArea.value, totp_code: a.totp_code || "",
            tenant_id: effectiveTenantId(),
          });
          info("Zapisano", h("p", {}, "Skrypt dodany do biblioteki tenanta."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz w bibliotece") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Platforma · Skrypty", "Biblioteka centralna per klient + picker hostów z aktywnego kontekstu Atlas.",
          ["Biblioteka", "run_script", "MSP"],
          [h("a", { class: "btn sm", href: "#/computers" }, "Computers"),
           h("a", { class: "btn sm", href: "#/powiadomienia" }, "Automatyzacja alertów")]),
        pageHead("Biblioteka skryptów", alive.length + " hostów w kontekście · " + scripts.length + " skryptów"),
        h("section", { class: "card" },
          h("div", { class: "row-actions", style: "flex-wrap:wrap;gap:8px" }, scriptSel, eng, agentSel, runBtn, addLib),
          h("label", {}, "Multi-host (Ctrl/Cmd + klik)"), multiHosts,
          h("label", {}, "Treść"), bodyArea,
          h("h3", {}, "Podgląd / wynik"), outBox,
          h("p", { class: "note" }, "Skrypty per host: Computers → szczegóły → zakładka Skrypty. Historia poniżej / HelpDesk.")),
        h("section", { class: "card" },
          h("h2", {}, "Historia run_script"),
          table(["Czas", "Host", "Slug", "Status", "Wynik"],
            (runHistory.runs || []).slice(0, 40).map((r) => h("tr", {},
              h("td", {}, fmtDate(r.created_at)),
              h("td", {}, r.hostname || r.agent_id),
              h("td", { class: "mono" }, r.slug || "—"),
              h("td", {}, r.status),
              h("td", { class: "muted small" }, (r.log_tail || "").slice(0, 120) || "—"))),
            "Brak uruchomień."))));
    });
  }

  // ---------- HelpDesk views ----------

  function hdModuleTabs(active) {
    const tabs = [["tickety", "Tickety"], ["nowy", "Nowe"], ["sla", "SLA"], ["pola", "Pola"], ["zastepstwa", "Zastępstwa"],
      ["kb", "KB"], ["chat", "Chat"], ["komunikaty", "Komunikaty"], ["poczta", "Poczta"],
      ["raporty", "Raporty"], ["kpi", "KPI"], ["kategorie", "Kategorie"]];
    return subTabs("helpdesk", tabs, active);
  }

  function hdSeedDefaultsBtn() {
    if (!can("operator")) return null;
    return h("button", { class: "btn sm", type: "button", onclick: async () => {
      const a = await ask("Wzorce domyślne HelpDesk", [
        { text: "Wstawi katalog: kategorie · SLA · pola własne (telefon, wpływ, pilność…)." },
        { name: "force", label: "Tryb", options: [
          ["", "Tylko gdy klient nie ma żadnych"],
          ["force", "Uzupełnij brakujące nazwy (force)"],
        ], value: "force" },
        totpField,
      ], "Wstaw");
      if (!a) return;
      try {
        const r = await api("POST", "/helpdesk/seed-defaults", {
          force: a.force === "force",
          totp_code: a.totp_code || "",
          tenant_id: effectiveTenantId() || "",
        });
        info("Wzorce domyślne", h("p", {},
          "Kategorie +" + (r.categories_inserted || 0) +
          " · SLA +" + (r.sla_inserted || 0) +
          " · Pola +" + (r.fields_inserted || 0) +
          " · KB +" + (r.kb_inserted || 0) + ". Portal: ",
          h("a", { href: "/baza-wiedzy", target: "_blank" }, "/baza-wiedzy")));
        render();
      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
    } }, "Wzorce domyślne");
  }

  function hdShell(active, title, sub, ...body) {
    const needCtx = needsContextTenant();
    const gate = needCtx
      ? h("section", { class: "card tenant-gate" },
          h("h2", {}, "Wybierz klienta — HelpDesk"),
          h("p", { class: "muted" }, "HelpDesk jest rozdzielony per klient SaaS — wybierz kontekst Atlas w pasku u góry lub poniżej."),
          h("p", { class: "note" }, "Do czasu wyboru klienta lista zgłoszeń i komunikatów nie jest pokazywana."))
      : null;
    if (needCtx) ensureClientsCache();
    shell(h("div", { class: "stack" },
      moduleBanner("HelpDesk",
        "HelpDesk: tickety, SLA, KB, chat, komunikaty — dane izolowane per klient.",
        ["Tickety", "SLA", "KB", "Chat"],
        [h("a", { class: "btn sm", href: "#/users" }, "Users / SmartTime"),
         h("a", { class: "btn sm", href: "#/computers" }, "Computers")]),
      hdModuleTabs(active),
      pageHead(title, sub),
      gate || null,
      ...(needCtx ? [] : body)));
  }

  // Status badge for ticket status values.
  function hdStatusBadge(status) {
    const cls = { open: "ok", pending: "warn", on_hold: "", resolved: "ok", closed: "" }[status] || "";
    const lbl = { open: "Otwarte", pending: "Oczekujące", on_hold: "Wstrzymane", resolved: "Rozwiązane", closed: "Zamknięte" }[status] || status;
    return h("span", { class: "badge " + cls }, lbl);
  }

  // Priority badge for ticket priority values.
  function hdPriorityBadge(priority) {
    const cls = { low: "", normal: "", high: "warn", critical: "critical" }[priority] || "";
    const lbl = { low: "Niski", normal: "Normalny", high: "Wysoki", critical: "Krytyczny" }[priority] || priority;
    return h("span", { class: "badge " + cls }, lbl);
  }

  function hdDueBadge(label, dueAt) {
    if (!dueAt) return h("span", { class: "muted" }, label + ": —");
    const due = new Date(dueAt).getTime();
    const late = Number.isFinite(due) && due < Date.now();
    return h("span", { class: "badge " + (late ? "critical" : "warn") },
      label + ": " + fmtDate(dueAt) + (late ? " · po terminie" : ""));
  }

  function hdFieldInput(f) {
    const id = "tf-" + f.field_id;
    const val = f.value || "";
    const ft = (f.field_type || "text").toLowerCase();
    if (ft === "bool") {
      return h("select", { id },
        h("option", { value: "", selected: !val ? true : null }, "—"),
        h("option", { value: "true", selected: val === "true" || val === "1" ? true : null }, "Tak"),
        h("option", { value: "false", selected: val === "false" || val === "0" ? true : null }, "Nie"));
    }
    if (ft === "select") {
      const opts = Array.isArray(f.options) ? f.options : [];
      return h("select", { id },
        h("option", { value: "" }, "—"),
        ...opts.map((o) => h("option", { value: String(o), selected: String(o) === String(val) ? true : null }, String(o))));
    }
    if (ft === "date") return h("input", { id, type: "date", value: val });
    if (ft === "number") return h("input", { id, type: "number", value: val });
    return h("input", { id, value: val, placeholder: ft });
  }

  // Ticket list view — shows all tickets with filtering by status and priority.
  function viewHDTicketDetail(ticketId) {
    return loadInto(async () => {
      const t = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId));
      const catRes = can("operator") ? await api("GET", "/helpdesk/categories").catch(() => ({ categories: [] })) : { categories: [] };
      const catOpts = [["", "— brak —"], ...(catRes.categories || []).map((c) => [c.id, c.name])];
      let agentsRes = { agents: [] };
      if (can("operator")) {
        try { agentsRes = await api("GET", "/agents?limit=500"); } catch (_) { /* ignore */ }
      }
      const agentOpts = [["", "— bez hosta —"], ...agentsForContextTenant(agentsRes.agents || []).map((a) => [
        a.id, (a.hostname || a.id) + (a.client ? " · " + a.client : ""),
      ])];
      let atts = { attachments: [] };
      try { atts = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/attachments"); } catch (_) { /* ignore */ }
      const commentBox = h("textarea", { rows: "3", style: "width:100%", placeholder: "Dodaj komentarz… (Ctrl+V wkleja zrzut ekranu jako załącznik)" });
      const timeBox = can("operator") ? h("input", { type: "number", min: "0", max: "1440", step: "5", placeholder: "min", style: "width:6rem", title: "Czas pracy (minuty)" }) : null;
      const canComment = can("operator") || state.me.role === "client";
      const addComment = canComment ? h("button", { class: "btn sm primary", onclick: async () => {
        const body = (commentBox.value || "").trim();
        const mins = timeBox ? Number(timeBox.value || 0) : 0;
        if (!body && !(mins > 0)) return;
        try {
          const payload = { comment: body || "" };
          if (mins > 0) payload.time_spent_min = mins;
          await api("PATCH", "/helpdesk/tickets/" + encodeURIComponent(ticketId), payload);
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj komentarz") : null;
      const fileInput = h("input", { type: "file", accept: "image/*,*/*", style: "display:none", onchange: async () => {
        const f = fileInput.files && fileInput.files[0];
        if (!f) return;
        try {
          await apiUpload("/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/attachments", f);
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } });
      const uploadBtn = can("operator") ? h("button", { class: "btn sm", onclick: () => fileInput.click() }, "Dodaj załącznik") : null;
      if (can("operator") || state.me.role === "client") {
        commentBox.addEventListener("paste", async (ev) => {
          const items = ev.clipboardData && ev.clipboardData.items;
          if (!items) return;
          for (const it of items) {
            if (!it.type || !it.type.startsWith("image/")) continue;
            ev.preventDefault();
            const blob = it.getAsFile();
            if (!blob) continue;
            const fname = "paste-" + new Date().toISOString().replace(/[:.]/g, "-") + ".png";
            const file = new File([blob], fname, { type: blob.type || "image/png" });
            try {
              await apiUpload("/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/attachments", file);
              info("Załącznik", h("p", {}, "Wklejono zrzut: " + fname));
              viewHDTicketDetail(ticketId);
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            break;
          }
        });
      }
      const statusBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const a = await ask("Zmień status", [
          { name: "status", label: "Status", options: [["open", "open"], ["pending", "pending"], ["on_hold", "on_hold"], ["resolved", "resolved"], ["closed", "closed"]], value: t.status },
          { name: "priority", label: "Priorytet", options: [["low", "low"], ["normal", "normal"], ["high", "high"], ["critical", "critical"]], value: t.priority },
        ], "Zapisz");
        if (!a) return;
        try {
          await api("PATCH", "/helpdesk/tickets/" + encodeURIComponent(ticketId), { status: a.status, priority: a.priority });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Status / priorytet") : null;
      const escalateBtn = (can("operator") && t.status !== "resolved" && t.status !== "closed")
        ? h("button", { class: "btn sm", type: "button", onclick: async () => {
          if (!confirm("Eskalować ticket (podnieś priorytet o 1 poziom)?")) return;
          try {
            const r = await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/escalate", {});
            info("Eskalacja", h("p", {}, "Priorytet → " + (r.priority || "?") + " · poziom " + (r.escalation_level || 0)));
            viewHDTicketDetail(ticketId);
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Eskaluj") : null;
      const canCSAT = (t.status === "resolved" || t.status === "closed") && t.csat_score == null
        && (can("operator") || state.me.role === "client");
      const csatBtn = canCSAT ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Ocena satysfakcji (CSAT)", [
          { name: "score", label: "Ocena 1–5", options: [["5", "5 — bardzo dobrze"], ["4", "4"], ["3", "3"], ["2", "2"], ["1", "1 — źle"]], value: "5" },
          { name: "comment", label: "Komentarz (opcjonalnie)", rows: 3, placeholder: "Co poszło dobrze / co poprawić…" },
        ], "Wyślij ocenę");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/csat", {
            score: Number(a.score) || 5, comment: a.comment || "",
          });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Oceń CSAT") : null;
      const assignCatBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        let staffOpts = [["", "— nieprzypisany —"]];
        const curCat = t.category_id || "";
        if (curCat) {
          const staff = await api("GET", "/helpdesk/categories/" + encodeURIComponent(curCat) + "/staff").catch(() => ({ staff: [] }));
          staffOpts = [["", "— nieprzypisany —"], ...(staff.staff || []).map((s) => [s.user_id, s.email || s.user_id])];
        }
        const a = await ask("Kategoria i przypisanie", [
          { name: "category_id", label: "Kategoria", options: catOpts, value: t.category_id || "" },
          { name: "assignee_user_id", label: "Przypisany (personel kategorii)", options: staffOpts, value: t.assignee_user_id || "" },
          { text: "Aktywne zastępstwo automatycznie przekieruje przypisanie." },
        ], "Zapisz");
        if (!a) return;
        try {
          await api("PATCH", "/helpdesk/tickets/" + encodeURIComponent(ticketId), {
            category_id: a.category_id || "",
            assignee_user_id: a.assignee_user_id || "",
          });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Kategoria / przypisanie") : null;
      const hostBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const a = await ask("Host powiązany z ticketem", [
          { name: "agent_id", label: "Host (agent)", options: agentOpts, value: t.agent_id || "" },
        ], "Zapisz");
        if (!a) return;
        try {
          await api("PATCH", "/helpdesk/tickets/" + encodeURIComponent(ticketId), { agent_id: a.agent_id || "" });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Host") : null;
      const linkedAssets = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/assets").catch(() => ({ assets: [] }));
      let fieldVals = { values: [] }, approvals = { approvals: [] }, watchers = { watchers: [] };
      try { fieldVals = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/fields"); } catch (_) { /* ignore */ }
      try { approvals = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/approvals"); } catch (_) { /* ignore */ }
      try { watchers = await api("GET", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/watchers"); } catch (_) { /* ignore */ }
      const linkAssetBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const all = await api("GET", "/assets").catch(() => ({ assets: [] }));
        const opts = (all.assets || []).map((a) => [a.id, (a.tag ? a.tag + " · " : "") + a.name]);
        if (!opts.length) { info("Brak zasobów", h("p", {}, "Najpierw dodaj zasób w Inventory → Zasoby.")); return; }
        const a = await ask("Powiąż zasób z ticketem", [
          { name: "asset_id", label: "Zasób", options: opts },
          { name: "note", label: "Notatka", placeholder: "opcjonalnie" },
        ], "Powiąż");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/assets", { asset_id: a.asset_id, note: a.note || "" });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Zasób") : null;
      const requestApprovalBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const users = await api("GET", "/users").catch(() => ({ users: [] }));
        const approverOpts = [["", "— dowolny admin —"], ...(users.users || [])
          .filter((u) => u.role === "admin" || u.role === "operator")
          .map((u) => [u.id, (u.email || u.id) + " · " + (u.role || "")])];
        const a = await ask("Poproś o zatwierdzenie", [
          { name: "note", label: "Notatka", placeholder: "Powód / kontekst" },
          { name: "approver_user_id", label: "Wskazany zatwierdzający", options: approverOpts },
        ], "Wyślij");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/approvals", {
            note: a.note || "", approver_user_id: a.approver_user_id || "",
          });
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zatwierdzenie") : null;
      const applyWorkflowBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const wf = await api("GET", "/helpdesk/approval-workflows").catch(() => ({ workflows: [] }));
        const opts = (wf.workflows || []).map((w) => [w.id, w.name + " (" + ((w.steps || []).length) + " kroków)"]);
        if (!opts.length) { info("Ścieżki", h("p", {}, "Brak szablonów — utwórz w #/helpdesk/sciezki-zatwierdzen.")); return; }
        const a = await ask("Zastosuj ścieżkę zatwierdzeń", [
          { name: "workflow_id", label: "Ścieżka", options: opts },
          { text: "Utworzy łańcuch pending kroków (step_order) na tym tickecie." },
          totpField,
        ], "Zastosuj");
        if (!a) return;
        try {
          const r = await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/approvals/apply-workflow", {
            workflow_id: a.workflow_id, totp_code: a.totp_code || "",
          });
          info("Ścieżka", h("p", {}, "Dodano kroków: " + (r.count || 0)));
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Ścieżka zatwierdzeń") : null;
      const watchBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        try {
          await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/watchers", {});
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Obserwuj") : null;
      const saveFieldsBtn = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const values = {};
        (fieldVals.values || []).forEach((f) => {
          const el = document.getElementById("tf-" + f.field_id);
          if (el) values[f.field_id] = el.value || "";
        });
        try {
          await api("PUT", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/fields", { values });
          info("Pola", h("p", {}, "Zapisano pola niestandardowe."));
          viewHDTicketDetail(ticketId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Zapisz pola") : null;
      const agentId = t.agent_id || "";
      const hostActions = (can("operator") && agentId) ? h("span", { class: "row-actions" },
        h("button", { class: "btn sm", type: "button", onclick: async () => {
          const a = await ask("IM tray — " + (t.agent_hostname || agentId), [
            { name: "body", label: "Treść", rows: 4, placeholder: "Wiadomość do użytkownika…" },
            totpField,
          ], "Wyślij");
          if (!a || !(a.body || "").trim()) return;
          try {
            const r = await api("POST", "/agents/" + encodeURIComponent(agentId) + "/im", {
              body: a.body, totp_code: a.totp_code || "",
            });
            info("IM", h("p", {}, "Wysłano · " + (r.message_id || r.command_id || "ok")));
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "IM tray"),
        h("button", { class: "btn sm primary", type: "button", onclick: () => openRemoteDesktop(agentId, t.agent_hostname || agentId, false) }, "Pulpit"),
        h("button", { class: "btn sm", type: "button", onclick: async () => {
          let lib = { scripts: [] };
          try { lib = await api("GET", "/scripts"); } catch (_) { /* ignore */ }
          const scripts = lib.scripts || [];
          const opts = scripts.map((s) => [s.slug, (s.builtin ? "★ " : "") + s.name + " (" + (s.engine || "") + ")"]);
          if (!opts.length) { info("Skrypty", h("p", {}, "Brak skryptów w bibliotece — dodaj w #/skrypty.")); return; }
          const a = await ask("Uruchom skrypt na hoście ticketa", [
            { text: "Host: " + (t.agent_hostname || agentId) + " · run zapisze się w historii ticketa." },
            { name: "slug", label: "Skrypt z biblioteki", options: opts },
            totpField,
          ], "Uruchom");
          if (!a || !a.slug) return;
          try {
            const r = await api("POST", "/scripts/run", {
              agent_id: agentId, slug: a.slug, ticket_id: ticketId, totp_code: a.totp_code || "",
            });
            info("Skrypt", h("p", {}, "command_id=" + (r.command_id || "") + (r.batch_id ? " · batch=" + r.batch_id : "")));
            viewHDTicketDetail(ticketId);
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Skrypt"),
        h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agentId) + "/skrypty" }, "Skrypty hosta"),
        h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agentId) + "/procesy" }, "Procesy"),
        h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agentId) + "/rejestr" }, "Rejestr"),
        h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(agentId) }, "Host"),
      ) : null;
      hdShell("tickety", "Ticket #" + (t.number || ""), t.subject || "",
        fileInput,
        h("div", { class: "row-actions" },
          h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "← Lista"), statusBtn, escalateBtn, csatBtn, assignCatBtn, hostBtn, uploadBtn, linkAssetBtn, requestApprovalBtn, applyWorkflowBtn, watchBtn),
        h("section", { class: "card" },
          h("p", {}, hdStatusBadge(t.status), " ", hdPriorityBadge(t.priority),
            t.escalation_level > 0 ? h("span", { class: "badge warn" }, "eskalacja L" + t.escalation_level) : null,
            " · ", t.tenant_name || "—", " · ", t.requester_email || "—"),
          h("p", { class: "muted" }, "Kategoria: ", t.category_name || "—", " · Przypisany: ", t.assignee_email || "—"),
          h("p", { class: "muted" }, "Host: ", t.agent_hostname
            ? h("a", { href: "#/computers/" + encodeURIComponent(t.agent_id) }, t.agent_hostname)
            : "—", " · SLA: ", t.sla_name || "—",
            " · Czas łącznie: ", String(t.time_spent_total_min || 0), " min",
            t.csat_score != null ? (" · CSAT: " + t.csat_score + "/5") : ""),
          h("p", { class: "row-actions" },
            hdDueBadge("Odpowiedź", t.respond_due_at),
            hdDueBadge("Rozwiązanie", t.resolve_due_at),
            h("span", { class: "muted" }, "Utworzono: " + fmtDate(t.created_at))),
          hostActions,
          h("pre", { class: "mono", style: "white-space:pre-wrap" }, t.body || "(brak treści)")),
        h("section", { class: "card" }, h("h2", {}, "Obserwujący", watchBtn),
          table(["Użytkownik", "Od", ""], (watchers.watchers || []).map((w) => h("tr", {},
            h("td", {}, w.email || w.user_id),
            h("td", { class: "muted" }, fmtDate(w.created_at)),
            h("td", {}, can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              try {
                await api("DELETE", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/watchers/" + encodeURIComponent(w.user_id));
                viewHDTicketDetail(ticketId);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null))),
            "Brak obserwujących — kliknij Obserwuj.")),
        h("section", { class: "card" }, h("h2", {}, "Powiązane zasoby", linkAssetBtn),
          table(["Tag", "Nazwa", "Kategoria", "Właściciel", ""], (linkedAssets.assets || []).map((a) => h("tr", {},
            h("td", { class: "mono" }, a.tag || "—"),
            h("td", {}, h("a", { href: "#/assets/" + encodeURIComponent(a.id) }, a.name)),
            h("td", { class: "muted" }, a.category || "—"),
            h("td", { class: "muted" }, a.owner || "—"),
            h("td", {}, can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              try {
                await api("DELETE", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/assets/" + encodeURIComponent(a.id));
                viewHDTicketDetail(ticketId);
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Odłącz") : null))), "Brak powiązanych zasobów.")),
        h("section", { class: "card" }, h("h2", {}, "Komentarze / historia"),
          table(["Czas", "Typ", "Autor", "Min", "Treść"], (t.events || t.comments || []).map((e) => h("tr", {},
            h("td", { class: "muted" }, fmtDate(e.created_at)),
            h("td", {}, e.kind || "comment"),
            h("td", { class: "muted" }, e.author_email || "—"),
            h("td", { class: "mono" }, e.time_spent_min ? String(e.time_spent_min) : "—"),
            h("td", {}, e.body || "—"))), "Brak wpisów."),
          canComment ? h("div", { class: "stack" },
            commentBox,
            h("div", { class: "row-actions" }, timeBox ? h("label", {}, "Czas (min) ", timeBox) : null, addComment)) : null),
        h("section", { class: "card" }, h("h2", {}, "Pola niestandardowe", saveFieldsBtn),
          (fieldVals.values || []).length
            ? h("div", { class: "stack" }, ...(fieldVals.values || []).map((f) => h("label", {},
                f.label + (f.required ? " *" : "") + " (" + (f.field_type || "text") + ")",
                hdFieldInput(f))))
            : h("p", { class: "muted" }, "Brak zdefiniowanych pól — dodaj w HelpDesk → Pola własne.")),
        h("section", { class: "card" }, h("h2", {}, "Zatwierdzenia (łańcuch kroków)"),
          table(["Krok", "Status", "Kto prosił", "Dla kogo", "Decyzja", "Notatka", ""], (approvals.approvals || []).map((a) => h("tr", {},
            h("td", { class: "mono" }, String(a.step_order || 1)),
            h("td", {}, a.status),
            h("td", { class: "muted" }, a.requested_by_email || "—"),
            h("td", { class: "muted" }, a.approver_email || "—"),
            h("td", { class: "muted" }, a.decided_by_email || "—"),
            h("td", {}, a.note || "—"),
            h("td", {}, (can("admin") && a.status === "pending") ? h("div", { class: "row-actions" },
              h("button", { class: "btn sm primary", onclick: async () => {
                try {
                  await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/approvals/" + encodeURIComponent(a.id) + "/decide",
                    { decision: "approved", note: "", totp_code: "" });
                  viewHDTicketDetail(ticketId);
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Approve"),
              h("button", { class: "btn sm danger", onclick: async () => {
                try {
                  await api("POST", "/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/approvals/" + encodeURIComponent(a.id) + "/decide",
                    { decision: "rejected", note: "", totp_code: "" });
                  viewHDTicketDetail(ticketId);
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Reject")) : null))),
            "Brak ścieżek zatwierdzeń — każde „Zatwierdzenie” dodaje kolejny krok.")),
        h("section", { class: "card" }, h("h2", {}, "Załączniki"),
          table(["Plik", "Typ", "Rozmiar", ""], (atts.attachments || []).map((a) => h("tr", {},
            h("td", {}, a.filename),
            h("td", { class: "muted" }, a.content_type || "—"),
            h("td", {}, a.size_bytes != null ? String(a.size_bytes) : "—"),
            h("td", {}, h("a", { class: "btn sm", href: "/api/v1/helpdesk/tickets/" + encodeURIComponent(ticketId) + "/attachments/" + encodeURIComponent(a.id), target: "_blank" }, "Pobierz")))),
            "Brak załączników.")));
    });
  }

  function viewHDTickets() {
    return loadInto(async () => {
      const fetchTickets = (status, priority) => {
        const qs = new URLSearchParams();
        if (status) qs.set("status", status);
        if (priority) qs.set("priority", priority);
        const q = qs.toString();
        return api("GET", "/helpdesk/tickets" + (q ? "?" + q : "")).catch(() => ({ tickets: [] }));
      };
      const statusFilter = h("select", {},
        [["", "Wszystkie statusy"], ["open", "Otwarte"], ["pending", "Oczekujące"],
         ["on_hold", "Wstrzymane"], ["resolved", "Rozwiązane"], ["closed", "Zamknięte"]]
          .map(([v, l]) => h("option", { value: v }, l)));
      const priorityFilter = h("select", {},
        [["", "Wszystkie priorytety"], ["low", "Niski"], ["normal", "Normalny"], ["high", "Wysoki"], ["critical", "Krytyczny"]]
          .map(([v, l]) => h("option", { value: v }, l)));
      const tableHost = h("div", { class: "scroll" });
      const countNote = h("p", { class: "muted" });

      const renderTable = (tickets) => {
        countNote.textContent = "Łącznie: " + tickets.length;
        tableHost.replaceChildren(table(
          ["#", "Temat", "Klient", "Status", "Priorytet", "Host", "Termin", "Przypisany", "SLA"],
          tickets.map((t) => h("tr", {},
            h("td", { class: "mono" }, String(t.number || "")),
            h("td", {}, h("a", { href: "#/helpdesk/tickety/" + encodeURIComponent(t.id) }, t.subject)),
            h("td", {}, t.tenant_name || "—"),
            h("td", {}, hdStatusBadge(t.status)),
            h("td", {}, hdPriorityBadge(t.priority)),
            h("td", { class: "muted" }, t.agent_hostname || "—"),
            h("td", {}, t.resolve_due_at ? hdDueBadge("R", t.resolve_due_at) : (t.respond_due_at ? hdDueBadge("O", t.respond_due_at) : h("span", { class: "muted" }, "—"))),
            h("td", { class: "muted" }, t.assignee_email || "—"),
            h("td", { class: "muted" }, t.sla_name || "—"))),
          "Brak zgłoszeń.", true));
      };

      const reloadTickets = async () => {
        statusFilter.disabled = true;
        priorityFilter.disabled = true;
        try {
          const data = await fetchTickets(statusFilter.value, priorityFilter.value);
          renderTable(data.tickets || []);
        } finally {
          statusFilter.disabled = false;
          priorityFilter.disabled = false;
        }
      };
      statusFilter.onchange = () => { reloadTickets(); };
      priorityFilter.onchange = () => { reloadTickets(); };

      const initial = await fetchTickets("", "");
      renderTable(initial.tickets || []);

      const canNewTicket = can("operator") || state.me.role === "client";
      const addBtn = canNewTicket ? h("button", { class: "btn primary", onclick: () => { location.hash = "#/helpdesk/nowy"; } }, "+ Nowe zgłoszenie") : null;

      hdShell("tickety", "Zgłoszenia (Tickety)", countNote.textContent.replace("Łącznie: ", ""),
        addBtn ? h("div", { class: "row-actions" }, addBtn) : null,
        h("section", { class: "card" },
          h("div", { class: "row-actions" }, h("label", {}, "Status:", statusFilter), h("label", {}, "Priorytet:", priorityFilter), countNote),
          tableHost));
    });
  }

  // New ticket form — inline create form.
  function viewHDNewTicket() {
    const canNewTicket = can("operator") || state.me.role === "client";
    if (!canNewTicket) {
      return loadInto(async () => { shell(h("div", { class: "stack" }, pageHead("Nowe zgłoszenie", ""), h("section", { class: "card" }, h("p", { class: "err" }, "Brak uprawnień do tworzenia zgłoszeń.")))); });
    }
    return loadInto(async () => {
      const isClient = state.me.role === "client";
      const clients = isClient ? { clients: [] } : await api("GET", "/clients").catch(() => ({ clients: [] }));
      const slas = await api("GET", "/helpdesk/sla").catch(() => ({ sla_policies: [] }));
      const catRes = await api("GET", "/helpdesk/categories").catch(() => ({ categories: [] }));
      const tenantOpts = [["", "— globalnie —"], ...(clients.clients || []).map((c) => [c.id, c.name])];
      const slaOpts = [["", "— bez SLA —"], ...(slas.sla_policies || []).map((s) => [s.id, s.name])];
      const catOpts = [["", "— bez kategorii —"], ...(catRes.categories || []).map((c) => [c.id, c.name])];
      let agentsRes = { agents: [] };
      try { agentsRes = await api("GET", "/agents?limit=500"); } catch (_) { /* ignore */ }
      const agentOpts = [["", "— bez hosta —"], ...agentsForContextTenant(agentsRes.agents || []).map((a) => [
        a.id, (a.hostname || a.id) + (a.client ? " · " + a.client : ""),
      ])];

      const form = {
        tenant: h("select", {}, tenantOpts.map(([v, l]) => h("option", { value: v }, l))),
        subject: h("input", { type: "text", maxlength: "255", placeholder: "Krótki opis problemu" }),
        priority: h("select", {}, [["normal", "Normalny"], ["low", "Niski"], ["high", "Wysoki"], ["critical", "Krytyczny"]].map(([v, l]) => h("option", { value: v }, l))),
        email: h("input", { type: "email", placeholder: "zglosil@firma.pl", value: isClient ? (state.me.email || "") : "" }),
        sla: h("select", {}, slaOpts.map(([v, l]) => h("option", { value: v }, l))),
        category: h("select", {}, catOpts.map(([v, l]) => h("option", { value: v }, l))),
        agent: h("select", {}, agentOpts.map(([v, l]) => h("option", { value: v }, l))),
        body: h("textarea", { rows: "6", style: "width:100%", placeholder: "Szczegółowy opis zgłoszenia…" }),
      };
      if (isClient) form.tenant.disabled = true;
      const err = h("p", { class: "err" });
      const btn = h("button", { class: "btn primary", onclick: async () => {
        err.textContent = "";
        btn.disabled = true;
        try {
          await api("POST", "/helpdesk/tickets", {
            tenant_id: form.tenant.value,
            subject: form.subject.value,
            priority: form.priority.value,
            requester_email: form.email.value,
            sla_policy_id: form.sla.value,
            category_id: form.category.value,
            agent_id: form.agent.value,
            body: form.body.value,
          });
          location.hash = "#/helpdesk/tickety";
        } catch (e) { err.textContent = e.message; btn.disabled = false; }
      } }, "Utwórz zgłoszenie");

      shell(h("div", { class: "stack" },
        pageHead("Nowe zgłoszenie HelpDesk", "Formularz tworzenia zgłoszenia (portal/operatorski)"),
        h("section", { class: "card" },
          isClient ? null : h("div", {}, h("label", {}, "Klient"), form.tenant),
          h("div", {}, h("label", {}, "Temat *"), form.subject),
          h("div", {}, h("label", {}, "Priorytet"), form.priority),
          h("div", {}, h("label", {}, "E-mail zgłaszającego"), form.email),
          h("div", {}, h("label", {}, "Kategoria"), form.category),
          h("div", {}, h("label", {}, "Host (agent)"), form.agent),
          h("div", {}, h("label", {}, "Polityka SLA"), form.sla),
          h("div", {}, h("label", {}, "Treść"), form.body),
          err, btn)));
    });
  }

  // SLA policies list with optional "create" button for admins.
  function viewHDSLA() {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/sla").catch(() => ({ sla_policies: [] }));
      const policies = data.sla_policies || [];
      const fmtMin = (m) => {
        const n = Number(m);
        if (!Number.isFinite(n)) return "08:00";
        return String(Math.floor(n / 60)).padStart(2, "0") + ":" + String(n % 60).padStart(2, "0");
      };
      const parseHM = (s) => {
        const m = String(s || "").trim().match(/^(\d{1,2}):(\d{2})$/);
        if (!m) return null;
        return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
      };
      const parseBH = (raw) => {
        let bh = { days: [1, 2, 3, 4, 5], start_min: 480, end_min: 1020 };
        try {
          const o = typeof raw === "string" ? JSON.parse(raw || "{}") : (raw || {});
          if (o && typeof o === "object") bh = Object.assign(bh, o);
        } catch (_) { /* ignore */ }
        return bh;
      };
      const bhLabel = (raw) => {
        const bh = parseBH(raw);
        const days = Array.isArray(bh.days) ? bh.days.join(",") : "1-5";
        return fmtMin(bh.start_min) + "–" + fmtMin(bh.end_min) + " · d:" + days;
      };
      const askSLA = async (title, p) => {
        const bh = parseBH(p && p.business_hours);
        return ask(title, [
          { name: "name", label: "Nazwa", value: (p && p.name) || "", placeholder: "Standard 8h/48h" },
          { name: "priority", label: "Priorytet (low/normal/high/critical)", value: (p && p.priority) || "normal" },
          { name: "respond_minutes", label: "Czas odpowiedzi (minuty robocze)", value: String((p && p.respond_minutes) || 60) },
          { name: "resolve_minutes", label: "Czas rozwiązania (minuty robocze)", value: String((p && p.resolve_minutes) || 480) },
          { text: "Godziny pracy SLA (Europe/Warsaw) — due dates liczone w minutach roboczych." },
          { name: "bh_start", label: "Od (HH:MM)", value: fmtMin(bh.start_min) },
          { name: "bh_end", label: "Do (HH:MM)", value: fmtMin(bh.end_min) },
          { name: "bh_days", label: "Dni ISO 1=Pn…7=Nd (przecinki)", value: (Array.isArray(bh.days) ? bh.days : [1, 2, 3, 4, 5]).join(",") },
        ], p ? "Zapisz" : "Utwórz");
      };
      const payloadFromAsk = (a) => {
        const start = parseHM(a.bh_start); const end = parseHM(a.bh_end);
        const days = String(a.bh_days || "1,2,3,4,5").split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => n >= 1 && n <= 7);
        return {
          name: a.name, priority: a.priority,
          respond_minutes: parseInt(a.respond_minutes, 10) || 60,
          resolve_minutes: parseInt(a.resolve_minutes, 10) || 480,
          business_hours: {
            days: days.length ? days : [1, 2, 3, 4, 5],
            start_min: start != null ? start : 480,
            end_min: end != null ? end : 1020,
          },
        };
      };

      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await askSLA("Nowa polityka SLA", null);
        if (!a) return;
        try {
          await api("POST", "/helpdesk/sla", payloadFromAsk(a));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Dodaj politykę SLA") : null;

      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · SLA",
          "Polityki czasu odpowiedzi/rozwiązania w minutach roboczych (business hours).",
          ["respond_minutes", "resolve_minutes", "business_hours"],
          [h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety")]),
        pageHead("Polityki SLA", `Łącznie: ${policies.length}`, h("span", { class: "row-actions" }, addBtn, hdSeedDefaultsBtn())),
        h("section", { class: "card" },
          table(
            ["Nazwa", "Priorytet", "Odpowiedź (min)", "Rozwiązanie (min)", "Godziny pracy", "Utworzona", ""],
            policies.map((p) => h("tr", {},
              h("td", {}, p.name),
              h("td", {}, hdPriorityBadge(p.priority)),
              h("td", {}, String(p.respond_minutes)),
              h("td", {}, String(p.resolve_minutes)),
              h("td", { class: "mono muted" }, bhLabel(p.business_hours)),
              h("td", { class: "muted" }, fmtDate(p.created_at)),
              h("td", {}, can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                const a = await askSLA("Edytuj politykę SLA", p);
                if (!a) return;
                try {
                  await api("PATCH", "/helpdesk/sla/" + encodeURIComponent(p.id), payloadFromAsk(a));
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Edytuj") : null))),
            "Brak polityk SLA."))));
    });
  }

  // KB articles list with inline create/edit/delete.
  function viewHDKB() {
    return loadInto(async () => {
      const hp = new URLSearchParams(location.hash.split("?")[1] || "");
      let searchQ = hp.get("q") || "";
      const catFilter = hp.get("category_id") || "";
      const cats = await api("GET", "/helpdesk/kb/categories").catch(() => ({ categories: [] }));
      const catOpts = [["", "— bez kategorii —"], ...(cats.categories || []).map((c) => [c.id, c.name])];
      const qs = new URLSearchParams({ published: "0" });
      if (searchQ) qs.set("q", searchQ);
      if (catFilter) qs.set("category_id", catFilter);
      const data = await api("GET", "/helpdesk/kb?" + qs.toString()).catch(() => ({ articles: [] }));
      const articles = data.articles || [];

      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Nowy artykuł KB", [
          { name: "title", label: "Tytuł", placeholder: "Jak zresetować hasło…" },
          { name: "category_id", label: "Kategoria", options: catOpts },
          { name: "tags", label: "Tagi (oddzielone przecinkami)", placeholder: "windows, hasło" },
          { name: "body_md", label: "Treść (Markdown)", rows: 8, placeholder: "## Kroki…" },
          { name: "published", label: "Opublikuj od razu? (tak/nie)", value: "nie" },
        ], "Utwórz");
        if (!a) return;
        const tags = (a.tags || "").split(",").map((t) => t.trim()).filter(Boolean);
        try {
          await api("POST", "/helpdesk/kb", {
            title: a.title, tags, published: a.published === "tak",
            body_md: a.body_md || "", category_id: a.category_id || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowy artykuł") : null;
      const addCatBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const a = await ask("Nowa kategoria KB", [
          { name: "name", label: "Nazwa", placeholder: "Sieć i dostęp" },
          { name: "slug", label: "Slug (opcjonalnie)", placeholder: "siec" },
        ], "Utwórz");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/kb/categories", { name: a.name, slug: a.slug || "" });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Kategoria") : null;
      const searchBox = h("input", { type: "search", placeholder: "Szukaj w KB…", value: searchQ, style: "min-width:14rem" });
      const catSel = h("select", {},
        h("option", { value: "" }, "Wszystkie kategorie"),
        ...(cats.categories || []).map((c) => h("option", { value: c.id, selected: c.id === catFilter ? true : null },
          c.name + " (" + (c.article_count || 0) + ")")));
      const searchBtn = h("button", { class: "btn sm", type: "button", onclick: () => {
        const q = (searchBox.value || "").trim();
        const c = catSel.value || "";
        const p = new URLSearchParams();
        if (q) p.set("q", q);
        if (c) p.set("category_id", c);
        location.hash = "#/helpdesk/kb" + (p.toString() ? "?" + p.toString() : "");
        render();
      } }, "Filtruj");

      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Baza wiedzy (KB)",
          "Kategorie · oceny pomocności · publikacja na /baza-wiedzy.",
          ["Markdown", "Kategorie", "Ratings", "Publish"],
          [h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety"),
           h("a", { class: "btn sm", href: "#/helpdesk/sciezki-zatwierdzen" }, "Ścieżki zatwierdzeń"),
           h("a", { class: "btn sm", href: "/baza-wiedzy", target: "_blank" }, "Portal publiczny")]),
        pageHead("Baza wiedzy (KB)", `Artykuły: ${articles.length}`,
          h("span", { class: "row-actions" }, catSel, searchBox, searchBtn, addCatBtn, addBtn)),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Filtruj po kategorii. Oceny „pomocne?” zbierane na portalu publicznym."),
          table(
            ["Tytuł", "Kategoria", "Tagi", "Pomocne", "Status", ""],
            articles.map((a) => h("tr", {},
              h("td", {}, h("a", { href: "#/helpdesk/kb/" + encodeURIComponent(a.id) }, a.title)),
              h("td", { class: "muted" }, a.category_name || "—"),
              h("td", { class: "muted" }, (a.tags || []).join(", ") || "—"),
              h("td", { class: "mono muted" }, "+" + (a.helpful_yes || 0) + " / −" + (a.helpful_no || 0)),
              h("td", {}, a.published ? h("span", { class: "badge ok" }, "opublikowany") : h("span", { class: "badge" }, "szkic")),
              h("td", { class: "row-actions" },
                h("a", { class: "btn sm", href: "#/helpdesk/kb/" + encodeURIComponent(a.id) }, "Otwórz"),
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  const pub = !a.published;
                  try { await api("PATCH", "/helpdesk/kb/" + encodeURIComponent(a.id), { published: pub }); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, a.published ? "Cofnij" : "Opublikuj") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  if (!confirm("Usunąć artykuł: " + a.title + "?")) return;
                  try { await api("DELETE", "/helpdesk/kb/" + encodeURIComponent(a.id)); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            searchQ || catFilter ? "Brak wyników." : "Brak artykułów KB."))));
    });
  }

  function viewHDKBDetail(articleId) {
    return loadInto(async () => {
      const a = await api("GET", "/helpdesk/kb/" + encodeURIComponent(articleId));
      const cats = await api("GET", "/helpdesk/kb/categories").catch(() => ({ categories: [] }));
      const catOpts = [["", "— bez kategorii —"], ...(cats.categories || []).map((c) => [c.id, c.name])];
      const editBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const f = await ask("Edytuj artykuł KB", [
          { name: "title", label: "Tytuł", value: a.title },
          { name: "category_id", label: "Kategoria", options: catOpts, value: a.category_id || "" },
          { name: "tags", label: "Tagi", value: (a.tags || []).join(", ") },
          { name: "body_md", label: "Treść (Markdown)", rows: 12, value: a.body_md || "" },
          { name: "published", label: "Opublikowany? (tak/nie)", value: a.published ? "tak" : "nie" },
        ], "Zapisz");
        if (!f) return;
        const tags = (f.tags || "").split(",").map((t) => t.trim()).filter(Boolean);
        try {
          await api("PATCH", "/helpdesk/kb/" + encodeURIComponent(articleId), {
            title: f.title, body_md: f.body_md, tags, published: f.published === "tak",
            category_id: f.category_id || "",
          });
          viewHDKBDetail(articleId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Edytuj") : null;

      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Baza wiedzy", a.title, (a.tags || []), [
          h("a", { class: "btn sm", href: "#/helpdesk/kb" }, "← Lista KB"),
        ]),
        pageHead(a.title,
          (a.published ? "Opublikowany" : "Szkic") + " · " + (a.category_name || "bez kat.") +
          " · +" + (a.helpful_yes || 0) + "/−" + (a.helpful_no || 0) + " · " + fmtDate(a.updated_at),
          editBtn),
        h("section", { class: "card stack" },
          h("p", { class: "muted" }, "Tagi: " + ((a.tags || []).join(", ") || "—")),
          h("div", { class: "card", style: "padding:1rem" },
            h("pre", { class: "mono", style: "white-space:pre-wrap;margin:0" }, a.body_md || "(brak treści)")))));
    });
  }

  function viewHDApprovalWorkflows() {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/approval-workflows").catch(() => ({ workflows: [] }));
      const workflows = data.workflows || [];
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const users = await api("GET", "/users").catch(() => ({ users: [] }));
        const approverOpts = [["", "— dowolny admin/operator —"], ...(users.users || [])
          .filter((u) => u.role === "admin" || u.role === "operator")
          .map((u) => [u.id, (u.email || u.id) + " · " + (u.role || "")])];
        const a = await ask("Nowa ścieżka zatwierdzeń", [
          { name: "name", label: "Nazwa", placeholder: "Zakup sprzętu" },
          { name: "description", label: "Opis", placeholder: "opcjonalnie" },
          { name: "step1_name", label: "Krok 1 — nazwa", value: "Akceptacja merytoryczna" },
          { name: "step1_approver", label: "Krok 1 — zatwierdzający", options: approverOpts },
          { name: "step2_name", label: "Krok 2 — nazwa (puste = jeden krok)", value: "Akceptacja IT" },
          { name: "step2_approver", label: "Krok 2 — zatwierdzający", options: approverOpts },
        ], "Utwórz");
        if (!a) return;
        const steps = [{ name: a.step1_name || "Krok 1", approver_user_id: a.step1_approver || "", note_template: a.step1_name || "" }];
        if ((a.step2_name || "").trim()) {
          steps.push({ name: a.step2_name, approver_user_id: a.step2_approver || "", note_template: a.step2_name });
        }
        try {
          await api("POST", "/helpdesk/approval-workflows", {
            name: a.name, description: a.description || "", steps,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowa ścieżka") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Ścieżki zatwierdzeń",
          "Szablony multi-step — „Ścieżka zatwierdzeń” na tickecie tworzy łańcuch pending.",
          ["workflows", "step_order"],
          [h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety")]),
        pageHead("Ścieżki zatwierdzeń", String(workflows.length), addBtn),
        h("section", { class: "card" },
          table(["Nazwa", "Kroki", "Opis"], workflows.map((w) => h("tr", {},
            h("td", {}, w.name),
            h("td", {}, (w.steps || []).map((s) => s.step_order + ". " + (s.name || "") +
              (s.approver_email ? " → " + s.approver_email : "")).join(" · ") || "—"),
            h("td", { class: "muted" }, w.description || "—"))),
            "Brak ścieżek — dodaj szablon lub użyj seedu globalnego."))));
    });
  }

  // Chat threads list.
  function viewHDChat() {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/chat").catch(() => ({ threads: [] }));
      const threads = data.threads || [];

      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Nowy wątek chat", [
          { name: "subject", label: "Temat", placeholder: "Pytanie o VPN…" },
        ], "Utwórz");
        if (!a) return;
        try {
          const r = await api("POST", "/helpdesk/chat", { subject: a.subject || "" });
          if (r && r.id) location.hash = "#/helpdesk/chat/" + encodeURIComponent(r.id);
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowy wątek") : null;

      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Chat",
          "Wątki rozmów z klientami — odpowiedzi operatora i klienta.",
          ["Wątki", "Wiadomości"],
          [h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety")]),
        pageHead("Chat — wątki", `Łącznie: ${threads.length}`, addBtn),
        h("section", { class: "card" },
          table(
            ["Temat", "Klient", "Status", "Wiadomości", "Utworzony"],
            threads.map((t) => h("tr", {},
              h("td", {}, h("a", { href: "#/helpdesk/chat/" + encodeURIComponent(t.id) }, t.subject || "— (bez tematu)")),
              h("td", { class: "muted" }, t.tenant_id || "—"),
              h("td", {}, h("span", { class: "badge " + (t.status === "open" ? "ok" : "") }, t.status)),
              h("td", {}, String(t.message_count || 0)),
              h("td", { class: "muted" }, fmtDate(t.created_at)))),
            "Brak wątków chat."))));
    });
  }

  function viewHDChatThread(threadId) {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/chat/" + encodeURIComponent(threadId) + "/messages");
      const messages = data.messages || [];
      const replyBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Wiadomość (operator)", [
          { name: "body", label: "Treść", rows: 4 },
        ], "Wyślij");
        if (!a || !a.body) return;
        try {
          await api("POST", "/helpdesk/chat/" + encodeURIComponent(threadId) + "/messages", {
            body: a.body, author_role: "agent",
          });
          viewHDChatThread(threadId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Odpowiedz jako agent") : (state.me.role === "client" ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Twoja wiadomość", [
          { name: "body", label: "Treść", rows: 4 },
        ], "Wyślij");
        if (!a || !a.body) return;
        try {
          await api("POST", "/helpdesk/chat/" + encodeURIComponent(threadId) + "/messages", {
            body: a.body, author_role: "client",
          });
          viewHDChatThread(threadId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Odpowiedz") : null);

      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Chat", data.subject || "Wątek", [data.status || "open"], [
          h("a", { class: "btn sm", href: "#/helpdesk/chat" }, "← Wątki"),
        ]),
        pageHead(data.subject || "Wątek chat", `Wiadomości: ${messages.length}`, replyBtn),
        h("section", { class: "card stack" },
          messages.length ? messages.map((m) => h("div", { class: "stack", style: "border-bottom:1px solid var(--border);padding:.6rem 0" },
            h("div", { class: "row-actions" },
              h("strong", {}, m.author_role === "agent" ? "Agent" : "Klient"),
              h("span", { class: "muted" }, m.author_email || ""),
              h("span", { class: "muted" }, fmtDate(m.created_at))),
            h("p", { style: "white-space:pre-wrap;margin:.35rem 0 0" }, m.body))) :
            h("p", { class: "muted" }, "Brak wiadomości — wyślij pierwszą odpowiedź."),
        )));
    });
  }

  // Broadcasts (komunikaty) list with create + manual ACK.
  function viewHDBroadcasts() {
    if (needsContextTenant()) {
      return requireContextTenant("Komunikaty", "Broadcasty są wysyłane do agentów wybranego klienta — wybierz kontekst Atlas.", [
        moduleBanner("HelpDesk · Komunikaty", "Broadcast do agentów z opcjonalnym ACK.", ["Broadcast", "ACK"], []),
        hdModuleTabs("komunikaty"),
      ]);
    }
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/broadcasts").catch(() => ({ broadcasts: [] }));
      const broadcasts = data.broadcasts || [];
      const agentsData = can("operator")
        ? await api("GET", "/agents?limit=200").catch(() => ({ agents: [] }))
        : { agents: [] };
      const scopedAgents = agentsForContextTenant(agentsData.agents || []);
      const agentOpts = scopedAgents.map((ag) => [ag.id, ag.hostname || ag.id]);
      const tid = effectiveTenantId();

      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Nowy komunikat (broadcast)", [
          { name: "message", label: "Treść komunikatu (maks. 2000 znaków)", rows: 4, placeholder: "Przerwa serwisowa…" },
          { name: "require_ack", label: "Wymagaj potwierdzenia od agenta? (tak/nie)", value: "tak" },
        ], "Wyślij");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/broadcasts", {
            message: a.message,
            require_ack: a.require_ack !== "nie",
            tenant_id: tid,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Wyślij komunikat") : null;

      hdShell("komunikaty", "Komunikaty (Broadcasts)", `Łącznie: ${broadcasts.length}`, addBtn,
        h("section", { class: "card" },
          table(
            ["Treść", "Klient", "ACK", "Dostarczone / Odczytane / Cel", "Wysłał", ""],
            broadcasts.map((b) => h("tr", {},
              h("td", {}, b.message.length > 80 ? b.message.slice(0, 80) + "…" : b.message),
              h("td", { class: "muted" }, b.tenant_id || "—"),
              h("td", {}, b.require_ack ? h("span", { class: "badge warn" }, "tak") : h("span", { class: "badge" }, "nie")),
              h("td", {}, `${b.delivered_count || 0} / ${b.ack_count || 0} / ${b.target_count || 0}`),
              h("td", { class: "muted" }, b.creator_email || "—"),
              h("td", { class: "row-actions" },
                can("operator") && agentOpts.length
                  ? h("button", { class: "btn sm", onclick: async () => {
                      const a = await ask("Ręczne ACK komunikatu", [
                        { name: "agent_id", label: "Agent", options: agentOpts },
                        { name: "windows_account", label: "Konto Windows (opcjonalnie)", placeholder: "DOMENA\\user" },
                      ], "Potwierdź");
                      if (!a || !a.agent_id) return;
                      try {
                        await api("POST", "/helpdesk/broadcasts/" + encodeURIComponent(b.id) + "/ack", {
                          agent_id: a.agent_id,
                          windows_account: a.windows_account || "",
                        });
                        render();
                      } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                    } }, "ACK")
                  : null))),
            "Brak komunikatów.")));
    });
  }

  function viewHDMail() {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/mail/inboxes").catch(() => ({ inboxes: [] }));
      const inboxes = data.inboxes || [];
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const clients = await api("GET", "/clients").catch(() => ({ clients: [] }));
        const tenantOpts = [["", "— klient —"], ...(clients.clients || []).map((c) => [c.id, c.name])];
        const a = await ask("Skrzynka IMAP → tickety", [
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "name", label: "Nazwa", placeholder: "helpdesk@firma.pl" },
          { name: "host", label: "Host IMAP", placeholder: "imap.example.com" },
          { name: "port", label: "Port", value: "993" },
          { name: "username", label: "Login", placeholder: "helpdesk@firma.pl" },
          { name: "secret", label: "Hasło / app password", type: "password" },
          totpField,
        ], "Zapisz");
        if (!a) return;
        try {
          await api("POST", "/helpdesk/mail/inboxes", {
            tenant_id: a.tenant_id || state.contextTenant || "", name: a.name, host: a.host,
            port: Number(a.port) || 993, username: a.username, secret: a.secret || "", use_tls: true,
            totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Skrzynka") : null;
      const ingestBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const a = await ask("Ręczny ingest e-mail → ticket", [
          { name: "from", label: "Od", placeholder: "user@klient.pl" },
          { name: "subject", label: "Temat", placeholder: "Problem z drukarką" },
          { name: "body", label: "Treść", rows: 5 },
          { name: "priority", label: "Priorytet", options: [["normal", "normal"], ["high", "high"], ["critical", "critical"], ["low", "low"]] },
          totpField,
        ], "Utwórz ticket");
        if (!a) return;
        try {
          const r = await api("POST", "/helpdesk/mail/ingest", {
            from: a.from, subject: a.subject, body: a.body, priority: a.priority || "normal",
            totp_code: a.totp_code || "",
          });
          info("Ticket z maila", h("p", {}, "ID: ", h("code", {}, r.id || "")));
          location.hash = "#/helpdesk/tickety";
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Ingest e-mail") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Poczta",
          "Skrzynki IMAP (CRUD) + ręczne / webhook tworzenie ticketów z e-mail (mail→ticket).",
          ["IMAP", "PATCH", "Ingest", "Tenant"],
          [h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety")]),
        pageHead("Poczta HelpDesk", `${inboxes.length} skrzynek`, h("span", { class: "row-actions" }, addBtn, ingestBtn)),
        h("section", { class: "card" },
          table(["Nazwa", "Host", "User", "TLS", "Status", "Ostatni poll", ""],
            inboxes.map((x) => h("tr", {},
              h("td", {}, x.name),
              h("td", { class: "mono" }, x.host + ":" + x.port),
              h("td", { class: "muted" }, x.username),
              h("td", {}, x.use_tls ? "tak" : "nie"),
              h("td", {}, x.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge" }, "off")),
              h("td", { class: "muted" }, x.last_error ? x.last_error : fmtDate(x.last_poll_at)),
              h("td", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  const a = await ask("Edytuj skrzynkę IMAP", [
                    { name: "name", label: "Nazwa", value: x.name || "" },
                    { name: "host", label: "Host", value: x.host || "" },
                    { name: "port", label: "Port", value: String(x.port || 993) },
                    { name: "username", label: "Login", value: x.username || "" },
                    { name: "secret", label: "Nowe hasło (puste = bez zmiany)", type: "password" },
                    { name: "enabled", label: "Włączona (tak/nie)", value: x.enabled ? "tak" : "nie" },
                    { name: "poll_interval_sec", label: "Interwał poll (s)", value: String(x.poll_interval_sec || 300) },
                    totpField,
                  ], "Zapisz");
                  if (!a) return;
                  const body = {
                    name: a.name, host: a.host, port: Number(a.port) || 993,
                    username: a.username, enabled: a.enabled === "tak",
                    poll_interval_sec: Number(a.poll_interval_sec) || 300,
                    totp_code: a.totp_code || "",
                  };
                  if ((a.secret || "").trim()) body.secret = a.secret;
                  try {
                    await api("PATCH", "/helpdesk/mail/inboxes/" + encodeURIComponent(x.id), body);
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Edytuj") : null,
                can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                  const a = await ask("Usuń skrzynkę", [{ text: x.name }, totpField], "Usuń");
                  if (!a) return;
                  try {
                    await api("POST", "/helpdesk/mail/inboxes/" + encodeURIComponent(x.id) + "/delete", { totp_code: a.totp_code || "" });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            "Brak skrzynek — dodaj IMAP albo użyj Ingest e-mail."),
          h("p", { class: "note" }, "IMAP poller: ARNET_IMAP_POLL_ENABLED=true. Edycja skrzynki (PATCH) pozwala zmienić host/login/hasło/włączenie bez kasowania. last_error / last_poll_at w tabeli."))));
    });
  }

  // HelpDesk reports — ticket breakdown plus GET /helpdesk/kpi and scheduled report CSV kinds.
  function viewHDReports() {
    return loadInto(async () => {
      const [data, kpiData] = await Promise.all([
        api("GET", "/helpdesk/tickets").catch(() => ({ tickets: [] })),
        api("GET", "/helpdesk/kpi").catch(() => ({})),
      ]);
      const tickets = data.tickets || [];
      const byStatus = {};
      const byPriority = {};
      for (const t of tickets) {
        byStatus[t.status] = (byStatus[t.status] || 0) + 1;
        byPriority[t.priority] = (byPriority[t.priority] || 0) + 1;
      }
      const exportBtns = can("operator")
        ? h("div", { class: "row-actions" },
            h("button", { class: "btn sm primary", onclick: () => downloadReport("helpdesk_sla", "csv") }, "SLA (CSV)"),
            h("button", { class: "btn sm", onclick: () => downloadReport("alerts_summary", "csv") }, "Alerty (CSV)"))
        : null;

      hdShell("raporty", "Raporty HelpDesk", `Na podstawie ${tickets.length} zgłoszeń`,
        h("div", { class: "row-actions", style: "flex-wrap:wrap;gap:8px" },
          h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety"),
          h("a", { class: "btn sm", href: "#/helpdesk/kpi" }, "KPI"),
          exportBtns),
        h("div", { class: "kpis" },
          kpi("Wszystkich ticketów", String(tickets.length), "łącznie w bazie"),
          kpi("Otwartych (KPI)", String(kpiData.open_count != null ? kpiData.open_count : (byStatus.open || 0)), "GET /helpdesk/kpi"),
          kpi("Naruszenia SLA", String(kpiData.sla_breached || 0), "sla_breached"),
          kpi("Śr. wiek (h)", (kpiData.avg_aging_hours || 0).toFixed(1), "avg_aging_hours"),
          kpi("Rozwiązane dziś", String(kpiData.resolved_today || 0), "resolved_today"),
          kpi("CSAT śr.", kpiData.csat_count ? String(kpiData.csat_avg) + " (" + kpiData.csat_count + ")" : "—", "csat_avg"),
          kpi("Eskalowane (otwarte)", String(kpiData.escalated_open || 0), "escalated_open"),
          kpi("Krytycznych", String(byPriority.critical || 0), "z listy ticketów")),
        h("section", { class: "card" },
          h("h2", {}, "Podział wg statusu"),
          table(["Status", "Liczba"], Object.entries(byStatus).map(([k, v]) => h("tr", {},
            h("td", {}, hdStatusBadge(k)), h("td", {}, String(v)))), "Brak danych.")),
        h("section", { class: "card" },
          h("h2", {}, "Podział wg priorytetu"),
          table(["Priorytet", "Liczba"], Object.entries(byPriority).map(([k, v]) => h("tr", {},
            h("td", {}, hdPriorityBadge(k)), h("td", {}, String(v)))), "Brak danych.")));
    });
  }

  // ---------- Assets view ----------

  function viewAssets() {
    if (needsContextTenant()) {
      return requireContextTenant("Zasoby (Assets)", "Rejestr zasobów i wzorce SW per klient — wybierz kontekst Atlas.", [
        moduleBanner("Inventory · Zasoby (Assets)", "Ewidencja sprzętu IT, CSV, wzorce oprogramowania.", ["Serial", "CSV"], []),
      ]);
    }
    return loadInto(async () => {
      const data = await api("GET", "/assets").catch(() => ({ assets: [] }));
      const assets = data.assets || [];
      const typesRes = await api("GET", "/assets/types").catch(() => ({ types: [] }));
      const assetTypes = typesRes.types || [];

      const patterns = await api("GET", "/assets/software-patterns").catch(() => ({ patterns: [] }));
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const clients = await api("GET", "/clients").catch(() => ({ clients: [] }));
        const tenantOpts = [["", "— bez klienta —"], ...(clients.clients || []).map((c) => [c.id, c.name])];
        const typeOpts = [["", "— typ CMDB —"], ...assetTypes.map((t) => [t.id, t.name + " (" + t.slug + ")"])];
        const a = await ask("Nowy zasób IT", [
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "type_id", label: "Typ CMDB", options: typeOpts },
          { name: "name", label: "Nazwa *", placeholder: "Laptop Dell XPS 15" },
          { name: "category", label: "Kategoria", placeholder: "laptop" },
          { name: "serial", label: "Numer seryjny", placeholder: "SN12345678" },
          { name: "owner", label: "Właściciel / użytkownik", placeholder: "Jan Kowalski" },
          { name: "location", label: "Lokalizacja", placeholder: "Biuro Szczecin" },
          { name: "tag", label: "Tag / nr inwentarzowy", placeholder: "INV-001" },
          { name: "notes", label: "Notatki", placeholder: "" },
        ], "Dodaj");
        if (!a) return;
        try {
          const created = await api("POST", "/assets", {
            tenant_id: a.tenant_id || effectiveTenantId(), name: a.name, category: a.category,
            serial: a.serial, owner: a.owner, location: a.location, tag: a.tag, notes: a.notes,
          });
          if (a.type_id && created && created.id) {
            await api("PATCH", "/assets/" + encodeURIComponent(created.id) + "/attributes", {
              type_id: a.type_id, attributes: {},
            }).catch(() => null);
          }
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Dodaj zasób") : null;
      const addTypeBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Nowy typ zasobu (CMDB)", [
          { name: "slug", label: "Slug", placeholder: "monitor" },
          { name: "name", label: "Nazwa", placeholder: "Monitor" },
          { name: "icon", label: "Ikona", placeholder: "display" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          await api("POST", "/assets/types", {
            slug: a.slug, name: a.name, icon: a.icon || "", totp_code: a.totp_code || "",
            tenant_id: effectiveTenantId(),
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Typ CMDB") : null;
      const csvExport = h("button", { class: "btn sm", type: "button", onclick: async () => {
        try {
          const headers = { "X-CSRF-Token": state.csrf };
          if (state.contextTenant && !(state.me && (state.me.role === "client" || state.me.tenant_id))) {
            headers["X-ArNet-Tenant"] = state.contextTenant;
          }
          const res = await fetch("/api/v1/assets/export.csv", { credentials: "same-origin", headers });
          if (!res.ok) throw new Error("HTTP " + res.status);
          const blob = await res.blob();
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = "assets-export.csv";
          a.click();
        } catch (e) { info("Eksport CSV", h("p", { class: "err" }, e.message)); }
      } }, "CSV ↓");
      const csvImport = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        const a = await ask("Import CSV zasobów", [
          { text: "Nagłówek: tag,name,category,serial,owner,location,notes" },
          { name: "csv", label: "CSV", rows: 8, placeholder: "INV-001,Laptop,...,..." },
          totpField,
        ], "Importuj");
        if (!a) return;
        try {
          const r = await api("POST", "/assets/import", { csv: a.csv, totp_code: a.totp_code || "" });
          info("Import", h("p", {}, "Zaimportowano: " + (r.imported || 0)));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "CSV ↑") : null;
      const addPatternBtn = can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
        const a = await ask("Nowy wzorzec oprogramowania", [
          { name: "name", label: "Nazwa *", placeholder: "Moja aplikacja" },
          { name: "pattern", label: "Product regex *", placeholder: "(?i)myapp" },
          { name: "publisher_regex", label: "Publisher regex", placeholder: "(?i)publisher" },
          { name: "category", label: "Kategoria", placeholder: "productivity" },
        ], "Dodaj");
        if (!a || !a.name || !a.pattern) return;
        try {
          await api("POST", "/assets/software-patterns", {
            name: a.name, product_pattern: a.pattern, publisher_regex: a.publisher_regex || "",
            category: a.category || "",
            tenant_id: effectiveTenantId(),
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Dodaj wzorzec") : null;
      const suggestBox = h("div", { class: "stack" });
      const suggestBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        suggestBox.replaceChildren(h("div", { class: "boot" }, "Analiza inventory…"));
        try {
          const sug = await api("GET", "/assets/software-patterns/suggest?limit=40");
          const items = sug.suggestions || [];
          if (sug.note) {
            suggestBox.replaceChildren(h("p", { class: "note" }, sug.note));
            return;
          }
          suggestBox.replaceChildren(
            h("h3", {}, "Sugestie z inventory (" + items.length + ")"),
            h("p", { class: "note" }, "Produkty z agentów bez pokrycia wzorcem (global + tenant). One-click tworzy wzorzec tenantowy."),
            table(["Produkt", "Publisher", "Hosty", "Sugestia RE", ""],
              items.map((s) => h("tr", {},
                h("td", {}, s.name || "—"),
                h("td", { class: "muted" }, s.publisher || "—"),
                h("td", {}, String(s.hosts || 0)),
                h("td", { class: "mono small" }, s.suggest_product_re || "—"),
                h("td", {}, h("button", { class: "btn sm primary", type: "button", onclick: async () => {
                  try {
                    await api("POST", "/assets/software-patterns", {
                      name: s.suggest_name || s.name,
                      product_pattern: s.suggest_product_re,
                      publisher_regex: s.suggest_publisher_re || "",
                      category: s.suggest_category || "unclassified",
                      tenant_id: effectiveTenantId(),
                    });
                    info("Wzorzec", h("p", {}, "Dodano „" + (s.suggest_name || s.name) + "”."));
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Dodaj")))),
              "Brak niepokrytych produktów — inventory puste albo wzorce pokrywają wszystko."));
        } catch (e) { suggestBox.replaceChildren(errorCard(e)); }
      } }, "Sugeruj z inventory") : null;

      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Zasoby (Assets)",
          "Rejestr zasobów IT — sprzęt, seryjne, właściciel, lokalizacja · CSV · wzorce SW.",
          ["Serial", "CSV", "Wzorce SW"],
          [h("a", { class: "btn sm", href: "#/computers" }, "Computers"),
           h("a", { class: "btn sm", href: "#/licencje" }, "Licencje"),
           h("a", { class: "btn sm", href: "#/users/rozpoznawanie" }, "Rozpoznawanie Activity")]),
        pageHead("Rejestr zasobów IT", `Łącznie: ${assets.length}`, h("span", { class: "row-actions" }, addBtn, addTypeBtn, csvExport, csvImport)),
        h("section", { class: "card" },
          h("h2", {}, `Typy CMDB (${assetTypes.length})`),
          h("p", { class: "note" }, "Globalne typy (computer/server/printer/network/other) + typy klienta. Atrybuty schematu definiujesz tutaj; wartości edytujesz na karcie zasobu."),
          table(["Slug", "Nazwa", "Atrybuty", "Zakres", ""],
            assetTypes.map((t) => h("tr", {},
              h("td", { class: "mono" }, t.slug),
              h("td", {}, t.name),
              h("td", {}, (() => {
                const attrs = t.attributes || [];
                if (!attrs.length) return "0";
                return h("span", { title: attrs.map((a) => a.key + ":" + a.data_type).join(", ") },
                  String(attrs.length) + " · " + attrs.map((a) => a.key).slice(0, 4).join(", ") + (attrs.length > 4 ? "…" : ""));
              })()),
              h("td", {}, t.tenant_id ? "klient" : "global"),
              h("td", {}, can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
                const a = await ask("Atrybut typu: " + t.name, [
                  { name: "key", label: "Klucz *", placeholder: "warranty_end" },
                  { name: "label", label: "Etykieta *", placeholder: "Koniec gwarancji" },
                  { name: "data_type", label: "Typ", options: [
                    ["string", "string"], ["int", "int"], ["bool", "bool"], ["date", "date"], ["enum", "enum"],
                  ], value: "string" },
                  { name: "required", label: "Wymagany", options: [["false", "Nie"], ["true", "Tak"]], value: "false" },
                  { name: "enum_values", label: "Enum (csv)", placeholder: "A,B,C" },
                  totpField,
                ], "Dodaj");
                if (!a || !a.key || !a.label) return;
                try {
                  await api("POST", "/assets/types/" + encodeURIComponent(t.id) + "/attributes", {
                    key: a.key, label: a.label, data_type: a.data_type || "string",
                    required: a.required === "true",
                    enum_values: (a.enum_values || "").split(",").map((x) => x.trim()).filter(Boolean),
                    totp_code: a.totp_code || "",
                  });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "+ Atrybut") : null))),
            "Brak typów — uruchom migrację 00070.")),
        h("section", { class: "card" },
          h("div", { class: "row-actions" }, h("h2", {}, "Wzorce oprogramowania"), addPatternBtn, suggestBtn),
          h("p", { class: "note" }, "Globalne wzorce (seed 00040/00046/00048 + mega 00054) + per tenant. „Sugeruj z inventory” = produkty bez pokrycia."),
          table(["Nazwa", "Publisher RE", "Product RE", "Kategoria", ""],
            (patterns.patterns || []).map((p) => h("tr", {},
              h("td", {}, p.name), h("td", { class: "mono muted" }, p.publisher_regex || "—"),
              h("td", { class: "mono muted" }, p.product_regex || "—"), h("td", {}, p.category || "—"),
              h("td", {}, (can("operator") && p.tenant_id) ? h("button", { class: "btn sm danger", onclick: async () => {
                if (!confirm("Usunąć wzorzec " + p.name + "?")) return;
                try { await api("DELETE", "/assets/software-patterns/" + p.id); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null))),
            "Brak wzorców (uruchom migracje 00040–00054)."),
          suggestBox),
        (() => {
          const selected = new Set();
          const bulkBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const ids = [...selected];
            if (!ids.length) { info("Zaznacz zasoby", h("p", {}, "Zaznacz checkboxy przed duplikacją.")); return; }
            if (!confirm("Zduplikować zaznaczone (" + ids.length + ")?")) return;
            try {
              const r = await api("POST", "/assets/duplicate-bulk", { ids, totp_code: "" });
              info("Duplikacja", h("p", {}, "Utworzono: " + (r.count || 0)));
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Duplikuj zaznaczone") : null;
          return h("section", { class: "card" },
            h("div", { class: "row-actions" }, h("h2", {}, "Zasoby"), bulkBtn),
            table(
              ["", "Tag", "Nazwa", "Kategoria", "Seryjny", "Właściciel", "Lokalizacja", "Klient", "Zaktualizowany"],
              assets.map((a) => {
                const cb = can("operator") ? h("input", {
                  type: "checkbox", onclick: (ev) => {
                    ev.stopPropagation();
                    if (ev.target.checked) selected.add(a.id); else selected.delete(a.id);
                  },
                }) : h("span", {}, "");
                return h("tr", { style: "cursor:pointer", onclick: () => { location.hash = "#/assets/" + encodeURIComponent(a.id); } },
                  h("td", { onclick: (ev) => ev.stopPropagation() }, cb),
                  h("td", { class: "mono" }, a.tag || "—"),
                  h("td", {}, a.name),
                  h("td", { class: "muted" }, a.category || "—"),
                  h("td", { class: "mono muted" }, a.serial || "—"),
                  h("td", { class: "muted" }, a.owner || "—"),
                  h("td", { class: "muted" }, a.location || "—"),
                  h("td", { class: "muted" }, a.tenant_name || "—"),
                  h("td", { class: "muted" }, fmtDate(a.updated_at)));
              }),
              "Brak zasobów. Dodaj pierwszy zasób przyciskiem powyżej."));
        })()));
    });
  }

  // ---------- Syslog View ----------
  function viewSyslog() {
    return loadInto(async () => {
      const res = await api("GET", "/network/syslog?limit=500").catch(() => ({ events: [] }));
      const events = res.events || [];
      const severityLabel = (s) => ["Emerg", "Alert", "Crit", "Err", "Warn", "Notice", "Info", "Debug"][s] || s;
      const severityClass = (s) => s <= 2 ? "err" : s <= 4 ? "warn" : "muted";
      shell(h("div", { class: "stack" },
        moduleBanner("Network · Syslog", "Odebrane komunikaty syslog (RFC 3164/5424). Aktywuj przez ARNET_SYSLOG_LISTEN.", ["Severity", "Hostname", "App", "Message"], []),
        pageHead("Syslog Events", `Ostatnie ${events.length}`, null),
        h("section", { class: "card" },
          table(
            ["Czas", "Severity", "Facility", "Hostname", "App", "Treść"],
            events.map((e) => h("tr", {},
              h("td", { class: "mono muted" }, fmtDate(e.received_at)),
              h("td", {}, h("span", { class: "badge " + severityClass(e.severity) }, severityLabel(e.severity))),
              h("td", { class: "muted" }, e.facility),
              h("td", { class: "mono" }, e.hostname || e.source_ip || "—"),
              h("td", { class: "muted" }, e.app_name || "—"),
              h("td", {}, e.message))),
            "Brak komunikatów. Sprawdź ARNET_SYSLOG_LISTEN i reguły firewall."))));
    });
  }

  // ---------- MIB Browser View ----------
  let _mibExpandId = null;
  let _mibOidSearch = "";
  const _mibIfDescrOIDPrefix = "1.3.6.1.2.1.2.2.1.2.";
  function mibBuildIfDescrHintMap(polls) {
    const m = new Map();
    (polls || []).forEach((p) => {
      const oid = p.if_descr_oid || (_mibIfDescrOIDPrefix + String(p.if_index));
      const label = [p.if_descr, p.if_name].filter(Boolean).join(" / ");
      const dev = (p.device_label || "").trim();
      const text = label ? (dev ? label + " · " + dev : label) : dev;
      if (oid && text) m.set(oid, text);
    });
    return m;
  }
  function mibOidLineExtra(oid, hintMap) {
    if (!oid || !hintMap || !hintMap.size) return "";
    const hit = hintMap.get(oid);
    return hit ? " · poll: " + hit : "";
  }
  function mibOidMatchesSearch(oid, name, q) {
    if (!q) return true;
    const hay = (oid + " " + name).toLowerCase();
    return hay.includes(q);
  }
  function mibOidTreeBlocks(tree, depth, searchQ, hintMap, favs) {
    depth = depth || 0;
    searchQ = (searchQ || "").trim().toLowerCase();
    favs = favs || mibFavSet();
    if (tree == null) return [];
    if (Array.isArray(tree)) return tree.flatMap((n) => mibOidTreeBlocks(n, depth, searchQ, hintMap, favs));
    if (typeof tree === "object") {
      const oid = tree.oid != null ? String(tree.oid) : (tree.id != null ? String(tree.id) : "");
      const name = tree.name || tree.label || tree.descr || tree.symbol || "";
      const kids = tree.children || tree.nodes || tree.subtree;
      const kidBlocks = kids ? mibOidTreeBlocks(kids, depth + 1, searchQ, hintMap, favs) : [];
      const selfMatch = mibOidMatchesSearch(oid, name, searchQ);
      if (searchQ && !selfMatch && !kidBlocks.length) return [];
      const line = [oid, name].filter(Boolean).join(" — ") || "—";
      const extra = mibOidLineExtra(oid, hintMap);
      const isFav = oid && favs.has(oid);
      const blocks = [];
      if (!searchQ || selfMatch) {
        blocks.push(h("div", { class: "mib-oid-line mono small", style: "padding-left:" + (depth * 14) + "px" },
          oid ? h("button", {
            type: "button", class: "mib-fav-btn" + (isFav ? " on" : ""),
            title: isFav ? "Usuń z ulubionych" : "Dodaj do ulubionych",
            onclick: (ev) => { ev.stopPropagation(); mibFavToggle(oid); render(); },
          }, isFav ? "★" : "☆") : null,
          h("span", {}, line + extra)));
      }
      return blocks.concat(kidBlocks);
    }
    const s = String(tree);
    if (searchQ && !s.toLowerCase().includes(searchQ)) return [];
    return [h("div", { class: "mono small", style: "padding-left:" + (depth * 14) + "px" }, s)];
  }
  function mibOidNodeCount(tree) {
    if (tree == null) return 0;
    if (Array.isArray(tree)) return tree.reduce((s, n) => s + mibOidNodeCount(n), 0);
    if (typeof tree === "object") {
      const kids = tree.children || tree.nodes || tree.subtree;
      return 1 + (kids ? mibOidNodeCount(kids) : 0);
    }
    return 1;
  }
  function viewMIBBrowser() {
    return loadInto(async () => {
      const res = await api("GET", "/network/mibs").catch(() => ({ mibs: [] }));
      const mibs = res.mibs || [];
      const hintMap = mibBuildIfDescrHintMap(res.if_descr_polls || []);
      const pollCount = (res.if_descr_polls || []).length;
      const fileImport = can("operator") ? h("label", { class: "btn primary", style: "cursor:pointer" },
        "Importuj JSON / MIB",
        h("input", {
          type: "file", accept: ".json,.mib,.txt,application/json,text/plain", style: "display:none",
          onchange: async (ev) => {
            const f = ev.target.files && ev.target.files[0];
            ev.target.value = "";
            if (!f) return;
            try {
              const raw = await f.text();
              const ext = (f.name.split(".").pop() || "").toLowerCase();
              const isMib = ext === "mib" || ext === "txt";
              if (isMib) {
                const name = f.name.replace(/\.(mib|txt)$/i, "");
                await api("POST", "/network/mibs", { name, source_filename: f.name, mib_text: raw });
              } else {
                const parsed = JSON.parse(raw);
                const oid_tree = parsed.oid_tree != null ? parsed.oid_tree : parsed;
                let name = (parsed.name || "").trim() || f.name.replace(/\.json$/i, "");
                await api("POST", "/network/mibs", { name, source_filename: f.name, oid_tree });
              }
              render();
            } catch (e) { info("Błąd importu", h("p", { class: "err" }, e.message || String(e))); }
          },
        })) : null;
      const favs = mibFavSet();
      const favOidList = [...favs].filter((id) => id.includes("."));
      const mibRows = [];
      const visibleMibs = _mibFavOnly
        ? mibs.filter((m) => favs.has("mib:" + m.id) || mibTreeHasFavOid(m.oid_tree, favs))
        : mibs;
      visibleMibs.forEach((m) => {
        const expanded = _mibExpandId === m.id;
        const modFav = favs.has("mib:" + m.id);
        mibRows.push(h("tr", {
          style: "cursor:pointer",
          onclick: () => { _mibExpandId = expanded ? null : m.id; render(); },
        },
        h("td", {},
          h("button", {
            type: "button", class: "mib-fav-btn" + (modFav ? " on" : ""),
            title: modFav ? "Usuń MIB z ulubionych" : "Dodaj MIB do ulubionych",
            onclick: (ev) => { ev.stopPropagation(); mibFavToggle("mib:" + m.id); render(); },
          }, modFav ? "★" : "☆"),
          " ", (expanded ? "▼ " : "▶ ") + m.name),
        h("td", { class: "mono muted" }, m.source_filename || "—"),
        h("td", { class: "muted" }, mibOidNodeCount(m.oid_tree) || "—"),
        h("td", { class: "muted" }, fmtDate(m.created_at))));
        if (expanded) {
          const blocks = mibOidTreeBlocks(m.oid_tree, 0, _mibOidSearch, hintMap, favs);
          mibRows.push(h("tr", {},
            h("td", { colspan: 4 },
              h("div", { style: "max-height:320px;overflow:auto;padding:.35rem 0" },
                blocks.length ? blocks : h("p", { class: "muted" }, _mibOidSearch ? "Brak węzłów pasujących do wyszukiwania." : "Puste drzewo OID.")))));
        }
      });
      const searchEl = h("input", {
        type: "search",
        class: "search",
        placeholder: "Szukaj OID lub nazwy symbolicznej…",
        value: _mibOidSearch,
        oninput: (ev) => { _mibOidSearch = ev.target.value; render(); },
      });
      const favToggle = h("button", {
        type: "button",
        class: "btn sm" + (_mibFavOnly ? " primary" : ""),
        onclick: () => { _mibFavOnly = !_mibFavOnly; render(); },
      }, _mibFavOnly ? "★ Tylko ulubione" : "☆ Ulubione");
      const favStrip = favOidList.length
        ? h("p", { class: "mib-fav-strip muted small" },
            "Ulubione OID: ",
            ...favOidList.slice(0, 24).flatMap((oid, i) => [
              i ? " · " : null,
              h("button", {
                type: "button", class: "linkish mono",
                title: "Szukaj " + oid,
                onclick: () => { _mibOidSearch = oid; _mibFavOnly = false; render(); },
              }, oid),
            ]))
        : null;
      const noteEl = res.note ? h("p", { class: "note" }, res.note) : null;
      const pollHint = pollCount
        ? h("p", { class: "muted small" }, "Wzbogacenie ifDescr: " + pollCount + " interfejsów z ostatnich sond SNMP (IF-MIB).")
        : h("p", { class: "muted small" }, "Brak danych ifDescr z sond — uruchom checki SNMP i snmp_poll_interfaces na urządzeniach sieciowych.");
      shell(h("div", { class: "stack" },
        moduleBanner("Network · MIB Browser", "Import JSON (oid_tree) lub tekst SMIv2 (.mib/.txt). Ulubione OID w localStorage.", ["MIB", "OID", "SMIv2"], []),
        pageHead("MIB Browser", `${mibs.length} wgranych` + (favs.size ? " · " + favs.size + " ★" : ""), fileImport),
        noteEl,
        pollHint,
        h("section", { class: "card filter-row" }, searchEl, favToggle),
        favStrip,
        h("section", { class: "card" },
          mibRows.length
            ? h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Nazwa", "Plik", "Węzły OID", "Data"].map((x) => h("th", {}, x)))),
              h("tbody", {}, mibRows)))
            : h("div", { class: "empty" }, _mibFavOnly
              ? "Brak ulubionych MIB / OID — oznacz gwiazdką."
              : "Brak definicji MIB. Zaimportuj JSON (oid_tree) lub plik .mib/.txt."))));
    });
  }

  function mibTreeHasFavOid(tree, favs) {
    if (!tree || !favs || !favs.size) return false;
    if (Array.isArray(tree)) return tree.some((n) => mibTreeHasFavOid(n, favs));
    if (typeof tree === "object") {
      const oid = tree.oid != null ? String(tree.oid) : (tree.id != null ? String(tree.id) : "");
      if (oid && favs.has(oid)) return true;
      const kids = tree.children || tree.nodes || tree.subtree;
      return kids ? mibTreeHasFavOid(kids, favs) : false;
    }
    return false;
  }

  // ---------- SNMP v3 Credentials View ----------
  function viewSNMPv3Creds() {
    return loadInto(async () => {
      const res = await api("GET", "/network/snmpv3-credentials").catch(() => ({ credentials: [] }));
      const creds = res.credentials || [];
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Nowe dane SNMP v3", [
          { name: "name", label: "Nazwa" },
          { name: "username", label: "Użytkownik USM" },
          { name: "security_level", label: "Poziom bezpieczeństwa", options: [["authPriv", "authPriv (szyfrowane)"], ["authNoPriv", "authNoPriv"], ["noAuthNoPriv", "brak uwierzytelnienia"]] },
          { name: "auth_protocol", label: "Protokół auth", options: [["SHA", "SHA"], ["MD5", "MD5"], ["SHA256", "SHA256"], ["", "brak"]] },
          { name: "auth_passphrase", label: "Hasło auth", type: "password" },
          { name: "priv_protocol", label: "Protokół priv", options: [["AES", "AES"], ["DES", "DES"], ["AES256", "AES256"], ["", "brak"]] },
          { name: "priv_passphrase", label: "Hasło priv", type: "password" },
        ], "Zapisz");
        if (!a) return;
        try {
          await api("POST", "/network/snmpv3-credentials", a);
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Dodaj") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Network · SNMP v3", "Dane uwierzytelniające SNMP v3 (authPriv/authNoPriv). Klucze są szyfrowane AES-256-GCM.", [], []),
        pageHead("SNMP v3 — dane uwierzytelniające", `${creds.length} zestawów`, addBtn),
        h("section", { class: "card" },
          table(["Nazwa", "Użytkownik", "Poziom", "Auth", "Priv", "Akcje"],
            creds.map((c) => h("tr", {},
              h("td", {}, c.name),
              h("td", { class: "mono" }, c.username),
              h("td", {}, c.security_level),
              h("td", { class: "muted" }, c.auth_protocol || "—"),
              h("td", { class: "muted" }, c.priv_protocol || "—"),
              h("td", {}, can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                if (!confirm("Usunąć " + c.name + "?")) return;
                try { await api("DELETE", "/network/snmpv3-credentials/" + c.id); render(); } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null))),
            "Brak konfiguracji. Dodaj dane SNMP v3 przyciskiem powyżej."))));
    });
  }

  // ---------- CMDB relation graph ----------
  function viewAssetRelationGraph() {
    if (needsContextTenant()) {
      return requireContextTenant("Graf relacji CMDB", "Graf zależności zasobów jest per klient — wybierz kontekst Atlas.", [
        moduleBanner("Inventory · Graf CMDB", "Wizualizacja relacji asset↔asset / user / license.", ["CMDB"], []),
      ]);
    }
    return loadInto(async () => {
      const qs = new URLSearchParams(location.hash.split("?")[1] || "");
      let root = qs.get("root") || "";
      let depth = Number(qs.get("depth") || 2);
      if (!(depth >= 0 && depth <= 6)) depth = 2;
      const typeFilter = new Set((qs.get("types") || "").split(",").map((s) => s.trim()).filter(Boolean));

      const setHash = (rootId, d, types) => {
        const p = new URLSearchParams();
        if (rootId) p.set("root", rootId);
        if (d != null && d !== 2) p.set("depth", String(d));
        if (types && types.length) p.set("types", types.join(","));
        const s = p.toString();
        location.hash = "#/assets/graf" + (s ? "?" + s : "");
      };

      const path = "/assets/relation-graph?depth=" + encodeURIComponent(String(depth))
        + (root ? "&root=" + encodeURIComponent(root) : "")
        + "&limit=400";
      const data = await api("GET", path).catch(() => ({ nodes: [], edges: [], node_count: 0, edge_count: 0 }));
      let nodes = data.nodes || [];
      let edges = data.edges || [];
      if (typeFilter.size) {
        edges = edges.filter((e) => typeFilter.has(e.relation_type));
        const used = new Set();
        edges.forEach((e) => { used.add(e.from); used.add(e.to); });
        if (root) used.add("asset:" + root);
        nodes = nodes.filter((n) => used.has(n.id));
      }

      const W = 960, H = 560;
      const pos = {};
      const n = Math.max(nodes.length, 1);
      nodes.forEach((node, i) => {
        const a = (i / n) * Math.PI * 2;
        const ring = 40 + (i % 3) * 70;
        pos[node.id] = { x: W / 2 + Math.cos(a) * (180 + ring), y: H / 2 + Math.sin(a) * (120 + ring * 0.7), vx: 0, vy: 0 };
      });
      // Lightweight force layout (repulsion + edge spring + center pull).
      for (let iter = 0; iter < 90; iter++) {
        for (let i = 0; i < nodes.length; i++) {
          for (let j = i + 1; j < nodes.length; j++) {
            const a = pos[nodes[i].id], b = pos[nodes[j].id];
            let dx = a.x - b.x, dy = a.y - b.y;
            let dist = Math.sqrt(dx * dx + dy * dy) || 1;
            const f = 2200 / (dist * dist);
            dx = (dx / dist) * f; dy = (dy / dist) * f;
            a.vx += dx; a.vy += dy; b.vx -= dx; b.vy -= dy;
          }
        }
        edges.forEach((e) => {
          const a = pos[e.from], b = pos[e.to];
          if (!a || !b) return;
          let dx = b.x - a.x, dy = b.y - a.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const f = (dist - 140) * 0.02;
          dx = (dx / dist) * f; dy = (dy / dist) * f;
          a.vx += dx; a.vy += dy; b.vx -= dx; b.vy -= dy;
        });
        nodes.forEach((node) => {
          const p = pos[node.id];
          p.vx += (W / 2 - p.x) * 0.01;
          p.vy += (H / 2 - p.y) * 0.01;
          p.x += p.vx * 0.55; p.y += p.vy * 0.55;
          p.vx *= 0.6; p.vy *= 0.6;
          p.x = Math.max(48, Math.min(W - 48, p.x));
          p.y = Math.max(36, Math.min(H - 36, p.y));
        });
      }

      const typeColor = {
        depends_on: "#5b8def", contains: "#3bc7ff", connected_to: "#7dd87d",
        backed_up_by: "#c9a227", licensed_by: "#c77dff", owned_by_user: "#f0a36b",
        located_in: "#9aa4bf", other: "#6b7390",
      };
      const kindFill = { asset: "#1a2440", user: "#2a1f3d", license: "#1f2f28" };

      const edgeEls = edges.map((e) => {
        const a = pos[e.from], b = pos[e.to];
        if (!a || !b) return null;
        const midX = (a.x + b.x) / 2, midY = (a.y + b.y) / 2;
        const col = typeColor[e.relation_type] || typeColor.other;
        const tip = (e.relation_type || "") + (e.label ? " · " + e.label : "");
        return h("svg:g", {},
          h("svg:line", {
            x1: a.x, y1: a.y, x2: b.x, y2: b.y,
            stroke: col, "stroke-width": 1.6, "stroke-opacity": 0.75,
          }),
          h("svg:title", {}, tip),
          h("svg:text", {
            x: midX, y: midY - 4, class: "cmdb-edge-label", fill: col,
            "text-anchor": "middle",
          }, e.relation_type));
      }).filter(Boolean);

      const nodeEls = nodes.map((node) => {
        const p = pos[node.id];
        const isRoot = root && node.id === "asset:" + root;
        const label = (node.tag ? node.tag + " · " : "") + (node.label || node.ref_id || node.id);
        const short = label.length > 28 ? label.slice(0, 26) + "…" : label;
        const fill = kindFill[node.kind] || kindFill.asset;
        const stroke = isRoot ? "#3bc7ff" : (node.kind === "asset" ? "#5b8def" : "#9aa4bf");
        const r = node.kind === "asset" ? (isRoot ? 18 : 14) : 11;
        const attrs = {
          class: "cmdb-node " + (node.kind || "asset") + (isRoot ? " root" : ""),
          transform: "translate(" + p.x + "," + p.y + ")",
        };
        if (node.kind === "asset") {
          attrs.style = "cursor:pointer";
          attrs.onclick = () => { location.hash = "#/assets/" + encodeURIComponent(node.ref_id); };
          attrs.oncontextmenu = (ev) => {
            ev.preventDefault();
            setHash(node.ref_id, depth, [...typeFilter]);
          };
        }
        return h("svg:g", attrs,
          h("svg:circle", { r, fill, stroke, "stroke-width": isRoot ? 2.5 : 1.5 }),
          h("svg:title", {}, label + " (" + node.kind + ")"),
          h("svg:text", { y: r + 12, class: "cmdb-node-label", "text-anchor": "middle" }, short));
      });

      const allTypes = ["depends_on", "contains", "connected_to", "backed_up_by", "licensed_by", "owned_by_user", "located_in", "other"];
      const typeRow = h("div", { class: "cmdb-type-filters" },
        ...allTypes.map((t) => {
          const on = !typeFilter.size || typeFilter.has(t);
          return h("label", { class: "cmdb-type-chip", style: "border-color:" + (typeColor[t] || "#666") },
            h("input", {
              type: "checkbox", checked: on,
              onchange: (ev) => {
                const next = new Set(typeFilter.size ? typeFilter : allTypes);
                if (ev.target.checked) next.add(t); else next.delete(t);
                const arr = [...next];
                setHash(root, depth, arr.length === allTypes.length ? [] : arr);
              },
            }),
            t);
        }));

      const depthSel = h("select", {
        onchange: (ev) => setHash(root, Number(ev.target.value) || 2, typeFilter.size ? [...typeFilter] : []),
      }, ...[0, 1, 2, 3, 4, 5, 6].map((d) => h("option", { value: String(d), selected: d === depth }, "Głębokość " + d)));

      const clearRoot = root ? h("button", { class: "btn sm", type: "button", onclick: () => setHash("", depth, typeFilter.size ? [...typeFilter] : []) }, "Cały tenant") : null;
      const note = h("p", { class: "note" },
        "LPM na zasób → detal. PPM → ustaw jako korzeń sąsiedztwa. ",
        data.truncated ? "Wynik obcięty limitem krawędzi. " : "",
        "Węzły: ", String(data.node_count || nodes.length), " · krawędzie: ", String(edges.length), ".");

      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Graf relacji CMDB",
          "Wizualizacja zależności zasobów (asset ↔ asset / user / license).",
          ["CMDB", "Relacje"],
          [h("a", { class: "btn sm", href: "#/assets" }, "← Zasoby")]),
        pageHead("Graf relacji CMDB",
          root ? ("Korzeń: " + root.slice(0, 8) + "…") : "Cały kontekst Atlas",
          h("span", { class: "row-actions" }, depthSel, clearRoot)),
        typeRow,
        note,
        h("section", { class: "card cmdb-graph-card" },
          nodes.length
            ? h("svg:svg", { class: "cmdb-graph", viewBox: "0 0 " + W + " " + H, width: "100%", height: String(Math.min(H, 560)) },
              h("svg:defs", {},
                h("svg:marker", { id: "cmdb-arrow", markerWidth: 8, markerHeight: 8, refX: 6, refY: 3, orient: "auto" },
                  h("svg:path", { d: "M0,0 L6,3 L0,6 Z", fill: "#6b7390" }))),
              ...edgeEls, ...nodeEls)
            : h("p", { class: "muted" }, "Brak relacji w kontekście. Dodaj je w detalu zasobu („+ Relacja”)."))));
    });
  }

  // ---------- Assets with Attachments ----------
  function viewAssetDetail(assetId) {
    return loadInto(async () => {
      const [asset, attRes, relRes, typesRes] = await Promise.all([
        api("GET", "/assets/" + assetId).catch(() => null),
        api("GET", "/assets/" + assetId + "/attachments").catch(() => ({ attachments: [] })),
        api("GET", "/assets/" + assetId + "/relations").catch(() => ({ relations: [], types: [] })),
        api("GET", "/assets/types").catch(() => ({ types: [] })),
      ]);
      if (!asset) { info("Błąd", h("p", { class: "err" }, "Nie znaleziono zasobu.")); return; }
      const attachments = attRes.attachments || [];
      const relations = relRes.relations || [];
      const assetTypes = typesRes.types || [];
      const currentType = assetTypes.find((t) => t.id === asset.type_id) || null;
      const schemaAttrs = (currentType && currentType.attributes) || [];
      const attrValues = (asset.attributes && typeof asset.attributes === "object") ? asset.attributes : {};
      const uploadBtn = can("operator") ? h("label", { class: "btn sm", style: "cursor:pointer" },
        "Dodaj załącznik",
        h("input", { type: "file", style: "display:none", onchange: async (ev) => {
          const file = ev.target.files[0];
          if (!file) return;
          const fd = new FormData();
          fd.append("file", file);
          try {
            const r = await fetch("/api/v1/assets/" + assetId + "/attachments", {
              method: "POST", credentials: "same-origin", body: fd,
            });
            if (!r.ok) throw new Error(await r.text());
            viewAssetDetail(assetId);
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } })) : null;
      const qrBtn = h("a", { class: "btn sm", href: "/api/v1/assets/" + assetId + "/qr", target: "_blank" }, "QR");
      const barcodeBtn = h("a", { class: "btn sm", href: "/api/v1/assets/" + assetId + "/barcode", target: "_blank" }, "Code128");
      const protoBtn = h("a", { class: "btn sm", href: "/api/v1/assets/" + assetId + "/protocol.pdf", target: "_blank" }, "Protokół PDF");
      const printLabels = h("button", { class: "btn sm", type: "button", onclick: () => {
        const w = window.open("", "_blank");
        if (!w) return;
        w.document.write("<!doctype html><html><head><title>Etykiety</title><style>@media print{body{margin:0}}.sheet{display:flex;flex-wrap:wrap;gap:12px;padding:12px}.lbl{width:220px;border:1px solid #333;padding:8px;text-align:center}img{max-width:100%}</style></head><body><div class=\"sheet\"><div class=\"lbl\"><img src=\"/api/v1/assets/" + assetId + "/qr?format=svg\"/><div>" + (asset.tag || assetId) + "</div></div><div class=\"lbl\"><img src=\"/api/v1/assets/" + assetId + "/barcode\"/><div>" + (asset.name || "") + "</div></div></div><script>setTimeout(function(){print()},400)</script></body></html>");
        w.document.close();
      } }, "Drukuj etykiety");
      const dupBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        try {
          const r = await api("POST", "/assets/" + assetId + "/duplicate", {});
          info("Skopiowano", h("p", {}, "Nowy zasób: ", h("a", { href: "#/assets/" + r.id }, r.id)));
          if (r.id) location.hash = "#/assets/" + r.id;
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Duplikuj") : null;
      const claimBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
        try {
          await api("PATCH", "/assets/" + assetId + "/owner", { owner_user_id: state.me.id, owner: state.me.email || state.me.name || "" });
          viewAssetDetail(assetId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Przypisz do mnie") : null;
      const graphBtn = h("a", { class: "btn sm", href: "#/assets/graf?root=" + encodeURIComponent(assetId) }, "Graf CMDB");
      const addRelBtn = can("operator") ? h("button", { class: "btn sm primary", onclick: async () => {
        const typeOpts = (relRes.types || ["depends_on", "contains", "connected_to", "backed_up_by", "licensed_by", "owned_by_user", "located_in", "other"]).map((t) => [t, t]);
        const all = await api("GET", "/assets").catch(() => ({ assets: [] }));
        const assetOpts = [["", "— brak —"], ...(all.assets || []).filter((a) => a.id !== assetId).map((a) => [a.id, (a.tag ? a.tag + " · " : "") + a.name])];
        const a = await ask("Nowa relacja CMDB", [
          { name: "relation_type", label: "Typ relacji", options: typeOpts, value: "depends_on" },
          { name: "to_asset_id", label: "Zasób docelowy", options: assetOpts },
          { name: "to_user_id", label: "User UUID (opcjonalnie)", placeholder: "" },
          { name: "to_license_id", label: "License UUID (opcjonalnie)", placeholder: "" },
          { name: "label", label: "Etykieta", placeholder: "np. UPS / VLAN" },
        ], "Dodaj");
        if (!a) return;
        try {
          await api("POST", "/assets/" + assetId + "/relations", {
            relation_type: a.relation_type, to_asset_id: a.to_asset_id || "",
            to_user_id: a.to_user_id || "", to_license_id: a.to_license_id || "", label: a.label || "",
          });
          viewAssetDetail(assetId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Relacja") : null;
      const typeOpts = [["", "— bez typu —"], ...assetTypes.map((t) => [t.id, t.name + " (" + t.slug + ")"])];
      const editAttrsBtn = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const fields = [
          { name: "type_id", label: "Typ CMDB", options: typeOpts, value: asset.type_id || "" },
        ];
        const typeForForm = currentType || assetTypes.find((t) => t.id === (asset.type_id || "")) || null;
        const formSchema = ((typeForForm && typeForForm.attributes) || schemaAttrs);
        // If operator changes type in the dialog, we still edit attrs of currently selected type;
        // after save, detail reloads with the new schema.
        formSchema.forEach((sa) => {
          const cur = attrValues[sa.key];
          if (sa.data_type === "bool") {
            fields.push({
              name: "attr_" + sa.key, label: sa.label + (sa.required ? " *" : ""),
              options: [["false", "Nie"], ["true", "Tak"]],
              value: cur === true || cur === "true" ? "true" : "false",
            });
          } else if (sa.data_type === "enum" && Array.isArray(sa.enum_values) && sa.enum_values.length) {
            fields.push({
              name: "attr_" + sa.key, label: sa.label + (sa.required ? " *" : ""),
              options: [["", "—"], ...sa.enum_values.map((v) => [String(v), String(v)])],
              value: cur != null ? String(cur) : "",
            });
          } else {
            fields.push({
              name: "attr_" + sa.key, label: sa.label + (sa.required ? " *" : ""),
              placeholder: sa.data_type || "string",
              value: cur != null ? String(cur) : "",
            });
          }
        });
        fields.push(totpField);
        const a = await ask("Typ i atrybuty CMDB", fields, "Zapisz");
        if (!a) return;
        const nextAttrs = {};
        const chosenType = assetTypes.find((t) => t.id === a.type_id) || currentType;
        const writeSchema = (chosenType && chosenType.attributes) || formSchema;
        writeSchema.forEach((sa) => {
          const raw = a["attr_" + sa.key];
          if (raw == null || raw === "") return;
          if (sa.data_type === "int") {
            const n = Number(raw);
            if (!Number.isNaN(n)) nextAttrs[sa.key] = n;
          } else if (sa.data_type === "bool") {
            nextAttrs[sa.key] = raw === "true" || raw === true;
          } else {
            nextAttrs[sa.key] = raw;
          }
        });
        try {
          await api("PATCH", "/assets/" + encodeURIComponent(assetId) + "/attributes", {
            type_id: a.type_id || "",
            attributes: nextAttrs,
            totp_code: a.totp_code || "",
          });
          viewAssetDetail(assetId);
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Edytuj atrybuty") : null;
      shell(h("div", { class: "stack" },
        h("div", { class: "row-actions" }, h("a", { class: "btn sm", href: "#/assets" }, "← Zasoby")),
        pageHead(asset.name, `Tag: ${asset.tag || "—"} · Kat: ${asset.category || "—"}`,
          h("span", { class: "row-actions" }, uploadBtn, dupBtn, claimBtn, graphBtn, qrBtn, barcodeBtn, protoBtn, printLabels)),
        h("section", { class: "card" },
          h("dl", { class: "dl-grid" },
            h("dt", {}, "Seryjny"), h("dd", { class: "mono" }, asset.serial || "—"),
            h("dt", {}, "Właściciel"), h("dd", {}, asset.owner || "—"),
            h("dt", {}, "Lokalizacja"), h("dd", {}, asset.location || "—"),
            h("dt", {}, "Typ CMDB"), h("dd", {}, currentType ? (currentType.name + " (" + currentType.slug + ")") : "—"),
            h("dt", {}, "Notatki"), h("dd", {}, asset.notes || "—"))),
        h("section", { class: "card" },
          h("div", { class: "row-actions" }, h("h2", {}, "Atrybuty CMDB"), editAttrsBtn),
          schemaAttrs.length
            ? table(["Klucz", "Etykieta", "Typ", "Wartość"],
              schemaAttrs.map((sa) => h("tr", {},
                h("td", { class: "mono" }, sa.key),
                h("td", {}, sa.label + (sa.required ? " *" : "")),
                h("td", { class: "muted" }, sa.data_type || "string"),
                h("td", {}, attrValues[sa.key] != null && attrValues[sa.key] !== "" ? String(attrValues[sa.key]) : "—"))),
              "Brak atrybutów.")
            : h("p", { class: "note" }, currentType
              ? "Ten typ nie ma jeszcze schematu atrybutów — dodaj je w Rejestrze zasobów → Typy CMDB."
              : "Przypisz typ CMDB („Edytuj atrybuty”), potem uzupełnij wartości.")),
        h("section", { class: "card" },
          h("h2", {}, "Relacje (CMDB)", h("span", { class: "row-actions" }, graphBtn, addRelBtn)),
          table(["Typ", "Cel", "Etykieta", ""], relations.map((r) => h("tr", {},
            h("td", { class: "mono" }, r.relation_type),
            h("td", {}, r.to_asset_id
              ? h("a", { href: "#/assets/" + encodeURIComponent(r.to_asset_id) }, r.to_asset_name || r.to_asset_id)
              : (r.to_user_email || r.to_license_name || r.to_user_id || r.to_license_id || "—")),
            h("td", { class: "muted" }, r.label || "—"),
            h("td", {}, can("operator") ? h("button", { class: "btn sm", onclick: async () => {
              try { await api("DELETE", "/assets/" + assetId + "/relations/" + r.id); viewAssetDetail(assetId); }
              catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Usuń") : null))), "Brak relacji.")),
        attachments.length > 0 ? h("section", { class: "card" },
          h("h3", {}, "Załączniki"),
          table(["Plik", "Typ", "Rozmiar", "Data", "Akcje"],
            attachments.map((a) => h("tr", {},
              h("td", {}, h("a", { href: "/api/v1/assets/" + assetId + "/attachments/" + a.id, download: a.filename }, a.filename)),
              h("td", { class: "muted" }, a.content_type),
              h("td", { class: "muted" }, (a.size_bytes / 1024).toFixed(1) + " KB"),
              h("td", { class: "muted" }, fmtDate(a.created_at)),
              h("td", {}, can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                try { await api("DELETE", "/assets/" + assetId + "/attachments/" + a.id); viewAssetDetail(assetId); } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null))
          ))) : null));
    });
  }

  function viewMyAssets() {
    return loadInto(async () => {
      const data = await api("GET", "/assets/mine").catch(() => ({ assets: [] }));
      const assets = data.assets || [];
      shell(h("div", { class: "stack" },
        pageHead("Moje zasoby", "Przypisane do konta panelu (owner_user_id)"),
        h("section", { class: "card" },
          table(["Tag", "Nazwa", "Kategoria", "Lokalizacja", "Klient"],
            assets.map((a) => h("tr", {},
              h("td", { class: "mono" }, a.tag || "—"),
              h("td", {}, h("a", { href: "#/assets/" + encodeURIComponent(a.id) }, a.name)),
              h("td", { class: "muted" }, a.category || "—"),
              h("td", { class: "muted" }, a.location || "—"),
              h("td", {}, a.tenant_name || "—"))),
            "Brak przypisanych zasobów. Operator może użyć „Przypisz do mnie” na karcie zasobu."))));
    });
  }

  function viewMyActivity() {
    return loadInto(async () => {
      const def = activityDateDefaults();
      const fromEl = h("input", { type: "date", class: "sm", value: def.from });
      const toEl = h("input", { type: "date", class: "sm", value: def.to });
      const body = h("div", { class: "stack" });
      const fmtH = (sec) => {
        const s = Math.max(0, Number(sec) || 0);
        const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
        return h + "h " + String(m).padStart(2, "0") + "m";
      };
      const renderPortal = async () => {
        const qs = "?from=" + encodeURIComponent(fromEl.value) + "&to=" + encodeURIComponent(toEl.value);
        let data = { work_time: {}, top_apps: [], top_websites: [], windows_accounts: [] };
        try { data = await api("GET", "/my-activity" + qs); } catch (e) {
          body.replaceChildren(h("section", { class: "card" }, h("p", { class: "err" }, e.message)));
          return;
        }
        const wt = data.work_time || {};
        const apps = data.top_apps || [];
        const sites = data.top_websites || [];
        body.replaceChildren(
          data.note ? h("p", { class: "note" }, data.note) : null,
          h("section", { class: "card" },
            h("h2", {}, "Czas pracy"),
            h("p", {}, "Aktywny: ", h("strong", {}, fmtH(wt.active_seconds)),
              " · Idle: ", h("strong", {}, fmtH(wt.idle_seconds))),
            h("p", { class: "muted" }, "Konta: " + ((data.windows_accounts || []).join(", ") || "—"))),
          h("section", { class: "card" },
            h("h2", {}, "Top aplikacje"),
            table(["Aplikacja", "Czas"], apps.map((a) => h("tr", {},
              h("td", {}, a.display_name || a.exe_name || "—"),
              h("td", {}, fmtH(Math.round((a.active_ms || 0) / 1000))))),
              "Brak danych.")),
          h("section", { class: "card" },
            h("h2", {}, "Top WWW"),
            table(["Host", "Wizyty", "Czas"], sites.map((s) => h("tr", {},
              h("td", { class: "mono" }, s.host || "—"),
              h("td", {}, String(s.visits || 0)),
              h("td", {}, fmtH(s.active_seconds || 0)))),
              "Brak danych.")));
      };
      fromEl.onchange = toEl.onchange = () => { renderPortal(); };
      shell(h("div", { class: "stack" },
        moduleBanner("Moja aktywność",
          "Self-service portal: czas pracy, aplikacje i WWW dla kont Windows powiązanych z Twoim loginem panelu.",
          ["Self-service", "SmartTime"],
          [h("a", { class: "btn sm", href: "#/users/podsumowanie" }, "Pełny Users")]),
        pageHead("Moja aktywność", "Zakres dat",
          h("span", { class: "row-actions" }, fromEl, toEl,
            h("button", { class: "btn sm", type: "button", onclick: () => renderPortal() }, "Odśwież"))),
        body));
      await renderPortal();
    });
  }

  function viewSygnalista(reportId) {
    return loadInto(async () => {
      if (reportId) {
        const rep = await api("GET", "/whistleblower/reports/" + encodeURIComponent(reportId)).catch(() => null);
        if (!rep) { info("Błąd", h("p", { class: "err" }, "Nie znaleziono zgłoszenia.")); return; }
        const statusBtn = can("operator") ? h("button", { class: "btn sm", onclick: async () => {
          const a = await ask("Status zgłoszenia", [
            { name: "status", label: "Status", options: [["new", "new"], ["reviewing", "reviewing"], ["closed", "closed"]], value: rep.status },
          ], "Zapisz");
          if (!a) return;
          try { await api("PATCH", "/whistleblower/reports/" + encodeURIComponent(reportId), { status: a.status }); viewSygnalista(reportId); }
          catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Zmień status") : null;
        shell(h("div", { class: "stack" },
          h("div", { class: "row-actions" }, h("a", { class: "btn sm", href: "#/sygnalista" }, "← Lista"), statusBtn),
          pageHead(rep.subject, "Status: " + (rep.status || "—") + " · " + (rep.category || "")),
          h("section", { class: "card" },
            h("p", { class: "muted" }, "Kontakt: ", rep.contact_email || "(anonimowo)", " · ", fmtDate(rep.created_at)),
            h("pre", { class: "mono", style: "white-space:pre-wrap" }, rep.body || ""))));
        return;
      }
      const [policy, reports] = await Promise.all([
        api("GET", "/whistleblower/policy").catch(() => ({})),
        api("GET", "/whistleblower/reports").catch(() => ({ reports: [] })),
      ]);
      const editPolicy = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Polityka sygnalisty", [
          { name: "title", label: "Tytuł", value: policy.title || "" },
          { name: "public_slug", label: "Slug publiczny", value: policy.public_slug || "default" },
          { name: "body_md", label: "Treść (markdown/text)", rows: 10, value: policy.body_md || "" },
          { name: "enabled", label: "Włączona (tak/nie)", value: policy.enabled === false ? "nie" : "tak" },
        ], "Zapisz");
        if (!a) return;
        try {
          await api("PUT", "/whistleblower/policy", {
            title: a.title, public_slug: a.public_slug, body_md: a.body_md,
            enabled: /^(t|y|1|tak|true)/i.test(a.enabled || "tak"),
          });
          viewSygnalista();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Edytuj politykę") : null;
      shell(h("div", { class: "stack" },
        pageHead("Sygnalista / whistleblower", "Polityka + skrzynka zgłoszeń",
          h("span", { class: "row-actions" },
            editPolicy,
            h("a", { class: "btn sm", href: "/sygnalista", target: "_blank" }, "Strona publiczna"))),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Publikacja: „Edytuj politykę” → uzupełnij treść Markdown → enabled = tak. Publiczny URL: /sygnalista (theme jak dokumentacja / WWW). Pusta treść nie zastępuje globalnej polityki."),
          h("h2", {}, policy.title || "Polityka"),
          h("p", { class: "muted" }, "URL: ", policy.public_url || "/sygnalista",
            " · slug=", policy.public_slug || "default",
            " · enabled=", String(policy.enabled !== false)),
          h("pre", { class: "mono", style: "white-space:pre-wrap;max-height:240px;overflow:auto" }, policy.body_md || "(brak — kliknij Edytuj politykę)")),
        h("section", { class: "card" },
          h("h2", {}, "Zgłoszenia"),
          table(["Data", "Temat", "Kategoria", "Status", "Kontakt"],
            (reports.reports || []).map((r) => h("tr", {},
              h("td", { class: "muted" }, fmtDate(r.created_at)),
              h("td", {}, h("a", { href: "#/sygnalista/" + encodeURIComponent(r.id) }, r.subject)),
              h("td", {}, r.category || "—"),
              h("td", {}, r.status || "—"),
              h("td", { class: "muted" }, r.contact_email || "—"))),
            "Brak zgłoszeń."))));
    });
  }

  // ---------- Offline Scanner View ----------
  function viewOfflineScanner() {
    return loadInto(async () => {
      const res = await api("GET", "/inventory/offline-scans").catch(() => ({ sessions: [] }));
      const sessions = res.sessions || [];
      let mobileScans = { scans: [] };
      try { mobileScans = await api("GET", "/inventory/mobile-scans"); } catch (_) { /* ignore */ }
      const addBarcode = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Skan kodu kreskowego (mobile inventory)", [
          { text: "Dopasowanie do assets po tag/serial. Opcjonalna etykieta audytu do porównania." },
          { name: "barcode", label: "Barcode / tag / serial", placeholder: "INV-001" },
          { name: "audit_label", label: "Etykieta audytu", placeholder: "Q4-2026" },
        ], "Zapisz");
        if (!a || !(a.barcode || "").trim()) return;
        try {
          const r = await api("POST", "/inventory/mobile-scans", { barcode: a.barcode, audit_label: a.audit_label || "" });
          info("Skan", h("p", {}, "status=" + (r.match_status || "") + " · asset=" + (r.matched_asset_id || "—")));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Barcode") : null;
      const compareBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Porównaj audyty barcode", [
          { text: "Diff zbiorów barcode: tylko A / tylko B / wspólne. Podaj etykiety albo daty." },
          { name: "audit_a", label: "Audyt A (etykieta)", placeholder: "Q3-2026" },
          { name: "audit_b", label: "Audyt B (etykieta)", placeholder: "Q4-2026" },
          { name: "from_a", label: "Od A (YYYY-MM-DD)", placeholder: "" },
          { name: "to_a", label: "Do A", placeholder: "" },
          { name: "from_b", label: "Od B", placeholder: "" },
          { name: "to_b", label: "Do B", placeholder: "" },
        ], "Porównaj");
        if (!a) return;
        const q = new URLSearchParams();
        ["audit_a", "audit_b", "from_a", "to_a", "from_b", "to_b"].forEach((k) => {
          if ((a[k] || "").trim()) q.set(k, a[k].trim());
        });
        try {
          const r = await api("GET", "/inventory/mobile-scans/compare?" + q.toString());
          const sum = r.summary || {};
          info("Porównanie audytów",
            h("p", {}, "A=" + (sum.only_a || 0) + " tylko · B=" + (sum.only_b || 0) + " tylko · wspólne=" + (sum.both || 0)),
            h("h3", {}, "Tylko A"), h("pre", { class: "mono" }, (r.only_a || []).join("\n") || "—"),
            h("h3", {}, "Tylko B"), h("pre", { class: "mono" }, (r.only_b || []).join("\n") || "—"),
            h("h3", {}, "Wspólne"), h("pre", { class: "mono" }, (r.both || []).slice(0, 80).join("\n") || "—"));
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Porównaj audyty") : null;
      let mobileAudits = { audits: [] };
      try { mobileAudits = await api("GET", "/inventory/mobile-audits"); } catch (_) { /* ignore */ }
      const addAudit = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Sesja audytu mobile", [
          { text: "Etykieta wiąże skany barcode (audit_label) i porównania Wave 8." },
          { name: "label", label: "Etykieta", placeholder: "q4-2026" },
          { name: "notes", label: "Notatki", placeholder: "Inwentaryzacja magazyn A" },
        ], "Utwórz");
        if (!a || !(a.label || "").trim()) return;
        try {
          await api("POST", "/inventory/mobile-audits", { label: a.label, notes: a.notes || "", totp_code: "" });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Sesja audytu") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Inventory · Skaner offline", "Skanuj hosty bez sieci. Pobierz skrypt PowerShell, uruchom na hoście, importuj wynik. + mobile barcode / sesje audytu.", [], []),
        pageHead("Offline Inventory Scanner", `${sessions.length} zaimportowanych`, null),
        h("section", { class: "card" },
          h("h2", {}, `Sesje audytu (${(mobileAudits.audits || []).length})`, addAudit),
          table(["Etykieta", "Skany", "Notatki", "Utworzono"],
            (mobileAudits.audits || []).map((a) => h("tr", {},
              h("td", { class: "mono" }, a.label),
              h("td", {}, String(a.scan_count || 0)),
              h("td", { class: "muted" }, a.notes || "—"),
              h("td", {}, fmtDate(a.created_at)))),
            "Brak sesji — utwórz etykietę przed skanowaniem.")),
        h("section", { class: "card" },
          h("h2", {}, `Mobile barcode (${(mobileScans.scans || []).length})`, h("span", { class: "row-actions" }, addBarcode, compareBtn)),
          table(["Czas", "Audyt", "Barcode", "Status", "Asset"],
            (mobileScans.scans || []).map((s) => h("tr", {},
              h("td", {}, fmtDate(s.created_at)),
              h("td", { class: "muted" }, s.audit_label || "—"),
              h("td", { class: "mono" }, s.barcode),
              h("td", {}, s.match_status),
              h("td", {}, s.asset_name || s.asset_tag || s.matched_asset_id || "—"))),
            "Brak skanów.")),
        h("section", { class: "card" },
          h("div", { class: "row-actions", style: "gap:1rem;padding:.5rem 0" },
            h("a", { class: "btn primary", href: "/api/v1/inventory/offline-scans/generate", download: "ArNet-OfflineScanner.ps1" }, "⬇ Pobierz skrypt PS1"),
            can("operator") ? h("label", { class: "btn", style: "cursor:pointer" },
              "⬆ Importuj wynik JSON",
              h("input", { type: "file", accept: ".json", style: "display:none", onchange: async (ev) => {
                const file = ev.target.files[0];
                if (!file) return;
                const fd = new FormData();
                fd.append("file", file);
                const text = await file.text();
                try {
                  await api("POST", "/inventory/offline-scans/import", JSON.parse(text));
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } })) : null)),
        h("section", { class: "card" },
          table(["Host", "Status", "Data importu", "Utworzony"],
            sessions.map((s) => h("tr", {},
              h("td", {}, s.source_host || "—"),
              h("td", {}, h("span", { class: "badge " + (s.status === "imported" ? "ok" : "warn") }, s.status)),
              h("td", { class: "muted" }, s.imported_at ? fmtDate(s.imported_at) : "—"),
              h("td", { class: "muted" }, fmtDate(s.created_at)))),
            "Brak sesji. Pobierz skrypt, uruchom na hoście bez sieci i zaimportuj wynik."))));
    });
  }

  // ---------- AD Connectors (LDAP sync) ----------
  function viewADBusinessCards() {
    return loadInto(async () => {
      const qInput = h("input", { placeholder: "Szukaj (sam / imię / mail)…", style: "max-width:280px" });
      const host = h("div", {});
      const paint = async () => {
        const q = (qInput.value || "").trim();
        let data = { users: [] };
        try { data = await api("GET", "/ad/users/cards" + (q ? ("?q=" + encodeURIComponent(q)) : "")); }
        catch (_) { /* ignore */ }
        host.replaceChildren(table(
          ["Nazwa", "SAM", "E-mail", "Tel", "Komórka", "Stanowisko", "Dział", "Przełożony", ""],
          (data.users || []).map((u) => h("tr", {},
            h("td", {}, u.display_name || "—"),
            h("td", { class: "mono" }, u.sam
              ? h("a", { href: userPropsHref(u.sam) }, u.sam)
              : "—"),
            h("td", {}, u.mail || u.upn || "—"),
            h("td", {}, u.telephone || "—"),
            h("td", {}, u.mobile || "—"),
            h("td", { class: "muted" }, u.title || "—"),
            h("td", { class: "muted" }, u.department || "—"),
            h("td", { class: "muted" }, u.manager_name || u.manager_dn || "—"),
            h("td", {}, u.sam ? h("a", { class: "btn sm", href: userPropsHref(u.sam) }, "Właściwości") : null))),
          "Brak użytkowników AD — zsynchronizuj konektor (pola mail/tel wypełnia sync Wave 6)."));
      };
      qInput.oninput = () => { clearTimeout(qInput._t); qInput._t = setTimeout(paint, 250); };
      await paint();
      shell(h("div", { class: "stack" },
        moduleBanner("Users · Wizytówki",
          "Karty użytkowników AD: tel / e-mail / przełożony (Wave 6).",
          ["AD", "Contact"],
          [h("a", { class: "btn sm", href: "#/users/ad-connectors" }, "Konektory AD"),
           h("a", { class: "btn sm", href: "#/users/ad-tree" }, "Drzewo AD")]),
        pageHead("Wizytówki AD", "Dane kontaktowe z synchronizacji katalogu"),
        h("section", { class: "card" },
          h("div", { class: "row-actions" }, qInput, h("button", { class: "btn sm", type: "button", onclick: paint }, "Odśwież")),
          host)));
    });
  }

  function viewADConnectors() {
    return loadInto(async () => {
      const data = await api("GET", "/ad/connectors").catch(() => ({ connectors: [] }));
      const connectors = data.connectors || [];
      const showTenant = !(state.me && state.me.tenant_id);
      const syncOne = async (c) => {
        try {
          const res = await api("POST", "/ad/connectors/" + c.id + "/sync", {});
          sessionStorage.setItem("arnet_ad_tree_rev", String(Date.now()));
          info("Synchronizacja AD zakończona", h("p", {}, "Konektor: ", c.name),
            h("p", {}, "Zaimportowano — użytkownicy: ", String(res.users), ", grupy: ", String(res.groups),
              ", członkostwa: ", String(res.memberships ?? 0), "."),
            h("p", { class: "muted" }, "Drzewo AD i powiązania DataGuard (grupy AD) korzystają z tej pamięci podręcznej."),
            h("p", { class: "row-actions" },
              h("a", { class: "btn sm primary", href: "#/users/ad-tree" }, "Otwórz drzewo AD"),
              h("button", { class: "btn sm", type: "button", onclick: () => render() }, "Odśwież konektory")));
          render();
        } catch (e) { info("Błąd synchronizacji", h("p", { class: "err" }, e.message)); }
      };
      const errSnippet = (msg) => {
        if (!msg) return "—";
        const short = msg.length > 48 ? msg.slice(0, 45) + "…" : msg;
        return h("span", { class: "err", title: msg }, short);
      };
      const addBtn = can("admin") ? h("button", { class: "btn primary", onclick: async () => {
        const tenants = (await api("GET", "/clients").catch(() => ({ clients: [] }))).clients || [];
        const tOpts = tenants.map((t) => [t.id, t.name]);
        const a = await ask("Nowy konektor AD", [
          { name: "tenant_id", label: "Klient", options: tOpts, value: state.contextTenant || (tOpts[0] && tOpts[0][0]) },
          { name: "name", label: "Nazwa", placeholder: "DC główny" },
          { name: "host", label: "Host LDAP", placeholder: "dc.example.local" },
          { name: "port", label: "Port", placeholder: "636" },
          { name: "use_tls", label: "TLS", options: [["true", "Tak (LDAPS/StartTLS)"], ["false", "Nie"]] },
          { name: "bind_dn", label: "Bind DN", placeholder: "CN=svc,OU=Service,DC=example,DC=local" },
          { name: "secret", label: "Hasło bind", type: "password" },
          { name: "base_dn", label: "Base DN", placeholder: "DC=example,DC=local" },
        ], "Utwórz");
        if (!a) return;
        try {
          await api("POST", "/ad/connectors", {
            tenant_id: a.tenant_id, name: a.name, host: a.host,
            port: Number(a.port) || 636, use_tls: a.use_tls !== "false",
            bind_dn: a.bind_dn, secret: a.secret, base_dn: a.base_dn,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Konektor") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Users · Konektory AD", "Synchronizacja użytkowników i grup przez LDAP/LDAPS (bez GPO push).", ["LDAP", "AD"], [
          h("a", { class: "btn sm", href: "#/users/ad-tree" }, "Drzewo AD"),
          h("a", { class: "btn sm", href: "#/users/ad-rsop" }, "RSoP"),
        ]),
        pageHead("Konektory Active Directory", String(connectors.length), addBtn),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Synchronizacja jest jednokierunkowa (odczyt LDAP/LDAPS). Po „Synchronizuj teraz” odśwież widok Drzewo AD, aby zobaczyć nowe grupy i członków."),
          table(["Nazwa", ...(showTenant ? ["Klient"] : []), "Włączony", "Host", "Base DN", "Ostatnia synchronizacja", "Ostatni błąd", "Akcje"],
            connectors.map((c) => h("tr", {},
              h("td", {}, c.name),
              ...(showTenant ? [h("td", { class: "muted" }, c.tenant || "—")] : []),
              h("td", {}, c.enabled === false ? h("span", { class: "badge" }, "nie") : h("span", { class: "badge ok" }, "tak")),
              h("td", { class: "mono" }, `${c.host}:${c.port}${c.use_tls ? " TLS" : ""}`),
              h("td", { class: "mono muted", style: "font-size:.85em" }, c.base_dn || "—"),
              h("td", { class: "muted" }, c.last_sync_at ? fmtDate(c.last_sync_at) : "—"),
              h("td", {}, errSnippet(c.last_error)),
              h("td", { class: "row-actions" },
                can("admin") ? h("button", { class: "btn sm primary", onclick: () => syncOne(c), disabled: c.enabled === false ? true : null, title: c.enabled === false ? "Konektor wyłączony" : "POST /ad/connectors/{id}/sync" }, "Synchronizuj teraz") : null,
                can("admin") ? h("button", { class: "btn sm danger", onclick: async () => {
                  if (!confirm("Usunąć konektor " + c.name + " i zsynchronizowane obiekty AD?")) return;
                  try { await api("DELETE", "/ad/connectors/" + c.id); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            "Brak konektorów — dodaj połączenie LDAP i uruchom synchronizację."))));
    });
  }

  // ---------- AD RSoP / local policy (gpresult, LGPO-style registry) ----------
  function viewADRsop() {
    return loadInto(async () => {
      const [rsopRes, tplRes] = await Promise.all([
        api("GET", "/ad/rsop").catch(() => ({ agents: [] })),
        api("GET", "/ad/local-policy/templates").catch(() => ({ templates: [] })),
      ]);
      const agents = rsopRes.agents || [];
      const templates = tplRes.templates || [];
      const tplOpts = [["", "— wybierz szablon —"]].concat(
        templates.map((t) => [t.id, t.name + (t.tenant_id ? "" : " (globalny)")]),
      );
      const collectOne = async (agentId, hostname) => {
        try {
          const res = await api("POST", "/agents/" + agentId + "/rsop/collect", { totp_code: "", scope: "both" });
          info("Zlecono zbieranie RSoP", h("p", {}, "Host: ", hostname), h("p", { class: "mono muted" }, "command_id: ", res.command_id),
            h("p", { class: "muted" }, "Wynik pojawi się po wykonaniu komendy collect_gpresult przez agenta (Windows, gpresult /X)."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      };
      const applyTpl = async (agentId, hostname) => {
        const a = await ask("Zastosuj politykę lokalną", [
          { name: "template_id", label: "Szablon", options: tplOpts },
          { text: "Zapis w rejestrze HKLM/HKCU na hoście — bez zapisu na kontrolerze domeny." },
        ], "Wyślij");
        if (!a || !a.template_id) return;
        try {
          const res = await api("POST", "/agents/" + agentId + "/local-policy/apply", {
            totp_code: "", template_id: a.template_id,
          });
          info("Zlecono apply_local_policy", h("p", {}, "Host: ", hostname),
            h("p", { class: "mono muted" }, res.command_id || "—"));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      };
      const showDetail = (row) => {
        const sum = row.summary || {};
        const comp = (sum.computer && sum.computer.gpos) || [];
        const user = (sum.user && sum.user.gpos) || [];
        info("RSoP — " + row.hostname,
          h("p", { class: "muted" }, "Ostatnie zbieranie: ", row.collected_at ? fmtDate(row.collected_at) : "brak"),
          h("h4", {}, "Computer GPO (", String(row.computer_gpos ?? comp.length), ")"),
          comp.length ? h("ul", {}, ...comp.map((g) => h("li", { class: "mono" }, g.name || "—"))) : h("p", { class: "muted" }, "—"),
          h("h4", {}, "User GPO (", String(row.user_gpos ?? user.length), ")"),
          user.length ? h("ul", {}, ...user.map((g) => h("li", { class: "mono" }, g.name || "—"))) : h("p", { class: "muted" }, "—"),
          row.log_excerpt ? h("details", {}, h("summary", {}, "Fragment logu"), h("pre", { class: "mono", style: "max-height:200px;overflow:auto" }, row.log_excerpt)) : null);
      };
      shell(h("div", { class: "stack" },
        moduleBanner("Users · RSoP", "Inwentaryzacja Group Policy (gpresult) i lokalne ustawienia rejestru/LGPO na agentach Windows — bez zapisu na DC.", ["AD", "GPO"], [
          h("a", { class: "btn sm", href: "#/users/ad-connectors" }, "Konektory AD"),
        ]),
        pageHead("RSoP i polityka lokalna", `${agents.length} hostów w zakresie`, null),
        h("section", { class: "card" },
          h("p", { class: "note" }, "„Zbierz RSoP” kolejkuje komendę ",
            h("code", {}, "collect_gpresult"), " (gpresult /X, podsumowanie JSON). „Szablon” wysyła ",
            h("code", {}, "apply_local_policy"), " — m.in. PAC proxy w HKLM, opcjonalnie Deny_Write USB (jak DataGuard)."),
          table(["Host", "Ostatnie RSoP", "GPO komp.", "GPO user", "Akcje"],
            agents.map((row) => h("tr", {},
              h("td", { class: "mono" }, row.hostname),
              h("td", { class: "muted" }, row.collected_at ? fmtDate(row.collected_at) : "—"),
              h("td", {}, String(row.computer_gpos ?? 0)),
              h("td", {}, String(row.user_gpos ?? 0)),
              h("td", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: () => collectOne(row.agent_id, row.hostname) }, "Zbierz RSoP") : null,
                row.collected_at ? h("button", { class: "btn sm", type: "button", onclick: () => showDetail(row) }, "Szczegóły") : null,
                can("operator") && templates.length ? h("button", { class: "btn sm", type: "button", onclick: () => applyTpl(row.agent_id, row.hostname) }, "Szablon") : null))),
            "Brak agentów w zakresie.")),
        h("section", { class: "card" },
          h("h2", {}, "Szablony polityki lokalnej"),
          templates.length === 0 ? h("p", { class: "muted" }, "Brak szablonów (migracja 00052 seeduje arnet-baseline).") :
            table(["Nazwa", "Opis", "Zakres"],
              templates.map((t) => h("tr", {},
                h("td", {}, t.name),
                h("td", { class: "muted" }, t.description || "—"),
                h("td", {}, t.tenant_id ? h("span", { class: "badge" }, "tenant") : h("span", { class: "badge ok" }, "globalny"))))))));
    });
  }

  // ---------- AD Tree View ----------
  function viewADTree() {
    return loadInto(async () => {
      const treeRev = sessionStorage.getItem("arnet_ad_tree_rev");
      const ouMode = (location.hash || "").includes("mode=ou") || sessionStorage.getItem("arnet_ad_ou") === "1";
      const res = await api("GET", "/ad/tree" + (ouMode ? "?mode=ou" : "")).catch(() => ({ groups: [], ous: [] }));
      if (treeRev) sessionStorage.removeItem("arnet_ad_tree_rev");
      const groups = res.groups || [];
      const ous = res.ous || [];
      const headActions = h("span", { class: "row-actions" },
        h("button", { class: "btn sm" + (ouMode ? " active" : ""), type: "button", onclick: () => {
          sessionStorage.setItem("arnet_ad_ou", ouMode ? "0" : "1");
          render();
        } }, ouMode ? "Widok: grupy" : "Widok: OU"),
        h("button", { class: "btn sm primary", type: "button", onclick: () => render(), title: "Ponowne GET /ad/tree" }, "Odśwież drzewo"),
        h("a", { class: "btn sm", href: "#/users/ad-connectors" }, "Konektory AD"));
      const ouCards = ouMode && ous.length ? h("div", { class: "stack" }, ...ous.map((o) => h("section", { class: "card dense" },
        h("h3", {}, "OU · " + (o.name || "—")),
        h("div", { class: "mono muted small" }, o.dn || ""),
        h("p", { class: "muted" }, "Parent: " + (o.parent_dn || "—")),
        table(["Grupa", "Członków"], (o.groups || []).map((g) => h("tr", {},
          h("td", {}, g.name || "—"),
          h("td", {}, String((g.members || []).length)))), "Brak grup w OU.")))) : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Users · Drzewo AD", "Grupy i OU z DN (parent_dn) — synchronizacja LDAP.", ["OU", "Groups"], [
          h("a", { class: "btn sm", href: "#/users/ad-connectors" }, "Konektory AD"),
          h("a", { class: "btn sm", href: "#/users/ad-rsop" }, "RSoP"),
        ]),
        pageHead(ouMode ? "Active Directory — drzewo OU" : "Active Directory — drzewo grup",
          ouMode ? (ous.length + " OU") : (groups.length + " grup"), headActions),
        treeRev ? h("p", { class: "note" }, "Właśnie zakończono synchronizację LDAP — poniżej aktualna pamięć podręczna z bazy panelu.") : null,
        ouCards,
        (!ouMode && groups.length === 0) ? h("section", { class: "card" }, h("p", { class: "muted" }, "Brak danych. Skonfiguruj konektor AD i wykonaj synchronizację.")) : null,
        !ouMode ? h("div", { class: "stack" }, ...groups.map((g) => h("section", { class: "card" },
          h("h3", {}, g.name, h("span", { class: "muted", style: "font-weight:normal;font-size:.85em;margin-left:.5rem" }, "(" + g.connector + ")")),
          h("div", { class: "mono muted", style: "font-size:.8em;margin-bottom:.5rem" }, g.dn),
          g.parent_dn ? h("p", { class: "muted small" }, "parent_dn: " + g.parent_dn) : null,
          (g.members || []).length > 0 ? table(["SAM", "UPN", "Wyświetlana nazwa", "Włączony"],
            (g.members || []).map((u) => h("tr", {},
              h("td", { class: "mono" }, u.sam), h("td", { class: "muted" }, u.upn),
              h("td", {}, u.display_name),
              h("td", {}, u.enabled ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge" }, "nie")))),
            "Brak członków.") : h("p", { class: "muted" }, "Brak członków w tej grupie.")))) : null));
    });
  }

  // ---------- SmartTime Productivity Trend ----------
  function viewProductivityTrend() {
    return loadInto(async () => {
      const qs = new URLSearchParams(location.hash.split("?")[1] || "");
      const days = Number(qs.get("days") || 30);
      const acct = activityAccountParam();
      const acctSel = await activityAccountSelect(() => {
        const nq = new URLSearchParams(location.hash.split("?")[1] || "");
        nq.set("days", String(days));
        location.hash = "#/users/productywnosc-trend?" + nq.toString();
        render();
      });
      const trendQS = "days=" + days + (acct ? "&account=" + encodeURIComponent(acct) : "");
      const res = await api("GET", "/activity/productivity-trend?" + trendQS).catch(() => ({ trend: [] }));
      const trend = res.trend || [];
      const dayBtns = [7, 14, 30, 90].map((d) => {
        const href = "#/users/productywnosc-trend?days=" + d + (acct ? "&account=" + encodeURIComponent(acct) : "");
        return h("a", { class: "btn sm" + (days === d ? " active" : ""), href }, d + " dni");
      });
      const avg = trend.length
        ? trend.reduce((s, p) => s + (Number(p.productive_pct != null ? p.productive_pct : p.avg_score) || 0), 0) / trend.length
        : 0;
      const dayCells = trend.map((p) => {
        const score = Number(p.productive_pct != null ? p.productive_pct : p.avg_score) || 0;
        return {
          day: p.day,
          value: score.toFixed(0) + "%",
          title: p.day + " · " + (Number(p.total_hours) || 0).toFixed(1) + " h · " + score.toFixed(1) + "%",
          cls: score >= 70 ? "ok" : score >= 40 ? "" : "hot",
        };
      });
      shell(h("div", { class: "stack" },
        moduleBanner("Users · SmartTime Trend", "Score produktywności (reguły × usage) per dzień · filtr użytkownika Windows.",
          ["Score", "Per user", "Legenda"],
          [h("a", { class: "btn sm", href: "#/users/produktywnosc" }, "Kategorie")]),
        pageHead("Trend produktywności",
          `Ostatnie ${days} dni` + (acct ? " · " + fmtAccountLabel(acct) : ""),
          h("span", { class: "row-actions" }, ...dayBtns)),
        nextSteps("Co dalej", "Uzupełnij reguły w Produktywności albo eksportuj productivity_summary z Raportów."),
        h("div", { class: "row-actions" }, h("label", {}, "Użytkownik ", acctSel)),
        h("div", { class: "kpis" },
          kpi("Dni", String(trend.length), "z danymi", "ok"),
          kpi("Śr. score", avg ? avg.toFixed(1) + "%" : "—", "produktywne", avg >= 50 ? "ok hero" : "warn hero")),
        h("section", { class: "card" },
          h("h2", {}, "Mapa dni"),
          dayGrid(dayCells),
          h("div", { class: "st-prod-legend" },
            h("span", {}, h("i", { class: "ok" }), "≥70%"),
            h("span", {}, h("i", { class: "neu" }), "40–69%"),
            h("span", {}, h("i", { class: "bad" }), "<40%"))),
        h("section", { class: "card" },
          trend.length === 0 ? h("p", { class: "muted" }, "Brak danych dla wybranego zakresu.") :
            h("div", { class: "chart-container", style: "overflow-x:auto" },
              h("table", { class: "data-table", style: "width:100%" },
                h("thead", {}, h("tr", {},
                  h("th", {}, "Dzień"), h("th", {}, "Godz. aktywne"), h("th", {}, "Produktywne %"), h("th", {}, "Pasek"))),
                h("tbody", {}, ...trend.map((p) => {
                  const score = Number(p.productive_pct != null ? p.productive_pct : p.avg_score) || 0;
                  const hours = Number(p.total_hours) || 0;
                  const scoreClass = score >= 70 ? "ok" : score >= 40 ? "warn" : "err";
                  const stacked = {
                    productive: Math.max(0, score),
                    unproductive: Math.max(0, 100 - score),
                    neutral: 0, unclassified: 0,
                  };
                  return h("tr", {},
                    h("td", { class: "mono" }, p.day),
                    h("td", {}, hours.toFixed(1) + " h"),
                    h("td", {}, h("span", { class: "badge " + scoreClass }, score.toFixed(1))),
                    h("td", { style: "min-width:160px" }, prodBar(stacked, { hideLegend: true })));
                })))))));
    });
  }

  // ---------- HelpDesk Categories ----------
  function viewHDFields() {
    return loadInto(async () => {
      const data = await api("GET", "/helpdesk/ticket-fields").catch(() => ({ fields: [] }));
      const fields = data.fields || [];
      const addBtn = can("operator") ? h("button", { class: "btn primary", type: "button", onclick: async () => {
        const a = await ask("Nowe pole ticketu", [
          { name: "field_key", label: "Klucz *", placeholder: "lokalizacja" },
          { name: "label", label: "Etykieta *", placeholder: "Lokalizacja" },
          { name: "field_type", label: "Typ", options: [
            ["text", "text"], ["number", "number"], ["select", "select"], ["bool", "bool"], ["date", "date"],
          ], value: "text" },
          { name: "options", label: "Opcje select (csv)", placeholder: "A,B,C" },
          { name: "required", label: "Wymagane", options: [["false", "Nie"], ["true", "Tak"]], value: "false" },
          totpField,
        ], "Dodaj");
        if (!a || !a.field_key || !a.label) return;
        try {
          await api("POST", "/helpdesk/ticket-fields", {
            field_key: a.field_key, label: a.label, field_type: a.field_type || "text",
            options: (a.options || "").split(",").map((x) => x.trim()).filter(Boolean),
            required: a.required === "true",
            totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Pole") : null;
      hdShell("pola", "Pola własne ticketów", `Definicje: ${fields.length}`,
        h("div", { class: "row-actions" }, addBtn, hdSeedDefaultsBtn()),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Schemat pól per tenant/Atlas. Wartości edytujesz na karcie ticketa."),
          table(["Klucz", "Etykieta", "Typ", "Wymagane", "Opcje"],
            fields.map((f) => h("tr", {},
              h("td", { class: "mono" }, f.field_key),
              h("td", {}, f.label),
              h("td", {}, f.field_type || "text"),
              h("td", {}, f.required ? "tak" : "nie"),
              h("td", { class: "muted" }, Array.isArray(f.options) ? f.options.join(", ") : "—"))),
            "Brak pól — dodaj pierwsze.")));
    });
  }

  function viewHDSubstitutions() {
    return loadInto(async () => {
      const [subsRes, usersRes] = await Promise.all([
        api("GET", "/helpdesk/substitutions").catch(() => ({ substitutions: [] })),
        api("GET", "/users").catch(() => ({ users: [] })),
      ]);
      const list = subsRes.substitutions || [];
      const users = (usersRes.users || []).filter((u) => u.role === "admin" || u.role === "operator" || u.role === "client");
      const userOpts = users.map((u) => [u.id, (u.email || u.name || u.id) + " · " + (u.role || "")]);
      const addBtn = can("operator") ? h("button", { class: "btn primary", type: "button", onclick: async () => {
        if (userOpts.length < 2) { info("Użytkownicy", h("p", {}, "Potrzeba co najmniej dwóch kont panelu.")); return; }
        const a = await ask("Nowe zastępstwo", [
          { name: "user_id", label: "Nieobecny", options: userOpts },
          { name: "substitute_user_id", label: "Zastępca", options: userOpts },
          { name: "starts_at", label: "Od (ISO opcjonalnie)", placeholder: "2026-12-08T00:00:00Z" },
          { name: "ends_at", label: "Do (ISO opcjonalnie)", placeholder: "2026-12-15T23:59:59Z" },
          totpField,
        ], "Dodaj");
        if (!a || !a.user_id || !a.substitute_user_id) return;
        try {
          await api("POST", "/helpdesk/substitutions", {
            user_id: a.user_id, substitute_user_id: a.substitute_user_id,
            starts_at: a.starts_at || "", ends_at: a.ends_at || "",
            totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Zastępstwo") : null;
      hdShell("zastepstwa", "Zastępstwa", `Aktywne wpisy: ${list.length}`,
        h("div", { class: "row-actions" }, addBtn),
        h("section", { class: "card" },
          h("p", { class: "note" }, "Przy przypisaniu ticketa do nieobecnego operatora panel automatycznie przekierowuje na zastępcę (jeśli zakres dat aktywny)."),
          table(["Nieobecny", "Zastępca", "Od", "Do", "Utworzono", ""],
            list.map((s) => h("tr", {},
              h("td", {}, s.user_email || s.user_id),
              h("td", {}, s.substitute_email || s.substitute_user_id),
              h("td", { class: "muted" }, fmtDate(s.starts_at)),
              h("td", { class: "muted" }, s.ends_at ? fmtDate(s.ends_at) : "—"),
              h("td", { class: "muted" }, fmtDate(s.created_at)),
              h("td", {}, can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                const a = await ask("Usuń zastępstwo", [{ text: (s.user_email || "") + " → " + (s.substitute_email || "") }, totpField], "Usuń");
                if (!a) return;
                try {
                  await api("DELETE", "/helpdesk/substitutions/" + encodeURIComponent(s.id), { totp_code: a.totp_code || "" });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null))),
            "Brak zastępstw.")));
    });
  }

  function viewHDCategories() {
    return loadInto(async () => {
      const res = await api("GET", "/helpdesk/categories").catch(() => ({ categories: [] }));
      const cats = res.categories || [];
      const users = await api("GET", "/users").catch(() => ({ users: [] }));
      const userOpts = (users.users || []).map((u) => [u.id, (u.display_name || u.email) + " (" + u.role + ")"]);
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Nowa kategoria HD", [
          { name: "name", label: "Nazwa" },
          { name: "description", label: "Opis" },
        ], "Utwórz");
        if (!a) return;
        try { await api("POST", "/helpdesk/categories", { name: a.name, description: a.description }); render(); }
        catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Nowa kategoria") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("HelpDesk · Kategorie", "Kategorie zgłoszeń i przypisanie pracowników.", [], []),
        pageHead("Kategorie zgłoszeń HD", `${cats.length} kategorii`, h("span", { class: "row-actions" }, addBtn, hdSeedDefaultsBtn())),
        h("section", { class: "card" },
          table(["Nazwa", "Opis", "Personel", "Akcje"],
            cats.map((c) => h("tr", {},
              h("td", {}, c.name),
              h("td", { class: "muted" }, c.description || "—"),
              h("td", { class: "muted", id: "staff-" + c.id }, "…"),
              h("td", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  const staff = await api("GET", "/helpdesk/categories/" + c.id + "/staff").catch(() => ({ staff: [] }));
                  const selected = new Set((staff.staff || []).map((s) => s.user_id));
                  const a = await ask("Personel — " + c.name, [
                    { text: "Zaznacz ID użytkowników (przecinki) spośród: " + userOpts.map((o) => o[1]).slice(0, 8).join("; ") },
                    { name: "user_ids", label: "User IDs", placeholder: [...selected].join(",") || "uuid,uuid", value: [...selected].join(",") },
                    totpField,
                  ], "Zapisz");
                  if (!a) return;
                  const ids = String(a.user_ids || "").split(",").map((x) => x.trim()).filter(Boolean);
                  try {
                    await api("PUT", "/helpdesk/categories/" + c.id + "/staff", { user_ids: ids, totp_code: a.totp_code || "" });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Personel") : null,
                can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                  if (!confirm("Usunąć kategorię " + c.name + "?")) return;
                  try { await api("DELETE", "/helpdesk/categories/" + c.id); render(); } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            "Brak kategorii."))));
      for (const c of cats) {
        api("GET", "/helpdesk/categories/" + c.id + "/staff").then((s) => {
          const el = document.getElementById("staff-" + c.id);
          if (el) el.textContent = (s.staff || []).map((x) => x.email).join(", ") || "—";
        }).catch(() => {});
      }
    });
  }

  function viewDataGuardACLs() {
    return loadInto(async () => {
      const data = await api("GET", "/dataguard/acls").catch(() => ({ acls: [] }));
      const adGroups = await api("GET", "/ad/groups").catch(() => ({ groups: [] }));
      const groupOpts = [["", "— bez grupy AD —"], ...(adGroups.groups || []).map((g) => [g.id, g.name])];
      const acls = data.acls || [];
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const clients = await api("GET", "/clients").catch(() => ({ clients: [] }));
        const agents = await api("GET", "/agents?limit=500").catch(() => ({ agents: [] }));
        const tenantOpts = [["", "— klient —"], ...(clients.clients || []).map((c) => [c.id, c.name])];
        const agentOpts = [["", "— cały zakres (bez hosta) —"], ...(agents.agents || []).filter((x) => x.status !== "revoked").map((x) => [x.id, x.hostname + (x.client ? " · " + x.client : "")])];
        const a = await ask("Nowe ACL DataGuard", [
          { name: "tenant_id", label: "Klient", options: tenantOpts },
          { name: "ad_group_id", label: "Grupa AD (opcjonalnie)", options: groupOpts },
          { name: "agent_id", label: "Host (opcjonalnie)", options: agentOpts },
          { name: "path_prefix", label: "Path prefix (audyt + NTFS)", placeholder: "E:\\USB\\" },
          { name: "deny_paths", label: "Deny paths (przecinki)", placeholder: "\\\\share\\secret, D:\\Private" },
          { name: "principal_type", label: "Typ", options: [["user", "user"], ["group", "group"], ["sid", "sid"], ["ad_group", "ad_group"]], value: "user" },
          { name: "principal", label: "Principal (user/SID/grupa)", placeholder: "DOMAIN\\user — puste gdy wybrano grupę AD" },
          { name: "can_read", label: "Read (tak/nie)", value: "tak" },
          { name: "can_write", label: "Write (tak/nie)", value: "nie" },
          { name: "can_execute", label: "Execute (tak/nie)", value: "nie" },
          { name: "apply_on_logon", label: "Stosuj przy logowaniu (activity)", options: [["no", "Nie"], ["yes", "Tak — push ACL gdy sesja konta"]], value: "no" },
          totpField,
        ], "Zapisz");
        if (!a) return;
        const yn = (v) => /^(t|y|1|tak|true)/i.test(v || "");
        try {
          const deny = (a.deny_paths || "").split(",").map((x) => x.trim()).filter(Boolean);
          await api("POST", "/dataguard/acls", {
            tenant_id: a.tenant_id || state.contextTenant || "",
            ad_group_id: a.ad_group_id || "", agent_id: a.agent_id || "",
            path_prefix: a.path_prefix || "", deny_paths: deny,
            principal_type: a.principal_type, principal: a.principal,
            can_read: yn(a.can_read), can_write: yn(a.can_write), can_execute: yn(a.can_execute),
            apply_on_logon: a.apply_on_logon === "yes",
            totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ ACL") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("DataGuard · ACL", "R/W/X per principal/grupa AD/host. path_prefix → audyt + NTFS (icacls, agent ≥ 0.13.4).", ["ACL", "USB", "AD", "NTFS"], [h("a", { class: "btn sm", href: "#/dataguard" }, "DataGuard")]),
        pageHead("ACL R/W/X", String(acls.length), addBtn),
        h("section", { class: "card" },
          table(["Principal", "Typ", "Host", "Path", "Deny", "R", "W", "X", "Logon", ""],
            acls.map((a) => h("tr", {},
              h("td", { class: "mono" }, a.principal),
              h("td", {}, a.principal_type),
              h("td", { class: "muted" }, a.agent_hostname || "—"),
              h("td", { class: "mono small" }, a.path_prefix || "—"),
              h("td", { class: "mono small" }, Array.isArray(a.deny_paths) && a.deny_paths.length ? a.deny_paths.join(", ") : "—"),
              h("td", {}, a.can_read ? "✓" : "—"),
              h("td", {}, a.can_write ? "✓" : "—"),
              h("td", {}, a.can_execute ? "✓" : "—"),
              h("td", {}, a.apply_on_logon ? h("span", { class: "badge ok" }, "tak") : "—"),
              h("td", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  const f = await ask("Edytuj ACL", [
                    { name: "can_read", label: "Read", options: [["yes", "Tak"], ["no", "Nie"]], value: a.can_read ? "yes" : "no" },
                    { name: "can_write", label: "Write", options: [["yes", "Tak"], ["no", "Nie"]], value: a.can_write ? "yes" : "no" },
                    { name: "can_execute", label: "Execute", options: [["yes", "Tak"], ["no", "Nie"]], value: a.can_execute ? "yes" : "no" },
                    { name: "apply_on_logon", label: "Stosuj przy logowaniu", options: [["no", "Nie"], ["yes", "Tak"]], value: a.apply_on_logon ? "yes" : "no" },
                  ], "Zapisz");
                  if (!f) return;
                  try {
                    await api("PATCH", "/dataguard/acls/" + encodeURIComponent(a.id), {
                      can_read: f.can_read === "yes", can_write: f.can_write === "yes",
                      can_execute: f.can_execute === "yes", apply_on_logon: f.apply_on_logon === "yes",
                    });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Edytuj") : null,
                can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                  try { await api("DELETE", "/dataguard/acls/" + a.id); render(); } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            "Brak ACL."))));
    });
  }

  function viewMobileDevices() {
    return loadInto(async () => {
      const [data, tokData] = await Promise.all([
        api("GET", "/mobile/devices").catch(() => ({ devices: [] })),
        can("admin") ? api("GET", "/mobile/enrollment-tokens").catch(() => ({ tokens: [] })) : Promise.resolve({ tokens: [] }),
      ]);
      const devices = data.devices || [];
      const mobTokens = tokData.tokens || [];
      const queueCmd = async (d, kind) => {
        const label = kind === "wipe" ? "Wymazanie danych" : kind === "lock" ? "Zablokuj ekran" : "Odblokuj ekran";
        if (kind === "wipe" && !confirm("Wymazanie zdalne (wipe) — kontynuować dla " + d.device_id + "?")) return;
        if (kind === "lock" && !confirm("Zablokować ekran urządzenia " + d.device_id + "?")) return;
        try {
          await api("POST", "/mobile/devices/" + d.id + "/commands", { kind, message: "Z panelu operatorskiego" });
          info(label, h("p", {}, "Komenda dodana do kolejki. Urządzenie wykona ją przy następnym heartbeat (publicznym lub z sesji panelu)."));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      };
      const showTenant = !(state.me && state.me.tenant_id);
      const headers = ["Status", "Nazwa / ID", ...(showTenant ? ["Klient"] : []), "Platforma", "Model", "OS", "Agent", "Inventarz", "Ostatnio", "Akcje"];
      const addBtn = can("operator") ? h("button", { class: "btn primary", onclick: async () => {
        const a = await ask("Zarejestruj urządzenie mobilne", [
          { name: "device_id", label: "Device ID", placeholder: "android-…" },
          { name: "friendly_name", label: "Nazwa wyświetlana", placeholder: "Telefon Jana" },
          { name: "platform", label: "Platforma", options: [["android", "Android"], ["ios", "iOS"], ["other", "Inna"]], value: "android" },
          { name: "model", label: "Model", placeholder: "Pixel 8" },
          { name: "os_version", label: "OS", placeholder: "14" },
          { name: "agent_version", label: "Wersja agenta", placeholder: "0.1.0" },
          { name: "serial", label: "Numer seryjny (meta)", placeholder: "opcjonalnie" },
        ], "Zapisz");
        if (!a) return;
        const meta = {};
        if (a.friendly_name) meta.friendly_name = a.friendly_name;
        if (a.serial) meta.serial = a.serial;
        try {
          await api("POST", "/mobile/devices", {
            device_id: a.device_id, platform: a.platform, model: a.model,
            os_version: a.os_version, agent_version: a.agent_version, meta,
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Urządzenie") : null;
      const metaLine = (d) => {
        const m = d.meta || {};
        const parts = [m.serial, m.imei, m.owner].filter(Boolean);
        return parts.length ? parts.join(" · ") : "—";
      };
      shell(h("div", { class: "stack" },
        moduleBanner("Mobile · MDM", "Rejestr urządzeń, tokeny arnet-mob-…, lock/wipe/unlock. Companion Kotlin: katalog agent-android/ w monorepo (listing Play poza hostingiem).", ["Android", "MDM"], []),
        pageHead("Urządzenia mobilne", String(devices.length), addBtn),
        can("admin") ? h("section", { class: "card" },
          h("h2", {}, "Tokeny rejestracji mobilnej"),
          h("p", { class: "muted" }, "Rejestracja bez logowania do panelu: POST /api/v1/mobile/public/enroll z enrollment_token."),
          h("button", { class: "btn sm primary", onclick: async () => {
            const tenants = (await api("GET", "/clients").catch(() => ({ clients: [] }))).clients || [];
            const tOpts = tenants.map((t) => [t.id, t.name]);
            const a = await ask("Token mobilny", [
              { name: "tenant_id", label: "Klient", options: tOpts, value: state.contextTenant || (tOpts[0] && tOpts[0][0]) },
              { name: "description", label: "Opis", placeholder: "Telefon magazyn" },
              { name: "ttl_hours", label: "Ważność (h)", placeholder: "48" },
              totpField,
            ], "Generuj");
            if (!a) return;
            try {
              const res = await api("POST", "/mobile/enrollment-tokens", {
                tenant_id: a.tenant_id, description: a.description,
                ttl_hours: Number(a.ttl_hours) || 48, totp_code: a.totp_code,
              });
              info("Token mobilny", h("p", {}, "Skopiuj teraz — ważny do ", fmtDate(res.expires_at)),
                h("div", { class: "secret mono" }, res.token));
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Generuj token"),
          table(["Utworzono", "Klient", "Opis", "Wygasa", "Status", ""],
            mobTokens.map((t) => {
              const expired = new Date(t.expires_at) < new Date();
              const st = t.revoked_at ? "unieważniony" : t.used_at ? "użyty" : expired ? "wygasł" : "aktywny";
              return h("tr", {},
                h("td", {}, fmtDate(t.created_at)),
                h("td", {}, t.tenant),
                h("td", {}, t.description || "—"),
                h("td", {}, fmtDate(t.expires_at)),
                h("td", {}, h("span", { class: "badge" }, st)),
                h("td", {}, !t.revoked_at && !t.used_at && !expired ? h("button", { class: "btn sm danger", onclick: async () => {
                  const a = await ask("Unieważnij", [totpField], "Unieważnij");
                  if (!a) return;
                  try { await api("POST", "/mobile/enrollment-tokens/" + t.id + "/revoke", { totp_code: a.totp_code }); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Unieważnij") : null));
            }), "Brak tokenów.")) : null,
        h("section", { class: "card" },
          table(headers,
            devices.map((d) => h("tr", {},
              h("td", {}, d.online ? h("span", { class: "badge ok" }, "online") : h("span", { class: "badge" }, "offline")),
              h("td", {},
                h("div", {}, d.device_name || "—"),
                h("div", { class: "mono muted", style: "font-size:.8em" }, d.device_id)),
              ...(showTenant ? [h("td", { class: "muted" }, d.tenant || "—")] : []),
              h("td", {}, d.platform),
              h("td", {}, d.model || "—"),
              h("td", {}, d.os_version || "—"),
              h("td", { class: "muted" }, d.agent_version || "—"),
              h("td", { class: "muted", style: "font-size:.85em" }, metaLine(d)),
              h("td", { class: "muted" }, fmtDate(d.last_seen_at)),
              h("td", { class: "row-actions" },
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  try {
                    await api("POST", "/mobile/devices/heartbeat", { device_id: d.device_id, tenant_id: d.tenant_id });
                    render();
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Heartbeat") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: () => queueCmd(d, "lock") }, "Zablokuj") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: () => queueCmd(d, "unlock") }, "Odblokuj") : null,
                can("operator") ? h("button", { class: "btn sm warn", onclick: () => queueCmd(d, "wipe") }, "Wymazaj") : null,
                can("operator") ? h("button", { class: "btn sm", onclick: async () => {
                  try {
                    const res = await api("GET", "/mobile/devices/" + d.id + "/commands");
                    const cmds = res.commands || [];
                    info("Historia komend — " + d.device_id,
                      cmds.length ? table(["Rodzaj", "Status", "Utworzono", "Wynik"],
                        cmds.map((c) => h("tr", {},
                          h("td", {}, c.kind),
                          h("td", {}, c.status),
                          h("td", { class: "muted" }, fmtDate(c.created_at)),
                          h("td", { class: "muted" }, c.result_message || "—"))), "Brak.") : h("p", { class: "muted" }, "Brak komend."));
                  } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Komendy") : null,
                can("operator") ? h("button", { class: "btn sm danger", onclick: async () => {
                  if (!confirm("Usunąć urządzenie " + d.device_id + "?")) return;
                  try { await api("DELETE", "/mobile/devices/" + d.id); render(); }
                  catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
                } }, "Usuń") : null))),
            "Brak urządzeń — zarejestruj lub poczekaj na heartbeat agenta."))));
    });
  }

  // ---------- HelpDesk KPI Dashboard ----------
  function viewHDKPIDashboard() {
    return loadInto(async () => {
      const kpi = await api("GET", "/helpdesk/kpi").catch(() => ({}));
      const kpiCard = (title, value, cls) => h("div", { class: "kpi-card" },
        h("div", { class: "kpi-value " + (cls || "") }, String(value)),
        h("div", { class: "kpi-label" }, title));
      hdShell("kpi", "HelpDesk KPI", "GET /helpdesk/kpi",
        h("div", { class: "row-actions" },
          h("a", { class: "btn sm", href: "#/helpdesk/tickety" }, "Tickety"),
          h("a", { class: "btn sm", href: "#/helpdesk/raporty" }, "Raporty")),
        h("section", { class: "card" },
          h("div", { class: "kpi-grid" },
            kpiCard("Otwarte zgłoszenia", kpi.open_count || 0, ""),
            kpiCard("Naruszenia SLA", kpi.sla_breached || 0, (kpi.sla_breached || 0) > 0 ? "err" : "ok"),
            kpiCard("Śr. wiek zgłoszenia (h)", (kpi.avg_aging_hours || 0).toFixed(1), ""),
            kpiCard("Rozwiązane dziś", kpi.resolved_today || 0, "ok"),
            kpiCard("Nieprzypisane", kpi.unassigned_count || 0, (kpi.unassigned_count || 0) > 0 ? "warn" : ""),
            kpiCard("CSAT średnia", kpi.csat_count ? ((kpi.csat_avg || 0).toFixed(1) + " / 5") : "—", "ok"),
            kpiCard("Ocen CSAT", kpi.csat_count || 0, ""),
            kpiCard("Eskalowane (otwarte)", kpi.escalated_open || 0, (kpi.escalated_open || 0) > 0 ? "warn" : ""))));
    });
  }

  // ---------- DataGuard Device Policy View ----------
  function viewDGDevicePolicy() {
    return loadInto(async () => {
      const pol = await api("GET", "/dataguard/device-policy").catch(() => ({}));
      const adGroups = await api("GET", "/ad/groups").catch(() => ({ groups: [] }));
      const principalsRes = await api("GET", "/dataguard/device-principals").catch(() => ({ principals: [] }));
      const principals = principalsRes.principals || [];
      const groupOpts = [["", "— brak powiązania AD"]].concat((adGroups.groups || []).map((g) => [g.id, g.name]));
      const addPrincipal = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Polityka klas per użytkownik / SID", [
          { name: "principal", label: "Principal (DOMAIN\\user)", placeholder: "CONTOSO\\jkowalski" },
          { name: "principal_sid", label: "SID (opcjonalnie, S-1-5-…)", placeholder: "S-1-5-21-…" },
          { name: "block_wpd", label: "Blokuj WPD", options: [["no", "Nie"], ["yes", "Tak"]], value: "yes" },
          { name: "block_bluetooth", label: "Blokuj Bluetooth", options: [["no", "Nie"], ["yes", "Tak"]], value: "no" },
          { name: "deny_write_removable", label: "Deny write removable", options: [["no", "Nie"], ["yes", "Tak"]], value: "yes" },
          totpField,
        ], "Zapisz");
        if (!a || !(a.principal || "").trim()) return;
        try {
          await api("PUT", "/dataguard/device-principals", {
            principal: a.principal.trim(), principal_sid: a.principal_sid || "",
            block_wpd: a.block_wpd === "yes", block_bluetooth: a.block_bluetooth === "yes",
            deny_write_removable: a.deny_write_removable === "yes", totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "+ Per SID / user") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("DataGuard · Klasy urządzeń", "Machine-wide + per-principal (SID) device-class ACL. Przy logonie agent stosuje Removable Storage w hive użytkownika.", ["Machine", "Per-SID", "Logon"], []),
        nextSteps("Co dalej", "Ustaw baseline machine-wide, potem dodaj wyjątki/policy per DOMAIN\\user — apply przy logonie."),
        pageHead("Polityka klas urządzeń", "", null),
        h("section", { class: "card" },
          h("form", { onsubmit: async (ev) => {
            ev.preventDefault();
            const fd = new FormData(ev.target);
            const payload = {
              block_bluetooth: fd.get("block_bluetooth") === "on",
              block_serial: fd.get("block_serial") === "on",
              block_irda: fd.get("block_irda") === "on",
              block_1394: fd.get("block_1394") === "on",
              block_imaging: fd.get("block_imaging") === "on",
              block_wpd: fd.get("block_wpd") === "on",
              block_cd_dvd: fd.get("block_cd_dvd") === "on",
              ad_group_id: fd.get("ad_group_id") || "",
            };
            try { await api("PUT", "/dataguard/device-policy", payload); info("Zapisano", h("p", {}, "Polityka zaktualizowana.")); }
            catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } },
            [
              ["block_bluetooth", "Blokuj Bluetooth"],
              ["block_serial", "Blokuj COM/Serial"],
              ["block_irda", "Blokuj IrDA"],
              ["block_1394", "Blokuj IEEE 1394 (FireWire)"],
              ["block_imaging", "Blokuj urządzenia Imaging (kamery/skanery)"],
              ["block_wpd", "Blokuj WPD (Windows Portable Devices)"],
              ["block_cd_dvd", "Blokuj CD/DVD"],
            ].map(([k, label]) => h("label", { class: "toggle-row" },
              h("input", { type: "checkbox", name: k, checked: pol[k] || false }), " " + label)),
            h("div", { class: "form-row", style: "margin-top:1rem" },
              h("label", {}, "Powiąz z grupą AD:",
                h("select", { name: "ad_group_id" }, ...groupOpts.map(([v, l]) => h("option", { value: v, selected: pol.ad_group_id === v }, l))))),
            can("operator") ? h("button", { class: "btn primary", type: "submit", style: "margin-top:1rem" }, "Zapisz politykę") : null)),
        h("section", { class: "card" },
          h("h2", {}, "Per principal / SID", addPrincipal),
          h("p", { class: "note" }, "Przy logonie matching principal dostaje apply_dataguard_acls (scope=principal) — Removable Storage w HKU\\SID."),
          table(["Principal", "SID", "WPD", "BT", "Deny write", ""],
            principals.map((p) => h("tr", {},
              h("td", { class: "mono" }, p.principal),
              h("td", { class: "mono muted" }, p.principal_sid || "—"),
              h("td", {}, p.block_wpd ? "tak" : "—"),
              h("td", {}, p.block_bluetooth ? "tak" : "—"),
              h("td", {}, p.deny_write_removable ? "tak" : "—"),
              h("td", {}, can("admin") ? h("button", { class: "btn sm", onclick: async () => {
                try { await api("DELETE", "/dataguard/device-principals/" + encodeURIComponent(p.id), { totp_code: "" }); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null))),
            "Brak polityk per-SID — dodaj principal."))));
    });
  }

  // ---------- Network Uptime Report ----------
  function viewNetworkUptimeReport() {
    return loadInto(async () => {
      const days = Number(new URLSearchParams(location.hash.split("?")[1] || "").get("days") || 7);
      const res = await api("GET", "/network/uptime-report?days=" + days).catch(() => ({ devices: [] }));
      const devices = res.devices || [];
      const dayBtns = [7, 14, 30].map((d) => h("a", { class: "btn sm" + (days === d ? " active" : ""), href: "#/siec/uptime-report?days=" + d }, d + " dni"));
      shell(h("div", { class: "stack" },
        moduleBanner("Network · Raport dostępności", "Uptime urządzeń sieciowych w wybranym zakresie dat.", [], []),
        pageHead("Raport dostępności sieci", `Ostatnie ${days} dni`, h("span", { class: "row-actions" }, ...dayBtns)),
        h("section", { class: "card" },
          table(["Urządzenie", "Lokalizacja", "Uptime %", "Przestoje", "Ostatni check"],
            devices.map((d) => {
              const cls = d.uptime_pct >= 99 ? "ok" : d.uptime_pct >= 95 ? "warn" : "err";
              return h("tr", {},
                h("td", {}, d.hostname || d.id),
                h("td", { class: "muted" }, d.site_name || "—"),
                h("td", {}, h("span", { class: "badge " + cls }, (d.uptime_pct || 0).toFixed(1) + "%")),
                h("td", { class: "muted" }, d.down_count),
                h("td", { class: "muted" }, d.last_check ? ago(d.last_check) : "—"));
            }),
            "Brak danych. Sprawdź checki sieciowe i historię statusów."))));
    });
  }

  // ---------- Startup Items View (agent detail tab extension) ----------
  async function loadStartupItems(agentId) {
    const res = await api("GET", "/agents/" + agentId + "/startup-items").catch(() => ({ startup_items: [] }));
    const items = res.startup_items || [];
    if (items.length === 0) return h("p", { class: "muted" }, "Brak danych autostartu. Zaktualizuj agenta do wersji ≥ 0.12.0.");
    return h("section", { class: "card" },
      h("h3", {}, "Autostart i harmonogram zadań"),
      table(["Typ", "Nazwa", "Polecenie", "Lokalizacja", "Użytkownik", "Aktywny"],
        items.map((i) => h("tr", {},
          h("td", {}, h("span", { class: "badge" }, i.kind)),
          h("td", {}, i.name),
          h("td", { class: "mono muted", style: "max-width:300px;overflow:hidden;white-space:nowrap;text-overflow:ellipsis" }, i.command || "—"),
          h("td", { class: "muted" }, i.location || "—"),
          h("td", { class: "muted" }, i.user_context || "—"),
          h("td", {}, i.enabled ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge" }, "nie")))),
        "Brak elementów autostartu."));
  }

  function viewSNMPTraps() {
    return loadInto(async () => {
      const data = await api("GET", "/network/traps").catch(() => ({ traps: [] }));
      const traps = data.traps || data.events || [];
      const rows = traps.map((t) => {
        const pl = typeof t.payload === "object" ? JSON.stringify(t.payload) : String(t.message || t.payload || "—");
        return h("tr", {},
          h("td", { class: "muted" }, fmtDate(t.created_at || t.received_at)),
          h("td", { class: "mono" }, t.source_ip || t.source || "—"),
          h("td", { class: "mono" }, t.oid || t.protocol || "—"),
          h("td", {}, t.oid_label || "—"),
          h("td", { class: "muted small" }, pl.slice(0, 120)));
      });
      shell(h("div", { class: "stack" },
        moduleBanner("Network · SNMP traps", "Odebrane pułapki SNMP (UDP listener). Etykiety z katalogu MIB.", ["SNMP", "UDP"], [h("a", { class: "btn sm", href: "#/siec" }, "Sieć")]),
        pageHead("SNMP traps", String(traps.length) + " ostatnich"),
        h("section", { class: "card" }, table(["Czas", "Źródło", "OID / proto", "Etykieta MIB", "Payload"], rows, "Brak trapów — włącz receiver ARNET_SNMP_TRAP_*."))));
    });
  }

  function viewPortMaps() {
    return loadInto(async () => {
      const [data, devRes] = await Promise.all([
        api("GET", "/network/port-maps").catch(() => ({ port_maps: [] })),
        api("GET", "/network/devices").catch(() => ({ devices: [] })),
      ]);
      const list = data.port_maps || [];
      const deviceOpts = [["", "— urządzenie —"], ...(devRes.devices || []).map((d) => [d.id, (d.hostname || d.ip || d.id) + (d.ip ? " (" + d.ip + ")" : "")])];
      const mkSel = () => h("select", {}, deviceOpts.map(([v, l]) => h("option", { value: v }, l)));
      const devSel = mkSel();
      const peerSel = mkSel();
      const ifIdxEl = h("input", { type: "number", min: "0", placeholder: "ifIndex" });
      const ifNameEl = h("input", { type: "text", placeholder: "Gi1/0/1" });
      const peerIfEl = h("input", { type: "text", placeholder: "port peer" });
      const notesEl = h("input", { type: "text", placeholder: "uwagi" });
      const saveForm = can("operator") ? h("section", { class: "card" },
        h("h3", {}, "Dodaj / aktualizuj mapowanie"),
        h("p", { class: "note" }, "Klucz: device_id + if_index (UPSERT — PUT /network/port-maps)."),
        h("div", { class: "filter-grid" },
          field("pm-dev", "Urządzenie", devSel),
          field("pm-idx", "ifIndex", ifIdxEl),
          field("pm-if", "Nazwa portu", ifNameEl),
          field("pm-peer", "Peer urządzenie", peerSel),
          field("pm-peer-if", "Peer port", peerIfEl),
          field("pm-notes", "Uwagi", notesEl),
          h("div", { style: "align-self:end" },
            h("button", { class: "btn primary", type: "button", onclick: async () => {
              if (!devSel.value) { info("Błąd", h("p", { class: "err" }, "Wybierz urządzenie.")); return; }
              const if_index = parseInt(ifIdxEl.value, 10);
              if (!Number.isFinite(if_index) || if_index < 0) {
                info("Błąd", h("p", { class: "err" }, "Podaj prawidłowy ifIndex (≥ 0)."));
                return;
              }
              try {
                await api("PUT", "/network/port-maps", {
                  device_id: devSel.value,
                  if_index,
                  if_name: ifNameEl.value.trim(),
                  peer_device_id: peerSel.value || "",
                  peer_if_name: peerIfEl.value.trim(),
                  notes: notesEl.value.trim(),
                });
                render();
              } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
            } }, "Zapisz")))) : null;
      const fmtMbps = (v) => (v == null || Number.isNaN(Number(v))) ? "—" : (Number(v).toFixed(2) + " Mb/s");
      const rows = list.map((p) => {
        const tr = p.traffic || {};
        return h("tr", {},
          h("td", {}, p.device_name || p.device_id || "—"),
          h("td", { class: "mono" }, p.if_name || (p.if_index != null ? "ifIndex " + p.if_index : "—")),
          h("td", {}, p.peer_device_name || (p.peer_device_id ? p.peer_device_id.slice(0, 8) + "…" : "—")),
          h("td", { class: "mono" }, p.peer_if_name || "—"),
          h("td", { class: "mono muted" }, fmtMbps(tr.in_mbps)),
          h("td", { class: "mono muted" }, fmtMbps(tr.out_mbps)),
          h("td", { class: "muted" }, p.notes || "—"));
      });
      const corrBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        try {
          const preview = await api("GET", "/network/port-maps/correlate");
          const n = preview.count || 0;
          const a = await ask("Korelacja port ↔ host", [
            { text: "Znaleziono " + n + " par device↔agent (hostname/IP). Zastosować powiązania (meta + peer z notatek)?" },
            { name: "apply", label: "Zastosuj", options: [["no", "Tylko podgląd"], ["yes", "Zastosuj"]], value: n ? "yes" : "no" },
          ], "OK");
          if (!a) return;
          if (a.apply === "yes") {
            const r = await api("POST", "/network/port-maps/correlate?apply=1", {});
            info("Korelacja", h("p", {},
              "Sugestie: " + (r.count || 0) +
              " · devices: " + (r.applied_devices || 0) +
              " · ports: " + (r.applied_ports || 0)));
            render();
          } else {
            info("Podgląd korelacji",
              h("pre", { class: "mono" }, (preview.suggestions || []).slice(0, 40).map((s) =>
                (s.device_name || s.device_ip) + " ↔ " + (s.agent_hostname || s.agent_id) + " (" + s.reason + ")"
              ).join("\n") || "Brak dopasowań."));
          }
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Koreluj hosty…") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Network · Port mapping", "Mapowanie portu switch ↔ peer + SNMP traffic (Wave 10) + korelacja hostów.", ["Switch", "Port", "Traffic"], [h("a", { class: "btn sm", href: "#/siec" }, "Sieć")]),
        pageHead("Port mapping", list.length + " wpisów", corrBtn),
        saveForm,
        h("section", { class: "card" }, table(["Urządzenie", "Port", "Peer urządzenie", "Peer port", "In", "Out", "Uwagi"], rows, "Brak wpisów — użyj formularza powyżej."))));
    });
  }

  function viewNetFlow() {
    return loadInto(async () => {
      const qs = new URLSearchParams(location.hash.split("?")[1] || "");
      const rawDays = Number(qs.get("days") || 7);
      const days = [7, 14, 30, 90].includes(rawDays) ? rawDays : 7;
      const data = await api("GET", "/network/netflow?days=" + days).catch(() => ({ records: [] }));
      const list = data.records || [];
      const fmtProto = (p) => {
        const n = Number(p);
        const names = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" };
        if (Number.isNaN(n)) return p != null ? String(p) : "—";
        return names[n] ? names[n] + " (" + n + ")" : String(n);
      };
      const dayBtns = [7, 14, 30, 90].map((d) => h("a", {
        class: "btn sm" + (days === d ? " active" : ""),
        href: "#/siec/netflow?days=" + d,
      }, d + " dni"));
      const rows = list.map((x) => h("tr", {},
        h("td", { class: "mono" }, x.day || "—"),
        h("td", { class: "mono" }, x.src_ip || "—"),
        h("td", { class: "mono" }, x.dst_ip || "—"),
        h("td", {}, fmtBytes(x.bytes_in)),
        h("td", {}, fmtBytes(x.bytes_out)),
        h("td", {}, x.flows != null ? String(x.flows) : "—"),
        h("td", { class: "muted" }, fmtProto(x.proto))));
      const coll = data.collector || {};
      const collLines = [];
      const pushColl = (on, label, addr, env) => {
        collLines.push(on
          ? (label + ": aktywny na UDP " + addr + " (" + env + ").")
          : (label + ": wyłączony — ustaw " + env + "."));
      };
      pushColl(!!coll.v5_enabled, "NetFlow v5", coll.listen || "", coll.env || "ARNET_NETFLOW_LISTEN");
      pushColl(!!coll.ipfix_enabled, "IPFIX v10", coll.ipfix_listen || "", coll.ipfix_env || "ARNET_IPFIX_LISTEN");
      pushColl(!!coll.sflow_enabled, "sFlow v5", coll.sflow_listen || "", coll.sflow_env || "ARNET_SFLOW_LISTEN");
      const collStatus = h("div", { class: "stack sm" },
        ...collLines.map((txt, i) => h("p", { class: (i === 0 && coll.v5_enabled) || (i === 1 && coll.ipfix_enabled) || (i === 2 && coll.sflow_enabled) ? "note" : "note hot" }, txt)),
        h("p", { class: "muted small" }, "Tenant: " + (coll.tenant_env || "ARNET_NETFLOW_TENANT") + " lub dopasowanie CIDR site."));
      const ingestNote = h("p", { class: "muted small" }, "POST ingest nadal dostępny dla zewnętrznych sidecarów lub testów.");
      const noteEl = data.note ? h("p", { class: "note" }, data.note) : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Network · NetFlow", "Agregaty dzienne (read-only). Kolektory UDP: NetFlow v5, IPFIX v10, sFlow v5.", ["NetFlow v5", "IPFIX", "sFlow"], [h("a", { class: "btn sm", href: "#/siec" }, "Sieć")]),
        pageHead("NetFlow / IPFIX / sFlow", list.length + " rekordów · " + days + " dni", h("span", { class: "row-actions" }, ...dayBtns)),
        collStatus,
        ingestNote,
        noteEl,
        h("section", { class: "card" }, table(["Dzień", "Źródło", "Cel", "Bajty wej.", "Bajty wyj.", "Przepływy", "Protokół"], rows, "Brak agregatów — włącz ARNET_NETFLOW_LISTEN / ARNET_IPFIX_LISTEN / ARNET_SFLOW_LISTEN lub POST ingest."))));
    });
  }

  function renderSmartMapCanvas(detail) {
    const groups = detail.groups || [];
    if (!groups.length) {
      return h("div", { class: "smart-map-empty muted" },
        "Brak węzłów — dla mapy agentów ustaw filtr source=agents; dla urządzeń dodaj członków.");
    }
    return h("div", { class: "smart-map" },
      groups.map((g) => h("section", { class: "smart-map-group" },
        h("header", { class: "smart-map-group-title" }, g.name || "Grupa",
          h("span", { class: "muted" }, " · " + String(g.count || (g.nodes || []).length))),
        h("div", { class: "smart-map-nodes" },
          (g.nodes || []).map((n) => {
            const isAgent = n.node_kind === "agent" || (!!n.agent_id && !n.site_id && !n.ip);
            const online = n.online || n.status === "up" || n.agent_online;
            const node = Object.assign({}, n, {
              group: n.group || g.name || "",
              os: n.os || n.agent_os || (isAgent ? g.name : ""),
              agent_os: n.agent_os || n.os || (isAgent ? g.name : ""),
              has_agent: isAgent || !!n.has_agent,
            });
            return h("div", {
              class: "smart-node clickable" + (isAgent ? " agent" : "") + (online ? " online" : " offline"),
              title: [deviceDisplayName(node), node.ip || node.last_ip || "", node.group || node.device_type || "", "klik = właściwości"].filter(Boolean).join(" · "),
              onclick: () => {
                if (isAgent && (node.agent_id || node.id)) {
                  location.hash = "#/computers/" + encodeURIComponent(node.agent_id || node.id);
                  return;
                }
                openNetworkDevice(node);
              },
            },
              deviceIconEl(node),
              ...mapNodeMeta(node));
          })))));
  }

  function viewNetworkMaps() {
    const routeParts = (state.route || "").split("?")[0].split("/").filter(Boolean);
    const mapId = (routeParts[2] && /^[0-9a-f-]{36}$/i.test(routeParts[2]) ? routeParts[2] : "").trim();
    const mapTabRaw = (routeParts[3] || "mapa").toLowerCase();
    const mapTab = ["mapa", "lista", "agenty", "sprzet", "historia", "bezpieczenstwo"].includes(mapTabRaw) ? mapTabRaw : "mapa";
    return loadInto(async () => {
      if (mapId) {
        const detail = await api("GET", "/network/maps/" + encodeURIComponent(mapId) + "?include=check_summary");
        const src = detail.source || "";
        const isBitLocker = src === "bitlocker_off" || src === "bitlocker_on" || src === "bitlocker";
        const isSoftware = src === "software" || src === "app_version";
        const isAgents = !!detail.include_agents || src === "agents" || src === "connected_agents" || isBitLocker || isSoftware;
        const isMissing = !!detail.missing_agent || src === "missing_agent" || src === "no_agent";
        const isImportant = !!detail.importance_smart || src === "importance" || src === "critical_important" || src === "wazne";
        let smartNote = "Urządzenia pogrupowane według typu (Firewall / NAS / Switch / Printer / …). Latency i chipy usług z checków.";
        if (isMissing) {
          smartNote = "Urządzenia sieciowe bez powiązanego agenta (pogrupowane według typu). Klik → właściwości urządzenia.";
        } else if (isImportant) {
          smartNote = "Urządzenia z ważnością Krytyczna / Ważna (meta.importance). Grupy: Krytyczne · Ważne.";
        } else if (isBitLocker) {
          smartNote = "Agenty wg stanu BitLocker z inventory (security.bitlocker). Klik → host.";
        } else if (isSoftware) {
          smartNote = "Agenty z zainstalowaną aplikacją „" + (detail.app_match || "…") + "”, grupowanie według wersji. Klik → host.";
        } else if (isAgents) {
          smartNote = "Węzły agentów pogrupowane według systemu operacyjnego (Windows 10 / 11 / Server…). Nazwa = hostname, pod spodem IP · latency z powiązanego checka.";
        }
        let workspace = null;
        if (mapTab === "agenty" || mapTab === "sprzet" || mapTab === "historia" || mapTab === "bezpieczenstwo") {
          try { workspace = await api("GET", "/network/maps/" + encodeURIComponent(mapId) + "/workspace"); } catch (_) { workspace = null; }
        }
        const mapBase = "#/siec/mapy/" + encodeURIComponent(mapId);
        const mapTabs = h("nav", { class: "tabs site-workspace-tabs", role: "tablist" },
          [["mapa", "Mapa"], ["lista", "Lista"], ["agenty", "Agenty"], ["sprzet", "Sprzęt"], ["historia", "Historia"], ["bezpieczenstwo", "Bezpieczeństwo"]].map(([id, label]) =>
            h("a", {
              class: "tab" + (mapTab === id ? " active" : ""),
              href: mapBase + (id === "mapa" ? "" : "/" + id),
              role: "tab",
              "aria-selected": mapTab === id ? "true" : "false",
            }, label)));
        const listNodes = []
          .concat(detail.devices || [])
          .concat(detail.agents || []);
        shell(h("div", { class: "stack" },
          moduleBanner(detail.name || "Mapa",
            (detail.kind === "smart" ? "Smart map" : "Mapa użytkownika") +
              (isBitLocker ? " · BitLocker" : "") +
              (isSoftware ? " · aplikacja" : "") +
              (isAgents && !isBitLocker && !isSoftware ? " · podłączone agenty" : "") +
              (isMissing ? " · brak agenta" : "") +
              (isImportant ? " · ważne" : "") +
              " · grupowanie: " + (detail.group_by || "—"),
            [detail.kind || "map", detail.visibility || "private", String(detail.members || 0) + " węzłów"],
            [h("a", { class: "btn sm", href: "#/siec/mapy" }, "← Mapy"),
             h("a", { class: "btn sm", href: "#/siec" }, "Sieć"),
             h("a", { class: "btn sm", href: "#/agenci" }, "Agenci")]),
          mapTabs,
          mapTab === "mapa" ? h("section", { class: "card" },
            h("h2", {}, "Mapa inteligentna"),
            h("p", { class: "note" }, smartNote),
            renderSmartMapCanvas(detail)) : null,
          mapTab === "lista" ? h("section", { class: "card" },
            h("h2", {}, "Lista węzłów"),
            table(["Nazwa", "IP", "Typ / grupa", "Status", ""],
              listNodes.map((n) => h("tr", {},
                h("td", {}, n.display_name || n.hostname || "—"),
                h("td", { class: "mono" }, n.ip || n.last_ip || "—"),
                h("td", {}, n.group || n.device_type || n.node_kind || "—"),
                h("td", {}, n.online === true ? h("span", { class: "badge ok" }, "online")
                  : n.status ? h("span", { class: "badge " + (n.status === "up" ? "ok" : n.status === "down" ? "hot" : "") }, n.status) : "—"),
                h("td", {}, n.node_kind === "agent" || n.agent_id
                  ? h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(n.agent_id || n.id) }, "Host")
                  : h("a", { class: "btn sm", href: "#/siec/urzadzenie/" + encodeURIComponent(n.id) }, "Właściwości")))),
              "Brak węzłów.")) : null,
          mapTab === "agenty" ? h("section", { class: "card" },
            h("h2", {}, "Agenty na mapie"),
            h("p", { class: "note" }, "Agenty z filtra smart mapy lub powiązane z urządzeniami-członkami."),
            table(["Host", "IP", "OS", "Wersja", "Status", ""],
              ((workspace && workspace.agents) || []).map((a) => h("tr", {},
                h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(a.id) }, a.hostname || "—")),
                h("td", { class: "mono" }, a.ip || "—"),
                h("td", {}, a.os || "—"),
                h("td", { class: "mono" }, a.agent_version || "—"),
                h("td", {}, a.online ? h("span", { class: "badge ok" }, "online") : h("span", { class: "badge" }, a.status || "offline")),
                h("td", {}, h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(a.id) }, "Host")))),
              workspace ? "Brak agentów w zakresie mapy." : "Nie udało się wczytać workspace.")) : null,
          mapTab === "sprzet" ? h("section", { class: "card" },
            h("h2", {}, "Sprzęt (rollup inventory)"),
            table(["Host", "CPU", "RAM GB", "Dysk GB", ""],
              ((workspace && workspace.hardware) || []).map((x) => h("tr", {},
                h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(x.agent_id) + "/sprzet" }, x.hostname || "—")),
                h("td", {}, x.cpu || "—"),
                h("td", { class: "mono" }, x.ram_gb != null ? String(x.ram_gb) : "—"),
                h("td", { class: "mono" }, x.disk_gb != null ? String(x.disk_gb) : "—"),
                h("td", {}, h("a", { class: "btn sm", href: "#/computers/" + encodeURIComponent(x.agent_id) + "/sprzet" }, "Szczegóły")))),
              workspace ? "Brak danych sprzętowych." : "Nie udało się wczytać workspace.")) : null,
          mapTab === "historia" ? h("section", { class: "card" },
            h("h2", {}, "Historia checków (7 dni)"),
            table(["Czas", "Host", "IP", "Check", "OK", "Latency", "Komunikat"],
              ((workspace && workspace.history) || []).map((x) => h("tr", {},
                h("td", {}, fmtDate(x.observed_at)),
                h("td", {}, x.hostname || "—"),
                h("td", { class: "mono" }, x.ip || "—"),
                h("td", {}, (x.kind || "") + (x.check ? " · " + x.check : "")),
                h("td", {}, x.ok ? h("span", { class: "badge ok" }, "ok") : h("span", { class: "badge hot" }, "fail")),
                h("td", { class: "mono muted" }, x.latency_ms != null ? String(Math.round(x.latency_ms)) + " ms" : "—"),
                h("td", { class: "muted" }, (x.message || "").slice(0, 80)))),
              workspace ? "Brak wyników checków w ostatnich 7 dniach." : "Nie udało się wczytać workspace.")) : null,
          mapTab === "bezpieczenstwo" ? h("div", { class: "stack" },
            h("section", { class: "card" }, h("h2", {}, "BitLocker / Firewall / AV"),
              table(["Host", "BitLocker", "Firewall", "AV"],
                (() => {
                  const bl = ((workspace && workspace.security && workspace.security.bitlocker) || []);
                  const fwBy = {};
                  const avBy = {};
                  ((workspace && workspace.security && workspace.security.firewall) || []).forEach((f) => { fwBy[f.agent_id] = f.firewall; });
                  ((workspace && workspace.security && workspace.security.antivirus) || []).forEach((a) => { avBy[a.agent_id] = a.antivirus; });
                  return bl.map((b) => h("tr", {},
                    h("td", {}, h("a", { href: "#/computers/" + encodeURIComponent(b.agent_id) + "/sprzet" }, b.hostname || "—")),
                    h("td", {}, b.bitlocker === "włączony" ? h("span", { class: "badge ok" }, b.bitlocker)
                      : b.bitlocker === "wyłączony" ? h("span", { class: "badge warn" }, b.bitlocker)
                      : b.bitlocker),
                    h("td", {}, fwBy[b.agent_id] === true ? h("span", { class: "badge ok" }, "włączony")
                      : fwBy[b.agent_id] === false ? h("span", { class: "badge warn" }, "wyłączony")
                      : (fwBy[b.agent_id] != null ? String(fwBy[b.agent_id]) : "—")),
                    h("td", {}, avBy[b.agent_id] || "—")));
                })(),
                workspace ? "Brak agentów z inventory security." : "Nie udało się wczytać workspace.")),
            h("section", { class: "card" }, h("h2", {}, "Alerty zakresu mapy"),
              table(["Czas", "Ważność", "Tytuł", "Status", ""],
                ((workspace && workspace.security && workspace.security.alerts) || []).map((a) => h("tr", {},
                  h("td", {}, fmtDate(a.created_at)), h("td", {}, a.severity), h("td", {}, a.title), h("td", {}, a.status),
                  h("td", {}, can("operator") && a.status === "open" ? h("button", { class: "btn sm", onclick: () => act(() => api("POST", "/network/alerts/" + a.id + "/ack", {})) }, "Ack") : null))),
                "Brak alertów."))) : null));
        return;
      }
      const [maps, devices, tree] = await Promise.all([
        api("GET", "/network/maps"),
        api("GET", "/network/devices").catch(() => ({ devices: [] })),
        api("GET", "/network/tree").catch(() => ({})),
      ]);
      const ensureSmartBtn = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Utwórz brakujące smart mapy", [
          { text: "Doda brakujące domyślne: Podłączone agenty · Brak agenta · Ważne · BitLocker off/on (nie nadpisuje istniejących)." },
          totpField,
        ], "Utwórz brakujące");
        if (!a) return;
        try {
          const r = await api("POST", "/network/maps/ensure-smart-defaults", {
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          info("Smart mapy",
            h("p", {}, "Utworzono: " + (r.created_count || 0)),
            h("p", { class: "muted" }, "Pominięte (już są): " + ((r.skipped || []).join(", ") || "—")));
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Utwórz brakujące") : null;
      const create = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Nowa mapa", [
          { name: "name", label: "Nazwa", value: "" },
          { name: "kind", label: "Typ", options: [["user", "Użytkownika"], ["smart", "Smart"]] },
          { name: "preset", label: "Preset smart", options: [
            ["", "—"],
            ["agents", "Podłączone agenty (grupuj OS)"],
            ["missing_agent", "Brak agenta (grupuj typ)"],
            ["importance", "Ważne / krytyczne"],
            ["bitlocker_off", "BitLocker wyłączony"],
            ["bitlocker_on", "BitLocker włączony"],
            ["software", "Aplikacja (wersja)"],
            ["devices", "Urządzenia (grupuj typ)"],
          ] },
          { name: "app_match", label: "Nazwa aplikacji (preset Aplikacja)", value: "7-Zip", placeholder: "7-Zip / ESET / …" },
          { name: "visibility", label: "Widoczność", options: [["private", "Prywatna"], ["public", "Publiczna"]] },
          { name: "description", label: "Opis", value: "" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        const filter = {};
        let defaultName = "Mapa";
        if (a.preset === "agents" || (a.kind === "smart" && /podłącz|agent/i.test(a.name || "") && !/brak|bitlocker|7-?zip|eset/i.test(a.name || ""))) {
          filter.source = "connected_agents";
          filter.group_by = "os";
          filter.include_agents = true;
          defaultName = "Podłączone agenty";
        } else if (a.preset === "missing_agent" || (a.kind === "smart" && /brak\s*agenta/i.test(a.name || ""))) {
          filter.source = "missing_agent";
          filter.group_by = "device_type";
          defaultName = "Brak agenta";
        } else if (a.preset === "importance" || (a.kind === "smart" && /ważn|krytycz/i.test(a.name || ""))) {
          filter.source = "importance";
          filter.group_by = "importance";
          defaultName = "Ważne";
        } else if (a.preset === "bitlocker_off" || (a.kind === "smart" && /bitlocker.*wył|bitlocker\s*off/i.test(a.name || ""))) {
          filter.source = "bitlocker_off";
          filter.group_by = "bitlocker";
          defaultName = "BitLocker wyłączony";
        } else if (a.preset === "bitlocker_on" || (a.kind === "smart" && /bitlocker.*wł|bitlocker\s*on/i.test(a.name || ""))) {
          filter.source = "bitlocker_on";
          filter.group_by = "bitlocker";
          defaultName = "BitLocker włączony";
        } else if (a.preset === "software" || (a.kind === "smart" && /7-?zip|eset|aplikac/i.test(a.name || ""))) {
          filter.source = "software";
          filter.group_by = "version";
          filter.app_match = (a.app_match || "7-Zip").trim();
          defaultName = filter.app_match;
        } else if (a.preset === "devices" || a.kind === "smart") {
          filter.group_by = "device_type";
          defaultName = "Urządzenia wg typu";
        }
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || defaultName,
            kind: a.kind || "user", visibility: a.visibility || "private",
            description: a.description || "", filter,
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowa mapa") : null;
      const agentsMapBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: Podłączone agenty", [
          { text: "Smart mapa agentów online z grupowaniem Windows 10 / 11 / Server (i inne OS)." },
          { name: "name", label: "Nazwa", value: "Podłączone agenty" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || "Podłączone agenty", kind: "smart", visibility: "private",
            description: "Agenty online pogrupowane według OS",
            filter: { source: "connected_agents", group_by: "os", include_agents: true },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Podłączone agenty") : null;
      const missingAgentBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: Brak agenta", [
          { text: "Urządzenia sieciowe bez powiązanego agenta (bez routerów/gateway). Grupowanie według typu urządzenia." },
          { name: "name", label: "Nazwa", value: "Brak agenta" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || "Brak agenta", kind: "smart", visibility: "private",
            description: "Hosty bez agenta — lukę coverage",
            filter: { source: "missing_agent", group_by: "device_type" },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Brak agenta") : null;
      const importanceMapBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: Ważne", [
          { text: "Urządzenia z ważnością Krytyczna lub Ważna (ustawianą we właściwościach urządzenia)." },
          { name: "name", label: "Nazwa", value: "Ważne" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || "Ważne", kind: "smart", visibility: "private",
            description: "Urządzenia critical/important",
            filter: { source: "importance", group_by: "importance" },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Ważne") : null;
      const bitlockerOffBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: BitLocker wyłączony", [
          { text: "Agenty z co najmniej jednym wolumenem bez ochrony BitLocker (inventory ≥ 0.8.0)." },
          { name: "name", label: "Nazwa", value: "BitLocker wyłączony" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || "BitLocker wyłączony", kind: "smart", visibility: "private",
            description: "Hosty z BitLocker off (inventory)",
            filter: { source: "bitlocker_off", group_by: "bitlocker" },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "BitLocker off") : null;
      const bitlockerOnBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: BitLocker włączony", [
          { text: "Agenty z chronionym wolumenem BitLocker." },
          { name: "name", label: "Nazwa", value: "BitLocker włączony" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || "BitLocker włączony", kind: "smart", visibility: "private",
            description: "Hosty z BitLocker on (inventory)",
            filter: { source: "bitlocker_on", group_by: "bitlocker" },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "BitLocker on") : null;
      const appMapBtn = can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
        const a = await ask("Mapa: wersja aplikacji", [
          { text: "Agenty z pasującą pozycją w inventory.software — grupy = wersje." },
          { name: "app_match", label: "Nazwa (fragment)", value: "7-Zip", placeholder: "7-Zip / ESET / Chrome…" },
          { name: "name", label: "Nazwa mapy", value: "" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        const match = (a.app_match || "7-Zip").trim();
        try {
          const created = await api("POST", "/network/maps", {
            name: a.name || match, kind: "smart", visibility: "private",
            description: "Wersje aplikacji: " + match,
            filter: { source: "software", group_by: "version", app_match: match },
            totp_code: a.totp_code || "",
            tenant_id: state.contextTenant || undefined,
          });
          if (created && created.id) location.hash = "#/siec/mapy/" + created.id;
          else render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Aplikacja…") : null;
      const rows = (maps.maps || []).map((m) => h("tr", {},
        h("td", {}, h("a", { href: "#/siec/mapy/" + m.id }, m.name)),
        h("td", {}, m.kind),
        h("td", {}, m.visibility),
        h("td", {}, String(m.members || 0)),
        h("td", {}, m.description || "—"),
        h("td", {}, h("span", { class: "row-actions" },
          h("a", { class: "btn sm", href: "#/siec/mapy/" + m.id }, "Otwórz"),
          can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
            const ids = (devices.devices || []).slice(0, 50).map((d) => d.id);
            const a = await ask("Członkostwo mapy · " + m.name, [
              { text: "Przypisz pierwsze 50 urządzeń z listy (lub zostaw puste = wyczyść). Mapy agentów nie wymagają członkostwa urządzeń." },
              { name: "assign", label: "Przypisz urządzenia", options: [["", "Wyczyść"], ["1", "Tak — pierwsze 50"]] },
              totpField,
            ], "Zapisz");
            if (!a) return;
            try {
              await api("PUT", "/network/maps/" + m.id, {
                device_ids: a.assign === "1" ? ids : [],
                totp_code: a.totp_code || "",
              });
              render();
            } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Członkowie") : null,
          can("operator") ? h("button", { class: "btn sm danger", type: "button", onclick: async () => {
            const a = await ask("Usuń mapę " + m.name, [totpField], "Usuń");
            if (!a) return;
            try { await api("DELETE", "/network/maps/" + m.id, { totp_code: a.totp_code || "" }); render(); }
            catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
          } }, "Usuń") : null))));
      shell(h("div", { class: "stack" },
        moduleBanner("Mapy sieci", "User / smart · agenty · brak agenta · BitLocker · wersje aplikacji", ["User", "Smart", "BitLocker", "Apps"],
          [create, ensureSmartBtn, agentsMapBtn, missingAgentBtn, importanceMapBtn, bitlockerOffBtn, bitlockerOnBtn, appMapBtn, h("a", { class: "btn sm", href: "#/siec" }, "Sieć")].filter(Boolean)),
        h("p", { class: "note" }, "Drzewo: prywatne " + ((tree.maps_private || []).length) + " · publiczne " + ((tree.maps_public || []).length) +
          " · Smart: agenty / brak agenta / BitLocker on·off / aplikacja (grupuj wersję)."),
        (tree.sites || []).length ? h("section", { class: "card dense" },
          h("h3", {}, "Atlas lokalizacji"),
          h("div", { class: "atlas-tree" },
            (tree.sites || []).map((s) => h("a", {
              class: "atlas-tree-row",
              href: "#/siec/" + encodeURIComponent(s.id),
            },
              h("span", { class: "atlas-tree-name" }, s.name),
              atlasStatusBadges(s))))) : null,
        h("section", { class: "card dense" },
          table(["Nazwa", "Typ", "Widoczność", "Członków", "Opis", ""], rows, "Brak map — utwórz pierwszą."))));
    });
  }

  function viewNetworkDuplicates() {
    return loadInto(async () => {
      const r = await api("GET", "/network/devices/duplicates");
      const groups = r.duplicates || [];
      shell(h("div", { class: "stack" },
        moduleBanner("Duplikaty urządzeń", "MAC i hostname w wielu lokalizacjach", ["MAC", "Hostname"],
          [h("a", { class: "btn sm", href: "#/siec" }, "Sieć")]),
        h("section", { class: "card dense" },
          groups.length ? groups.map((g) => h("div", { class: "mt" },
            h("h3", {}, (g.reason || "").toUpperCase() + " · " + (g.key || "—")),
            table(["IP", "Host", "Lokalizacja", "Status", "MAC"], (g.devices || []).map((d) => h("tr", {},
              h("td", { class: "mono" }, d.ip || "—"),
              h("td", {}, d.hostname || "—"),
              h("td", {}, d.site || "—"),
              h("td", {}, d.status || "—"),
              h("td", { class: "mono" }, d.mac || "—"))), "—")))
            : h("p", { class: "muted" }, "Brak duplikatów."))));
    });
  }

  function viewAgentProfiles() {
    return loadInto(async () => {
      const r = await api("GET", "/agent-profiles" + (state.contextTenant ? ("?tenant_id=" + encodeURIComponent(state.contextTenant)) : ""));
      const create = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Nowy profil agenta", [
          { name: "name", label: "Nazwa" },
          { name: "description", label: "Opis" },
          { name: "is_default", label: "Domyślny", options: [["", "Nie"], ["1", "Tak"]] },
          { name: "payload", label: "Payload JSON", value: "{\"activity\":{},\"dataguard\":{},\"agent_ui\":{}}" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        let payload = {};
        try { payload = JSON.parse(a.payload || "{}"); } catch (_) { info("Błąd", h("p", { class: "err" }, "Nieprawidłowy JSON")); return; }
        try {
          await api("POST", "/agent-profiles", {
            tenant_id: state.contextTenant || undefined,
            name: a.name, description: a.description || "", is_default: a.is_default === "1",
            payload, totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowy profil") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Profile agentów", "Bindings: agent · oddział · grupa AD", ["Default", "Bindings"],
          [create, h("a", { class: "btn sm", href: "#/agenci" }, "Agenci")].filter(Boolean)),
        h("section", { class: "card dense" },
          table(["Nazwa", "Domyślny", "Bindings", "Opis", ""], (r.profiles || []).map((p) => h("tr", {},
            h("td", {}, p.name),
            h("td", {}, p.is_default ? h("span", { class: "badge ok" }, "tak") : "—"),
            h("td", {}, String(p.bindings || 0)),
            h("td", {}, p.description || "—"),
            h("td", {}, can("operator") ? h("span", { class: "row-actions" },
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                const a = await ask("Przypisz profil · " + p.name, [
                  { name: "agent_id", label: "Agent ID (uuid)", value: "" },
                  { name: "branch_id", label: "Branch ID (uuid)", value: "" },
                  { name: "ad_group_id", label: "AD group ID (uuid)", value: "" },
                  totpField,
                ], "Bind");
                if (!a) return;
                try {
                  await api("POST", "/agent-profiles/" + p.id + "/bindings", {
                    agent_id: a.agent_id || "", branch_id: a.branch_id || "", ad_group_id: a.ad_group_id || "",
                    totp_code: a.totp_code || "",
                  });
                  info("OK", h("p", {}, "Binding zapisany."));
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Bind"),
              h("button", { class: "btn sm danger", type: "button", onclick: async () => {
                const a = await ask("Usuń profil", [totpField], "Usuń");
                if (!a) return;
                try { await api("DELETE", "/agent-profiles/" + p.id, { totp_code: a.totp_code || "" }); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń")) : null))), "Brak profili."))));
    });
  }

  function viewSmartGroups() {
    return loadInto(async () => {
      const r = await api("GET", "/users/smart-groups" + (state.contextTenant ? ("?tenant_id=" + encodeURIComponent(state.contextTenant)) : ""));
      const create = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Smart group", [
          { name: "name", label: "Nazwa" },
          { name: "domain", label: "Domena (opcjonalnie)" },
          { name: "has_agent", label: "Ma agenta", options: [["", "Bez filtra"], ["1", "Tak"], ["0", "Nie"]] },
          { name: "description", label: "Opis" },
          totpField,
        ], "Utwórz");
        if (!a) return;
        const rules = {};
        if (a.domain) rules.domain = a.domain;
        if (a.has_agent === "1") rules.has_agent = true;
        if (a.has_agent === "0") rules.has_agent = false;
        try {
          await api("POST", "/users/smart-groups", {
            tenant_id: state.contextTenant || undefined,
            name: a.name, description: a.description || "", rules, totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Nowa grupa") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Smart groups", "Reguły członkostwa użytkowników hosta", ["Domain", "Has agent"],
          [create, h("a", { class: "btn sm", href: "#/users" }, "Users")].filter(Boolean)),
        h("section", { class: "card dense" },
          table(["Nazwa", "Reguły", "Opis", ""], (r.groups || []).map((g) => h("tr", {},
            h("td", {}, g.name),
            h("td", { class: "mono" }, JSON.stringify(g.rules || {})),
            h("td", {}, g.description || "—"),
            h("td", {}, h("span", { class: "row-actions" },
              h("button", { class: "btn sm", type: "button", onclick: async () => {
                try {
                  const m = await api("GET", "/users/smart-groups/" + g.id + "/members");
                  info("Członkowie · " + g.name,
                    table(["Konto", "Host", "Admin", ""], (m.members || []).map((x) => h("tr", {},
                      h("td", { class: "mono" }, x.windows_account
                        ? h("a", { href: userPropsHref(x.windows_account) }, x.windows_account)
                        : "—"),
                      h("td", {}, x.hostname || "—"),
                      h("td", {}, x.is_admin ? "tak" : "—"),
                      h("td", {}, x.windows_account
                        ? h("a", { class: "btn sm", href: userPropsHref(x.windows_account) }, "Właściwości")
                        : null))), "Brak."));
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Członkowie"),
              can("operator") ? h("button", { class: "btn sm", type: "button", onclick: async () => {
                const rules = g.rules || {};
                const a = await ask("Edytuj smart group · " + g.name, [
                  { name: "name", label: "Nazwa", value: g.name || "" },
                  { name: "domain", label: "Domena (opcjonalnie)", value: rules.domain || "" },
                  { name: "has_agent", label: "Ma agenta", options: [["", "Bez filtra"], ["1", "Tak"], ["0", "Nie"]],
                    value: rules.has_agent === true ? "1" : (rules.has_agent === false ? "0" : "") },
                  { name: "description", label: "Opis", value: g.description || "" },
                  totpField,
                ], "Zapisz");
                if (!a) return;
                const nextRules = {};
                if (a.domain) nextRules.domain = a.domain;
                if (a.has_agent === "1") nextRules.has_agent = true;
                if (a.has_agent === "0") nextRules.has_agent = false;
                try {
                  await api("PUT", "/users/smart-groups/" + g.id, {
                    name: a.name, description: a.description || "", rules: nextRules, totp_code: a.totp_code || "",
                  });
                  render();
                } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Edytuj") : null,
              can("operator") ? h("button", { class: "btn sm danger", type: "button", onclick: async () => {
                const a = await ask("Usuń grupę", [totpField], "Usuń");
                if (!a) return;
                try { await api("DELETE", "/users/smart-groups/" + g.id, { totp_code: a.totp_code || "" }); render(); }
                catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
              } }, "Usuń") : null)))), "Brak smart groups."))));
    });
  }

  function viewUserMerge() {
    return loadInto(async () => {
      const ids = await api("GET", "/activity/identities").catch(() => ({ identities: [] }));
      const form = can("operator") ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
        const a = await ask("Scal tożsamości", [
          { name: "canonical", label: "Kanoniczna (DOMENA\\user)" },
          { name: "aliases", label: "Aliasy (przecinki)", value: "" },
          { name: "display_name", label: "Wyświetlana nazwa" },
          totpField,
        ], "Scal");
        if (!a) return;
        try {
          await api("POST", "/activity/users/merge", {
            tenant_id: state.contextTenant || undefined,
            canonical: a.canonical,
            aliases: (a.aliases || "").split(",").map((x) => x.trim()).filter(Boolean),
            display_name: a.display_name || "",
            totp_code: a.totp_code || "",
          });
          render();
        } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
      } }, "Scal") : null;
      shell(h("div", { class: "stack" },
        moduleBanner("Scalanie tożsamości", "HOST\\user / DOMENA\\user → kanoniczna", ["Merge"],
          [form, h("a", { class: "btn sm", href: "#/users" }, "Users")].filter(Boolean)),
        h("section", { class: "card dense" },
          table(["Kanoniczna", "Nazwa", "Aliasy"], (ids.identities || []).map((i) => h("tr", {},
            h("td", { class: "mono" }, i.canonical),
            h("td", {}, i.display_name || "—"),
            h("td", { class: "mono" }, (i.aliases || []).join(", ") || "—"))), "Brak scalonych tożsamości."))));
    });
  }

  function viewRegulacje(noticeId) {
    return loadInto(async () => {
      if (noticeId) {
        const n = await api("GET", "/compliance/notices/" + encodeURIComponent(noticeId));
        const ackBtn = (!n.acked && can("operator")) ? h("button", { class: "btn sm primary", type: "button", onclick: async () => {
          const a = await ask("Potwierdź zapoznanie", [totpField], "ACK");
          if (!a) return;
          try {
            await api("POST", "/compliance/notices/" + n.id + "/ack", { totp_code: a.totp_code || "" });
            render();
          } catch (e) { info("Błąd", h("p", { class: "err" }, e.message)); }
        } }, "Potwierdź (ACK)") : null;
        shell(h("div", { class: "stack" },
          h("div", { class: "row-actions" }, h("a", { class: "btn sm", href: "#/regulacje" }, "← Regulacje")),
          pageHead(n.title, n.category + (n.acked ? " · potwierdzono" : ""), h("span", { class: "row-actions" },
            ackBtn,
            h("a", { class: "btn sm", href: "/api/v1/compliance/notices/" + n.id + "/pdf", target: "_blank" }, "PDF"))),
          h("section", { class: "card" }, h("pre", { class: "mono wrap" }, n.body_md || ""))));
        return;
      }
      const r = await api("GET", "/compliance/notices");
      shell(h("div", { class: "stack" },
        moduleBanner("Regulacje prawne", "Checklist · zawiadomienia · ACK · PDF", ["RODO", "Monitoring", "NIS2"],
          [h("a", { class: "btn sm", href: "#/o-programie" }, "Licencja")]),
        h("section", { class: "card dense" },
          table(["Tytuł", "Kategoria", "Wymagane", "ACK", ""], (r.notices || []).map((n) => h("tr", {},
            h("td", {}, h("a", { href: "#/regulacje/" + n.id }, n.title)),
            h("td", {}, n.category),
            h("td", {}, n.required ? "tak" : "nie"),
            h("td", {}, n.acked ? h("span", { class: "badge ok" }, "tak") : h("span", { class: "badge warn" }, "nie")),
            h("td", {}, h("a", { class: "btn sm", href: "/api/v1/compliance/notices/" + n.id + "/pdf", target: "_blank" }, "PDF")))),
            "Brak zawiadomień."))));
    });
  }

  // ---------- boot ----------
  (async () => {
    try {
      const me = await fetch("/api/v1/me", { credentials: "same-origin" });
      if (me.status === 403) {
        const d = await me.json().catch(() => ({}));
        mountAuth(h("main", { class: "auth" }, h("div", { class: "auth-card" }, brand(), h("h1", {}, "Brak dostępu"), h("p", { class: "err" }, (d.error && d.error.message) || "Dostęp zablokowany."))));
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

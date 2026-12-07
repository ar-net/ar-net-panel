(function () {
  var params = new URLSearchParams(location.search);
  var tenant = params.get("tenant_id") || "";
  var listEl = document.getElementById("list");
  var detailEl = document.getElementById("detail");
  var qEl = document.getElementById("q");
  var goBtn = document.getElementById("go");
  if (!listEl || !detailEl || !qEl) return;
  qEl.value = params.get("q") || "";
  var catFilter = params.get("category_id") || "";
  var voterKey = "";
  try {
    voterKey = localStorage.getItem("arnet_kb_voter") || "";
    if (!voterKey) {
      voterKey = "v" + Math.random().toString(36).slice(2) + Date.now().toString(36);
      localStorage.setItem("arnet_kb_voter", voterKey);
    }
  } catch (_) {
    voterKey = "anon";
  }

  function api(path, opts) {
    opts = opts || {};
    return fetch("/api/v1/public" + path, {
      method: opts.method || "GET",
      credentials: "omit",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    });
  }

  function emptyHint() {
    return (
      '<div class="empty-hint"><strong>Brak opublikowanych artykułów.</strong><br/>' +
      "Zaloguj się do panelu → <code>#/helpdesk/kb</code> → „Nowy artykuł” → ustaw " +
      "<em>Opublikuj od razu = tak</em> albo kliknij „Opublikuj” przy szkicu. " +
      "Szablony: HelpDesk → „Wzorce domyślne” (Atlas).</div>"
    );
  }

  function renderCats(cats) {
    if (!cats || !cats.length) return "";
    return (
      '<div class="kb-cats" style="display:flex;flex-wrap:wrap;gap:.5rem;margin:0 0 1rem">' +
      '<a class="pub-btn ghost' +
      (!catFilter ? " primary" : "") +
      '" href="#" data-cat="">Wszystkie</a>' +
      cats
        .map(function (c) {
          return (
            '<a class="pub-btn ghost' +
            (catFilter === c.id ? " primary" : "") +
            '" href="#" data-cat="' +
            c.id +
            '">' +
            (c.name || "") +
            " (" +
            (c.article_count || 0) +
            ")</a>"
          );
        })
        .join("") +
      "</div>"
    );
  }

  function showList() {
    detailEl.style.display = "none";
    listEl.style.display = "";
    var q = (qEl.value || "").trim();
    var qs = new URLSearchParams();
    if (tenant) qs.set("tenant_id", tenant);
    if (q) qs.set("q", q);
    if (catFilter) qs.set("category_id", catFilter);
    listEl.innerHTML = '<p class="meta">Ładowanie…</p>';
    Promise.all([
      api("/helpdesk/kb/categories?" + (tenant ? "tenant_id=" + encodeURIComponent(tenant) : "")),
      api("/helpdesk/kb?" + qs.toString()),
    ])
      .then(function (pair) {
        var cats = (pair[0] && pair[0].categories) || [];
        var arts = (pair[1] && pair[1].articles) || [];
        if (!arts.length) {
          listEl.innerHTML = renderCats(cats) + emptyHint();
          bindCats();
          return;
        }
        listEl.innerHTML =
          renderCats(cats) +
          arts
            .map(function (a) {
              return (
                '<a class="kb-item" href="#a/' +
                encodeURIComponent(a.id) +
                '"><h3>' +
                (a.title || "(bez tytułu)") +
                '</h3><div class="tags">' +
                (a.category_name ? a.category_name + " · " : "") +
                ((a.tags || []).join(" · ") || "—") +
                (a.helpful_yes || a.helpful_no
                  ? " · +" + (a.helpful_yes || 0) + "/−" + (a.helpful_no || 0)
                  : "") +
                "</div></a>"
              );
            })
            .join("");
        bindCats();
      })
      .catch(function (e) {
        listEl.innerHTML = '<p class="pub-msg err">' + (e.message || "Błąd") + "</p>";
      });
  }

  function bindCats() {
    listEl.querySelectorAll("[data-cat]").forEach(function (el) {
      el.onclick = function (ev) {
        ev.preventDefault();
        catFilter = el.getAttribute("data-cat") || "";
        var u = new URL(location.href);
        if (catFilter) u.searchParams.set("category_id", catFilter);
        else u.searchParams.delete("category_id");
        history.replaceState(null, "", u.pathname + u.search + location.hash);
        showList();
      };
    });
  }

  function showArticle(id) {
    listEl.style.display = "none";
    detailEl.style.display = "";
    detailEl.innerHTML = '<p class="meta">Ładowanie…</p>';
    api("/helpdesk/kb/" + encodeURIComponent(id))
      .then(function (a) {
        detailEl.innerHTML =
          '<button type="button" class="pub-btn ghost no-print" id="back">← Lista</button>' +
          '<section class="card" style="margin-top:1rem">' +
          '<div class="badge">' +
          (a.category_name || "Artykuł") +
          "</div>" +
          '<h2 style="border:0;margin-top:.5rem;padding-top:0">' +
          (a.title || "") +
          '</h2><p class="meta">' +
          ((a.tags || []).join(" · ") || "") +
          ' · +' +
          (a.helpful_yes || 0) +
          "/−" +
          (a.helpful_no || 0) +
          '</p><div class="kb-body">' +
          (a.body_md || "") +
          '</div><div class="kb-rate no-print" style="margin-top:1.25rem;display:flex;gap:.5rem;align-items:center">' +
          "<span>Czy artykuł był pomocny?</span>" +
          '<button type="button" class="pub-btn" id="rate-yes">Tak</button>' +
          '<button type="button" class="pub-btn ghost" id="rate-no">Nie</button>' +
          '<span class="meta" id="rate-msg"></span></div></section>';
        var back = document.getElementById("back");
        if (back) {
          back.onclick = function () {
            location.hash = "";
            showList();
          };
        }
        function rate(helpful) {
          api("/helpdesk/kb/" + encodeURIComponent(id) + "/rate", {
            method: "POST",
            body: { helpful: helpful, voter_key: voterKey },
          })
            .then(function (r) {
              var msg = document.getElementById("rate-msg");
              if (msg) msg.textContent = "Dziękujemy · +" + (r.helpful_yes || 0) + "/−" + (r.helpful_no || 0);
            })
            .catch(function (e) {
              var msg = document.getElementById("rate-msg");
              if (msg) msg.textContent = e.message || "Błąd";
            });
        }
        var y = document.getElementById("rate-yes");
        var n = document.getElementById("rate-no");
        if (y) y.onclick = function () { rate(true); };
        if (n) n.onclick = function () { rate(false); };
      })
      .catch(function (e) {
        detailEl.innerHTML = '<p class="pub-msg err">' + (e.message || "Błąd") + "</p>";
      });
  }

  function route() {
    var m = location.hash.match(/^#a\/([0-9a-fA-F-]{36})$/);
    if (m) showArticle(m[1]);
    else showList();
  }

  if (goBtn) {
    goBtn.onclick = function () {
      location.hash = "";
      showList();
    };
  }
  qEl.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      location.hash = "";
      showList();
    }
  });
  window.addEventListener("hashchange", route);
  route();
})();

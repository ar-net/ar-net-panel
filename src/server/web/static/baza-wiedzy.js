(function () {
  var params = new URLSearchParams(location.search);
  var tenant = params.get("tenant_id") || "";
  var listEl = document.getElementById("list");
  var detailEl = document.getElementById("detail");
  var qEl = document.getElementById("q");
  var goBtn = document.getElementById("go");
  if (!listEl || !detailEl || !qEl) return;
  qEl.value = params.get("q") || "";

  function api(path) {
    return fetch("/api/v1/public" + path, {
      credentials: "omit",
      headers: { Accept: "application/json" },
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

  function showList() {
    detailEl.style.display = "none";
    listEl.style.display = "";
    var q = (qEl.value || "").trim();
    var qs = new URLSearchParams();
    if (tenant) qs.set("tenant_id", tenant);
    if (q) qs.set("q", q);
    listEl.innerHTML = '<p class="meta">Ładowanie…</p>';
    api("/helpdesk/kb?" + qs.toString())
      .then(function (data) {
        var arts = data.articles || [];
        if (!arts.length) {
          listEl.innerHTML = emptyHint();
          return;
        }
        listEl.innerHTML = arts
          .map(function (a) {
            return (
              '<a class="kb-item" href="#a/' +
              encodeURIComponent(a.id) +
              '"><h3>' +
              (a.title || "(bez tytułu)") +
              '</h3><div class="tags">' +
              ((a.tags || []).join(" · ") || "—") +
              "</div></a>"
            );
          })
          .join("");
      })
      .catch(function (e) {
        listEl.innerHTML = '<p class="pub-msg err">' + (e.message || "Błąd") + "</p>";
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
          '<div class="badge">Artykuł</div>' +
          '<h2 style="border:0;margin-top:.5rem;padding-top:0">' +
          (a.title || "") +
          '</h2><p class="meta">' +
          ((a.tags || []).join(" · ") || "") +
          '</p><div class="kb-body">' +
          (a.body_md || "") +
          "</div></section>";
        var back = document.getElementById("back");
        if (back) {
          back.onclick = function () {
            location.hash = "";
            showList();
          };
        }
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

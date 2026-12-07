(function () {
  var params = new URLSearchParams(location.search);
  var slug = params.get("slug") || "default";
  var policyEl = document.getElementById("wb-policy");
  var titleEl = document.getElementById("wb-title");
  var msg = document.getElementById("wb-msg");
  var form = document.getElementById("wb-form");
  if (!policyEl || !form) return;

  fetch("/api/v1/public/whistleblower/policy?slug=" + encodeURIComponent(slug), {
    credentials: "omit",
    headers: { Accept: "application/json" },
  })
    .then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    })
    .then(function (p) {
      if (p && p.title && titleEl) titleEl.textContent = p.title;
      var body = ((p && p.body_md) || "").trim();
      if (!body) {
        policyEl.innerHTML =
          '<div class="empty-hint"><strong>Brak opublikowanej polityki.</strong><br/>' +
          "Zaloguj się → <code>#/sygnalista</code> → „Edytuj politykę” → uzupełnij treść i włącz kanał " +
          "(enabled = tak). Formularz poniżej działa niezależnie.</div>";
      } else {
        policyEl.textContent = body;
      }
    })
    .catch(function () {
      policyEl.textContent = "Nie udało się wczytać polityki. Formularz nadal działa.";
    });

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    if (!msg) return;
    msg.textContent = "";
    msg.className = "pub-msg";
    var btn = document.getElementById("wb-submit");
    if (btn) btn.disabled = true;
    fetch("/api/v1/public/whistleblower/reports", {
      method: "POST",
      credentials: "omit",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        slug: slug,
        subject: (document.getElementById("subject") || {}).value || "",
        category: (document.getElementById("category") || {}).value || "other",
        body: (document.getElementById("body") || {}).value || "",
        contact_email: (document.getElementById("contact_email") || {}).value || "",
      }),
    })
      .then(function (r) {
        return r.json().then(function (j) {
          return { ok: r.ok, j: j };
        });
      })
      .then(function (x) {
        if (!x.ok) throw new Error((x.j && x.j.error && x.j.error.message) || "Błąd wysyłki");
        msg.className = "pub-msg ok";
        msg.textContent = "Zgłoszenie przyjęte" + (x.j.id ? " (ID: " + x.j.id + ")" : "") + ".";
        form.reset();
      })
      .catch(function (e) {
        msg.className = "pub-msg err";
        msg.textContent = e.message || "Błąd";
      })
      .finally(function () {
        if (btn) btn.disabled = false;
      });
  });
})();

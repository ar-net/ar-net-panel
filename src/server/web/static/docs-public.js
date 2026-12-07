/* Public docs helpers — external file (CSP: no inline handlers). */
(function () {
  function bindPrint(btn) {
    if (!btn) return;
    btn.addEventListener("click", function () {
      window.print();
    });
  }
  function init() {
    bindPrint(document.getElementById("docs-print-pdf"));
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

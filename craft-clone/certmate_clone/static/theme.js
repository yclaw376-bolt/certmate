// Runs before the page is drawn, so the right theme shows from the start.
(function () {
  var dark = matchMedia("(prefers-color-scheme: dark)");
  function choice() {
    try { return localStorage.getItem("theme") || "auto"; } catch (e) { return "auto"; }
  }
  function apply() {
    var pick = choice();
    document.documentElement.dataset.theme = pick === "auto" ? (dark.matches ? "dark" : "light") : pick;
  }
  dark.addEventListener("change", apply);
  window.themeChoice = choice;
  window.setTheme = function (pick) {
    try { localStorage.setItem("theme", pick); } catch (e) { /* private window: the choice lasts for this page */ }
    apply();
    if (choice() !== pick) document.documentElement.dataset.theme = pick === "auto" ? (dark.matches ? "dark" : "light") : pick;
  };
  apply();
})();

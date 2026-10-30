// Applied before first paint to avoid a flash of the wrong theme.
// External file (not inline) so the CSP can forbid inline scripts.
(function () {
  var pref = "system";
  try {
    pref = localStorage.getItem("sr-theme") || "system";
  } catch (e) {}
  var dark =
    pref === "dark" ||
    (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
})();

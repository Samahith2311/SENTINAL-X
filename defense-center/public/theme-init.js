// Applies a saved light/dark theme before first paint. Kept as a same-origin
// file (not inline) so it runs under the backend CSP (default-src 'self').
(function () {
  try {
    var t = localStorage.getItem('sx_theme');
    if (t === 'light' || t === 'dark') {
      document.documentElement.setAttribute('data-theme', t);
    }
  } catch (e) {}
})();

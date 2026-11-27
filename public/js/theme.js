// Runs before the page paints (loaded without "defer") so the saved colour
// theme is applied immediately, without a flash. External file because the
// Content Security Policy blocks inline scripts (SR-11).
(function () {
  var root = document.documentElement;
  root.classList.add('js');
  var theme = null;
  try { theme = localStorage.getItem('theme'); } catch (e) { /* storage disabled */ }
  if (!theme && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) theme = 'dark';
  if (theme === 'dark') root.classList.add('dark');
})();

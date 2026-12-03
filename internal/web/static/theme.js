// SPDX-License-Identifier: MIT
// Applies the saved theme before the page is drawn (no flash).
(function () {
  var t = 'auto';
  try { t = localStorage.getItem('regwatch-theme') || 'auto'; } catch (e) { /* storage blocked */ }
  if (t !== 'light' && t !== 'dark') t = 'auto';
  document.documentElement.setAttribute('data-theme', t);
})();

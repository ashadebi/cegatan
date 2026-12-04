/* ==========================================================================
   CEGATAN — login.js
   Logika halaman login. Dipisah dari login.html agar Content-Security-
   Policy bisa ketat (script-src 'self', tanpa 'unsafe-inline').
   TANPA dependensi selain window.CegatanApi.
   ========================================================================== */
(function () {
  'use strict';
  var form = document.getElementById('login-form');
  var errBox = document.getElementById('login-error');
  var btn = document.getElementById('login-btn');
  function showError(msg) {
    errBox.textContent = msg;
    errBox.style.display = '';
  }
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    errBox.style.display = 'none';
    var username = document.getElementById('username').value.trim();
    var password = document.getElementById('password').value;
    if (!username || !password) { showError('Nama pengguna dan kata sandi wajib diisi.'); return; }
    btn.disabled = true;
    btn.textContent = 'Memeriksa…';
    window.CegatanApi.login(username, password).then(function () {
      window.location.href = '/';
    }).catch(function (err) {
      showError(err && err.message ? err.message : 'Login gagal. Periksa nama pengguna dan kata sandi.');
      btn.disabled = false;
      btn.textContent = 'Masuk';
      document.getElementById('password').value = '';
      document.getElementById('password').focus();
    });
  });
})();

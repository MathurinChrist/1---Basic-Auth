const alertBox = document.getElementById('alert');
const loginForm = document.getElementById('login-form');
const totpForm = document.getElementById('totp-form');
let pendingUsername = '';

function showAlert(message, type = 'danger') {
  alertBox.textContent = message;
  alertBox.className = `alert alert-${type} py-2 small`;
}

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;

  try {
    const res = await fetch('/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 403 && data.code === '2FA_SETUP_REQUIRED') {
      showAlert(data.error + ' Redirection vers l\'enrôlement…', 'warning');
      setTimeout(() => {
        window.location.href = `/setup-2fa.html?username=${encodeURIComponent(username)}`;
      }, 1200);
      return;
    }

    if (!res.ok) {
      showAlert(data.error || 'Échec de connexion');
      return;
    }

    if (data.requires2FA) {
      pendingUsername = data.username;
      loginForm.classList.add('hidden');
      totpForm.classList.remove('hidden');
      showAlert(data.message || 'Saisissez votre code TOTP', 'info');
      document.getElementById('totp').focus();
      return;
    }

    window.location.href = '/dashboard.html';
  } catch (err) {
    showAlert('Serveur injoignable');
  }
});

totpForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = document.getElementById('totp').value.trim();

  try {
    const res = await fetch('/api/verify-2fa', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      body: JSON.stringify({ username: pendingUsername, code })
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      showAlert(data.error || 'Code invalide');
      return;
    }

    window.location.href = '/dashboard.html';
  } catch (err) {
    showAlert('Serveur injoignable');
  }
});

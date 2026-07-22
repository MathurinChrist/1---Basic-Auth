const params = new URLSearchParams(window.location.search);
const alertBox = document.getElementById('alert');
const setupForm = document.getElementById('setup-form');
const confirmBlock = document.getElementById('confirm-block');
const confirmForm = document.getElementById('confirm-form');
let currentUsername = '';

if (params.get('username')) {
  document.getElementById('username').value = params.get('username');
}

function showAlert(message, type = 'danger') {
  alertBox.textContent = message;
  alertBox.className = `alert alert-${type} py-2 small`;
}

setupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  currentUsername = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;

  try {
    const res = await fetch('/api/auth/2fa/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ username: currentUsername, password })
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      showAlert(data.error || 'Échec setup');
      return;
    }

    document.getElementById('qr').src = data.qrCode;
    document.getElementById('secret-text').textContent = data.secret;
    confirmBlock.classList.remove('hidden');
    showAlert(data.message, 'success');
  } catch (err) {
    showAlert('Serveur injoignable');
  }
});

confirmForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = document.getElementById('code').value.trim();

  try {
    const res = await fetch('/api/auth/2fa/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ username: currentUsername, code })
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      showAlert(data.error || 'Code invalide');
      return;
    }

    showAlert(data.message, 'success');
    setTimeout(() => {
      window.location.href = '/login.html';
    }, 1200);
  } catch (err) {
    showAlert('Serveur injoignable');
  }
});

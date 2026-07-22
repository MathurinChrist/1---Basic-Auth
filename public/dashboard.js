let refreshPromise = null;

async function tryRefresh() {
  if (!refreshPromise) {
    refreshPromise = fetch('/api/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error('refresh_failed');
        }
        console.info('[JWT] Refresh transparent réussi — rejeu de la requête');
        return true;
      })
      .finally(() => {
        refreshPromise = null;
      });
  }
  return refreshPromise;
}

async function apiFetch(url, options = {}) {
  const opts = {
    credentials: 'same-origin',
    ...options,
    headers: {
      Accept: 'application/json',
      ...(options.headers || {})
    }
  };

  let response = await fetch(url, opts);

  if (response.status === 401) {
    console.warn('[JWT] AccessToken expiré (401) — tentative de refresh…');
    try {
      await tryRefresh();
      response = await fetch(url, opts);
    } catch (err) {
      console.error('[JWT] Refresh impossible — redirection login');
      window.location.href = '/login.html';
      throw err;
    }

    if (response.status === 401) {
      window.location.href = '/login.html';
      throw new Error('unauthorized');
    }
  }

  return response;
}

async function loadMe() {
  const res = await apiFetch('/api/user/me');
  if (!res.ok) throw new Error('me_failed');
  return res.json();
}

async function loadSecrets() {
  const res = await apiFetch('/api/secrets');
  if (!res.ok) throw new Error('secrets_failed');
  return res.json();
}

async function submitReport(content) {
  const res = await apiFetch('/api/reports', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'report_failed');
  return data;
}

async function verify2FA(code) {
  const res = await apiFetch('/api/auth/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || '2fa_failed');
  return data;
}

async function loadBatmobile() {
  const res = await apiFetch('/api/user/secret-batmobile');
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || data.code || 'batmobile_denied');
  return data;
}

async function changePassword(oldPassword, newPassword) {
  const res = await apiFetch('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ oldPassword, newPassword })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'password_failed');
  return data;
}

async function logout() {
  await fetch('/api/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { Accept: 'application/json' }
  }).catch(() => {});
  window.location.href = '/login.html';
}

window.addEventListener('DOMContentLoaded', async () => {
  const welcome = document.getElementById('welcome-message');
  const userId = document.getElementById('user-id');
  const userRole = document.getElementById('user-role');
  const twoFaStatus = document.getElementById('twofa-status');
  const secretsGrid = document.getElementById('secrets-grid');
  const batmobileBox = document.getElementById('batmobile-box');
  const reportForm = document.getElementById('report-form');
  const reportStatus = document.getElementById('report-status');
  const twoFaForm = document.getElementById('twofa-form');
  const pwdForm = document.getElementById('password-form');
  const pwdStatus = document.getElementById('password-status');

  try {
    const me = await loadMe();
    welcome.innerHTML = `Bienvenue, agent <span class="text-warning">${me.username}</span>`;
    userId.textContent = me.id;
    userRole.textContent = me.role;
    twoFaStatus.textContent = me.is2FAVerified ? 'VALIDÉ' : 'EN ATTENTE';
    twoFaStatus.className = me.is2FAVerified ? 'text-success' : 'text-warning';
  } catch (err) {
    console.error(err);
    return;
  }

  try {
    const secrets = await loadSecrets();
    secretsGrid.innerHTML = '';
    secrets.forEach((gadget) => {
      const col = document.createElement('div');
      col.className = 'col';
      col.innerHTML = `
        <div class="bat-card gadget-card h-100 p-3">
          <div class="gadget-icon-wrapper mb-2"><i class="bi ${gadget.icon}"></i></div>
          <h4 class="h6 text-white">${gadget.name}</h4>
          <p class="small text-muted mb-0">${gadget.desc}</p>
        </div>`;
      secretsGrid.appendChild(col);
    });
  } catch (err) {
    secretsGrid.innerHTML = '<p class="text-danger">Échec chargement arsenal.</p>';
  }

  document.getElementById('btn-logout')?.addEventListener('click', (e) => {
    e.preventDefault();
    logout();
  });

  document.getElementById('btn-reload')?.addEventListener('click', async () => {
    try {
      const me = await loadMe();
      welcome.innerHTML = `Bienvenue, agent <span class="text-warning">${me.username}</span>`;
      twoFaStatus.textContent = me.is2FAVerified ? 'VALIDÉ' : 'EN ATTENTE';
      console.info('[JWT] Données rechargées sans déconnexion');
    } catch (err) {
      console.error(err);
    }
  });

  reportForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const content = document.getElementById('report-content').value;
    reportStatus.textContent = 'Transmission…';
    try {
      await submitReport(content);
      reportStatus.textContent = 'Rapport enregistré.';
      reportStatus.className = 'small text-success';
      document.getElementById('report-content').value = '';
    } catch (err) {
      reportStatus.textContent = err.message;
      reportStatus.className = 'small text-danger';
    }
  });

  twoFaForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const code = document.getElementById('twofa-code').value;
    try {
      await verify2FA(code);
      twoFaStatus.textContent = 'VALIDÉ';
      twoFaStatus.className = 'text-success';
      batmobileBox.textContent = '2FA OK — tentez l’accès Batmobile.';
      batmobileBox.className = 'text-success';
    } catch (err) {
      batmobileBox.textContent = err.message;
      batmobileBox.className = 'text-danger';
    }
  });

  document.getElementById('btn-batmobile')?.addEventListener('click', async () => {
    try {
      const data = await loadBatmobile();
      batmobileBox.innerHTML =
        `<strong>${data.message}</strong><ul class="mb-0 mt-2">` +
        data.systems.map((s) => `<li>${s}</li>`).join('') +
        '</ul>';
      batmobileBox.className = 'text-success';
    } catch (err) {
      batmobileBox.textContent = err.message;
      batmobileBox.className = 'text-danger';
    }
  });

  pwdForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const oldPassword = document.getElementById('old-password').value;
    const newPassword = document.getElementById('new-password').value;
    try {
      const data = await changePassword(oldPassword, newPassword);
      pwdStatus.textContent = data.message;
      pwdStatus.className = 'small text-success';
      setTimeout(() => {
        window.location.href = '/login.html';
      }, 1500);
    } catch (err) {
      pwdStatus.textContent = err.message;
      pwdStatus.className = 'small text-danger';
    }
  });
});

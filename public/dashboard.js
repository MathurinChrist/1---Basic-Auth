let refreshPromise = null;

async function tryRefresh() {
  if (!refreshPromise) {
    refreshPromise = fetch('/api/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    })
      .then(async (res) => {
        if (!res.ok) throw new Error('refresh_failed');
        console.info('Refresh token OK');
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
    console.warn('AccessToken expiré — refresh');
    try {
      await tryRefresh();
      response = await fetch(url, opts);
    } catch (err) {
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
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error || 'secrets_denied');
  }
  return res.json();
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
  const scopesBox = document.getElementById('scopes-box');
  const secretsGrid = document.getElementById('secrets-grid');
  const batmobileBox = document.getElementById('batmobile-box');

  try {
    const me = await loadMe();
    welcome.innerHTML = `Bienvenue, agent <span class="text-warning">${me.username}</span>`;
    userId.textContent = me.id;
    userRole.textContent = me.role;
    scopesBox.innerHTML = (me.scopes || [])
      .map((s) => `<span class="scope-badge">${s}</span>`)
      .join('');
  } catch (err) {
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
    secretsGrid.innerHTML = `<p class="text-warning small">${err.message}</p>`;
  }

  document.getElementById('btn-logout')?.addEventListener('click', (e) => {
    e.preventDefault();
    logout();
  });

  document.getElementById('btn-reload')?.addEventListener('click', async () => {
    const me = await loadMe();
    welcome.innerHTML = `Bienvenue, agent <span class="text-warning">${me.username}</span>`;
  });

  document.getElementById('report-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('report-status');
    const content = document.getElementById('report-content').value;
    try {
      const res = await apiFetch('/api/reports', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'échec');
      status.textContent = data.message;
      status.className = 'small text-success';
      document.getElementById('report-content').value = '';
    } catch (err) {
      status.textContent = err.message;
      status.className = 'small text-danger';
    }
  });

  document.getElementById('btn-batmobile')?.addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/user/secret-batmobile');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || data.code);
      batmobileBox.innerHTML =
        `<strong>${data.message}</strong><ul class="mb-0 mt-2">` +
        data.systems.map((s) => `<li>${s}</li>`).join('') +
        '</ul>';
      batmobileBox.className = 'small text-success';
    } catch (err) {
      batmobileBox.textContent = err.message;
      batmobileBox.className = 'small text-danger';
    }
  });

  document.getElementById('btn-status')?.addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/batmobile/status');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || data.code);
      batmobileBox.textContent = JSON.stringify(data);
      batmobileBox.className = 'small text-success';
    } catch (err) {
      batmobileBox.textContent = err.message;
      batmobileBox.className = 'small text-danger';
    }
  });

  document.getElementById('password-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('password-status');
    try {
      const res = await apiFetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          oldPassword: document.getElementById('old-password').value,
          newPassword: document.getElementById('new-password').value
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      status.textContent = data.message;
      status.className = 'small text-success';
      setTimeout(() => {
        window.location.href = '/login.html';
      }, 1200);
    } catch (err) {
      status.textContent = err.message;
      status.className = 'small text-danger';
    }
  });
});

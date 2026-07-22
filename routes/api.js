const express = require('express');
const db = require('../config/db');
const { checkJWT, checkScope, requireAdmin } = require('../middlewares/checkJWT');

const router = express.Router();

router.get('/api/user/me', checkJWT, checkScope('profile:read'), (req, res) => {
  const row = db.prepare('SELECT email, display_name, picture, auth_provider FROM users WHERE id = ?').get(req.user.id);
  return res.json({
    id: req.user.id,
    username: req.user.username,
    role: req.user.role,
    scopes: req.user.scopes || [],
    email: row?.email || null,
    displayName: row?.display_name || null,
    picture: row?.picture || null,
    authProvider: row?.auth_provider || 'local'
  });
});

router.get(
  '/api/user/secret-batmobile',
  checkJWT,
  checkScope('batmobile:control'),
  (req, res) => {
    return res.json({
      message: 'Accès Batmobile autorisé.',
      agent: req.user.username,
      systems: [
        'Propulsion turbo',
        'Mode furtif',
        'Lance-batarang automatique',
        'Blindage réactif'
      ]
    });
  }
);

router.get('/api/secrets', checkJWT, checkScope('armory:weapons'), (req, res) => {
  return res.json([
    {
      name: 'Batarang',
      desc: 'Arme de jet aerodynamique de précision en forme de chauve-souris.',
      icon: 'bi-suit-spade-fill'
    },
    {
      name: 'Grappin de Poche',
      desc: 'Idéal pour escalader les gratte-ciels de Gotham.',
      icon: 'bi-arrow-up-circle-fill'
    },
    {
      name: 'Gel Explosif',
      desc: 'Substance aérosol pour obstacles fins.',
      icon: 'bi-fire'
    },
    {
      name: 'Bat-Mobiles Tracker',
      desc: 'Balise de localisation synchronisée.',
      icon: 'bi-geo-alt-fill'
    },
    {
      name: 'Vision Détective',
      desc: 'Lentilles thermoréactives de réalité augmentée.',
      icon: 'bi-eye-fill'
    },
    {
      name: 'Armure Kevlar',
      desc: 'Protection renforcée et flexible.',
      icon: 'bi-shield-shaded'
    }
  ]);
});

router.get('/api/batmobile/status', checkJWT, checkScope('batmobile:status'), (req, res) => {
  return res.json({
    status: 'ONLINE',
    fuel: '87%',
    armor: 'NOMINAL'
  });
});

router.post('/api/reports', checkJWT, checkScope('computers:read'), (req, res) => {
  const { content } = req.body;
  if (!content || !content.trim()) {
    return res.status(400).json({ error: 'Le rapport ne peut pas être vide.' });
  }

  try {
    db.prepare('INSERT INTO reports (user_id, content) VALUES (?, ?)').run(
      req.user.id,
      content.trim()
    );
    return res.status(201).json({ message: 'Rapport consigné.' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Erreur enregistrement rapport.' });
  }
});

router.get('/api/logs', checkJWT, checkScope('computers:read'), (req, res) => {
  try {
    const logs = db
      .prepare('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 20')
      .all();
    return res.json(logs);
  } catch (err) {
    return res.status(500).json({ error: 'Erreur lecture logs.' });
  }
});

router.get('/admin/audit', checkJWT, requireAdmin, checkScope('computers:admin'), (req, res) => {
  try {
    const rows = db
      .prepare(
        `SELECT id, username, action, ip_address, user_agent, timestamp
         FROM connexions_audit ORDER BY timestamp DESC LIMIT 200`
      )
      .all();

    const escape = (v) =>
      String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');

    const tableRows = rows
      .map((row) => {
        const badge =
          row.action === 'LOGIN'
            ? 'success'
            : row.action === 'LOGOUT'
              ? 'secondary'
              : 'danger';
        return `<tr>
          <td>${row.id}</td>
          <td>${escape(row.username)}</td>
          <td><span class="badge text-bg-${badge}">${row.action}</span></td>
          <td><code>${escape(row.ip_address)}</code></td>
          <td class="small">${escape(row.user_agent)}</td>
          <td>${escape(row.timestamp)}</td>
        </tr>`;
      })
      .join('');

    return res.type('html').send(`<!DOCTYPE html>
<html lang="fr"><head>
<meta charset="UTF-8"/><title>Audit</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"/>
<style>body{background:#06090f;color:#f0f6fc;font-family:sans-serif;padding:2rem}
h1{color:#ffd700}a{color:#00ffd2}</style>
</head><body>
<div class="container">
  <div class="d-flex justify-content-between mb-3">
    <h1>Journal d'audit</h1>
    <div><a href="/dashboard.html">Dashboard</a> · <a href="/logout">Logout</a></div>
  </div>
  <table class="table table-dark table-striped">
    <thead><tr><th>#</th><th>User</th><th>Action</th><th>IP</th><th>UA</th><th>Time</th></tr></thead>
    <tbody>${tableRows || '<tr><td colspan="6">Aucun log</td></tr>'}</tbody>
  </table>
</div></body></html>`);
  } catch (err) {
    return res.status(500).send('Erreur audit.');
  }
});

module.exports = router;

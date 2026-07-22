const express = require('express');
const path = require('path');
const fs = require('fs');
const db = require('../db');
const { isAuthenticated, isAdmin } = require('../middlewares/authCheck');

const router = express.Router();

router.get('/bat-computer', isAuthenticated, (req, res) => {
  try {
    const templatePath = path.join(__dirname, '..', 'private', 'bat-computer.html');
    let html = fs.readFileSync(templatePath, 'utf8');

    const { username, id, role } = req.session.user;

    html = html.replace(
      'Initialisation...',
      `Bienvenue, agent <span class="text-warning">${escapeHtml(username)}</span>`
    );
    html = html.replace(
      'class="text-white font-monospace">--</span>',
      `class="text-white font-monospace">${id}</span>`
    );
    html = html.replace(
      'class="text-warning font-monospace">--</span>',
      `class="text-warning font-monospace">${escapeHtml(role)}</span>`
    );

    try {
      db.prepare('INSERT INTO logs (username, route) VALUES (?, ?)').run(
        username,
        '/bat-computer'
      );
    } catch (_) {
      // ignore
    }

    res.type('html').send(html);
  } catch (err) {
    console.error('Erreur rendu bat-computer:', err);
    return res.status(500).send('Erreur lors du chargement du Bat-Ordinateur.');
  }
});

router.get('/admin/audit', isAuthenticated, isAdmin, (req, res) => {
  try {
    const rows = db
      .prepare(
        `SELECT id, username, action, ip_address, user_agent, timestamp
         FROM connexions_audit
         ORDER BY timestamp DESC
         LIMIT 200`
      )
      .all();

    const tableRows = rows
      .map((row) => {
        const badge =
          row.action === 'LOGIN'
            ? 'success'
            : row.action === 'LOGOUT'
              ? 'secondary'
              : 'danger';
        return `
          <tr>
            <td>${row.id}</td>
            <td>${escapeHtml(row.username)}</td>
            <td><span class="badge text-bg-${badge}">${row.action}</span></td>
            <td><code>${escapeHtml(row.ip_address || '')}</code></td>
            <td class="small text-muted">${escapeHtml(row.user_agent || '')}</td>
            <td>${escapeHtml(row.timestamp || '')}</td>
          </tr>`;
      })
      .join('');

    const html = `<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Audit — Batcave</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700&family=Outfit:wght@400;600&display=swap" rel="stylesheet" />
  <style>
    body {
      background: #06090f;
      color: #f0f6fc;
      font-family: 'Outfit', sans-serif;
      min-height: 100vh;
    }
    h1 { font-family: 'Orbitron', sans-serif; color: #ffd700; }
    .table { --bs-table-bg: rgba(13,17,23,.85); --bs-table-color: #f0f6fc; }
    .card-bat {
      background: rgba(13,17,23,.8);
      border: 1px solid rgba(255,215,0,.2);
      border-radius: 12px;
    }
    a { color: #00ffd2; }
  </style>
</head>
<body class="p-4">
  <div class="container">
    <div class="d-flex justify-content-between align-items-center mb-4">
      <h1>Journal d'audit</h1>
      <div>
        <a class="me-3" href="/bat-computer">← Bat-Ordinateur</a>
        <a href="/auth/logout">Déconnexion</a>
      </div>
    </div>
    <p class="text-muted">Traçabilité LOGIN / LOGOUT / FRAUDE — réservé aux administrateurs (Alfred).</p>
    <div class="card-bat p-3">
      <div class="table-responsive">
        <table class="table table-dark table-striped align-middle mb-0">
          <thead>
            <tr>
              <th>#</th>
              <th>Username</th>
              <th>Action</th>
              <th>IP</th>
              <th>User-Agent</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            ${tableRows || '<tr><td colspan="6" class="text-center text-muted">Aucun événement pour le moment.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>
  </div>
</body>
</html>`;

    return res.type('html').send(html);
  } catch (err) {
    console.error('Erreur audit:', err);
    return res.status(500).send('Erreur lors de la lecture des logs d\'audit.');
  }
});

router.get('/admin-page', isAuthenticated, (req, res) => {
  res.redirect('/bat-computer');
});

router.get('/api/me', isAuthenticated, (req, res) => {
  return res.json({
    id: req.session.user.id,
    username: req.session.user.username,
    role: req.session.user.role
  });
});

router.get('/api/secrets', isAuthenticated, (req, res) => {
  const gadgets = [
    {
      name: 'Batarang',
      desc: 'Arme de jet aerodynamique de précision en forme de chauve-souris.',
      icon: 'bi-suit-spade-fill'
    },
    {
      name: 'Grappin de Poche',
      desc: "Idéal pour escalader les gratte-ciels de Gotham ou s'échapper rapidement.",
      icon: 'bi-arrow-up-circle-fill'
    },
    {
      name: 'Gel Explosif',
      desc: "Substance aérosol permettant de détruire de fins obstacles ou d'assommer des cibles.",
      icon: 'bi-fire'
    },
    {
      name: 'Bat-Mobiles Tracker',
      desc: 'Balise de localisation à distance synchronisée directement avec le tableau de bord.',
      icon: 'bi-geo-alt-fill'
    },
    {
      name: 'Vision Détective',
      desc: "Lentilles thermoréactives de réalité augmentée analysant l'environnement direct.",
      icon: 'bi-eye-fill'
    },
    {
      name: 'Armure en Kevlar Tri-tissage',
      desc: 'Offre une protection renforcée tout en conservant une flexibilité idéale pour le combat.',
      icon: 'bi-shield-shaded'
    }
  ];
  return res.json(gadgets);
});

router.post('/api/reports', isAuthenticated, (req, res) => {
  const { content } = req.body;

  if (!content || content.trim().length === 0) {
    return res.status(400).send('Le rapport ne peut pas être vide.');
  }

  try {
    db.prepare('INSERT INTO reports (user_id, content) VALUES (?, ?)').run(
      req.session.user.id,
      content.trim()
    );
    return res
      .status(201)
      .send("Rapport de mission consigné avec succès dans l'archive de la Batcave.");
  } catch (err) {
    console.error('Erreur rapport:', err);
    return res.status(500).send("Erreur lors de l'enregistrement du rapport.");
  }
});

router.get('/api/logs', isAuthenticated, (req, res) => {
  try {
    const logs = db
      .prepare('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 20')
      .all();
    return res.json(logs);
  } catch (err) {
    return res.status(500).send('Erreur lors de la lecture des logs.');
  }
});

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = router;

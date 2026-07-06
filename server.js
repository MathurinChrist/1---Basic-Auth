const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const db = require('./db');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(express.static(path.join(__dirname, 'public')));

const PORT = 3000;

const failedAttempts = {};
const blockedUntil = {};

const checkAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Batcave HQ"');
    return res.status(401).send('Authentification requise pour entrer dans la Batcave.');
  }

  const base64 = authHeader.split(' ')[1];
  let credentials;
  try {
    credentials = Buffer.from(base64, 'base64').toString('utf8');
  } catch (e) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Batcave HQ"');
    return res.status(401).send('Format d\'authentification invalide.');
  }

  const index = credentials.indexOf(':');
  if (index === -1) {
    res.setHeader('WWW-Authenticate', 'Basic realm="Batcave HQ"');
    return res.status(401).send('Identifiants invalides.');
  }

  const username = credentials.substring(0, index).trim();
  const password = credentials.substring(index + 1);

  if (blockedUntil[username] && blockedUntil[username] > Date.now()) {
    const waitTime = Math.ceil((blockedUntil[username] - Date.now()) / 1000);
    return res.status(423).send(`Compte temporairement bloqué suite à 3 tentatives incorrectes. Réessayez dans ${waitTime} secondes.`);
  }

  try {
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    if (user && await bcrypt.compare(password, user.password)) {
      failedAttempts[username] = 0;

      if (user.role !== 'ADMIN') {
        return res.status(403).send('Accès refusé : Droits d\'accès insuffisants (Rôle ADMIN requis). Vous n\'êtes pas autorisé à accéder au Bat-Ordinateur.');
      }

      const insertLog = db.prepare('INSERT INTO logs (username, route) VALUES (?, ?)');
      insertLog.run(username, req.path);

      req.user = user;
      return next();
    } else {
      failedAttempts[username] = (failedAttempts[username] || 0) + 1;

      if (failedAttempts[username] >= 3) {
        blockedUntil[username] = Date.now() + 30000;
        failedAttempts[username] = 0;
        return res.status(423).send('Compte bloqué : 3 échecs consécutifs. Accès suspendu pendant 30 secondes.');
      }

      res.setHeader('WWW-Authenticate', 'Basic realm="Batcave HQ"');
      return res.status(401).send(`Mot de passe ou identifiant incorrect. Tentative ${failedAttempts[username]}/3.`);
    }
  } catch (err) {
    console.error('Erreur d\'authentification:', err);
    return res.status(500).send('Erreur interne du serveur.');
  }
};

app.post('/register', async (req, res) => {
  const { username, password, role } = req.body;

  if (!username) {
    return res.status(400).send('Nom d\'utilisateur requis.');
  }

  const trimmedUsername = username.trim();
  if (trimmedUsername.includes(' ')) {
    return res.status(400).send('Le nom d\'utilisateur ne doit pas contenir d\'espaces.');
  }

  if (trimmedUsername.length === 0) {
    return res.status(400).send('Nom d\'utilisateur invalide.');
  }

  if (!password || password.length < 8) {
    return res.status(400).send('Le mot de passe doit faire au moins 8 caractères.');
  }

  let finalRole = 'USER';
  if (role && (role.toUpperCase() === 'ADMIN' || role.toUpperCase() === 'USER')) {
    finalRole = role.toUpperCase();
  }

  try {
    const hash = await bcrypt.hash(password, 10);

    const insert = db.prepare(
      'INSERT INTO users (username, password, role) VALUES (?, ?, ?)'
    );
    insert.run(trimmedUsername, hash, finalRole);

    return res.status(201).send(`Justicier ${trimmedUsername} enregistré avec succès sous le rôle ${finalRole} !`);
  } catch (err) {
    if (err.message.includes('UNIQUE constraint failed')) {
      return res.status(409).send(`Conflit : L'identifiant "${trimmedUsername}" est déjà utilisé par un autre membre du Bat-Ordinateur.`);
    }
    console.error('Erreur lors de l\'enregistrement:', err);
    return res.status(500).send('Erreur interne du serveur lors de la création du compte.');
  }
});

app.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'private', 'bat-computer.html'));
});

app.get('/admin-page', (req, res) => {
  res.redirect('/bat-computer');
});

app.get('/api/secrets', checkAuth, (req, res) => {
  const gadgets = [
    {
      name: "Batarang",
      desc: "Arme de jet aerodynamique de précision en forme de chauve-souris.",
      icon: "bi-suit-spade-fill"
    },
    {
      name: "Grappin de Poche",
      desc: "Idéal pour escalader les gratte-ciels de Gotham ou s'échapper rapidement.",
      icon: "bi-arrow-up-circle-fill"
    },
    {
      name: "Gel Explosif",
      desc: "Substance aérosol permettant de détruire de fins obstacles ou d'assommer des cibles.",
      icon: "bi-fire"
    },
    {
      name: "Bat-Mobiles Tracker",
      desc: "Balise de localisation à distance synchronisée directement avec le tableau de bord.",
      icon: "bi-geo-alt-fill"
    },
    {
      name: "Vision Détective",
      desc: "Lentilles thermoréactives de réalité augmentée analysant l'environnement direct.",
      icon: "bi-eye-fill"
    },
    {
      name: "Armure en Kevlar Tri-tissage",
      desc: "Offre une protection renforcée tout en conservant une flexibilité idéale pour le combat.",
      icon: "bi-shield-shaded"
    }
  ];
  return res.json(gadgets);
});

app.get('/api/me', checkAuth, (req, res) => {
  return res.json({
    id: req.user.id,
    username: req.user.username,
    role: req.user.role
  });
});

app.post('/api/reports', checkAuth, (req, res) => {
  const { content } = req.body;

  if (!content || content.trim().length === 0) {
    return res.status(400).send('Le rapport ne peut pas être vide.');
  }

  try {
    const insert = db.prepare('INSERT INTO reports (user_id, content) VALUES (?, ?)');
    insert.run(req.user.id, content.trim());
    return res.status(201).send('Rapport de mission consigné avec succès dans l\'archive de la Batcave.');
  } catch (err) {
    console.error('Erreur lors du dépôt de rapport:', err);
    return res.status(500).send('Erreur lors de l\'enregistrement du rapport.');
  }
});

app.get('/logout', (req, res) => {
  res.setHeader('WWW-Authenticate', 'Basic realm="Batcave HQ"');
  return res.status(401).send('Session de la Batcave fermée.');
});

app.get('/api/logs', checkAuth, (req, res) => {
  try {
    const logs = db.prepare('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 20').all();
    return res.json(logs);
  } catch (err) {
    return res.status(500).send('Erreur lors de la lecture des logs.');
  }
});

app.listen(PORT, () => {
  console.log(`[BATORDINATEUR] Serveur démarré sur http://localhost:${PORT}`);
});
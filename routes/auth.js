const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const db = require('../db');
const { logAudit, getClientIp, getUserAgent } = require('../utils/audit');

const router = express.Router();

router.get('/login', (req, res) => {
  if (req.session?.user) {
    return res.redirect('/bat-computer');
  }
  return res.sendFile(path.join(__dirname, '..', 'views', 'login.html'));
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).send('Identifiant et mot de passe requis.');
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(username.trim());

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res
        .status(401)
        .send(
          'Identifiants incorrects. <a href="/auth/login">Réessayer</a>'
        );
    }

    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    req.session.regenerate((err) => {
      if (err) {
        console.error('Erreur regenerate session:', err);
        return res.status(500).send('Erreur lors de la fixation de session.');
      }

      req.session.user = {
        id: user.id,
        username: user.username,
        role: user.role
      };
      req.session.ipAddress = ipAddress;
      req.session.userAgent = userAgent;

      logAudit(user.username, 'LOGIN', ipAddress, userAgent);

      req.session.save((saveErr) => {
        if (saveErr) {
          console.error('Erreur save session:', saveErr);
          return res.status(500).send('Erreur lors de la sauvegarde de session.');
        }
        return res.redirect('/bat-computer');
      });
    });
  } catch (err) {
    console.error('Erreur login:', err);
    return res.status(500).send('Erreur interne du serveur.');
  }
});

router.get('/logout', (req, res) => {
  const username = req.session?.user?.username || 'INCONNU';
  const ipAddress = getClientIp(req);
  const userAgent = getUserAgent(req);

  if (req.session?.user) {
    logAudit(username, 'LOGOUT', ipAddress, userAgent);
  }

  req.session.destroy((err) => {
    if (err) {
      console.error('Erreur destroy session:', err);
      return res.status(500).send('Erreur lors de la déconnexion.');
    }

    res.clearCookie('bat_identity');
    return res.redirect('/auth/login');
  });
});

router.post('/register', async (req, res) => {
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
    db.prepare(
      'INSERT INTO users (username, password, role) VALUES (?, ?, ?)'
    ).run(trimmedUsername, hash, finalRole);

    return res
      .status(201)
      .send(
        `Justicier ${trimmedUsername} enregistré avec succès sous le rôle ${finalRole} ! ` +
        `<a href="/auth/login">Se connecter</a>`
      );
  } catch (err) {
    if (err.message.includes('UNIQUE constraint failed')) {
      return res
        .status(409)
        .send(
          `Conflit : L'identifiant "${trimmedUsername}" est déjà utilisé.`
        );
    }
    console.error('Erreur register:', err);
    return res.status(500).send('Erreur interne du serveur.');
  }
});

module.exports = router;

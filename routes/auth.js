const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const jwt = require('jsonwebtoken');
const db = require('../config/db');
const { checkJWT } = require('../middlewares/checkJWT');
const {
  signAccessToken,
  createRefreshToken,
  setAuthCookies,
  clearAuthCookies,
  revokeAllRefreshTokens,
  revokeRefreshToken,
  markRefreshTokenUsed,
  findRefreshToken,
  isRefreshExpired,
  ANSSI_PASSWORD_REGEX,
  REFRESH_TOKEN_TTL_MS
} = require('../utils/tokens');
const { logAudit, getClientIp, getUserAgent } = require('../utils/audit');

const router = express.Router();
const TWO_FA_CODE = process.env.TWO_FA_CODE || 'ALFRED-42';

function performLogout(req, res) {
  const refresh = req.cookies?.refreshToken;
  let username = 'INCONNU';

  if (refresh) {
    const row = findRefreshToken(refresh);
    if (row) {
      const user = db.prepare('SELECT username FROM users WHERE id = ?').get(row.user_id);
      if (user) username = user.username;
      db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refresh);
    }
  }

  logAudit(username, 'LOGOUT', getClientIp(req), getUserAgent(req));
  clearAuthCookies(res);
}

router.get('/login', (req, res) => {
  return res.sendFile(path.join(__dirname, '..', 'public', 'login.html'));
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).send('Identifiant et mot de passe requis.');
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(String(username).trim());

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).send(
        'Identifiants incorrects. <a href="/login.html">Réessayer</a>'
      );
    }

    const accessToken = signAccessToken(user, false);
    const { token: refreshToken } = createRefreshToken(user.id);
    setAuthCookies(res, accessToken, refreshToken);
    logAudit(user.username, 'LOGIN', getClientIp(req), getUserAgent(req));

    if (req.headers.accept?.includes('application/json')) {
      return res.json({
        message: 'Connexion réussie',
        user: { id: user.id, username: user.username, role: user.role }
      });
    }

    return res.redirect('/dashboard.html');
  } catch (err) {
    console.error('Erreur login:', err);
    return res.status(500).send('Erreur interne du serveur.');
  }
});

router.post('/api/auth/refresh', (req, res) => {
  const incoming = req.cookies?.refreshToken;

  if (!incoming) {
    return res.status(401).json({
      error: 'RefreshToken manquant.',
      code: 'REFRESH_MISSING'
    });
  }

  const row = findRefreshToken(incoming);

  if (!row) {
    clearAuthCookies(res);
    return res.status(401).json({
      error: 'RefreshToken inconnu.',
      code: 'REFRESH_UNKNOWN'
    });
  }

  if (row.status === 'used' || row.status === 'revoked') {
    revokeAllRefreshTokens(row.user_id);
    db.prepare(
      `UPDATE refresh_tokens SET status = 'revoked' WHERE user_id = ?`
    ).run(row.user_id);
    clearAuthCookies(res);
    console.warn(
      `[ALERTE] Réutilisation refreshToken user_id=${row.user_id} — révocation globale`
    );
    return res.status(401).json({
      error: 'RefreshToken déjà utilisé. Tous les appareils déconnectés.',
      code: 'REFRESH_REUSE'
    });
  }

  if (row.status !== 'active' || isRefreshExpired(row)) {
    revokeRefreshToken(incoming);
    clearAuthCookies(res);
    return res.status(401).json({
      error: 'RefreshToken expiré.',
      code: 'REFRESH_EXPIRED'
    });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id);
  if (!user) {
    clearAuthCookies(res);
    return res.status(401).json({ error: 'Utilisateur introuvable.' });
  }

  markRefreshTokenUsed(incoming);
  const { token: newRefreshToken } = createRefreshToken(user.id);

  let is2FAVerified = false;
  try {
    if (req.cookies?.token) {
      const decoded = jwt.decode(req.cookies.token);
      is2FAVerified = Boolean(decoded?.is2FAVerified);
    }
  } catch (_) {}

  const accessToken = signAccessToken(user, is2FAVerified);
  setAuthCookies(res, accessToken, newRefreshToken);

  return res.json({ message: 'AccessToken renouvelé.' });
});

router.post('/api/auth/logout', (req, res) => {
  performLogout(req, res);
  return res.json({ message: 'Déconnexion effectuée.' });
});

router.get('/logout', (req, res) => {
  performLogout(req, res);
  return res.redirect('/login.html');
});

router.post('/api/auth/change-password', checkJWT, async (req, res) => {
  const { oldPassword, newPassword } = req.body;

  if (!oldPassword || !newPassword) {
    return res.status(400).json({ error: 'Ancien et nouveau mot de passe requis.' });
  }

  if (!ANSSI_PASSWORD_REGEX.test(newPassword)) {
    return res.status(400).json({
      error:
        'Mot de passe non conforme ANSSI : 12 caractères min., 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial.'
    });
  }

  try {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'Utilisateur introuvable.' });
    }

    if (!(await bcrypt.compare(oldPassword, user.password))) {
      return res.status(401).json({ error: 'Ancien mot de passe incorrect.' });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hash, user.id);
    revokeAllRefreshTokens(user.id);
    clearAuthCookies(res);

    return res.json({
      message: 'Mot de passe modifié. Reconnectez-vous.'
    });
  } catch (err) {
    console.error('Erreur change-password:', err);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

router.post('/api/auth/verify-2fa', checkJWT, (req, res) => {
  const { code } = req.body;

  if (!code || String(code).trim() !== TWO_FA_CODE) {
    return res.status(401).json({ error: 'Code 2FA invalide. Consultez Alfred.' });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!user) {
    return res.status(404).json({ error: 'Utilisateur introuvable.' });
  }

  const accessToken = signAccessToken(user, true);
  res.cookie('token', accessToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: 15 * 1000
  });

  if (req.cookies?.refreshToken) {
    res.cookie('refreshToken', req.cookies.refreshToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      path: '/',
      maxAge: REFRESH_TOKEN_TTL_MS
    });
  }

  return res.json({ message: 'Double validation réussie.', is2FAVerified: true });
});

router.post('/register', async (req, res) => {
  const { username, password, role } = req.body;

  if (!username) {
    return res.status(400).send('Nom d\'utilisateur requis.');
  }

  const trimmedUsername = username.trim();
  if (trimmedUsername.includes(' ') || trimmedUsername.length === 0) {
    return res.status(400).send('Nom d\'utilisateur invalide.');
  }

  if (!password || !ANSSI_PASSWORD_REGEX.test(password)) {
    return res.status(400).send(
      'Mot de passe non conforme ANSSI : 12 caractères min., 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial.'
    );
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

    return res.status(201).send(
      `Justicier ${trimmedUsername} enregistré ! <a href="/login.html">Se connecter</a>`
    );
  } catch (err) {
    if (err.message.includes('UNIQUE constraint failed')) {
      return res.status(409).send(`Identifiant "${trimmedUsername}" déjà utilisé.`);
    }
    console.error('Erreur register:', err);
    return res.status(500).send('Erreur interne du serveur.');
  }
});

module.exports = router;

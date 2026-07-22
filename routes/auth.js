const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const QRCode = require('qrcode');
const { authenticator } = require('@otplib/preset-v11');
const db = require('../config/db');
const { checkJWT } = require('../middlewares/checkJWT');
const {
  signAccessToken,
  createRefreshToken,
  setAuthCookies,
  clearAuthCookies,
  revokeAllRefreshTokens,
  deleteAllRefreshTokens,
  markRefreshTokenUsed,
  findRefreshToken,
  isRefreshExpired,
  ANSSI_PASSWORD_REGEX
} = require('../utils/tokens');
const { logAudit, getClientIp, getUserAgent } = require('../utils/audit');

const router = express.Router();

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

async function issueFullSession(res, user, req) {
  const accessToken = signAccessToken(user);
  const { token: refreshToken } = createRefreshToken(user.id);
  setAuthCookies(res, accessToken, refreshToken);
  logAudit(user.username, 'LOGIN', getClientIp(req), getUserAgent(req));
}

router.get('/login', (req, res) => {
  return res.sendFile(path.join(__dirname, '..', 'public', 'login.html'));
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Identifiant et mot de passe requis.' });
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(String(username).trim());

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    if (!user.two_factor_enabled) {
      return res.status(403).json({
        error: 'Activation 2FA obligatoire avant d\'accéder à la Batcave.',
        code: '2FA_SETUP_REQUIRED',
        username: user.username
      });
    }

    return res.json({
      requires2FA: true,
      username: user.username,
      message: 'Premier facteur validé. Saisissez votre code TOTP.'
    });
  } catch (err) {
    console.error('Erreur login:', err);
    return res.status(500).json({ error: 'Erreur interne du serveur.' });
  }
});

router.post('/api/verify-2fa', async (req, res) => {
  const { username, code } = req.body;

  if (!username || !code) {
    return res.status(400).json({ error: 'Username et code TOTP requis.' });
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(String(username).trim());

    if (!user || !user.two_factor_enabled || !user.two_factor_secret) {
      return res.status(401).json({ error: '2FA non configurée pour cet utilisateur.' });
    }

    const valid = authenticator.verify({
      token: String(code).trim(),
      secret: user.two_factor_secret
    });

    if (!valid) {
      return res.status(401).json({ error: 'Code TOTP invalide ou expiré.' });
    }

    await issueFullSession(res, user, req);
    return res.json({
      message: 'Authentification MFA complète.',
      user: { id: user.id, username: user.username, role: user.role }
    });
  } catch (err) {
    console.error('Erreur verify-2fa:', err);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

router.post('/api/auth/2fa/setup', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Identifiant et mot de passe requis.' });
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(String(username).trim());

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    if (user.two_factor_enabled) {
      return res.status(400).json({ error: '2FA déjà activée pour ce compte.' });
    }

    const secret = authenticator.generateSecret();
    const otpauth = authenticator.keyuri(user.username, 'Batcave', secret);

    db.prepare(`
      UPDATE users
      SET two_factor_secret = ?, two_factor_enabled = 0
      WHERE id = ?
    `).run(secret, user.id);

    const qrCodeDataUrl = await QRCode.toDataURL(otpauth);

    return res.json({
      message: 'Scannez le QR code puis confirmez avec un code à 6 chiffres.',
      secret,
      qrCode: qrCodeDataUrl,
      username: user.username
    });
  } catch (err) {
    console.error('Erreur 2fa setup:', err);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
});

router.post('/api/auth/2fa/confirm', async (req, res) => {
  const { username, code } = req.body;

  if (!username || !code) {
    return res.status(400).json({ error: 'Username et code TOTP requis.' });
  }

  try {
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(String(username).trim());

    if (!user || !user.two_factor_secret) {
      return res.status(400).json({
        error: 'Aucun secret 2FA en attente. Lancez d\'abord /api/auth/2fa/setup.'
      });
    }

    const valid = authenticator.verify({
      token: String(code).trim(),
      secret: user.two_factor_secret
    });

    if (!valid) {
      return res.status(401).json({ error: 'Code TOTP invalide. Activation annulée.' });
    }

    db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id);

    return res.json({
      message: '2FA activée avec succès. Vous pouvez vous connecter.',
      two_factor_enabled: true
    });
  } catch (err) {
    console.error('Erreur 2fa confirm:', err);
    return res.status(500).json({ error: 'Erreur serveur.' });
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
    deleteAllRefreshTokens(row.user_id);
    clearAuthCookies(res);
    console.warn(
      `RefreshToken réutilisé user_id=${row.user_id} — révocation totale`
    );
    return res.status(401).json({
      error: 'Anomalie détectée. Tous les appareils ont été déconnectés. Réauth MFA requise.',
      code: 'REFRESH_REUSE'
    });
  }

  if (row.status !== 'active' || isRefreshExpired(row)) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(incoming);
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
  const accessToken = signAccessToken(user);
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
    deleteAllRefreshTokens(user.id);
    clearAuthCookies(res);

    return res.json({ message: 'Mot de passe modifié. Reconnectez-vous via MFA.' });
  } catch (err) {
    console.error('Erreur change-password:', err);
    return res.status(500).json({ error: 'Erreur serveur.' });
  }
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
      'INSERT INTO users (username, password, role, two_factor_enabled) VALUES (?, ?, ?, 0)'
    ).run(trimmedUsername, hash, finalRole);

    return res.status(201).send(
      `Justicier ${trimmedUsername} enregistré ! Activez la 2FA : <a href="/setup-2fa.html">Enrôlement MFA</a>`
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

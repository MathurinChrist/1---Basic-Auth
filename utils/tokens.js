const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('../config/db');

const ACCESS_TOKEN_TTL = '15m';
const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000;
const REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production',
  path: '/'
};

function scopesForRole(role) {
  if (role === 'ADMIN') {
    return [
      'computers:admin',
      'computers:read',
      'batmobile:control',
      'batmobile:status',
      'armory:weapons',
      'profile:read'
    ];
  }
  return ['computers:read', 'batmobile:status', 'profile:read'];
}

function signAccessToken(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      role: user.role,
      scopes: scopesForRole(user.role)
    },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_TTL }
  );
}

function createRefreshToken(userId) {
  const token = crypto.randomBytes(48).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();

  db.prepare(`
    INSERT INTO refresh_tokens (user_id, token, expires_at, status)
    VALUES (?, ?, ?, 'active')
  `).run(userId, token, expiresAt);

  return { token, expiresAt };
}

function setAuthCookies(res, accessToken, refreshToken) {
  res.cookie('token', accessToken, {
    ...COOKIE_OPTIONS,
    maxAge: ACCESS_TOKEN_TTL_MS
  });
  res.cookie('refreshToken', refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: REFRESH_TOKEN_TTL_MS
  });
}

function clearAuthCookies(res) {
  res.clearCookie('token', { ...COOKIE_OPTIONS });
  res.clearCookie('refreshToken', { ...COOKIE_OPTIONS });
}

function revokeAllRefreshTokens(userId) {
  db.prepare(`
    UPDATE refresh_tokens
    SET status = 'revoked'
    WHERE user_id = ? AND status = 'active'
  `).run(userId);
}

function deleteAllRefreshTokens(userId) {
  db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(userId);
}

function markRefreshTokenUsed(token) {
  db.prepare(`
    UPDATE refresh_tokens
    SET status = 'used'
    WHERE token = ?
  `).run(token);
}

function findRefreshToken(token) {
  return db.prepare('SELECT * FROM refresh_tokens WHERE token = ?').get(token);
}

function isRefreshExpired(row) {
  return new Date(row.expires_at).getTime() < Date.now();
}

const ANSSI_PASSWORD_REGEX =
  /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/;

module.exports = {
  ACCESS_TOKEN_TTL,
  ACCESS_TOKEN_TTL_MS,
  REFRESH_TOKEN_TTL_MS,
  COOKIE_OPTIONS,
  scopesForRole,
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
};

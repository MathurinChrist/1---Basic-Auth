const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('../config/db');

const ACCESS_TOKEN_TTL = '15s';
const REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production',
  path: '/'
};

function signAccessToken(user, is2FAVerified = false) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      role: user.role,
      is2FAVerified: Boolean(is2FAVerified)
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
    maxAge: 15 * 1000
  });
  res.cookie('refreshToken', refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: REFRESH_TOKEN_TTL_MS
  });
}

function clearAuthCookies(res) {
  res.clearCookie('token', { path: '/' });
  res.clearCookie('refreshToken', { path: '/' });
}

function revokeAllRefreshTokens(userId) {
  db.prepare(`
    UPDATE refresh_tokens
    SET status = 'revoked'
    WHERE user_id = ? AND status = 'active'
  `).run(userId);
}

function revokeRefreshToken(token) {
  db.prepare(`
    UPDATE refresh_tokens
    SET status = 'revoked'
    WHERE token = ?
  `).run(token);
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
  REFRESH_TOKEN_TTL_MS,
  COOKIE_OPTIONS,
  signAccessToken,
  createRefreshToken,
  setAuthCookies,
  clearAuthCookies,
  revokeAllRefreshTokens,
  revokeRefreshToken,
  markRefreshTokenUsed,
  findRefreshToken,
  isRefreshExpired,
  ANSSI_PASSWORD_REGEX
};

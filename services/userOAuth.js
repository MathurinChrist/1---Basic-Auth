const db = require('../config/db');
const crypto = require('crypto');

function saveOAuthSession(state, codeVerifier) {
  db.prepare(`
    INSERT INTO oauth_sessions (state, code_verifier)
    VALUES (?, ?)
  `).run(state, codeVerifier);
}

function consumeOAuthSession(state) {
  const row = db
    .prepare('SELECT * FROM oauth_sessions WHERE state = ?')
    .get(state);

  if (!row) return null;

  db.prepare('DELETE FROM oauth_sessions WHERE state = ?').run(state);
  return row;
}

function upsertGoogleUser(profile) {
  const existing = db
    .prepare('SELECT * FROM users WHERE google_sub = ? OR email = ?')
    .get(profile.sub, profile.email);

  if (existing) {
    db.prepare(`
      UPDATE users
      SET google_sub = ?,
          email = ?,
          display_name = ?,
          picture = ?,
          auth_provider = 'google'
      WHERE id = ?
    `).run(
      profile.sub,
      profile.email || null,
      profile.name || null,
      profile.picture || null,
      existing.id
    );
    return db.prepare('SELECT * FROM users WHERE id = ?').get(existing.id);
  }

  const usernameBase = (profile.email || profile.sub || 'google_user')
    .split('@')[0]
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .slice(0, 40);

  let username = usernameBase;
  let i = 1;
  while (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
    username = `${usernameBase}_${i++}`;
  }

  const placeholderPassword = crypto.randomBytes(32).toString('hex');

  const info = db.prepare(`
    INSERT INTO users (
      username, password, role, google_sub, email, display_name, picture,
      auth_provider, two_factor_enabled
    ) VALUES (?, ?, 'USER', ?, ?, ?, ?, 'google', 1)
  `).run(
    username,
    placeholderPassword,
    profile.sub,
    profile.email || null,
    profile.name || null,
    profile.picture || null
  );

  return db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
}

module.exports = {
  saveOAuthSession,
  consumeOAuthSession,
  upsertGoogleUser
};

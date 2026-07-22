const db = require('../db');

function logAudit(username, action, ipAddress, userAgent) {
  try {
    db.prepare(`
      INSERT INTO connexions_audit (username, action, ip_address, user_agent)
      VALUES (?, ?, ?, ?)
    `).run(username || 'INCONNU', action, ipAddress || 'N/A', userAgent || 'N/A');
  } catch (err) {
    console.error('[AUDIT] Impossible de consigner l\'événement:', err.message);
  }
}

function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || 'N/A';
}

function getUserAgent(req) {
  return req.headers['user-agent'] || 'N/A';
}

module.exports = { logAudit, getClientIp, getUserAgent };

const { logAudit, getClientIp, getUserAgent } = require('../utils/audit');

function isAuthenticated(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }

  if (req.path.startsWith('/api/')) {
    return res.status(401).send('Authentification requise. Badge de session manquant ou expiré.');
  }

  return res.redirect(401, '/auth/login');
}

function isAdmin(req, res, next) {
  if (req.session?.user?.role === 'ADMIN') {
    return next();
  }

  return res.status(403).send(
    'Accès refusé : Droits d\'accès insuffisants (Rôle ADMIN requis).'
  );
}

function checkFingerprint(req, res, next) {
  if (!req.session || !req.session.user) {
    return next();
  }

  const currentIp = getClientIp(req);
  const currentUa = getUserAgent(req);
  const storedIp = req.session.ipAddress;
  const storedUa = req.session.userAgent;

  if (!storedIp || !storedUa) {
    return next();
  }

  if (storedIp !== currentIp || storedUa !== currentUa) {
    const username = req.session.user.username;
    console.warn(
      `[ALERTE FRAUDE] Empreinte suspecte pour ${username} — ` +
      `IP attendue: ${storedIp} / reçue: ${currentIp} — ` +
      `UA modifié: ${storedUa !== currentUa}`
    );

    logAudit(username, 'FRAUD', currentIp, currentUa);

    return req.session.destroy((err) => {
      if (err) {
        console.error('Erreur destruction session fraude:', err);
      }
      res.clearCookie('bat_identity');
      return res
        .status(403)
        .send(
          'ALERTE SÉCURITÉ : Empreinte de session suspecte détectée ' +
          '(changement d\'IP ou de navigateur). Session détruite. Accès bloqué.'
        );
    });
  }

  return next();
}

module.exports = { isAuthenticated, isAdmin, checkFingerprint };

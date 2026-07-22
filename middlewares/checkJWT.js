const jwt = require('jsonwebtoken');

function extractAccessToken(req) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.cookies?.token) {
    return req.cookies.token;
  }
  return null;
}

function checkJWT(req, res, next) {
  const token = extractAccessToken(req);

  if (!token) {
    return res.status(401).json({
      error: 'AccessToken manquant ou expiré.',
      code: 'ACCESS_TOKEN_MISSING'
    });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(401).json({
      error: 'AccessToken invalide ou expiré.',
      code: 'ACCESS_TOKEN_EXPIRED'
    });
  }
}

function checkScope(requiredScope) {
  return (req, res, next) => {
    const scopes = req.user?.scopes || [];
    if (!scopes.includes(requiredScope)) {
      return res.status(403).json({
        error: `Scope manquant : ${requiredScope}`,
        code: 'SCOPE_DENIED'
      });
    }
    return next();
  };
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Rôle ADMIN requis.' });
  }
  return next();
}

module.exports = { checkJWT, checkScope, requireAdmin, extractAccessToken };

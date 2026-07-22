const express = require('express');
const {
  buildGoogleAuthorizeUrl,
  exchangeCodeForTokens,
  decodeIdToken,
  createPkceBundle
} = require('../services/oauth');
const {
  saveOAuthSession,
  consumeOAuthSession,
  upsertGoogleUser
} = require('../services/userOAuth');
const {
  signAccessToken,
  createRefreshToken,
  setAuthCookies
} = require('../utils/tokens');
const { logAudit, getClientIp, getUserAgent } = require('../utils/audit');

const router = express.Router();

router.get('/login/google', (req, res) => {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
    return res.status(500).send(
      'OAuth Google non configuré. Ajoutez GOOGLE_CLIENT_ID et GOOGLE_CLIENT_SECRET dans .env'
    );
  }

  const { state, codeVerifier, codeChallenge } = createPkceBundle();
  saveOAuthSession(state, codeVerifier);

  const authorizeUrl = buildGoogleAuthorizeUrl({ state, codeChallenge });
  return res.redirect(authorizeUrl);
});

router.get('/callback/google', async (req, res) => {
  const { code, state, error, error_description: errorDescription } = req.query;

  if (error) {
    return res
      .status(403)
      .send(`Accès refusé par Google : ${errorDescription || error}`);
  }

  if (!code || !state) {
    return res.status(400).send('Paramètres OAuth manquants (code / state).');
  }

  const oauthSession = consumeOAuthSession(String(state));
  if (!oauthSession) {
    return res.status(403).send('State OAuth invalide ou déjà consommé (CSRF).');
  }

  try {
    const tokens = await exchangeCodeForTokens({
      code: String(code),
      codeVerifier: oauthSession.code_verifier
    });

    if (!tokens.id_token) {
      return res.status(502).send('ID Token absent de la réponse Google.');
    }

    const profile = decodeIdToken(tokens.id_token);
    if (!profile.sub) {
      return res.status(502).send('Profil Google invalide (sub manquant).');
    }

    const user = upsertGoogleUser(profile);
    const accessToken = signAccessToken(user);
    const { token: refreshToken } = createRefreshToken(user.id);
    setAuthCookies(res, accessToken, refreshToken);

    logAudit(user.username, 'LOGIN', getClientIp(req), getUserAgent(req));

    if (req.session) {
      req.session.user = {
        id: user.id,
        username: user.username,
        role: user.role,
        email: user.email,
        provider: 'google'
      };
    }

    return res.redirect('/dashboard.html');
  } catch (err) {
    console.error('Erreur callback Google:', err.details || err.message);
    return res.status(500).send('Échec de l\'échange OAuth avec Google.');
  }
});

module.exports = router;

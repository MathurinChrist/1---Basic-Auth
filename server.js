require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const path = require('path');

const authRouter = require('./routes/auth');
const apiRouter = require('./routes/api');
const oauthRouter = require('./routes/oauth');

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.JWT_SECRET) {
  console.error('[FATAL] JWT_SECRET manquant dans .env');
  process.exit(1);
}

app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://cdn.jsdelivr.net'],
        styleSrc: [
          "'self'",
          'https://cdn.jsdelivr.net',
          'https://fonts.googleapis.com',
          "'unsafe-inline'"
        ],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'https://cdn.jsdelivr.net'],
        imgSrc: ["'self'", 'data:', 'https://lh3.googleusercontent.com'],
        connectSrc: ["'self'"]
      }
    }
  })
);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.use(
  session({
    secret: process.env.JWT_SECRET,
    resave: false,
    saveUninitialized: false,
    name: 'bat_oauth_sid',
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      maxAge: 15 * 60 * 1000
    }
  })
);

app.use(express.static(path.join(__dirname, 'public')));

app.use(authRouter);
app.use(oauthRouter);
app.use(apiRouter);

app.get('/', (req, res) => {
  if (req.cookies?.refreshToken) {
    return res.redirect('/dashboard.html');
  }
  return res.redirect('/login.html');
});

app.listen(PORT, () => {
  console.log(`[BATORDINATEUR] Serveur démarré sur http://localhost:${PORT}`);
});

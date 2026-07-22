require('dotenv').config();

const express = require('express');
const session = require('express-session');
const SqliteStore = require('better-sqlite3-session-store')(session);
const path = require('path');

const db = require('./db');
const authRouter = require('./routes/auth');
const batRouter = require('./routes/bat');
const { checkFingerprint } = require('./middlewares/authCheck');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    store: new SqliteStore({
      client: db,
      expired: {
        clear: true,
        intervalMs: 15 * 60 * 1000
      }
    }),
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    name: 'bat_identity',
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      maxAge: 1800000
    }
  })
);

app.use(checkFingerprint);
app.use(express.static(path.join(__dirname, 'public')));
app.use('/auth', authRouter);
app.use('/', batRouter);

app.get('/', (req, res) => {
  if (req.session?.user) {
    return res.redirect('/bat-computer');
  }
  return res.redirect('/auth/login');
});

app.listen(PORT, () => {
  console.log(`[BATORDINATEUR] Serveur démarré sur http://localhost:${PORT}`);
});

require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');

const authRouter = require('./routes/auth');
const apiRouter = require('./routes/api');

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.JWT_SECRET) {
  console.error('[FATAL] JWT_SECRET manquant dans .env');
  process.exit(1);
}

app.set('trust proxy', 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

app.use(authRouter);
app.use(apiRouter);

app.get('/', (req, res) => {
  if (req.cookies?.refreshToken) {
    return res.redirect('/dashboard.html');
  }
  return res.redirect('/login.html');
});

app.listen(PORT, () => {
  console.log(`[BATORDINATEUR] JWT server http://localhost:${PORT}`);
});

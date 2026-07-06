# 🛠️ Explications Techniques - Système de Sécurité de la Batcave

Ce document décrit en détail l'architecture, la structure de la base de données et les mesures de sécurité implémentées dans le cadre du TP1 pour le système sécurisé du Bat-Ordinateur.

---

## 📐 Architecture Globale

Le projet repose sur une architecture client-serveur classique utilisant **Node.js** et **Express** pour le backend, et du **HTML/JS natif** avec **Bootstrap** pour l'interface graphique.

```
┌────────────────────────────────────────────────────────┐
│                      NAVIGATEUR /                      │
│                  APPLICATION CLIENT                    │
└──────────────────────────┬─────────────────────────────┘
                           │  Requêtes HTTP (REST APIs)
                           │  En-tête Authorization: Basic
                           ▼
┌────────────────────────────────────────────────────────┐
│                  SERVEUR NODE.js / EXPRESS             │
│   Middleware d'Authentification (checkAuth)            │
│   Validation des contributions & Limitation de débit   │
└──────────────────────────┬─────────────────────────────┘
                           │  SQL Queries (better-sqlite3)
                           ▼
┌────────────────────────────────────────────────────────┐
│                   BDD SQLITE (database.db)             │
│   Tables : users, reports, logs                        │
└────────────────────────────────────────────────────────┘
```

---

## 🗄️ Modélisation de la Base de Données (SQLite)

Le stockage local est géré par **better-sqlite3** dans le fichier `database.db`. Ce pilote synchrone et rapide est idéal pour ce type d'application légère. La base contient trois tables :

### 1. Table `users`
Stocke les justiciers et administrateurs habilités.
```sql
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT DEFAULT 'USER'
);
```
- **username**: Un index `UNIQUE` empêche les doublons.
- **password**: Contient l'empreinte de sécurité générée par Bcrypt (ne stocke jamais en clair).
- **role**: Gère l'accès basé sur les rôles (RBAC). Valeurs : `'USER'` ou `'ADMIN'`.

### 2. Table `reports`
Stocke les notes de mission rédigées par les justiciers.
```sql
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  content TEXT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
```
- **user_id**: Clé étrangère pointant vers `users(id)`, garantissant la traçabilité du rapport.

### 3. Table `logs`
Stocke un historique de chaque accès réussi aux endpoints protégés.
```sql
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  route TEXT NOT NULL,
  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

---

## 🛡️ Stratégie Sécurité & Protection

### 1. Chiffrement et Hachage (Bcrypt)
Lors de l'inscription (`POST /register`), le mot de passe est haché avec un sel (salt round) de `10` à l'aide du module `bcrypt`. 
Lors de la connexion, `bcrypt.compare` dérive le mot de passe soumis et le compare de manière sécurisée (protégée contre les attaques temporelles) pour valider l'accès.

### 2. Middleware d'Authentification (`checkAuth`)
Le middleware sécurise l'accès aux routes privées (ex: `/bat-computer`, `/api/secrets`, `/api/me`, `/api/reports`, `/api/logs`).
- **Extraction & Décodage** : Il extrait l'en-tête `Authorization`, valide le format `Basic <base64>`, décode la chaîne de caractères Base64 en UTF-8 (`username:password`).
- **Validation en Base** : Il charge le compte depuis la table `users`.
- **Rôle Habilité** : Seul le rôle `'ADMIN'` est autorisé. Un rôle `'USER'` ou un utilisateur non présent reçoit un code de statut `403 Forbidden` ou `401 Unauthorized`.
- **Response headers** : En cas d'identifiants incorrects ou absents, il ajoute l'en-tête HTTP `WWW-Authenticate: Basic realm="Batcave HQ"` pour inciter le client à s'authentifier.

### 3. Limitation du débit (Anti Brute-force/Rate Limiting)
Pour bloquer les attaques par dictionnaire :
- Un compteur en mémoire (`failedAttempts`) suit les échecs consécutifs par identifiant.
- Au bout de **3 échecs consécutifs**, le compte est temporairement marqué comme bloqué dans l'objet `blockedUntil`.
- Toute tentative ultérieure dans les **30 secondes** suivantes reçoit un code `423 Locked` avec le temps restant, sans faire de calcul lourd de hachage ou de requête en base de données.

### 4. Déconnexion HTTP (`/logout`)
L'authentification HTTP Basic étant intrinsèquement gérée par le cache d'identification du navigateur, il est complexe de la clore proprement sans effacer ce cache. La route `/logout` et le script client résolvent cela :
- Le client appelle la route `/logout` en lui passant de manière délibérée des identifiants erronés (`logout:logout`).
- La réponse HTTP `401 Unauthorized` reçue pousse le navigateur à écraser son cache d'identifiants Basic Auth par ces fausses informations obsolètes.
- Les informations de session correspondantes stockées dans le `sessionStorage` côté client (`batName` et `batPass`) sont également intégralement supprimées.

# 🛡️ Système de Sécurité de la Batcave - TP1

Bienvenue dans l'interface de contrôle du **Bat-Ordinateur**. Ce projet implémente un serveur d'authentification centralisé en Node.js/Express, sécurisé par cryptage **Bcrypt**, stocké localement via **SQLite**, avec un design thématique sombre et futuriste inspiré de l'univers de Batman.

---

## 🚀 Comment lancer le projet

### Étape 1 : Prérequis
Assurez-vous que [Node.js](https://nodejs.org/) (version 18+) est installé sur votre machine.

### Étape 2 : Installer les dépendances
Ouvrez votre terminal dans le dossier du projet (`batcave-security` ou `1---Basic-Auth`) et exécutez la commande suivante pour restaurer les packages :
```bash
npm install
```
*Note : Cette commande installe `express`, `bcrypt` et `better-sqlite3`.*

### Étape 3 : Démarrer le serveur
Pour démarrer le serveur de la Batcave (sur le port `3000`), exécutez :
```bash
npm start
```
Si vous souhaitez développer ou modifier le code en direct, utilisez le mode surveillance (rechargement automatique) :
```bash
npm run dev
```

Une fois démarré, vous devriez voir le message suivant dans votre console :
```
[BATORDINATEUR] Serveur démarré sur http://localhost:3000
```

---

## 🧪 Guide de Test & Validation

### 1. Inscription d'un Justicier (`/register.html`)
1. Ouvrez votre navigateur Web et accédez à l'adresse suivante : [http://localhost:3000/register.html](http://localhost:3000/register.html).
2. Utilisez le formulaire interactif :
   - **Nom de Code (Identifiant)**: Saisissez un pseudonyme (ex: `batman_admin`). **Important :** Le nom d'utilisateur ne doit pas contenir d'espaces et sera automatiquement nettoyé avec `.trim()`. Si vous saisissez un espace en plein milieu ou laissez le champ vide, une erreur sera retournée.
   - **Code d'Accès** : Saisissez un mot de passe d'au moins **8 caractères** (ex: `supersecret123`). Les mots de passe trop courts (< 8 caractères) sont refusés par la validation de sécurité.
   - **Niveau d'Autorisation** : Sélectionnez le rôle. 
     - **ADMIN** : Vous donne le plein accès au Bat-Ordinateur (requis pour voir l'Arsenal et le registre d'audit).
     - **USER** : Accès limité. Un utilisateur USER sera rejeté lors des requêtes d'accès aux routes privées (HTTP 403 Forbidden).
3. Cliquez sur **Ajouter au Registre**. Si tout est correct, vous serez redirigé automatiquement vers le tableau de bord du Bat-Ordinateur.
4. **Test de robustesse** : Essayez de vous inscrire une deuxième fois avec le même identifiant : le serveur interceptera l'erreur SQLite et renverra un code de statut **409 Conflict** au lieu de crasher.

---

### 2. Accès au Bat-Ordinateur (`/bat-computer`)
1. Rendez-vous sur [http://localhost:3000/bat-computer](http://localhost:3000/bat-computer).
2. Si vous n'avez pas de session Basic Auth active dans votre navigateur ou sur `sessionStorage`, le serveur renverra une réponse `401 Unauthorized`.
3. Le navigateur affichera alors la boîte de dialogue d'authentification native (Basic Auth). Saisissez les identifiants d'un utilisateur **ADMIN** précédemment inscrit (ex: `batman_admin` / `supersecret123`).
4. Une fois connecté, la console Web vous demande de synchroniser localement vos accès via une invite (prompt) JavaScript. Saisissez à nouveau le login et le mot de passe afin de permettre le stockage sécurisé dans le `sessionStorage` temporaire (ceci permet au front-end d'injecter manuellement l'en-tête `Authorization: Basic <base64>` exigé dans la consigne lors des appels `fetch()`).
5. **Vérification du Dashboard** :
   - Un message de bienvenue personnalisé affiche : **"Bienvenue, Justicier [Nom d'utilisateur]"** avec votre identifiant système et votre rôle.
   - **L'Arsenal de la Batcave** s'affiche sous forme de grille de cartes générées dynamiquement (Batarang, Grappin, Gel explosif...).
   - **Note de mission** : Utilisez le formulaire en bas à gauche pour enregistrer un rapport. Il sera sauvegardé dans la table SQLite `reports` reliée à l'ID de votre utilisateur.
   - **Registre d'Audit** : La console de droite affiche en temps réel les accès au système (les endpoints consultés et le nom d'utilisateur associé).

---

### 3. Test de Déconnexion (`/logout`)
1. Sur le tableau de bord ([http://localhost:3000/bat-computer](http://localhost:3000/bat-computer)), cliquez sur le bouton rouge **Déconnexion** en haut à droite.
2. Le système efface automatiquement les identifiants stockés dans le `sessionStorage`.
3. Une requête est envoyée à `/logout` avec de fausses informations d'authentification pour vider le cache Basic Auth natif du navigateur, puis vous êtes redirigé vers `/register.html`.
4. Si vous tentez de retourner sur `/bat-computer`, le mot de passe vous sera à nouveau demandé.

---

### 4. Validation via cURL
Pour tester l'accès sécurisé en ligne de commande, vous pouvez exécuter la commande suivante dans votre terminal (remplacez par vos identifiants réels) :

```bash
curl -u "batman_admin:supersecret123" http://localhost:3000/api/secrets
```
- **Attendu** : Un JSON représentant la liste de l'arsenal sous forme de tableau d'objets.
- Si vous essayez avec de mauvais identifiants ou un rôle non habilité (`USER` au lieu de `ADMIN`), la commande retournera une erreur HTTP `401` ou `403`.

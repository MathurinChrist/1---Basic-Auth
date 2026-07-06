# 📬 Guide de Test du Bat-Ordinateur avec Postman

Ce guide explique étape par étape comment tester toutes les routes du système de sécurité de la Batcave en utilisant le logiciel **Postman**.

---

## 🛑 Prérequis
1. Démarrez le serveur Node.js en local (s'il n'est pas déjà actif) :
   ```bash
   npm start
   ```
   *Le serveur démarre sur le port `3000` (http://localhost:3000).*
2. Ouvrez **Postman** sur votre machine.

---

## 1. Créer un nouveau compte (`POST /register`)

Pour enregistrer un nouveau membre de la Batcave :
1. Créez une nouvelle requête dans Postman.
2. Configurez la méthode sur **`POST`** et l'URL sur `http://localhost:3000/register`.
3. Cliquez sur l'onglet **`Body`**, cochez **`raw`**, et sélectionnez **`JSON`** dans le menu déroulant à droite.
4. Saisissez les données JSON suivantes :
   ```json
   {
     "username": "postman_admin",
     "password": "supersecretpassword123",
     "role": "ADMIN"
   }
   ```
5. Cliquez sur **`Send`**.
   - **Réponse attendue** : Code HTTP `221 Created` (ou `201`) avec le texte : *"Justicier postman_admin enregistré avec succès sous le rôle ADMIN !"*.

---

## 2. Tester une route protégée sans authentification (`GET /api/me`)

Pour vérifier que le middleware bloque bien les intrus :
1. Créez une nouvelle requête de type **`GET`**.
2. Saisissez l'URL : `http://localhost:3000/api/me`.
3. Assurez-vous que l'onglet **`Authorization`** est configuré sur **`Inherit auth from parent`** ou **`No Auth`**.
4. Cliquez sur **`Send`**.
   - **Réponse attendue** : Code HTTP **`401 Unauthorized`**.
   - Dans le sous-onglet **`Headers`** de la réponse, vous devez voir l'en-tête :
     ```text
     WWW-Authenticate : Basic realm="Batcave HQ"
     ```

---

## 3. S'authentifier avec Basic Auth (`GET /api/me`)

Pour s'authentifier correctement :
1. Dans la même requête `GET http://localhost:3000/api/me` :
2. Allez dans l'onglet **`Authorization`**.
3. Dans la liste déroulante **`Type`**, sélectionnez **`Basic Auth`**.
4. Saisissez les identifiants que vous venez de créer :
   - **Username** : `postman_admin`
   - **Password** : `supersecretpassword123`
5. Cliquez sur **`Send`**.
   - **Réponse attendue** : Code HTTP **`200 OK`**.
   - Le corps de la réponse contient vos informations :
     ```json
     {
       "id": 3,
       "username": "postman_admin",
       "role": "ADMIN"
     }
     ```
6. **Vérification de l'en-tête** : Allez dans l'onglet **`Headers`** de votre requête (sous la barre d'adresse) et observez l'en-tête généré automatiquement par Postman :
   `Authorization: Basic cG9zdG1hbl9hZG1pbjpzdXBlcnNlY3JldHBhc3N3b3JkMTIz` *(qui correspond au Basic Auth encodé en Base64)*.

---

## 4. Consulter l'Arsenal de Secrets (`GET /api/secrets`)

1. Créez une requête **`GET`** pour `http://localhost:3000/api/secrets`.
2. Allez dans l'onglet **`Authorization`**, sélectionnez **`Basic Auth`** et entrez les mêmes identifiants.
3. Cliquez sur **`Send`**.
   - **Réponse attendue** : Un tableau JSON contenant tous les gadgets de Batman (Batarang, Grappin...).

---

## 5. Déposer un Rapport de Mission (`POST /api/reports`)

1. Créez une requête **`POST`** pour `http://localhost:3000/api/reports`.
2. Dans l'onglet **`Authorization`**, assurez-vous d'utiliser le **`Basic Auth`** avec l'utilisateur `postman_admin`.
3. Allez dans l'onglet **`Body`**, cochez **`raw`**, choisissez **`JSON`** et saisissez la note de mission :
   ```json
   {
     "content": "Rapport tactique rédigé en direct depuis Postman. Aucun incident à signaler."
   }
   ```
4. Cliquez sur **`Send`**.
   - **Réponse attendue** : Code HTTP **`201 Created`** avec le message : *"Rapport de mission consigné avec succès dans l'archive de la Batcave."*

---

## 6. Tester la restriction de rôle (`USER` vs `ADMIN`)

1. Créez un nouvel utilisateur avec le rôle **`USER`** en faisant un `POST /register` :
   ```json
   {
     "username": "robin_user",
     "password": "robinpassword123",
     "role": "USER"
   }
   ```
2. Tentez d'accéder à `/api/secrets` en changeant l'authentification Basic Auth pour utiliser `robin_user` / `robinpassword123`.
3. Cliquez sur **`Send`**.
   - **Réponse attendue** : Code HTTP **`403 Forbidden`** avec le message : *"Accès refusé : Droits d'accès insuffisants (Rôle ADMIN requis)..."*.

---

## 7. Tester la protection Anti-BruteForce (Rate Limiter)

1. Prenez l'utilisateur `postman_admin`.
2. Faites une requête sur `/api/me` en utilisant son login mais en saisissant un **mauvais mot de passe** plusieurs fois de suite.
   - **1ère tentative** : `401 Unauthorized` (*"Mot de passe ou identifiant incorrect. Tentative 1/3."*).
   - **2ème tentative** : `401 Unauthorized` (*"Mot de passe ou identifiant incorrect. Tentative 2/3."*).
   - **3ème tentative** : `423 Locked` (*"Compte bloqué : 3 échecs consécutifs. Accès suspendu pendant 30 secondes."*).
3. Si vous refaites une requête immédiatement (même avec le bon mot de passe), le serveur refusera la tentative avec un code **`423 Locked`** en affichant le nombre de secondes restantes de blocage.

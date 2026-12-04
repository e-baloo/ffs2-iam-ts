# Tester gratuitement un SSO React avec Microsoft Entra ID

Ce guide explique comment obtenir un annuaire Microsoft Entra ID de test, créer un utilisateur et connecter une SPA React avec OpenID Connect. L'application fonctionne sur ton poste ; aucun hébergement Azure n'est nécessaire.

**Sources consultées le 4 décembre 2026.** Les libellés du portail et les conditions d'inscription peuvent évoluer. Les noms anglais des menus sont indiqués pour faciliter leur recherche.

**Validation de l'exemple :** les extraits React/TypeScript, la configuration Vite et la page bridge ont été compilés ensemble dans un projet temporaire le 4 décembre 2026. Le build produit bien `dist/redirect.html`. Aucun compte ni tenant Microsoft n'a été créé pendant cette vérification : la connexion, la déconnexion et le SSO réels restent à valider avec ton environnement.

> **Périmètre : POC indépendant, pas intégration livrée dans FFS2 IAM.** Le dépôt contient actuellement des documents de conception. Ce test ne modifie pas le périmètre V1, qui intègre et teste Rauthy seulement. Il ne remplace pas le parcours serveur, le provisionnement et les règles d'autorisation du BC IAM décrits dans le [guide OIDC](10-comprendre-oidc.fr.md).

## 1. Ce que tu vas obtenir

- Un **tenant Entra ID** : un annuaire d'identités Microsoft dédié au test, ou un annuaire de test existant que tu es autorisé à administrer.
- Un **utilisateur membre** : par exemple `alice.test@<domaine-du-tenant>.onmicrosoft.com`.
- Une **inscription d'application** : elle identifie ta SPA auprès d'Entra ID.
- Une **SPA React locale** avec connexion et déconnexion Microsoft.
- Un test de **SSO entre deux applications** utilisant la même session Entra dans le navigateur.

```text
SPA React locale
  -> Page de connexion Microsoft Entra ID
  -> Authentification de l'utilisateur de test
  -> Retour vers l'application avec un code temporaire
  -> MSAL échange le code avec PKCE et traite les jetons
  -> React affiche l'utilisateur connecté
```

**SSO** signifie que la session Microsoft peut être réutilisée par une autre application. Cela ne garantit pas l'absence de sélection de compte, de consentement ou de demande MFA.

Le tenant Entra n'est pas un `customer` ou un `tenant` métier de FFS2 IAM. Une identité Microsoft ne donne pas automatiquement des appartenances ou des droits dans notre application.

## 2. Comprendre la gratuité avant de commencer

| Élément | Pour ce test |
| --- | --- |
| Microsoft Entra ID Free | Suffisant pour les utilisateurs et l'authentification OIDC de la SPA. |
| Licence Entra ID P1/P2 | Inutile pour ce POC. Ne pas activer d'essai Premium. |
| Licence Microsoft 365 / boîte mail | Inutile pour connecter l'utilisateur de test. |
| Hébergement de React | Local, sans ressource Azure. |
| Compte Azure gratuit | Parcours d'inscription proposé par Microsoft aux nouveaux clients ; conditions d'éligibilité à vérifier. |
| Carte bancaire | Demandée pour la vérification du compte Azure ; une autorisation temporaire d'environ 1 USD ou équivalent peut apparaître. |

### Garde-fous pour ne pas payer

1. Choisir **Try Azure for free**, pas **Pay as you go**, pour l'inscription initiale.
2. Ne créer ni VM, ni base de données, ni App Service, ni autre ressource Azure.
3. Ne pas acheter de licences Microsoft 365, Entra P1/P2 ou Entra Suite.
4. Ne pas activer d'essai avec renouvellement payant pour réaliser ce guide.
5. Ne pas basculer vers **Pay-As-You-Go** sans avoir lu et accepté les conditions.

Microsoft indique que le compte Azure gratuit ne débite pas de consommation sans passage volontaire au paiement à l'usage. L'autorisation bancaire temporaire de vérification est distincte d'une facture de consommation.

### Attention aux 30 jours

**L'édition Entra ID Free et l'essai Azure ne sont pas la même chose.** Le crédit Azure initial expire après 30 jours, ou plus tôt s'il est consommé. La FAQ Azure indique que le compte et ses services sont désactivés sans passage au paiement à l'usage.

Ce guide ne garantit donc pas que l'accès à un annuaire issu de cet essai sera conservé indéfiniment sans autre démarche. Réalise le POC pendant l'essai et vérifie les conditions applicables à ton compte si tu veux le conserver. L'absence de prix pour Entra ID Free ne constitue pas une garantie de maintien du compte de facturation.

Si une étape exige un achat ou une conversion Pay-As-You-Go, **arrête-toi** : cette conversion n'est pas nécessaire pour suivre le parcours de test gratuit décrit ici. Un compte déjà utilisé peut ne plus être éligible à l'offre initiale ; créer d'autres comptes ne permet pas de contourner ses conditions.

## 3. Préparer les comptes et le poste

Il faut :

- Un compte Microsoft personnel, ou un compte GitHub accepté par le parcours Azure.
- Un téléphone et une carte bancaire acceptés pour la vérification Azure.
- Un navigateur récent et un téléphone avec Microsoft Authenticator si l'inscription MFA le demande.
- Node.js et npm compatibles avec la version de Vite utilisée ; privilégier une version LTS récente supportée.
- Un éditeur, par exemple VS Code.

Vérifier les outils dans un terminal :

```sh
node --version
npm --version
```

**Séparer les usages :** garder le compte administrateur dans un profil de navigateur et utiliser un autre profil pour Alice. Ne pas faire les tests ordinaires avec le compte administrateur.

Si tu utilises un tenant existant, il doit être explicitement réservé ou autorisé pour ces tests. Ne modifie pas l'annuaire de production de ton entreprise pour suivre ce guide.

## 4. Obtenir l'annuaire Entra ID

### Option A — Tu n'as pas encore d'environnement Azure de test

1. Ouvrir la [page de création d'un compte Azure](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account).
2. Choisir **Try Azure for free** / **Essayer Azure gratuitement**.
3. Se connecter et compléter les informations demandées avec des données exactes.
4. Effectuer les vérifications du téléphone et de la carte bancaire.
5. Vérifier que l'offre choisie est bien le **compte Azure gratuit**, sans achat de licence Premium.
6. Une fois l'inscription terminée, ouvrir [le portail Azure](https://portal.azure.com), puis chercher **Microsoft Entra ID**.
7. Utiliser l'annuaire initial disponible, souvent nommé **Default Directory** / **Annuaire par défaut**.
8. Ouvrir également [le centre d'administration Entra](https://entra.microsoft.com) et vérifier que le même annuaire est sélectionné.

**Ne commence pas par `Manage tenants > Create`.** Microsoft réserve désormais la création de tenants Workforce supplémentaires depuis le portail aux clients payants. Pour les clients gratuits ou en essai, sa documentation renvoie vers l'inscription à un compte Azure gratuit. L'annuaire initial suffit à ce POC.

### Option B — Tu as déjà un tenant réservé aux tests

1. Ouvrir [entra.microsoft.com](https://entra.microsoft.com).
2. Utiliser le sélecteur d'annuaire, via le compte ou **Settings > Directories + subscriptions** selon l'interface.
3. Sélectionner le tenant de test.
4. Vérifier tes autorisations : **User Administrator** permet de créer l'utilisateur ; **Application Developer**, ou un rôle adéquat plus privilégié, permet l'inscription de l'application.

Le créateur d'un tenant reçoit normalement le rôle **Global Administrator**. Cela ne signifie pas que tout compte disposant d'un abonnement Azure peut administrer n'importe quel annuaire.

### Noter les identifiants du tenant

Dans **Entra ID > Overview** / **Vue d'ensemble**, noter :

| Valeur | Exemple fictif / utilisation |
| --- | --- |
| Nom de l'annuaire | `FFS2 Test` ou le nom de l'annuaire initial. |
| Directory (tenant) ID | Un UUID, utilisé dans l'URL d'autorité MSAL. |
| Domaine initial | Par exemple `<domaine-du-tenant>.onmicrosoft.com`, à utiliser pour créer Alice. |

Utiliser le **domaine réellement affiché**, pas un domaine inventé. Aucun achat de domaine ni réglage DNS n'est requis.

## 5. Créer un utilisateur de test

Avec le compte administrateur :

1. Aller dans **Entra ID > Users > All users** / **Utilisateurs > Tous les utilisateurs**.
2. Choisir **New user > Create new user** / **Nouvel utilisateur > Créer un utilisateur**.
3. Renseigner :

   | Champ | Valeur |
   | --- | --- |
   | User principal name | `alice.test`, puis sélectionner le domaine réel du tenant. |
   | Display name | `Alice Test`. |
   | User type | `Member` / `Membre`. |
   | Password | Génération automatique du mot de passe initial. |
   | Account enabled | Activé. |

4. Ne lui attribuer **aucun rôle administrateur** et **aucune licence payante**.
5. Choisir **Review + create**, puis **Create**.
6. Conserver le nom de connexion complet et le mot de passe initial dans un gestionnaire de mots de passe. Ne pas les ajouter au dépôt ou à cette documentation.

`alice.test@<domaine-du-tenant>.onmicrosoft.com` est un **identifiant de connexion — UPN**. Il n'a pas besoin d'une boîte mail et ne garantit pas l'existence d'une adresse mail utilisable.

### Effectuer la première connexion d'Alice

1. Dans le profil de navigateur réservé au test, ouvrir [myaccount.microsoft.com](https://myaccount.microsoft.com).
2. Se connecter avec le nom complet d'Alice et son mot de passe initial.
3. Changer le mot de passe si Microsoft le demande.
4. Terminer l'inscription MFA si elle est demandée, par exemple avec Microsoft Authenticator.
5. Garder ce profil ouvert pour les tests suivants.

**Ne désactive pas les Security defaults pour supprimer une demande MFA.** Ces protections de base sont disponibles gratuitement. Une demande MFA n'est pas un échec du SSO et ne nécessite pas une licence P1 pour ce parcours.

## 6. Inscrire la SPA dans Entra ID

Revenir au profil administrateur et vérifier le tenant sélectionné.

1. Aller dans **Entra ID > App registrations** / **Inscriptions d'applications**.
2. Choisir **New registration** / **Nouvelle inscription**.
3. Donner le nom `FFS2 React SSO Test A`.
4. Choisir **Single tenant only** / **Comptes dans cet annuaire d'organisation uniquement**.
5. Créer l'inscription avec **Register** / **Inscrire**.
6. Dans **Overview**, copier :
   - **Application (client) ID** : l'identifiant de la SPA ;
   - **Directory (tenant) ID** : l'identifiant de l'annuaire.
7. Dans **Authentication**, ajouter une URI de redirection avec la plateforme **Single-page application**, pas **Web** :

   ```text
   http://localhost:5173/redirect.html
   ```

   Selon la version du portail, passer par **Add a platform** ou **Redirect URI configuration > Add Redirect URI**.

8. Enregistrer la configuration.

### Réglages à ne pas activer

- **Certificates & secrets** : ne pas créer de `client_secret`. React ne peut pas garder un secret confidentiel.
- **Implicit grant and hybrid flows** : ne pas cocher les options d'émission implicite d'ID tokens ou d'access tokens. Le POC utilise **Authorization Code avec PKCE**.
- **Allow public client flows** : ne pas l'activer pour ce POC ; déclarer la plateforme SPA suffit.
- **API permissions** : ce test ne lit pas Microsoft Graph. Aucune permission comme `Directory.Read.All` ou `User.ReadWrite.All` n'est nécessaire.

Si `Microsoft Graph > User.Read` a été ajouté par défaut, il peut être retiré pour ce POC dédié : le code ci-dessous ne demande que les scopes d'authentification `openid` et `profile`. Ne retire pas de permissions d'une application existante utilisée ailleurs.

Il n'est pas nécessaire de configurer du **SAML SSO** dans les applications d'entreprise pour cette SPA OIDC. L'inscription crée aussi un objet d'application d'entreprise, mais le protocole du POC reste OIDC.

**Point de contrôle :** l'inscription appartient au tenant de test et contient l'URI `http://localhost:5173/redirect.html` sous la plateforme **SPA**.

## 7. Créer le POC React local

Les commandes suivantes créent **un projet séparé**, dans un répertoire de travail de ton choix, pas une implémentation du BC IAM dans ce dépôt.

L'exemple cible **MSAL Browser 5.31.0**, **MSAL React 5.9.0**, **React 19.3.1** et **Vite 8.4.1**, versions consultées pour ce guide. Vite 8 demande Node.js `^20.19.0 || >=22.12.0` ; choisir une version encore supportée. Conserver le `package-lock.json` généré pour reproduire l'installation.

```sh
npm create vite@latest entra-sso-react -- --template react-ts
cd entra-sso-react
npm install
npm install --save-exact react@19.3.1 react-dom@19.3.1 @azure/msal-browser@5.31.0 @azure/msal-react@5.9.0
npm install --save-dev --save-exact vite@8.4.1
```

Le générateur Vite et les autres dépendances du template ne sont pas figés par ce guide. Ne pas accepter une mise à niveau majeure des bibliothèques d'authentification sans relire leurs instructions de migration.

### 7.1. Configuration locale — `.env.local`

Créer ce fichier à la racine du nouveau projet, en remplaçant les deux identifiants par ceux de l'inscription :

```dotenv
VITE_ENTRA_CLIENT_ID=<application-client-id>
VITE_ENTRA_TENANT_ID=<directory-tenant-id>
VITE_ENTRA_REDIRECT_URI=http://localhost:5173/redirect.html
```

Les variables `VITE_*` sont intégrées dans le JavaScript public. `clientId` et `tenantId` sont des identifiants publics ; **ne jamais y mettre un mot de passe ou un secret client**. Vérifier que `.env.local` reste ignoré par Git. Redémarrer Vite après une modification de ce fichier.

### 7.2. Initialisation — `src/main.tsx`

Remplacer le contenu de `src/main.tsx` par :

```tsx
import { createRoot } from "react-dom/client";
import { PublicClientApplication } from "@azure/msal-browser";
import { MsalProvider } from "@azure/msal-react";
import App from "./App";

const clientId = import.meta.env.VITE_ENTRA_CLIENT_ID;
const tenantId = import.meta.env.VITE_ENTRA_TENANT_ID;
const redirectUri = import.meta.env.VITE_ENTRA_REDIRECT_URI;

if (!clientId || !tenantId || !redirectUri) {
  throw new Error("Renseigner les trois variables VITE_ENTRA_* dans .env.local.");
}

if (new URL(redirectUri).origin !== window.location.origin) {
  throw new Error("L'application et redirect.html doivent avoir la même origine.");
}

const instance = new PublicClientApplication({
  auth: {
    clientId,
    authority: `https://login.microsoftonline.com/${tenantId}`,
    redirectUri,
    postLogoutRedirectUri: redirectUri,
  },
  cache: {
    cacheLocation: "sessionStorage",
  },
});

instance.initialize()
  .then(() => {
    createRoot(document.getElementById("root")!).render(
      <MsalProvider instance={instance}>
        <App />
      </MsalProvider>,
    );
  })
  .catch(() => {
    document.getElementById("root")!.textContent =
      "Échec de l'initialisation MSAL. Vérifier la configuration locale.";
  });
```

Une seule instance MSAL est créée, hors des composants. `MsalProvider` prend en charge le cycle MSAL ; ne pas ajouter un second traitement manuel du callback dans `App`.

### 7.3. Connexion et déconnexion — `src/App.tsx`

Remplacer le contenu de `src/App.tsx` par :

```tsx
import { useState } from "react";
import { InteractionStatus } from "@azure/msal-browser";
import { useIsAuthenticated, useMsal } from "@azure/msal-react";

export default function App() {
  const { instance, accounts, inProgress } = useMsal();
  const authenticated = useIsAuthenticated();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const disabled = busy || inProgress !== InteractionStatus.None;

  async function login() {
    setBusy(true);
    setError("");
    try {
      const result = await instance.loginPopup({
        scopes: ["openid", "profile"],
      });
      instance.setActiveAccount(result.account);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    setBusy(true);
    setError("");
    try {
      await instance.logoutPopup({ account: accounts[0] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main>
      <h1>Test SSO React / Entra ID</h1>
      <p>{authenticated ? accounts[0]?.username : "Non connecté"}</p>
      {authenticated ? (
        <button disabled={disabled} onClick={logout}>Déconnexion Microsoft</button>
      ) : (
        <button disabled={disabled} onClick={login}>Connexion Microsoft</button>
      )}
      {error && <p role="alert">{error}</p>}
    </main>
  );
}
```

Cet exemple suppose **un seul compte de test dans le cache**. Il ne gère pas la sélection entre plusieurs comptes déjà connectés. Les popups sont déclenchées par un clic utilisateur, pas par un effet React automatique.

### 7.4. Page de retour MSAL v5 — `redirect.html`

**Important : les popups standard de MSAL v5 nécessitent une page bridge.** Utiliser simplement `/` comme callback, comme dans certains anciens tutoriels, n'est pas suffisant pour cet exemple.

Créer `redirect.html` **à la racine du projet, à côté de `index.html`**, pas dans `public/`, pour que Vite traite l'import npm :

```html
<!doctype html>
<html lang="fr">
  <head>
    <meta charset="UTF-8" />
    <title>Retour de connexion Microsoft</title>
  </head>
  <body>
    <p>Traitement de l'authentification...</p>
    <script type="module">
      import { broadcastResponseToMainFrame } from "@azure/msal-browser/redirect-bridge";

      broadcastResponseToMainFrame().catch(() => {
        document.body.textContent = "Impossible de transmettre le retour à l'application.";
      });
    </script>
  </body>
</html>
```

Cette page ne doit charger ni React, ni `MsalProvider`, ni un routeur. Elle est utilisée pour la connexion **et** le retour de déconnexion popup.

### 7.5. Configuration Vite — `vite.config.ts`

Remplacer le contenu de `vite.config.ts` par :

```ts
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  input: {
    main: "index.html",
    redirect: "redirect.html",
  },
  server: {
    host: "localhost",
    port: 5173,
    strictPort: true,
    headers: {
      "Cache-Control": "no-store",
    },
  },
});
```

L'option `input` à la racine correspond à **Vite 8.4.1** et inclut la page bridge dans le build. `strictPort` empêche un changement silencieux de port.

La page bridge et ses ressources doivent être sur la même origine que l'application, sans en-tête **Cross-Origin-Opener-Policy** sur la page bridge. Ce POC n'ajoute pas cet en-tête. Si tu utilises un proxy local, vérifier qu'il ne l'injecte pas et qu'il ne réécrit pas `redirect.html` vers `index.html`.

### 7.6. Lancer l'application

```sh
npm run dev
```

Ouvrir **`http://localhost:5173/`**, pas `127.0.0.1`, dans le profil de navigateur d'Alice. HTTP est admis pour ce test localhost ; un déploiement réel utiliserait HTTPS.

Vérification de compilation, facultative mais utile :

```sh
npm run build
```

Le build ne teste pas l'authentification Microsoft et ne déploie rien dans Azure.

## 8. Vérifier la connexion puis le SSO

### Test A — La connexion fonctionne

1. Ouvrir l'application locale dans le profil d'Alice.
2. Cliquer sur **Connexion Microsoft** et autoriser la popup.
3. Si nécessaire, choisir **Utiliser un autre compte** et saisir le nom complet d'Alice.
4. Terminer la connexion, la MFA et le consentement éventuel.
5. Vérifier que la popup se ferme et que React affiche le nom de connexion d'Alice.

Comme Alice s'est déjà connectée à `myaccount.microsoft.com`, Microsoft peut réutiliser cette session dès ce premier test. Pour voir une authentification complète, utiliser un nouveau profil sans session Microsoft, puis y conserver cette session pour le test suivant.

**Ne clique pas sur Déconnexion avant de vérifier le SSO.** La déconnexion Microsoft peut supprimer la session fournisseur que l'autre application doit réutiliser.

### Test B — Deux applications indépendantes réutilisent la même session

Recharger la même SPA peut seulement relire son cache : ce n'est pas une preuve suffisante de SSO entre applications. Pour un test plus explicite :

1. Dans le **même tenant**, inscrire une seconde application `FFS2 React SSO Test B` comme en section 6.
2. Lui attribuer son propre `clientId` et cette URI sous la plateforme **SPA** :

   ```text
   http://localhost:5174/redirect.html
   ```

3. Reproduire la section 7 dans un autre répertoire, par exemple `entra-sso-react-b` : adapter le nom dans la commande de création.
4. Dans son `.env.local`, utiliser le **clientId B**, le **même tenantId** et `VITE_ENTRA_REDIRECT_URI=http://localhost:5174/redirect.html`.
5. Dans son `vite.config.ts`, remplacer `port: 5173` par `port: 5174`.
6. Lancer B dans un deuxième terminal, en laissant A ouverte.
7. Dans le **même profil de navigateur**, ouvrir `http://localhost:5174/` et cliquer sur **Connexion Microsoft**.
8. Sélectionner Alice si nécessaire et accepter le consentement propre à B s'il est demandé.

**Résultat attendu :** B peut réutiliser la session Entra d'Alice sans lui demander systématiquement son mot de passe. A et B ont des inscriptions et des caches applicatifs distincts ; la réutilisation vient de la session Microsoft.

Ne pas ajouter `prompt: "login"` à la demande, car cela force une nouvelle authentification. Une politique Microsoft peut néanmoins demander une MFA ou une reconnexion ; noter le résultat observé plutôt que de conclure que le SSO garantit zéro interaction.

### Test C — Déconnexion

Cliquer sur **Déconnexion Microsoft** dans l'une des applications. Vérifier la fin du parcours dans la popup et l'affichage local « Non connecté ».

L'autre application peut conserver temporairement son propre cache et afficher encore Alice. **La déconnexion fournisseur ne vide pas instantanément tous les caches des autres SPA et ne révoque pas automatiquement tous les access tokens déjà émis.** Ce POC ne teste pas une révocation globale des sessions applicatives.

## 9. Dépannage

| Symptôme | Vérifications |
| --- | --- |
| Création d'un tenant supplémentaire bloquée | Utiliser l'annuaire initial de l'inscription gratuite ; ne pas acheter un abonnement pour contourner le blocage. |
| Offre Azure gratuite indisponible | Vérifier l'éligibilité du compte et du pays. Ne pas accepter automatiquement Pay-As-You-Go. |
| Création d'utilisateur ou d'application refusée | Vérifier le tenant sélectionné et les rôles du compte administrateur. Les droits Azure sur une ressource ne donnent pas automatiquement ces droits Entra. |
| `AADSTS50011` — URI de retour incorrecte | Vérifier l'URI enregistrée, le chemin `/redirect.html`, le schéma, l'hôte et la configuration locale ; rester sur le même port partout. |
| `AADSTS700016` — application introuvable | Vérifier que le `clientId` appartient au `tenantId` configuré ; ne pas utiliser l'Object ID à la place du client ID. |
| `AADSTS50020` — compte du mauvais annuaire | Utiliser Alice, membre du tenant de test, pas un compte personnel absent de cet annuaire. |
| `AADSTS50105` — affectation utilisateur requise | Si l'application d'entreprise exige une affectation, faire affecter directement Alice par un administrateur autorisé ; inutile de créer des groupes Premium. |
| Consentement administrateur demandé | Faire examiner les scopes par l'administrateur ; ne pas acheter de licence et ne pas accorder des permissions larges pour débloquer le test. |
| Popup bloquée ou `interaction_in_progress` | Autoriser les popups et attendre la fin de l'interaction. Ne pas lancer plusieurs connexions simultanées. |
| Popup qui ne se ferme pas / timeout | Vérifier le bridge MSAL v5, sa compilation par Vite, la même origine et l'absence de COOP sur cette page. Ouvrir manuellement la page prouve seulement qu'elle est servie, pas que le retour d'authentification fonctionne. |
| Message « même origine » de l'exemple | Ouvrir `localhost`, pas `127.0.0.1`, et faire correspondre le port avec `.env.local`. |
| Inscription Authenticator / MFA demandée | Terminer l'inscription. Les Security defaults ne sont pas une fonctionnalité Premium à acheter. |
| Pas de connexion automatique dans un autre navigateur | Les sessions ne sont pas partagées entre profils, navigateurs ou sessions privées indépendantes. |

Utiliser Chrome ou Edge récent sur poste de développement pour ce POC popup. Les navigateurs mobiles, Safari et les intégrations en iframe nécessitent d'autres validations ; ne pas extrapoler le succès de ce test à tous les navigateurs.

## 10. Limites de sécurité et lien avec FFS2 IAM

- `useIsAuthenticated()` indique qu'un compte est connu dans le cache MSAL ; **ce n'est pas une décision d'autorisation serveur** ni une preuve de session fournisseur toujours valide.
- Le cache `sessionStorage` convient à ce POC autonome, mais il est accessible au JavaScript. Il **ne remplace pas** les règles de stockage des credentials applicatifs prévues pour FFS2 IAM.
- Ce test n'appelle aucune API métier. Si tu en ajoutes une ultérieurement, elle devra valider un **access token destiné à sa propre audience**, ses scopes/rôles et ses autorisations métier. Un ID token ou un token Microsoft Graph ne constitue pas un credential générique pour ton API.
- Ne jamais publier des jetons, mots de passe, QR codes MFA ou captures contenant des credentials. Les messages d'erreur du POC peuvent contenir des identifiants : les expurger avant partage.
- Une authentification Entra réussie ne crée ni utilisateur interne IAM, ni membership customer/tenant, ni permission métier.
- Le test n'établit pas une preuve de passkey résistante au phishing conforme aux politiques de FFS2 IAM. Une connexion avec mot de passe et Authenticator ne suffit pas à démontrer cette exigence.
- L'intégration prévue dans IAM utilise un callback côté serveur et ses propres sessions. **Ne pas copier l'inscription SPA de ce POC telle quelle pour ce client serveur** : son inscription, son authentification de client et ses callbacks devront être conçus séparément.

## 11. Fin du test et nettoyage

1. Arrêter les serveurs Vite avec `Ctrl+C`.
2. Dans le tenant de test, supprimer les inscriptions d'applications A et B si elles ne servent plus.
3. Supprimer Alice ou désactiver sa connexion si elle doit être conservée.
4. Vérifier qu'aucune ressource Azure ou licence payante n'a été créée et qu'aucun essai avec renouvellement n'est actif.
5. Si tu veux supprimer le tenant, suivre la procédure Microsoft : elle exige de supprimer ses dépendances. **Ne pas supprimer le compte administrateur restant avant d'avoir terminé.**

Annuler un produit de facturation nommé `Microsoft Entra ID Free` n'est pas la procédure de suppression du tenant. Ne pas supprimer un tenant partagé avec d'autres usages.

### Checklist de réussite

- [ ] Tenant de test sélectionné ; aucun changement dans l'annuaire de production.
- [ ] Offre gratuite vérifiée ; aucun achat Premium ni passage au paiement à l'usage.
- [ ] Alice créée comme membre, sans rôle administrateur ni licence Microsoft 365.
- [ ] Première connexion et inscription MFA terminées si requises.
- [ ] Application A single-tenant et URI déclarée sous la plateforme SPA.
- [ ] Aucun `client_secret` dans React.
- [ ] Page bridge MSAL v5 servie sur la même origine et incluse dans le build.
- [ ] Connexion d'Alice observable dans React.
- [ ] Session Entra réutilisée dans B, avec les interactions réellement observées notées.
- [ ] Limites de l'essai Azure de 30 jours comprises.
- [ ] Nettoyage réalisé ou conservation de l'environnement explicitement décidée.

## 12. Sources officielles

- [Compte Azure gratuit : inscription, carte bancaire, frais et expiration](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account).
- [Création de tenant : restriction aux clients payants et parcours gratuit](https://learn.microsoft.com/en-us/entra/fundamentals/create-new-tenant).
- [Microsoft Entra ID : présentation de l'édition gratuite](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id#FAQ).
- [Microsoft Entra ID Free : objet de facturation et absence de frais propres](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/microsoft-entra-id-free).
- [Création des utilisateurs](https://learn.microsoft.com/en-us/entra/fundamentals/how-to-create-delete-users).
- [Security defaults et MFA sans licence Premium](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults).
- [Inscription d'application](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app).
- [Configuration de l'URI de redirection](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-redirect-uri) et [règles, notamment localhost](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url).
- [MSAL Browser 5.31.0 : bridge de redirection](https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/msal-browser-v5.31.0/lib/msal-browser/docs/redirect-bridge.md).
- [MSAL Browser : migration vers v5](https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/msal-browser-v5.31.0/lib/msal-browser/docs/v4-migration.md).
- [MSAL React 5.9.0 : hooks](https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/msal-react-v5.9.0/lib/msal-react/docs/hooks.md).
- [Vite 8.4.1 : option `input`](https://github.com/vitejs/vite/blob/v8.4.1/docs/config/shared-options.md#input).
- [Suppression d'un tenant Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/directory-delete-howto).

Les versions sont consultables dans le registre npm : [MSAL Browser](https://registry.npmjs.org/@azure/msal-browser/5.31.0), [MSAL React](https://registry.npmjs.org/@azure/msal-react/5.9.0), [React](https://registry.npmjs.org/react/19.3.1), [Vite](https://registry.npmjs.org/vite/8.4.1).

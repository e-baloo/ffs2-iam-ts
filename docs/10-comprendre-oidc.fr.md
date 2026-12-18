# Comprendre OIDC et son rôle dans notre BC IAM

Ce guide explique l'architecture prévue, pas une solution déjà implémentée. Il complète le [plan d'authentification](03-authentication-security.md).

**Décision fournisseur mise à jour le 15 décembre 2026 (ADR-048/051) : Keycloak est le fournisseur OIDC humain initial et le fournisseur amont initial d'authentification machine derrière des contrats IAM. IAM émet le JWT machine stable ; le Batch n'appelle pas Keycloak directement.** Un realm de test Keycloak 26.8.2 séparé contient un client PKCE public et un flow WebAuthn Passwordless requis avec UV ; l'import et sa configuration sont vérifiés, mais aucun parcours humain normal ni flux machine n'est qualifié. Un callback de bootstrap opérateur et un vérificateur de token existent, mais aucun flux public humain ou machine n'est qualifié. La preuve AMR privée ne vaut pas preuve UV avant qualification du flow WebAuthn/mapper. Entra ID et Google restent des adaptateurs humains futurs ; plusieurs connexions approuvées par customer restent prévues. Keycloak n'est pas démarré par le Compose principal. Rauthy a été retiré de ce Compose ; ses volumes existants sont conservés. Voir [la décision Keycloak](19-keycloak-provider-adoption.md).

**Pour les utilisateurs humains ordinaires des deux customers initiaux, Alpha `1000000001` et Beta `1000000002`, une passkey résistante au phishing et sa preuve vérifiée sont obligatoires par défaut.** Mot de passe, OTP email ou MFA générique ne suffisent pas à cette éligibilité. Les autres profils customer restent des possibilités conceptuelles futures ; le minimum obligatoire des opérateurs/administrateurs n'est pas abaissé.

**L'idée essentielle : Keycloak (autorité d'authentification sélectionnée), Entra ID ou Google peuvent vérifier l'identité. Notre BC IAM décide à quels customers et tenants cette identité peut accéder. OIDC est le protocole utilisé entre eux, pas un serveur supplémentaire.**

Les schémas utilisent Mermaid. Pour les afficher graphiquement, ouvrir ce fichier avec un lecteur Markdown compatible Mermaid. Chaque schéma est également expliqué dans le texte.

Les noms d'endpoints et de permissions des exemples sont illustratifs : ils ne figent pas les contrats de l'API. Les identités sont fictives ; les valeurs par défaut approuvées de l'annuaire fake sont indiquées dans la section 6.

## 1. Les composants : qui fait quoi ?

| Terme | Ce que c'est | Dans notre application |
| --- | --- | --- |
| **Authentification** | Vérifier « qui est cette personne ? ». | Keycloak est l'autorité cible ; Entra ID et Google sont des possibilités futures. |
| **Autorisation** | Décider « a-t-elle le droit de faire cette action ? ». | IAM vérifie les appartenances/rôles ; le BC métier contrôle aussi ses ressources et règles métier. |
| **IdP** — Identity Provider | Un fournisseur d'identité. | Keycloak pour l'authentification V1 ; Entra ID/Google dans une intégration future. |
| **OIDC** — OpenID Connect | Un protocole permettant à une application d'obtenir une preuve d'authentification d'un IdP. | Le BC IAM l'utilise pour connecter les utilisateurs. |
| **OAuth 2.0** | Un cadre d'autorisation permettant d'obtenir des jetons d'accès à des API. OIDC s'appuie dessus pour l'authentification. | Utilisé sous OIDC et pour les intégrations machine. |
| **BC IAM** | Notre service TypeScript/NestJS de gestion des accès applicatifs. | Identités internes, appartenances, rôles, sessions, vérification gRPC, audit. |
| **BC Core** | Un service métier, par exemple en TypeScript. | Reçoit les requêtes et fait appliquer les décisions d'accès à ses données. |
| **SPA** | L'application JavaScript exécutée dans le navigateur. | Affiche l'interface et appelle les API. |

### Schéma 1 — Vue d'ensemble

```mermaid
flowchart LR
    B["Navigateur / SPA"]
    subgraph V1["Processus BC IAM — TypeScript / NestJS, V1"]
        I["Application IAM"]
        F["Adaptateur fake Customer / Tenant intégré"]
        I -->|"Port applicatif d'annuaire — appel interne"| F
    end
    C["BC Core — TypeScript"]
    E["Microsoft Entra ID — futur / exemple"]
    G["Google — futur / exemple"]
    L["Keycloak — autorité cible V1, intégration non achevée"]

    B -->|"Connexion et session — HTTPS"| I
    B -->|"Requête métier + JWT applicatif — HTTPS"| C
    C -->|"Vérifier l'accès — gRPC authentifié"| I
    I <-->|"OIDC — customer A"| E
    I <-->|"OIDC — customer B"| G
    I <-->|"OIDC — customers A et C"| L
```

Lecture :

- Un opérateur configure les connexions OIDC approuvées de chaque customer ; un customer peut en accepter plusieurs.
- Dans cet exemple d'architecture, le customer A peut accepter Entra ID **et** Keycloak ; B peut accepter Google ; C Keycloak. Keycloak est sélectionné pour la V1, mais le flux IAM complet n'est pas encore implémenté.
- Ce sont des **connexions alternatives approuvées**, pas trois passages successifs ni un broker obligatoire. Chacune doit satisfaire la politique du customer.
- En V1, l'adaptateur fake intégré fournit les références Customer/Tenant derrière un port applicatif ; aucun service Organisation séparé n'est déployé.
- Après la connexion, le BC Core interroge IAM pour les accès applicatifs, pas Entra ID pour chaque requête métier.

La propriété des Customer/Tenant reste **conceptuellement hors d'IAM**, dans le BC Organisation. L'adaptateur fake remplace cette dépendance au runtime V1 sans implémenter ce BC : IAM peut démarrer sans dépendance réseau vers un véritable service Organisation. Le simulateur d'événements/snapshots reste un **harnais de test de la future frontière**, pas un BC réellement déployé. Le fake ne crée ni inscription libre ni contournement d'authentification ; les connexions et appartenances illustrées dans les schémas nécessitent un provisionnement explicite.

Les flèches OIDC résument un échange qui implique aussi le navigateur. Le schéma suivant montre ce détail.

### Documentation publique des API HTTP

La V1 doit publier une **spécification OpenAPI et une Swagger UI publiques, sans authentification pour consulter la documentation**. Elles sont servies sur `/api-docs` (interface) et `/api-docs/openapi.json` (document), activées par défaut et désactivables avec `IAM_OPENAPI_ENABLED=false` (ADR-084). Swagger documente les API HTTP, pas nativement les contrats gRPC.

Cette publication expose les contrats et des exemples fictifs, **pas l'annuaire réel des Customer/User**, des credentials, des jetons utilisables ou des détails sensibles des validateurs externes. Elle n'ajoute pas d'interface de management de production. Les appels « Try it out » restent soumis aux contrôles normaux de l'API : authentification, RBAC et scope, protections des cookies/Origin/CSRF et step-up lorsque requis. Aucun credential n'est persisté dans le `localStorage` du navigateur.

### Pourquoi conserver IAM si Entra ID gère déjà les utilisateurs ?

Entra ID peut gérer ses propres groupes et autorisations, mais il ne devient pas automatiquement propriétaire de nos règles applicatives :

- un utilisateur peut appartenir à plusieurs customers ;
- une session n'a qu'un seul customer ;
- plusieurs tenants de ce customer peuvent être accessibles ;
- nos rôles customer et tenant sont indépendants ;
- changer de customer doit invalider toutes les sessions du User interne concerné.

IAM fournit cette couche commune, que l'utilisateur se connecte avec Keycloak (cible V1) ou, dans le futur, Microsoft/Google.

## 2. Une connexion utilisateur, puis le choix du customer

Prenons Alice, déjà provisionnée dans IAM et autorisée sur les customers `1000000001` et `1000000002`. Pour cet **exemple pédagogique d'adaptateur Entra futur**, les deux acceptent explicitement cette connexion et une preuve de passkey résistante au phishing vérifiée, conforme à leurs défauts. Ce provisionnement d'Alice et des connexions n'est pas une donnée implicite du fake ; Entra n'est pas livré en V1.

La connexion comporte désormais **deux phases distinctes** :

1. **Authentifier Alice**, sans ouvrir de session métier : elle choisit un fournisseur et IAM vérifie l'identité via OIDC.
2. **Confirmer son customer de travail** : IAM lui donne un ticket opaque limité à cette sélection, puis crée une session et un JWT applicatif après confirmation. S'il n'y a qu'un customer éligible compatible au démarrage du parcours, la confirmation est automatique ; avec plusieurs, Alice choisit dans la liste paginée ; avec aucun, aucune session n'est créée. Si un autre customer devient éligible pendant ce parcours, il ne lui est pas proposé immédiatement : il sera disponible à la prochaine occasion.

Le mécanisme OIDC reste **Authorization Code avec PKCE**. Le navigateur revient avec un code temporaire ; IAM échange ce code contre une preuve d'identité auprès du fournisseur.

### Schéma 2 — Exemple futur Entra ID, puis sélection du customer

```mermaid
sequenceDiagram
    autonumber
    actor U as Alice
    participant B as Navigateur / SPA
    participant I as BC IAM
    participant P as Entra ID
    participant D as Base IAM

    U->>B: Se connecter et choisir Microsoft
    B->>I: Démarrer une connexion Entra approuvée
    Note over B,I: Si nécessaire, préciser la connexion / l'annuaire<br/>Cela ne choisit pas le customer de travail
    I->>I: Préparer state, nonce et PKCE<br/>Mémoriser la connexion et l'issuer attendu
    I-->>B: Redirection vers Entra ID
    B->>P: Ouvrir la page de connexion
    P-->>B: Connexion avec passkey requise / consentement si nécessaire
    U->>B: S'authentifier auprès d'Entra ID
    P-->>B: Redirection vers le callback IAM avec code + state
    B->>I: Appeler le callback avec code + state
    I->>I: Vérifier la transaction de connexion
    I->>P: Échanger le code + preuve PKCE<br/>Authentifier le client serveur
    P-->>I: ID token et autres jetons selon la demande
    I->>I: Valider l'ID token, l'issuer attendu<br/>et la preuve de passkey requise
    I->>D: Résoudre l'identité exacte et vérifier le User
    D-->>I: User connu et actif
    I->>D: Enregistrer contexte de sélection + audit / outbox<br/>lié au navigateur et à la connexion vérifiée
    I-->>B: Cookie de ticket opaque Secure/HttpOnly<br/>Redirection vers l'écran de choix
    Note over B,I: Ticket sans customer de travail<br/>Aucun nouveau JWT métier ou refresh applicatif
    B->>I: Lister mes customers avec le cookie de sélection<br/>page=1, pageSize=25 (défauts)
    I->>D: Vérifier les appartenances et politiques de connexion
    D-->>I: Customers accessibles 1000000001 et 1000000002
    I-->>B: Alpha et Beta filtrés pour Alice<br/>totalItems=2, totalPages=1
    B-->>U: Sur quel customer veux-tu travailler ?
    U->>B: Choisir 1000000002
    B->>I: Confirmer le customer avec le ticket<br/>et les protections Origin / CSRF
    I->>D: Revérifier ticket, versions, User, customer active,<br/>appartenance et politique<br/>Consommer le ticket et créer session / refresh / audit / outbox atomiquement
    D-->>I: Transaction validée
    I-->>B: JWT applicatif pour 1000000002<br/>Cookie refresh HttpOnly et suppression du cookie de sélection
    B-->>U: Afficher l'application
```

Le callback OIDC ne fournit donc **pas encore de JWT applicatif**. Le ticket de sélection reste dans un cookie ; le JWT n'est renvoyé que dans la réponse HTTPS à l'API de confirmation du customer, après la transaction. Le schéma montre une page contenant deux customers compatibles : avec un seul customer éligible au total, l'interface appelle automatiquement cette même API, avec les protections Origin/CSRF. Un GET de callback ou de redirection ne crée pas de session métier.

Le schéma montre le cas réussi. Si l'identité est inconnue, si aucun customer n'est accessible ou si le choix est devenu invalide, IAM ne crée pas de session métier.

### Le ticket opaque : authentifié ne veut pas encore dire « en session métier »

Ce ticket est une valeur aléatoire, **pas un JWT de travail ni un customer par défaut**. IAM conserve l'état temporaire correspondant côté serveur : User, identité/connexion vérifiée, validité, version de sécurité et état de consommation. Il conserve une empreinte du ticket, pas sa valeur brute.

| Étape | Ce qu'Alice peut faire | Ce qu'elle ne peut pas faire |
| --- | --- | --- |
| Avant OIDC | Choisir une connexion approuvée et se connecter. | Lister les appartenances d'un utilisateur non authentifié. |
| Avec le ticket de sélection | Lister ses customers compatibles et en confirmer un ; abandonner le parcours. | Appeler Core, gérer des rôles, accéder à un tenant ou renouveler un JWT métier. |
| Avec la session customer et son JWT | Appeler les API prévues selon les permissions du customer/tenant. | Transformer le ticket de sélection en accès global ou mélanger des customers. |

Règles de sécurité :

- cookie Secure/HttpOnly, contexte lié au navigateur, défaut global `PT5M` (cinq minutes), minimum `PT1S`, maximum `PT5M`, pas de refresh du ticket ;
- contrôles Origin/CSRF sur confirmation et annulation ;
- la liste peut être relue tant que le ticket est valide, mais une confirmation réussie consomme le ticket une seule fois ;
- appartenance, statuts, versions de sécurité et de politique de connexion revérifiés à la confirmation, même si la liste affichée les autorisait auparavant ;
- consommation du ticket et création de la session dans la même transaction ; un double clic ne doit pas créer deux sessions ;
- ticket invalidé s'il expire, si le User est désactivé ou si sa version de sécurité a changé ; jamais dans une URL ou un log ;
- les BC métier et les endpoints de management/refresh n'acceptent jamais ce ticket comme credential.

Ce **contexte de présélection n'est pas une session métier sans customer** : l'invariant « une session métier = un customer » reste inchangé. Si la sélection remplace un customer de travail existant, elle applique aussi la règle de switch global : toutes les anciennes sessions du User concerné sont invalidées.

Le ticket n'a pas encore de customer de travail : sa durée globale ne passe donc pas par une configuration customer, ni par un customer fictif ou par défaut. La gestion des requêtes concurrentes et la reprise après perte d'une réponse restent des contrats à préciser. Le ticket est un mécanisme interne à IAM, pas un nouveau type de token défini par OIDC.

### Schéma 2 bis — Les deux phases, en résumé

```mermaid
flowchart LR
    P["Choisir le fournisseur / la connexion"]
    A["OIDC : identité vérifiée"]
    T["Ticket opaque de sélection<br/>Aucun accès métier"]
    L{"Total des customers éligibles compatibles<br/>toutes pages confondues ?"}
    M["Plusieurs : afficher la liste paginée et choisir"]
    A1["Un seul : confirmer automatiquement"]
    N["Aucun : pas de session"]
    C["Même API de confirmation protégée<br/>Revérifier et consommer atomiquement"]
    S["Session liée à ce customer<br/>JWT applicatif + refresh"]
    P --> A --> T --> L
    L -->|"Plusieurs"| M --> C
    L -->|"Un"| A1 --> C
    L -->|"Zéro"| N
    C --> S
```

### Choix du fournisseur et choix du customer : deux décisions différentes

Un bouton « Microsoft » choisit une famille de fournisseur, pas forcément la connexion Entra exacte. IAM doit résoudre une configuration approuvée : par exemple une connexion/annuaire explicitement choisi, ou une application Entra multi-annuaire dont les issuers acceptés sont contrôlés. Il ne découvre pas aveuglément un issuer fourni par le navigateur.

Le choix du customer de travail vient **après** cette authentification. La liste ne contient que les customers `active` dont le User est membre actif et dont la politique de connexion est satisfaite par l'identité et la preuve vérifiées. Avoir le même issuer ne suffit pas forcément : client/audience, niveau d'authentification et configuration approuvée comptent aussi.

Si un autre customer exige une connexion différente, une nouvelle authentification peut être nécessaire. Si elle renvoie un autre couple `(issuer, sub)`, il s'agit d'un autre User interne, pas d'une appartenance automatiquement ajoutée grâce au même email.

### Toutes les listes sont paginées

**Toute liste de collection de ressources utilise une pagination par numéro de page**, pas un curseur. Cela couvre les listes du port d'annuaire fake et les collections HTTP de sélection, de self-service, d'appartenances, de rôles et de management. Le contrat est désormais approuvé :

| Paramètre | Règle |
| --- | --- |
| `page` | Entier strictement positif ; première page `1`, et `1` si le paramètre est omis. `0`, les valeurs négatives et non entières sont invalides. |
| `pageSize` | Entier ; défaut `25`, minimum `10`, maximum `100`, bornes incluses. Toute valeur non entière ou hors bornes est rejetée, jamais ramenée silencieusement à une borne. |

La réponse logique exacte est `{items, pagination: {page, pageSize, totalItems, totalPages}}`. Les totaux portent sur **tout l'ensemble autorisé et filtré**, avant le découpage : `totalPages = ceil(totalItems / pageSize)` pour un ensemble non vide. Une liste vide a `totalItems: 0` et `totalPages: 0`. Une page positive au-delà de la dernière renvoie HTTP `200`, `items: []`, les totaux réels et le numéro de page demandé, sans revenir automatiquement à la dernière page.

**Le minimum de `10` concerne la taille demandée, pas le nombre d'éléments renvoyés.** Une petite liste ou la dernière page peut contenir moins de `10` éléments. Dans le parcours d'Alice autorisée sur Alpha et Beta, les défauts `page=1`, `pageSize=25` renvoient les deux customers (`totalItems=2`, `totalPages=1`) ; `page=2` avec la même taille renvoie une page vide avec ces mêmes totaux. Le jeu fake par défaut reste inchangé. Les tests multi-pages utilisent des fixtures supplémentaires injectées, jamais `pageSize=1`, qui est invalide. Voir [le contrat et son exemple JSON](05-contracts.md#numbered-page-list-contract).

Le filtrage d'autorisation précède le comptage et la pagination : les éléments et les métadonnées ne portent que sur le périmètre autorisé du sujet. Avec un ticket de sélection, ce périmètre se limite aux customers éligibles compatibles. **Un seul élément sur la dernière page ne signifie pas un seul customer éligible au total** : les autres peuvent être sur les pages précédentes. La décision initiale de confirmation automatique compte tous les éligibles, toutes pages confondues. À la confirmation, IAM revérifie le customer choisi et son état courant, mais une hausse du nombre de customers éligibles ne réinitialise pas le parcours en cours.

Chaque appel revérifie les permissions et utilise l'état courant : `items` et les totaux doivent être cohérents **dans une même réponse**, sans snapshot partagé entre plusieurs pages. Une création, une suppression ou un changement de droits peut déplacer des éléments entre deux appels. Le tri est stable, avec l'identifiant canonique pour départager les égalités ; les libellés ne sont pas des identifiants. Le calcul de l'offset `(page - 1) * pageSize` doit être contrôlé contre les débordements avant son utilisation en base.

Les appels gRPC d'introspection, de vérification et de vérification par lot (`IntrospectSession`, `CheckPermission`, `CheckPermissions`) ne sont pas des API de liste : un lot d'entrées fixé par l'appelant n'est pas paginé.

### Et un customer par défaut ?

On peut proposer un **customer réel préféré ou utilisé précédemment** dans l'écran de sélection. Cela ne donne aucun droit : IAM doit toujours le revérifier avant de créer la session.

Pour **exactement un customer éligible compatible au démarrage du parcours, toutes pages confondues**, la confirmation est automatique, sans écran de choix. Elle conserve les mêmes contrôles d'appartenance, statuts, versions et politique, et la même transaction « consommer le ticket → créer session / refresh / audit / outbox ». La mutation des cookies passe par l'API de confirmation protégée Origin/CSRF, jamais par un GET non sûr. Plusieurs customers imposent une liste de choix paginée ; aucun customer éligible signifie aucune session. Si un deuxième customer devient éligible pendant la préparation, on ne change pas le parcours en cours : le customer choisi est revérifié et le nouveau peut être proposé la prochaine fois. Aucun customer fictif ou global ne contourne cette étape.

### Ce qu'il faut retenir

1. **Alice ne donne pas son mot de passe Microsoft à IAM.** Elle se connecte sur la page du fournisseur.
2. Le navigateur transporte le **code de retour**, mais l'échange contre les jetons OIDC se fait **entre IAM et Entra ID**, côté serveur.
3. IAM vérifie ensuite ses propres appartenances : une connexion Microsoft réussie n'accorde pas automatiquement un accès à l'application.
4. IAM délivre d'abord un ticket limité à la sélection du customer, puis crée sa session et son JWT applicatif **après confirmation revérifiée**, automatique s'il n'y a qu'un customer éligible compatible.
5. Avec Google ou Keycloak, le principe reste le même ; les paramètres et certaines validations changent selon le fournisseur.

Si Alice possède déjà une session chez le fournisseur, celui-ci peut éviter une nouvelle saisie du mot de passe : c'est le **SSO**, selon sa politique de connexion.

### Et si l'identité est inconnue d'IAM ?

Dans notre V1, il n'y a pas d'inscription libre : IAM refuse l'accès tant qu'un administrateur n'a pas provisionné l'identité et son appartenance. « Compte Google valide » ne signifie donc pas « utilisateur autorisé de notre application ».

### Compte local Keycloak : défaut passkey et exemple futur avec code email

**Oui, un utilisateur peut se connecter sans compte Entra ou Google.** Il choisit une connexion approuvée « Compte local — Keycloak ». Son compte est local **à Keycloak**, pas à notre base IAM : Keycloak gère le mot de passe, sa récupération, la vérification de l'adresse et les facteurs d'authentification.

IAM reste un client OIDC. Il ne reçoit **ni le mot de passe ni le code email** ; il reçoit la preuve d'authentification vérifiée du fournisseur. Le ticket de sélection et la session métier fonctionnent exactement comme dans le parcours Entra.

Le customer impose le profil de connexion autorisé. **Les défauts V1 d'Alpha et Beta exigent une passkey résistante au phishing vérifiée**, pas mot de passe + OTP email. Un futur profil customer approuvé pourrait exiger **mot de passe + OTP email** ; cet exemple de capacité n'est pas le profil livré par défaut. L'utilisateur ne décide pas à chaque login de désactiver un facteur exigé. Ni une autre connexion, ni le SSO, ni la sélection/switch/refresh ne doivent contourner la politique ou abaisser le minimum opérateur/administrateur.

### Schéma 2 ter — Exemple de profil futur avec code email

Ce schéma pédagogique montre un **profil customer futur approuvé imposant mot de passe + code email**, sans exemption SSO/appareil mémorisé. Il ne décrit pas l'éligibilité par défaut d'Alpha/Beta en V1 : ce niveau y est insuffisant sans preuve passkey. Ce n'est pas une option laissée à Alice lors du login ; les customers compatibles de cet exemple nécessiteraient une politique explicite distincte.

```mermaid
sequenceDiagram
    autonumber
    actor U as Alice
    participant B as Navigateur / SPA
    participant I as BC IAM
    participant R as Keycloak
    participant M as Service email / messagerie
    participant D as Base IAM

    U->>B: Choisir Compte local — Keycloak
    B->>I: Démarrer la connexion Keycloak approuvée
    I-->>B: Redirection OIDC avec state / nonce / PKCE
    B->>R: Ouvrir la page de connexion Keycloak
    U->>R: Saisir email et mot de passe sur cette page
    R->>R: Vérifier le mot de passe et la politique
    R->>M: Envoyer le code à l'adresse du compte
    M-->>U: Recevoir le code email
    U->>R: Saisir le code sur la page Keycloak
    R->>R: Vérifier le code et terminer l'authentification
    R-->>B: Redirection vers IAM avec code OIDC + state
    Note over B,R: Code email et code OIDC sont différents
    B->>I: Callback OIDC
    I->>R: Échanger le code OIDC avec la preuve PKCE
    R-->>I: ID token et jetons selon la demande
    I->>I: Valider identité / connexion / preuve d'authentification
    I->>D: Vérifier le User et créer contexte / audit / outbox
    D-->>I: Transaction validée
    I-->>B: Cookie de ticket opaque et écran de sélection
    B->>I: Lister les customers compatibles<br/>page + pageSize
    I-->>B: items filtrés par appartenance et politique<br/>+ métadonnées de pagination
    U->>B: Choisir un customer autorisé
    B->>I: Confirmer avec ticket et protections Origin / CSRF
    I->>D: Revérifier versions, customer active, appartenance et politique<br/>Consommer le ticket et créer session / refresh / audit / outbox atomiquement
    D-->>I: Transaction validée
    I-->>B: JWT applicatif + cookie refresh<br/>Supprimer le cookie de sélection
```

Si le mot de passe ou le code est incorrect, expiré ou refusé par Keycloak, ce parcours ne délivre pas de preuve d'authentification réussie à IAM. La session IAM n'est créée qu'après validation du customer ; aucun endpoint IAM de vérification de mot de passe/OTP n'est ajouté.

### Code email, MFA et vérification d'adresse : ne pas les confondre

| Usage du code | Ce qu'il prouve |
| --- | --- |
| Après le mot de passe, lors d'une connexion | Une vérification supplémentaire via la messagerie. Elle est moins robuste qu'une passkey résistante au phishing. |
| Sans mot de passe | Un parcours passwordless, pas automatiquement MFA. Un login général par email seul n'est pas un profil V1 retenu. |
| À l'activation du compte | Le contrôle de l'adresse à ce moment-là, pas l'utilisation d'un second facteur à chaque connexion. |

Keycloak peut proposer plusieurs facteurs selon sa configuration, mais leur disponibilité ne prouve pas quel facteur a été utilisé lors d'un login. IAM ne doit accepter que le marqueur WebAuthn privé après qualification du flow Passwordless avec UV obligatoire et du mapper AMR ; OTP/MFA générique, récupération et SSO plus faible doivent être rejetés. Aucun realm Keycloak n'a encore été configuré ou qualifié.

**Ne pas présenter mot de passe + email comme une MFA forte ou conforme au NIST.** Le [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#ooba) exclut l'email de l'authentification hors bande conforme à ses exigences, sans interdire ses usages distincts de vérification d'adresse/récupération. Les codes sont sensibles au phishing et à la compromission de la messagerie. Si cette même boîte permet de réinitialiser le mot de passe, sa compromission peut aussi contourner les deux vérifications.

Pour les **opérateurs de plateforme et administrateurs IAM de chaque customer, une authentification résistante au phishing est obligatoire**, par exemple une passkey/FIDO2. Une MFA générique ou mot de passe + OTP email ne suffit pas ; aucun réglage customer ne peut abaisser ce minimum. IAM doit vérifier une preuve fournisseur adaptée à la politique : ne pas supposer qu'un indicateur générique « MFA » distingue email OTP et passkey, ni que les claims `acr`, `amr`, `auth_time` sont tous fournis. Une preuve insuffisante ne satisfait pas la politique obligatoire.

### Actions administratives sensibles : une preuve de moins de cinq minutes

**Seules les opérations API les plus sensibles** exigent une authentification résistante au phishing réellement effectuée et vérifiée, âgée de **moins de `PT5M`** :

- changements de rôles, de leurs permissions et de leurs attributions, y compris création/suppression et auto-attribution explicite ;
- retrait d'un administrateur, y compris suspension ou rétrogradation effective ;
- configuration des connexions d'authentification approuvées et des politiques d'authentification ;
- enregistrement, rotation et retrait des credentials/bindings clients machine.

La classification suit **l'effet réel**, pas le nom de l'endpoint : une autre API modifiant effectivement rôles, statut administrateur, connexions ou bindings ne contourne pas ce contrôle. Les autres mutations ordinaires de management exigent une session forte valide et le RBAC, **sans ce contrôle supplémentaire de cinq minutes** ; les lectures n'en ont pas besoin non plus. Le bootstrap local initial est une exception hors API ordinaire, sans prérequis circulaire d'opérateur déjà existant.

Ce délai mesure l'authentification qualifiante, pas le `iat` d'un JWT, une rotation de refresh ou la date d'une MFA générique.

Si la preuve est insuffisante ou trop ancienne, une réauthentification liée à la session et à l'action concernées est nécessaire avant l'autorisation, avec revérification des permissions et versions. Le contrat exact des claims fournisseur et la transmission de la preuve à la session restent à préciser ; les classes d'opérations et le seuil sont décidés.

Ces `PT5M` sont distincts des `PT5M` de validité du ticket global de sélection et des quatre défauts customer `PT1H` pour JWT, refresh, inactivité et durée absolue de session. Un refresh ne renouvelle pas la preuve d'authentification résistante au phishing.

### Provisionnement local semi-automatique

Le parcours approuvé utilise un **outil d'administration externe de confiance**, pas une interface de management de production ajoutée à IAM :

1. L'opérateur crée le compte dans l'administration contrôlée de Keycloak.
2. L'outil lit l'identité faisant autorité via l'API d'administration Keycloak. Avant tout provisionnement, il faut prouver sa correspondance avec le véritable `(issuer, sub)` émis pour le client OIDC configuré : un identifiant de l'API d'annuaire n'est pas supposé égal à `sub`, et l'email ne sert jamais à deviner ce lien.
3. L'outil appelle l'API de management IAM existante, avec les permissions de scope appropriées, pour provisionner le User et ses appartenances explicites. Création IAM, audit et outbox sont transactionnels dans la base IAM.

Les deux bases restent indépendantes : pas de transaction globale. Les reprises doivent être idempotentes, avec un contrat défini en phase 0 ; un compte Keycloak orphelin sans provisionnement IAM ne donne aucun accès applicatif. Le credential de lecture seule de l'identité Keycloak est distinct du credential de management IAM ; aucun des deux ne doit aller dans le navigateur ou les logs.

Les appels IAM de l'outil utilisent le contexte opérateur approuvé après une authentification résistante au phishing. Une clé statique d'administrateur universel ne doit pas contourner cette obligation. Le mécanisme exact d'obtention de ce contexte par l'outil reste à définir.

### Premier opérateur IAM : callback local contrôlé

**Décision Keycloak et pont de preuve IAM (ADR-048).** Le vérificateur IAM épingle actuellement RS256, vérifie signature, issuer, audience, nonce et les claims temporels, puis exige le marqueur AMR privé `urn:ffs2:iam:amr:webauthn-uv` et un `auth_time` entier positif en secondes. Il mappe ces éléments vers la forme IAM gelée `urn:ffs2:iam:authn-proof` v1 (`method=webauthn`, `uv=true`, `authenticated_at_ms=auth_time*1000`) ; IAM reste propriétaire de l'autorisation et de toute preuve/appartenance IAM émise. La source `auth_time` n'a qu'une résolution d'une seconde : la conversion milliseconde ne crée pas de précision absente. La fraîcheur reste strictement `<300 000 ms`, avec résolution source et incertitude d'horloge prises en compte. **Le marqueur privé n'est pas une preuve UV à lui seul** : le realm doit imposer WebAuthn Passwordless avec UV obligatoire, et le mapper doit émettre ce marqueur exclusivement pour l'exécution réussie correspondante. Le comportement précis de référence/âge du mapper reste à qualifier sur Keycloak 26.8.2.

Le vérificateur, l'échange de code et le callback bootstrap ont des tests unitaires/frontière HTTP, mais ne constituent pas encore une qualification réelle de flow, de session ou de route. Le realm `iam-passkey-test` importe le client PKCE public et le flow requis UV, mais n'a pas encore d'utilisateur ni de credential. Il faut tester passkey+UV positive, mot de passe seul, OTP, UV désactivée, récupération, SSO, refresh et `auth_time` sur navigateur/authentificateur supporté. `prompt=login` et `max_age=0` ne sont pas une preuve de cérémonie réussie. Voir [la décision et les gates](19-keycloak-provider-adoption.md). Les documents Rauthy et Logto restent historiques.

Le premier opérateur ne peut pas dépendre d'un opérateur déjà autorisé. Le code actuel fournit un **callback local Keycloak dédié**, pas une inscription générale :

1. Créer le compte dans Keycloak et enrôler sa passkey.
2. Vérifier la correspondance faisant autorité avec le véritable `(issuer, sub)` pour le client configuré ; ne pas la deviner à partir de l'email.
3. Terminer le callback local Keycloak, qui persiste atomiquement l'identité/binding opérateur, la marque de bootstrap terminé, l'audit et l'outbox.

Cette opération initiale est **unique et idempotente**, y compris en cas de concurrence/reprise. Le callback est désactivé sans configuration complète, interdit en production, utilise un sujet OIDC exact préautorisé et n'émet ni session ni JWT IAM. Il n'est pas qualifié contre un realm Keycloak réel. La configuration de démarrage ne réattribue pas le rôle ; une relance après révocation ne doit pas restaurer l'opérateur ni créer un nouveau « premier opérateur ». La récupération ultérieure est un parcours distinct contrôlé, pas une réouverture automatique du bootstrap. La connexion normale des opérateurs conserve son minimum résistant au phishing ; preuve exacte, contrôles locaux et récupération restent à valider.

Les API ne peuvent **ni retirer, ni suspendre, ni rétrograder le dernier platform operator actif**, y compris indirectement via User/binding/rôle. Ce contrôle est transactionnel face à la concurrence, **sans exception approuvée**. Il protège l'état IAM, pas la disponibilité du compte ou des facteurs Keycloak : une désactivation IdP peut encore bloquer tous les opérateurs. Aucun mécanisme local de secours/break-glass ou de récupération n'est approuvé ; le bootstrap ne se rouvre jamais. L'exception existante permettant à un opérateur autorisé d'intervenir sur le dernier administrateur customer est inchangée.

Keycloak gère les mots de passe et l'enrôlement des facteurs ; **ni IAM ni l'outil ne reçoivent mots de passe ou OTP**. Le comportement réel d'activation de la version retenue doit être vérifié, sans supposer un endpoint ou un envoi d'email automatique. Un éventuel email d'initialisation de l'IdP n'est pas une invitation IAM et n'accorde aucun droit métier. Pas d'inscription publique, de workflow d'invitation IAM ni d'interface de management de production dans ce périmètre.

### Respect de la politique customer

- Le compte local ne donne accès qu'aux customers acceptant **cette connexion et ce niveau d'authentification**, même si le User possède d'autres appartenances. Il ne contourne pas un customer exigeant Entra ID ou une passkey.
- Le même email dans Keycloak et Entra/Google reste associé à des Users internes distincts si `(issuer, sub)` diffère.
- L'expiration des facteurs, les limites d'essais et le SSO/appareil mémorisé restent à qualifier, ainsi que l'application de la fraîcheur hors actions administratives sensibles déjà décidées. Le SSO/refresh ne doit pas renouveler `auth_time` ni produire une nouvelle preuve.
- Le refresh applicatif ne réalise pas une nouvelle MFA. Il ne doit pas prolonger indéfiniment une authentification lorsque la politique exige une reconnexion récente ; sélection et switch doivent aussi préserver cette règle.
- Une panne du service email ou de récupération ne doit pas autoriser un contournement par un facteur plus faible. Elle ne révoque pas automatiquement les sessions IAM existantes ; la désactivation/récupération du compte Keycloak suit la politique de révocation IdP distincte.

Les échecs mot de passe/facteur entièrement traités par Keycloak ne sont pas automatiquement dans l'audit IAM. IAM audite ses propres refus, créations et mutations de sécurité obligatoires ; aucun mot de passe, OTP ou code de récupération ne doit apparaître dans ses logs/outbox.

### Audit V1 : créations, refus et mutations de sécurité

L'audit obligatoire couvre aussi les changements/suppressions de rôles, permissions, attributions et appartenances, les changements de statut de sécurité, révocations/logout/switch, bindings machine, politiques/connexions d'authentification et interventions opérateur. **État métier local, audit et outbox partagent la même transaction** : un échec d'écriture obligatoire bloque le succès, sans fire-and-forget ni fausse confirmation durable. Le bootstrap local conserve cette atomicité.

Ce périmètre est plus large que les opérations exigeant une preuve de moins de cinq minutes. Il **n'impose pas** d'auditer chaque requête autorisée, mise à jour d'activité ou refresh ordinaire réussi. Les créations de session et refus de refresh rejoué restent audités. Un refresh ordinaire modifie néanmoins l'état durable et ne peut pas réussir si ses écritures échouent. Pendant une panne d'audit, les autorisations valides vérifiables en lecture seule peuvent continuer selon l'exception approuvée ; les créations et mutations de sécurité obligatoires restent bloquées, et un refus sans audit durable n'est jamais présenté comme durablement enregistré.

### Rétention d'audit et responsabilité des sauvegardes

La rétention d'audit est un **paramètre technique d'infrastructure global unique, partagé par tous les BC et tous les customers, sans aucune surcharge par customer**. L'utilisateur a explicitement confirmé ce périmètre en réponse à une question de clarification et précisé qu'il s'agit d'infrastructure, pas d'une exigence métier/fonctionnelle ni d'une fonctionnalité de gestion customer. IAM consomme ce paramètre pour **tout son audit SQLite** — événements liés à un customer, plateforme, non authentifiés ou sans customer — par un seul appel au port logique existant : `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")`. Le défaut reste **`P30D` — trente jours**. `bc-audit` est approuvé ; `RETENTION` est un exemple historique, pas un nom exact approuvé.

Le marqueur `"*"` est réservé à la **configuration** : il désigne une valeur commune, pas un customer fictif, un CustomerId métier ou un scope de session/RBAC. Le BC Config lit directement la valeur commune, ou le `defaultValue` fourni si elle est absente ; IAM ne fait ni double recherche ni reproduction du fallback. En V1, `DefaultConfigAdapter` renvoie toujours le défaut fourni, même pour `"*"`, sans BC réel, réseau ni stockage de valeurs communes. Les anciennes politiques de rétention par customer, de lookup d'audit dans `bc-iam` et de rétention de démarrage séparée sans customer sont **remplacées et caduques**. Aucune surcharge customer n'est prévue pour plus tard. `bc-iam` reste le namespace par défaut des réglages propres à IAM/durées de session customer ; les durées globales opérateur/ticket restent des réglages de démarrage. La rétention du broker d'audit NATS reste **`P7D` global**, indépendante dans le déploiement, jamais ce lookup.

Ce changement de périmètre ne modifie pas les règles techniques : **minimum `P1D`, maximum `P1Y`, bornes incluses**, avec calcul calendaire UTC pour années/mois, jamais une année remplacée par 365 jours. Les unités ISO 8601 sont entières, positives, sans fractions ni sous-secondes ; défaut et bornes ne deviennent pas des choix fonctionnels customer. Les scopes des événements et les filtres de données par customer restent inchangés. La maintenance technique IAM ne purge que les preuves publiées éligibles et conserve **l'outbox non publiée et ses preuves d'audit liées**, y compris en quarantaine, même au-delà de la rétention ou sous pression disque, jusqu'à publication requise. Aucun endpoint/API de management IAM, permission, rôle ou écran customer n'est ajouté pour ce paramètre ; cette classification ne déplace pas la purge vers les Ops. Le modèle reste append-only contrôlé, **pas WORM ni inviolable indépendamment** : un administrateur privilégié du fichier SQLite peut modifier les données. Aucune conformité n'en découle. Les effets futurs d'un changement de politique globale sur les événements déjà existants, erreurs/cache/mises à jour restent des contrats du futur adaptateur réel, pas des blocages V1.

**Les sauvegardes sont entièrement à la charge des Ops/Infra**, hors implémentation IAM : aucun script, ordonnanceur, export, configuration de stockage/destination, outil ou API de backup ajouté. RPO **une heure**, RTO **quatre heures**, sauvegardes **toutes les trente minutes** sont des objectifs Ops, pas des résultats mesurés ni des défauts du code. Destination et rétention des sauvegardes restent des décisions Ops. IAM conserve ses exigences de persistance, arrêt propre et reprise sûre ; la qualification de restauration dépend des vrais tests Ops. La purge d'audit et la configuration Compose/NATS restent dans le périmètre.

## 3. Les différents jetons : ne pas les confondre

Un **jeton** est une valeur présentée pour prouver quelque chose. Tous les jetons ne servent pas au même destinataire ni à la même action.

| Élément | Émis par | Destinataire / usage dans ce projet |
| --- | --- | --- |
| **Authorization code** | L'IdP | Code court et à usage unique qu'IAM échange au token endpoint. Ce n'est pas le jeton d'accès aux BC métier. |
| **Code email OTP** | Fournisseur d'identité, pour un profil futur | Code saisi uniquement sur la page de l'IdP pour une vérification supplémentaire. Ce n'est ni le code OIDC, ni le ticket de sélection, ni un credential métier, et il ne suffit pas aux défauts Alpha/Beta V1. |
| **ID token OIDC** | L'IdP | Preuve d'authentification destinée au client OIDC IAM. Ne pas l'utiliser comme jeton d'accès général aux API métier. |
| **Access token externe** | Le serveur OAuth du fournisseur | Accès à l'API pour laquelle il a été émis, par exemple UserInfo ou Microsoft Graph. Pas automatiquement valable pour notre BC Core. |
| **Ticket opaque de sélection** | Notre IAM | Cookie temporaire permettant seulement de lister ses customers et d'en confirmer un après OIDC. Aucun accès métier, pas de refresh ; consommé à l'ouverture de la session. |
| **JWT applicatif** | Notre IAM | Identifie la session utilisateur pour les API applicatives prévues. Il ne remplace pas la vérification des droits actuels. |
| **Refresh credential applicatif** | Notre IAM | Renouvelle le JWT applicatif tant que la session reste valide. Conservé dans un cookie Secure/HttpOnly. |
| **Refresh token externe éventuel** | L'IdP | Renouvelle des jetons de ce fournisseur. Distinct du refresh applicatif ; pas nécessairement demandé ou conservé pour notre simple login. |

**JWT désigne un format**, pas une fonction. Un ID token OIDC et un JWT applicatif peuvent avoir le même format tout en ayant des émetteurs, destinataires et usages différents. Un access token OAuth peut aussi être opaque plutôt qu'être un JWT.

### Exemples conceptuels de contenu

Ces exemples sont fictifs et incomplets ; ce ne sont pas des jetons utilisables.

```json
{
  "iss": "https://fournisseur.example",
  "sub": "identite-externe-alice",
  "aud": "client-oidc-iam",
  "nonce": "valeur-de-la-connexion"
}
```

Ici, l'ID token dit : « le fournisseur a authentifié cette identité pour le client OIDC IAM ».

```json
{
  "iss": "https://iam.application.example",
  "sub": "user-interne-alice",
  "sid": "session-alice-123",
  "cid": "1000000001",
  "epoch": 7,
  "aud": "core-api"
}
```

Pour le contrat V1, le JWT client reprend ces claims et ajoute `iat`, `nbf` et `exp`; son en-tête utilise `alg=RS256`, un `kid` configuré et `typ=JWT`. L’issuer et l’audience sont configurés côté IAM, jamais fournis par le navigateur. `nbf=iat`, et `exp` ne dépasse ni l’expiration idle/absolue de la session ni une heure. Le signer et le vérificateur internes existent; le vérificateur charge au démarrage un JWKS local de clés publiques courante et retirantes, et refuse un keyring qui ne correspond pas au `kid`/à la clé du signer. La rotation interne passe par un déploiement/redémarrage avec chevauchement. La publication/distribution du JWKS aux API consommatrices, le rechargement à chaud et le guard HTTP restent à intégrer avant toute route.

La permission `invoice.read` et les tenants accessibles sont résolus par IAM à partir de l'état actuel, pas supposés éternellement valides parce qu'ils figuraient dans un ancien JWT.

> Un JWT simplement signé n'est pas chiffré : son contenu peut être décodé. La signature empêche une modification non détectée, pas la lecture. Ne pas y mettre de secrets.

## 4. Une requête métier après la connexion

Alice demande à lire une facture du tenant `paris` dans le customer `1000000001`.

### Schéma 3 — Vérification de l'accès par gRPC

```mermaid
sequenceDiagram
    autonumber
    participant B as SPA
    participant C as BC Core
    participant I as BC IAM
    participant D as État IAM / cache borné

    B->>C: Lire une facture + JWT applicatif
    C->>C: Déterminer customer et tenant<br/>depuis la ressource et un contexte fiable
    C->>I: CheckPermission(JWT, invoice.read,<br/>customer 1000000001, tenant paris)
    Note over C,I: mTLS obligatoire : certificat du BC Core vérifié<br/>et allowlist méthode/action, distincts du JWT d'Alice
    I->>I: Vérifier signature, issuer, audience et expiration
    I->>D: Vérifier session, epoch, customer et tenant active,<br/>appartenances et permission
    D-->>I: État actuel de l'accès
    alt Accès autorisé
        I->>D: Persister l'activité en transaction locale courte<br/>session/epoch encore valides, échéance absolue inchangée
        I-->>C: Autorisé + contexte vérifié
        C->>C: Appliquer ses règles métier<br/>et filtrer les données customer / tenant
        C-->>B: Facture
    else Accès refusé
        I->>I: Persister le deny et son outbox<br/>si le stockage fonctionne
        I-->>C: Refusé
        C-->>B: Accès interdit
    end
```

**Entra ID n'est pas dans ce trajet normal.** Chaque API BC vérifie localement la signature et les claims du JWT IAM ; un jeton invalide est refusé sans appel à IAM. Pour un JWT valide, le BC appelle IAM en gRPC afin de vérifier les rôles/droits et l'état courant de la session. Les clés publiques de vérification doivent être distribuées et renouvelées de façon sûre. IAM ne demande pas à Microsoft « Alice peut-elle lire cette facture ? ».

Deux vérifications sont distinctes :

- **Quel service me parle ?** Le mTLS est obligatoire en V1 : IAM vérifie l'identité du certificat propre au BC Core et une allowlist explicite de méthodes/actions.
- **Pour quel utilisateur agit-il ?** Le BC vérifie d'abord le JWT d'Alice ; IAM revérifie ensuite le contexte/session courants et les droits. Le JWT ne remplace pas l'autorisation IAM.

### Vérification JWT locale et cache BC facultatif

Le **cache d'autorisation local par BC est facultatif**, à décider selon le cas d'usage. Dans le parcours convenu, chaque BC vérifie le JWT localement : un jeton invalide est rejeté sans appel IAM ; un jeton valide conduit à l'appel gRPC IAM pour le rôle/droit. IAM revérifie le contexte/session/expiration/révocation/epoch courants avant de persister l'activité de chaque appel autorisé. Un cache facultatif ne remplace pas un contrôle IAM requis ; aucun allow autonome hors ligne ni prolongement d'inactivité en RAM.

Un `allowed=true` déclaré par le BC n'est pas une autorité. Si un BC utilise un cache, refus, scope inconnu ou version de permissions non courante invalident le hit ; les résultats négatifs doivent aussi être revérifiés/rapportés à IAM pour conserver l'audit obligatoire des refus traités, sans échantillonnage. Un reçu IAM/état de décision fiable lié au BC, credential/principal/session, customer, action, ensemble exact de cibles et versions est une **proposition technique à figer**, pas un protocole approuvé. TTL, schéma et éventuelle méthode RPC restent techniques. Toute couche de cache utilisée partage avec la projection et la RAM IAM **un seul budget nominal de révocation de cinq secondes**, pas cinq secondes par couche ; aucune mesure n'est annoncée.

Le BC Core reste responsable de ses données. Un tenant envoyé par le navigateur n'est pas à lui seul une preuve que la facture appartient à ce tenant.

Ops/Infra fournit les certificats de production et les éléments de confiance ; aucune automatisation d'autorité de certification IAM n'est prévue. La liaison exacte certificat/BC et les allowlists restent des contrats techniques. Cette identité de service est distincte du JWT utilisateur transmis et du JWT machine IAM obtenu via OAuth2 `client_credentials` sur l’endpoint IAM ; le provider amont reste derrière l’adaptateur.

Le routage **SPA/IAM partage une seule origine HTTPS derrière un reverse proxy**, désormais approuvé. L'issuer Keycloak n'a pas besoin de partager cette origine. Aucun hostname réel n'est fourni ; exemples synthétiques et certificats proxy de production fournis par Ops/Infra. Conserver Origin/CSRF, cookies Secure/HttpOnly, JWT en mémoire et Swagger public avec appels API protégés.

Pour une opération visant plusieurs tenants, notre règle est : permission sur **tous les tenants ciblés**, tous dans le même customer. Un seul tenant non autorisé fait refuser l'ensemble.

**Chaque appel applicatif protégé autorisé** persiste l'activité dans une transaction locale courte, **sans regroupement/coalescing**, après validation de la session non expirée et de l'epoch courante. Les mises à jour concurrentes sont monotones, sans résurrection d'une session expirée/révoquée ni prolongation absolue. IAM observe l'autorisation, pas le succès métier ultérieur. Refus, refresh, introspection, probes sans requête protégée et health/readiness ne comptent pas. En panne d'écriture, un accès valide vérifiable peut continuer selon l'exception existante, **sans prolongation RAM/non durable de l'inactivité** : l'ancienne échéance durable reste autoritaire. Linéarisation temporelle et fencing restent à figer techniquement.

Une panne technique empêchant IAM de vérifier l'accès n'est pas une autorisation : Core doit traiter l'indisponibilité sans laisser passer la requête.

En surcharge, la politique est un **rejet technique temporaire explicite et rapide à l'admission bornée**, avant évaluation d'autorisation, avec statut HTTP/gRPC à figer. Ce n'est ni un allow inventé ni un succès d'autorisation `allowed=false`. Ne pas supprimer/échantillonner silencieusement les audits obligatoires des créations, mutations de sécurité ou refus traités lorsque le stockage est sain. Le rejet de capacité avant évaluation n'est pas un refus d'autorisation fabriqué. Limites numériques à qualifier ; aucune file d'attente V1 n'est imposée.

## 5. Renouvellement et déconnexion

### Schéma 4 — Renouveler le JWT sans refaire un login OIDC

```mermaid
sequenceDiagram
    participant B as Navigateur / SPA
    participant I as BC IAM
    participant D as Base IAM

    B->>B: Le JWT applicatif doit être renouvelé
    B->>I: Requête refresh avec le cookie HttpOnly<br/>envoyé par le navigateur
    I->>I: Vérifier Origin et protection CSRF
    I->>D: Vérifier session, epoch, customer active et refresh<br/>Consommer l'ancien et créer le suivant atomiquement
    alt Session et refresh valides
        D-->>I: Rotation validée
        Note over I,D: Le refresh ne repousse ni l'échéance d'inactivité<br/>ni l'échéance absolue existante
        I-->>B: Nouveau JWT dans la réponse<br/>Nouveau cookie refresh HttpOnly
        B->>B: Remplacer le JWT en mémoire
    else Session révoquée, expirée ou refresh rejoué
        D-->>I: Refus
        I-->>B: Renouvellement refusé
        B->>B: Repasser par une connexion si nécessaire
    end
```

Ce refresh est **applicatif** : il ne nécessite pas automatiquement un appel à Entra ID ou Google. C'est pourquoi la désactivation d'un compte chez l'IdP doit avoir une politique distincte : un refresh local ne détecte pas, à lui seul, toutes les modifications externes.

### Panne Keycloak et désactivation de comptes humains

En panne Keycloak, **sessions IAM existantes valides et vérifiables et refresh IAM normal restent utilisables**, sous RBAC/appartenances/epoch courants, écritures durables et échéances déjà établies. Pas de prolongation absolue ni de nouvelle preuve forte. Nouveau login/réauthentification indisponibles ; une preuve périmée bloque les actions sensibles. Ne pas ajouter un probe Keycloak obligatoire à chaque requête métier uniquement pour vérifier sa disponibilité. La panne d'écriture IAM reste distincte : pas de refresh réussi sans rotation durable ni d'extension d'inactivité en RAM.

La désactivation d'un **compte humain Keycloak** est détectée par vérification périodique du statut faisant autorité et notifications vérifiées seulement si Keycloak les prend en charge et si leur authenticité est qualifiée. L'objectif nominal bout en bout est un blocage des sessions IAM en **cinq minutes maximum lorsque IAM/Keycloak sont sains**, pas un résultat mesuré ni une garantie en panne fournisseur/synchronisation. Ne pas le confondre avec les cinq secondes IAM/Organisation, le ticket `PT5M` ou la preuve strictement âgée de moins de `PT5M`.

Une identité confirmée désactivée reste bloquée même si Keycloak tombe ensuite en panne. Persister statut et révocation session/epoch avec audit/outbox obligatoires dans une transaction locale ; une réactivation ne ressuscite jamais les anciennes sessions révoquées. Scanner uniquement les identités humaines IAM enregistrées/actives, avec droits administratifs de lecture minimaux et mapping issuer/sub fiable, réseau **hors transactions**. Support/validation des notifications, API/scopes, fréquence et fencing de statut/version/cache restent techniques à qualifier. Ne pas supposer que toute désactivation administrative émet un back-channel logout, ni étendre ce choix aux clients machine ou à une garantie IdP de cinq secondes.

Le JavaScript de la SPA :

- garde le JWT applicatif en mémoire ;
- ne peut pas lire le cookie HttpOnly ;
- peut demander au navigateur d'envoyer ce cookie à IAM via le routage prévu ;
- ne stocke pas les credentials dans `localStorage`.

HttpOnly limite le vol direct du refresh par JavaScript, mais n'élimine ni XSS ni CSRF. Les onglets doivent coordonner strictement **une seule rotation en cours** ; le mécanisme navigateur reste à implémenter. Le serveur consomme chaque credential une seule fois : un rejeu révoque **uniquement la famille de refresh et sa session**, pas toutes les sessions du User. Le switch customer conserve sa révocation globale. Une réponse de refresh perdue peut imposer un nouveau login OIDC ; aucune idempotence de retry ni fenêtre de grâce n'est approuvée.

Après perte d'une réponse de confirmation/switch, utiliser le refresh normal **seulement si le nouveau cookie de refresh utilisable a été reçu** ; sinon refaire un login OIDC. Ne jamais reconsommer l'ancien ticket, réutiliser une epoch révoquée ou ressusciter l'ancienne session. Aucun nouveau credential/protocole de récupération n'est ajouté.

### Durées : configuration customer et valeurs par défaut V1

Le port applicatif prévu est `getConfig(customerId, namespace, key, defaultValue: string)`. En V1, **`DefaultConfigAdapter` renvoie toujours le défaut fourni**, sans contacter un autre BC. Un adaptateur de configuration externe est prévu pour plus tard, pas implémenté maintenant.

Les namespaces du BC Config sont des **slugs**. Le namespace Config par défaut d'IAM est **`bc-iam`**, approuvé pour les réglages propres à IAM/durées de session customer, **pas pour la rétention d'audit**. Le paramètre d'infrastructure de rétention partagé globalement utilise **`bc-audit`**, également approuvé. La grammaire et longueur générales des slugs restent à figer selon le contrat du BC Config, sans reprendre implicitement les limites d'un TenantId ni rouvrir ces deux namespaces. Les valeurs de clé utilisent toujours **`UPPER_SNAKE_CASE`**, par exemple `DEF_MAX_TOTO`. Les noms exacts de clés proposés ci-dessous restent illustratifs ; `RETENTION` n'est pas non plus un nom exact approuvé pour l'audit. Le nom du paramètre `key`, les champs JSON, les durées et les namespaces des catalogues de permissions ne changent pas. Ne pas appliquer la mise en minuscules des identifiants métier aux clés ; l'exemple n'impose pas un préfixe `DEF_`.

À la frontière Config, `customerId="*"` est autorisé pour les **valeurs communes**. Ce marqueur n'est pas un CustomerId/customer métier IAM et ne peut pas servir de customer de session, d'appartenance ou de scope RBAC. Le **BC Config gère entièrement** la recherche générique : valeur du customer demandé → si absente, valeur de `"*"` pour le même namespace et la même clé → si encore absente, `defaultValue` fourni par IAM. IAM fait un seul appel, sans deuxième recherche ni reproduction du fallback. Un appel explicite avec `"*"` lit directement la valeur commune, ou le défaut fourni si elle est absente. **Tout l'audit SQLite IAM demande explicitement `"*"`/`bc-audit` : une seule valeur d'infrastructure partagée par tous les BC/customers, aucune surcharge customer**, y compris pour l'audit plateforme/non authentifié/sans customer. Une panne ou une valeur invalide n'est pas automatiquement une absence. En V1, `DefaultConfigAdapter` renvoie toujours directement le défaut fourni, même pour `"*"`, sans stockage de valeurs communes ni réseau. Les réglages globaux de démarrage opérateur/ticket restent inchangés ; l'ancienne politique d'audit sans customer séparée est caduque, pas un réglage de démarrage conservé.

Chacune des quatre durées de session liées au customer a sa propre clé approuvée dans le namespace `bc-iam`. La rétention d'audit est un paramètre d'infrastructure global séparé dans `bc-audit`, pas une cinquième durée customer. Les cinq clés exactes sont gelées dans le [contrat des durées et de configuration](13-configuration-duration-contract.md) :

| Clé proposée dans `bc-iam` | Durée concernée | Défaut en production | Maximum par clé |
| --- | --- | --- | --- |
| `JWT_LIFETIME` | Validité du JWT applicatif | `PT1H` — une heure | `PT1H` |
| `REFRESH_LIFETIME` | Validité du refresh applicatif | `PT1H` — une heure | `P7D` |
| `SESSION_IDLE_TIMEOUT` | Expiration pour inactivité | `PT1H` — une heure | `PT24H` |
| `SESSION_ABSOLUTE_TIMEOUT` | Durée maximale absolue de la session | `PT1H` — une heure | `P7D` |

Les quatre durées de session acceptent des **unités écoulées** positives en secondes entières : semaines, jours, heures, minutes et secondes. Les années et mois calendaires sont refusés pour ces réglages. Le plafond global est `PT720H` (720 heures), et les plafonds plus stricts par clé dans le tableau restent applicables. La rétention d'audit conserve séparément les unités calendaires ISO 8601 : les années/mois sont calculés **dans le calendrier UTC depuis un instant de référence**, en ramenant un jour invalide au dernier jour du mois cible. Ne jamais remplacer les mois d'audit par trente jours ou les années par 365 jours. Aucun réseau distant dans une transaction de base.

Le contexte **global opérateur** utilise les **mêmes quatre défauts indépendants `PT1H`, plafonds par clé et plafond global `PT720H`** que le profil customer, depuis la configuration globale, sans port customer ni customer inventé.

Un JWT valable une heure n'est acceptable ici que parce que **chaque requête protégée vérifie encore la session vivante et son epoch**, ainsi que les droits actuels. La révocation IAM conserve son objectif nominal de cinq secondes ; elle n'attend pas l'expiration du JWT. Le refresh ne contourne ni l'expiration de session ni la fraîcheur d'authentification requise.

La validité des JWT/refresh est plafonnée par celle de la session. **L'échéance absolue est persistée à la création** : ni refresh, ni activité, ni redémarrage ne la prolongent. Le refresh ne compte pas pour l'inactivité. Avec quatre défauts à une heure, il ne prolonge pas la session au-delà de son expiration absolue initiale.

Le ticket de présélection, sans customer de travail, utilise le **défaut global `PT5M`, minimum `PT1S`, maximum `PT5M`**. Ses réglages et ceux des durées opérateur passent par le chargeur global de démarrage existant, séparé du port de configuration customer ; **cette séparation ne s'applique plus à l'audit sans customer**, qui utilise le même lookup global `"*"`/`bc-audit` que tout l'audit IAM. Pannes, valeurs invalides, cache/mises à jour du futur service de configuration et effets sur les sessions ou événements d'audit déjà existants restent ouverts ; aucun fallback automatique sur panne ou valeur invalide n'est approuvé, contrairement au fallback sur absence géré par le BC Config. Ni les namespaces approuvés, ni le périmètre global sans surcharge de l'audit, ni ce fallback ne sont à rouvrir.

### Deux sessions différentes existent

| Session | Gérée par | Effet d'une déconnexion |
| --- | --- | --- |
| Session applicative | IAM | IAM invalide la session/refresh ; les BC refusent ses anciens JWT après vérification d'état. |
| Session SSO du fournisseur | Keycloak, Entra ID ou Google | Le fournisseur gère sa propre session. Une déconnexion IAM ne la ferme pas automatiquement. |

Si Alice se déconnecte seulement d'IAM puis revient sur « Se connecter », l'IdP peut la reconnecter sans mot de passe grâce à son SSO. Fermer aussi la session fournisseur demande un mécanisme de logout adapté à ce fournisseur ; ne pas supposer un comportement identique partout.

Un JWT déjà émis ne disparaît pas lors du logout. La vérification de la session révoquée est ce qui rend son usage applicatif invalide.

## 6. Customer, tenant applicatif et tenant Entra : trois notions à séparer

Exemple :

```text
Customer applicatif : 1000000001, libellé Customer Alpha
  Tenant applicatif : paris, libellé Paris
  Tenant applicatif : lyon, libellé Lyon

Customer applicatif : 1000000002, libellé Customer Beta
  Tenant applicatif : paris, libellé Paris
  Tenant applicatif : marseille, libellé Marseille

Annuaire Entra de Customer Alpha : un identifiant de répertoire Microsoft distinct
```

**Le tenant Entra n'est pas notre TenantId.** C'est un annuaire Microsoft. Nos tenants `paris`, `lyon` et `marseille` sont des périmètres métier dont la propriété relève conceptuellement du BC Organisation ; l'adaptateur fake intégré les fournit en V1.

### Identifiants, propriété et états

- `CustomerId` est un **UUID** ou une chaîne numérique d'exactement **dix chiffres**, avec conservation des zéros initiaux. Les deux formats restent autorisés ; la contrainte de dix chiffres concerne uniquement le format numérique. Un identifiant numérique de dix chiffres commençant par `0`, par exemple `0000000042`, désigne un **customer SYSTEM réservé**, pas un customer ordinaire de démonstration. Un UUID commençant par `0` n'est pas classé SYSTEM pour cette raison ; le parseur conserve les zéros et accepte les deux formats, sans nouveau rejet des UUID.
- Après normalisation, `TenantId` est un **slug ASCII canonique de 1 à 63 caractères**, conforme à `^[a-z0-9]+(?:-[a-z0-9]+)*$` : minuscules, chiffres et tirets simples entre groupes. Ni espace, underscore, accent, tiret initial/final ou double tiret ne fait partie du format canonique.
- Les entrées brutes `CustomerId`/`TenantId` sont limitées à **128 octets UTF-8 avant trim**. Aux extrémités, retirer uniquement SPACE `U+0020`, TAB `U+0009`, LF `U+000A`, VT `U+000B`, FF `U+000C`, CR `U+000D`, puis convertir `A`–`Z` en minuscules ASCII. Les espaces Unicode inattendus ne sont pas retirés et échouent à la grammaire valide ; ni case folding Unicode, ni padding numérique.
- L'unicité porte sur **`(CustomerId, TenantId)`**, pas sur `TenantId` seul : les deux customers ci-dessus peuvent chacun avoir `paris`.
- En V1, **`TenantId` et son customer parent sont immuables** : ni renommage de l'identifiant ni déplacement vers un autre customer. Le libellé d'affichage n'est pas l'identité et n'accorde aucune permission. La normalisation d'un identifiant ne s'applique pas au `label` : on ne lui impose pas le trim ou la mise en minuscules du slug.
- Les labels Customer/Tenant conservent leur casse et comptent **1 à 255 points de code Unicode**, pas des octets, unités UTF-16 ou graphèmes. Rejeter les labels vides/composés uniquement d'espaces et les caractères de contrôle ; les ensembles Unicode exacts restent à figer techniquement. Aucune normalisation Unicode générale n'est approuvée.
- Le **BC Organisation reste conceptuellement propriétaire** des Customer/Tenant. IAM les consulte derrière son port applicatif et maintient l'état nécessaire à l'autorisation ; le fake intégré ne devient ni un service distinct ni une implémentation réelle de ce BC.

Les états canoniques de Customer et Tenant sont **`active`, `suspended`, `deleted`**. Seul `active` permet une autorisation fondée sur les droits normaux du sujet. Un customer `suspended` ou `deleted` bloque tous ses tenants, même si un tenant reste `active` dans la projection. Pour une requête sur un tenant, customer et tenant doivent tous deux être `active`.

### Annuaire fake : données affichées et défauts V1

L'annuaire fournit pour un Customer **`id` et `label`**, et pour un Tenant **`parent_customer_id`, `slug` (= `TenantId`) et `label`**. Les statuts et autres métadonnées de sécurité nécessaires à l'autorisation restent disponibles, séparément des informations d'affichage : un libellé ne remplace jamais un état de sécurité.

Le fake par défaut **ne doit pas utiliser de customer SYSTEM**. Son jeu approuvé est le suivant ; **tous les customers et tenants sont `active`** :

| Customer `id` | Customer `label` | Tenant `slug` | Tenant `label` |
| --- | --- | --- | --- |
| `1000000001` | Customer Alpha | `paris` | Paris |
| `1000000001` | Customer Alpha | `lyon` | Lyon |
| `1000000002` | Customer Beta | `paris` | Paris |
| `1000000002` | Customer Beta | `marseille` | Marseille |

Chaque tenant porte le `parent_customer_id` de sa ligne. **Aucun User, aucune appartenance, aucune attribution de rôle ni autorisation de fournisseur n'est créé implicitement** par ce jeu. La présence d'un customer/tenant dans l'annuaire ne donne aucun accès ; les parcours d'Alice supposent un provisionnement IAM distinct.

La politique humaine ordinaire des deux customers est **passkey résistante au phishing vérifiée obligatoire**. Elle est initialisée par une étape contrôlée de configuration/seeding IAM **séparée** de `ConfigFakeOrganization`/l'annuaire fake et des défauts de durée de `DefaultConfigAdapter`. Cette étape ne déduit ni approbation de connexion ni appartenance de la simple existence dans l'annuaire, et un redémarrage ne restaure pas des droits/approbations révoqués.

### Schéma 5 — Ce que la session autorise

```mermaid
flowchart TD
    U["User interne Alice"]
    S["Session S1 — customer 1000000001"]
    T1["Tenant (1000000001, paris)"]
    T2["Tenant (1000000001, lyon)"]
    X["Tenant (1000000002, paris)"]
    U --> S
    S -->|"Customer / tenant active et rôle tenant explicite"| T1
    S -->|"Customer / tenant active et rôle tenant explicite"| T2
    S -.->|"Interdit : autre customer"| X
```

Une session peut donc couvrir plusieurs tenants, mais jamais deux customers. Avoir le rôle Customer IAM Admin ne donne pas automatiquement les permissions métier dans ses tenants : les scopes sont indépendants dans notre modèle.

### Permissions et administrateurs IAM de chaque customer

**Chaque BC définit son catalogue de permissions.** IAM définit ses propres permissions administratives et référence les catalogues des BC pour composer les rôles métier ; il ne définit pas leurs permissions à leur place.

En V1, les catalogues métier sont des **manifestes JSON versionnés importés par un platform operator autorisé**, avec validation du namespace du BC et des scopes permis. Pas de publication distante/API automatique ni de rôles, attributions ou accès User implicites. Un manifeste ne peut pas écraser le namespace IAM, les permissions des rôles administratifs prédéfinis ou accorder des capacités opérateur.

Si une nouvelle version retire une permission encore référencée par un rôle, **rejeter tout l'import transactionnellement** : ni application partielle, ni désactivation silencieuse, ni cascade. L'opérateur retire d'abord les références concernées via les parcours autorisés/audités. Le contrat interne du manifeste, le SHA-256 canonique, la version monotone et le retry exact ainsi que le remplacement par ensemble complet des scopes sont figés; la confiance de la source, l'autorisation/preuve, l'audit et la révocation d'un catalogue restent à décider avant toute mutation.

Les seuls rôles prédéfinis de la V1 sont **platform operator** et **Customer IAM Admin** (`customer_admin` est un nom illustratif). Les rôles métier personnalisés sont composés explicitement de permissions des BC ; aucun catalogue de modèles de rôles métier publiés n'est obligatoire en V1.

**Chaque customer dispose de son rôle Customer IAM Admin**, attribuable à plusieurs Users. Ce n'est pas un rôle global ni une délégation des permissions de platform operator : ces administrateurs gèrent les appartenances et les rôles uniquement dans leur propre customer, sans droits métier automatiques sur les tenants. Un même User peut administrer plusieurs customers, mais sa session ne travaille que dans un seul à la fois. Les modifications de rôles et le retrait d'un administrateur restent soumis à la preuve résistante au phishing de moins de `PT5M`.

L'opérateur **approuve explicitement les catalogues disponibles et les scopes par customer**. Le Customer IAM Admin agit ensuite de façon autonome dans ce périmètre, y compris pour déléguer des **permissions métier non détenues personnellement**, jamais plateforme/autre customer. L'approbation ne donne aucun accès User automatique ; l'auto-attribution explicite suit le parcours normal autorisé/audité. Noms et représentation exacte restent techniques, pas le principe d'approbation.

Classification technique par effet : imports de catalogue et changements d'approbation de disponibilité/scopes sont des effets sensibles de configuration des permissions, avec preuve résistante au phishing de moins de `PT5M` et audit/outbox de mutation atomiques. Il ne s'agit pas d'une nouvelle décision imposant cette fraîcheur à toutes les écritures.

### Changement de customer

Si la même identité externe est acceptée par deux customers et que le User appartient aux deux, IAM peut créer une session pour le nouveau customer. Selon ton choix, il invalide alors **toutes les anciennes sessions de ce User**, même sur d'autres appareils.

Une connexion Entra et une connexion Google restent deux Users internes distincts si leurs couples `(issuer, sub)` diffèrent, même avec le même email. Passer de l'une à l'autre demande une nouvelle connexion ; ce n'est pas une simple modification de `customer_id` dans une session.

`sub` est l'identifiant de l'utilisateur fourni pour ce contexte OIDC, pas nécessairement l'identifiant d'une API d'annuaire. Certains fournisseurs le rendent spécifique au client : ne pas supposer qu'il reste identique après un changement de configuration/client OIDC.

## 7. Comment IAM « connaît » Keycloak, Entra ID ou Google

Il faut d'abord **enregistrer IAM comme application cliente** auprès du fournisseur. Ce n'est pas la même opération que créer un utilisateur.

### Configuration à prévoir

| Élément | Explication |
| --- | --- |
| `issuer` | Identité de l'émetteur approuvé ; doit correspondre à la validation du jeton. |
| `client_id` | Identifiant de l'application IAM chez ce fournisseur. Ce n'est pas un secret. |
| Authentification du client | Secret ou mécanisme à clé/certificat, selon le fournisseur ; reste côté serveur IAM. |
| `redirect_uri` | URL de callback IAM préenregistrée exactement auprès du fournisseur. |
| Scopes OIDC | `openid`, éventuellement `profile` et `email` pour les informations nécessaires. |
| Restrictions fournisseur | Par exemple l'annuaire Entra accepté ou les règles Google Workspace pertinentes. |

Dans le flux décrit ici, **le client OIDC est le serveur IAM**, pas le JavaScript de la SPA. La SPA appelle directement les API métier, mais cela ne l'oblige pas à détenir le secret OIDC. Il ne faut jamais placer ce secret dans son bundle JavaScript.

Un opérateur peut approuver **plusieurs connexions pour un même customer**, avec Keycloak comme autorité V1 puis, par exemple, Entra ID dans une intégration future, sans broker obligatoire. Les appartenances restent explicites : deux couples `(issuer, sub)` différents désignent deux Users internes distincts, même avec le même email. Accepter les deux connexions ne fusionne pas leurs identités et ne dispense aucune des politiques requises.

Les scopes `openid profile email` ne sont pas nos permissions métier `invoice.read`. Les premiers demandent des informations au fournisseur ; les secondes sont évaluées dans IAM pour un customer/tenant.

### Discovery et JWKS

- **Discovery** : un document JSON indiquant les endpoints du fournisseur.
- **Authorization endpoint** : là où le navigateur est envoyé pour la connexion.
- **Token endpoint** : là où IAM échange le code.
- **JWKS** : les clés publiques permettant de vérifier les signatures des jetons du fournisseur.

### Schéma 6 — Émission et vérification d'une signature

```mermaid
flowchart LR
    P["Fournisseur OIDC"]
    T["ID token signé"]
    K["JWKS : clés publiques"]
    I["BC IAM"]

    P -->|"Signe avec sa clé privée"| T
    P -->|"Publie ses clés publiques"| K
    T -->|"Reçu après échange du code"| I
    K -->|"Récupérées / mises en cache"| I
    I -->|"Vérifie signature + claims + connexion attendue"| I
```

IAM ne reçoit pas la clé privée de signature du fournisseur. Il vérifie avec la clé publique, puis contrôle notamment `iss`, `aud`, les dates et `nonce`.

Les URLs de découverte doivent venir d'une configuration approuvée, pas être suivies aveuglément depuis un jeton non vérifié. Dans un IAM multi-fournisseur, il faut aussi empêcher de confondre une réponse Entra avec une connexion démarrée pour Google.

### State, nonce et PKCE, sans entrer dans la cryptographie

| Protection | Question à laquelle elle répond |
| --- | --- |
| `state` lié au navigateur | « Ce retour correspond-il à la connexion que ce navigateur a réellement démarrée ? » |
| `nonce` vérifié dans l'ID token | « Cette preuve d'identité correspond-elle à cette transaction de connexion ? » |
| PKCE S256 | « Celui qui échange le code possède-t-il la preuve secrète préparée au départ ? » |

Ces protections sont complémentaires. Le verifier PKCE reste côté IAM dans notre flux ; le challenge est envoyé lors de la demande de connexion. Le code et les états temporaires doivent être à usage unique.

## 8. Les machines : OAuth2 sans connexion utilisateur

Exemple : un traitement automatique importe des factures pour le customer `1000000001`.

Il ne saisit pas de mot de passe utilisateur et n'ouvre pas une session SPA. Il utilise un **service principal**, c'est-à-dire une identité technique rattachée à ce customer.

Le flux retenu s'appelle **client_credentials** : le service demande un access token à la façade OAuth2 d'IAM. IAM valide les credentials auprès du fournisseur configuré derrière un adaptateur, puis émet lui-même le token IAM destiné à notre API.

### Schéma 7 — Accès machine

```mermaid
sequenceDiagram
    participant M as Service d'import
    participant I as Façade OAuth2 IAM<br/>Émetteur stable du token machine
    participant P as Fournisseur amont<br/>Keycloak initial, remplaçable
    participant C as BC Core

    M->>I: client_credentials + audience/scopes demandés
    I->>P: Authentifier le client via l'adaptateur fournisseur
    P-->>I: Résultat/preuve d'authentification fournisseur
    I->>I: Résoudre le binding et le ServicePrincipal<br/>Appliquer audience/scopes et signer le JWT IAM
    I-->>M: JWT IAM (issuer IAM stable)
    M->>C: Importer des factures + JWT IAM
    C->>I: Vérifier le token et demander l'autorisation<br/>sur le customer / tenant de l'import
    I->>I: Valider issuer IAM, audience, identité machine<br/>et RBAC courant
    I->>I: Vérifier customer et tenant active<br/>et rôle explicite
    I-->>C: Autorisé ou refusé
    C-->>M: Résultat ou refus
```

Points importants :

- Ce flux n'est pas une connexion OIDC de personne et ne produit pas une session utilisateur.
- Le Batch appelle uniquement l'endpoint de token IAM. Keycloak est le fournisseur amont initial derrière un adaptateur, pas l'issuer du token reçu par le Batch ; un remplacement du fournisseur ne doit pas changer le contrat token IAM.
- Il faut demander un token pour **la ressource BC exacte**, pas un token destiné à Microsoft Graph ou à une API Google.
- IAM connaît l'association entre l'identité du client OAuth et le service principal interne ; un `customer_id` envoyé dans une requête ne peut pas changer cette association.
- Le credential est conservé par le Batch et présenté à IAM sur TLS. IAM ne doit ni le persister, ni le journaliser, ni le renvoyer ; le mécanisme exact par lequel l'adaptateur le fait vérifier par le fournisseur reste à qualifier.
- Le JWT reçu par le Batch est signé par IAM, avec un issuer IAM stable. Un token Keycloak éventuellement obtenu comme preuve interne ne sort pas d'IAM et n'est pas envoyé aux API BC.
- Le scope PermissionId du JWT IAM est un plafond ; la permission finale dépend aussi du RBAC IAM courant. La signature et les claims sont vérifiés par l'API consommatrice, puis IAM refait la décision d'autorisation.

Keycloak est le fournisseur amont initial de cette authentification machine, mais le contrat client et l'issuer du token appartiennent à IAM. Ce flux reste à implémenter/qualifier. « Se connecter avec Google » ne signifie pas que Google fournit automatiquement un `client_credentials` adapté à nos API. Les profils humain et machine ne fusionnent pas leurs identités.

### Rotation avec deux credentials

```mermaid
flowchart LR
    A["Client OAuth A — ancien credential"]
    B["Client OAuth B — nouveau credential"]
    S["Un même service principal IAM"]
    C["Un seul customer : 1000000001"]
    A -->|"Actif pendant la transition"| S
    B -->|"Actif pendant la transition"| S
    S --> C
```

Le schéma montre le cas **deux clients OAuth** : créer B, tester B, migrer les appelants, puis retirer A. IAM peut distinguer les deux identités clients et refuser A après son retrait.

Autre possibilité : deux secrets pour **un même client**, si le fournisseur le permet. Attention : un token ne révèle pas forcément quel secret a servi à l'obtenir. Retirer l'ancien secret empêche de nouvelles demandes avec ce secret, mais ne rend pas automatiquement invalides les tokens déjà émis avec lui. Si le retrait indépendant des anciens tokens est nécessaire, deux clients distincts peuvent être plus adaptés.

Ne pas confondre cette rotation avec celle des **clés de signature des JWT du fournisseur** ou de celles de notre IAM : ce sont trois responsabilités différentes.

## 9. Cas concrets pour vérifier sa compréhension

| Situation | Comportement attendu |
| --- | --- |
| Dans l'exemple futur, Alice réussit son login Entra mais n'a pas d'appartenance au customer. | IAM refuse l'accès applicatif ; Entra n'est pas une intégration V1. |
| Alice est membre de deux customers compatibles avec sa connexion. | IAM lui donne un ticket de sélection ; elle choisit son customer avant l'émission du JWT applicatif. |
| Alice n'a qu'un customer éligible compatible au début du parcours après OIDC. | Confirmation automatique par la même API protégée Origin/CSRF, mêmes revérifications et transaction ; aucun bypass par GET. |
| La dernière page contient un seul customer, mais d'autres sont éligibles sur les pages précédentes. | Pas de confirmation automatique : le total éligible compte, pas la longueur de `items`. |
| Un second customer devient éligible pendant la préparation de la confirmation automatique. | Le parcours en cours n'est pas interrompu ; IAM revalide le customer choisi et ne propose le nouveau que la prochaine fois. |
| Alice demande `pageSize=1` ou `101`, ou `page=0`. | Paramètres invalides rejetés, sans ajustement silencieux. Les défauts sont `page=1`, `pageSize=25`. |
| Une liste autorisée ne contient que les deux customers Alpha et Beta. | Les deux éléments sont renvoyés sur la première page de taille `25` : le minimum demandé de `10` n'impose pas dix résultats. |
| Alice demande une page positive au-delà de la dernière. | HTTP `200`, `items: []`, numéro demandé et totaux réels ; pour une liste vide, les deux totaux valent `0`. |
| Une création, suppression ou perte de droits intervient entre deux pages. | Le nouvel appel revérifie les droits et utilise l'état courant ; aucun snapshot inter-pages, mais éléments et totaux cohérents dans chaque réponse. |
| Alice présente son ticket de sélection à Core. | Refus : ce ticket n'est pas un credential métier. |
| L'accès au customer disparaît après l'affichage de la liste. | La confirmation revérifie les droits et refuse la création de session. |
| Alice a un JWT valide mais sa session IAM a été révoquée. | IAM refuse après vérification de l'état ; la signature seule ne suffit pas. |
| Alice accède à `paris` et `lyon` du même customer avec les bonnes permissions. | C'est compatible avec une seule session. |
| Deux customers ont chacun un tenant `paris`. | Valide : l'identité du tenant est le couple `(CustomerId, TenantId)`. |
| On veut renommer le `TenantId` ou déplacer un tenant vers un autre customer. | Non pris en charge en V1 ; le libellé d'affichage n'est pas l'identité. |
| Un customer est `suspended` ou `deleted`, mais son tenant est encore `active`. | Refus : le customer bloque tous ses tenants. |
| Le customer est `active`, mais le tenant ciblé est `suspended` ou `deleted`. | Refus pour ce tenant, même si les permissions sont présentes. |
| Le fake contient Customer Alpha et ses tenants `active`, sans appartenance pour Alice. | Aucun accès implicite : l'annuaire ne provisionne ni User ni droits. |
| On change le `label` de Paris sans changer son `slug`. | L'identité `(CustomerId, TenantId)` et les permissions ne changent pas ; le libellé sert seulement à l'affichage. |
| Alice demande une ressource d'un autre customer avec la session courante. | Refus, même si elle possède une autre appartenance. |
| Alice est Customer IAM Admin de deux customers. | Elle administre seulement celui de sa session ; aucun droit métier tenant automatique. Plusieurs administrateurs peuvent être affectés à chaque customer. |
| Alice utilise le même email chez Google et Entra. | Pas de fusion automatique des deux Users internes. |
| Alice présente seulement mot de passe + OTP email à Alpha ou Beta en V1. | Insuffisant : les deux politiques humaines ordinaires exigent une passkey résistante au phishing vérifiée. |
| Dans un profil futur approuvé, Alice se connecte avec un compte Keycloak et un code email exigé. | Même protocole OIDC/ticket/sélection après preuve compatible ; ce profil ne décrit pas les défauts Alpha/Beta V1 et IAM ne reçoit pas le mot de passe/code. |
| Alice veut désactiver le code email exigé par le customer au login. | Refus : le customer impose le profil, pas l'utilisateur à chaque connexion. |
| Un administrateur customer présente seulement mot de passe + OTP email. | Insuffisant : authentification résistante au phishing obligatoire, sans possibilité de downgrade customer. |
| Un administrateur modifie un rôle ou retire un administrateur avec une preuve résistante au phishing âgée de `PT5M` ou plus. | Réauthentification liée nécessaire ; la preuve doit avoir moins de `PT5M`. |
| Le JWT vient d'être renouvelé, mais la dernière authentification résistante au phishing a plus de cinq minutes. | Le refresh ne rajeunit pas la preuve ; il ne suffit pas pour une action administrative sensible. |
| Un admin effectue une mutation ordinaire sans effet sur rôle/admin/connexion/politique/binding, avec une session forte valide et le RBAC requis. | Pas de contrôle supplémentaire de cinq minutes ; l'audit reste obligatoire si c'est une mutation de sécurité du périmètre décidé. Les lectures n'ont pas non plus ce contrôle supplémentaire. |
| Une API de statut suspend effectivement un administrateur. | Elle exige la preuve de moins de `PT5M`, même si l'endpoint n'est pas nommé « retirer un admin » ; audit/outbox atomiques obligatoires. |
| Un Customer IAM Admin délègue une permission métier qu'il ne détient pas. | Autorisé seulement depuis le catalogue/scope approuvé de son customer ; aucun droit plateforme/autre customer ni accès métier implicite. Auto-attribution explicite par le parcours normal contrôlé/audité. |
| Une relance du bootstrap intervient après révocation du premier opérateur. | Aucun regrant : callback Keycloak dédié à usage unique, pas de restauration automatique par configuration. |
| Core soumet une requête applicative protégée qu'IAM autorise, puis refuse l'opération pour une règle métier. | L'autorisation IAM compte pour l'inactivité ; IAM ne connaît pas le résultat métier ultérieur. |
| La SPA effectue un refresh automatique, reçoit un deny ou consulte métadonnées/introspection/readiness. | Aucune de ces opérations ne repousse l'échéance d'inactivité ; un refresh ne repousse jamais l'échéance absolue existante. |
| Le compte Keycloak est valide mais l'identité/appartenance IAM n'est pas provisionnée. | Pas d'accès applicatif. |
| Alice présente mot de passe + OTP email Keycloak pour un customer exigeant Entra ou une preuve passkey. | Ce profil local ne satisfait pas la politique ; aucun contournement par sélection/switch/refresh. |
| Alice a seulement validé son adresse email lors de l'activation. | Cela ne prouve pas une MFA lors de sa connexion. |
| Un service présente un token Microsoft Graph à notre API. | Il n'est pas accepté simplement parce que Microsoft l'a signé : le destinataire n'est pas notre API. |
| Un admin retire une appartenance dans IAM. | Objectif nominal de révocation bout en bout de cinq secondes, selon le plan. |
| Un admin désactive le compte dans Entra ID. | Politique IdP spécifique ; pas de garantie uniforme de cinq secondes dans le plan actuel. |
| Le harnais simule une panne du futur flux Organisation. | Pour cette future frontière, la projection connue peut rester utilisée par choix de disponibilité ; l'objectif nominal de cinq secondes est suspendu. Ce n'est pas une dépendance réseau du runtime fake V1. |
| IAM refuse une requête mais ne peut pas écrire l'audit. | Le refus reste un refus ; aucune fausse confirmation d'audit durable. |
| L'audit obligatoire d'une suppression de rôle, d'un logout ou d'un changement de binding échoue. | Transaction locale annulée, aucun succès annoncé ; état métier, audit et outbox doivent être validés ensemble. |
| Un refresh ordinaire rencontre une panne d'écriture. | Aucun succès malgré l'absence d'événement d'audit séparé pour le refresh normal : sa rotation modifie l'état durable. |

Les défauts et plafonds par durée, unités écoulées de session (plafond global 720 heures), unités calendaires UTC pour la rétention, activité durable, refresh strict/reprise sans ancienne session, validation locale du JWT puis contrôle IAM gRPC, mTLS, manifestes/approbations customer, dernier opérateur, cache BC facultatif et rejet de surcharge sont décidés. Keycloak est le fournisseur OIDC humain et le fournisseur amont initial d’authentification machine derrière IAM (ADR-048/051), mais le POC isolé ne qualifie aucun flux métier. IAM est l’issuer stable des JWT machine ; le Batch n’appelle pas Keycloak directement. Le vérificateur RS256 exige le marqueur AMR privé `urn:ffs2:iam:amr:webauthn-uv`; la correspondance avec UV est conditionnée au flow WebAuthn Passwordless requis, UV obligatoire et mapper exclusivement configuré/testé. Le `auth_time` a une précision source d'une seconde. Le callback bootstrap Keycloak exige state/PKCE/nonce, `iss` et un `sub` exact, mais n'a pas été testé contre un realm applicatif. Le vérificateur et le helper de fraîcheur ne sont pas reliés au flux ordinaire de login, au jeton IAM ou aux routes ; la tranche de persistance de session n'est pas alimentée par un callback normal. Le POC Logto et les recherches Rauthy sont historiques. Restent à réaliser/qualifier : realm/client, state/PKCE, échange code réel, signature/persistance IAM, cas OTP/SSO/récupération/UV, résolution d'une seconde et incertitude d'horloge, RP ID/domaine, support des notifications/API/scopes/cadence/fencing, flux machine et rotation, confiance de la source, autorisation/preuve récente et audit des mutations de catalogue, ainsi que grammaires/Unicode/timing/cache/RPC et contrats du futur adaptateur de configuration. Aucun déploiement/pin Keycloak de production n'est approuvé. Voir le [registre](09-decisions-open-questions.md) et [la décision d'adoption](19-keycloak-provider-adoption.md) ; pagination inchangée.

## 10. Résumé en cinq phrases

1. **OIDC est un protocole** ; Keycloak est l'autorité humaine cible V1, Entra ID/Google restent futurs.
2. **L'IdP authentifie ; IAM gère les accès applicatifs** et les BC métier font appliquer ces accès à leurs propres ressources.
3. **Après OIDC, un ticket opaque permet de confirmer le customer ; le seul customer éligible au début du parcours est confirmé automatiquement, et un nouveau choix apparu en cours de route attend la prochaine occasion. JWT applicatif et refresh viennent seulement après les contrôles atomiques.**
4. **Une session IAM a un seul customer**, mais peut accéder à plusieurs de ses tenants avec des permissions explicites.
5. **Les machines utilisent un flux OAuth2 distinct**, avec une identité technique et des credentials rotatifs, sans emprunter une identité utilisateur.

## Références

Sources consultées le 4 décembre 2026, puis Logto et Keycloak le 6 décembre 2026 :

- [Microsoft — OpenID Connect sur Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)
- [Google — OpenID Connect, notamment le flux serveur et la validation](https://developers.google.com/identity/openid-connect/openid-connect)
- [Keycloak — guide d'administration](https://www.keycloak.org/docs/latest/server_admin/)
- [Keycloak — conteneurs officiels](https://www.keycloak.org/server/containers)
- [Keycloak #54497 — authenticator reference et AMR](https://github.com/keycloak/keycloak/issues/54497), à traiter comme avertissement de qualification et non comme preuve d'un mapping configuré.
- Rapport assaini de l'ancien POC Logto OSS 1.46.0 : `/tmp/opencode/logto-oss-poc-20261206/POC-RESULT.md` (fichier temporaire externe au dépôt ; historique uniquement, voir [l'ancienne décision supersédée](18-logto-provider-adoption.md)).
- Les références Rauthy ci-dessous sont conservées comme recherche historique uniquement ; elles ne désignent pas le fournisseur retenu et n'autorisent aucune correction Rauthy.
- [Rauthy — documentation officielle](https://sebadob.github.io/rauthy/)
- [Rauthy v0.38.0 — construction du `amr` depuis l'état WebAuthn du compte](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/token_set.rs#L326-L390)
- [Rauthy v0.38.0 — lecture mutable du `auth_time` au grant code](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/grant_types/authorization_code.rs#L183-L199)
- [Rauthy v0.37.0 — OTP email, passkeys et appareil mémorisé](https://github.com/sebadob/rauthy/releases/tag/v0.37.0#otp)
- [NIST SP 800-63B-4 — exigences des authentificateurs hors bande](https://pages.nist.gov/800-63-4/sp800-63b.html#ooba)
- [IETF RFC 9700 — recommandations de sécurité OAuth 2.0](https://www.rfc-editor.org/rfc/rfc9700.html)

Certaines pages fournisseurs présentent plusieurs flux possibles. Ce guide décrit notre choix **Authorization Code + PKCE**, pas une recommandation d'utiliser les flux implicites montrés dans certains exemples.

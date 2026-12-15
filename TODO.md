# TODO — Migration IAM vers Keycloak

Dernière mise à jour : 2026-12-15.

`[x]` signifie que le point est réalisé et vérifié dans le périmètre indiqué. `[ ]` signifie qu’il reste à faire. La présence d’une configuration ou d’un test unitaire ne vaut pas qualification d’un parcours réel.

## Réalisé

- [x] Décider de Keycloak comme autorité OIDC humaine et `client_credentials` machine cible de la V1.
- [x] Garder le POC Keycloak séparé du Compose principal et préserver le POC/volume existant sur le port `18080`.
- [x] Créer un projet de qualification isolé sur `127.0.0.1:18081`, avec son propre volume et un secret bootstrap local ignoré par Git.
- [x] Importer le realm `iam-passkey-test` sans utilisateur, mot de passe ni secret dans le fichier suivi.
- [x] Configurer et vérifier par Admin API la policy passkey avec UV requise, credential résident, client public PKCE S256 et flow imposant username puis WebAuthn Passwordless.
- [x] Configurer le mapper AMR sur l’exécution WebAuthn avec `default.reference.maxAge=300` secondes. Cette configuration ne prouve pas encore le comportement du claim en situation réelle.
- [x] Vérifier la discovery du realm, le support PKCE S256, le paramètre de réponse `iss` et la clé JWKS RSA/RS256.
- [x] Ajouter le helper local de test OIDC/passkey : état/issuer, PKCE, vérification de l’ID token et sortie sans tokens. Le smoke test du chemin de refus est passé.
- [x] Faire passer `pnpm check` : typechecks, 450 tests IAM, 4 tests admin et builds.
- [x] Valider le JSON du realm, la configuration Compose, la syntaxe du helper et `git diff --check`.
- [x] Implémenter les fondations et tranches IAM déjà documentées : workspace TypeScript/NestJS, premières migrations et persistances SQLite, slices d’audit/outbox, domaine/RBAC pur et quelques use cases internes non exposés. Voir [`docs/12-implementation-status.md`](docs/12-implementation-status.md) pour le détail et les limites.
- [x] Aligner la validation des durées de session : refuser années/mois calendaires pour les valeurs customer et opérateur, appliquer le plafond global `PT720H` sans relâcher les plafonds par clé, et conserver les durées calendaires pour la rétention d’audit.
- [x] Aligner l’évaluation RBAC V1 sur les identifiants exacts du catalogue : les wildcards/préfixes ne matchent pas; un Deny exact conserve sa priorité.
- [x] Créer un compte Keycloak synthétique temporaire pour le test manuel; ses identifiants sont conservés dans un fichier local protégé (mode `0600`), hors du dépôt.

## À faire — qualification Keycloak et preuve passkey (priorité immédiate)

- [x] Ouvrir l’Account Console du realm et inscrire une passkey de test pour le compte synthétique préparé. L’Admin API confirme maintenant un credential `webauthn-passwordless`; cela ne qualifie pas encore une assertion UV.
- [x] Vérifier un login passkey positif avec UV sur un ID token signé : marqueur AMR exact `urn:ffs2:iam:amr:webauthn-uv`, `auth_time`, issuer, audience, nonce et fraîcheur. Cela ne remplace pas les cas négatifs restant à qualifier.
  - Un nouveau run live isolé (2026-12-15) a aussi réussi : vérifications OIDC/RS256, marqueur AMR exact et fraîcheur conservatrice passée (`auth_time=1797343049`, âge estimé 655 ms, âge conservateur 2 654 ms). Cela ne qualifie pas la confiance TLS navigateur ni les comportements SSO/récupération plus larges.
- [x] Cas négatif mot de passe seul : le compte synthétique sans passkey a été rejeté (`Cannot login, credential setup required`); Admin API confirme le seul credential `password` et le helper n’a reçu aucun callback OIDC en 90 s.
- [x] Vérifier l’absence de repli mot de passe sur le compte synthétique qui possède un mot de passe et des passkeys : après saisie du nom d’utilisateur, le flow runtime ne présente que `Sign in with Passkey`, sans champ password; le helper ne reçoit aucun callback en 45 s et l’inventaire des credentials reste inchangé.
- [x] Cas négatif compte `password` + `otp`, sans passkey : Keycloak a affiché `Cannot login, credential setup required` et le helper n’a reçu aucun callback OIDC en 90 s.
- [x] Cas négatif codes de récupération : compte synthétique avec `password` + `otp` + `recovery-authn-codes`, sans passkey; Keycloak a affiché `Cannot login, credential setup required` et le helper n’a reçu aucun callback OIDC en 90 s.
- [x] Vérifier qu’un credential `recovery-authn-codes` ne contourne pas l’exigence passkey sur le compte qui possède aussi un mot de passe et deux passkeys : après saisie du nom, le flow ne propose que la passkey (aucune action de récupération ni champ password) et aucun callback n’arrive en 45 s. Le credential temporaire de récupération a été supprimé après l’essai.
- [x] Vérifier l’absence de repli OTP/récupération avec facteurs présents sur un compte passkey : le 2026-12-15, l’Admin API confirmait un credential `otp` et un `recovery-authn-codes`, en plus du mot de passe et des deux passkeys. Après saisie du nom, le flow affichait uniquement `Sign in with Passkey`, sans champ password/OTP ni action de récupération; aucun callback n’est arrivé en 45 s. Aucun code n’a été saisi. Les deux facteurs temporaires ont été supprimés et l’inventaire initial vérifié. Cela qualifie l’absence d’options de repli dans ce flow, pas le fonctionnement d’un challenge OTP/récupération dans un autre flow.
- [x] Cas négatif annulation de la passkey : le navigateur a affiché `Passkey Error` après annulation/expiration, puis aucun callback OIDC n’est arrivé en 300 s.
- [x] Cas négatif avec une assertion WebAuthn signée sans UV (`UV=false`) : Keycloak rejette l’assertion et aucun callback OIDC n’est émis dans le flow isolé.
  - Tentative inconclusive du 2026-12-13 : capture de `UP=true`, `UV=false` et signature non vide, mais la page chargeait en boucle; arrêt manuel avant 300 s sans callback observé. Cette tentative seule ne qualifiait pas le rejet.
  - Qualification du 2026-12-15 sur Keycloak isolé `18081` avec le compte synthétique : l’authentificateur virtuel temporaire a produit une assertion signée (`UP=true`, `UV=false`, signature présente) via le harnais contrôlé malgré la demande UV-required du client. Keycloak a affiché `User verification is required.`; le helper n’a reçu aucun callback OIDC en 90 s. La credential temporaire a été supprimée, les deux credentials passwordless préexistantes et l’absence d’actions requises ont été vérifiées. Conclusion limitée à ce flow isolé; elle n’ouvre aucune route IAM.
- [x] Tester un cookie SSO existant avec le flow strict, `prompt=login` et `max_age=0` : dans le même Chrome, `auth_time` est passé de `1797177749` à `1797177779` et le marqueur UV est resté présent après une nouvelle cérémonie.
- [x] Tester un refresh après 310 secondes : observé, `auth_time` reste celui de l’authentification initiale et le marqueur n’est plus présent.
- [x] Vérifier par tests unitaires la règle stricte de fraîcheur `<300 000 ms` et la précision d’une seconde de `auth_time` Keycloak.
- [x] Vérifier qu’un échange de code retardé de 2 s conserve le marqueur AMR sur Keycloak 26.8.2 (issue [#54497](https://github.com/keycloak/keycloak/issues/54497)); l’ID token a `auth_time=1797177927`, `iat=1797177929` et le marqueur UV exact.
- [x] Comparer les refresh proches de 300 s : avec échange du code retardé de 2 s, le refresh après 294 s avait `estimatedRawAgeMs=296560`, fraîcheur conservatrice de 298559 ms et marqueur présent (`checksPassed=true`); après 297 s, l’âge estimé était de 300039 ms, le marqueur persistait mais `proofFreshAtCapture=false`; à 310 s, le marqueur était absent. Une séquence live (2026-12-15) a observé le marqueur présent à `iat-auth_time=300` (`estimatedRawAgeMs=300047`, âge conservateur 302046 ms), puis absent à `iat-auth_time=301` (`301062` / `303061`); `auth_time` est resté constant. Le source Keycloak 26.8.2 confirme que l’horodatage de fin d’exécution est stocké à la seconde et que la comparaison est inclusive (`executionTime + maxAge >= now`); l’observation live concorde, sans exposer directement la note interne d’achèvement. Le helper a signalé correctement que la preuve conservatrice était déjà stale quand le marqueur persistait.
- [x] Vérifier par tests ciblés que la fraîcheur stricte refuse une preuve stale au bootstrap interne avant la création d’identité/binding (`AuthenticationProof`, `BootstrapFirstPlatformOperatorService`); 32 tests ciblés passent. Ce n’est pas une qualification live du callback Keycloak ni du login normal.
- [x] Qualifier le `maxAge=300` du mapper et vérifier le rejet IAM d’une preuve stale même si le marqueur persiste. Pour Keycloak 26.8.2, la source confirme une comparaison inclusive sur les secondes (`executionTime + maxAge >= now`); le run live a conservé le marqueur à `iat-auth_time=300` et l’a retiré à 301, ce qui concorde (le token ne révèle pas directement la note interne d’achèvement). Le marqueur peut persister alors que notre âge conservateur est déjà au-delà de 300 000 ms (jusqu’à 302 046 ms observés); il ne constitue jamais une preuve suffisante à lui seul. Le callback, la création/liste du contexte, la confirmation et le bootstrap rejettent la preuve stale selon leurs tests déterministes; le bootstrap revalide aussi juste avant ses mutations. Toute nouvelle mutation sensible devra appliquer la même règle.
- [x] Consigner les résultats positifs et négatifs dans TODO, le README du POC et la décision d’adoption. Le rejet UV=false et le comportement maxAge du mapper sont qualifiés dans le realm isolé; les routes IAM restent fermées en attendant les gates TLS, rejeu, intégration et qualification plus large.
- [x] Vérifier en lecture seule le flow runtime de `ffs2-iam-passkey-test` : client lié à `iam-passkey-required`, uniquement `Username Form` + `WebAuthn Passwordless Authenticator` en `REQUIRED`, sans exécution alternative; `rememberMe=false`. Après le test sans repli mot de passe, l’Admin API confirme que les credentials n’ont pas changé.
- [x] Vérifier le rejeu au niveau applicatif : les tests du callback bootstrap répètent la même commande après succès et confirment qu’il n’y a ni second échange PKCE ni second bootstrap; 3 fichiers ciblés / 21 tests passent. Cela ne remplace pas un rejeu live du callback Keycloak.

> **Résultat provisoire (mis à jour le 2026-12-15) :** une tentative automatisée initiale avec Chrome 157 et un authentificateur CTAP2 virtuel n’a pas persisté la credential; l’enrôlement manuel du compte synthétique a ensuite été confirmé par l’Admin API. Le dernier échec de validation ID token était dû au scope Keycloak `basic` manquant sur le client; ce scope (qui fournit `auth_time`) a été ajouté au client local et au JSON du realm. Les logins positifs ont vérifié l’ID token signé (RS256, issuer, audience, nonce), le marqueur AMR exact et la fraîcheur; le refresh à 310 s a conservé `auth_time` et retiré le marqueur. Une séquence live a gardé le marqueur à `iat-auth_time=300` alors que l’âge conservateur atteignait 302046 ms, puis l’a retiré à 301; la source Keycloak 26.8.2 confirme la comparaison inclusive sur l’horodatage entier de fin d’exécution (`executionTime + maxAge >= now`). L’adaptateur doit continuer à rejeter la preuve stale même si le marqueur persiste. Les runs positifs post-correctif ont renvoyé `evidenceClaimsPassAtCapture: true`. Un échange de code retardé de 2 s a conservé le marqueur : `auth_time=1797177927`, `iat=1797177929`. Les négatifs password seul, compte `password` + `otp` sans passkey, et compte `password` + `otp` + `recovery-authn-codes` sans passkey sont observés; Keycloak a produit `Cannot login, credential setup required` et aucun callback OIDC sous 90 s. L’annulation a produit `Passkey Error` et aucun callback sous 300 s. Le test SSO a passé : dans le même Chrome, `auth_time` est passé de `1797177749` à `1797177779` lors d’une seconde cérémonie avec `prompt=login` et `max_age=0`. Enfin, le 2026-12-15, l’assertion signée `UP=true`/`UV=false` a été rejetée par Keycloak (`User verification is required.`) sans callback en 90 s; la credential temporaire a été retirée et les deux credentials préexistantes préservées. Les gates UV=false et maxAge du realm isolé sont donc qualifiés, mais cela ne lève pas la fermeture des routes : confiance TLS navigateur, rejeu du callback de succès, intégration HTTP/DI et comportements SSO/récupération plus larges restent à qualifier.
> **Complément du 2026-12-15 :** un essai avec un credential de récupération seul, puis un essai avec OTP + récupération, en plus du mot de passe et des deux passkeys, n’ont présenté que l’action passkey dans le client strict; aucun callback n’est arrivé en 45 s et aucun code n’a été saisi. Les facteurs temporaires ont été supprimés. L’Admin API confirme le retour au mot de passe et deux passkeys, sans OTP, récupération ni action requise. Ce résultat porte sur la disponibilité d’un repli dans ce client, pas sur les challenges de ces facteurs dans d’autres flows.

Pour lancer le helper après création/enrôlement de l’utilisateur :

```sh
KEYCLOAK_POC_ISSUER=http://localhost:18081/realms/iam-passkey-test \
  node apps/iam/scripts/keycloak-passkey-poc.mjs --refresh-after-seconds=310
```

## À faire — intégration OIDC humaine et bootstrap

- [x] Créer un client confidentiel distinct pour le bootstrap opérateur, avec secret fourni uniquement par une source locale/runtime approuvée.
  - `ffs2-iam-bootstrap-test` est créé dans le realm isolé `iam-passkey-test` : code flow uniquement, PKCE S256, flow WebAuthn strict, scope `basic`, mapper AMR et callback fixe. Le secret généré est conservé hors dépôt dans un fichier local protégé (mode `0600`). Le setup client seul ne qualifiait pas le callback; le parcours fonctionnel a depuis été exercé sur la base jetable ci-dessous.
- [x] Qualifier le parcours fonctionnel du callback bootstrap contre le realm et la base IAM jetables.
  - Préqualification live des refus (2026-12-13) : démarrage, métadonnées OIDC, cookie sécurisé, erreur provider, rejeu de transaction, issuer incorrect et cookie absent ont donné les refus attendus; la SQLite est restée vide.
  - Parcours de succès live (2026-12-13) : un aller-retour Authorization Code + PKCE via Keycloak `18081` a validé le callback exact, le sujet synthétique, le jeton signé et la preuve WebAuthn UV fraîche. La réussite est restée limitée à la SQLite jetable `/tmp/opencode/iam-keycloak-bootstrap-test-data/iam.sqlite`.
  - Vérification en lecture seule après succès : 1 utilisateur, 1 identité externe, 1 liaison opérateur active, 1 état bootstrap; les 3 actions d’audit (`user.identity.provisioned`, `iam.bootstrap.operator_created`, `iam.bootstrap.operator_role_assigned`) ont chacune leur entrée outbox `pending`; aucune violation de clé étrangère. Les tests unitaires couvrent le rollback sur échec d’écriture d’audit; aucun rollback forcé n’a été injecté dans ce parcours live.
  - Limites : Chrome affichait « Not secure » et l’utilisateur a choisi de continuer pour ce test synthétique local. La confiance TLS du navigateur n’est donc pas qualifiée; aucun rejeu du callback de succès n’a été effectué. Le succès fonctionnel ne vaut pas qualification TLS ni autorisation d’un bootstrap sur une base utile.
  - Nettoyage : conteneurs IAM/Caddy de qualification arrêtés et réseau temporaire retiré sans supprimer la SQLite; Caddy principal rétabli. Keycloak `18081` et la POC historique `18080` n’ont pas été supprimés.
- [x] Exercer une fois le bootstrap opérateur de succès uniquement sur la base jetable, après approbation explicite; cela n’autorise aucun bootstrap sur une base durable ou utile.
- [ ] Qualifier la confiance TLS du navigateur qui détient la passkey (Chrome). **Différé** : non prioritaire selon la décision du 2026-12-15.
- [ ] Rejouer le callback de succès en live contre une base SQLite jetable pour qualifier la frontière Keycloak/code consommé. Le rejeu applicatif est couvert par tests ciblés, mais pas le callback/code live; ce test nécessite des écritures IAM et reste bloqué par la restriction actuelle de ne pas toucher aux données IAM.
- [ ] Implémenter le login humain normal Keycloak : transaction OIDC, résolution de l’identité `(issuer, sub)`, sélection/provisionnement autorisés, création de session IAM et émission du token IAM.
  - [x] Première tranche applicative non-HTTP : résoudre uniquement une identité `(issuer, sub)` exacte déjà liée à un User IAM actif et lire son epoch sécurité; identité inconnue/inactive renvoie le même résultat générique. Aucun rapprochement email, provisionnement, session ou token.
  - [x] Callback applicatif normal séparé du bootstrap : consommer l’état OIDC lié au navigateur, échanger le code PKCE, vérifier la preuve OIDC puis résoudre le User préprovisionné actif; tests isolés, sans câblage HTTP/DI ni effet session/token.
  - [x] Composer le callback validé, la création du contexte et l’auto-confirmation dans un point d’entrée non-HTTP : un client éligible mène à session/JWT/refresh; plusieurs clients rendent les options rafraîchies avec le contexte pending et ses credentials opaques pour le transport cookie de confiance.
  - [x] Ajouter une configuration runtime all-or-none et un client confidentiel humain distincts du bootstrap (identifiant de connexion, client, secret et redirect); câbler le flux complet derrière un port DI interne, sans contrôleur humain ni route HTTP ordinaire. Le test de composition synthétique couvre callback, sélection unique, session, refresh et JWT IAM sur une SQLite de test temporaire; un test sans base vérifie que seuls les contrôleurs existants Health/Bootstrap sont enregistrés et que le port humain n’est pas exporté. Les tests de configuration/flow et le contrôle de surface passent; le parcours Keycloak live, le transport navigateur et les clés de vérification/rotation restent à qualifier.
  - [x] Base de lecture d’éligibilité fail-closed : approbations explicites customer/connection et profil d’assurance WebAuthn-UV v1 stockés en SQLite; requête transactionnelle qui filtre avant comptage/pagination. Aucune ligne seedée, route ou API de mutation.
  - [x] Ajouter le stockage SQLite du contexte à usage unique : ID de corrélation UUIDv7 non secret, digests du ticket et de la liaison navigateur, identité/connexion exactes, epoch User, preuve vérifiée, expiration bornée, consommation ou annulation atomique et réversible par rollback.
  - [x] Enregistrer les événements d’audit de sélection approuvés et fournir leur factory typée/redacted; les use cases de création/liste/annulation/confirmation utilisent uniquement les événements prévus.
  - [x] Créer le contexte depuis un résultat de callback validé : revérifier l’identité/epoch, refuser avec un seul `login_denied` si aucun client n’est éligible, puis écrire contexte et audit/outbox ensemble; ne rendre ticket et liaison navigateur qu’après commit.
  - [x] Implémenter le use case interne de liste paginée : liaison navigateur, contexte pending/non expiré/epoch courant et éligibilité recalculée; refus générique audité, succès y compris liste vide non audité.
  - [x] Implémenter l’annulation interne atomique du contexte : liaison navigateur, statut pending, expiration et epoch courant; événement de succès et outbox transactionnels, refus générique.
  - [x] Implémenter la confirmation interne : revalider l’éligibilité et la fraîcheur de preuve; contexte, session, refresh et deux audits/outbox atomiques. L’auto-confirmation avec plusieurs choix rend les options sans consommer le contexte; le JWT est signé avant transaction et restitué uniquement après commit.
- [x] Persister la preuve vérifiée dans la session et la revalider fraîche au moment de la confirmation. Cela ne qualifie pas encore Keycloak/UV ni la fraîcheur des opérations sensibles ultérieures.
  - [x] Contrat et émission interne du JWT client : claims `iss/aud/sub/sid/cid/epoch/iat/nbf/exp`, signature RS256 avec `kid` et clé injectée par configuration de confiance; la confirmation ne rend le token qu’après commit.
- [ ] Compléter le cycle d’accès IAM : vérification de session/token, sélection/changement de customer, refresh, révocation, logout, configuration/rotation runtime de clés et coordination navigateur.
  - [x] Charger le signer RS256 depuis un fichier PEM secret à chemin absolu et permissions restreintes, le câbler au refresh et à la composition interne du login humain; configuration absente = refus fail-closed.
  - [x] Charger au démarrage un keyring de vérification depuis un JWKS local de confiance (1–16 clés publiques RSA RS256); le `kid` et la clé publique courante doivent correspondre au signer configuré. Les clés précédentes peuvent rester dans le keyring pendant le chevauchement; appliquer la rotation par déploiement/redémarrage et attendre l’expiration maximale du JWT (1 h) plus la marge de rollout/skew avant retrait. Pas de hot reload, publication JWKS publique ni distribution aux API dans cette tranche.
  - [x] Ajouter la vérification interne RS256 du contrat exact et recouper `sid/sub/cid/epoch/exp` avec session, User actif/epoch courant, customer et membership actifs; câbler le vérificateur et le service d’authentification en DI interne. Cela ne modifie pas l’activité et n’autorise pas une action; aucun guard HTTP ni endpoint JWKS public.
  - [x] Intégrer le refresh interne à l’émission d’un nouvel access token : prélecture non mutante, signature avant consommation, revalidation atomique de l’état et des bornes d’expiration; un échec de signature ne consomme pas le refresh. Aucun transport cookie ni coordination navigateur.
  - [x] À la révocation interne d’une session, révoquer aussi sa famille refresh dans la même transaction que la session et son audit; l’endpoint logout, l’authentification de son appelant et les cookies restent absents.
  - [x] Implémenter le switch customer interne : authentifier la session/token, revalider au point d’effet l’expiration du token, la fraîcheur passkey, le membership, l’ID de connexion OIDC lié à la session et son issuer de confiance configuré, puis la policy cible; incrémenter l’epoch, révoquer toutes les sessions/familles antérieures, puis créer session/refresh et audits dans une transaction. La session source reste immuable; un switch vers le customer actif est un no-op sans audit. Le `connectionId` OIDC est persisté sur les nouvelles sessions; les sessions historiques sans ce champ échouent en mode fermé et nécessitent une nouvelle session. Aucun endpoint, cookie ou mécanisme de coordination navigateur.
  - [x] Aligner l’auto-confirmation sur la décision du 2026-12-14 : le client unique est choisi à la prélecture; si un deuxième client devient éligible pendant le parcours, le flux continue sans le proposer ni interrompre la confirmation. La transaction finale revalide l’éligibilité du client choisi. Une course déterministe est couverte par test.
- [ ] Garder les routes métier et d’autorisation fermées tant que l’authentification, les sessions et l’autorisation end-to-end ne sont pas qualifiées.

## À faire — client machine

- [ ] Définir le contrat `client_credentials` : audience/ressource, scopes, identité du principal IAM, bindings customer et privilèges minimaux.
- [ ] Implémenter l’enregistrement et la validation des clients machine sans les confondre avec les identités humaines `(issuer, sub)`.
- [ ] Qualifier l’émission/vérification de tokens machine, les restrictions d’audience/scope et la rotation avec chevauchement puis retrait des credentials.

## À faire — complétion des tranches IAM V1

- [ ] Compléter le schéma SQLite, les migrations, repositories, use cases et règles de concurrence nécessaires aux parcours V1.
- [ ] Compléter l’ingestion/projection Organization : snapshots, révisions, tombstones, rejeu, parents manquants et comportement en cas d’indisponibilité.
- [ ] Persister et intégrer les use cases de membership, rôles/permissions et RBAC dans une décision d’accès end-to-end avec session, preuve, ownership, audit et invalidation/cache.
- [ ] Compléter les événements d’audit/outbox requis et qualifier les transactions; choisir et vérifier une cadence de cleanup d’audit.
- [ ] Définir/implémenter les contrats d’API nécessaires (HTTP/OpenAPI et, si requis dans le périmètre V1, gRPC/Protobuf et mTLS), avec authentification et autorisation avant exposition.
- [ ] Qualifier les scénarios d’expiration, révocation, rejeu, pannes de stockage/provider, concurrence et charge selon les critères d’acceptation.

## À faire — exploitation avant production

- [ ] Définir et qualifier le profil Keycloak de production : version/image, domaine/TLS/RP ID, realm, clés et rotation, politiques de comptes/passkeys.
- [ ] Qualifier la détection de désactivation des comptes, la synchronisation de statut et le comportement lors d’une panne du provider.
- [ ] Définir puis vérifier sauvegardes/restauration, objectifs RPO/RTO, capacité et performance avant de faire des promesses opérationnelles.

## Reporté / hors du gate V1 actuel

- [ ] Intégration réelle NATS/JetStream, après stabilisation des contrats d’événements et des producteurs transactionnels de tous les BC concernés.
- [ ] Intégration réseau réelle du Config BC; l’adaptateur V1 reste volontairement defaults-only.
- [ ] Intégration d’un Organization BC externe et adaptateurs Entra ID/Google, qui restent futurs et ne qualifient pas Keycloak.
- [ ] Routage Prometheus, règles d’alerte et notifications, pris en charge par Infra/Operations.

## Références de suivi

- Décision, preuve Keycloak et release gates : [`docs/19-keycloak-provider-adoption.md`](docs/19-keycloak-provider-adoption.md).
- État d’implémentation et limites actuelles : [`docs/12-implementation-status.md`](docs/12-implementation-status.md).
- Roadmap détaillée et critères de phase : [`docs/07-roadmap.md`](docs/07-roadmap.md).
- Démarrage du POC et procédure passkey : [`poc/keycloak/README.md`](poc/keycloak/README.md).

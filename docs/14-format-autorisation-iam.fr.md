# Format des ressources et permissions IAM

**Statut :** les décisions de conception ci-dessous sont retenues. Les limites lexicales et DTO restent des contrats techniques à figer.

## Décisions prises

- Suivre la séparation AWS : **Principal**, **Action**, **Resource** et **Scope** sont des notions distinctes. Un ARN/FRN identifie une ressource ; il ne contient pas l’action ni, à lui seul, la décision d’autorisation.
- Une **Action** est une permission stable déclarée dans le catalogue de son BC. Le BC définit la forme et le nombre de segments nécessaires à chaque permission ; IAM les traite comme des valeurs opaques et n’a pas à connaître leur sens métier. Exemples : `orders:order.read`, une permission CMDB détaillée `ci:{ci-type}:{properties|relations|tags|aliases|fields}:{key}.read`, ou une permission de type CI `ci:{ci-type}.create` (donc `ci:aws-*.create` peut sélectionner les permissions déclarées de cette forme). Le namespace est celui enregistré pour le BC ; aucun préfixe `bc-` n’est imposé.
- Les segments concrets sont en minuscules ASCII et en `kebab-case`. Dans le sélecteur CMDB, `{key}` désigne une clé/nom de propriété, relation, tag, alias ou champ du catalogue, pas l’identifiant d’une CI. Les limites de longueur restent un détail de contrat technique.
- L’identifiant d’une permission conserve le même sens d’une version de catalogue à l’autre. Tout changement de sens exige un nouvel identifiant ; l’ancien est déprécié, puis supprimé seulement après retrait de ses références dans les rôles.
- Le moteur traite les segments comme des valeurs opaques et n’a pas à connaître leur sens métier. Un joker `*` remplace un segment entier du sélecteur, jamais le namespace BC : il couvre les valeurs présentes et futures de ce segment après import au catalogue, dans les portées approuvées. Le motif sélectionne des permissions du catalogue ; il n’est pas lui-même une permission à déclarer. Un motif suffixe `préfixe-*` est permis sur tout segment du sélecteur sauf le namespace ; il couvre les valeurs présentes et futures commençant par ce préfixe. Ainsi `orders:*.read` couvre les types présents et futurs pour `read`, `orders:order.*` les actions présentes et futures pour `order`, `ci:aws-*:fields:status.update` la clé `status` des `fields` des types commençant par `aws-`, et `ci:aws-*.create` les permissions `create` déclarées pour les types de cette famille. En CMDB, `ci:*:*:*.read` couvre la lecture pour tous les types de CI, catégories (`properties`, `relations`, `tags`, `aliases`, `fields`) et clés présents et futurs. Les motifs partiels autres que le joker de suffixe `préfixe-*` sont interdits. Une combinaison comme `orders:*.*` couvre toutes les permissions du sélecteur simple et peut étendre automatiquement les droits lors d’un ajout.
- Le **Scope** reste typé et explicite : `Platform`, `Customer(CustomerId)` ou `Tenant(CustomerId, TenantId)`. Le BC établit le tenant cible à partir de ses données métier fiables.
- Dans une règle, `tenantId:*` couvre tous les tenants du `CustomerId` explicite ; le joker ne traverse jamais les clients et ne signifie pas `Platform`. Le `CustomerId` reste concret. Ce motif n’est pas un vrai identifiant de tenant et ne peut pas être utilisé comme contexte de session.
- **Pas de FRN commun entre BC en V1.** Chaque BC identifie et protège ses ressources ; réexaminer un identifiant partagé seulement si un besoin concret apparaît.
- La décision est **refusée par défaut**. Un `Deny` explicite applicable l’emporte sur tous les `Allow` correspondants ; un `Deny` ne donne jamais de droit.
- Le moteur ne déduit aucune implication entre permissions : `update` ne donne pas implicitement `read`. Le BC compose les alternatives métier à vérifier, par exemple `read OR update` pour protéger une lecture lorsque sa règle métier autorise aussi les détenteurs de `update`.
- En V1, un lot d’alternatives est évalué en **OR** : sans `Deny` applicable, le contrôle réussit si au moins une branche est autorisée. Un `Deny` applicable à une seule branche rejette toutefois le lot entier, même si une autre branche est autorisée. Les contrôles **AND** ne sont pas inclus en V1. Cette composition est distincte du lot multi-tenant, qui reste all-or-nothing.
- Les règles `Deny` sont attachées aux rôles. Pour un principal ayant plusieurs rôles, un `Deny` applicable d’un rôle l’emporte sur les `Allow` de tous ses autres rôles.
- La gestion des règles `Deny` suit l’autorité de gestion du rôle et reste dans le même périmètre : administrateur IAM du client pour ses rôles client, opérateur pour les rôles plateforme.
- Toute création, modification ou suppression d’une règle `Deny` exige la preuve phishing-resistant de moins de `PT5M`, comme les changements de permissions de rôle.
- Les portées restent indépendantes : pas d’héritage implicite entre `Platform`, `Customer` et `Tenant`. Une demande multi-tenant est rejetée entièrement si au moins un tenant est refusé.
- Toute création, modification ou suppression d’une règle `Deny` est une mutation de sécurité : audit/outbox requis dans la même transaction.
- On ne reprend pas le reste du moteur AWS : pas de `Condition`/ABAC, `NotAction`, `NotResource`, ni de sémantique complète de politique AWS.

## Conséquences pour la proposition initiale

La chaîne :

```text
frn:{accountId}:{tenantId|*|MANAGMENT}:{bc}:{commande}:{action}
```

ne doit pas être l’expression complète de la permission. Elle mélange identité de ressource, portée et opération. À la place, la vérification distingue :

```text
Principal : identité authentifiée par IAM
Action    : permission demandée, par exemple orders:order.read ou ci:aws-ec2-instance:relations:environment.update
Scope     : portée explicite, par exemple Tenant(customerId, tenantId)
Resource  : ressource métier résolue et protégée par son BC
```

Un futur identifiant partagé éventuel serait **un identifiant de ressource seulement**, sans `action`. Il n’est pas prévu en V1. L’autorisation par identifiant d’objet n’est pas approuvée : le contrôle prévu est par permission et portée, le BC restant responsable de protéger ses ressources.

`accountId` devrait désigner le `CustomerId` du domaine, pas un compte AWS. `MANAGMENT` n’est pas une portée : employer `Platform` pour la portée plateforme et des permissions du catalogue IAM pour les opérations d’administration. Les `CustomerId` restent des chaînes canoniques ; `0000000000` est réservé aux clients système, pas à la plateforme. Le `"*"` du port de configuration reste propre à la configuration et ne devient pas une portée RBAC.

## Règle de décision `Deny`

1. Rejeter les demandes non authentifiées, invalides ou hors portée.
2. Refuser si une règle `Deny` applicable couvre une permission demandée ; dans un lot OR, un tel `Deny` sur n’importe quelle branche rejette le lot entier.
3. Sinon, pour un lot OR, autoriser si au moins une branche possède un `Allow` applicable ; pour une permission unique, exiger son `Allow`. Sans `Allow`, refuser.

Les motifs `orders:*.*` et `tenantId:*` combinés couvrent toutes les permissions présentes et futures du catalogue simple du BC pour tous les tenants du client explicite. En CMDB, `ci:*:*:*.read` et `tenantId:*` couvrent toutes les lectures de CI du catalogue pour ces tenants, mais pas les écritures. Ces pouvoirs larges doivent rester visibles dans les règles et soumis aux portées/catalogues approuvés.

## Contrats techniques à figer

La longueur maximale et la grammaire lexicale complète des segments, ainsi que le schéma/version du manifeste, restent à définir avant implémentation. Ces détails ne changent pas les décisions de conception ci-dessus.

## Références AWS

- [ARN — Identify AWS resources](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html) : l’ARN identifie la ressource.
- [IAM Action element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) et [Resource element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) : action et ressource sont séparées.
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-basics.html) : refus par défaut et priorité d’un refus explicite dans AWS.

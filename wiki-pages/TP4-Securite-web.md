# TP4 — Sécurité web : injection SQL et XSS

L'application cible est OWASP Juice Shop, exécutée localement dans le cadre du cours. Le point commun des attaques étudiées est qu'une valeur fournie par le client devient une instruction interprétée par la base de données ou par le navigateur.

**Origine des illustrations :** [wiki de Boureym0](https://github.com/Boureym0/S-curit-des-r-seaux/wiki/TP4-%E2%80%90-S%C3%A9curit%C3%A9-web), version `b7328a8bd902d06b9f812eefb6331158d8a97289`. Les commandes, requêtes et réponses des captures n'ont pas été modifiées.

## Mission 1 — Contourner l'authentification

Le formulaire illustré contient une adresse administrateur suivie d'une apostrophe et d'un commentaire SQL. Cette première image montre la saisie ; elle ne suffit pas, seule, à prouver la connexion.

![Saisie destinée à modifier la requête SQL de connexion](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp4-01.png)

Dans Burp Repeater, la requête `POST /rest/user/login` contient une condition de type `OR 1=1` dans le champ e-mail. La réponse contient un objet `authentication`, un jeton et l'adresse `admin@juice-sh.op` : c'est le résultat visible du contournement.

![Requête de connexion modifiée et identité administrateur retournée](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp4-02.png)

### Mécanisme et impact

Si le serveur concatène directement la saisie dans une requête SQL, les caractères de l'entrée peuvent fermer une chaîne et modifier la condition de sélection du compte. Le serveur exécute alors la logique injectée avec les droits de son compte de base de données.

L'authentification repose ici sur une requête détournée, plutôt que sur la connaissance du mot de passe du compte sélectionné.

**Correction :** employer une requête paramétrée, afin de séparer les valeurs du code SQL. Limiter les droits du compte de base de données réduit l'impact d'une autre défaillance, sans corriger à lui seul l'injection.

## Mission 2 — Extraire des informations par la recherche

### 1. Erreur contrôlée

Une recherche contenant une apostrophe provoque une réponse `500 Internal Server Error`. Le corps révèle une erreur SQLite et le texte de la requête construite sur la table `Products`.

![Erreur de syntaxe SQL et requête interne divulguée](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp4-03.png)

Cette réponse indique que la saisie influence la syntaxe SQL. Elle révèle également des détails internes qui facilitent la compréhension de la requête.

### 2. Injection UNION

La requête suivante ajoute une sélection dans la table `Users` au résultat de la recherche. Les colonnes de cette sélection doivent correspondre en nombre à celles de la requête initiale ; les colonnes inutilisées sont complétées par `NULL`.

La réponse montre notamment l'adresse du compte administrateur dans un champ normalement utilisé pour un nom de produit et une empreinte de mot de passe dans le champ de description.

![Réponse de la recherche contenant des données issues de Users](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp4-04.png)

**Impact :** des informations qui n'appartiennent pas au catalogue deviennent accessibles par la fonction de recherche. Une empreinte de mot de passe n'est pas le mot de passe en clair, mais sa divulgation permet des tentatives hors ligne.

**Corrections :** paramétrer la requête de recherche, limiter les privilèges SQL et renvoyer une erreur générique au client. Les détails de diagnostic doivent rester dans des journaux protégés.

### Vérification sqlmap et bonus sur les empreintes

Les illustrations disponibles ne contiennent ni sortie sqlmap, ni résultat de récupération d'un mot de passe depuis son empreinte. Ces deux résultats ne sont pas déclarés obtenus.

Dans une reproduction locale, la comparaison doit porter sur le seul paramètre de recherche du labo. Le compte rendu doit conserver la sortie de l'outil et expliquer ce qu'elle confirme par rapport au raisonnement manuel.

Pour le stockage des mots de passe, une fonction dédiée, salée et coûteuse comme Argon2id ou bcrypt limite les essais hors ligne. Un hachage rapide et non salé convient mal à cet usage.

## Mission 3 — Exécution de JavaScript dans le navigateur

La dernière image montre une alerte `xss` pendant l'affichage de la page d'administration de Juice Shop.

![Exécution JavaScript visible sur la page d'administration](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp4-05.png)

### Qui exécute le code ?

Contrairement à l'injection SQL, le code d'une XSS s'exécute dans le navigateur, avec le contexte du site affiché. Une XSS stockée conserve la donnée malveillante dans l'application, puis la présente à un autre utilisateur. Une XSS DOM dépend de la manière dont le JavaScript de la page traite une entrée et l'insère dans le document.

**Portée de l'image :** l'alerte démontre une exécution JavaScript. Pour prouver, à elle seule, une chaîne de XSS stockée entre deux comptes, il faudrait également conserver la requête d'insertion et l'ouverture de la donnée dans une session distincte. La capture actuelle n'établit pas toutes ces étapes.

**Corrections :** encodage de sortie adapté au contexte, usage d'API qui insèrent du texte plutôt que du HTML, assainissement lorsque du HTML est nécessaire et CSP en défense complémentaire. `HttpOnly` protège la lecture d'un cookie par JavaScript, mais ne supprime pas la XSS ni toutes les actions possibles depuis une page compromise.

## Finale BeEF

Le chargement d'un hook BeEF et les actions effectuées dans le navigateur d'une seconde session ne figurent pas dans les captures disponibles. La finale reste une extension à documenter, pas un résultat observé ici.

HTTPS chiffre le transport. Il ne neutralise pas une injection déjà présente dans l'application ni un script que celle-ci fait exécuter au navigateur.

## Synthèse

| Cas | Interpréteur touché | Conséquence visible | Correction principale |
|---|---|---|---|
| Connexion par SQLi | Base de données | Identité administrateur retournée | Requête paramétrée |
| Recherche par UNION | Base de données | Données de comptes dans les produits | Requête paramétrée et droits minimaux |
| XSS | Navigateur | Alerte JavaScript sur la page | Encodage selon le contexte |

## Références

- [Énoncé et ressources du TP4](https://github.com/xavierdubruille/secu_tp/tree/main/TP4-web-owasp-1)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [OWASP — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP — Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

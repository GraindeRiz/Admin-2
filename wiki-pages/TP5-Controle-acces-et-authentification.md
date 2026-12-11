# TP5 — Contrôle d'accès, authentification et logique métier

L'authentification établit l'identité de l'utilisateur. L'autorisation décide ensuite quelles ressources et quelles opérations cette identité peut utiliser. Le serveur doit effectuer ce contrôle à chaque requête, même lorsque l'utilisateur est connecté.

**Origine des illustrations :** [wiki de Boureym0](https://github.com/Boureym0/S-curit-des-r-seaux/wiki/TP5-%E2%80%90-les-autres-failles), version `b7328a8bd902d06b9f812eefb6331158d8a97289`. Les six images sont reprises avec leurs résultats d'origine.

## Mission 1 — Accès à un autre panier : IDOR

La capture Burp montre une requête `GET /rest/basket/4` munie d'un jeton. L'API répond `200 OK` et retourne un panier dont les champs visibles comprennent `id: 4` et `UserId: 11`, ainsi que les produits associés.

![Requête vers un panier identifié dans l'URL et réponse de l'API](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-01.png)

### Contrôle qui doit être effectué

Le numéro de panier, qu'il soit fourni dans l'URL ou dans `Session Storage`, est une valeur contrôlée par le navigateur. Le serveur doit relier le panier demandé à l'identité authentifiée et refuser l'accès s'il ne lui appartient pas.

**Limite de la capture :** pour démontrer complètement l'IDOR, il faut établir l'identité du jeton et son panier légitime, puis montrer l'accès à un panier différent. Un `200 OK` et un identifiant d'objet ne prouvent pas, seuls, une absence d'autorisation.

**Correction :** contrôler l'appartenance de l'objet côté serveur, au plus près de l'accès aux données. Remplacer des identifiants successifs par des identifiants difficiles à deviner ne remplace pas ce contrôle.

## Mission 2 — Compte administrateur mal protégé

Le scénario du cours repose sur un mot de passe faible et des tentatives de connexion insuffisamment limitées. Il s'agit d'une faiblesse d'authentification : elle ne nécessite pas d'injection SQL.

Une preuve complète doit montrer la tentative qui réussit et l'identité retournée. Les captures reprises ici n'illustrent pas cette mission ; aucun mot de passe retrouvé ou résultat de dictionnaire n'est inventé.

**Corrections :** éliminer les comptes par défaut, imposer des mots de passe résistants, limiter et ralentir les tentatives, surveiller les échecs et ajouter une MFA.

## Mission 2b — Création d'un compte administrateur

L'ajout d'un champ `role` à une requête d'inscription devient une élévation de privilège si le serveur le recopie sans filtrage dans le compte créé. C'est un problème de *mass assignment*.

Le rôle initial doit être décidé par le serveur. Seuls les champs explicitement prévus à l'inscription doivent être acceptés ; toute attribution de privilèges doit passer par une opération séparée et autorisée.

**État des preuves :** aucune capture de la requête d'inscription modifiée ni du rôle effectivement enregistré ne figure dans les images disponibles. Le mécanisme est expliqué, mais la réussite de cette mission n'est pas attestée par ces images.

## Mission 3 — Quantité négative et total incohérent

Le panier illustré contient une quantité `-2` pour un article et affiche un total de `-1999.09`. L'interface montre donc un état métier invalide.

![Quantité négative et total négatif affichés dans le panier](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-02.png)

### Pourquoi la validation de type ne suffit pas

Une quantité négative reste un nombre valide au sens du format JSON. Le serveur doit aussi imposer les règles du domaine : quantité strictement positive, prix provenant du catalogue côté serveur et total cohérent avant validation de la commande.

La capture prouve l'affichage d'un panier à total négatif. Elle ne montre pas l'enregistrement final d'une commande : cette dernière étape doit être vérifiée séparément avant d'affirmer que la commande a été passée.

**Correction :** appliquer la règle métier lors de la modification du panier et à nouveau au moment de la commande. Les limites du formulaire ne protègent pas l'API.

## Compétition — Pollution de paramètres HTTP

Le corps de la requête d'ajout de produit contient deux clés `BasketId`, d'abord `6`, puis `7`. La réponse annonce une création avec `BasketId: "7"`, `ProductId: 21` et `quantity: 35`.

![Deux BasketId dans la même requête et panier retenu dans la réponse](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-04.png)

L'autre vue montre le panier avec l'article ajouté et un total de `245.54`.

![Panier contenant le produit ajouté](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-03.png)

Deux traitements peuvent interpréter différemment une clé dupliquée : un contrôle peut utiliser la première occurrence et une autre partie du code la dernière. La réponse illustre le choix du panier 7. Pour établir toute la chaîne de contournement, il faut aussi documenter le refus de la requête simple et l'appartenance des deux paniers.

**Corrections :** rejeter les clés ambiguës, analyser la requête une seule fois et vérifier les droits sur l'objet réellement modifié, dans la même opération.

## Compétition — Tentative de CSRF

Le formulaire externe illustré vise `http://127.0.0.1:3001/profile` par une méthode POST, avec un champ caché `username` valant `test`.

![Formulaire externe visant la modification du profil](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-05.png)

La vue suivante affiche `127.0.0.1 refused to connect` dans la zone de résultat.

![Résultat visible de la tentative de soumission](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp5-06.png)

Ces images montrent la préparation et un échec d'affichage. Elles ne démontrent ni une modification du profil, ni la cause exacte de l'échec. Un blocage d'intégration dans un cadre n'implique pas nécessairement que le POST n'a pas été envoyé : il faut vérifier le trafic et le profil dans une navigation directe.

Une CSRF exploite l'envoi automatique des éléments d'authentification par le navigateur. La défense principale est un jeton anti-CSRF imprévisible et lié à la session pour les actions sensibles. La vérification de l'origine et les attributs de cookie adaptés apportent une défense complémentaire.

## Option — JWT et contrôle de signature

Le contenu d'un JWT signé usuel est encodé en base64url : il est lisible et ne constitue pas un coffre pour des secrets. Modifier son rôle ou son identité doit invalider sa signature.

Le serveur doit vérifier la signature avec une clé de confiance, imposer les algorithmes autorisés et contrôler les claims attendus. Il ne doit pas accepter un jeton non signé à la place d'un jeton signé. Aucune réussite de falsification JWT n'est attestée par les captures de cette page.

## Synthèse des corrections

| Faiblesse | Vérification nécessaire côté serveur |
|---|---|
| IDOR | L'objet demandé appartient à l'identité authentifiée |
| Mot de passe faible | Résistance du secret, limitation des essais et MFA |
| Mass assignment | Liste explicite des champs acceptés, rôle décidé par le serveur |
| Quantité négative | Respect des règles métier à chaque étape sensible |
| Paramètres dupliqués | Rejet de l'ambiguïté et autorisation sur l'objet réellement modifié |
| CSRF | Jeton lié à la session et contrôle de l'origine |
| JWT modifié | Signature, algorithme et claims vérifiés |

## Références

- [Énoncé et ressources du TP5](https://github.com/xavierdubruille/secu_tp/tree/main/TP5-web-owasp-2-controle-acces)
- [OWASP — Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP — Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

# TP3 — Attaques réseau : ARP, DNS et TCP

Ce TP étudie trois mécanismes dans les réseaux Docker du laboratoire : détourner une association ARP, fausser une réponse DNS et épuiser les connexions TCP d'un service.

**Origine des illustrations :** [wiki de Boureym0](https://github.com/Boureym0/S-curit-des-r-seaux/wiki/TP3-%E2%80%90-Attaques-r%C3%A9seaux), version du wiki `b7328a8bd902d06b9f812eefb6331158d8a97289`. Les images sont reprises sans modification de leurs résultats. L'analyse ci-dessous distingue les observations visibles des vérifications supplémentaires à effectuer.

## Exercice 1 — Empoisonnement ARP et interception Telnet

### Résultats visibles

Avant l'empoisonnement, la table ARP du conteneur A associe `10.9.0.6` à `6a:a6:c3:3c:e3:15`. Après le lancement du script, cette adresse est associée à `3a:0b:4c:ae:93:54`, également utilisée pour `10.9.0.105`, la machine intermédiaire du labo.

Le script d'interception relaie ensuite la conversation Telnet. Le flux reconstitué montre l'identifiant `seed` et les frappes du mot de passe `dees`. Il s'agit de comptes de démonstration du labo.

![Cache ARP avant et après empoisonnement, puis flux Telnet](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp3-01.png)

### Explication

ARP permet de trouver une adresse MAC à partir d'une adresse IPv4 sur le réseau local. En acceptant une association forgée, la victime envoie les trames destinées à son correspondant à la machine intermédiaire. Si celle-ci assure le transfert, la communication continue et peut être observée : c'est une interception de type *adversary-in-the-middle*.

Telnet ne chiffre pas la session. Le mot de passe reste donc lisible dans le trafic, même si le terminal ne l'affiche pas pendant la saisie. Avec SSH et une vérification correcte de la clé du serveur, une interception réseau ne suffit plus à lire ce mot de passe.

**Limite de la preuve :** cette image montre une table ARP et une restitution textuelle du trafic. Elle ne contient pas la vue Wireshark demandée dans l'énoncé, ni les résultats séparés des variantes ARP request, reply et gratuitous ARP. Ces variantes ne peuvent pas être déclarées toutes réussies sur cette seule base.

**Défenses :** utiliser SSH, limiter le partage d'un même segment réseau et déployer, lorsque l'infrastructure le permet, une inspection ARP liée aux associations fiables IP/MAC. L'interception menace la confidentialité ; la modification des échanges menace également leur intégrité.

## Exercice 2 — Falsification DNS

### Résultats visibles

La requête est envoyée au résolveur du laboratoire `10.9.0.53` :

```bash
dig @10.9.0.53 www.example.net
```

La réponse associe `www.example.net` à `10.0.2.5`. Elle contient aussi deux enregistrements NS pour `example.net` et des adresses additionnelles `1.2.3.4` et `5.6.7.8`. Le TTL affiché vaut `259200` secondes, soit trois jours.

![Réponse DNS contenant les associations forgées](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp3-02.png)

### Explication

Une réponse DNS forgée peut orienter un nom vers une autre adresse. Si un résolveur accepte et conserve l'entrée, les clients suivants peuvent recevoir cette association jusqu'à son expiration ou à la purge du cache.

Un enregistrement A vise un nom précis. Un faux enregistrement NS peut affecter la résolution d'autres noms de la zone, si le résolveur accepte la délégation correspondante. La présence d'un champ dans la réponse ne garantit toutefois pas sa mise en cache.

**Limite de la preuve :** `dig` montre la réponse reçue, mais pas un export du cache serveur après l'arrêt de l'attaquant. Pour démontrer un empoisonnement persistant, il faut joindre cet export et refaire la résolution sans le script de falsification.

**Défenses :** validation DNSSEC pour les zones signées, résolveurs correctement configurés et à jour, limitation des accès au résolveur. HTTPS avec validation du certificat ajoute une vérification indépendante de l'identité du site.

## Exercice 3 — SYN flood

### Résultats visibles

La connexion Telnet fonctionne avant l'attaque. La première mesure ne montre aucune connexion `SYN_RECV`. Pendant l'émission des SYN, de nombreuses connexions restent dans cet état ; la capture indique 129 connexions et une tentative légitime expire. Après l'arrêt de l'émission, une nouvelle connexion réussit.

![Connexions TCP avant, pendant et après le SYN flood](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp3-03.png)

### Explication

TCP établit normalement une connexion par SYN, SYN-ACK, puis ACK. Un SYN flood multiplie les débuts de connexion sans terminer cet échange. Les états partiellement ouverts occupent la file d'attente et peuvent empêcher un client légitime d'entrer.

Le passage de `SYN_RECV` en nombre élevé, associé à l'échec puis au retour de la connexion légitime, est cohérent avec un épuisement de cette file. Cette attaque vise principalement la disponibilité.

**Défenses :** SYN cookies, réglage des files et des délais, filtrage et limitation adaptés. Le test comparatif avec SYN cookies activés n'apparaît pas dans les images disponibles ; son efficacité n'est donc pas présentée comme une mesure effectuée ici.

## Synthèse

| Attaque | Confiance exploitée | Effet principal | Parade adaptée |
|---|---|---|---|
| ARP et MITM | Association IP/MAC acceptée sur le segment | Interception ou modification | SSH, inspection ARP, segmentation |
| DNS | Réponse et enregistrements acceptés par le résolveur | Redirection | Validation DNSSEC et protection du résolveur |
| SYN flood | Ressources réservées avant la fin de la connexion | Indisponibilité | SYN cookies et maîtrise des tentatives |

Les correspondances proposées dans le cours sont T1557.002 et T1040 pour ARP et la capture réseau, T1557 pour l'interception DNS, et T1499.001 pour l'épuisement du service. Le classement dépend aussi du contexte et de l'objectif de l'attaque.

## Références

- [Énoncé et ressources du TP3](https://github.com/xavierdubruille/secu_tp/tree/main/TP3-attaques-reseau)
- [SEED — ARP Cache Poisoning](https://seedsecuritylabs.org/Labs_20.04/Networking/ARP_Attack/)
- [SEED — Local DNS Attack](https://seedsecuritylabs.org/Labs_20.04/Networking/DNS/DNS_Local/)
- [SEED — TCP/IP Attack](https://seedsecuritylabs.org/Labs_20.04/Networking/TCP_Attacks/)

# TP7 — Défendre : analyse réseau et choix des parades

Ce TP comprend une analyse hors ligne de la capture du cours, puis une proposition de mesures défensives pour le scénario Colonial Pipeline.

L'analyse chiffrée est recalculée hors ligne sur la capture du cours avant la publication de cette page. Les [résultats JSON](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/preuves/tp7/synthese.json), les [paquets CSV](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/preuves/tp7/paquets.csv) et le [script de reproduction](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/preuves/tp7/analyser_capture.py) sont joints. **L'illustration Wireshark** provient du [wiki de Boureym0](https://github.com/Boureym0/S-curit-des-r-seaux/wiki/TP7-%E2%80%90-D%C3%A9fendre), version `b7328a8bd902d06b9f812eefb6331158d8a97289` ; elle n'a pas été modifiée pour changer ses résultats ou son attribution.

## Vérification du fichier

L'empreinte attendue de `capture.pcapng` dans l'énoncé est :

```text
3ef7a9011bcc2901080d3800d52fd5bb5cbcc1aeb8b5943bed3810868400aa58
```

On la contrôle avec `sha256sum capture.pcapng` sous Linux ou `Get-FileHash` sous PowerShell, puis on compare les 64 caractères.

Une égalité établit que le fichier correspond à celui utilisé pour le calcul de référence. Elle n'établit son origine que si cette référence provient elle-même d'une source authentifiée. Dans le cours, l'empreinte a été calculée par l'enseignant sur la capture d'entraînement ; ce n'est pas une signature de l'auteur initial.

## Mission 1 — Que s'est-il passé ?

### Machines et première communication

`172.16.0.8` envoie les premières sondes à `64.13.134.52`. La première trame est un SYN de `172.16.0.8:36050` vers `64.13.134.52:443`.

| Sens | Paquets |
|---|---:|
| `172.16.0.8` vers `64.13.134.52` | 1 994 |
| `64.13.134.52` vers `172.16.0.8` | 17 |
| Total | 2 011 |

![Sondes SYN et retransmissions de réponses dans la capture](https://raw.githubusercontent.com/wiki/GraindeRiz/Admin-2/images/tp7-01.png)

### Activité et durée

La source effectue un **scan de ports TCP** : elle envoie des SYN vers de nombreux ports du même hôte sans terminer les connexions dans la capture. Les sondes ne transportent aucune donnée applicative.

| Mesure | Résultat |
|---|---:|
| Ports de destination distincts sondés | 1 000 |
| SYN envoyés | 1 994 |
| Du premier au dernier SYN | 5,141571 s |
| Durée de la capture entière | 23,085343 s |

La dernière sonde est la trame 2005. La capture continue avec des retransmissions de SYN-ACK. Compter 1 994 sondes ne signifie donc pas que 1 994 ports différents ont été testés : 994 ports reçoivent deux sondes et 6 n'en reçoivent qu'une.

Ces observations identifient un scan, mais ne permettent pas d'attribuer avec certitude le logiciel employé ni sa commande exacte. Un scan et un SYN flood peuvent tous deux contenir beaucoup de SYN ; leur organisation, les destinations et l'effet observé doivent être pris en compte.

### Réponses reçues

| Port source de la cible | Réponse | Trame de preuve | Interprétation |
|---|---|---:|---|
| `22/TCP` | SYN-ACK | 46 | Port ouvert au moment de la capture |
| `53/TCP` | SYN-ACK | 11 | Port ouvert au moment de la capture |
| `80/TCP` | SYN-ACK | 17 | Port ouvert au moment de la capture |
| `25/TCP` | RST-ACK | 47 | Port fermé ou rejet TCP |
| `70/TCP` | RST-ACK | 1233 | Port fermé ou rejet TCP |
| `113/TCP` | RST-ACK | 14 | Port fermé ou rejet TCP |
| `31337/TCP` | RST-ACK | 118 | Port fermé ou rejet TCP |

Au total : 12 SYN-ACK issus de trois ports et 5 RST-ACK issus de quatre ports. Aucune réponse n'est visible pour les 993 autres ports sondés. Le silence est compatible avec un filtrage, mais ne permet pas de le distinguer, à lui seul, d'une perte de paquets ou d'une capture incomplète.

Un numéro de port et une réponse TCP ne permettent pas d'identifier une version de service ni une authentification applicative.

### Classement ATT&CK

Le classement retenu dans le scénario est **Reconnaissance**, technique [Active Scanning, T1595](https://attack.mitre.org/techniques/T1595/). Le contexte ne démontre pas une présence préalable de l'attaquant dans l'environnement de la cible.

[Network Service Discovery, T1046](https://attack.mitre.org/techniques/T1046/), dans **Discovery**, convient lorsqu'un adversaire déjà présent recherche les services accessibles dans l'environnement compromis. Le choix dépend du contexte d'accès ; les seules adresses ne reconstituent pas toute l'architecture.

### Parade de détection

[Connection Attempt Analysis, D3-CAA](https://d3fend.mitre.org/technique/d3f:ConnectionAttemptAnalysis/), dans **Detect**, est une parade adaptée : une source qui contacte 1 000 ports du même hôte en environ cinq secondes constitue un motif de connexion inhabituel à examiner.

L'alerte doit tenir compte des scanners d'administration autorisés pour limiter les faux positifs. Une correspondance automatique absente dans D3FEND ne signifie pas que l'activité est indétectable : le raisonnement défensif reste nécessaire.

## Mission 2 — Colonial Pipeline

Le scénario du cours décrit une entrée par un compte VPN inutilisé, avec un mot de passe compromis et sans MFA, suivie du chiffrement de systèmes de gestion. Les mesures suivantes sont des propositions défensives ; elles ne sont pas présentées comme des configurations déployées ou testées dans l'entreprise.

### Quatre parades dans quatre tactiques

| Parade D3FEND | Tactique | Étape visée et effet attendu |
|---|---|---|
| [Multi-factor Authentication](https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/) | Harden | À l'entrée VPN, rendre le seul mot de passe volé insuffisant grâce à un second facteur indépendant |
| [User Geolocation Logon Pattern Analysis](https://d3fend.mitre.org/technique/d3f:UserGeolocationLogonPatternAnalysis/) | Detect | Détecter une origine de connexion inhabituelle et déclencher une vérification ; une alerte seule ne bloque pas la connexion |
| [Inbound Traffic Filtering](https://d3fend.mitre.org/technique/d3f:InboundTrafficFiltering/) | Isolate | Limiter les accès des postes VPN aux services strictement nécessaires dans chaque zone |
| [Process Termination](https://d3fend.mitre.org/technique/d3f:ProcessTermination/) | Evict | Après détection, arrêter un processus de chiffrement ; cela ne restaure pas les fichiers déjà chiffrés |

**Parade qui aurait bloqué l'entrée décrite : la MFA sur le VPN.** Dans ce scénario, l'attaquant possède le mot de passe mais pas le second facteur indépendant. Cela ne signifie pas que toutes les méthodes de MFA résistent à toutes les attaques.

### Comparaison avec le graphe MITRE

Dans le graphe Colonial Pipeline consulté pour l'analyse précédente, **Multi-factor Authentication** apparaît explicitement. Les trois autres propositions n'y figurent pas sous ces libellés précis.

Une parade importante supplémentaire est **Executable Allowlisting**, qui vise à empêcher le lancement d'un exécutable non autorisé. Le graphe comporte aussi **Account Locking**, pertinent pour un compte VPN inutilisé ou compromis, et **Network Node Inventory**, utile pour connaître les systèmes à défendre.

L'analyse des connexions reste pertinente même si son nom ne figure pas dans ce graphe : elle peut donner un signal d'usage anormal. Son efficacité dépend de la visibilité des journaux, de la référence de comportement et de la réaction à l'alerte.

Sources : [page OT D3FEND](https://d3fend.mitre.org/domain/ot/), [graphe Colonial Pipeline](https://d3fend.mitre.org/cad/?load=../resources/cad/domain/ot/colonial-pipeline.json&render_meta=true) et [données du graphe](https://d3fend.mitre.org/resources/cad/domain/ot/colonial-pipeline.json).

D3FEND rapproche attaques et parades au moyen d'artefacts, par exemple un compte, un exécutable ou du trafic. Ces relations aident au raisonnement ; elles ne constituent ni une garantie de couverture, ni un classement automatique des priorités.

## Filtres de vérification Wireshark

Sondes :

```text
ip.src == 172.16.0.8 && ip.dst == 64.13.134.52 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Réponses d'ouverture :

```text
ip.src == 64.13.134.52 && tcp.flags.syn == 1 && tcp.flags.ack == 1
```

Refus :

```text
ip.src == 64.13.134.52 && tcp.flags.reset == 1
```

## Référence du TP

Pour reproduire les exports sur la capture du cours :

```bash
python3 -m pip install dpkt==1.9.8
python3 preuves/tp7/analyser_capture.py capture.pcapng --sortie preuves/tp7
```

- [Énoncé et capture d'entraînement](https://github.com/xavierdubruille/secu_tp/tree/main/TP7-blueteam-detection-forensic)

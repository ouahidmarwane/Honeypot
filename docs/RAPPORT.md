# Rapport de projet : honeypot de collecte d'outils et de techniques d'attaque

## 1. Objectifs

Concevoir et déployer un honeypot capable de :

1. **Attirer** des attaquants réels (bots et humains) sur Internet ;
2. **Collecter** leurs identifiants, commandes, outils (scripts, binaires malveillants) et exploits ;
3. **Classer** automatiquement les comportements observés selon le référentiel **MITRE ATT&CK** ;
4. **Restituer** les résultats (dashboard, indicateurs de compromission, couche ATT&CK Navigator) ;
5. Le tout **sans jamais mettre en danger** l'infrastructure ni des tiers.

## 2. Notions

**Honeypot** : système leurre, sans usage légitime. Toute interaction avec lui est donc suspecte par définition,
ce qui donne un signal sans faux positifs.

| Niveau d'interaction | Principe | Avantages / inconvénients |
|---|---|---|
| Faible | Simule une bannière / un formulaire | Sûr, mais collecte limitée (identifiants, scans) |
| **Moyen (notre choix)** | Émule un shell et des services sans rien exécuter | Collecte les commandes et les outils ; risque maîtrisé |
| Élevé | Vrai système d'exploitation instrumenté | Collecte maximale, mais risque de compromission réelle et de rebond |

Le niveau moyen offre le meilleur compromis pour un projet académique : l'attaquant croit contrôler un serveur
Ubuntu et dévoile ses outils, alors qu'aucune de ses commandes n'est réellement exécutée.

## 3. Architecture

```
                Internet (attaquants)
                         │
      ┌──────── 22 ─ 23 ─ 80 ─ 21 (+30000-30009) ────────┐
      │  Conteneur "honeypot" (non-root, FS read-only)   │
      │  ┌──────┐ ┌────────┐ ┌──────┐ ┌──────┐           │
      │  │ SSH  │ │ Telnet │ │ HTTP │ │ FTP  │           │
      │  └──┬───┘ └───┬────┘ └──┬───┘ └──┬───┘           │
      │     └────┬────┘         │        │               │
      │     Faux shell bash     │        │               │
      │     + faux FS           │        │               │
      │          │              │        │               │
      │   Classification MITRE ATT&CK (mitre.py)         │
      │          │                                       │
      │   Capture (quarantaine, téléchargeur anti-SSRF)  │
      │          │                                       │
      │   Stockage : SQLite + JSON Lines  ──► ./data     │
      └──────────────────────────────────────────────────┘
                         │ (volume partagé)
      ┌──────────────────┴───────────────────┐
      │ Conteneur "dashboard" (Flask)        │ ◄── 127.0.0.1:5000
      └──────────────────────────────────────┘     (tunnel SSH admin uniquement)
                                                    SSH réel d'administration : port 22222
```

**Technologies** : Python 3.12, `asyncio`, `asyncssh` (protocole SSH complet), `aiohttp` (HTTP serveur et
téléchargeur), Flask (dashboard), SQLite, Docker Compose.

## 4. Composants

### 4.1 Services leurres
- **SSH** (port 22) : bannière `OpenSSH_8.9p1 Ubuntu`, clés d'hôte persistantes. Enregistre chaque couple
  utilisateur/mot de passe, la version du client SSH (permet d'identifier l'outil : `libssh`, `Go`, `paramiko`…)
  et l'empreinte des clés publiques proposées. Accès accordé pour les mots de passe faibles connus ou après
  3 essais, afin d'observer la phase post-intrusion. Les modes *shell* et *exec* (`ssh host "cmd"`) sont gérés.
- **Telnet** (port 23) : négociation Telnet (IAC) correcte, cible principale des botnets IoT de type Mirai.
- **HTTP** (port 80) : fausses pages WordPress, phpMyAdmin et intranet ; **honeytoken** `/.env` contenant de
  faux secrets (clé AWS, mot de passe BDD) ; journalisation complète (chemin, corps, en-têtes) ; extraction des
  URLs de *droppers* contenues dans les charges utiles d'exploits.
- **FTP** (port 21, mode passif) : capture des identifiants et des fichiers déposés (`STOR`).

### 4.2 Faux shell
Parseur gérant `;`, `&&`, `||`, `|`, `>`, `>>`, `<`, `2>/dev/null`, variables `$VAR` et `~`.
Une soixantaine de commandes émulées (`uname`, `cat /proc/cpuinfo`, `ps`, `wget`, `curl`, `crontab`,
`busybox`…), avec un système de fichiers fictif propre à chaque session.

Points clés pour la collecte :
- `wget` / `curl` **téléchargent réellement** le fichier demandé, mais en quarantaine ; si le script est ensuite
  exécuté (`sh bins.sh`, `curl … | sh`), son contenu est **rejoué dans le faux shell**, ce qui révèle les étapes
  suivantes de l'infection (téléchargement des binaires pour chaque architecture, etc.) ;
- les charges **obfusquées** (`echo … | base64 -d | sh`) sont décodées et chaque commande cachée est journalisée
  avec le préfixe `[piped]` ;
- les fichiers écrits par l'attaquant (`echo -ne '\x7f\x45…' > .d` utilisé par Mirai, ajout de clé dans
  `authorized_keys`, crontab) sont sauvegardés en fin de session ;
- `/bin/busybox MIRAI` répond `MIRAI: applet not found`, réponse attendue par les bots Mirai pour continuer.

### 4.3 Classification MITRE ATT&CK
Chaque commande et requête HTTP est confrontée à une base de règles (expressions régulières) associant des
motifs à des techniques. Exemples :

| Observation | Technique | Tactique |
|---|---|---|
| Échecs d'authentification répétés | T1110.001 Password Guessing | Credential Access |
| Connexion réussie avec identifiants faibles | T1078 Valid Accounts | Initial Access |
| `uname -a`, `cat /proc/cpuinfo`, `nproc` | T1082 System Information Discovery | Discovery |
| `wget http://…/x86`, `curl`, `tftp` | T1105 Ingress Tool Transfer | Command and Control |
| `echo … \| base64 -d` | T1140 Deobfuscate/Decode | Defense Evasion |
| Ajout dans `~/.ssh/authorized_keys` | T1098.004 SSH Authorized Keys | Persistence |
| `crontab`, `/etc/cron` | T1053.003 Cron | Persistence |
| `history -c`, `unset HISTFILE` | T1070.003 Clear Command History | Defense Evasion |
| `xmrig`, `stratum+tcp://` | T1496 Resource Hijacking | Impact |
| `${jndi:ldap://…}`, `;wget` dans une URL | T1190 Exploit Public-Facing Application | Initial Access |
| Accès à `/.env`, `/.git/` | T1552.001 Credentials In Files | Credential Access |
| User-Agent `zgrab`, `nuclei`, `sqlmap` | T1595.002 Vulnerability Scanning | Reconnaissance |
| Demande de tunnel SSH `direct-tcpip` | T1090 Proxy | Command and Control |

Le dashboard exporte une **couche ATT&CK Navigator** (score = nombre d'occurrences), qui permet de
présenter visuellement la matrice des techniques réellement observées.

### 4.4 Stockage et restitution
- `events.jsonl` : flux brut, un événement JSON par ligne (ingestion ELK/Splunk possible) ;
- `honeypot.db` : tables `sessions`, `auth`, `commands`, `files`, `http_requests`, `techniques` ;
- `quarantine/<sha256>` : fichiers capturés, permissions `0400` ;
- Dashboard : vue d'ensemble (statistiques, top IP / identifiants / commandes, techniques par tactique, chronologie),
  rejeu des sessions, fichiers capturés avec lien VirusTotal (par hash), requêtes HTTP, page ATT&CK, export IOC CSV.

### 4.5 Détection par IA des comportements nouveaux

Les règles (4.3) ont une limite : elles ne reconnaissent que ce qui est déjà connu. Or l'objectif est de
détecter les **nouvelles** attaques. Dans un honeypot, tout le trafic est malveillant : l'IA ne sépare donc pas
« normal » et « attaque », mais **attaques habituelles** et **comportements nouveaux** (détection de nouveauté,
apprentissage non supervisé, sans étiquettes).

| Modèle | Données | Résultat |
|---|---|---|
| Isolation Forest | 14 caractéristiques par session : nombre et diversité des commandes, part non reconnue par les règles, rareté, téléchargements, techniques et tactiques, durée, rythme et irrégularité de frappe, longueur, enchaînements, entropie (obfuscation), tentatives d'accès | Score 0-100 et raisons lisibles (écart robuste à la médiane, comparé à la valeur habituelle) |
| TF-IDF + SVD + HDBSCAN | Commandes normalisées (IP, URL, nombres et base64 remplacés par des jetons) | Campagnes ; une campagne apparue dans les 3 derniers jours est signalée comme nouvelle |
| TF-IDF n-grammes de caractères + Isolation Forest, nouveauté des chemins | Requêtes HTTP | Exploits web inédits non couverts par les signatures |
| t-SNE | Représentation des sessions | Carte interactive des comportements dans le dashboard |

L'IA **propose** de nouvelles règles de détection à partir de ce que les règles ratent ; un analyste les valide.
Un moteur de recommandations transforme ensuite détections et résultats de l'IA en actions défensives priorisées
(critique, haute, moyenne), chacune justifiée par les chiffres observés, avec la configuration à appliquer et la
mitigation MITRE ATT&CK associée. Garde-fou : aucune adresse interne ou de métadonnées cloud n'est jamais proposée
au blocage, même si un attaquant l'a citée.

**Évaluation.** Des attaques absentes des règles sont injectées dans la base de démonstration avec une vérité
terrain (nouveau botnet « kworkerd », opérateur humain cherchant des secrets cloud, exploits Hadoop YARN, F5,
Liferay, vCenter). Résultat : 9/9 sessions et 9/9 requêtes détectées, 5,6 % d'alertes sur les autres sessions.
Limite : données synthétiques, les performances réelles seront à remesurer sur le trafic collecté.

## 5. Sécurité, éthique et cadre légal

| Risque | Contre-mesure |
|---|---|
| L'attaquant prend le contrôle du serveur | Aucune exécution réelle ; conteneur non-root, FS en lecture seule, `cap_drop: ALL`, `no-new-privileges`, limites CPU/RAM/PIDs |
| Le honeypot sert de rebond pour attaquer des tiers | Tunnels SSH refusés, pas de SCP, FTP actif (`PORT`) refusé |
| SSRF via le téléchargeur (ex. `wget http://169.254.169.254/` = métadonnées cloud) | Résolution DNS puis refus de toute IP non publique, redirections vérifiées une à une, taille/durée bornées |
| Exécution accidentelle d'un malware capturé | Stockage sous le hash, permissions `0400`, analyse statique uniquement |
| XSS contre l'analyste via les données collectées | Échappement HTML automatique (Jinja2) |
| Exposition du dashboard | Lié à `127.0.0.1`, Basic Auth, accès par tunnel SSH |
| Saturation (DoS) | Timeouts d'inactivité, taille max des corps/fichiers, téléchargements concurrents limités |

**Cadre légal** : le honeypot est passif (il ne fait que répondre) et n'attaque jamais en retour. Les adresses IP
collectées sont des données personnelles au sens du RGPD : elles sont conservées pour une durée limitée, à des fins
de recherche en sécurité, et ne sont pas publiées nominativement. Les CGU de l'hébergeur doivent autoriser l'activité.

## 6. Protocole d'expérimentation

1. Tests unitaires (`pytest`) : parseur shell, redirections, décodage base64, règles ATT&CK, détection de type de fichier.
2. Test de bout en bout en local (`scripts/smoke_test.py`) : attaque simulée sur les 4 services.
3. Déploiement sur VPS ; collecte pendant **N jours** (recommandé : au moins 2 semaines).
4. Analyse : export de la couche ATT&CK, export IOC, analyse statique des échantillons (`file`, `strings`, recherche
   du hash sur VirusTotal, règles YARA).

## 7. Résultats (à compléter après la période de collecte)

| Indicateur | Valeur |
|---|---|
| Durée de collecte | … jours |
| Sessions / IP uniques | … / … |
| Tentatives d'authentification | … |
| Top 5 identifiants | … |
| Commandes exécutées | … |
| Échantillons uniques capturés (types : ELF ARM/MIPS/x86, scripts…) | … |
| Familles identifiées (Mirai, Gafgyt, XMRig, Kinsing…) | … |
| Techniques ATT&CK distinctes observées | … |

Insérer : capture du dashboard, capture de la matrice ATT&CK Navigator, rejeu d'une session représentative
commentée étape par étape (reconnaissance → téléchargement → persistance → effacement des traces).

## 8. Limites et améliorations

- Un attaquant humain expérimenté peut détecter l'émulation (commandes non émulées, absence de compilateur,
  latences). Évolution possible : basculer les sessions intéressantes vers un vrai conteneur jetable (high-interaction).
- Règles ATT&CK par expressions régulières : couverture limitée aux motifs connus.
- Le téléchargeur ne gère que HTTP(S) (pas TFTP).
- Pistes : géolocalisation (GeoLite2), enrichissement AbuseIPDB, analyse YARA automatique des échantillons,
  intégration ELK, plusieurs capteurs dans différentes régions, alertes temps réel.

## 9. Conclusion

Le honeypot répond à l'objectif : il capte automatiquement les **outils** (scripts et binaires de botnets, clés SSH,
mineurs) et les **techniques** (commandes classées selon MITRE ATT&CK) des attaquants. Il fournit des indicateurs
directement exploitables pour la défense (IP, hashes, URLs de distribution, identifiants les plus visés), tout en
restant isolé et sans risque pour l'infrastructure ou des tiers.

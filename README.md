# Honeypot multi-services : collecte des outils et techniques des attaquants

Honeypot à **interaction moyenne** écrit en Python (asyncio). Il expose de faux services
**SSH, Telnet, HTTP et FTP**, laisse entrer les attaquants dans un **faux shell Linux**, et enregistre :

| Ce qui est collecté | Comment |
|---|---|
| Identifiants testés (brute-force) | SSH, Telnet, FTP, formulaires web (WordPress, phpMyAdmin…) |
| Empreintes de clés SSH des attaquants | Auth par clé publique (journalisée puis refusée) |
| Commandes exécutées | Faux shell bash : pipes, `&&`, redirections, `sh -c`, `base64 -d \| sh` décodé et rejoué |
| **Outils / malwares** | URLs `wget`/`curl` téléchargées en quarantaine, uploads FTP, fichiers écrits (`echo -e '\x7f…' > x`, `authorized_keys`, crontab) |
| Exploits web | Log4Shell, injections de commandes, SQLi, traversal, sondes CVE, Shellshock (en-têtes) |
| Techniques MITRE ATT&CK | Classification automatique de chaque action (≈30 techniques) |

Tout est stocké en **JSON Lines** (`data/events.jsonl`, compatible ELK/Splunk) et en **SQLite**
(`data/honeypot.db`), et visualisé dans un **dashboard** avec export ATT&CK Navigator et IOC.

```
honeypot/
  main.py          point d'entrée
  config.py        configuration (variables d'environnement HP_*)
  fakeshell.py     faux bash (parseur, ~60 commandes émulées)
  fakefs.py        faux système de fichiers par session
  capture.py       quarantaine + téléchargeur anti-SSRF
  mitre.py         règles de classification ATT&CK
  storage.py       SQLite + JSONL
  services/        ssh.py, telnet.py, http.py, ftp.py
dashboard/         Flask + templates (carte mondiale, veille cyber, capteur de démo)
tests/             tests unitaires (pytest)
scripts/smoke_test.py  attaque simulée de bout en bout
docs/RAPPORT.md    rapport du projet
```

## 1. Test en local (Windows / Linux)

```bash
pip install -r requirements.txt pytest
```
```bash
python -m pytest -q tests
```
Lancer le honeypot (ports non privilégiés 2222/2323/8080/2121), puis l'attaque simulée dans un 2e terminal :
```bash
python -m honeypot.main
```
```bash
python scripts/smoke_test.py
```
Dashboard (PowerShell : `$env:HP_DASH_PASSWORD='...'`) puis ouvrir http://127.0.0.1:5000 :
```bash
HP_DASH_PASSWORD=change-moi python -m dashboard.app
```

## 2. Déploiement sur un VPS (Ubuntu 22.04/24.04 + Docker)

> ⚠️ Utilisez un VPS **dédié**, sans aucune autre donnée. Vérifiez que les CGU de l'hébergeur autorisent les honeypots.

**Étape 1 — Déplacer le vrai SSH d'administration sur le port 22222** (le port 22 sera pour le honeypot).
Gardez votre session SSH actuelle ouverte pendant toute l'opération.
```bash
sudo sed -i 's/^#\?Port .*/Port 22222/' /etc/ssh/sshd_config && grep -q '^Port 22222' /etc/ssh/sshd_config || echo 'Port 22222' | sudo tee -a /etc/ssh/sshd_config
```
```bash
sudo ufw allow 22222/tcp
```
Redémarrer SSH — **Ubuntu 22.04** :
```bash
sudo systemctl restart ssh
```
**Ubuntu 24.04** (sshd activé par socket systemd, le port est relu depuis `sshd_config` au `daemon-reload`) :
```bash
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket
```
Vérifier que sshd écoute sur 22222 **et plus sur 22**, puis tester depuis **un autre terminal** avant de fermer la session :
```bash
sudo ss -tlnp | grep -E ':22 |:22222 '
```
```bash
ssh -p 22222 user@IP_DU_VPS
```

**Étape 2 — Installer Docker et lancer le honeypot**
```bash
curl -fsSL https://get.docker.com | sudo sh
```
```bash
git clone <votre-depot> honeypot && cd honeypot && cp .env.example .env && nano .env
```
Dans `.env` : renseigner `HP_PUBLIC_IP` (IP du VPS) et un `HP_DASH_PASSWORD` long (16 caractères minimum). Puis :
```bash
sudo bash scripts/deploy.sh
```
Le script vérifie `.env` et que le port 22 est libéré, télécharge la base GeoIP, crée les dossiers de données
avec les bons droits (uid 10001 : le dashboard écrit dans `data-demo/` et `data-vms/`), construit et démarre les
conteneurs, teste les leurres et le dashboard, puis installe la mise à jour mensuelle GeoIP et la rotation de
`events.jsonl`. Il se relance à l'identique pour chaque mise à jour. Pour la démo, copier `data-demo/` depuis le PC.
```bash
sudo docker compose logs -f honeypot
```

**Étape 3 — Ouvrir les ports dans le pare-feu de l'hébergeur** (security group / firewall cloud) :
TCP 21, 22, 23, 80, 30000-30009 (+ 22222 pour vous). Ne **jamais** ouvrir 5000.

**Étape 4 — Accéder au dashboard via un tunnel SSH** (depuis votre PC) puis ouvrir http://127.0.0.1:5000 :
```bash
ssh -p 22222 -L 5000:127.0.0.1:5000 user@IP_DU_VPS
```

## 3. Exploiter les résultats

### Le dashboard (console SOC)

| Page | Ce qu'on y comprend |
|---|---|
| Situation | Indicateurs vs période précédente, activité dans le temps, flux en direct, matrice ATT&CK lumineuse, chaîne d'attaque (contact → intrusion → outil → persistance), attaquants les plus dangereux |
| Attaquants | Chaque IP avec son profil déduit (botnet Mirai, mineur, opérateur humain…), son score de menace et sa fiche détaillée |
| Identifiants | Utilisateurs, mots de passe, longueurs, composition, clés SSH et clients utilisés par les bots |
| Sessions | Rejeu animé de chaque intrusion comme dans un terminal, avec les techniques détectées |
| Malwares | Familles, hexdump, chaînes lisibles et indicateurs réseau extraits par analyse statique |
| Attaques web | Types d'exploits, chemins visés, outils de scan |
| MITRE ATT&CK | Matrice complète, preuves exactes par technique (clic sur une case) |
| Carte mondiale | Origine géographique des attaques sur la période, pays les plus actifs, et attaques en temps réel qui filent vers le honeypot |

**Carte mondiale** : la géolocalisation se fait hors ligne avec la base gratuite DB-IP Lite (aucune IP envoyée à un tiers).
À installer une fois (et à relancer chaque mois pour mettre la base à jour), puis redémarrer le dashboard :
```bash
pip install maxminddb && python scripts/fetch_geo.py
```
Position du honeypot sur la carte : `HP_MAP_TARGET=lat,lon,libellé` (sinon déduite de `HP_PUBLIC_IP`).
Sous la carte, la **veille cyber en direct** affiche, comme un fil de discussion, les attaques rendues publiques dans
le monde (CERT-FR, BleepingComputer, The Hacker News, The Record, SecurityWeek, Zataz) avec leur nature, la cible
probable, le produit vulnérable et les CVE, déduits automatiquement du titre. Le serveur du dashboard lit ces flux RSS
toutes les 10 min (`HP_NEWS_REFRESH`) ; liste remplaçable par `HP_NEWS_FEEDS=Nom=https://…,…`, désactivable par
`HP_NEWS_ENABLED=false`.
En démo, chaque IP fictive reçoit une ville plausible ; démarrez le capteur de démo (bouton sous « Capteur ») pour voir
des attaques arriver en direct.

Chaque panneau a une explication (touche `E` pour masquer). Tout se pilote au clavier : `?` affiche les raccourcis,
`G` puis une lettre change de page, `1`–`4` la période, `J`/`K` parcourent les tableaux, `/` recherche.

**Données de démonstration** (pour présenter le projet avant d'avoir des attaques réelles), dans une base séparée :
```bash
python scripts/seed_demo.py
```
```bash
HP_DATA_DIR=./data-demo HP_DASH_PASSWORD=change-moi python -m dashboard.app
```
Les IP de démo sont dans les plages réservées à la documentation (RFC 5737) et les « malwares » sont des fichiers inertes.

### Détection IA et recommandations

Les règles ATT&CK ne reconnaissent que les attaques déjà connues. L'analyseur (`analyzer/`, conteneur
`analyzer`) apprend chaque heure ce qu'est une attaque « habituelle » sur le honeypot et signale ce qui s'en écarte :

| Modèle | Ce qu'il détecte |
|---|---|
| Isolation Forest sur 14 caractéristiques par session (rythme, commandes inconnues, téléchargements, obfuscation…) | Sessions au comportement inhabituel, avec les raisons comparées à la valeur habituelle |
| TF-IDF des commandes normalisées + HDBSCAN | Campagnes (sessions qui suivent le même script) ; une campagne apparue récemment = nouvelle menace |
| n-grammes de caractères + Isolation Forest, et nouveauté des chemins | Requêtes web inédites qu'aucune signature ne reconnaît |
| Commandes inédites | Commandes jamais vues, non reconnues par les règles |

Il en déduit des **règles de détection proposées** (validées par un analyste, jamais appliquées seules) et des
**recommandations priorisées** : chaque action est justifiée par les chiffres observés, accompagnée de la
configuration prête à appliquer (sshd, fail2ban, nftables, auditd, YARA, nginx/WAF) et de la mitigation MITRE.

```bash
python -m analyzer --once
```
Évaluation sur la démo (attaques inédites injectées volontairement, avec vérité terrain) :
```bash
python scripts/eval_ai.py
```
Résultat sur la démo : 9/9 sessions inédites et 9/9 requêtes web inédites détectées, 5,6 % d'alertes sur le
reste des sessions. Ces chiffres viennent de données synthétiques : sur du trafic réel, ils seront moins bons
et doivent être remesurés après quelques semaines de collecte.

### Sources isolées : Honeypot, VMs, Démo

Le sélecteur en haut à gauche du dashboard choisit la source affichée. Chaque source a son propre dossier
(base, résultats IA, quarantaine) : **aucune donnée n'est jamais mélangée**, et la démo est marquée « Données fictives ».

| Source | Dossier | Alimentée par |
|---|---|---|
| Honeypot | `data/` | les services leurres (SSH, Telnet, HTTP, FTP) |
| VMs | `data-vms/` | le collecteur, depuis les VMs leurres |
| Démo | `data-demo/` | `scripts/seed_demo.py` |

En local : `HP_DASH_SOURCES=honeypot=./data,vms=./data-vms,demo=./data-demo`. L'analyseur traite chaque source
séparément avec `HP_AI_DATA_DIRS=./data,./data-vms,./data-demo`.

### VMs leurres (attaques réellement exécutées)

Une vraie VM Linux est laissée vulnérable. Un agent (`agent/hp_agent.py`, Python standard, rien à installer) lit
**auditd** dans la VM : chaque programme lancé avec ses arguments, chaque connexion sortante, chaque écriture dans
un fichier de persistance. Il les envoie au **collecteur** (`collector/`, un jeton par VM, stocké haché), qui les
traduit pour la plateforme : règles ATT&CK, IA et recommandations s'appliquent sans changement, avec en plus
l'arbre des processus, les connexions réseau et la détection d'élévation de privilèges (T1068).

1. Déclarer la VM (le jeton s'affiche une seule fois) :
```bash
python -m collector add-sensor vm-linux-01 --os linux
```
2. Démarrer le collecteur (en Docker : service `collector`, à lier à l'IP du réseau des VMs avec `HP_COLLECTOR_BIND`) :
```bash
python -m collector serve
```
3. Dans la VM leurre (copier le dossier `agent/`), puis prendre un **snapshot propre** :
```bash
sudo bash install_linux.sh --collector https://10.10.0.1:8443 --sensor vm-linux-01 --token JETON --cafile ca.pem
```
Tester toute la chaîne sans VM (vrai agent → vrai collecteur, deux attaques simulées) :
```bash
python scripts/simulate_vm.py
```

> ⚠️ La VM est faite pour être compromise : réseau isolé, **sortie Internet bloquée ou filtrée**, jamais de données
> réelles dedans. Les règles auditd sont verrouillées (`-e 2`) pour que même root ne puisse pas couper la
> surveillance sans redémarrer. Les commandes internes du shell (`history -c`, `cd`) ne passent pas par execve :
> auditd ne les voit pas, contrairement à leurs effets (fichiers supprimés, programmes lancés).

#### VM leurre Windows (Sysmon)

L'agent Windows (`agent/windows/hp_agent.ps1`, PowerShell 5.1 inclus dans Windows) lit **Sysmon** (processus,
connexions sortantes, fichiers déposés, clés de registre de persistance) et le journal **Sécurité** (connexions
RDP / SMB réussies et échouées, 4624 / 4625). Il envoie les mêmes événements que l'agent Linux au même collecteur.
Un processus lancé en SYSTEM change de session Windows : le collecteur le rattache quand même à l'attaquant
par la filiation des processus (ProcessGuid), et le signale comme élévation de privilèges (T1068).

1. Dans le dashboard, source **VMs** → **Capteurs VM** → déclarer la VM avec le système « Windows (Sysmon) ».
2. Sur le PC hôte, lier le collecteur à l'IP de l'hôte sur le réseau virtuel (VMware NAT VMnet8 : `192.168.44.1`) :
```powershell
$env:HP_VM_DATA_DIR = './data-vms'; python -m collector serve --host 192.168.44.1
```
3. Dans la VM : copier `agent/windows/`, y placer `Sysmon64.exe` (Microsoft Sysinternals), puis en administrateur :
```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1 -Collector http://192.168.44.1:8443 -Sensor vm-win-01 -Token JETON
```
4. Passer la carte réseau en **Host-only** et prendre le snapshot propre.

Tester sans VM (vraies fonctions de l'agent PowerShell → vrai collecteur) : `python scripts/simulate_win_agent.py`.

### Autres sorties

- **Sessions** : rejeu des commandes de chaque attaquant, avec les techniques ATT&CK en étiquettes.
- **Fichiers capturés** : `data/quarantine/<sha256>` (lecture seule). Lien VirusTotal par hash (aucun upload).
  Analyse statique uniquement : `file`, `strings`, `sha256sum`, YARA — **jamais d'exécution** hors sandbox isolée.
- **MITRE ATT&CK** → *Exporter la couche* → importer dans
  [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing Layer → Upload from local*).
- **IOC** : `/export/iocs.csv` (IP, hashes, URLs de distribution).
- Données brutes : `data/events.jsonl` (une ligne JSON par événement) pour ELK, Splunk, pandas…

## 4. Sécurité du honeypot lui-même

- Aucune commande de l'attaquant n'est réellement exécutée (shell 100 % émulé).
- Conteneur non-root (uid 10001), système de fichiers en lecture seule, `cap_drop: ALL`,
  `no-new-privileges`, limites CPU / mémoire / PIDs, réseaux Docker séparés honeypot / dashboard.
- Téléchargeur **anti-SSRF** : seules les IP publiques sont contactées (bloque 169.254.169.254, 10.x, 127.x…),
  redirections vérifiées, taille et durée limitées, déduplication.
- Pas de tunnel SSH (`direct-tcpip` refusé et journalisé), pas de SCP, pas de FTP actif (`PORT`) :
  le honeypot ne peut pas servir de rebond.
- Dashboard : jamais exposé, Basic Auth, échappement HTML systématique (les données des attaquants
  ne peuvent pas injecter de XSS dans l'interface d'analyse), Content-Security-Policy stricte (aucun script inline),
  jeton CSRF sur les actions. Il lit les données des attaquants en lecture seule ; il n'écrit que pour deux actions
  d'administration : le capteur simulé de la démo et la déclaration des VMs.
- Accès sortants du dashboard : flux RSS de la veille cyber (désactivables par `HP_NEWS_ENABLED=false`). Le
  navigateur de l'analyste charge les polices Google, les logos (favicons Google) et les drapeaux (flagcdn.com).
- Fichiers capturés stockés sous leur hash, permissions `0400`.

## 5. Configuration (`.env`)

| Variable | Défaut | Rôle |
|---|---|---|
| `HP_SERVICES` | `ssh,telnet,http,ftp` | Services actifs |
| `HP_HOSTNAME` | `srv-prod-01` | Nom d'hôte affiché |
| `HP_SSH_VERSION` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` | Bannière SSH |
| `HP_ACCEPT_AFTER` | `3` | Accepte n'importe quel mot de passe après N essais |
| `HP_DOWNLOAD_ENABLED` | `true` | Télécharger les malwares référencés |
| `HP_DOWNLOAD_MAX_BYTES` | `10485760` | Taille max par fichier |
| `HP_IDLE_TIMEOUT` | `300` | Déconnexion après inactivité (s) |
| `HP_PUBLIC_IP` | `127.0.0.1` | IP annoncée en FTP passif |
| `HP_DASH_USER` / `HP_DASH_PASSWORD` | `analyst` / — | Accès dashboard |

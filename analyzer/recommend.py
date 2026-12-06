"""Moteur de recommandations.

Transforme les observations (règles ATT&CK + résultats de l'IA) en actions défensives
priorisées, chacune justifiée par des chiffres réels, avec la configuration prête à
appliquer et la mitigation MITRE correspondante.
"""
import ipaddress
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

PRIORITY = {1: "Critique", 2: "Haute", 3: "Moyenne", 4: "Faible"}
MITIGATIONS = {
    "M1032": "Multi-factor Authentication", "M1027": "Password Policies", "M1042": "Disable or Remove Feature or Program",
    "M1037": "Filter Network Traffic", "M1049": "Antivirus/Antimalware", "M1022": "Restrict File and Directory Permissions",
    "M1029": "Remote Data Storage", "M1047": "Audit", "M1051": "Update Software", "M1050": "Exploit Protection",
    "M1030": "Network Segmentation", "M1026": "Privileged Account Management", "M1031": "Network Intrusion Prevention",
    "M1038": "Execution Prevention",
}


def _rec(rid, priority, category, source, title, why, actions, snippet=None, lang="bash",
         mitigation=None, techniques=(), links=()):
    return {"id": rid, "priority": priority, "priority_label": PRIORITY[priority], "category": category,
            "source": source, "title": title, "why": why, "actions": list(actions), "snippet": snippet,
            "lang": lang, "mitigation": {"id": mitigation, "name": MITIGATIONS.get(mitigation, "")} if mitigation else None,
            "techniques": list(techniques), "links": list(links)}


def _q1(con, sql, args=()):
    r = con.execute(sql, args).fetchone()
    return (r[0] if r else 0) or 0


def _tech(con, tid):
    return _q1(con, "SELECT COUNT(*) FROM techniques WHERE technique_id=?", (tid,))


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def _blockable(host: str) -> bool:
    """Jamais de blocage d'une adresse interne, locale ou de métadonnées cloud (169.254.169.254) :
    l'attaquant les cite, mais les bloquer casserait nos propres serveurs."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host not in ("localhost",) and not host.endswith((".local", ".internal", ".lan"))
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                or any(ip in n for n in _INTERNAL))


def _fmt(n):
    return f"{int(n):,}".replace(",", " ")


STR_RX = re.compile(rb"[\x20-\x7e]{6,}")


def _yara(con, quarantine: Path):
    """Règle YARA générée à partir des chaînes communes aux binaires capturés."""
    rows = con.execute("SELECT sha256, MAX(filetype) ft, COUNT(*) n FROM files WHERE filetype LIKE 'ELF%' "
                       "GROUP BY sha256 ORDER BY n DESC LIMIT 6").fetchall()
    per_sample = []
    for sha, _, _ in rows:
        p = quarantine / sha
        if p.exists():
            strs = {m.decode() for m in STR_RX.findall(p.read_bytes())
                    if sum(ch.isalpha() for ch in m.decode()) >= 4}
            per_sample.append(strs)
    if not per_sample:
        return None, []
    common = Counter(s for strs in per_sample for s in strs)
    picked = [s for s, c in common.most_common(40) if c >= max(1, len(per_sample) // 2) and '"' not in s and "\\" not in s][:6]
    if len(picked) < 2:
        return None, [r[0] for r in rows]
    body = "\n".join(f'        $s{i} = "{s}" ascii' for i, s in enumerate(picked))
    rule = ("rule honeypot_botnet_elf\n{\n    meta:\n        source = \"honeypot - généré automatiquement\"\n"
            f"    strings:\n{body}\n    condition:\n        uint32(0) == 0x464c457f and {max(2, len(picked) // 2)} of them\n}}")
    return rule, [r[0] for r in rows]


def build(con, ai: dict, quarantine: Path) -> list[dict]:
    recs = []

    # ---------------------------------------------------------- accès
    ssh = con.execute("SELECT COUNT(*), COUNT(DISTINCT src_ip), SUM(success) FROM auth "
                      "WHERE service='ssh' AND method='password'").fetchone()
    if ssh[0] >= 20:
        top = [r[0] for r in con.execute("SELECT password FROM auth WHERE service='ssh' AND method='password' "
                                         "GROUP BY password ORDER BY COUNT(*) DESC LIMIT 5")]
        recs.append(_rec(
            "ssh-password", 1 if ssh[2] else 2, "Durcissement", "Règles",
            "Interdire la connexion SSH par mot de passe",
            f"{_fmt(ssh[0])} tentatives depuis {_fmt(ssh[1])} IP, dont {_fmt(ssh[2] or 0)} réussies. "
            f"Mots de passe les plus essayés : {', '.join(top)}. Un seul serveur avec l'un d'eux serait compromis en quelques minutes.",
            ["Autoriser uniquement les clés SSH (et idéalement une clé matérielle ou un second facteur)",
             "Interdire la connexion directe de root",
             "Bannir automatiquement les IP qui échouent plusieurs fois (fail2ban)",
             "Vérifier qu'aucun compte du parc n'utilise un mot de passe de la liste ci-dessus"],
            "# /etc/ssh/sshd_config\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\n\n"
            "# /etc/fail2ban/jail.local\n[sshd]\nenabled  = true\nmaxretry = 3\nfindtime = 10m\nbantime  = 24h",
            "ini", "M1032", ["T1110.001", "T1078"]))

    telnet = con.execute("SELECT COUNT(*), COUNT(DISTINCT src_ip) FROM auth WHERE service='telnet'").fetchone()
    if telnet[0]:
        creds = [f"{r[0]}/{r[1]}" for r in con.execute(
            "SELECT username, password FROM auth WHERE service='telnet' GROUP BY username, password ORDER BY COUNT(*) DESC LIMIT 6")]
        recs.append(_rec(
            "telnet", 2, "Durcissement", "Règles", "Désactiver Telnet et changer les identifiants d'usine des équipements",
            f"{_fmt(telnet[0])} tentatives Telnet depuis {_fmt(telnet[1])} IP avec les identifiants par défaut d'appareils IoT "
            f"({', '.join(creds)}). C'est la signature des botnets de type Mirai.",
            ["Couper Telnet (port 23) sur tous les équipements : routeurs, caméras, NAS",
             "Changer les mots de passe d'usine listés ci-dessus",
             "Mettre à jour les firmwares et isoler les objets connectés dans un VLAN dédié"],
            "sudo systemctl disable --now telnet.socket inetd 2>/dev/null\nsudo nft add rule inet filter input tcp dport 23 drop",
            "bash", "M1042", ["T1110.001"]))

    # ---------------------------------------------------------- outils et infrastructure
    sources = [r[0] for r in con.execute("SELECT DISTINCT source FROM files WHERE method='download'")]
    hosts = Counter()
    for s in sources:
        h = urlparse(s).hostname
        if h and _blockable(h):
            hosts[h] += 1
    for (cmd,) in con.execute("SELECT command FROM commands WHERE command LIKE '%://%'"):
        for u in re.findall(r"(?:https?|stratum\+tcp)://([^/\s:'\"]+)", cmd):
            if _blockable(u):
                hosts[u] += 1
    has_vm = bool(_q1(con, "SELECT COUNT(*) FROM sqlite_master WHERE name='vm_events'"))
    if has_vm:  # VMs leurres : destinations réellement contactées par les malwares lancés
        for ip, port in con.execute("SELECT DISTINCT dst_ip, dst_port FROM vm_events WHERE type='net' AND session_id IS NOT NULL"):
            if ip and _blockable(ip):
                hosts[ip] += 1
    if hosts:
        hl = [h for h, _ in hosts.most_common(12)]
        recs.append(_rec(
            "block-infra", 1, "Blocage", "Règles", "Bloquer les serveurs qui distribuent les malwares",
            f"{len(hosts)} serveurs ont servi à télécharger des outils malveillants ou à les piloter. "
            "Les bloquer en sortie empêche un serveur compromis de récupérer la suite de l'attaque.",
            ["Ajouter ces adresses à la liste de blocage du pare-feu ou du proxy de sortie",
             "Rechercher ces adresses dans les journaux DNS et proxy des 30 derniers jours",
             "Partager ces indicateurs (export CSV du dashboard) avec l'équipe sécurité"],
            "sudo nft add table inet honeypot_ioc\n"
            "sudo nft add set inet honeypot_ioc bad '{ type ipv4_addr; }'\n"
            "sudo nft add chain inet honeypot_ioc out '{ type filter hook output priority 0; }'\n"
            "sudo nft add rule inet honeypot_ioc out ip daddr @bad drop\n"
            + "\n".join(f"sudo nft add element inet honeypot_ioc bad '{{ {h} }}'" for h in hl
                        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h))
            + ("\n# noms de domaine : à bloquer au niveau DNS ou proxy\n# " + "\n# ".join(h for h in hl if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h))
               if any(not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h) for h in hl) else ""),
            "bash", "M1037", ["T1105"], [{"label": "Exporter les IOC", "href": "/export/iocs.csv"}]))

    yara, shas = _yara(con, quarantine)
    nfiles = _q1(con, "SELECT COUNT(DISTINCT sha256) FROM files")
    if nfiles:
        recs.append(_rec(
            "malware-detect", 2, "Détection", "Règles", "Ajouter les malwares capturés à l'antivirus et à l'EDR",
            f"{nfiles} fichiers malveillants uniques capturés. Leurs hashs et une règle YARA générée à partir des chaînes "
            "communes aux binaires permettent de les détecter sur les vrais serveurs, même renommés.",
            ["Importer les hashs SHA-256 (export CSV) dans la liste de blocage de l'antivirus ou de l'EDR",
             "Déployer la règle YARA ci-dessous et scanner /tmp, /var/tmp et /dev/shm sur le parc",
             "Rechercher les hashs sur VirusTotal pour identifier la famille exacte"],
            yara or "\n".join(shas[:10]), "yara" if yara else "text", "M1049", ["T1105", "T1204.002"],
            [{"label": "Voir les malwares", "href": "/files"}]))

    # ---------------------------------------------------------- persistance
    if _tech(con, "T1098.004"):
        comments = Counter()
        for (sha,) in con.execute("SELECT DISTINCT sha256 FROM files WHERE filetype='ssh public key'"):
            p = quarantine / sha
            if p.exists():
                for line in p.read_text("utf-8", "replace").splitlines():
                    parts = line.split()
                    if len(parts) >= 3:
                        comments[parts[-1]] += 1
        marker = next(iter(comments), None)
        recs.append(_rec(
            "ssh-keys", 1, "Investigation", "Règles", "Vérifier les clés SSH autorisées sur tout le parc",
            f"{_fmt(_tech(con, 'T1098.004'))} tentatives d'ajout d'une clé SSH dans authorized_keys"
            + (f", avec la clé marquée « {marker} »" if marker else "")
            + ". L'attaquant garde ainsi l'accès même après un changement de mot de passe.",
            ["Chercher la clé de l'attaquant sur tous les serveurs",
             "Surveiller toute modification des fichiers authorized_keys (auditd)",
             "Centraliser les clés autorisées (AuthorizedKeysFile en lecture seule, gérée par l'administration)"],
            (f"sudo grep -rl '{marker}' /root/.ssh /home/*/.ssh 2>/dev/null\n" if marker else "")
            + "sudo auditctl -w /root/.ssh/authorized_keys -p wa -k ssh_keys\n"
              "sudo auditctl -w /home -p wa -k home_ssh   # puis : ausearch -k ssh_keys",
            "bash", "M1022", ["T1098.004"]))

    if _tech(con, "T1053.003"):
        recs.append(_rec(
            "cron", 3, "Détection", "Règles", "Surveiller les tâches planifiées (cron)",
            f"{_fmt(_tech(con, 'T1053.003'))} manipulations de crontab : les attaquants s'en servent pour relancer leur malware.",
            ["Auditer les modifications de /etc/cron* et /var/spool/cron", "Lister régulièrement les crontabs de tous les comptes"],
            "sudo auditctl -w /etc/crontab -p wa -k cron\nsudo auditctl -w /etc/cron.d -p wa -k cron\n"
            "sudo auditctl -w /var/spool/cron -p wa -k cron\nfor u in $(cut -d: -f1 /etc/passwd); do sudo crontab -l -u \"$u\" 2>/dev/null; done",
            "bash", "M1047", ["T1053.003"]))

    if _tech(con, "T1136.001") or _tech(con, "T1098"):
        recs.append(_rec(
            "accounts", 2, "Détection", "Règles", "Alerter sur la création de comptes et les changements de mot de passe",
            "Des attaquants ont créé des comptes, modifié des mots de passe ou ajouté des droits sudo pour garder la main.",
            ["Auditer /etc/passwd, /etc/shadow et /etc/sudoers", "Revoir les comptes créés récemment et les membres du groupe sudo"],
            "sudo auditctl -w /etc/passwd -p wa -k identity\nsudo auditctl -w /etc/shadow -p wa -k identity\n"
            "sudo auditctl -w /etc/sudoers -p wa -k identity\ngetent group sudo",
            "bash", "M1026", ["T1136.001", "T1098"]))

    # ---------------------------------------------------------- évasion
    evasion = _tech(con, "T1070.003") + _tech(con, "T1070.004")
    if evasion:
        recs.append(_rec(
            "logs", 3, "Durcissement", "Règles", "Envoyer les journaux vers un serveur distant",
            f"{_fmt(evasion)} tentatives d'effacement de traces (history -c, suppression de fichiers). "
            "Des journaux copiés ailleurs en temps réel ne peuvent plus être effacés par l'attaquant.",
            ["Configurer rsyslog ou journald pour transférer les journaux vers un serveur central", "Journaliser les commandes avec auditd (execve)"],
            "# /etc/rsyslog.d/90-remote.conf\n*.* @@siem.interne:514\n\n# commandes exécutées\nsudo auditctl -a always,exit -F arch=b64 -S execve -k cmd",
            "bash", "M1029", ["T1070.003", "T1070.004"]))

    if _tech(con, "T1562.001"):
        recs.append(_rec(
            "defenses", 3, "Détection", "Règles", "Détecter la désactivation du pare-feu et des protections",
            f"{_fmt(_tech(con, 'T1562.001'))} commandes visant à vider le pare-feu ou couper les protections.",
            ["Alerter sur l'exécution de iptables -F, ufw disable, setenforce 0", "Restreindre ces commandes via sudo"],
            "sudo auditctl -w /usr/sbin/iptables -p x -k firewall\nsudo auditctl -w /usr/sbin/ufw -p x -k firewall",
            "bash", "M1047", ["T1562.001"]))

    # ---------------------------------------------------------- impact
    if _tech(con, "T1496"):
        pools = Counter()
        for (cmd,) in con.execute("SELECT command FROM commands WHERE command LIKE '%stratum%'"):
            for h, p in re.findall(r"stratum\+tcp://([^:/\s]+):(\d+)", cmd):
                pools[f"{h}:{p}"] += 1
        recs.append(_rec(
            "mining", 2, "Blocage", "Règles", "Bloquer le minage de cryptomonnaie",
            f"{_fmt(_tech(con, 'T1496'))} commandes liées au minage (XMRig). Un serveur compromis verrait son processeur détourné."
            + (f" Pools observés : {', '.join(p for p, _ in pools.most_common(4))}." if pools else ""),
            ["Bloquer en sortie les ports de pools de minage courants (3333, 4444, 5555, 7777, 14444)",
             "Alerter quand un processus dépasse 90 % de processeur pendant plus de 10 minutes",
             "Rechercher les processus xmrig, kdevtmpfsi, kinsing sur le parc"],
            "sudo nft add rule inet filter output tcp dport '{ 3333, 4444, 5555, 7777, 14444 }' drop\n"
            "pgrep -af 'xmrig|kdevtmpfsi|kinsing|stratum'",
            "bash", "M1037", ["T1496"]))

    if _tech(con, "T1021.004") or _tech(con, "T1046"):
        recs.append(_rec(
            "segmentation", 2, "Durcissement", "Règles", "Empêcher le rebond vers le réseau interne",
            "Des attaquants ont tenté de scanner le réseau ou de se connecter en SSH à d'autres machines depuis le serveur compromis.",
            ["Segmenter le réseau : un serveur exposé ne doit pas pouvoir joindre les autres en SSH",
             "Ne jamais laisser de clés privées ni de known_hosts exploitables sur les serveurs exposés"],
            "sudo nft add rule inet filter output ip daddr 10.0.0.0/8 tcp dport 22 drop",
            "bash", "M1030", ["T1021.004", "T1046"]))

    if _tech(con, "T1068"):
        exes = [r[0] for r in con.execute(
            "SELECT DISTINCT evidence FROM techniques WHERE technique_id='T1068' LIMIT 5")]
        recs.append(_rec(
            "privesc", 1, "Durcissement", "Règles", "Corriger la faille d'élévation de privilèges exploitée",
            f"Dans une VM leurre, {_tech(con, 'T1068')} commandes ont tourné en root depuis un compte non privilégié : "
            "un exploit local a réussi. Les mêmes versions sur vos serveurs sont vulnérables.",
            ["Identifier l'exploit dans l'arbre des processus de la session (binaire lancé juste avant le passage en root)",
             "Mettre à jour le noyau et les paquets setuid (polkit/pkexec, sudo) sur tout le parc",
             "Retirer le bit setuid des binaires inutiles et monter /tmp et /home en noexec"]
            + [f"Commande exécutée en root : {e}" for e in exes[:3]],
            "sudo apt-get update && sudo apt-get upgrade -y\nfind / -perm -4000 -type f 2>/dev/null   # binaires setuid à revoir\n"
            "# /etc/fstab : tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0",
            "bash", "M1051", ["T1068"], [{"label": "Capteurs VM", "href": "/sensors"}]))

    # ---------------------------------------------------------- web
    web = [
        (r"\$\{jndi:", "Log4Shell", "Mettre à jour Log4j en 2.17.1 ou plus et bloquer « ${jndi: » dans le WAF"),
        (r"eval-stdin\.php|/vendor/", "PHPUnit (CVE-2017-9841)", "Retirer le dossier vendor/ de la racine web"),
        (r"/\.env|/\.git", "Fichiers secrets (.env, .git)", "Interdire l'accès web aux fichiers cachés et changer les secrets s'ils ont été exposés"),
        (r"GponForm|boaform|/cgi-bin/|/shell|/HNAP1|setup\.cgi", "Routeurs et objets connectés", "Ne jamais exposer l'interface d'administration d'un équipement sur Internet"),
        (r"(?i)union.+select|'\s*or\s*'?1", "Injection SQL", "Utiliser des requêtes paramétrées partout"),
        (r"\.\./|%2e%2e", "Traversée de répertoires", "Valider les chemins côté serveur"),
        (r"wp-login|xmlrpc", "WordPress", "Limiter les tentatives de connexion et masquer xmlrpc.php"),
    ]
    found = []
    rows = con.execute("SELECT path, query, body FROM http_requests").fetchall()
    for rx, label, action in web:
        c = re.compile(rx)
        n = sum(1 for p, qs, b in rows if c.search(f"{p}?{qs} {b or ''}"))
        if n:
            found.append((n, label, action))
    if found:
        found.sort(reverse=True)
        recs.append(_rec(
            "web", 2, "Durcissement", "Règles", "Durcir les applications web exposées",
            "Exploits observés : " + ", ".join(f"{label} ({_fmt(n)})" for n, label, _ in found) + ".",
            [f"{label} : {action}" for _, label, action in found],
            "# nginx : refuser les fichiers cachés et les dossiers sensibles\nlocation ~ /\\.(?!well-known) { deny all; }\n"
            "location ~ ^/(vendor|backup)/ { deny all; }\n\n# WAF (ModSecurity) : bloquer Log4Shell\n"
            "SecRule REQUEST_HEADERS|ARGS|REQUEST_URI \"@contains ${jndi:\" \"id:1001,phase:1,deny,log\"",
            "nginx", "M1051", ["T1190", "T1552.001"], [{"label": "Voir les attaques web", "href": "/http"}]))

    # ---------------------------------------------------------- IA
    for c in [c for c in ai.get("campaigns", []) if c["is_new"]][:4]:
        recs.append(_rec(
            f"campaign-{c['id']}", 1 if c["unknown_ratio"] >= 0.3 else 2, "Investigation", "IA",
            f"Nouvelle campagne détectée : {c['label']}",
            f"L'IA a regroupé {c['size']} sessions venant de {c['ips']} IP qui suivent le même script, jamais vu avant le "
            f"{c['first_seen'][:10]}. {round(100 * c['unknown_ratio'])} % de leurs commandes ne sont reconnues par aucune règle.",
            ["Rejouer la session représentative pour comprendre l'objectif de la campagne",
             "Bloquer les IP de la campagne et les serveurs de téléchargement associés",
             "Valider la règle de détection proposée par l'IA (page Détection IA) pour la reconnaître automatiquement"],
            "\n".join(c["example_cmds"][:8]), "bash", "M1031", c["techniques"],
            [{"label": "Rejouer la session", "href": f"/session/{c['example']}"}, {"label": "Détection IA", "href": "/ai"}]))

    top_anom = [a for a in ai.get("anomalies", []) if a["anomaly"] and a["reasons"]][:5]
    if top_anom:
        lines = [f"{a['ip']} (score {a['score']}) : " + " ; ".join(f"{r['text']} (habituel {r['typical']})" for r in a["reasons"][:2])
                 for a in top_anom]
        recs.append(_rec(
            "anomalies", 2, "Investigation", "IA", f"Examiner {len(top_anom)} sessions au comportement inhabituel",
            "Ces sessions s'écartent nettement du comportement habituel des attaquants observés : "
            "rythme humain, commandes jamais vues, enchaînements inhabituels. Ce sont les meilleures candidates à une attaque nouvelle ou ciblée.",
            lines + ["Prioriser les sessions avec un rythme irrégulier : elles signalent souvent un opérateur humain"],
            None, "text", "M1047", [], [{"label": f"Session {a['ip']}", "href": f"/session/{a['session']}"} for a in top_anom[:3]]))

    unk = [h for h in ai.get("http", []) if h["unclassified"]][:6]
    if unk:
        recs.append(_rec(
            "web-unknown", 2, "Investigation", "IA", f"Identifier {len(unk)} requêtes web inconnues",
            "L'IA a repéré des requêtes atypiques qu'aucune signature ne reconnaît. Il peut s'agir d'exploits de vulnérabilités récentes.",
            [f"{h['method']} {h['path']} (depuis {h['ip']})" for h in unk]
            + ["Chercher ces chemins dans les bases de vulnérabilités (CVE, Exploit-DB)", "Ajouter une règle WAF si le chemin correspond à un logiciel utilisé"],
            None, "text", "M1050", ["T1190"], [{"label": "Détection IA", "href": "/ai"}]))

    rules = ai.get("rules", [])
    if rules:
        recs.append(_rec(
            "new-rules", 3, "Détection", "IA", f"Valider {len(rules)} règles de détection proposées par l'IA",
            "Ces expressions régulières couvrent des comportements que les règles actuelles ratent. "
            "Après validation, ajoutez-les à honeypot/mitre.py avec la technique ATT&CK adaptée.",
            [f"{r['source']} : {r['why']}" for r in rules[:6]],
            "\n".join(f'(r"{r["regex"]}", _t("T????", "À qualifier", "À qualifier")),' for r in rules[:6]),
            "python", None, [], [{"label": "Détection IA", "href": "/ai"}]))

    recs.sort(key=lambda r: (r["priority"], r["source"] != "IA"))
    return recs

#!/usr/bin/env bash
# Installe le capteur dans une VM leurre Linux (Debian/Ubuntu ou RHEL/Rocky).
#
#   sudo bash install_linux.sh --collector https://10.10.0.1:8443 --sensor vm-linux-01 --token JETON [--cafile ca.pem | --insecure]
#
# À exécuter UNIQUEMENT dans une VM leurre isolée, jamais sur une machine de production :
# la VM est destinée à être compromise.
set -euo pipefail

COLLECTOR="" SENSOR="" TOKEN="" TLS_OPT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --collector) COLLECTOR="$2"; shift 2 ;;
    --sensor)    SENSOR="$2"; shift 2 ;;
    --token)     TOKEN="$2"; shift 2 ;;
    --cafile)    install -m 0644 "$2" /etc/hp-agent-ca.pem 2>/dev/null || true; TLS_OPT="--cafile /etc/hp-agent-ca.pem"; shift 2 ;;
    --insecure)  TLS_OPT="--insecure"; shift ;;
    *) echo "option inconnue : $1" >&2; exit 1 ;;
  esac
done
[ -n "$COLLECTOR" ] && [ -n "$SENSOR" ] && [ -n "$TOKEN" ] || { echo "usage : --collector URL --sensor NOM --token JETON" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "à lancer avec sudo" >&2; exit 1; }

echo "[1/4] Installation d'auditd"
if command -v apt-get >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd python3 >/dev/null
else
  dnf install -y -q audit python3 >/dev/null
fi

echo "[2/4] Règles de surveillance"
cat > /etc/audit/rules.d/90-honeypot.rules <<'EOF'
## Honeypot : tout ce que fait l'attaquant
-b 8192
# chaque programme exécuté, avec ses arguments
-a always,exit -F arch=b64 -S execve,execveat -k hp_exec
-a always,exit -F arch=b32 -S execve -k hp_exec
# connexions réseau sortantes (hors sockets locales Unix)
-a always,exit -F arch=b64 -S connect -F a2!=110 -k hp_net
# persistance et comptes
-w /root/.ssh -p wa -k hp_file
-w /home -p wa -k hp_file_home
-w /etc/cron.d -p wa -k hp_file
-w /etc/crontab -p wa -k hp_file
-w /var/spool/cron -p wa -k hp_file
-w /etc/systemd/system -p wa -k hp_file
-w /etc/rc.local -p wa -k hp_file
-w /etc/passwd -p wa -k hp_file
-w /etc/shadow -p wa -k hp_file
-w /etc/sudoers -p wa -k hp_file
-w /etc/ld.so.preload -p wa -k hp_file
# dépôt de binaires dans les dossiers temporaires
-w /tmp -p w -k hp_drop
-w /dev/shm -p w -k hp_drop
-w /var/tmp -p w -k hp_drop
# règles verrouillées : même root ne peut plus couper l'audit sans redémarrer
-e 2
EOF
augenrules --load >/dev/null 2>&1 || service auditd restart

echo "[3/4] Agent"
install -d -m 0700 /opt/hp-agent /etc/hp-agent
install -m 0700 "$(dirname "$0")/hp_agent.py" /opt/hp-agent/hp_agent.py
printf '%s' "$TOKEN" > /etc/hp-agent/token
chmod 0600 /etc/hp-agent/token

echo "[4/4] Service systemd"
cat > /etc/systemd/system/hp-agent.service <<EOF
[Unit]
Description=Capteur honeypot (auditd -> collecteur)
After=auditd.service network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/hp-agent/hp_agent.py --collector $COLLECTOR --sensor $SENSOR --token-file /etc/hp-agent/token $TLS_OPT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now hp-agent.service
echo "Capteur actif. Vérifier : systemctl status hp-agent ; journalctl -u hp-agent -f"
echo "Pensez à prendre un SNAPSHOT propre de la VM maintenant."

#!/usr/bin/env bash
# Déploiement / mise à jour sur le VPS (Ubuntu + Docker), depuis le dossier du projet :
#     sudo bash scripts/deploy.sh
# Prérequis : vrai SSH d'administration déplacé sur le port 22222 (voir README), Docker installé, .env rempli.
set -euo pipefail
cd "$(dirname "$0")/.."

red() { printf '\033[31m%s\033[0m\n' "$*"; }
ok() { printf '\033[32m✓\033[0m %s\n' "$*"; }
die() { red "✗ $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "lancer avec sudo"
command -v docker >/dev/null || die "Docker absent : curl -fsSL https://get.docker.com | sudo sh"
[ -f .env ] || die ".env absent : cp .env.example .env && nano .env"

# ------------------------------------------------------------ 1. configuration
env_get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | sed 's/[[:space:]]#.*//; s/[[:space:]]*$//' | tr -d "\"'" || true; }
pw=$(env_get HP_DASH_PASSWORD)
[ ${#pw} -ge 16 ] || die "HP_DASH_PASSWORD doit faire au moins 16 caractères dans .env"
case "$pw" in *change*|*dev-local*|*password*) die "HP_DASH_PASSWORD est une valeur d'exemple : choisir un vrai mot de passe" ;; esac
ip=$(env_get HP_PUBLIC_IP)
{ [ -n "$ip" ] && [ "$ip" != "127.0.0.1" ]; } || die "HP_PUBLIC_IP doit contenir l'IP publique du VPS (FTP passif, position sur la carte)"
ok "configuration .env"

if ss -tlnp 2>/dev/null | grep -q 'sshd.*:22 '; then
  die "sshd écoute encore sur le port 22 : déplacer le SSH d'administration sur 22222 avant de déployer (README, étape 1)"
fi
ok "port 22 libre pour le honeypot"

# ------------------------------------------------------------ 2. données et géolocalisation
mkdir -p data data-vms data-demo geoip certs
if [ ! -f geoip/dbip-city-lite.mmdb ] || [ -n "$(find geoip/dbip-city-lite.mmdb -mtime +35 2>/dev/null)" ]; then
  python3 scripts/fetch_geo.py || red "base GeoIP non téléchargée : la carte n'affichera pas les vraies IP"
fi
ok "géolocalisation"
[ -f data-demo/honeypot.db ] || red "! pas de données de démo : copier data-demo/ depuis le PC si besoin (scp -P 22222 -r data-demo user@VPS:~/honeypot/)"
# le conteneur tourne en uid 10001 ; le dashboard écrit dans la démo (capteur simulé) et les VMs (déclaration)
chown -R 10001:10001 data data-vms data-demo
ok "droits des dossiers de données"

# ------------------------------------------------------------ 3. construction et démarrage
docker compose up -d --build
ok "conteneurs démarrés"

# ------------------------------------------------------------ 4. vérifications
sleep 5
user=$(env_get HP_DASH_USER); user=${user:-analyst}
code=$(curl -s -o /dev/null -w '%{http_code}' -u "$user:$pw" http://127.0.0.1:5000/ || true)
[ "$code" = 200 ] && ok "dashboard répond (http://127.0.0.1:5000 via tunnel SSH)" || red "dashboard : HTTP $code (docker compose logs dashboard)"
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:80/ || true)
[ "$code" != 000 ] && ok "leurre HTTP sur le port 80" || red "leurre HTTP injoignable (docker compose logs honeypot)"
timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22 && head -c 7 <&3' 2>/dev/null | grep -q SSH- && ok "leurre SSH sur le port 22" || red "leurre SSH injoignable"
if ss -tlnp 2>/dev/null | grep -qE '0\.0\.0\.0:5000|\[::\]:5000'; then
  red "! le dashboard écoute sur toutes les interfaces : il doit rester sur 127.0.0.1"
fi

# ------------------------------------------------------------ 5. maintenance automatique
cron=/etc/cron.d/honeypot
cat > "$cron" <<EOF
# base GeoIP DB-IP publiée chaque mois
15 4 3 * * root cd $(pwd) && python3 scripts/fetch_geo.py >/dev/null 2>&1 && docker compose restart dashboard >/dev/null 2>&1
EOF
chmod 644 "$cron"
cat > /etc/logrotate.d/honeypot <<EOF
$(pwd)/data/events.jsonl $(pwd)/data-vms/events.jsonl {
    weekly
    rotate 12
    compress
    missingok
    notifempty
    copytruncate
}
EOF
ok "mise à jour mensuelle GeoIP et rotation des journaux"

df -h . | awk 'NR==2 { print "  disque : " $4 " libres sur " $2 }'
echo
echo "Accès au dashboard depuis votre PC :  ssh -p 22222 -L 5000:127.0.0.1:5000 $(logname 2>/dev/null || echo user)@$ip"

"""Installe en local ce dont la carte du monde a besoin (à relancer chaque mois pour la base GeoIP) :

    python scripts/fetch_geo.py

- geoip/dbip-city-lite.mmdb : base DB-IP « IP to City Lite » (CC BY 4.0), interrogée hors ligne.
- dashboard/static/vendor/ : d3, topojson-client et le fond de carte Natural Earth 110m, pour que le
  dashboard fonctionne sans CDN (le navigateur de l'analyste ne contacte alors plus aucun tiers).
"""
import gzip
import shutil
import sys
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GEOIP = ROOT / "geoip" / "dbip-city-lite.mmdb"
VENDOR = ROOT / "dashboard" / "static" / "vendor"
ASSETS = {
    "d3.min.js": "https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js",
    "topojson-client.min.js": "https://cdn.jsdelivr.net/npm/topojson-client@3/dist/topojson-client.min.js",
    "countries-110m.json": "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json",
}
UA = {"User-Agent": "honeypot-dashboard-setup"}


def get(url: str, dest: Path) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    tmp.replace(dest)


def fetch_geoip() -> None:
    GEOIP.parent.mkdir(parents=True, exist_ok=True)
    today = date.today()
    months = [today, date(today.year - (today.month == 1), (today.month - 2) % 12 + 1, 1)]  # ce mois, sinon le précédent
    for m in months:
        url = f"https://download.db-ip.com/free/dbip-city-lite-{m:%Y-%m}.mmdb.gz"
        gz = GEOIP.with_suffix(".mmdb.gz")
        try:
            print("Téléchargement", url)
            get(url, gz)
        except Exception as e:  # la base du mois n'est publiée qu'en début de mois
            print("  indisponible :", e)
            continue
        with gzip.open(gz, "rb") as src, open(GEOIP, "wb") as dst:
            shutil.copyfileobj(src, dst)
        gz.unlink()
        print("  ->", GEOIP, f"({GEOIP.stat().st_size // 1_000_000} Mo)")
        return
    sys.exit("Base GeoIP introuvable : réessayez plus tard ou téléchargez-la sur https://db-ip.com/db/download/ip-to-city-lite")


def fetch_vendor() -> None:
    VENDOR.mkdir(parents=True, exist_ok=True)
    for name, url in ASSETS.items():
        print("Téléchargement", url)
        get(url, VENDOR / name)


if __name__ == "__main__":
    fetch_vendor()
    fetch_geoip()
    print("Terminé. Redémarrez le dashboard.")

"""Référentiel de la veille cyber : incidents historiques réels, pays et organisations connues.

- HISTORY : grandes cyberattaques publiques et documentées (2014-2025), affichées sous l'actualité en direct
  et sur la carte. Les montants et volumes sont ceux rapportés publiquement (ordre de grandeur).
- COUNTRIES : détection du pays mentionné dans un article (FR + EN) et position pour la carte.
- ORGS : organisations connues -> domaine, pour afficher leur logo.
"""
import hashlib
import re
from urllib.parse import quote_plus

# ------------------------------------------------------------------ pays
# code : (nom, lat, lon, motif insensible à la casse, motif sensible à la casse ou None)
COUNTRIES = {
    "FR": ("France", 46.6, 2.4, r"\bfran(?:ce|çais|çaise|cais|caise)\b|\bfrench\b|\bparis\b", None),
    "US": ("États-Unis", 39.8, -98.6, r"united states|\busa\b|am[ée]ricain|\bamerican\b|[ée]tats-unis|\bfbi\b|\bcisa\b|pentagon", r"\bU\.?S\.?\b"),
    "GB": ("Royaume-Uni", 54.0, -2.5, r"united kingdom|britain|british|royaume-uni|britannique|\bengland\b|angleterre|\blondon\b|\blondres\b|\bnhs\b", r"\bUK\b"),
    "DE": ("Allemagne", 51.2, 10.4, r"germany|\bgerman\b|allemagne|allemand", None),
    "CN": ("Chine", 35.9, 104.2, r"\bchina\b|chinese|\bchine\b|chinois", None),
    "RU": ("Russie", 61.5, 105.0, r"russia|russian|russie|\brusse\b", None),
    "UA": ("Ukraine", 49.0, 31.2, r"ukrain", None),
    "KP": ("Corée du Nord", 40.3, 127.5, r"north korea|cor[ée]e du nord|nord-cor[ée]en", None),
    "KR": ("Corée du Sud", 35.9, 127.8, r"south korea|cor[ée]e du sud|sud-cor[ée]en", None),
    "IR": ("Iran", 32.4, 53.7, r"\biran(?:ian|ien)?\b", None),
    "IL": ("Israël", 31.0, 34.9, r"israel|isra[ëe]l", None),
    "IN": ("Inde", 20.6, 79.0, r"\bindia\b|\binde\b|\bindian\b|\bindien", None),
    "JP": ("Japon", 36.2, 138.3, r"japan|japon|japanese|japonais", None),
    "AU": ("Australie", -25.3, 133.8, r"australi", None),
    "CA": ("Canada", 56.1, -106.3, r"canad", None),
    "BR": ("Brésil", -14.2, -51.9, r"brazil|br[ée]sil", None),
    "ES": ("Espagne", 40.5, -3.7, r"\bspain\b|spanish|espagne|espagnol", None),
    "IT": ("Italie", 41.9, 12.6, r"\bitaly\b|italian|italie|italien", None),
    "NL": ("Pays-Bas", 52.1, 5.3, r"netherlands|\bdutch\b|pays-bas|n[ée]erlandais", None),
    "BE": ("Belgique", 50.5, 4.5, r"belgi", None),
    "CH": ("Suisse", 46.8, 8.2, r"switzerland|\bswiss\b|\bsuisse\b", None),
    "MA": ("Maroc", 31.8, -7.1, r"morocc|\bmaroc", None),
    "DZ": ("Algérie", 28.0, 1.7, r"algeria|alg[ée]ri", None),
    "TN": ("Tunisie", 34.0, 9.5, r"tunisi", None),
    "SG": ("Singapour", 1.35, 103.8, r"singapo", None),
    "TW": ("Taïwan", 23.7, 121.0, r"taiwan|ta[ïi]wan", None),
    "IE": ("Irlande", 53.4, -8.2, r"ireland|\birish\b|irlande|irlandais", None),
    "PL": ("Pologne", 51.9, 19.1, r"poland|polish|pologne|polonais", None),
    "SE": ("Suède", 60.1, 18.6, r"sweden|swedish|su[èe]de|su[ée]dois", None),
    "NO": ("Norvège", 60.5, 8.5, r"norway|norwegian|norv[èe]g", None),
    "DK": ("Danemark", 56.3, 9.5, r"denmark|danish|danemark|danois", None),
    "MX": ("Mexique", 23.6, -102.5, r"mexic|mexique", None),
    "ZA": ("Afrique du Sud", -30.6, 22.9, r"south africa|afrique du sud", None),
    "TR": ("Turquie", 39.0, 35.2, r"turkey|turkish|turquie|t[üu]rkiye", None),
    "AE": ("Émirats arabes unis", 23.4, 53.8, r"\buae\b|emirates|[ée]mirats|\bdubai\b|duba[ïi]", None),
    "SA": ("Arabie saoudite", 23.9, 45.0, r"saudi|arabie saoudite", None),
    "VN": ("Viêt Nam", 14.0, 108.3, r"vietnam|vi[êe]t nam", None),
    "ID": ("Indonésie", -0.8, 113.9, r"indonesi", None),
    "CR": ("Costa Rica", 9.7, -83.8, r"costa rica", None),
}
_COUNTRY_RX = [(cc, re.compile(ci, re.I), re.compile(cs) if cs else None) for cc, (_, _, _, ci, cs) in COUNTRIES.items()]


def country(cc: str, lat=None, lon=None) -> dict | None:
    if cc not in COUNTRIES:
        return None
    name, clat, clon, _, _ = COUNTRIES[cc]
    return {"cc": cc, "name": name, "lat": lat if lat is not None else clat, "lon": lon if lon is not None else clon,
            "precise": lat is not None}


def detect_country(*texts: str) -> dict | None:
    """Premier pays cité dans le titre, sinon dans le résumé."""
    for text in texts:
        for cc, ci, cs in _COUNTRY_RX:
            if ci.search(text or "") or (cs and cs.search(text or "")):
                return country(cc)
    return None


# ------------------------------------------------------------------ organisations
ORGS = {
    "Microsoft": "microsoft.com", "Google": "google.com", "Chrome": "google.com", "Android": "android.com",
    "Apple": "apple.com", "iOS": "apple.com", "Amazon": "amazon.com", "AWS": "aws.amazon.com", "Meta": "meta.com",
    "Facebook": "facebook.com", "WhatsApp": "whatsapp.com", "Instagram": "instagram.com", "Cisco": "cisco.com",
    "Fortinet": "fortinet.com", "FortiOS": "fortinet.com", "FortiGate": "fortinet.com", "Ivanti": "ivanti.com",
    "Citrix": "citrix.com", "NetScaler": "citrix.com", "Oracle": "oracle.com", "SAP": "sap.com", "VMware": "vmware.com",
    "Broadcom": "broadcom.com", "Palo Alto Networks": "paloaltonetworks.com", "PAN-OS": "paloaltonetworks.com",
    "Okta": "okta.com", "Atlassian": "atlassian.com", "Confluence": "atlassian.com", "Jira": "atlassian.com",
    "GitHub": "github.com", "GitLab": "gitlab.com", "Cloudflare": "cloudflare.com", "CrowdStrike": "crowdstrike.com",
    "SonicWall": "sonicwall.com", "Juniper": "juniper.net", "F5": "f5.com", "Zoom": "zoom.us", "Samsung": "samsung.com",
    "Intel": "intel.com", "Nvidia": "nvidia.com", "Dell": "dell.com", "IBM": "ibm.com", "Adobe": "adobe.com",
    "Salesforce": "salesforce.com", "Snowflake": "snowflake.com", "WordPress": "wordpress.org", "Linux": "kernel.org",
    "Windows": "microsoft.com", "Exchange Server": "microsoft.com", "SharePoint": "microsoft.com", "Outlook": "microsoft.com",
    "Orange": "orange.com", "SFR": "sfr.fr", "Bouygues Telecom": "bouyguestelecom.fr", "Airbus": "airbus.com",
    "Thales": "thalesgroup.com", "Renault": "renault.com", "Stellantis": "stellantis.com", "Decathlon": "decathlon.com",
    "Auchan": "auchan.fr", "Carrefour": "carrefour.com", "La Poste": "laposte.fr", "SNCF": "sncf.com", "EDF": "edf.fr",
    "Engie": "engie.com", "TotalEnergies": "totalenergies.com", "BNP Paribas": "bnpparibas.com",
    "Société Générale": "societegenerale.com", "Crédit Agricole": "credit-agricole.com", "AXA": "axa.com",
    "Toyota": "toyota.com", "Volkswagen": "volkswagen.com", "BMW": "bmw.com", "Ford": "ford.com", "Tesla": "tesla.com",
    "Walmart": "walmart.com", "Nike": "nike.com", "Disney": "disney.com", "Netflix": "netflix.com",
    "PayPal": "paypal.com", "Visa": "visa.com", "Mastercard": "mastercard.com", "Coinbase": "coinbase.com",
    "Binance": "binance.com", "Kraken": "kraken.com", "Ledger": "ledger.com", "Discord": "discord.com",
    "Telegram": "telegram.org", "OpenAI": "openai.com", "Anthropic": "anthropic.com", "Twitter": "x.com",
    "Free Mobile": "free.fr", "Ameli": "ameli.fr", "Hertz": "hertz.com", "Qantas": "qantas.com", "Allianz": "allianz.com",
    "Verizon": "verizon.com", "T-Mobile": "t-mobile.com", "Comcast": "comcast.com", "Vodafone": "vodafone.com",
}


# ------------------------------------------------------------------ incidents historiques
# (id, date, organisation, domaine, secteur, code pays, lat, lon, natures, titre, attaquant, vecteur, impact, CVE)
_H = [
    ("tv5monde-2015", "2015-04-08", "TV5Monde", "tv5monde.com", "Médias", "FR", 48.85, 2.27, ["apt", "attack"],
     "TV5Monde : les 12 chaînes coupées par une cyberattaque",
     "APT28 (renseignement militaire russe), sous couverture « CyberCaliphate »",
     "Intrusion préparée plusieurs semaines, puis sabotage des équipements de diffusion",
     "Diffusion interrompue pendant des heures, sites et réseaux sociaux détournés.", []),
    ("sony-2014", "2014-11-24", "Sony Pictures", "sonypictures.com", "Divertissement", "US", 34.02, -118.40, ["apt", "malware", "leak"],
     "Sony Pictures : réseau effacé et films volés",
     "Lazarus / « Guardians of Peace » (Corée du Nord, attribution FBI)",
     "Intrusion réseau puis logiciel destructeur (wiper)",
     "Postes de travail effacés ; films inédits, e-mails et données de salariés publiés.", []),
    ("yahoo-2013", "2016-12-14", "Yahoo", "yahoo.com", "Internet", "US", 37.37, -122.04, ["leak"],
     "Yahoo : les 3 milliards de comptes de 2013 piratés",
     "Non attribué pour 2013 (la brèche de 2014 a été imputée à des agents du FSB russe)",
     "Vol de la base des comptes (révélé en 2016 et 2017)",
     "Noms, e-mails, mots de passe hachés et questions de sécurité de tous les comptes.", []),
    ("wannacry-2017", "2017-05-12", "NHS England", "nhs.uk", "Santé", "GB", 51.51, -0.13, ["ransomware", "malware"],
     "WannaCry : le ver rançongiciel paralyse le NHS britannique",
     "Lazarus (Corée du Nord, attribution américaine et britannique)",
     "Ver exploitant EternalBlue, une faille SMBv1 de Windows (MS17-010)",
     "Plus de 200 000 ordinateurs dans 150 pays ; au Royaume-Uni, des milliers de rendez-vous annulés.", ["CVE-2017-0144"]),
    ("notpetya-2017", "2017-06-27", "Maersk", "maersk.com", "Transport maritime", "DK", 55.68, 12.57, ["malware", "apt", "supply"],
     "NotPetya : Maersk et des multinationales mises à l'arrêt",
     "Sandworm (renseignement militaire russe)",
     "Mise à jour piégée du logiciel comptable ukrainien M.E.Doc, puis propagation EternalBlue et Mimikatz",
     "Réseau mondial de Maersk reconstruit en une dizaine de jours ; pertes estimées à 250-300 M$.", ["CVE-2017-0144"]),
    ("equifax-2017", "2017-09-07", "Equifax", "equifax.com", "Finance", "US", 33.75, -84.39, ["leak", "vuln"],
     "Equifax : données de 147 millions de personnes volées",
     "Militaires chinois (inculpés par la justice américaine en 2020)",
     "Faille Apache Struts non corrigée sur un portail web",
     "Noms, numéros de sécurité sociale, dates de naissance et adresses de 147 millions de personnes.", ["CVE-2017-5638"]),
    ("marriott-2018", "2018-11-30", "Marriott", "marriott.com", "Hôtellerie", "US", 38.98, -77.10, ["leak", "apt"],
     "Marriott : la base de réservation Starwood piratée depuis 2014",
     "Attribuée par la presse américaine au renseignement chinois",
     "Intrusion dans le système de réservation de Starwood, racheté par Marriott",
     "Jusqu'à 383 millions de dossiers clients, dont des numéros de passeport.", []),
    ("norsk-hydro-2019", "2019-03-19", "Norsk Hydro", "hydro.com", "Industrie (aluminium)", "NO", 59.91, 10.75, ["ransomware"],
     "Norsk Hydro frappé par le rançongiciel LockerGoga",
     "Rançongiciel LockerGoga",
     "Chiffrement du réseau informatique de l'entreprise",
     "Usines passées en mode manuel ; l'entreprise refuse de payer et communique publiquement.", []),
    ("capital-one-2019", "2019-07-29", "Capital One", "capitalone.com", "Banque", "US", 38.93, -77.18, ["leak"],
     "Capital One : 106 millions de clients exposés",
     "Une ancienne employée d'AWS (condamnée en 2022)",
     "Pare-feu applicatif mal configuré (SSRF) sur Amazon Web Services",
     "Demandes de cartes de crédit de 106 millions de personnes aux États-Unis et au Canada.", []),
    ("garmin-2020", "2020-07-23", "Garmin", "garmin.com", "Électronique", "US", 38.88, -94.82, ["ransomware"],
     "Garmin : services coupés par le rançongiciel WastedLocker",
     "WastedLocker (groupe Evil Corp)",
     "Chiffrement des systèmes internes",
     "Garmin Connect, la production et les centres d'appels interrompus plusieurs jours.", []),
    ("twitter-2020", "2020-07-15", "Twitter", "x.com", "Réseau social", "US", 37.77, -122.42, ["attack", "phishing"],
     "Twitter : comptes d'Obama, Biden et Musk détournés",
     "Groupe de jeunes pirates (condamnés)",
     "Hameçonnage téléphonique de salariés pour accéder aux outils internes",
     "130 comptes de personnalités piratés pour une arnaque au bitcoin.", []),
    ("solarwinds-2020", "2020-12-13", "SolarWinds", "solarwinds.com", "Logiciel", "US", 30.27, -97.74, ["supply", "apt"],
     "SolarWinds : la mise à jour piégée qui a espionné Washington",
     "APT29 / Cozy Bear (renseignement extérieur russe)",
     "Porte dérobée SUNBURST insérée dans une mise à jour du logiciel Orion",
     "Environ 18 000 clients ont installé la mise à jour ; plusieurs agences fédérales espionnées.", []),
    ("proxylogon-2021", "2021-03-02", "Microsoft Exchange", "microsoft.com", "Logiciel", "US", 47.67, -122.12, ["vuln", "apt"],
     "ProxyLogon : des zero-days Exchange exploités en masse",
     "Hafnium (Chine, attribution Microsoft), puis de nombreux autres groupes",
     "Chaîne de failles zero-day dans Microsoft Exchange Server",
     "Des dizaines de milliers de serveurs de messagerie compromis dans le monde.", ["CVE-2021-26855", "CVE-2021-27065"]),
    ("colonial-2021", "2021-05-07", "Colonial Pipeline", "colpipe.com", "Énergie", "US", 34.08, -84.29, ["ransomware"],
     "Colonial Pipeline : le plus grand oléoduc américain à l'arrêt",
     "DarkSide",
     "Compte VPN sans double authentification, dont le mot de passe avait fuité",
     "Oléoduc arrêté 6 jours, pénuries d'essence sur la côte Est ; rançon de 4,4 M$, en partie récupérée par le FBI.", []),
    ("hse-2021", "2021-05-14", "HSE (santé publique irlandaise)", "hse.ie", "Santé", "IE", 53.35, -6.26, ["ransomware"],
     "Irlande : tout le système de santé public paralysé",
     "Conti",
     "Fichier Excel piégé ouvert par un employé deux mois plus tôt",
     "Systèmes informatiques des hôpitaux arrêtés pendant des semaines.", []),
    ("jbs-2021", "2021-05-30", "JBS", "jbs.com.br", "Agroalimentaire", "BR", -23.55, -46.63, ["ransomware"],
     "JBS : le géant de la viande paie 11 M$ de rançon",
     "REvil",
     "Chiffrement des systèmes des filiales américaine et australienne",
     "Abattoirs arrêtés aux États-Unis et en Australie ; rançon de 11 M$ payée.", []),
    ("kaseya-2021", "2021-07-02", "Kaseya", "kaseya.com", "Logiciel (infogérance)", "US", 25.76, -80.19, ["ransomware", "supply", "vuln"],
     "Kaseya VSA : un rançongiciel diffusé par les infogérants",
     "REvil",
     "Faille zero-day dans Kaseya VSA, l'outil de gestion à distance des infogérants",
     "Jusqu'à 1 500 entreprises chiffrées en cascade ; 70 M$ réclamés.", ["CVE-2021-30116"]),
    ("log4shell-2021", "2021-12-09", "Apache Log4j", "apache.org", "Logiciel libre", None, None, None, ["vuln"],
     "Log4Shell : la faille critique présente partout",
     "Exploitée par des cybercriminels et des groupes étatiques dès sa publication",
     "Exécution de code à distance via une simple chaîne de texte journalisée (JNDI)",
     "Faille notée 10/10 présente dans d'innombrables applications Java ; scans massifs en quelques heures.", ["CVE-2021-44228"]),
    ("costa-rica-2022", "2022-04-18", "Gouvernement du Costa Rica", "presidencia.go.cr", "Gouvernement", "CR", 9.93, -84.08, ["ransomware"],
     "Costa Rica : état d'urgence national après un rançongiciel",
     "Conti, puis Hive",
     "Intrusion dans les réseaux de plusieurs ministères",
     "Ministère des Finances et douanes paralysés ; état d'urgence décrété le 8 mai 2022.", []),
    ("chsf-2022", "2022-08-21", "Centre hospitalier Sud Francilien", "chsf.fr", "Santé", "FR", 48.61, 2.48, ["ransomware", "leak"],
     "Hôpital de Corbeil-Essonnes : rançongiciel et données de patients publiées",
     "LockBit 3.0",
     "Chiffrement du système d'information de l'hôpital",
     "Hôpital en mode dégradé, patients transférés ; données publiées après refus de payer.", []),
    ("uber-2022", "2022-09-15", "Uber", "uber.com", "Transport", "US", 37.77, -122.42, ["attack", "phishing"],
     "Uber : un pirate accède aux outils internes",
     "Pirate lié au groupe Lapsus$",
     "Bombardement de notifications de double authentification et ingénierie sociale d'un sous-traitant",
     "Accès à Slack, aux comptes cloud et à la console de sécurité de l'entreprise.", []),
    ("optus-2022", "2022-09-22", "Optus", "optus.com.au", "Télécoms", "AU", -33.87, 151.21, ["leak"],
     "Optus : données de près de 10 millions de clients",
     "Non attribué",
     "Interface de programmation (API) exposée sans authentification",
     "Noms, dates de naissance, numéros de passeport ou de permis de près de 10 millions de clients.", []),
    ("medibank-2022", "2022-10-13", "Medibank", "medibank.com.au", "Assurance santé", "AU", -37.81, 144.96, ["leak", "ransomware"],
     "Medibank : données médicales de 9,7 millions d'Australiens",
     "Groupe lié à REvil ; un Russe sanctionné par l'Australie",
     "Identifiants volés d'un administrateur",
     "Données de 9,7 millions de clients, dont des diagnostics publiés après refus de payer.", []),
    ("royal-mail-2023", "2023-01-10", "Royal Mail", "royalmail.com", "Logistique", "GB", 51.51, -0.13, ["ransomware"],
     "Royal Mail : envois internationaux bloqués par LockBit",
     "LockBit",
     "Chiffrement des systèmes d'export",
     "Envois vers l'étranger suspendus plusieurs semaines.", []),
    ("moveit-2023", "2023-05-31", "Progress MOVEit Transfer", "progress.com", "Logiciel", "US", 42.50, -71.20, ["leak", "vuln", "supply"],
     "MOVEit : Cl0p vole les données de milliers d'organisations",
     "Cl0p",
     "Zero-day d'injection SQL dans le logiciel de transfert de fichiers MOVEit Transfer",
     "Plus de 2 000 organisations et des dizaines de millions de personnes touchées.", ["CVE-2023-34362"]),
    ("mgm-2023", "2023-09-11", "MGM Resorts", "mgmresorts.com", "Casinos et hôtels", "US", 36.17, -115.14, ["ransomware", "phishing"],
     "MGM Resorts : casinos de Las Vegas paralysés",
     "Scattered Spider, avec le rançongiciel ALPHV/BlackCat",
     "Appel au support informatique en se faisant passer pour un employé",
     "Hôtels et casinos perturbés une dizaine de jours ; environ 100 M$ d'impact.", []),
    ("23andme-2023", "2023-10-06", "23andMe", "23andme.com", "Génétique", "US", 37.65, -122.41, ["leak"],
     "23andMe : données génétiques de 6,9 millions d'utilisateurs",
     "Non attribué",
     "Bourrage d'identifiants (mots de passe réutilisés d'autres fuites)",
     "Informations d'ascendance et de parenté de 6,9 millions de personnes exposées.", []),
    ("british-library-2023", "2023-10-28", "British Library", "bl.uk", "Culture", "GB", 51.53, -0.13, ["ransomware", "leak"],
     "British Library : des mois sans catalogue en ligne",
     "Rhysida",
     "Chiffrement et vol de données du système d'information",
     "Catalogue et services en ligne indisponibles pendant des mois ; données publiées.", []),
    ("boeing-2023", "2023-11-01", "Boeing", "boeing.com", "Aéronautique", "US", 38.88, -77.10, ["ransomware", "vuln"],
     "Boeing touché par LockBit via Citrix Bleed",
     "LockBit",
     "Faille Citrix Bleed dans les passerelles NetScaler",
     "Activités de pièces détachées touchées ; données publiées.", ["CVE-2023-4966"]),
    ("ivanti-2024", "2024-01-10", "Ivanti Connect Secure", "ivanti.com", "Logiciel (VPN)", "US", 40.56, -111.93, ["vuln", "apt"],
     "Ivanti : deux zero-days ouvrent des milliers de VPN",
     "UNC5221 (Chine, attribution Mandiant), puis d'autres groupes",
     "Deux failles zero-day enchaînées dans les passerelles VPN Ivanti Connect Secure",
     "Milliers de passerelles compromises ; la CISA ordonne aux agences de les déconnecter.", ["CVE-2023-46805", "CVE-2024-21887"]),
    ("viamedis-2024", "2024-02-01", "Viamedis et Almerys", "viamedis.fr", "Santé (tiers payant)", "FR", 48.86, 2.35, ["leak"],
     "Tiers payant : données de 33 millions d'assurés français",
     "Non attribué",
     "Identifiants de professionnels de santé volés",
     "État civil, numéro de sécurité sociale et mutuelle de plus de 33 millions de personnes.", []),
    ("change-healthcare-2024", "2024-02-21", "Change Healthcare", "changehealthcare.com", "Santé", "US", 36.16, -86.78, ["ransomware", "leak"],
     "Change Healthcare : les paiements de santé américains bloqués",
     "ALPHV/BlackCat",
     "Portail d'accès à distance sans double authentification, avec des identifiants volés",
     "Paiements de pharmacies et hôpitaux bloqués des semaines ; 22 M$ de rançon ; environ 190 millions de personnes concernées.", []),
    ("france-travail-2024", "2024-03-13", "France Travail", "francetravail.fr", "Administration", "FR", 48.86, 2.35, ["leak"],
     "France Travail : jusqu'à 43 millions de personnes concernées",
     "Non attribué publiquement",
     "Usurpation de comptes de conseillers Cap emploi",
     "Noms, numéros de sécurité sociale et coordonnées des inscrits des 20 dernières années.", []),
    ("ticketmaster-2024", "2024-05-31", "Ticketmaster", "ticketmaster.com", "Billetterie", "US", 34.07, -118.40, ["leak"],
     "Ticketmaster : 560 millions de clients revendiqués",
     "ShinyHunters",
     "Compte de stockage cloud Snowflake sans double authentification",
     "Données revendiquées de 560 millions de clients mises en vente.", []),
    ("att-2024", "2024-07-12", "AT&T", "att.com", "Télécoms", "US", 32.78, -96.80, ["leak"],
     "AT&T : journaux d'appels de presque tous les clients",
     "Pirates de la campagne Snowflake",
     "Espace de stockage cloud Snowflake compromis",
     "Métadonnées d'appels et SMS de quasiment tous les clients mobiles sur six mois de 2022.", []),
    ("free-2024", "2024-10-19", "Free", "free.fr", "Télécoms", "FR", 48.86, 2.35, ["leak"],
     "Free : 19 millions d'abonnés et 5 millions d'IBAN",
     "Non attribué",
     "Accès frauduleux à un outil de gestion avec un compte compromis",
     "Données de 19,2 millions d'abonnés, dont 5,11 millions d'IBAN.", []),
    ("bybit-2025", "2025-02-21", "Bybit", "bybit.com", "Cryptomonnaies", "AE", 25.20, 55.27, ["attack", "apt", "supply"],
     "Bybit : 1,5 milliard de dollars volés en ether",
     "Lazarus / TraderTraitor (Corée du Nord, attribution FBI)",
     "Interface de portefeuille Safe{Wallet} piégée pour détourner une transaction",
     "Environ 1,5 milliard de dollars dérobés : le plus gros vol de cryptomonnaies connu.", []),
    ("ms-2025", "2025-04-22", "Marks & Spencer", "marksandspencer.com", "Distribution", "GB", 51.51, -0.13, ["ransomware", "phishing"],
     "Marks & Spencer : commandes en ligne coupées pendant des semaines",
     "Scattered Spider, rançongiciel DragonForce",
     "Ingénierie sociale du support informatique d'un prestataire",
     "Commandes en ligne suspendues près de 7 semaines ; environ 300 M£ d'impact estimé.", []),
    ("ingram-2025", "2025-07-05", "Ingram Micro", "ingrammicro.com", "Distribution informatique", "US", 33.68, -117.83, ["ransomware"],
     "Ingram Micro frappé par le rançongiciel SafePay",
     "SafePay",
     "Chiffrement des systèmes internes",
     "Prise de commandes et plateformes clients interrompues plusieurs jours.", []),
    ("jlr-2025", "2025-09-01", "Jaguar Land Rover", "jaguarlandrover.com", "Automobile", "GB", 52.41, -1.51, ["attack"],
     "Jaguar Land Rover : production mondiale à l'arrêt",
     "Revendiquée par « Scattered Lapsus$ Hunters »",
     "Intrusion dans les systèmes informatiques et industriels",
     "Usines arrêtées plusieurs semaines, fournisseurs en difficulté.", []),
]

TYPE_LABELS = {"attack": "Cyberattaque", "ransomware": "Rançongiciel", "leak": "Fuite de données", "vuln": "Faille",
               "ddos": "DDoS", "phishing": "Phishing", "malware": "Malware", "apt": "Espionnage / APT",
               "supply": "Chaîne d'approvisionnement", "justice": "Arrestation / justice"}


def history() -> list[dict]:
    out = []
    for (hid, day, org, domain, sector, cc, lat, lon, kinds, title, actor, vector, impact, cves) in _H:
        out.append({
            "id": "h-" + hid, "archive": True, "source": "Archive", "title": title, "summary": impact,
            "link": "https://fr.wikipedia.org/w/index.php?search=" + quote_plus(f"{org} cyberattaque {day[:4]}"),
            "ts": f"{day}T00:00:00+00:00", "types": [{"k": k, "label": TYPE_LABELS[k]} for k in kinds],
            "victim": org, "product": None, "cves": cves,
            "severity": "critical" if set(kinds) & {"ransomware", "apt", "supply"} or cves else "high",
            "org": {"name": org, "domain": domain, "role": "Victime"},
            "country": country(cc, lat, lon) if cc else None,
            "details": {"sector": sector, "actor": actor, "vector": vector, "impact": impact},
        })
    return sorted(out, key=lambda i: i["ts"], reverse=True)


# ------------------------------------------------------------------ organisation d'un article
# sensible à la casse : les noms propres sont capitalisés (évite « free », « target »…) ; les noms trop
# ambigus en anglais (Target, Free, X, Exchange) ne sont reconnus que via l'historique ou en version longue
_AMBIGUOUS = {"Free"}
_ORG_RX = sorted([(name, domain, re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])"))
                  for name, domain in {**ORGS, **{h[2]: h[3] for h in _H if h[2] not in _AMBIGUOUS}}.items()],
                 key=lambda x: -len(x[0]))


def find_org(victim: str | None, product: str | None, title: str) -> dict | None:
    """Organisation concernée : la cible si elle est nommée, sinon l'éditeur du produit vulnérable,
    sinon une organisation connue citée dans le titre. Le logo n'est affiché que si le domaine est connu."""
    for text, role in ((victim, "Cible probable"), (product, "Éditeur concerné"), (title, "Organisation citée")):
        if not text:
            continue
        for name, domain, rx in _ORG_RX:
            if rx.search(text):
                return {"name": victim if role == "Cible probable" else name, "domain": domain, "role": role}
        if role == "Cible probable":
            # nom d'un seul mot (« Mixpanel ») : on tente nom.com pour le logo ; s'il n'existe pas,
            # le navigateur affiche les initiales
            guess = f"{victim.lower()}.com" if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{2,19}", victim) else None
            return {"name": victim, "domain": guess, "role": role}
    return None


def jitter(item_id: str, lat: float, lon: float) -> tuple[float, float]:
    """Décale légèrement les articles placés au centre d'un même pays pour qu'ils ne se superposent pas."""
    h = int(hashlib.sha1(item_id.encode()).hexdigest(), 16)
    return round(lat + ((h % 1000) / 1000 - .5) * 3, 2), round(lon + ((h >> 12) % 1000 / 1000 - .5) * 3, 2)

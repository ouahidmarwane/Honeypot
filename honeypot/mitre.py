"""Classification des actions observées en techniques MITRE ATT&CK (Enterprise).

Règles à base d'expressions régulières : chaque commande shell ou requête HTTP
est comparée aux motifs ; toutes les techniques qui correspondent sont retournées.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str


def _t(id_, name, tactic):
    return Technique(id_, name, tactic)


# (motif, technique) — motifs appliqués sur la ligne de commande complète
SHELL_RULES = [
    (r"\b(wget|curl|tftp|ftpget|fetch|lwp-download)\b|\bscp\b|/dev/tcp/", _t("T1105", "Ingress Tool Transfer", "Command and Control")),
    (r"\b(ba)?sh\s+-c\b|\|\s*(ba)?sh\b|/bin/(ba)?sh\b", _t("T1059.004", "Unix Shell", "Execution")),
    (r"\bpython[23]?\b|\bperl\b|\bphp\s+-r\b", _t("T1059.006", "Python / Interpreters", "Execution")),
    (r"\buname\b|/proc/cpuinfo|/proc/version|\blscpu\b|\bnproc\b|\bfree\b|/etc/os-release|/etc/issue|\bhostnamectl\b|\bdmidecode\b|\buptime\b", _t("T1082", "System Information Discovery", "Discovery")),
    (r"\bwhoami\b|(^|[;&|\s])id($|[;&|\s])|(^|[;&|\s])w($|[;&|\s])|\bwho\b|\blast\b", _t("T1033", "System Owner/User Discovery", "Discovery")),
    (r"/etc/passwd|/etc/group\b", _t("T1087.001", "Local Account Discovery", "Discovery")),
    (r"/etc/shadow|/etc/gshadow", _t("T1003.008", "/etc/passwd and /etc/shadow", "Credential Access")),
    (r"\bifconfig\b|\bip\s+(a|addr|address|r|route|link)\b|/etc/resolv\.conf|/etc/hosts\b", _t("T1016", "System Network Configuration Discovery", "Discovery")),
    (r"\bnetstat\b|\bss\s+-", _t("T1049", "System Network Connections Discovery", "Discovery")),
    (r"(^|[;&|\s])(ps|top|pgrep)($|[;&|\s])", _t("T1057", "Process Discovery", "Discovery")),
    (r"(^|[;&|\s])(ls|find|locate)($|[;&|\s])", _t("T1083", "File and Directory Discovery", "Discovery")),
    (r"\b(nmap|masscan|zmap|nc\s+-z)\b", _t("T1046", "Network Service Discovery", "Discovery")),
    (r"\barp\b|\bping\b", _t("T1018", "Remote System Discovery", "Discovery")),
    (r"\bchmod\b|\bchattr\b|\bchown\b", _t("T1222.002", "Linux File and Directory Permissions Modification", "Defense Evasion")),
    (r"\bcrontab\b|/etc/cron", _t("T1053.003", "Cron", "Persistence")),
    (r"authorized_keys", _t("T1098.004", "SSH Authorized Keys", "Persistence")),
    (r"\buseradd\b|\badduser\b", _t("T1136.001", "Create Account: Local Account", "Persistence")),
    (r"(^|[;&|\s])passwd\s+\S|\bchpasswd\b|\busermod\b", _t("T1098", "Account Manipulation", "Persistence")),
    (r"systemctl\s+enable|/etc/systemd/system|/etc/init\.d|/etc/rc\.local", _t("T1543.002", "Systemd Service", "Persistence")),
    (r"\bsudo\b|\bsu\s", _t("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation")),
    (r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|\.bash_history", _t("T1070.003", "Clear Command History", "Defense Evasion")),
    (r"\brm\s+-[a-z]*[rf]", _t("T1070.004", "File Deletion", "Defense Evasion")),
    (r"base64\s+(-d|--decode)|\bxxd\s+-r\b|openssl\s+enc\s+-d", _t("T1140", "Deobfuscate/Decode Files or Information", "Defense Evasion")),
    (r"iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+\S*(firewall|apparmor|auditd)|pkill\s+.*(aliyun|qcloud|bcm)", _t("T1562.001", "Disable or Modify Tools", "Defense Evasion")),
    (r"\b(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b|stratum\+tcp|cryptonight|--donate-level", _t("T1496", "Resource Hijacking", "Impact")),
    (r"\bssh\s+\S+@|\bsshpass\b", _t("T1021.004", "Remote Services: SSH", "Lateral Movement")),
    (r"\bnohup\b|\bsetsid\b|\s&\s*$|\bscreen\s+-dm", _t("T1059", "Command and Scripting Interpreter (background)", "Execution")),
    (r"(^|[;&|]\s*)(\./|/tmp/|/dev/shm/|/var/tmp/)\S+", _t("T1204.002", "User Execution: Malicious File (dropped binary)", "Execution")),
    (r"\bkill\s+-9\b|\bpkill\b|\bkillall\b", _t("T1489", "Service Stop", "Impact")),
]

# Lignes de commande Windows (VM leurre Windows, Sysmon événement 1)
WINDOWS_RULES = [
    (r"\b(powershell|pwsh)(\.exe)?\b", _t("T1059.001", "PowerShell", "Execution")),
    (r"\bcmd(\.exe)?\s+/[ck]\b", _t("T1059.003", "Windows Command Shell", "Execution")),
    (r"\b(wscript|cscript)(\.exe)?\b|\.vbs\b|\.js\b", _t("T1059.005", "Visual Basic / JScript", "Execution")),
    (r"\s-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|frombase64string", _t("T1027", "Obfuscated Files or Information", "Defense Evasion")),
    (r"-w(indowstyle)?\s+h(idden)?\b|-nop\b|-noni\b|-ep\s+bypass|-executionpolicy\s+bypass", _t("T1564.003", "Hidden Window", "Defense Evasion")),
    (r"certutil.*-urlcache|certutil.*-decode|bitsadmin.*/transfer|invoke-webrequest|\biwr\b|\bwget\b|\bcurl(\.exe)?\b|downloadstring|downloadfile|net\.webclient|start-bitstransfer", _t("T1105", "Ingress Tool Transfer", "Command and Control")),
    (r"\bmshta(\.exe)?\b", _t("T1218.005", "Mshta", "Defense Evasion")),
    (r"\brundll32(\.exe)?\b", _t("T1218.011", "Rundll32", "Defense Evasion")),
    (r"\bregsvr32(\.exe)?\b", _t("T1218.010", "Regsvr32", "Defense Evasion")),
    (r"\bwhoami\b|\bquery\s+user\b|\bquser\b", _t("T1033", "System Owner/User Discovery", "Discovery")),
    (r"\bsysteminfo\b|\bhostname\b|\bver\b|win32_operatingsystem|get-computerinfo", _t("T1082", "System Information Discovery", "Discovery")),
    (r"\bipconfig\b|\broute\s+print\b|get-netipconfiguration|\bnslookup\b", _t("T1016", "System Network Configuration Discovery", "Discovery")),
    (r"\bnetstat\b|get-nettcpconnection", _t("T1049", "System Network Connections Discovery", "Discovery")),
    (r"\btasklist\b|get-process\b|win32_process\b", _t("T1057", "Process Discovery", "Discovery")),
    (r"\bnet1?(\.exe)?\s+(user|localgroup)\b(?!.*/add)|get-localuser|get-localgroupmember", _t("T1087.001", "Local Account Discovery", "Discovery")),
    (r"\bnet1?(\.exe)?\s+(group|user)\b.*/domain|\bnltest\b", _t("T1087.002", "Domain Account Discovery", "Discovery")),
    (r"\bnet1?(\.exe)?\s+(view|share)\b|\barp\s+-a\b|\bping\b", _t("T1018", "Remote System Discovery", "Discovery")),
    (r"\bnet1?(\.exe)?\s+user\s+\S+\s+\S+.*/add|new-localuser", _t("T1136.001", "Create Account: Local Account", "Persistence")),
    (r"\bnet1?(\.exe)?\s+localgroup\s+\S+.*/add|add-localgroupmember", _t("T1098", "Account Manipulation", "Persistence")),
    (r"\bschtasks(\.exe)?\s+/create|register-scheduledtask", _t("T1053.005", "Scheduled Task", "Persistence")),
    (r"\breg(\.exe)?\s+add\b.*\\(run|runonce)\b|currentversion\\run", _t("T1547.001", "Registry Run Keys / Startup Folder", "Persistence")),
    (r"\bsc(\.exe)?\s+(create|config)\b|new-service\b", _t("T1543.003", "Windows Service", "Persistence")),
    (r"\bwmic(\.exe)?\b|invoke-wmimethod|invoke-cimmethod", _t("T1047", "Windows Management Instrumentation", "Execution")),
    (r"vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled\s+no|shadowcopy\s+delete", _t("T1490", "Inhibit System Recovery", "Impact")),
    (r"wevtutil\s+(cl|clear-log)|clear-eventlog", _t("T1070.001", "Clear Windows Event Logs", "Defense Evasion")),
    (r"set-mppreference.*-disable|add-mppreference.*-exclusion|netsh\s+(adv)?firewall\s+.*(off|disable)|sc\s+stop\s+windefend", _t("T1562.001", "Disable or Modify Tools", "Defense Evasion")),
    (r"mimikatz|sekurlsa|lsadump|procdump.*lsass|comsvcs.*minidump|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)", _t("T1003", "OS Credential Dumping", "Credential Access")),
    (r"\b(xmrig|nbminer|phoenixminer|t-rex)\b|stratum\+tcp|--donate-level", _t("T1496", "Resource Hijacking", "Impact")),
    (r"\bpsexec|\\\\[^\\\s]+\\(admin|c|ipc)\$", _t("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement")),
    (r"\b(del|erase)\s+/[fqs]|remove-item\b.*-force", _t("T1070.004", "File Deletion", "Defense Evasion")),
    (r"\\(appdata\\local\\temp|users\\public|programdata|windows\\temp)\\[^\\\s]+\.(exe|dll|scr|bat|ps1)", _t("T1204.002", "User Execution: Malicious File (dropped binary)", "Execution")),
    (r"\battrib\b.*\+h", _t("T1564.001", "Hidden Files and Directories", "Defense Evasion")),
]

HTTP_RULES = [
    (r"\$\{jndi:", _t("T1190", "Exploit Public-Facing Application (Log4Shell)", "Initial Access")),
    (r"(\.\./|\.\.%2f|%2e%2e/)", _t("T1190", "Exploit Public-Facing Application (Path Traversal)", "Initial Access")),
    (r"union(\s|\+|%20)+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)", _t("T1190", "Exploit Public-Facing Application (SQLi)", "Initial Access")),
    (r"(;|\||`|\$\()\s*(wget|curl|cd|rm|chmod|sh|busybox|tftp)\b", _t("T1190", "Exploit Public-Facing Application (Command Injection)", "Initial Access")),
    (r"eval-stdin\.php|/cgi-bin/|/boaform/|/GponForm/|/setup\.cgi|shell\?|/HNAP1|/vendor/phpunit|/actuator|/solr/", _t("T1190", "Exploit Public-Facing Application (Known CVE probe)", "Initial Access")),
    (r"/\.env|/\.git/|/wp-config|/config\.(php|json|yml)|/\.aws/|/\.ssh/|/backup|\.sql\b", _t("T1552.001", "Unsecured Credentials: Credentials In Files", "Credential Access")),
    (r"<script|onerror=|javascript:", _t("T1189", "Drive-by Compromise (XSS probe)", "Initial Access")),
    (r"\b(wget|curl|tftp)\b\s+\S*https?://", _t("T1105", "Ingress Tool Transfer", "Command and Control")),
]

SCANNER_UA = re.compile(
    r"nmap|nikto|sqlmap|masscan|zgrab|nuclei|gobuster|dirbuster|wpscan|censys|shodan|"
    r"expanse|l9tcpid|odin|python-requests|go-http-client|curl/|wget/|hydra",
    re.I,
)

_SHELL = [(re.compile(p, re.I), t) for p, t in SHELL_RULES]
_HTTP = [(re.compile(p, re.I), t) for p, t in HTTP_RULES]
_WIN = [(re.compile(p, re.I), t) for p, t in WINDOWS_RULES]


def _dedupe(techs):
    seen, out = set(), []
    for t in techs:
        if (t.id, t.name) not in seen:
            seen.add((t.id, t.name))
            out.append(t)
    return out


def classify_command(cmd: str) -> list[Technique]:
    return _dedupe(t for rx, t in _SHELL if rx.search(cmd))


def classify_windows(cmd: str) -> list[Technique]:
    return _dedupe(t for rx, t in _WIN if rx.search(cmd))


def classify_http(method: str, target: str, body: str, user_agent: str) -> list[Technique]:
    blob = f"{target}\n{body}"
    techs = [t for rx, t in _HTTP if rx.search(blob)]
    if user_agent and SCANNER_UA.search(user_agent):
        techs.append(_t("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"))
    if method == "POST" and re.search(r"login|wp-login|admin|signin|auth", target, re.I):
        techs.append(_t("T1110.001", "Brute Force: Password Guessing", "Credential Access"))
    return _dedupe(techs)


BRUTE_FORCE = _t("T1110.001", "Brute Force: Password Guessing", "Credential Access")
VALID_ACCOUNTS = _t("T1078", "Valid Accounts", "Initial Access")

# Index id -> (nom, tactique) pour le dashboard
CATALOG: dict[str, Technique] = {}
for _, t in SHELL_RULES + HTTP_RULES + WINDOWS_RULES:
    CATALOG.setdefault(t.id, t)
for t in (BRUTE_FORCE, VALID_ACCOUNTS, _t("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance")):
    CATALOG.setdefault(t.id, t)
CATALOG["T1190"] = _t("T1190", "Exploit Public-Facing Application", "Initial Access")


def ids(techs: list[Technique]) -> str:
    return ",".join(sorted({t.id for t in techs}))

"""Faux shell bash interactif.

Objectif : paraître crédible assez longtemps pour que l'attaquant (humain ou bot)
révèle ses outils (URLs de téléchargement, scripts, clés SSH, mineurs...) et ses
techniques (commandes). Rien n'est réellement exécuté.
"""
import base64
import binascii
import codecs
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import capture, config
from .fakefs import FakeFS
from .mitre import classify_command

MAX_DEPTH = 4
MAX_SCRIPT_LINES = 300
KNOWN_PATH_DIRS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/")
UNAME = {
    "s": "Linux", "n": None, "r": "5.15.0-91-generic",
    "v": "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "m": "x86_64",
    "p": "x86_64", "i": "x86_64", "o": "GNU/Linux",
}
NOT_FOUND = {"python", "python2", "python3", "perl", "nc", "ncat", "netcat", "nmap", "gcc", "cc",
             "make", "telnet", "masscan", "tftp", "ftpget", "php", "ruby", "java", "docker"}


def _unescape(text: str) -> str:
    """Interprète \\x41, \\n, \\t... comme `echo -e` (utilisé par Mirai pour écrire des binaires)."""
    try:
        return codecs.decode(text.encode("latin-1", "backslashreplace"), "unicode_escape")
    except UnicodeDecodeError:
        return text


@dataclass
class Stage:
    argv: list[str] = field(default_factory=list)
    out: str | None = None
    append: bool = False
    inp: str | None = None
    err_null: bool = False


def parse(line: str) -> list[tuple[str | None, list[Stage]]]:
    """Découpe une ligne en [(opérateur_précédent, pipeline)], gère | ; && || > >> < 2>."""
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=";&|<>")
        lex.whitespace_split = True
        lex.commenters = ""
        tokens = list(lex)
    except ValueError:  # guillemets non fermés
        tokens = line.split()

    seq, op, pipeline, st = [], None, [], Stage()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if tok in (";", "&&", "||", "&", ";;"):
            pipeline.append(st)
            seq.append((op, pipeline))
            op, pipeline, st = (tok if tok in ("&&", "||") else None), [], Stage()
        elif tok in ("|", "|&"):
            pipeline.append(st)
            st = Stage()
        elif tok in (">", ">>", "&>", ">|", "&>>"):
            fd = st.argv.pop() if st.argv and st.argv[-1] in ("1", "2") else "1"
            i += 1
            if fd == "2":
                st.err_null = nxt == "/dev/null"
            elif nxt is not None:
                st.out, st.append = nxt, tok.endswith(">>")
        elif tok in (">&", "<&", "2>&"):
            if st.argv and st.argv[-1] in ("1", "2"):
                st.argv.pop()
            i += 1
        elif tok == "<":
            st.inp = nxt
            i += 1
        else:
            st.argv.append(tok)
        i += 1
    pipeline.append(st)
    seq.append((op, pipeline))
    return [(o, [s for s in p if s.argv]) for o, p in seq if any(s.argv for s in p)]


class FakeShell:
    def __init__(self, store, sid: str, service: str, src_ip: str, username: str = "root"):
        self.store, self.sid, self.service, self.src_ip = store, sid, service, src_ip
        self.user = username or "root"
        self.home = "/root" if self.user == "root" else f"/home/{self.user}"
        self.fs = FakeFS()
        self.fs.mkdir(self.home, parents=True)
        self.cwd = self.home
        self.env = {"HOME": self.home, "USER": self.user, "SHELL": "/bin/bash",
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOSTNAME": config.HOSTNAME, "PWD": self.cwd}
        self.history: list[str] = []
        self.rc = 0
        self.closed = False
        self.handlers = {
            n[4:]: getattr(self, n) for n in dir(self) if n.startswith("cmd_")
        }
        self.handlers.update({"[": self.cmd_true, "test": self.cmd_true, ".": self.cmd_sh,
                              "source": self.cmd_sh, "bash": self.cmd_sh, "dash": self.cmd_sh,
                              "ash": self.cmd_sh, "who": self.cmd_w, "top": self.cmd_ps,
                              "pkill": self.cmd_silent, "killall": self.cmd_silent, "kill": self.cmd_silent,
                              "chown": self.cmd_silent, "chattr": self.cmd_silent, "sleep": self.cmd_silent,
                              "ulimit": self.cmd_silent, "service": self.cmd_silent, "systemctl": self.cmd_silent,
                              "useradd": self.cmd_silent, "adduser": self.cmd_silent, "chpasswd": self.cmd_silent,
                              "usermod": self.cmd_silent, "iptables": self.cmd_silent, "ufw": self.cmd_silent,
                              "setenforce": self.cmd_silent, "sync": self.cmd_silent, "clear": self.cmd_silent,
                              "unset": self.cmd_unset, "logout": self.cmd_exit, "dir": self.cmd_ls,
                              "apt-get": self.cmd_apt})

    # ------------------------------------------------------------------ API
    def prompt(self) -> str:
        cwd = "~" + self.cwd[len(self.home):] if self.cwd.startswith(self.home) else self.cwd
        return f"{self.user}@{config.HOSTNAME}:{cwd}{'#' if self.user == 'root' else '$'} "

    async def execute(self, line: str, depth: int = 0, log_prefix: str | None = "") -> str:
        """Exécute une ligne ; retourne la sortie à afficher (stdout+stderr)."""
        line = line.strip()
        if not line or line.startswith("#") or depth > MAX_DEPTH:
            return ""
        if log_prefix is not None:
            self.store.command(self.sid, self.service, self.src_ip, log_prefix + line, classify_command(line))
        if depth == 0:
            self.history.append(line)
        out = []
        for op, pipeline in parse(line):
            if (op == "&&" and self.rc != 0) or (op == "||" and self.rc == 0):
                continue
            out.append(await self._run_pipeline(pipeline, depth))
            if self.closed:
                break
        return "".join(out)

    def finalize(self) -> None:
        """Fin de session : met en quarantaine les fichiers écrits par l'attaquant."""
        for p in sorted(self.fs.written):
            content = self.fs.files.get(p)
            if content and content.strip():
                try:
                    data = content.encode("latin-1")
                except UnicodeEncodeError:
                    data = content.encode("utf-8")
                capture.save_artifact(self.store, data, self.sid, self.service, self.src_ip, p, "shell-write")
        self.fs.written.clear()

    # ------------------------------------------------------------- moteur
    def _path(self, p: str) -> str:
        return self.fs.resolve(self.cwd, p, self.home)

    def _expand(self, tok: str) -> str:
        if tok.startswith("~"):
            tok = self.home + tok[1:] if tok == "~" or tok.startswith("~/") else tok
        return re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: self.env.get(m.group(1), ""), tok).replace("$?", str(self.rc))

    async def _run_pipeline(self, pipeline: list[Stage], depth: int) -> str:
        data, terminal, rc = "", [], 0
        for st in pipeline:
            stdin = data
            if st.inp:
                stdin = self.fs.read(self._path(st.inp)) or ""
            out, err, rc = await self._run_stage([self._expand(a) for a in st.argv], stdin, depth)
            if err and not st.err_null:
                terminal.append(err)
            if st.out:
                target = self._path(self._expand(st.out))
                if target != "/dev/null" and not self.fs.write(target, out, st.append):
                    terminal.append(f"-bash: {st.out}: No such file or directory\n")
                    rc = 1
                out = ""
            data = out
        self.rc = rc
        terminal.append(data)
        return "".join(terminal)

    async def _run_stage(self, argv: list[str], stdin: str, depth: int):
        while argv and re.match(r"^[A-Za-z_]\w*=", argv[0]):
            k, v = argv.pop(0).split("=", 1)
            self.env[k] = v
        # préfixes transparents
        while argv and argv[0] in ("sudo", "nohup", "nice", "exec", "command", "setsid", "time", "env"):
            argv = argv[1:]
            while argv and argv[0].startswith("-"):
                argv = argv[1:]
        if argv and argv[0] == "timeout" and len(argv) > 2:
            argv = argv[2:]
        if not argv:
            return "", "", 0

        cmd = argv[0]
        name = posixpath.basename(cmd)
        if name == "busybox" and len(argv) > 1:
            applet = argv[1]
            if applet in self.handlers:
                return await self._run_stage(argv[1:], stdin, depth)
            return "", f"{applet}: applet not found\n", 127
        if name == "busybox":
            return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n", "", 0

        # exécution d'un fichier déposé : ./x, /tmp/x
        if "/" in cmd and not cmd.startswith(KNOWN_PATH_DIRS):
            p = self._path(cmd)
            if self.fs.is_file(p):
                content = self.fs.read(p) or ""
                if content.startswith("#!") or not content.startswith("\x7fELF"):
                    return await self.cmd_sh(["sh", cmd] + argv[1:], stdin, depth)
                return "", "", 0  # binaire : "lancé" silencieusement
            if self.fs.is_dir(p):
                return "", f"-bash: {cmd}: Is a directory\n", 126
            return "", f"-bash: {cmd}: No such file or directory\n", 127

        if name in NOT_FOUND:
            return "", f"-bash: {name}: command not found\n", 127
        handler = self.handlers.get(name)
        if handler is None:
            return "", f"-bash: {name}: command not found\n", 127
        return await handler(argv, stdin, depth)

    # -------------------------------------------------------- commandes
    async def cmd_true(self, a, i, d):
        return "", "", 0

    async def cmd_false(self, a, i, d):
        return "", "", 1

    async def cmd_silent(self, a, i, d):
        return "", "", 0

    async def cmd_exit(self, a, i, d):
        self.closed = True
        return "", "", 0

    async def cmd_pwd(self, a, i, d):
        return self.cwd + "\n", "", 0

    async def cmd_cd(self, a, i, d):
        target = self._path(a[1]) if len(a) > 1 and a[1] != "-" else self.home
        if not self.fs.is_dir(target):
            return "", f"-bash: cd: {a[1]}: No such file or directory\n", 1
        self.cwd = self.env["PWD"] = target
        return "", "", 0

    async def cmd_whoami(self, a, i, d):
        return self.user + "\n", "", 0

    async def cmd_id(self, a, i, d):
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n", "", 0
        return f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user}),27(sudo)\n", "", 0

    async def cmd_hostname(self, a, i, d):
        return config.HOSTNAME + "\n", "", 0

    async def cmd_uname(self, a, i, d):
        flags = "".join(x.lstrip("-") for x in a[1:] if x.startswith("-")) or "s"
        if "a" in flags:
            flags = "snrvmpio"
        vals = dict(UNAME, n=config.HOSTNAME)
        return " ".join(vals[f] for f in "snrvmpio" if f in flags) + "\n", "", 0

    async def cmd_uptime(self, a, i, d):
        t = datetime.now(timezone.utc).strftime("%H:%M:%S")
        return f" {t} up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n", "", 0

    async def cmd_w(self, a, i, d):
        up, _, _ = await self.cmd_uptime(a, i, d)
        return (up + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.user:<8} pts/0    {self.src_ip:<16} 10:02    0.00s  0.02s  0.00s w\n"), "", 0

    async def cmd_ps(self, a, i, d):
        return ("    PID TTY          TIME CMD\n"
                "      1 ?        00:00:12 systemd\n"
                "    612 ?        00:00:03 sshd\n"
                "    845 ?        00:01:44 mysqld\n"
                "    903 ?        00:00:09 apache2\n"
                "   2231 pts/0    00:00:00 bash\n"
                "   2298 pts/0    00:00:00 ps\n"), "", 0

    async def cmd_free(self, a, i, d):
        return ("               total        used        free      shared  buff/cache   available\n"
                "Mem:         7940MB      2716MB       891MB        42MB      4332MB      5004MB\n"
                "Swap:        2047MB         0MB      2047MB\n"), "", 0

    async def cmd_nproc(self, a, i, d):
        return "4\n", "", 0

    async def cmd_lscpu(self, a, i, d):
        return ("Architecture:            x86_64\nCPU(s):                  4\n"
                "Model name:              Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz\n"
                "Hypervisor vendor:       KVM\n"), "", 0

    async def cmd_df(self, a, i, d):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        79G   23G   56G  30% /\n"
                "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"), "", 0

    async def cmd_ifconfig(self, a, i, d):
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 10.0.0.12  netmask 255.255.255.0  broadcast 10.0.0.255\n"
                "        ether 52:54:00:3a:1c:7e  txqueuelen 1000  (Ethernet)\n\n"
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"), "", 0

    async def cmd_ip(self, a, i, d):
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"
                "    link/ether 52:54:00:3a:1c:7e brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.0.0.12/24 brd 10.0.0.255 scope global eth0\n"), "", 0

    async def cmd_history(self, a, i, d):
        return "".join(f"{n:5d}  {c}\n" for n, c in enumerate(self.history, 1)), "", 0

    async def cmd_echo(self, a, i, d):
        args, newline, escapes = a[1:], True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            escapes = escapes or "e" in args[0]
            args = args[1:]
        text = " ".join(args)
        if escapes:
            text = _unescape(text)
        return text + ("\n" if newline else ""), "", 0

    async def cmd_printf(self, a, i, d):
        if len(a) < 2:
            return "", "", 0
        fmt = _unescape(a[1])
        for arg in a[2:]:
            fmt = re.sub(r"%[sdb]", lambda _m, v=arg: v, fmt, count=1)
        return fmt, "", 0

    async def cmd_cat(self, a, i, d):
        paths = [x for x in a[1:] if not x.startswith("-") or x == "-"]
        if not paths:
            return i, "", 0
        out, err = [], []
        for p in paths:
            if p == "-":
                out.append(i)
                continue
            fp = self._path(p)
            if self.fs.is_dir(fp):
                err.append(f"cat: {p}: Is a directory\n")
            elif self.fs.is_file(fp):
                c = self.fs.read(fp)
                out.append("" if c.startswith("\x7fELF") else c)
            else:
                err.append(f"cat: {p}: No such file or directory\n")
        return "".join(out), "".join(err), 1 if err else 0

    async def cmd_ls(self, a, i, d):
        opts = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        targets = [x for x in a[1:] if not x.startswith("-")] or ["."]
        out, err = [], []
        for t in targets:
            p = self._path(t)
            if self.fs.is_file(p):
                names = [t]
            elif self.fs.is_dir(p):
                names = self.fs.listdir(p)
                if "a" in opts:
                    names = [".", ".."] + names
                else:
                    names = [n for n in names if not n.startswith(".")]
            else:
                err.append(f"ls: cannot access '{t}': No such file or directory\n")
                continue
            if len(targets) > 1:
                out.append(f"{t}:\n")
            if "l" in opts:
                out.append(f"total {len(names) * 4}\n")
                for n in names:
                    full = posixpath.join(p, n) if self.fs.is_dir(p) else p
                    isdir = self.fs.is_dir(full) or n in (".", "..")
                    size = 4096 if isdir else len(self.fs.files.get(full, "")) or 18432
                    perm = "drwxr-xr-x" if isdir else "-rwxr-xr-x" if full.startswith(("/bin", "/usr/bin")) else "-rw-r--r--"
                    out.append(f"{perm} {2 if isdir else 1} root root {size:>6} Oct 28 09:14 {n}\n")
            elif names:
                out.append("  ".join(names) + "\n")
        return "".join(out), "".join(err), 1 if err else 0

    async def cmd_mkdir(self, a, i, d):
        parents = "-p" in a
        for x in (y for y in a[1:] if not y.startswith("-")):
            if not self.fs.mkdir(self._path(x), parents) and not parents:
                return "", f"mkdir: cannot create directory '{x}': No such file or directory\n", 1
        return "", "", 0

    async def cmd_touch(self, a, i, d):
        for x in (y for y in a[1:] if not y.startswith("-")):
            p = self._path(x)
            if not self.fs.is_file(p):
                self.fs.write(p, "")
        return "", "", 0

    async def cmd_rm(self, a, i, d):
        for x in (y for y in a[1:] if not y.startswith("-")):
            self.fs.remove(self._path(x))
        return "", "", 0

    async def cmd_cp(self, a, i, d):
        args = [x for x in a[1:] if not x.startswith("-")]
        if len(args) == 2 and self.fs.is_file(self._path(args[0])):
            dst = self._path(args[1])
            if self.fs.is_dir(dst):
                dst = posixpath.join(dst, posixpath.basename(args[0]))
            self.fs.write(dst, self.fs.read(self._path(args[0])))
        return "", "", 0

    async def cmd_mv(self, a, i, d):
        out = await self.cmd_cp(a, i, d)
        args = [x for x in a[1:] if not x.startswith("-")]
        if len(args) == 2:
            self.fs.remove(self._path(args[0]))
        return out

    async def cmd_chmod(self, a, i, d):
        return "", "", 0

    async def cmd_export(self, a, i, d):
        for x in a[1:]:
            if "=" in x:
                k, v = x.split("=", 1)
                self.env[k] = v
        return "", "", 0

    async def cmd_unset(self, a, i, d):
        for x in a[1:]:
            self.env.pop(x, None)
        return "", "", 0

    async def cmd_which(self, a, i, d):
        out = []
        for x in a[1:]:
            if x in self.handlers and x not in NOT_FOUND:
                out.append(f"/usr/bin/{x}\n")
        return "".join(out), "", 0 if out else 1

    async def cmd_type(self, a, i, d):
        return "".join(f"{x} is /usr/bin/{x}\n" for x in a[1:] if x in self.handlers), "", 0

    async def cmd_grep(self, a, i, d):
        opts = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        rest = [x for x in a[1:] if not x.startswith("-")]
        if not rest:
            return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
        pat, files = rest[0], rest[1:]
        text = "".join(self.fs.read(self._path(f)) or "" for f in files) if files else i
        flags = re.I if "i" in opts else 0
        try:
            rx = re.compile(pat, flags)
        except re.error:
            rx = re.compile(re.escape(pat), flags)
        lines = [ln for ln in text.splitlines(True) if bool(rx.search(ln)) != ("v" in opts)]
        if "c" in opts:
            return f"{len(lines)}\n", "", 0
        return "".join(lines), "", 0 if lines else 1

    async def cmd_wc(self, a, i, d):
        text = "".join(self.fs.read(self._path(f)) or "" for f in a[1:] if not f.startswith("-")) or i
        if "-l" in a:
            return f"{text.count(chr(10))}\n", "", 0
        return f"{text.count(chr(10))} {len(text.split())} {len(text)}\n", "", 0

    async def _head_tail(self, a, i, tail):
        n, files, it = 10, [], iter(a[1:])
        for x in it:
            if x in ("-n", "-c"):
                v = next(it, "10")
                n = int(v) if v.isdigit() else 10
            elif re.fullmatch(r"-n?\d+", x):
                n = int(x.lstrip("-n"))
            elif not x.startswith("-"):
                files.append(x)
        text = "".join(self.fs.read(self._path(f)) or "" for f in files) if files else i
        lines = text.splitlines(True)
        return "".join(lines[-n:] if tail else lines[:n]), "", 0

    async def cmd_head(self, a, i, d):
        return await self._head_tail(a, i, False)

    async def cmd_tail(self, a, i, d):
        return await self._head_tail(a, i, True)

    async def cmd_base64(self, a, i, d):
        files = [x for x in a[1:] if not x.startswith("-")]
        data = self.fs.read(self._path(files[0])) if files else i
        if data is None:
            return "", f"base64: {files[0]}: No such file or directory\n", 1
        if "-d" in a or "--decode" in a:
            try:
                return base64.b64decode(re.sub(r"\s", "", data) + "===").decode("latin-1"), "", 0
            except (binascii.Error, ValueError):
                return "", "base64: invalid input\n", 1
        return base64.b64encode(data.encode("latin-1", "replace")).decode() + "\n", "", 0

    async def cmd_crontab(self, a, i, d):
        if "-l" in a:
            return "", f"no crontab for {self.user}\n", 1
        if "-r" in a:
            return "", "", 0
        src = [x for x in a[1:] if not x.startswith("-")]
        content = i if (not src or src[0] == "-") else (self.fs.read(self._path(src[0])) or "")
        if content.strip():
            self.fs.mkdir("/var/spool/cron/crontabs", parents=True)
            self.fs.write(f"/var/spool/cron/crontabs/{self.user}", content)
        return "", "", 0

    async def cmd_passwd(self, a, i, d):
        return "passwd: password updated successfully\n", "", 0

    async def cmd_apt(self, a, i, d):
        return "Reading package lists... Done\nBuilding dependency tree... Done\n", \
               f"E: Unable to locate package {a[-1]}\n", 100

    cmd_yum = cmd_apt

    async def cmd_sh(self, a, i, d):
        """sh -c "..." | sh script.sh | ... | sh  (exécute aussi les scripts téléchargés)."""
        args = a[1:]
        if "-c" in args:
            idx = args.index("-c")
            if idx + 1 < len(args):
                return await self._capture(args[idx + 1], d + 1, None)
            return "", f"{a[0]}: -c: option requires an argument\n", 2
        files = [x for x in args if not x.startswith("-")]
        if files:
            p = self._path(files[0])
            content = self.fs.read(p)
            if content is None:
                return "", f"{a[0]}: {files[0]}: No such file or directory\n", 127
            return await self._capture(content, d + 1, f"[script {files[0]}] ")
        if i:
            return await self._capture(i, d + 1, "[piped] ")
        return "", "", 0

    async def _capture(self, script: str, depth: int, prefix):
        out = []
        for n, line in enumerate(script.splitlines()):
            if n >= MAX_SCRIPT_LINES or self.closed:
                break
            out.append(await self.execute(line, depth, prefix))
        return "".join(out), "", self.rc

    async def cmd_wget(self, a, i, d):
        return await self._fetch(a, d, curl=False)

    async def cmd_curl(self, a, i, d):
        return await self._fetch(a, d, curl=True)

    async def _fetch(self, a, d, curl: bool):
        url, outfile, it = None, None, iter(a[1:])
        for x in it:
            if x.startswith(("--output-document=", "--output=")):
                outfile = x.split("=", 1)[1]
            elif x in ("--output", "--output-document"):
                outfile = next(it, None)
            elif curl and x == "--remote-name":
                outfile = "__remote__"
            elif curl and re.fullmatch(r"-[a-zA-Z]*O", x):      # curl -O / -sO
                outfile = "__remote__"
            elif re.fullmatch(r"-[a-zA-Z]*o", x) if curl else re.fullmatch(r"-[a-zA-Z]*O", x):
                outfile = next(it, None)                       # curl -o f / wget -O f / -qO f
            elif not curl and re.fullmatch(r"-[a-zA-Z]*O-", x):  # wget -qO-
                outfile = "-"
            elif x.startswith("-"):
                continue
            elif url is None:
                url = x
        if not url:
            return "", f"{a[0]}: missing URL\n", 1
        if "://" not in url:
            url = "http://" + url
        name = posixpath.basename(urlparse(url).path) or "index.html"
        if outfile == "__remote__":
            outfile = name
        to_stdout = outfile == "-" or (curl and outfile is None)
        if outfile is None:
            outfile = name

        sha = await capture.download(self.store, url, self.sid, self.service, self.src_ip)
        data = capture.read_artifact(sha) if sha else None
        host = urlparse(url).hostname or url
        if data is None:
            if curl:
                return "", f"curl: (7) Failed to connect to {host} port 80 after 3021 ms: Connection refused\n", 7
            return "", (f"--{datetime.now():%Y-%m-%d %H:%M:%S}--  {url}\n"
                        f"Resolving {host} ({host})... failed: Connection refused.\n"), 4
        text = data.decode("latin-1")
        if to_stdout:
            return text, "", 0
        self.fs.write(self._path(outfile), text)
        if curl:
            return "", "", 0
        return "", (f"--{datetime.now():%Y-%m-%d %H:%M:%S}--  {url}\n"
                    f"Connecting to {host}:80... connected.\n"
                    f"HTTP request sent, awaiting response... 200 OK\n"
                    f"Length: {len(data)}\nSaving to: '{outfile}'\n\n"
                    f"{outfile:<20}100%[===================>] {len(data):>8}  --.-KB/s    in 0.1s\n\n"
                    f"'{outfile}' saved [{len(data)}/{len(data)}]\n\n"), 0

"""Système de fichiers fictif (en mémoire, propre à chaque session)."""
import posixpath

from . import config

BIN_NAMES = [
    "bash", "sh", "dash", "ls", "cat", "cp", "mv", "rm", "mkdir", "chmod", "chown", "echo",
    "ps", "kill", "grep", "uname", "hostname", "sleep", "busybox", "mount", "ping", "su",
]
USR_BIN_NAMES = [
    "wget", "curl", "id", "whoami", "uptime", "free", "nproc", "head", "tail", "wc",
    "base64", "crontab", "passwd", "sudo", "nohup", "top", "w", "who", "which", "lscpu", "scp", "ssh",
]

BASE_DIRS = {
    "/", "/bin", "/boot", "/dev", "/dev/shm", "/etc", "/etc/ssh", "/etc/cron.d", "/home",
    "/home/ubuntu", "/lib", "/media", "/mnt", "/opt", "/proc", "/root", "/root/.ssh", "/run",
    "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/sbin", "/usr/local",
    "/usr/local/bin", "/var", "/var/log", "/var/tmp", "/var/www", "/var/www/html", "/var/backups",
}


def _base_files() -> dict[str, str]:
    h = config.HOSTNAME
    files = {
        "/etc/hostname": f"{h}\n",
        "/etc/issue": "Ubuntu 22.04.3 LTS \\n \\l\n\n",
        "/etc/os-release": (
            'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
            'VERSION="22.04.3 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n'
        ),
        "/etc/passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
            "mysql:x:114:120:MySQL Server,,,:/nonexistent:/bin/false\n"
            "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        ),
        "/etc/shadow": (
            "root:$6$Vq3rTz1N$9yQ8mXz0eW1pL4kJ7hG2fD5sA8cV6bN3mQ0wE9rT2yU1iO4pL7kJ5hG8fD2sA1cV9bN6mQ3wE0rT:19650:0:99999:7:::\n"
            "ubuntu:$6$Hn2kLp9Q$3mN8bV5cX2zL7kJ4hG1fD9sA6pO3iU0yT7rE4wQ1aS8dF5gH2jK9lZ6xC3vB0nM7qW4eR1tY8uI:19650:0:99999:7:::\n"
        ),
        "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
        "/etc/hosts": f"127.0.0.1 localhost\n127.0.1.1 {h}\n",
        "/etc/crontab": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n",
        "/proc/version": "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n",
        "/proc/cpuinfo": "".join(
            f"processor\t: {i}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\n"
            f"model name\t: Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz\ncpu MHz\t\t: 2399.998\n"
            f"cache size\t: 28160 KB\ncpu cores\t: 4\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx2 avx512f\n\n"
            for i in range(4)
        ),
        "/proc/meminfo": "MemTotal:        8131468 kB\nMemFree:          912344 kB\nMemAvailable:    5124680 kB\n",
        "/root/.bash_history": "",
        "/root/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n",
        "/root/.ssh/authorized_keys": "",
        "/home/ubuntu/.bashrc": "# ~/.bashrc\n",
        "/var/www/html/index.html": "<html><body><h1>It works!</h1></body></html>\n",
        "/var/backups/db_backup.sql.gz": "\x1f\x8b\x08\x00",  # leurre
        "/var/log/auth.log": "",
    }
    for b in BIN_NAMES:
        files[f"/bin/{b}"] = "\x7fELF"
    for b in USR_BIN_NAMES:
        files[f"/usr/bin/{b}"] = "\x7fELF"
    return files


class FakeFS:
    def __init__(self):
        self.dirs = set(BASE_DIRS)
        self.files = _base_files()
        self.written: set[str] = set()  # fichiers créés/modifiés par l'attaquant

    @staticmethod
    def resolve(cwd: str, path: str, home: str = "/root") -> str:
        if path == "~" or path.startswith("~/"):
            path = home + path[1:]
        p = posixpath.normpath(posixpath.join(cwd, path))
        if p.startswith("//"):
            p = "/" + p.lstrip("/")
        return p

    def is_dir(self, p: str) -> bool:
        return p in self.dirs

    def is_file(self, p: str) -> bool:
        return p in self.files

    def exists(self, p: str) -> bool:
        return p in self.dirs or p in self.files

    def listdir(self, p: str) -> list[str]:
        out = set()
        for item in list(self.dirs) + list(self.files):
            if item != p and posixpath.dirname(item) == p:
                out.add(posixpath.basename(item))
        return sorted(out)

    def read(self, p: str) -> str | None:
        return self.files.get(p)

    def write(self, p: str, data: str, append: bool = False) -> bool:
        if not self.is_dir(posixpath.dirname(p)) or self.is_dir(p):
            return False
        self.files[p] = (self.files.get(p, "") + data) if append else data
        self.written.add(p)
        return True

    def mkdir(self, p: str, parents: bool = False) -> bool:
        parent = posixpath.dirname(p)
        if not self.is_dir(parent):
            if not parents:
                return False
            self.mkdir(parent, parents=True)
        self.dirs.add(p)
        return True

    def remove(self, p: str) -> bool:
        if p in self.files:
            del self.files[p]
            return True
        if p in self.dirs and p != "/":
            self.dirs = {d for d in self.dirs if d != p and not d.startswith(p + "/")}
            self.files = {f: c for f, c in self.files.items() if not f.startswith(p + "/")}
            return True
        return False

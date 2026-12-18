#!/usr/bin/env python3
"""Простой сканер вредоносных программ для Windows.

Что делает:
  1. Собирает запущенные процессы, автозагрузку и файлы в «опасных» папках.
  2. Отсеивает файлы с действительной цифровой подписью.
  3. Проверяет файлы по базе хешей и правилам YARA.
  4. Ищет в памяти процессов внедрённый код.
  5. Начисляет баллы за подозрительные признаки.
  6. Самые сомнительные файлы проверяет по хешу на VirusTotal.
  7. Сохраняет понятный отчёт в HTML.

Ничего не удаляет. Запускать от имени администратора.
"""
import datetime
import hashlib
import html
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from . import common
from .common import IS_WIN
from . import verdict_cache
from . import imphash_db

try:
    import psutil
except ImportError:
    sys.exit("Не установлена библиотека psutil. Выполните: pip install -r requirements.txt")

try:
    import pefile
except ImportError:
    pefile = None

if IS_WIN:
    import winreg
    from . import winmem

VERSION = common.__version__
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_REGION_SCAN = 16 * 1024 * 1024
MAX_PROC_SCAN = 128 * 1024 * 1024

PE_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".drv", ".msi", ".efi"}
SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar"}
DOC_LIKE_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg",
                ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".log", ".ini", ".csv"}
SKIP_DIR_NAMES = {"node_modules", ".git", "__pycache__", "cache", "code cache", "gpucache",
                  "service worker", "cachestorage", "shadercache", "dawncache", "grshadercache"}

SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "rundll32.exe", "conhost.exe",
    "sihost.exe", "ctfmon.exe", "dwm.exe", "fontdrvhost.exe", "runtimebroker.exe",
    "searchindexer.exe", "taskmgr.exe", "regsvr32.exe", "cmd.exe", "powershell.exe",
    "wmiprvse.exe", "audiodg.exe", "lsm.exe", "userinit.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "explorer.exe", "msiexec.exe", "taskhost.exe", "smartscreen.exe",
}
INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "java.exe", "javaw.exe", "python.exe",
                "pythonw.exe", "node.exe", "conhost.exe", "msiexec.exe"}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
                  "mspub.exe", "onenote.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe"}
SHELL_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                  "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
# Процессы с JIT-компиляцией: исполняемая частная память у них нормальна.
JIT_PROCS = {"chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "browser.exe", "brave.exe",
             "vivaldi.exe", "yandex.exe", "discord.exe", "teams.exe", "ms-teams.exe", "slack.exe",
             "code.exe", "java.exe", "javaw.exe", "node.exe", "powershell.exe", "pwsh.exe",
             "dotnet.exe", "msedgewebview2.exe", "spotify.exe", "telegram.exe", "steam.exe",
             "steamwebhelper.exe", "zoom.exe", "obs64.exe", "devenv.exe", "rider64.exe",
             "idea64.exe", "pycharm64.exe", "searchhost.exe", "widgets.exe", "phoneexperiencehost.exe"}
# Антивирусы держат в памяти свои сигнатуры — их память не сканируем, иначе будут ложные срабатывания.
AV_PROCS = {"msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
            "dwservice.exe", "dwengine.exe", "dwscanner.exe", "dwarkdaemon.exe", "dwnetfilter.exe",
            "spideragent.exe", "frwl_svc.exe", "dwantispam.exe", "dwwatcher.exe", "avp.exe", "avpui.exe",
            "kavfs.exe", "ekrn.exe", "egui.exe", "avastsvc.exe", "avgsvc.exe", "mbamservice.exe",
            "mbam.exe", "bdservicehost.exe", "mcshield.exe", "csfalconservice.exe",
            "sentinelagent.exe", "clamd.exe", "clamscan.exe", "savservice.exe", "ccsvchst.exe"}
SKIP_PROC_NAMES = {"system", "system idle process", "registry", "memory compression",
                   "secure system", "memcompression"}

CMD_PATTERNS = [
    (r"\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", 35,
     "PowerShell запускается с закодированной командой"),
    (r"frombase64string", 20, "Команда раскодирует данные из Base64"),
    (r"\b(iex|invoke-expression)\b", 20, "PowerShell выполняет код из строки (Invoke-Expression)"),
    (r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient",
     25, "Команда что-то скачивает из интернета"),
    (r"\s-w(indowstyle)?\s+h(idden)?\b", 15, "Окно запуска скрыто"),
    (r"mshta(\.exe)?\W+[\"']?(https?:|javascript:|vbscript:)", 40,
     "mshta запускает скрипт из интернета или встроенный в команду код"),
    (r"regsvr32.*/i:\s*https?:", 40, "regsvr32 загружает скрипт из интернета"),
    (r"rundll32(\.exe)?\W+[^,]*[\\/](appdata|temp|programdata|users[\\/]public)[\\/]", 25,
     "rundll32 запускает библиотеку из пользовательской папки"),
    (r"certutil.*-(urlcache|decode)", 30, "certutil используется для скачивания или раскодирования"),
    (r"bitsadmin.*/transfer", 25, "bitsadmin скачивает файл"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", 20, "В команде адрес сервера в виде IP-адреса"),
    (r"-executionpolicy\s+bypass|-ep\s+bypass", 10, "Отключена проверка политики запуска скриптов"),
]
CMD_RE = [(re.compile(p, re.I), pts, txt) for p, pts, txt in CMD_PATTERNS]
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|zip|rar|7z|mp3|mp4|avi)\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$",
    re.I)


def log(msg=""):
    print(msg, flush=True)


def levenshtein1(a, b):
    """True, если строки отличаются ровно одной правкой."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        # перестановка соседних букв: svhcost
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if b[:i] + b[i + 1:] == a:
            return True
    return False


# ---------------------------------------------------------------------------
# Пути и места
# ---------------------------------------------------------------------------

class Places:
    def __init__(self):
        env = os.environ
        if IS_WIN:
            self.windir = env.get("SystemRoot", r"C:\Windows")
            drive = env.get("SystemDrive", "C:") + "\\"
            self.users = os.path.join(drive, "Users")
            self.programdata = env.get("ProgramData", os.path.join(drive, "ProgramData"))
            self.progfiles = [p for p in (env.get("ProgramFiles"), env.get("ProgramFiles(x86)"),
                                          env.get("ProgramW6432")) if p]
            self.recycle = os.path.join(drive, "$Recycle.Bin")
        else:
            self.windir = "/nonexistent-windows"
            self.users = "/home"
            self.programdata = "/opt"
            self.progfiles = ["/usr"]
            self.recycle = "/nonexistent-recycle"
        # Свои папки не сканируем: в базе правил лежат образцы вредоносного кода.
        self.own = [self.k(common.DATA_DIR), self.k(common.PKG_DIR)]

    def is_own(self, key):
        return any(key == o or key.startswith(o + "/") for o in self.own)

    @staticmethod
    def k(path):
        return os.path.abspath(path).lower().replace("\\", "/").rstrip("/")

    def under(self, key, base):
        b = self.k(base)
        return key == b or key.startswith(b + "/")

    def tags(self, path):
        key = self.k(path)
        parent = key.rsplit("/", 1)[0]
        t = set()
        if self.under(key, self.windir):
            t.add("windows")
        if any(self.under(key, p) for p in self.progfiles):
            t.add("programfiles")
        if "/appdata/local/temp/" in key + "/" or self.under(key, os.path.join(self.windir, "Temp")) \
                or (not IS_WIN and key.startswith("/tmp/")):
            t.add("temp")
        if self.under(key, self.recycle):
            t.add("recycle")
        if self.under(key, os.path.join(self.users, "Public")):
            t.add("public")
        if "/downloads/" in key:
            t.add("downloads")
        if "/desktop/" in key:
            t.add("desktop")
        if "/start menu/programs/startup/" in key:
            t.add("startup")
        if "/appdata/" in key:
            t.add("appdata")
        if parent.endswith("/appdata/roaming") or parent.endswith("/appdata/local") \
                or parent.endswith("/appdata/locallow"):
            t.add("appdata_root")
        if self.under(key, self.programdata):
            t.add("programdata")
            if parent == self.k(self.programdata):
                t.add("programdata_root")
        return t

    def user_profiles(self):
        out = []
        try:
            for name in os.listdir(self.users):
                if name.lower() in ("default", "default user", "all users", "public", "defaultapppool"):
                    continue
                p = os.path.join(self.users, name)
                if os.path.isdir(p) and not os.path.islink(p):
                    out.append(p)
        except OSError:
            pass
        if not IS_WIN:
            out.append(os.path.expanduser("~"))
        return sorted(set(out))


RISKY_TAGS = {"temp", "public", "recycle", "downloads", "desktop", "appdata_root", "programdata_root", "startup"}


# ---------------------------------------------------------------------------
# Модель данных
# ---------------------------------------------------------------------------

class FileInfo:
    def __init__(self, path, places):
        self.path = path
        self.key = Places.k(path)
        self.name = os.path.basename(path)
        self.ext = os.path.splitext(self.name)[1].lower()
        self.exists = os.path.isfile(path)
        self.tags = places.tags(path) if self.exists else set()
        self.contexts = []
        self.reasons = {}
        self.sha256 = None
        self.size = None
        self.is_pe = None
        self.hidden = False
        self.sig_status = None
        self.signer = ""
        self.motw = False
        self.is_archive = common.is_archive(path)
        self.infostealer_flag = False
        self.yara = []
        self.vt = None
        self.opentip = None
        self.error = None
        self.imphash = ""
        self.lock = threading.Lock()

    def add(self, points, text):
        with self.lock:
            if text not in self.reasons or abs(self.reasons[text]) < abs(points):
                self.reasons[text] = points

    def context(self, text):
        if text not in self.contexts:
            self.contexts.append(text)

    @property
    def score(self):
        s = max(0, sum(self.reasons.values()))
        try:
            if getattr(self, 'sig_status', None) == 'Valid' and getattr(self, 'reasons', None) is not None:
                _ctx = json.dumps(getattr(self, 'contexts', None) or []) + ' ' + ' '.join(list(self.reasons.keys()))
                _strong = [k in _ctx for k in ['-enc', 'IEX', 'certutil -urlcache', 'download-and-run', 'rundll32 \\\\', 'regsvr32 /i:http']]
                if any(_strong):
                    s = s
                elif any(k in _ctx for k in ['signed-but-strong']):
                    s = min(s, 40)
                else:
                    s = min(s, 40)
        except Exception:
            pass
        return s

    @property
    def signed_ok(self):
        return self.sig_status == "Valid"

    @property
    def is_executable(self):
        return self.is_pe or self.ext in PE_EXT


class ProcInfo:
    def __init__(self, pid, name, exe, cmdline, ppid, username):
        self.pid = pid
        self.name = name or ""
        self.exe = exe or ""
        self.cmdline = cmdline or ""
        self.ppid = ppid
        self.parent_name = ""
        self.username = username or ""
        self.remotes = []
        self.reasons = {}
        self.yara = []
        self.memory_note = ""
        self.file = None

    def add(self, points, text):
        if text not in self.reasons or abs(self.reasons[text]) < abs(points):
            self.reasons[text] = points

    @property
    def score(self):
        return max(0, sum(self.reasons.values()))


def level(score):
    if score >= 80:
        return "danger", "Опасно"
    if score >= 40:
        return "warn", "Подозрительно"
    if score >= 20:
        return "info", "Стоит проверить"
    return None, None


# ---------------------------------------------------------------------------
# PowerShell-помощники (подписи и ярлыки)
# ---------------------------------------------------------------------------

PS_SIGNATURES = r"""
param([string]$In, [string]$Out)
$ErrorActionPreference = 'SilentlyContinue'
$res = New-Object System.Collections.Generic.List[object]
foreach ($p in [System.IO.File]::ReadAllLines($In, [System.Text.Encoding]::UTF8)) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $st = 'Error'; $n = ''
  if ($s) { $st = [string]$s.Status; if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject } }
  $res.Add([pscustomobject]@{ p = $p; s = $st; n = $n })
}
[System.IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $res.ToArray() -Compress -Depth 3), [System.Text.Encoding]::UTF8)
"""

PS_SHORTCUTS = r"""
param([string]$In, [string]$Out)
$ErrorActionPreference = 'SilentlyContinue'
$sh = New-Object -ComObject WScript.Shell
$res = New-Object System.Collections.Generic.List[object]
foreach ($p in [System.IO.File]::ReadAllLines($In, [System.Text.Encoding]::UTF8)) {
  if (-not $p) { continue }
  $l = $sh.CreateShortcut($p)
  $res.Add([pscustomobject]@{ p = $p; t = [string]$l.TargetPath; a = [string]$l.Arguments })
}
[System.IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $res.ToArray() -Compress -Depth 3), [System.Text.Encoding]::UTF8)
"""


def run_powershell(script, lines, chunk=300, timeout=900):
    results = []
    if not lines:
        return results
    tmp = tempfile.mkdtemp(prefix="scan_ps_")
    try:
        sp = os.path.join(tmp, "s.ps1")
        with open(sp, "w", encoding="utf-8-sig") as f:
            f.write(script)
        for i in range(0, len(lines), chunk):
            inp = os.path.join(tmp, f"in{i}.txt")
            out = os.path.join(tmp, f"out{i}.json")
            with open(inp, "w", encoding="utf-8") as f:
                f.write("\n".join(lines[i:i + chunk]))
            try:
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                "-File", sp, "-In", inp, "-Out", out],
                               capture_output=True, timeout=timeout,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                with open(out, encoding="utf-8-sig") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    data = [data]
                results.extend(data or [])
            except Exception as e:
                log(f"[!] PowerShell не ответил для части файлов: {e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return results


# ---------------------------------------------------------------------------
# Разбор командных строк
# ---------------------------------------------------------------------------

class CommandParser:
    def __init__(self, places):
        self.places = places

    def expand(self, s):
        s = os.path.expandvars(s.strip())
        if IS_WIN:
            low = s.lower()
            if low.startswith("\\??\\"):
                s = s[4:]
            elif low.startswith("\\systemroot\\"):
                s = os.path.join(self.places.windir, s[12:])
            elif low.startswith("system32\\"):
                s = os.path.join(self.places.windir, s)
        return s

    def resolve(self, exe):
        exe = exe.strip().strip('"')
        if not exe:
            return None
        if os.path.isabs(exe):
            if os.path.isfile(exe):
                return exe
            if os.path.isfile(exe + ".exe"):
                return exe + ".exe"
            return exe
        found = shutil.which(exe)
        if found:
            return found
        if IS_WIN:
            for d in ("System32", "SysWOW64", ""):
                for cand in (exe, exe + ".exe"):
                    p = os.path.join(self.places.windir, d, cand)
                    if os.path.isfile(p):
                        return p
        return exe

    def split(self, cmd):
        """Возвращает (путь к программе, остаток командной строки)."""
        cmd = self.expand(cmd or "")
        if not cmd:
            return None, ""
        if cmd.startswith('"'):
            end = cmd.find('"', 1)
            exe = cmd[1:end] if end > 0 else cmd[1:]
            rest = cmd[end + 1:] if end > 0 else ""
        else:
            parts = cmd.split(" ")
            exe, rest = parts[0], " ".join(parts[1:])
            for i in range(min(len(parts), 30), 0, -1):
                cand = " ".join(parts[:i])
                if os.path.isfile(cand) or os.path.isfile(cand + ".exe"):
                    exe, rest = cand, " ".join(parts[i:])
                    break
        return self.resolve(exe), rest.strip()

    def arg_files(self, rest):
        """Ищет в аргументах пути к существующим скриптам и библиотекам."""
        found = []
        for m in re.finditer(r'"([^"]+)"|(\S+)', rest or ""):
            tok = (m.group(1) or m.group(2) or "").strip()
            tok = tok.split(",")[0].strip("'\"")
            if tok.startswith(("/", "-")) and not os.path.isabs(tok):
                continue
            tok = self.expand(tok)
            ext = os.path.splitext(tok)[1].lower()
            if ext in PE_EXT or ext in SCRIPT_EXT:
                if os.path.isfile(tok):
                    found.append(tok)
        return found


def motw_of(path):
    """Mark-of-the-Web: читает ADS `Zone.Identifier` (COM-free, только чтение).

    ZoneId=3/4 или HostUrl/ReferrerUrl → (True, detail); ошибки/нет ADS → (False, "").
    """
    try:
        ads = path + ":Zone.Identifier"
        if not os.path.isfile(ads):
            return False, ""
        txt = open(ads, encoding="utf-8", errors="replace").read()
    except Exception:
        return False, ""
    zone = re.search(r"ZoneId\s*=\s*(\d+)", txt)
    has_url = bool(re.search(r"HostUrl\s*=|ReferrerUrl\s*=", txt))
    if (zone and zone.group(1) in ("3", "4")) or has_url:
        return True, f"Mark-of-the-Web: файл помечен как загруженный из интернета (ZoneId={zone.group(1) if zone else 'n/a'}{', HostUrl/ReferrerUrl' if has_url else ''})"
    return False, ""


def lnk_target_of(path):
    """COM-free .lnk target: GUID-чек заголовка + strings/utf-16 fallback (не полный ShellLink parse — граница честно).

    Возвращает путь цели ярлыка или "".
    """
    try:
        blob = open(path, "rb").read(4096)
    except Exception:
        return ""
    if len(blob) < 8 or blob[:4] != b"L\x00\x00\x00":
        return ""
    if blob[4:20] != b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46":
        return ""
    best = ""
    for rx in (rb"[A-Za-z]:\\{1,3}[^\s\"<>|]{2,80}", rb"[A-Za-z]:\\{1,3}[^\x00]{2,80}"):
        for m in re.finditer(rx, blob):
            cand = m.group(0).decode("utf-8", "replace").strip()
            if cand.lower().endswith((".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf")) and " " not in cand and len(cand) > len(best):
                best = cand
    if not best:
        ws = blob.decode("utf-16le", "replace")
        for m in re.finditer(r"[A-Za-z]:\\{1,3}[^\x00]{2,80}", ws):
            cand = m.group(0).strip().rstrip("\x00")
            if cand.lower().endswith((".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf")) and len(cand) > len(best):
                best = cand
    return best


# ---------------------------------------------------------------------------
# Основной сканер
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, args):
        self.args = args
        self.places = Places()
        self.parser = CommandParser(self.places)
        self.cfg = common.load_config()
        self.files = {}
        self.procs = []
        self.autoruns = []
        self.notes = []
        self.baseline_diff = {"has_baseline": False, "added": [], "removed": [], "fim": {"added": [], "removed": [], "changed_hash": []}}
        self.fim_snapshot = []
        self.drivers_snapshot = []
        self.stats = {"files_scanned": 0, "files_errors": 0, "files_cached": 0,
                      "dirs_scanned": 0, "dirs_skipped": 0,
                      "proc_mem_scanned": 0, "proc_mem_denied": 0, "vt_checked": 0, "opentip_checked": 0,
                      "archives_scanned": 0, "archives_skipped": 0, "infostealer_candidates": 0}
        self.started = datetime.datetime.now()
        self.admin = winmem.is_admin() if IS_WIN else (os.geteuid() == 0)
        self.hashdb = None
        self.rules = None
        self.rules_count = 0
        self.lock = threading.Lock()
        self.cache = None
        try:
            self.cache = verdict_cache.VerdictCache(common.DATA_DIR)
        except Exception as e:
            print(f"[!] Кэш вердиктов недоступен: {e}")
        self.imphash_db = imphash_db.ImphashDB(os.path.join(common.DATA_DIR, imphash_db.FILE_NAME))

    # -- служебное ----------------------------------------------------------

    def _baseline_diff(self, prev_path):
        prev = {"autoruns": [], "fim": []}
        try:
            if prev_path and os.path.isfile(prev_path):
                with open(prev_path, encoding="utf-8-sig") as f:
                    prev = json.load(f)
        except Exception:
            prev = {"autoruns": [], "fim": []}
        prev_set = {str(a).strip().lower() for a in (prev.get("autoruns") or [])}
        cur_set = [str(a).strip() for a in self.autoruns if str(a).strip()]
        cur_l = {a.lower(): a for a in cur_set}
        added = [cur_l[a] for a in sorted(cur_l) if a not in prev_set]
        removed = [a for a in sorted(prev_set) if a not in {c.lower(): c for c in cur_set}]
        prev_fim = {f.get("path", "").lower(): f for f in (prev.get("fim") or [])}
        cur_fim = {f.get("path", "").lower(): f for f in (self.fim_snapshot or [])}
        fim_add = [v for k, v in sorted(cur_fim.items()) if k and k not in prev_fim]
        fim_rem = [v for k, v in sorted(prev_fim.items()) if k and k not in cur_fim]
        fim_chg = [v for k, v in sorted(cur_fim.items())
                   if k and k in prev_fim and v.get("sha256") and prev_fim[k].get("sha256") != v.get("sha256")]
        self.baseline_diff = {"has_baseline": bool(prev_path and os.path.isfile(prev_path)),
                              "added": added[:10], "removed": removed[:10],
                              "fim": {"added": fim_add[:8], "removed": fim_rem[:8], "changed_hash": fim_chg[:8]}}
        for a in added[:10]:
            self.note(f"[baseline] новая запись автозагрузки: {a}")
        if len(added) > 10:
            self.note(f"[baseline] новых записей автозагрузки ещё: {len(added) - 10}")
        if removed:
            self.note(f"[baseline] больше не автозагрузка: {len(removed)} записей (первая: {removed[0]})")
        for v in fim_add[:8]:
            self.note(f"[fim] появился защищённый путь: {v.get('path')} (present={bool(v.get('present'))})")
        for v in fim_rem[:8]:
            self.note(f"[fim] пропал защищённый путь: {v.get('path')} (был present={prev_fim.get(v.get('path', '').lower(), {}).get('present')})")
        for v in fim_chg[:8]:
            self.note(f"[fim] изменён хэш защищённого пути: {v.get('path')} ({prev_fim.get(v.get('path', '').lower(), {}).get('sha256', '')[:12]}…→{v.get('sha256', '')[:12]}…)")
        if len(fim_add) > 8:
            self.note(f"[fim] появившихся защищённых путей ещё: {len(fim_add) - 8}")
        if len(fim_rem) > 8:
            self.note(f"[fim] пропавших защищённых путей ещё: {len(fim_rem) - 8}")
        if len(fim_chg) > 8:
            self.note(f"[fim] изменённых хэшей защищённых путей ещё: {len(fim_chg) - 8}")

    def baseline_write(self, next_path):
        snap = {"at": self.started.isoformat(timespec="seconds"), "mode": "full" if self.args.full else "quick",
                "admin": bool(self.admin), "autoruns": sorted({str(a).strip() for a in self.autoruns if str(a).strip()}),
                "fim": list(self.fim_snapshot or [])}
        tmp = None
        try:
            if not next_path:
                return
            os.makedirs(os.path.dirname(next_path) or ".", exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(next_path) or ".", prefix=".baseline_", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(snap, f, ensure_ascii=False, indent=2)
            os.replace(tmp, next_path)
        except Exception as e:
            log(f"[i] baseline snapshot: {e}")
            try:
                if tmp and os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass

    def group_view(self):
        """Свертка находок по группам (имя): score группы = max по экземплярам, НЕ сумма
        (30 вкладок Chrome — одна строка с max-баллом, не 30 строк шума и не 30×сумма).
        reasons группы: дедуп по тексту, берём max abs по экземплярам (та же политика, что `add` файл/процесс)."""
        groups = {}
        for fi in self.files.values():
            nm = os.path.basename(fi.path).lower() or fi.path.lower()
            g = groups.setdefault(("file", nm), {"name": nm, "kind": "файл", "count": 0, "score": 0,
                                                  "max_level": "", "reasons": {}, "sample": fi.path})
            g["count"] += 1
            if fi.score > g["score"]:
                g["score"], g["sample"] = fi.score, fi.path
            for text, pts in (fi.reasons or {}).items():
                cur = g["reasons"].get(text, 0)
                if abs(pts) > abs(cur):
                    g["reasons"][text] = pts
            g["max_level"] = level(g["score"])[1] or level(g["score"])[0] or "info"
        for pi in self.procs:
            nm = (pi.name or "unknown").lower()
            g = groups.setdefault(("proc", nm), {"name": nm, "kind": "процесс", "count": 0, "score": 0,
                                                 "max_level": "", "reasons": {}, "sample": pi.exe or f"pid {pi.pid}"})
            g["count"] += 1
            if pi.score > g["score"]:
                g["score"], g["sample"] = pi.score, pi.exe or f"pid {pi.pid}"
            for text, pts in (pi.reasons or {}).items():
                cur = g["reasons"].get(text, 0)
                if abs(pts) > abs(cur):
                    g["reasons"][text] = pts
            g["max_level"] = level(g["score"])[1] or level(g["score"])[0] or "info"
        out = sorted(groups.values(), key=lambda g: -g["score"])
        for g in out:
            g["reasons"] = dict(sorted(g["reasons"].items(), key=lambda kv: -abs(kv[1]))[:8])
        return out

    def coverage_view(self):
        def block(status, detail):
            return {"status": status, "detail": detail}

        files_status, files_detail = "полностью", f"проверено файлов {self.stats.get('files_scanned', 0)}, ошибок {self.stats.get('files_errors', 0)}"
        if self.stats.get("files_errors"):
            files_status = "частично"
        if self.stats.get("dirs_skipped"):
            files_status, files_detail = "частично", files_detail + f", пропущено папок {self.stats['dirs_skipped']}"
        if getattr(self.args, "paths_only", False):
            files_status, files_detail = "частично", files_detail + "; только указанные пути — не весь профиль"

        mem_status, mem_detail = "полностью", f"проверено регионов памяти {self.stats.get('proc_mem_scanned', 0)}"
        my_flag = bool(getattr(self.args, "memory_yara", False)) and not getattr(self.args, "no_memory", False)
        my_regions = self.stats.get("mem_yara_regions_scanned", 0)
        my_denied = self.stats.get("mem_yara_regions_denied", 0)
        my_hits = self.stats.get("mem_yara_hits", 0)
        my_status = "не смотрели" if not my_flag else ("частично" if my_denied or not my_regions else "полностью")
        my_detail = ("YARA только по приватным RX/RWX регионам (winmem.suspicious_regions), cap 16МБ/регион, таймаут 5с/регион, parallel ThreadPool; "
                     f"регионов {my_regions}, отказано доступа {my_denied}, срабатываний {my_hits}; yara-python на этом слайсе — crate yara-x память когда engine flips #5") if my_flag else "память YARA не проверялась (--memory-yara выключен по умолчанию)"

        if getattr(self.args, "no_memory", False):
            mem_status, mem_detail = "не смотрели", "память процессов не проверялась (--no-memory)"
        if getattr(self.args, "memory_only", False) and self.stats.get("proc_mem_scanned", 0) > 0:
            mem_status, mem_detail = "полностью", f"память процессов — цель запуска: {self.stats['proc_mem_scanned']} регионов"
        if getattr(self.args, "memory_only", False):
            mem_status, mem_detail = "полностью", f"память процессов — цель запуска: {self.stats.get('proc_mem_scanned', 0)} регионов"
        if self.stats.get("proc_mem_denied"):
            mem_status, mem_detail = "частично", mem_detail + f", недоступно регионов {self.stats['proc_mem_denied']}"

        ar_status, ar_detail = "полностью", f"записей автозагрузки {len(self.autoruns)}"
        if getattr(self.args, "memory_only", False):
            ar_status, ar_detail = "не смотрели", "автозагрузка не собиралась (--memory-only)"

        dr_checked = bool(getattr(self.args, "drivers_ioc", False))
        dr_count = self.stats.get("drivers_checked", 0)
        dr_hits = self.stats.get("drivers_ioc_hits", 0)
        dr_status = "не смотрели" if not dr_checked else ("частично" if dr_count else "не смотрели")
        dr_detail = ("загруженных драйверов EnumDeviceDrivers {dr_count} (file-path+sha256 каждому), IOC-попаданий {dr_hits}; offline IOC-набор пуст по "
                     "умолчанию (пример-контур env STONEWALL_DRIVER_IOC_EXTRA=sha,…; реальный LOLDrivers download-контур позже — честно, не сторож/не память)") if dr_checked else "драйверы не проверялись (--drivers-ioc выключен по умолчанию)"

        arch_paths = [fi.path for fi in self.files.values() if getattr(fi, "is_archive", False)]
        fim_now = common.fim_snapshot(admin=self.admin)
        fim_present = sum(1 for f in fim_now if f.get("present"))
        fim_total = len(fim_now)
        fim_status = "полностью" if fim_total and fim_present == fim_total else ("частично" if fim_total else "не смотрели")
        fim_detail = f"защищённых путей {fim_present}/{fim_total} с наличием+sha256 в снимке каждого скана (не сторож, не hash-mass списка имён; lsass — локатор пути, не память)" + (f"; {fim_total - fim_present} не читаются без прав/нет файла" if fim_present < fim_total else "")
        if getattr(self.args, "archive_skip", False):
            arch_status, arch_detail = "не смотрели", f"контейнеры не раскрываются (fx-контракт, --archive-skip): {len(arch_paths)} архивов проверены по байтам контейнера; внутренности — когда распаковка (.docx/.jar)"
        elif arch_paths:
            arch_status, arch_detail = "частично", f"архив-контейнеров {len(arch_paths)} видны как файл (хеш/YARA по байтам контейнера); не вскрываются (fx-этап, лимиты в common.ARCHIVE_LIMITS) — внутренности .docx/.jar позже"
        else:
            arch_status, arch_detail = "частично", "архивов в выдаче нет (контракт fx-этап: контейнеры не раскрываются, лимиты common.ARCHIVE_LIMITS готовы для распаковщика)"

        online_status, online_detail = "частично", f"VT проверено {self.stats.get('vt_checked', 0)} (top-N, не весь набор), OpenTIP {self.stats.get('opentip_checked', 0)}"
        if getattr(self.args, "offline", False) or (getattr(self.args, "no_vt", False) and getattr(self.args, "no_opentip", False)):
            online_status, online_detail = "не смотрели", "офлайн-режим: сетевые проверки выключены"
        elif getattr(self.args, "no_vt", False):
            online_detail += "; VT выключен (--no-vt)"
        elif getattr(self.args, "no_opentip", False):
            online_detail += "; OpenTIP выключен (--no-opentip)"

        rights_status, rights_detail = "полностью", "права администратора были"
        if not self.admin:
            rights_status, rights_detail = "частично", "без прав администратора — часть папок и процессов не смотрели"

        severity = {"полностью": 0, "частично": 1, "не смотрели": 2}
        blocks = {"файлы": block(files_status, files_detail), "память процессов": block(mem_status, mem_detail),
                  "автозагрузка": block(ar_status, ar_detail), "архивы": block(arch_status, arch_detail),
                  "FIM host/sethc/utilman/lsass/amsi/drivers": block(fim_status, fim_detail),
                  "загруженные драйверы (LOLDrivers offline-набор)": block(dr_status, dr_detail),
                  "память процессов YARA RX/RWX": block(my_status, my_detail),
                  "VT/OpenTIP онлайн": block(online_status, online_detail), "права": block(rights_status, rights_detail)}
        cap_sev = 1 if (getattr(self.args, "no_memory", False) or getattr(self.args, "offline", False)) else 2
        overall = max((severity.get(b["status"], 1) for b in blocks.values()), default=0)
        overall = min(overall, cap_sev)
        names = {0: "полностью", 1: "частично", 2: "не смотрели"}
        return {"verdict": names[overall], "blocks": blocks, "admin": bool(self.admin), "mode": "full" if self.args.full else "quick",
                "files_scanned": self.stats.get("files_scanned", 0), "files_errors": self.stats.get("files_errors", 0),
                "proc_mem_scanned": self.stats.get("proc_mem_scanned", 0), "proc_mem_denied": self.stats.get("proc_mem_denied", 0),
                "autoruns": len(self.autoruns), "vt_checked": self.stats.get("vt_checked", 0),
                "opentip_checked": self.stats.get("opentip_checked", 0),
                "infostealer": {"checked": bool(getattr(self.args, "infostealer_scan", False)),
                                "count": int(self.stats.get("infostealer_candidates", 0)),
                                "hits": [fi.path for fi in self.files.values() if getattr(fi, "infostealer_flag", False)][:8]}}

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def file(self, path):
        """Возвращает FileInfo для пути, создаёт при необходимости."""
        if not path:
            return None
        key = Places.k(path)
        with self.lock:
            fi = self.files.get(key)
            if fi is None:
                fi = FileInfo(path, self.places)
                self.files[key] = fi
                self.name_checks(fi)
        return fi

    def name_checks(self, fi):
        name = fi.name.lower()
        in_windir = "windows" in fi.tags
        if fi.exists and not in_windir and name in SYSTEM_NAMES:
            fi.add(45, "Имя как у системного файла Windows, но лежит вне папки Windows")
        elif fi.exists and not in_windir and name.endswith(".exe") and len(name) >= 9:
            for sysname in SYSTEM_NAMES:
                if levenshtein1(name, sysname):
                    fi.add(30, f"Имя почти совпадает с системным «{sysname}» (возможная подделка)")
                    break
        if DOUBLE_EXT_RE.search(name):
            fi.add(35, "Двойное расширение: программа притворяется документом или картинкой")
        if "\u202e" in fi.name:
            fi.add(50, "В имени файла есть скрытый символ, переворачивающий текст")
        if not fi.motw and fi.exists:
            try:
                is_motw, detail = motw_of(fi.path)
                if is_motw:
                    fi.motw = True
                    fi.add(30, detail)
            except Exception:
                pass

    # -- 0. базы -------------------------------------------------------------

    def load_databases(self):
        self.hashdb = common.load_hashdb()
        self.rules = common.load_rules()
        self.rules_count = common.count_rules(self.rules) if self.rules else 0
        info = common.load_db_info()
        log(f"[*] База хешей: {len(self.hashdb) if self.hashdb else 0:,} записей".replace(",", " "))
        log(f"[*] Правил YARA: {self.rules_count}")
        if info.get("updated"):
            log(f"[*] Базы обновлены: {info['updated']}")
        if not self.hashdb:
            self.note("База хешей не загружена — нажмите «Обновить базы» в StoneWall Desktop (нужен бесплатный ключ abuse.ch).")
        if self.rules_count <= 1:
            self.note("Правила YARA почти не загружены — нажмите «Обновить базы» в StoneWall Desktop.")

    # -- 1. процессы ---------------------------------------------------------

    def collect_processes(self):
        log("[1/7] Собираю процессы…")
        conns = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid and c.raddr and c.status == psutil.CONN_ESTABLISHED:
                    ip = c.raddr.ip
                    if ip.startswith(("127.", "::1")):
                        continue
                    conns.setdefault(c.pid, set()).add(f"{ip}:{c.raddr.port}")
        except Exception as e:
            self.note(f"Не удалось получить сетевые соединения: {e}")

        names = {}
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "ppid", "username"]):
            i = p.info
            cmd = " ".join(i.get("cmdline") or [])
            pi = ProcInfo(i["pid"], i.get("name"), i.get("exe"), cmd, i.get("ppid"), i.get("username"))
            pi.remotes = sorted(conns.get(pi.pid, []))
            names[pi.pid] = pi.name
            self.procs.append(pi)

        own = os.getpid()
        for pi in self.procs:
            pi.parent_name = names.get(pi.ppid, "")
            low = pi.name.lower()
            if pi.pid in (0, 4, own) or low in SKIP_PROC_NAMES:
                continue
            if pi.exe:
                fi = self.file(pi.exe)
                pi.file = fi
                fi.context(f"Запущен как процесс {pi.name} (PID {pi.pid})")
                if not fi.exists:
                    pi.add(30, "Файл программы удалён с диска, а процесс всё ещё работает")
            for pts, txt in self.cmd_checks(pi.cmdline):
                pi.add(pts, txt)
            if pi.parent_name.lower() in OFFICE_PARENTS and low in SHELL_CHILDREN:
                pi.add(40, f"Офисная программа {pi.parent_name} запустила {pi.name} — типично для вредоносных документов")
            if not self.args.fast:
                self.collect_modules(p_pid=pi.pid, pname=pi.name)
        log(f"      процессов: {len(self.procs)}")

    def collect_modules(self, p_pid, pname):
        """Библиотеки, загруженные в процесс из рискованных папок."""
        try:
            maps = psutil.Process(p_pid).memory_maps(grouped=True)
        except Exception:
            return
        for m in maps:
            path = getattr(m, "path", "")
            if not path or not path.lower().endswith((".dll", ".exe", ".cpl", ".ocx")):
                continue
            tags = self.places.tags(path)
            if tags & RISKY_TAGS:
                fi = self.file(path)
                fi.context(f"Загружена в процесс {pname} (PID {p_pid})")

    def cmd_checks(self, cmd):
        out = []
        if not cmd:
            return out
        for rx, pts, txt in CMD_RE:
            if rx.search(" " + cmd):
                out.append((pts, txt))
        return out

    # -- 2. автозагрузка -----------------------------------------------------

    def add_autorun(self, location, name, command, extra_reasons=()):
        entry = {"location": location, "name": name, "command": command or "", "path": "", "signer": ""}
        self.autoruns.append(entry)
        exe, rest = self.parser.split(command)
        reasons = list(extra_reasons) + self.cmd_checks(command)
        exe_name = os.path.basename(exe or "").lower()
        exe_fi = self.file(exe) if exe else None
        targets = []
        if exe_fi and exe_fi.exists:
            entry["path"] = exe_fi.path
            if entry["path"].lower().endswith(".lnk"):
                try:
                    target = lnk_target_of(entry["path"])
                    if target:
                        entry["lnk_target"] = target
                except Exception:
                    pass
            try:
                m, _ = motw_of(entry["path"])
                entry["motw"] = bool(m)
            except Exception:
                entry["motw"] = False
            if "windows" not in exe_fi.tags or exe_name not in INTERPRETERS:
                targets.append(exe_fi)
        for a in self.parser.arg_files(rest):
            targets.append(self.file(a))
        ctx = f"Автозагрузка: {location} → {name}"
        if not targets:
            if exe_fi and exe_fi.exists:
                # Системный интерпретатор без файла-скрипта: признаки вешаем на саму запись.
                pseudo = self.file(f"[команда] {command}")
                pseudo.context(ctx)
                for pts, txt in reasons:
                    pseudo.add(pts, txt)
                if reasons:
                    entry["pseudo"] = pseudo.key
            else:
                if exe_fi:
                    exe_fi.context(ctx)
                    exe_fi.add(10, "Автозагрузка ссылается на несуществующий файл")
                    for pts, txt in reasons:
                        exe_fi.add(pts, txt)
            return
        for fi in targets:
            fi.context(ctx)
            for pts, txt in reasons:
                fi.add(pts, txt)
            if fi.ext in SCRIPT_EXT:
                fi.add(15, "Скрипт запускается автоматически при входе в систему")

    def collect_autoruns(self):
        log("[2/7] Собираю автозагрузку…")
        if not IS_WIN:
            self.note("Автозагрузка проверяется только в Windows.")
            return
        self.collect_run_keys()
        self.collect_winlogon_and_ifeo()
        self.collect_startup_folders()
        self.collect_services()
        self.collect_tasks()
        log(f"      записей автозагрузки: {len(self.autoruns)}")

    @staticmethod
    def reg_values(root, path):
        out = []
        for view in (winreg.KEY_WOW64_64KEY,):
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as k:
                    i = 0
                    while True:
                        try:
                            name, val, typ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        out.append((name, val, typ))
                        i += 1
            except OSError:
                pass
        return out

    @staticmethod
    def reg_subkeys(root, path):
        out = []
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                i = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
        except OSError:
            pass
        return out

    def collect_run_keys(self):
        run_paths = [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ]
        roots = [(winreg.HKEY_LOCAL_MACHINE, "HKLM")]
        for sid in self.reg_subkeys(winreg.HKEY_USERS, ""):
            if not sid.endswith("_Classes"):
                roots.append((winreg.HKEY_USERS, f"HKU\\{sid}", sid))
        for root in roots:
            hkey, label = root[0], root[1]
            prefix = (root[2] + "\\") if len(root) > 2 else ""
            for rp in run_paths:
                for name, val, typ in self.reg_values(hkey, prefix + rp):
                    if isinstance(val, str) and val.strip():
                        self.add_autorun(f"{label}\\{rp}", name or "(по умолчанию)", val)

    def collect_winlogon_and_ifeo(self):
        hklm = winreg.HKEY_LOCAL_MACHINE
        wl = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        vals = {n.lower(): v for n, v, t in self.reg_values(hklm, wl)}
        shell = str(vals.get("shell", "explorer.exe")).strip()
        if shell.lower() not in ("explorer.exe", ""):
            self.add_autorun("HKLM\\" + wl, "Shell", shell,
                             [(40, "Изменена оболочка входа в систему (Winlogon\\Shell)")])
        userinit = str(vals.get("userinit", "")).strip().rstrip(",").lower()
        normal = os.path.join(self.places.windir, "system32", "userinit.exe").lower()
        if userinit and userinit not in (normal, "userinit.exe"):
            self.add_autorun("HKLM\\" + wl, "Userinit", vals.get("userinit"),
                             [(40, "Изменён параметр входа в систему (Winlogon\\Userinit)")])

        ifeo = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        for sub in self.reg_subkeys(hklm, ifeo):
            for n, v, t in self.reg_values(hklm, ifeo + "\\" + sub):
                if n.lower() == "debugger" and isinstance(v, str) and v.strip():
                    self.add_autorun("HKLM\\" + ifeo, sub, v,
                                     [(35, f"Запуск {sub} перехватывается другой программой (Debugger)")])

        win = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
        wv = {n.lower(): v for n, v, t in self.reg_values(hklm, win)}
        dlls = str(wv.get("appinit_dlls", "")).strip()
        if dlls and str(wv.get("loadappinit_dlls", 0)) not in ("0", ""):
            for d in re.split(r"[,\s]+", dlls):
                if d:
                    self.add_autorun("HKLM\\" + win, "AppInit_DLLs", d,
                                     [(35, "Библиотека внедряется во все программы через AppInit_DLLs")])

    def collect_startup_folders(self):
        folders = [os.path.join(self.places.programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp")]
        for prof in self.places.user_profiles():
            folders.append(os.path.join(prof, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"))
        lnks = []
        for d in folders:
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for n in names:
                p = os.path.join(d, n)
                if n.lower() == "desktop.ini" or not os.path.isfile(p):
                    continue
                if n.lower().endswith(".lnk"):
                    lnks.append(p)
                else:
                    self.add_autorun("Папка автозагрузки", n, f'"{p}"')
        for r in run_powershell(PS_SHORTCUTS, lnks):
            target = (r.get("t") or "").strip()
            cmd = f'"{target}" {r.get("a") or ""}'.strip() if target else ""
            self.add_autorun("Папка автозагрузки", os.path.basename(r.get("p", "")), cmd or r.get("p", ""))

    def collect_services(self):
        try:
            services = list(psutil.win_service_iter())
        except Exception as e:
            self.note(f"Не удалось получить список служб: {e}")
            return
        for s in services:
            try:
                d = s.as_dict()
            except Exception:
                continue
            binpath = d.get("binpath") or ""
            if not binpath:
                continue
            label = f"Служба {d.get('name')}"
            if d.get("start_type") == "disabled":
                continue
            self.add_autorun("Службы", f"{d.get('name')} ({d.get('display_name')})", binpath)
            if "svchost" in binpath.lower():
                params = rf"SYSTEM\CurrentControlSet\Services\{d.get('name')}\Parameters"
                for n, v, t in self.reg_values(winreg.HKEY_LOCAL_MACHINE, params):
                    if n.lower() == "servicedll" and isinstance(v, str):
                        self.add_autorun("Службы (библиотека svchost)", label, f'"{os.path.expandvars(v)}"')

    def collect_tasks(self):
        root = os.path.join(self.places.windir, "System32", "Tasks")
        ns = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
        for dirpath, dirnames, filenames in os.walk(root):
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    tree = ET.parse(p)
                except Exception:
                    continue
                task_name = os.path.relpath(p, root)
                for ex in tree.iter(ns + "Exec"):
                    cmd = (ex.findtext(ns + "Command") or "").strip()
                    args = (ex.findtext(ns + "Arguments") or "").strip()
                    if not cmd:
                        continue
                    full = (f'"{cmd}"' if not cmd.startswith('"') else cmd) + (" " + args if args else "")
                    self.add_autorun("Планировщик заданий", task_name, full)

    # -- 3. файлы ------------------------------------------------------------

    def scan_roots(self):
        roots = []
        paths_only = getattr(self.args, "paths_only", False) or os.environ.get("STONEWALL_SCANNER_PATHS_ONLY") == "1"
        if paths_only:
            roots += self.args.paths or []
            seen, out = set(), []
            for r in roots[:]:
                k = Places.k(r)
                if k not in seen and os.path.exists(r):
                    seen.add(k)
                    out.append(r)
            return out
        if self.args.full:
            if IS_WIN:
                for part in psutil.disk_partitions(all=False):
                    if "fixed" in (part.opts or "").lower():
                        roots.append(part.mountpoint)
            else:
                roots.append("/")
        else:
            for prof in self.places.user_profiles():
                for sub in ("Downloads", "Desktop", r"AppData\Roaming", r"AppData\Local", r"AppData\LocalLow"):
                    roots.append(os.path.join(prof, sub) if IS_WIN else os.path.join(prof, sub.split("\\")[0]))
            roots += [os.path.join(self.places.windir, "Temp"), self.places.programdata,
                      os.path.join(self.places.users, "Public"), self.places.recycle]
            if not IS_WIN:
                roots.append("/tmp")
        roots += self.args.paths or []
        seen, out = set(), []
        for r in roots:
            k = Places.k(r)
            if k not in seen and os.path.exists(r):
                seen.add(k)
                out.append(r)
        return out

    def want_file(self, path, name):
        ext = os.path.splitext(name)[1].lower()
        if ext in PE_EXT or ext in common.ARCHIVE_EXTS:
            return True
        tags = self.places.tags(path)
        if ext in SCRIPT_EXT:
            return bool(tags & RISKY_TAGS)
        if ext in DOC_LIKE_EXT and tags & RISKY_TAGS:
            try:
                if os.path.getsize(path) < 50 * 1024 * 1024:
                    with open(path, "rb") as f:
                        return f.read(2) == b"MZ"
            except OSError:
                return False
        return False

    def collect_files(self):
        log("[3/7] Ищу файлы для проверки…")
        winsxs = Places.k(os.path.join(self.places.windir, "WinSxS"))
        incremental = getattr(self.args, "incremental", False) and self.cache is not None
        count = 0
        dirs_scanned = 0
        dirs_skipped = 0
        for root in self.scan_roots():
            if os.path.isfile(root):
                self.file(root).context("Указан для проверки вручную")
                count += 1
                continue
            for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
                dk = Places.k(dirpath)
                dirnames[:] = [d for d in dirnames
                               if d.lower() not in SKIP_DIR_NAMES
                               and not self.places.is_own(Places.k(os.path.join(dirpath, d)))
                               and Places.k(os.path.join(dirpath, d)) != winsxs
                               and not os.path.islink(os.path.join(dirpath, d))]
                if self.places.is_own(dk):
                    continue
                dir_st = None
                if incremental:
                    try:
                        dir_st = os.stat(dirpath)
                    except OSError:
                        pass
                if dir_st is not None and self.cache.known_dir(dk, dir_st.st_size, getattr(dir_st, "st_mtime_ns", 0)):
                    # Папка не менялась с прошлого скана: файлы внутри не трогаем (по-файлово всё равно
                    # прикрыты path-индексом, но здесь экономим stat/enumeration целиком).
                    dirnames[:] = []
                    dirs_skipped += 1
                    continue
                dirs_scanned += 1
                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    if self.want_file(p, fn):
                        self.file(p)
                        count += 1
                        if count % 2000 == 0:
                            log(f"      найдено файлов: {count}…")
                if self.cache is not None:
                    try:
                        st = os.stat(dirpath)
                        self.cache.put_dir(dk, st.st_size, getattr(st, "st_mtime_ns", 0))
                    except OSError:
                        pass
        self.stats["dirs_scanned"] = dirs_scanned
        self.stats["dirs_skipped"] = dirs_skipped
        log(f"      всего объектов к проверке: {len(self.files)} (папок просмотрено {dirs_scanned}, пропущено по индексу {dirs_skipped})")

    def _apply_quick_signs(self, fi):
        """Дешёвые проверки, зависящие от имени/пути и уже известного is_pe."""
        if fi.is_pe and fi.ext in DOC_LIKE_EXT:
            fi.add(35, "Исполняемый файл замаскирован под документ, картинку или медиафайл")
        if fi.hidden and fi.is_executable and fi.tags & RISKY_TAGS:
            fi.add(10, "Скрытая программа в пользовательской папке")

    def scan_one(self, fi):
        if not fi.exists:
            return
        try:
            st = os.stat(fi.path)
            fi.size = st.st_size
            if IS_WIN and getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN:
                fi.hidden = True
            if fi.size > MAX_FILE_SIZE:
                fi.error = "файл больше 64 МБ, содержимое не проверялось"
                return
            cached_sha = None
            mtime_ns = getattr(st, "st_mtime_ns", None)
            if self.cache is not None and mtime_ns is not None:
                cached_sha = self.cache.known_path(fi.key, fi.size, mtime_ns)
            if cached_sha is not None:
                verdict = self.cache.get_verdict(cached_sha)
                if verdict is not None:
                    fi.sha256 = cached_sha
                    fi.is_pe = verdict.get("is_pe", False)
                    fi.reasons.update(verdict.get("reasons", {}))
                    fi.yara = verdict.get("yara", [])
                    self._apply_quick_signs(fi)
                    with self.lock:
                        self.stats["files_scanned"] += 1
                        self.stats["files_cached"] += 1
                    return
            with open(fi.path, "rb") as f:
                data = f.read()
        except OSError as e:
            fi.error = f"нет доступа: {e.strerror or e}"
            with self.lock:
                self.stats["files_errors"] += 1
            return
        fi.sha256 = hashlib.sha256(data).hexdigest()
        if self.cache is not None:
            self.cache.put_path(fi.key, fi.size, mtime_ns or 0, fi.sha256)
        fi.is_pe = common.has_pe_header(data[:4096])
        known_bad = self.hashdb is not None and fi.sha256 in self.hashdb
        if known_bad:
            fi.add(100, "Файл есть в базе известных вредоносов (MalwareBazaar)")
        if self.rules and not known_bad:
            ext = fi.ext.lstrip(".")
            ext_vars = dict(common.YARA_EXTERNALS, filename=fi.name, filepath=fi.path, extension=ext)
            try:
                for m in self.rules.match(data=data, externals=ext_vars, timeout=60):
                    self.apply_yara(fi, m)
                    if fi.score >= 100:
                        break
            except Exception as e:
                fi.error = f"YARA: {e}"
        if self.cache is not None and fi.sha256:
            self.cache.put_verdict(fi.sha256, fi.is_pe, fi.reasons, fi.yara)
        self._apply_quick_signs(fi)
        with self.lock:
            self.stats["files_scanned"] += 1

    def apply_yara(self, target, m, where=""):
        meta = m.meta or {}
        try:
            score = int(meta.get("score", 70))
        except (TypeError, ValueError):
            score = 70
        pts = max(30, min(100, score))
        desc = str(meta.get("description", "")).strip()
        rule = m.rule
        target.yara.append({"rule": rule, "description": desc, "score": score, "namespace": m.namespace})
        text = f"Совпадение с правилом YARA «{rule}»{where}"
        if desc:
            text += f": {desc}"
        target.add(pts, text)

    def scan_files(self):
        items = [fi for fi in self.files.values() if fi.exists]
        if getattr(self.args, "infostealer_scan", False):
            hits = [fi for fi in items if common.is_infostealer_marker_file(fi.path) and not fi.infostealer_flag]
            self.stats["infostealer_candidates"] = len(hits)
            for fi in hits:
                fi.infostealer_flag = True
                fi.add(40, "Инфостилер-маркер: файл браузерных данных вне профиля браузера (снимок по именам, не RestartManager API)")
            log(f"      инфостилер-маркеров (имена вне профиля браузера): {len(hits)}")
        if getattr(self.args, "drivers_ioc", False):
            self.drivers_snapshot = common.loaded_drivers()
            self.stats["drivers_checked"] = len(self.drivers_snapshot)
            dh = {d["sha256"].lower() for d in self.drivers_snapshot if d.get("sha256")}
            ioc = {h.strip().lower() for h in common.DRIVER_IOC_SHA256}
            hit_paths = [d["path"] for d in self.drivers_snapshot if d.get("sha256", "").lower() in ioc]
            self.stats["drivers_ioc_hits"] = len(hit_paths)
            for p in hit_paths[:8]:
                sha = next(d["sha256"] for d in self.drivers_snapshot if d["path"] == p)
                self.note(f"[drivers-ioc] загруженный драйвер в offline IOC-наборе: {p} ({sha[:12]}…)")
            if len(hit_paths) > 8:
                self.note(f"[drivers-ioc] совпадений драйверов ещё: {len(hit_paths) - 8}")
            log(f"      драйверов загружено: {len(self.drivers_snapshot)}, IOC-попаданий: {len(hit_paths)} (пример-список, download-контур позже честно)")
        if getattr(self.args, "archive_skip", False):
            arch = [fi for fi in items if fi.is_archive]
            for fi in arch:
                fi.context("Контейнер не раскрывается (fx-контракт): проверка по байтам контейнера, внутренности — когда распаковка .docx/.jar")
            self.stats["archives_scanned"] = len(arch)
            log(f"      архивов-контейнеров (по байтам, не вскрываем): {len(arch)}")
        log(f"[4/7] Проверяю {len(items)} файлов по базам…")
        done = 0
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=min(8, (os.cpu_count() or 2))) as pool:
            for _ in pool.map(self.scan_one, items):
                done += 1
                if done % 250 == 0 or done == len(items):
                    log(f"      {done}/{len(items)} ({time.time() - t0:.0f} с)")

    # -- 5. подписи и эвристика ---------------------------------------------

    def check_signatures(self):
        log("[5/7] Проверяю цифровые подписи…")
        if not IS_WIN:
            self.note("Цифровые подписи проверяются только в Windows.")
            return
        cand = [fi for fi in self.files.values()
                if fi.exists and fi.sig_status is None
                and (fi.ext in PE_EXT or fi.is_pe or fi.ext in (".ps1", ".psm1", ".vbs", ".js", ".msi"))
                and (fi.contexts or fi.reasons or fi.tags & RISKY_TAGS)]
        log(f"      файлов: {len(cand)}")
        by_key = {fi.key: fi for fi in cand}
        for r in run_powershell(PS_SIGNATURES, [fi.path for fi in cand]):
            fi = by_key.get(Places.k(r.get("p", "")))
            if fi:
                fi.sig_status = r.get("s") or "Error"
                subj = r.get("n") or ""
                m = re.search(r"CN=(\"[^\"]+\"|[^,]+)", subj)
                fi.signer = (m.group(1).strip('"') if m else subj)
                o = re.search(r"\bO=(\"[^\"]+\"|[^,]+)", subj)
                org = o.group(1).strip('"') if o else ""
                if org and org != fi.signer:
                    fi.signer += f" ({org})"

    def heuristics(self):
        for fi in self.files.values():
            if not fi.exists:
                continue
            if fi.score >= 100:
                self.imphash_db.learn(fi.imphash)
            executable = fi.is_executable
            unsigned = IS_WIN and fi.sig_status is not None and fi.sig_status != "Valid"
            if fi.sig_status == "HashMismatch":
                fi.add(50, "Цифровая подпись повреждена: файл изменили после подписания")
            elif fi.sig_status in ("NotTrusted", "UnknownError") and fi.signer:
                fi.add(10, "Подпись есть, но ей не доверяет система")
            if fi.signed_ok and not any(v >= 100 for v in fi.reasons.values()):
                fi.add(-20, f"Подписан: {fi.signer}")
            if unsigned and executable:
                if fi.tags & {"temp", "public", "recycle"}:
                    fi.add(20, "Неподписанная программа во временной или общей папке")
                if fi.tags & {"appdata_root", "programdata_root"}:
                    fi.add(20, "Неподписанная программа лежит прямо в корне AppData или ProgramData")
                if any(c.startswith("Автозагрузка") for c in fi.contexts) \
                        and not fi.tags & {"programfiles", "windows"}:
                    fi.add(15, "Неподписанная программа в автозагрузке")
                if any(c.startswith("Загружена в процесс") for c in fi.contexts):
                    fi.add(15, "Неподписанная библиотека из пользовательской папки загружена в процесс")
                if pefile and fi.is_pe and fi.score >= 15:
                    self.entropy_check(fi)
        for pi in self.procs:
            fi = pi.file
            if fi and fi.exists and IS_WIN and fi.sig_status not in (None, "Valid") and pi.remotes \
                    and not fi.tags & {"windows", "programfiles"}:
                pi.add(10, f"Неподписанная программа держит соединения с интернетом ({len(pi.remotes)})")

    def imphash_of(self, fi):
        """Хеш таблицы импортов PE (pefile.get_imphash). Пусто для не-PE/битых файлов.

        При совпадении с локальной базой known-bad imphash — +25 к баллам.
        """
        if not getattr(fi, "is_pe", False) or not fi.exists:
            fi.imphash = ""
            return ""
        try:
            import pefile
            pe = pefile.PE(fi.path)
            if getattr(pe, "DIRECTORY_ENTRY_IMPORT", None):
                h = pe.get_imphash()
                fi.imphash = str(h or "")
                if fi.imphash and self.imphash_db is not None and fi.imphash.lower() in self.imphash_db:
                    fi.add(25, "Хеш импортов совпадает с известным вредоносным (локальная база imphash)")
                return fi.imphash
        except Exception:
            pass
        fi.imphash = ""
        return ""

    def entropy_check(self, fi):
        self.imphash_of(fi)
        try:
            pe = pefile.PE(fi.path, fast_load=True)
            for s in pe.sections:
                if s.Characteristics & 0x20000000 and s.get_entropy() > 7.2:
                    fi.add(10, "Код программы, похоже, упакован или зашифрован")
                    break
            pe.close()
        except Exception:
            pass

    # -- 6. память -----------------------------------------------------------

    def scan_memory(self):
        if self.args.no_memory and not getattr(self.args, "memory_only", False):
            return
        if getattr(self.args, "memory_yara", False) and not self.args.no_memory:
            self.memory_yara_pass()
        log("[6/7] Проверяю память процессов…")
        if not IS_WIN:
            self.note("Память процессов проверяется только в Windows.")
            return
        try:
            reader = winmem.MemoryReader()
        except Exception as e:
            self.note(f"Проверка памяти отключена: {e}")
            return
        own = os.getpid()
        total = len(self.procs)
        for n, pi in enumerate(self.procs, 1):
            low = pi.name.lower()
            if pi.pid in (0, 4, own) or low in SKIP_PROC_NAMES or low in AV_PROCS:
                continue
            h = reader.open(pi.pid)
            if not h:
                self.stats["proc_mem_denied"] += 1
                continue
            try:
                self.scan_process_memory(reader, h, pi)
                self.stats["proc_mem_scanned"] += 1
            except Exception as e:
                pi.memory_note = f"ошибка чтения памяти: {e}"
            finally:
                reader.close(h)
            if n % 25 == 0:
                log(f"      {n}/{total}")
        if self.stats["proc_mem_denied"]:
            self.note(f"Память {self.stats['proc_mem_denied']} процессов прочитать не удалось "
                      "(защищённые системные процессы или нет прав администратора). "
                      "Запустите StoneWall Desktop с правами администратора для полной проверки памяти.")

    def memory_yara_pass(self):
        """YARA только по приватным RX/RWX регионам (winmem.suspicious_regions): 16МБ/регион, 5с/регион, parallel."""
        self.stats["mem_yara_regions_scanned"] = 0
        self.stats["mem_yara_regions_skipped"] = 0
        self.stats["mem_yara_regions_denied"] = 0
        self.stats["mem_yara_hits"] = 0
        if self.rules is None:
            self.note("[memory-yara] правила YARA не загружены — память по правилам не проверялась.")
            return
        if not IS_WIN:
            self.note("[memory-yara] память процессов проверяется только в Windows.")
            return
        own = os.getpid()
        rcap = common.MEM_YARA_REGION_MB * 1024 * 1024
        per_sec = float(common.MEM_YARA_REGION_SEC)
        top = []

        def job(item):
            pid, base, rsize = item
            out = []
            try:
                reader = winmem.MemoryReader()
                h = reader.open(pid)
                if not h:
                    self.stats["mem_yara_regions_denied"] = self.stats.get("mem_yara_regions_denied", 0) + 1
                    return out
                try:
                    body = reader.read(h, base, min(rsize, rcap))
                finally:
                    reader.close(h)
                if not body:
                    self.stats["mem_yara_regions_skipped"] = self.stats.get("mem_yara_regions_skipped", 0) + 1
                    return out
                res = {"names": []}
                t = threading.Thread(target=lambda: res.__setitem__("names", [mm.rule for mm in self.rules.match(data=body)] or []), daemon=True)
                t.start(); t.join(per_sec)
                if t.is_alive():
                    self.stats["mem_yara_regions_skipped"] = self.stats.get("mem_yara_regions_skipped", 0) + 1
                    return out
                self.stats["mem_yara_regions_scanned"] = self.stats.get("mem_yara_regions_scanned", 0) + 1
                for nm in (res["names"])[:4]:
                    out.append((pid, nm))
                return out
            except Exception:
                self.stats["mem_yara_regions_skipped"] = self.stats.get("mem_yara_regions_skipped", 0) + 1
                return out

        items = []
        try:
            reader0 = winmem.MemoryReader()
        except Exception as e:
            self.note(f"[memory-yara] память недоступна: {e}")
            return
        for pi in self.procs:
            low = pi.name.lower()
            if pi.pid in (0, 4, own) or low in SKIP_PROC_NAMES or low in AV_PROCS:
                continue
            h = reader0.open(pi.pid)
            if not h:
                self.stats["mem_yara_regions_denied"] = self.stats.get("mem_yara_regions_denied", 0) + 1
                continue
            try:
                regs = list(reader0.suspicious_regions(h))[:common.MEM_YARA_MAX_REGIONS]
            finally:
                reader0.close(h)
            for base, rsize, _rwx, _pe in regs:
                items.append((pi.pid, base, rsize))
        if not items:
            log("      [memory-yara] RX/RWX приватных регионов в выдаче нет")
            return
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(8, (os.cpu_count() or 2))) as pool:
            futs = [pool.submit(job, it) for it in items]
            for f in futs:
                try:
                    for hit in f.result(timeout=per_sec + 2):
                        pid, nm = hit
                        self.stats["mem_yara_hits"] = self.stats.get("mem_yara_hits", 0) + 1
                        top.append(f"pid {pid}: {nm}")
                        for pi in self.procs:
                            if pi.pid == pid:
                                pi.add(40, f"YARA-правило в RX/RWX-памяти региона (снимок, {per_sec:.0f}с/регион, {common.MEM_YARA_REGION_MB}МБ cap)")
                                break
                except Exception:
                    self.stats["mem_yara_regions_skipped"] = self.stats.get("mem_yara_regions_skipped", 0) + 1
        for line in top[:8]:
            self.note(f"[memory-yara] {line}")
        if len(top) > 8:
            self.note(f"[memory-yara] срабатываний ещё: {len(top) - 8}")
        log(f"      [memory-yara] регионов сделано {self.stats.get('mem_yara_regions_scanned',0)} / пропущено-таймаут {self.stats.get('mem_yara_regions_skipped',0)} / отказано {self.stats.get('mem_yara_regions_denied',0)} / срабатываний {self.stats.get('mem_yara_hits',0)}")

    def scan_process_memory(self, reader, h, pi):
        low = pi.name.lower()
        jit = low in JIT_PROCS
        regions = reader.suspicious_regions(h)
        pe_regions = [r for r in regions if r[3]]
        rwx = [r for r in regions if r[2]]
        if pe_regions:
            pts = 25 if jit else 45
            pi.add(pts, f"В памяти найден исполняемый модуль, не связанный ни с одним файлом "
                        f"({len(pe_regions)} шт.) — признак внедрения кода")
        if rwx and not jit:
            pi.add(10, f"Есть области памяти, доступные одновременно для записи и выполнения ({len(rwx)})")
        if not self.rules:
            return
        to_scan = pe_regions if jit else regions
        budget = MAX_PROC_SCAN
        seen_rules = set()
        for base, size, _, _ in to_scan:
            if budget <= 0:
                break
            n = min(size, MAX_REGION_SCAN, budget)
            budget -= n
            data = reader.read(h, base, n)
            if not data:
                continue
            try:
                for m in self.rules.match(data=data, timeout=30):
                    if m.rule not in seen_rules:
                        seen_rules.add(m.rule)
                        self.apply_yara(pi, m, " (в области внедрённого кода)")
            except Exception:
                pass
        # Неподписанные программы вне системных папок проверяем по всей памяти:
        # упакованный на диске вирус в памяти уже распакован.
        fi = pi.file
        if fi and fi.exists and fi.sig_status not in ("Valid",) and not fi.tags & {"windows", "programfiles"} \
                and not jit:
            try:
                for m in self.rules.match(pid=pi.pid, timeout=120):
                    if m.rule not in seen_rules:
                        seen_rules.add(m.rule)
                        self.apply_yara(pi, m, " (в памяти процесса)")
            except Exception:
                pass

    # -- 7. VirusTotal -------------------------------------------------------

    def virustotal(self):
        key = self.args.vt_key or self.cfg.get("vt_api_key")
        if self.args.no_vt:
            if getattr(self.args, "offline", False):
                self.note("Режим без интернета: сканер не отправлял никаких сетевых запросов.")
            return
        if not key:
            self.note("Проверка через VirusTotal пропущена: не указан ключ. Укажите ключ в настройках StoneWall Desktop.")
            return
        cand = [fi for fi in self.files.values()
                if fi.exists and fi.sha256 and not fi.signed_ok
                and (fi.is_executable or fi.ext in SCRIPT_EXT)
                and not any(v >= 100 for v in fi.reasons.values())
                and (fi.score >= 15 or (fi.contexts and not fi.tags & {"windows"}))]
        cand.sort(key=lambda f: (-f.score, f.path))
        cand = cand[: self.args.vt_limit]
        if not cand:
            return
        eta = len(cand) * 15.5 / 60
        log(f"[7/7] Проверяю {len(cand)} файлов на VirusTotal (≈{eta:.0f} мин из-за лимита бесплатного ключа)…")
        for i, fi in enumerate(cand):
            if i:
                time.sleep(15.5)
            res = self.vt_lookup(key, fi.sha256)
            if res == "stop":
                break
            if res is None:
                continue
            fi.vt = res
            self.stats["vt_checked"] += 1
            if not res["found"]:
                fi.add(5, "VirusTotal этот файл ещё не видел")
                log(f"      {i + 1}/{len(cand)} {fi.name}: VirusTotal файл не знает")
                continue
            mal = res["malicious"]
            label = f" ({res['label']})" if res.get("label") else ""
            if mal >= 5:
                fi.add(100, f"VirusTotal: {mal} из {res['total']} антивирусов считают файл вредоносным{label}")
            elif mal >= 2:
                fi.add(40, f"VirusTotal: {mal} из {res['total']} антивирусов считают файл вредоносным{label}")
            elif mal == 1:
                fi.add(15, "VirusTotal: только один антивирус считает файл вредоносным (часто это ложное срабатывание)")
            else:
                fi.add(-15, f"VirusTotal: ни один из {res['total']} антивирусов не считает файл вредоносным")
            log(f"      {i + 1}/{len(cand)} {fi.name}: срабатываний {mal}")

    def vt_lookup(self, key, sha, retry=True):
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha}",
                                     headers={"x-apikey": key, "User-Agent": f"stonewall-desktop/{VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"found": False}
            if e.code == 429 and retry:
                log("      лимит VirusTotal, жду минуту…")
                time.sleep(61)
                return self.vt_lookup(key, sha, retry=False)
            if e.code in (401, 403):
                self.note("VirusTotal отклонил ключ — проверьте его в настройках StoneWall Desktop.")
                return "stop"
            if e.code == 429:
                self.note("Исчерпан лимит запросов VirusTotal на сегодня.")
                return "stop"
            return None
        except Exception as e:
            self.note(f"VirusTotal недоступен: {e}")
            return "stop"
        a = data.get("data", {}).get("attributes", {})
        st = a.get("last_analysis_stats", {})
        total = sum(v for v in st.values() if isinstance(v, int))
        label = (a.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
        return {"found": True, "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
                "total": total, "label": label}

    # -- Kaspersky OpenTIP ----------------------------------------------------
    def kaspersky_opentip(self):
        key = self.args.opentip_key or self.cfg.get("opentip_api_key")
        if self.args.no_opentip:
            return
        if not key:
            return
        cand = [fi for fi in self.files.values()
                if fi.exists and fi.sha256 and not fi.signed_ok
                and (fi.is_executable or fi.ext in SCRIPT_EXT)
                and not any(v >= 100 for v in fi.reasons.values())
                and (fi.score >= 15 or (fi.contexts and not fi.tags & {"windows"}))]
        cand.sort(key=lambda f: (-f.score, f.path))
        limit = max(0, int(getattr(self.args, "opentip_limit", 10) or 10))
        cand = cand[:limit]
        for fi in cand:
            res = self.opentip_lookup(key, fi.sha256)
            if res == "stop":
                break
            if res is None:
                continue
            fi.opentip = res
            self.stats["opentip_checked"] += 1

    def opentip_lookup(self, key, sha):
        endpoint = (self.cfg.get("opentip_endpoint")
                    or "https://opentip.kaspersky.com/api/v1/search/hash?request={hash}")
        url = endpoint.format(hash=sha, sha256=sha, request=sha)
        header_name = self.cfg.get("opentip_auth_header") or "x-api-key"
        req = urllib.request.Request(url, headers={header_name: key, "User-Agent": f"StoneWall-Desktop/{VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"found": False}
            if e.code in (401, 403):
                self.note("Kaspersky OpenTIP отклонил ключ — проверьте его в настройках StoneWall Desktop.")
                return "stop"
            if e.code == 429:
                self.note("Исчерпан лимит запросов Kaspersky OpenTIP.")
                return "stop"
            return None
        except Exception as e:
            self.note(f"Kaspersky OpenTIP недоступен: {e}")
            return "stop"
        try:
            data = json.loads(raw)
        except ValueError:
            data = {"raw": raw}
        general = data.get("FileGeneralInfo", {}) if isinstance(data, dict) else {}
        detections = (data.get("DetectionsInfo") or []) if isinstance(data, dict) else []
        detection_names = [d.get("DetectionName", "") for d in detections if isinstance(d, dict)]
        return {
            "found": True,
            "raw": data,
            "verdict": general.get("FileStatus", ""),
            "detections": detection_names,
        }

    # -- отчёт ---------------------------------------------------------------

    def run(self):
        log(f"Сканер v{VERSION} — {'полная проверка дисков' if self.args.full else 'быстрая проверка'}")
        if not self.admin:
            log("[!] Сканер запущен без прав администратора: часть процессов и папок будет недоступна.")
            self.note("Проверка StoneWall Desktop шла без прав администратора — результаты неполные. Запустите StoneWall Desktop от имени администратора.")
        if IS_WIN:
            winmem.enable_debug_privilege()
        self.load_databases()
        if self.cache is not None:
            counts = self.cache.counts
            log(f"[*] Кэш вердиктов: {counts['verdicts']} записей, {counts['paths']} путей")
        self.collect_processes()
        memory_only = bool(getattr(self.args, "memory_only", False))
        if not memory_only:
            self.collect_autoruns()
            self.collect_files()
            self.scan_files()
            if self.cache is not None:
                self.cache.save()
            self.check_signatures()
        self.heuristics()
        self.scan_memory()
        if not memory_only:
            self.virustotal()
            self.kaspersky_opentip()
        if self.cache is not None:
            self.cache.save()
        self.fim_snapshot = common.fim_snapshot(admin=self.admin)
        if getattr(self.args, "baseline", None) is not None:
            prev = self.args.baseline if self.args.baseline != "<data>/baseline.json" else os.path.join(common.DATA_DIR, "baseline.json")
            self._baseline_diff(prev)
        self.baseline_write(os.path.join(common.DATA_DIR, "baseline.json"))
        return self.write_report()

    def findings(self):
        files = [fi for fi in self.files.values() if level(fi.score)[0]]
        files.sort(key=lambda f: (-f.score, f.path.lower()))
        procs = [pi for pi in self.procs if level(pi.score)[0]]
        procs.sort(key=lambda p: (-p.score, p.pid))
        return files, procs

    def write_report(self):
        files, procs = self.findings()
        os.makedirs(common.REPORTS_DIR, exist_ok=True)
        stamp = self.started.strftime("%Y%m%d_%H%M%S")
        html_path = os.path.join(common.REPORTS_DIR, f"report_{stamp}.html")
        json_path = os.path.join(common.REPORTS_DIR, f"report_{stamp}.json")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(render_html(self, files, procs))
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(self.as_json(files, procs), f, ensure_ascii=False, indent=2)

        counts = {"danger": 0, "warn": 0, "info": 0}
        for x in files + procs:
            counts[level(x.score)[0]] += 1
        log("")
        log("=" * 60)
        log(f"Готово за {fmt_duration(datetime.datetime.now() - self.started)}.")
        log(f"Опасно: {counts['danger']}   Подозрительно: {counts['warn']}   Стоит проверить: {counts['info']}")
        for fi in files[:10]:
            log(f"  [{fi.score:>3}] {fi.path}")
        for pi in procs[:5]:
            log(f"  [{pi.score:>3}] процесс {pi.name} (PID {pi.pid})")
        log(f"Отчёт: {html_path}")
        if IS_WIN and not self.args.no_open:
            try:
                os.startfile(html_path)
            except Exception:
                pass
        return 2 if counts["danger"] else (1 if counts["warn"] else 0)

    def as_json(self, files, procs):
        return {
            "version": VERSION, "started": self.started.isoformat(timespec="seconds"),
            "mode": "full" if self.args.full else "quick", "admin": self.admin, "notes": self.notes,
            "stats": self.stats,
            "files": [{"path": f.path, "score": f.score, "reasons": f.reasons, "contexts": f.contexts,
                       "sha256": f.sha256, "size": f.size, "signature": f.sig_status, "signer": f.signer,
                       "yara": f.yara, "virustotal": f.vt, "opentip": f.opentip, "imphash": getattr(f, "imphash", "") or ""
                        , "motw": bool(getattr(f, "motw", False)),
                         "archive": bool(getattr(f, "is_archive", False)),
                         "infostealer": bool(getattr(f, "infostealer_flag", False))} for f in files],
            "processes": [{"pid": p.pid, "name": p.name, "exe": p.exe, "cmdline": p.cmdline,
                           "parent": p.parent_name, "score": p.score, "reasons": p.reasons,
                           "remotes": p.remotes, "yara": p.yara} for p in procs],
            "autoruns": self.autoruns,
            "baseline_diff": self.baseline_diff,
            "coverage": self.coverage_view(),
            "groups": self.group_view(),
            "archives": {"count": len([fi for fi in self.files.values() if getattr(fi, "is_archive", False)]),
                         "limits": common.ARCHIVE_LIMITS,
                         "skipped": int(self.stats.get("archives_skipped", 0))},
                "drivers_ioc": {"checked": bool(getattr(self.args, "drivers_ioc", False)),
                                "count": int(self.stats.get("drivers_checked", 0)),
                                "hits": [p for p in (self.drivers_snapshot or []) if p.get("sha256", "").lower() in {h.strip().lower() for h in common.DRIVER_IOC_SHA256}][:8]},
                "memory_yara": {"checked": bool(getattr(self.args, "memory_yara", False)) and not bool(getattr(self.args, "no_memory", False)),
                                "regions": int(self.stats.get("mem_yara_regions_scanned", 0)),
                                "denied": int(self.stats.get("mem_yara_regions_denied", 0)),
                                "hits": int(self.stats.get("mem_yara_hits", 0))}
        }


def bases_probe(json_output=False):
    """Быстрая проверка доступности баз: загружает хеши и правила и считает их.

    Ничего не сканирует и в сеть не ходит — только открывает базы локально
    (это и есть «проверка по API», а не просто наличие папки/ключей).
    Возвращает код 0, если базы загружены и не пустые; при --json печатает одну строку JSON.
    """
    info = {}
    try:
        info = common.load_db_info() or {}
    except Exception:
        info = {}

    error = None
    hashdb = None
    try:
        hashdb = common.load_hashdb()
    except Exception as e:
        error = f"база хешей не загрузилась: {e}"
    rules = None
    try:
        rules = common.load_rules()
    except Exception as e:
        error = (error + "; " if error else "") + f"правила не загрузились: {e}"

    hash_count = len(hashdb) if hashdb else 0
    rules_count = common.count_rules(rules) if rules else 0
    imphash_count = 0
    try:
        with open(os.path.join(common.DATA_DIR, imphash_db.FILE_NAME), "r", encoding="utf-8") as f:
            imphash_count = sum(1 for line in f if line.strip())
    except OSError:
        imphash_count = 0
    h_group = f"{hash_count:,}".replace(",", " ")
    r_group = f"{rules_count:,}".replace(",", " ")
    ready = error is None and (hash_count + rules_count) > 0
    record = {
        "ok": ready,
        "hashdb": hash_count,
        "rules": rules_count,
        "imphashes": imphash_count,
        "updated": info.get("updated", ""),
        "detail": error
        or (f"{h_group} хешей, {r_group} правил" if (hash_count + rules_count) > 0
            else "базы не загружены — нажмите «Обновить базы» в StoneWall Desktop"),
    }

    if json_output:
        print(json.dumps(record, ensure_ascii=False))
    else:
        print(f"{'OK' if ready else 'HE ГОТОВО'}: {record['detail']}")
        if record["updated"]:
            print(f"Обновлены: {record['updated']}")
    return 0 if ready else 1


def fmt_duration(td):
    s = int(td.total_seconds())
    return f"{s // 60} мин {s % 60} с" if s >= 60 else f"{s} с"


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

CSS = """
*{box-sizing:border-box}body{font:15px/1.5 -apple-system,'Segoe UI',Roboto,Arial,sans-serif;margin:0;
background:#f4f5f7;color:#1d2433}main{max-width:1100px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}.muted{color:#6b7385}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:20px 0}
.tile{background:#fff;border-radius:10px;padding:14px 16px;border:1px solid #e3e6ec}
.tile b{display:block;font-size:26px}.tile.danger b{color:#c62828}.tile.warn b{color:#c77700}
.tile.info b{color:#1f5fbf}.card{background:#fff;border:1px solid #e3e6ec;border-left:5px solid #999;
border-radius:10px;padding:14px 18px;margin:10px 0}.card.danger{border-left-color:#c62828}
.card.warn{border-left-color:#e09200}.card.info{border-left-color:#3b7ddd}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:20px;
margin-right:8px;color:#fff}.badge.danger{background:#c62828}.badge.warn{background:#e09200}
.badge.info{background:#3b7ddd}.path{font-family:Consolas,monospace;font-size:13.5px;word-break:break-all}
ul{margin:6px 0 6px 0;padding-left:22px}li.minus{color:#2e7d32}.pts{font-family:Consolas,monospace;
color:#6b7385;font-size:12px;margin-left:6px}.meta{font-size:13px;color:#4a5263;margin-top:6px}
.meta code{font-size:12.5px}table{width:100%;border-collapse:collapse;background:#fff;font-size:13px}
td,th{border-bottom:1px solid #eceef2;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f0f2f5}td.path{font-size:12.5px}details{margin:14px 0}summary{cursor:pointer;
font-weight:600}.notes{background:#fff8e1;border:1px solid #f3d98b;border-radius:10px;padding:10px 16px}
.ok{background:#e8f5e9;border:1px solid #b9dfbc;border-radius:10px;padding:14px 18px}
a{color:#1f5fbf}
"""


def esc(s):
    return html.escape(str(s if s is not None else ""))


def reasons_html(reasons):
    items = sorted(reasons.items(), key=lambda kv: -kv[1])
    out = []
    for text, pts in items:
        if pts == 0:
            continue
        cls = ' class="minus"' if pts < 0 else ""
        sign = f"+{pts}" if pts > 0 else f"−{abs(pts)}"
        out.append(f"<li{cls}>{esc(text)}<span class='pts'>{sign}</span></li>")
    return "<ul>" + "".join(out) + "</ul>"


def file_card(fi):
    cls, label = level(fi.score)
    meta = []
    if fi.contexts:
        meta.append("<b>Где встречается:</b><ul>" + "".join(f"<li>{esc(c)}</li>" for c in fi.contexts[:8])
                    + (f"<li>…и ещё {len(fi.contexts) - 8}</li>" if len(fi.contexts) > 8 else "") + "</ul>")
    sig = {"Valid": "действительная", "NotSigned": "нет подписи", "HashMismatch": "повреждена",
           "NotTrusted": "недоверенная", "UnknownError": "не удалось проверить"}.get(fi.sig_status, fi.sig_status)
    line = []
    if fi.sig_status:
        line.append(f"Подпись: {esc(sig)}" + (f" — {esc(fi.signer)}" if fi.signer else ""))
    if fi.size is not None:
        line.append(f"Размер: {fi.size:,} байт".replace(",", " "))
    if fi.imphash:
        line.append(f"Imphash: <code>{esc(fi.imphash)}</code>")
    if fi.sha256:
        line.append(f"SHA-256: <code>{fi.sha256}</code> · "
                    f"<a href='https://www.virustotal.com/gui/file/{fi.sha256}' target='_blank'>открыть на VirusTotal</a>")
    if fi.error:
        line.append(f"Примечание: {esc(fi.error)}")
    if line:
        meta.append("<br>".join(line))
    return (f"<div class='card {cls}'><span class='badge {cls}'>{label} · {fi.score}</span>"
            f"<span class='path'>{esc(fi.path)}</span>{reasons_html(fi.reasons)}"
            f"<div class='meta'>{''.join(meta)}</div></div>")


def proc_card(pi):
    cls, label = level(pi.score)
    meta = [f"Файл: <span class='path'>{esc(pi.exe or 'неизвестно')}</span>",
            f"Запущен из: {esc(pi.parent_name or '—')} (PID {pi.ppid})"]
    if pi.username:
        meta.append(f"Пользователь: {esc(pi.username)}")
    if pi.cmdline:
        meta.append(f"Команда: <code>{esc(pi.cmdline[:600])}</code>")
    if pi.remotes:
        meta.append("Соединения: " + esc(", ".join(pi.remotes[:10])))
    return (f"<div class='card {cls}'><span class='badge {cls}'>{label} · {pi.score}</span>"
            f"<b>{esc(pi.name)}</b> <span class='muted'>PID {pi.pid}</span>{reasons_html(pi.reasons)}"
            f"<div class='meta'>{'<br>'.join(meta)}</div></div>")


def render_html(sc, files, procs):
    counts = {"danger": 0, "warn": 0, "info": 0}
    for x in files + procs:
        counts[level(x.score)[0]] += 1
    db = common.load_db_info()
    parts = [f"<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Отчёт сканера — {sc.started:%d.%m.%Y %H:%M}</title><style>{CSS}</style></head><body><main>"]
    parts.append(f"<h1>Отчёт о проверке</h1><div class='muted'>{sc.started:%d.%m.%Y %H:%M} · "
                 f"{'полная проверка дисков' if sc.args.full else 'быстрая проверка'} · "
                 f"длительность {fmt_duration(datetime.datetime.now() - sc.started)} · "
                 f"{'с правами администратора' if sc.admin else 'без прав администратора'}<br>"
                 f"Папка данных: <span class='path'>{esc(common.DATA_DIR)}</span></div>")
    parts.append("<div class='summary'>"
                 f"<div class='tile danger'><b>{counts['danger']}</b>Опасно</div>"
                 f"<div class='tile warn'><b>{counts['warn']}</b>Подозрительно</div>"
                 f"<div class='tile info'><b>{counts['info']}</b>Стоит проверить</div>"
                 f"<div class='tile'><b>{sc.stats['files_scanned']}</b>файлов проверено</div>"
                 f"<div class='tile'><b>{len(sc.procs)}</b>процессов</div>"
                 f"<div class='tile'><b>{len(sc.autoruns)}</b>записей автозагрузки</div></div>")
    if sc.baseline_diff.get("has_baseline"):
        parts.append(f"<div class='muted'>Базовая дельта автозагрузки: новых записей — <b>{len(sc.baseline_diff.get('added') or [])}</b>"
                     f", больше не автозагрузка — <b>{len(sc.baseline_diff.get('removed') or [])}</b>"
                     " (новая persistence — это WARN-заметка, оценка по правилам остаётся).</div>")
    n_hashes = f"{len(sc.hashdb) if sc.hashdb else 0:,}".replace(",", " ")
    parts.append(f"<div class='muted'>Базы: хешей — {n_hashes}, правил YARA — {sc.rules_count}"
                 + (f", обновлены {esc(db.get('updated'))}" if db.get("updated") else "")
                 + f"; на VirusTotal проверено файлов: {sc.stats['vt_checked']}.</div>")
    cov = sc.coverage_view()
    cov_rows = "".join(f"<li><b>{esc(k)}</b> — {esc(str(v.get('status')))}: {esc(str(v.get('detail')))}</li>" for k, v in cov.get("blocks", {}).items())
    parts.append(f"<div class='summary'><h2>Покрытие этой проверки</h2><p class='muted'>Вердикт покрытия: <b>{esc(str(cov.get('verdict')))}</b>"
                 f" (режим {esc(str(cov.get('mode')))}, админ: {'да' if cov.get('admin') else 'нет'}). "
                 "Не нашли — не значит не смотрели: каждый блок честно помечен.</p><ul>" + cov_rows + "</ul></div>")
    grp = sc.group_view()
    if grp:
        rows = "".join(f"<li><b>{esc(str(g.get('kind')))} {esc(str(g.get('name')))}</b> — max <b>{int(g.get('score') or 0)}</b> ({esc(str(g.get('max_level') or ''))}, {int(g.get('count') or 0)} шт.) — {esc(str(g.get('sample')))}</li>" for g in grp)
        parts.append(f"<div class='summary'><h2>Группы (max по экземплярам, не сумма)</h2><ul>" + rows + "</ul></div>")
    if sc.notes:
        parts.append("<h2>Ограничения этой проверки</h2><div class='notes'><ul>"
                     + "".join(f"<li>{esc(n)}</li>" for n in sc.notes) + "</ul></div>")
    if not files and not procs:
        parts.append("<h2>Результат</h2><div class='ok'>Подозрительного не найдено. Это хороший знак, "
                     "но не гарантия: сканер не видит руткиты и новые вирусы, которых ещё нет в базах.</div>")
    if files:
        parts.append("<h2>Файлы и записи автозагрузки</h2>" + "".join(file_card(f) for f in files))
    if procs:
        parts.append("<h2>Процессы</h2>" + "".join(proc_card(p) for p in procs))

    parts.append("<h2>Как читать отчёт</h2><ul>"
                 "<li>Баллы складываются из признаков. Один признак сам по себе почти ничего не значит; "
                 "важно их сочетание.</li>"
                 "<li><b>Опасно</b> — файл есть в базе вредоносов, совпал с надёжным правилом или его "
                 "считают вредоносным несколько антивирусов на VirusTotal.</li>"
                 "<li><b>Подозрительно</b> и <b>Стоит проверить</b> — повод открыть ссылку на VirusTotal "
                 "и посмотреть, что это за программа. Здесь бывают ложные срабатывания: самодельные утилиты, "
                 "игры, портативные программы.</li>"
                 "<li>Описания правил YARA пишут авторы правил, поэтому они на английском.</li>"
                 "<li>Если нашлось опасное: поместите файл в карантин (команда «stonewall quarantine add»), удалите запись "
                 "автозагрузки и проверьте компьютер Kaspersky Virus Removal Tool или Dr.Web CureIt.</li></ul>")

    rows = []
    for pi in sorted(sc.procs, key=lambda p: p.name.lower()):
        fi = pi.file
        signer = (fi.signer or ("нет подписи" if fi.sig_status == "NotSigned" else "")) if fi else ""
        rows.append(f"<tr><td>{pi.pid}</td><td>{esc(pi.name)}</td><td class='path'>{esc(pi.exe)}</td>"
                    f"<td>{esc(signer)}</td><td>{len(pi.remotes) or ''}</td></tr>")
    parts.append(f"<details><summary>Все процессы ({len(sc.procs)})</summary><table><tr><th>PID</th>"
                 f"<th>Имя</th><th>Файл</th><th>Подпись</th><th>Соед.</th></tr>{''.join(rows)}</table></details>")
    rows = []
    for a in sc.autoruns:
        fi = sc.files.get(Places.k(a["path"])) if a.get("path") else None
        signer = (fi.signer or ("нет подписи" if fi.sig_status == "NotSigned" else "")) if fi else ""
        rows.append(f"<tr><td>{esc(a['location'])}</td><td>{esc(a['name'])}</td>"
                    f"<td class='path'>{esc(a['command'][:400])}</td><td>{esc(signer)}</td></tr>")
    parts.append(f"<details><summary>Вся автозагрузка ({len(sc.autoruns)})</summary><table><tr><th>Где</th>"
                 f"<th>Имя</th><th>Команда</th><th>Подпись</th></tr>{''.join(rows)}</table></details>")
    parts.append("</main></body></html>")
    return "".join(parts)


# ---------------------------------------------------------------------------

def selftest():
    common.setup_console()
    ok = True
    sample = common.eicar_bytes()
    sha = hashlib.sha256(sample).hexdigest()
    print(f"Тестовый образец EICAR: SHA-256 {'совпадает' if sha == common.EICAR_SHA256 else 'НЕ совпадает'}")
    ok &= sha == common.EICAR_SHA256
    db = common.load_hashdb()
    if db:
        hit = sha in db
        print(f"База хешей ({len(db)} записей): образец {'найден' if hit else 'НЕ найден'}")
        ok &= hit
    else:
        print("База хешей не загружена (нажмите «Обновить базы» в StoneWall Desktop)")
    rules = common.load_rules()
    if rules:
        matches = [m.rule for m in rules.match(data=sample)]
        print(f"Правила YARA ({common.count_rules(rules)}): совпадения — {', '.join(matches) or 'нет'}")
        ok &= "Test_EICAR_File" in matches
    else:
        print("Правила YARA не загружены")
        ok = False
    if IS_WIN:
        print(f"Права администратора: {'есть' if winmem.is_admin() else 'нет'}")
        try:
            winmem.MemoryReader()
            print("Чтение памяти процессов: доступно")
        except Exception as e:
            print(f"Чтение памяти процессов: недоступно ({e})")
    print("Самопроверка пройдена." if ok else "Самопроверка НЕ пройдена.")
    if ok:
        print("Запустить проверку компьютера: StoneWall Desktop от имени администратора")
    return 0 if ok else 1


def add_arguments(ap):
    ap.add_argument("--full", action="store_true", help="проверить все локальные диски (долго)")
    ap.add_argument("--fast", action="store_true", help="не проверять библиотеки, загруженные в процессы")
    ap.add_argument("--no-memory", action="store_true", help="не проверять память процессов")
    ap.add_argument("--memory-only", action="store_true",
                    help="проверить только память процессов — самый быстрый режим (без файлов и автозагрузки)")
    ap.add_argument("--paths-only", action="store_true",
                    help="проверять только указанные пути (не добавлять быстрые/полные корни)")
    ap.add_argument("--archive-skip", action="store_true",
                    help="контейнеры не раскрываются (fx-контракт): архивы видны как файлы по байтам контейнера, счётчик в покрытии/архивах; внутренности — когда распаковка")
    ap.add_argument("--infostealer-scan", action="store_true",
                    help="снимок инфостилер-маркеров по именам (Login Data/Cookies/Local State/logins.json/key4.db/signons.sqlite/web data вне каталогов профилей браузеров). НЕ RestartManager API (граница слайса, честно); default: не проверяем")
    ap.add_argument("--drivers-ioc", action="store_true",
                    help="список загруженных драйверов ядра (EnumDeviceDrivers file-path+sha256) vs offline IOC-набор (пуст по умолчанию, env STONEWALL_DRIVER_IOC_EXTRA=sha,… пример-контур; реальный LOLDrivers download-контур позже — честно)")
    ap.add_argument("--memory-yara", action="store_true",
                    help="YARA только по приватным RX/RWX регионам процессов (winmem.suspicious_regions; 16МБ/регион, 5с таймаут/регион, parallel ThreadPool; --no-memory → не смотрели; yara-python на этом слайсе, crate yara-x памяти — когда engine flips #5, честно)")
    ap.add_argument("--baseline", nargs="?", const="<data>/baseline.json", default=None, metavar="ФАЙЛ",
                    help="дельта автозагрузки против снимка baseline.json (WARN новые persistence); без пути — <папка данных>/baseline.json. Снимок пишется каждый запуск.")
    ap.add_argument("--engine-bases", choices=["py", "rust"], default="rust",
                    help="движок баз/скана: rust — stonewall-core бинарь (по умолчанию), py — python-зонд (fallback)")
    ap.add_argument("--incremental", action="store_true",
                    help="инкремент: пропускать неизменившиеся папки по индексу mtime/size (путь — данные скана)")
    ap.add_argument("--no-vt", action="store_true", help="не обращаться к VirusTotal")
    ap.add_argument("--no-opentip", action="store_true", help="не обращаться к Kaspersky OpenTIP")
    ap.add_argument("--offline", action="store_true",
                    help="не обращаться в интернет вообще (сейчас это то же, что --no-vt и --no-opentip)")
    ap.add_argument("--vt-key", help="ключ VirusTotal (иначе берётся из config.json или VT_API_KEY)")
    ap.add_argument("--vt-limit", type=int, default=20, help="сколько файлов максимум проверить на VirusTotal")
    ap.add_argument("--opentip-key", help="ключ Kaspersky OpenTIP (иначе config.json или OPENTIP_API_KEY)")
    ap.add_argument("--opentip-limit", type=int, default=10, help="сколько файлов максимум проверить через Kaspersky OpenTIP")
    ap.add_argument("--no-open", action="store_true", help="не открывать отчёт после проверки")
    ap.add_argument("--clear-cache", action="store_true", help="сбросить кэш вердиктов и путей перед проверкой")
    ap.add_argument("paths", nargs="*", help="дополнительные файлы или папки для проверки")


def run(args):
    if args.offline:
        args.no_vt = True
        args.no_opentip = True
    try:
        if getattr(args, "clear_cache", False):
            try:
                cache = verdict_cache.VerdictCache(common.DATA_DIR)
                cache.clear()
                print("[*] Кэш вердиктов сброшен.")
            except Exception as e:
                print(f"[!] Не удалось сбросить кэш: {e}")
        return Scanner(args).run()
    except KeyboardInterrupt:
        print("\nОстановлено пользователем.")
        return 130

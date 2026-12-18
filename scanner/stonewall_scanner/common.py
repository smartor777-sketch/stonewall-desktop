"""Общие настройки, пути и загрузка баз для сканера."""
import base64
import hashlib
import json
import os
import sys
import tempfile

try:
    import yara
except ImportError:
    yara = None

APP_NAME = "stonewall-desktop"
# Имя папки данных осталось от первого названия проекта, чтобы у тех,
# кто уже пользуется сканером, не потерялись ключи, базы и отчёты.
DATA_DIR_NAME = "stonewall-desktop"
__version__ = "0.1.0"

IS_WIN = os.name == "nt"

# Папка самого пакета (код и встроенные правила).
PKG_DIR = os.path.dirname(os.path.abspath(__file__))
BUILTIN_RULES_DIR = os.path.join(PKG_DIR, "rules")


def default_data_dir():
    """Папка данных по умолчанию.

    Windows: %LOCALAPPDATA%\\stonewall-desktop
    Linux:   ~/.local/share/stonewall-desktop
    """
    if IS_WIN:
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, DATA_DIR_NAME)


# Если пользователь выбрал свою папку, путь к ней
# хранится в этом маленьком файле внутри папки по умолчанию.
HOME_POINTER_FILE = os.path.join(default_data_dir(), "home.txt")


def normalize_path(path):
    return os.path.abspath(os.path.expandvars(os.path.expanduser(path.strip().strip('"'))))


def _data_dir():
    """Возвращает (папка данных, откуда взята).

    Порядок: переменная окружения STONEWALL_SCANNER_HOME → своя папка из home.txt → папка по умолчанию.
    """
    if os.environ.get("STONEWALL_SCANNER_HOME"):
        # При --elevate папка передаётся новому окну через переменную; сохраняем, откуда она была взята.
        src = os.environ.get("STONEWALL_SCANNER_HOME_FROM", "env")
        return normalize_path(os.environ["STONEWALL_SCANNER_HOME"]), (src if src in ("env", "custom", "default") else "env")
    try:
        with open(HOME_POINTER_FILE, encoding="utf-8-sig") as f:
            custom = f.read().strip()
        if custom:
            return normalize_path(custom), "custom"
    except OSError:
        pass
    return default_data_dir(), "default"


def data_dir_source_text():
    return {"env": "задана приложением StoneWall Desktop",
            "custom": "выбрана в настройках StoneWall Desktop",
            "default": "по умолчанию"}[DATA_DIR_SOURCE]


DATA_DIR, DATA_DIR_SOURCE = _data_dir()
DB_DIR = os.path.join(DATA_DIR, "db")
RULES_DIR = os.path.join(DB_DIR, "rules")
RULES_CUSTOM_DIR = os.path.join(DB_DIR, "rules_custom")
RULES_STAGE_FILE = os.path.join(DB_DIR, "rules.yarc.stage")
RULES_XOR_KEY_ENV = "STONEWALL_RULES_XOR_KEY"
_RULES_XOR_SEED = b"stonewall-rule-db-v1"
LOCAL_RULES_DIR = os.path.join(DATA_DIR, "local_rules")
HASHES_FILE = os.path.join(DB_DIR, "hashes.bin")
COMPILED_RULES = os.path.join(DB_DIR, "rules.yarc")
RULES_CUSTOM_DIR = os.path.join(DB_DIR, "rules_custom")

ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst", ".cab", ".iso", ".wim", ".swm",
                ".jar", ".war", ".ear", ".apk", ".aab", ".zipx", ".lz", ".lz4", ".lzh", ".ace", ".arj", ".deb", ".rpm",
                ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".odg", ".epub", ".cbz", ".cbr", ".ipsw", ".dmg", ".squashfs", ".img")
ARCHIVE_DEPTH_LIMIT = int(os.environ.get("STONEWALL_ARCHIVE_DEPTH", "2"))
ARCHIVE_COUNT_LIMIT = int(os.environ.get("STONEWALL_ARCHIVE_COUNT", "200"))
ARCHIVE_BYTES_LIMIT = int(os.environ.get("STONEWALL_ARCHIVE_BYTES", str(128 * 1024 * 1024)))
MEM_YARA_REGION_MB = int(os.environ.get("STONEWALL_MEM_YARA_REGION_MB", "16"))
MEM_YARA_REGION_SEC = float(os.environ.get("STONEWALL_MEM_YARA_REGION_SEC", "5"))
MEM_YARA_MAX_REGIONS = int(os.environ.get("STONEWALL_MEM_YARA_MAX_REGIONS", "64"))
ARCHIVE_LIMITS = {"depth": ARCHIVE_DEPTH_LIMIT, "count": ARCHIVE_COUNT_LIMIT, "bytes": ARCHIVE_BYTES_LIMIT}

FIM_PATHS = ["{win}\\System32\\drivers\\etc\\hosts", "{win}\\System32\\sethc.exe", "{win}\\System32\\utilman.exe",
             "{win}\\System32\\osk.exe", "{win}\\System32\\Magnify.exe", "{win}\\System32\\Narrator.exe",
             "{win}\\System32\\amsi.dll", "{win}\\System32\\lsass.exe", "{win}\\System32\\winlogon.exe",
             "{win}\\System32\\drivers\\ndis.sys", "{win}\\System32\\drivers\\beep.sys"]
INFOSTEALER_FILE_MARKERS = ("login data", "local state", "logins.json", "cookies", "key4.db", "signons.sqlite",
                            "formhistory.sqlite", "web data", "places.sqlite")
INFOSTEALER_BROWSER_PROFILE_PATHS = ("user data\\chrome", "user data\\msedge", "opera software\\opera stable",
                                     "bravesoftware\\brave-browser", "yandex\\yandexbrowser\\user data",
                                     "mozilla\\firefox\\profiles")
DRIVER_IOC_SHA256 = [h for h in os.environ.get("STONEWALL_DRIVER_IOC_EXTRA", "").split(",") if h.strip().lower()]


def loaded_drivers():
    """Загруженные драйверы ядра: пути файлов (EnumDeviceDrivers/psapi), sha256 файла; не память/не RM.

    ctypes-обёртка; при недоступности API/прав → [] (покрытие честно). Nicht каталог — только загруженные сейчас.
    """
    out = []
    if not IS_WIN:
        return out
    try:
        import ctypes

        psapi = ctypes.windll.psapi
        buf = (ctypes.c_void_p * 4096)()
        needed = ctypes.c_ulong(0)
        if not psapi.EnumDeviceDrivers(ctypes.byref(buf), ctypes.sizeof(buf), ctypes.byref(needed)):
            return out
        n = min(needed.value // ctypes.sizeof(ctypes.c_void_p), 4095)
        for i in range(n):
            addr = buf[i]
            if not addr:
                continue
            name = ctypes.create_unicode_buffer(2048)
            k = psapi.GetDeviceDriverFileNameW(addr, name, 2048)
            p = name.value if k else ""
            if p:
                out.append({"path": p, "sha256": sha256_file(p), "present": os.path.isfile(p)})
    except Exception:
        pass
    return out


def is_infostealer_marker_file(path):
    """Маркер-файл инфостилера по базовому имени вне каталога профиля браузера (снимок по именам, НЕ RestartManager API).

    True: basename в INFOSTEALER_FILE_MARKERS и путь НЕ под известным каталогом профиля браузера (там эти файлы легитимны).
    RM-API-сессия не подключается (граница слайса честно: без ханипот-файлов/мониторинга — только статичный снимок имён в выдаче скана).
    """
    base = os.path.basename(path or "").lower().replace(" ", "")
    if not base:
        return False
    low = path.lower()
    for marker in INFOSTEALER_FILE_MARKERS:
        if base == marker.lower().replace(" ", ""):
            if any(br in low for br in INFOSTEALER_BROWSER_PROFILE_PATHS):
                return False
            return True
    return False


def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def fim_snapshot(admin=False):
    """Снимок защищённых путей (list-only presence+sha256, НЕ hash-mass, НЕ watcher, НЕ память).

    lsass.exe/... — локатор пути (present/hash файла), не чтение памяти (граница слайса #10/RestartManager).
    Возвращает [ {path, present, sha256, size, admin_readable} ].
    """
    out = []
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    for tpl in FIM_PATHS:
        p = tpl.replace("{win}", windir)
        present = os.path.isfile(p)
        out.append({"path": p, "present": present, "sha256": sha256_file(p) if present else "",
                    "size": os.path.getsize(p) if present else 0,
                    "admin_readable": bool(present and os.access(p, os.R_OK))})
    return out


def archive_info(path):
    """Архив-контейнер ли это (по расширению) — без вскрытия (контракт fx-этап)."""
    base = os.path.basename(path or "").lower()
    ext = os.path.splitext(base)[1].lower()
    is_archive = ext in ARCHIVE_EXTS
    return {"is_archive": is_archive, "ext": ext, "depth_limit": ARCHIVE_DEPTH_LIMIT,
            "count_limit": ARCHIVE_COUNT_LIMIT, "bytes_limit": ARCHIVE_BYTES_LIMIT}


def admit_archive(path, depth, opened_count, total_bytes):
    """Лимиты распаковки (применяются, когда появится распаковщик; сейчас — контракт видимости+skip).

    depth — текущая глубина вложенности контейнеров; opened_count — сколько контейнеров вскрыто за прогон;
    total_bytes — суммарно распаковано байт. False → дропнуть глубже (skip, не silent-clean: счётчик в отчёте).
    """
    try:
        return (depth <= ARCHIVE_DEPTH_LIMIT and opened_count <= ARCHIVE_COUNT_LIMIT
                and total_bytes <= ARCHIVE_BYTES_LIMIT) if archive_info(path)["is_archive"] else True
    except Exception:
        return True


def is_archive(path):
    return archive_info(path)["is_archive"]
DB_INFO_FILE = os.path.join(DB_DIR, "info.json")
QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")
REPORTS_DIR = os.path.join(DATA_DIR, "reports")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")

CONFIG_TEMPLATE = '{\n  "vt_api_key": "",\n  "abusech_auth_key": ""\n}\n'


def ensure_data_dir():
    """Создаёт папку данных и пустой config.json. Возвращает True, если config.json только что создан."""
    os.makedirs(LOCAL_RULES_DIR, exist_ok=True)
    if not os.path.isfile(CONFIG_FILE):
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            f.write(CONFIG_TEMPLATE)
        return True
    return False


def read_config_file():
    """Читает только config.json, без подстановки переменных окружения."""
    if not os.path.isfile(CONFIG_FILE):
        return {}
    with open(CONFIG_FILE, encoding="utf-8-sig") as f:
        return json.load(f)


def write_config_file(cfg):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, CONFIG_FILE)


def inside_git_repo(path):
    """True, если папка лежит внутри git-репозитория (там ключи легко случайно опубликовать)."""
    cur = os.path.abspath(path)
    while True:
        if os.path.isdir(os.path.join(cur, ".git")):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


# Внешние переменные, которые используют некоторые правила YARA.
YARA_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


def setup_console():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def load_config():
    cfg = {}
    if os.path.isfile(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, encoding="utf-8-sig") as f:
                cfg = json.load(f)
        except Exception as e:
            print(f"[!] Не удалось прочитать {CONFIG_FILE}: {e}")
    # Переменные окружения имеют приоритет над файлом.
    if os.environ.get("VT_API_KEY"):
        cfg["vt_api_key"] = os.environ["VT_API_KEY"]
    if os.environ.get("ABUSECH_AUTH_KEY"):
        cfg["abusech_auth_key"] = os.environ["ABUSECH_AUTH_KEY"]
    if os.environ.get("OPENTIP_APIKEY"):
        cfg["opentip_api_key"] = os.environ["OPENTIP_APIKEY"]
    elif os.environ.get("OPENTIP_API_KEY"):
        cfg["opentip_api_key"] = os.environ["OPENTIP_API_KEY"]
    return cfg


def load_db_info():
    try:
        with open(DB_INFO_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_db_info(info):
    os.makedirs(DB_DIR, exist_ok=True)
    with open(DB_INFO_FILE, "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=2)


class HashDB:
    """Отсортированный массив SHA-256 (по 32 байта) с двоичным поиском.

    Миллион хешей занимает 32 МБ памяти, поиск — около 20 сравнений.
    """

    def __init__(self, path=HASHES_FILE):
        with open(path, "rb") as f:
            self.data = f.read()
        if len(self.data) % 32:
            raise ValueError("файл базы хешей повреждён")
        self.n = len(self.data) // 32

    def __len__(self):
        return self.n

    def __contains__(self, hexdigest):
        try:
            key = bytes.fromhex(hexdigest)
        except (ValueError, TypeError):
            return False
        lo, hi = 0, self.n
        data = self.data
        while lo < hi:
            mid = (lo + hi) // 2
            cur = data[mid * 32: mid * 32 + 32]
            if cur < key:
                lo = mid + 1
            elif cur > key:
                hi = mid
            else:
                return True
        return False


def load_hashdb():
    if not os.path.isfile(HASHES_FILE):
        return None
    try:
        return HashDB()
    except Exception as e:
        print(f"[!] База хешей не загружена: {e}")
        return None


def _rule_sources():
    sources = {}
    for folder, prefix in ((BUILTIN_RULES_DIR, "builtin_"), (RULES_DIR, "db_"), (LOCAL_RULES_DIR, "local_"), (RULES_CUSTOM_DIR, "custom_")):
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder)):
            if name.lower().endswith((".yar", ".yara")):
                ns = prefix + os.path.splitext(name)[0]
                sources[ns] = os.path.join(folder, name)
    return sources


def _rules_xor_key():
    key = hashlib.sha256(_RULES_XOR_SEED + os.environ.get(RULES_XOR_KEY_ENV, "").encode("utf-8", "replace")).digest()
    return key


def xor_rules(data):
    if not isinstance(data, (bytes, bytearray)):
        return data
    key = _rules_xor_key()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _build_rules(verbose=True):
    import yara

    sources = _rule_sources()
    if not sources:
        return None
    try:
        return yara.compile(filepaths=sources, externals=YARA_EXTERNALS)
    except yara.Error as e:
        if verbose:
            print(f"[!] Ошибка компиляции правил, проверяю файлы по одному: {e}")
        good = {}
        for ns, path in sources.items():
            try:
                yara.compile(filepath=path, externals=YARA_EXTERNALS)
                good[ns] = path
            except yara.Error as e2:
                print(f"[!] Пропускаю файл правил {os.path.basename(path)}: {e2}")
        if not good:
            return None
        return yara.compile(filepaths=good, externals=YARA_EXTERNALS)


def _commit_rules_encoded(rules, path):
    os.makedirs(DB_DIR, exist_ok=True)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=DB_DIR, prefix=".rules_plain_", suffix=".tmp")
        rules.save(tmp)
        with open(tmp, "rb") as f:
            blob = f.read()
        os.close(fd)
        encoded = xor_rules(blob)
        fd2, tmp2 = tempfile.mkstemp(dir=DB_DIR, prefix=".rules_yarc_", suffix=".tmp")
        os.write(fd2, encoded)
        os.close(fd2)
        os.replace(tmp2, path)
    finally:
        for p in (tmp,):
            try:
                if p and os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass


def _load_rules_disk():
    if not os.path.isfile(COMPILED_RULES):
        return None
    blob = open(COMPILED_RULES, "rb").read()
    debug = os.environ.get("STONEWALL_RULES_DEBUG") == "1"
    for attempt, label in ((blob, "plain-first"), (xor_rules(blob), "xor-decoded")):
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=DB_DIR, prefix=".rules_dec_", suffix=".tmp")
            os.write(fd, attempt)
            os.close(fd)
            return yara.load(tmp)
        except Exception as e:
            if debug:
                print(f"[rules-dbg] load attempt {label} failed: {e}", file=sys.stderr)
        finally:
            try:
                if tmp and os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
    return None


def compile_rules(verbose=True):
    """Компилирует все правила (db/rules + db/local_rules + db/rules_custom) в db/rules.yarc на диске XOR-encoded.

    Плоский файл на диске — байткод, прогнанный xor_rules (ключ- производный от фикс. seed + STONEWALL_RULES_XOR_KEY).
    Загрузка декодирует во временный файл в памяти-окне и удаляет его. Обратно совместим: plain-файл старых баз грузится декодером (plain-first попытка).
    """
    rules = _build_rules(verbose)
    if rules is not None:
        _commit_rules_encoded(rules, COMPILED_RULES)
    return rules


def _smoke_rules(rules, paths):
    out, bad = [], False
    for p in paths or []:
        if not os.path.isfile(p):
            continue
        try:
            data = open(p, "rb").read()
        except Exception:
            continue
        try:
            n = len(rules.match(data=data))
            out.append((p, n))
        except Exception as e:
            print(f"[!] smoke-правило упало на {p}: {e}")
            bad = True
    return out, bad


def compile_rules_staged(smoke_paths=None):
    """Стенд: собрать во rules.yarc.stage (XOR на диске) → smoke на системных файлах/фикстуре → commit только при ok.
    При провале smoke stage удаляется, старый rules.yarc остаётся (откат не происходит)."""
    rules = _build_rules(True)
    if rules is None:
        return None
    try:
        _commit_rules_encoded(rules, RULES_STAGE_FILE)
    except Exception as e:
        print(f"[!] stage compile: {e}")
        return None
    smoke_paths = smoke_paths or [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", n) for n in ("notepad.exe", "kernel32.dll", "user32.dll")] + [os.path.join(os.environ.get("LOCALAPPDATA", r"C:\Users"), "Temp", "eicar_smoke.com")]
    out, bad = _smoke_rules(rules, smoke_paths)
    for p, n in out:
        print(f"[smoke] {p}: {n} matches")
    if bad:
        print("[!] smoke неуспешен — stage rules.yarc отброшен, старый rules.yarc оставлен (откат запрещён).")
        try:
            if os.path.isfile(RULES_STAGE_FILE):
                os.remove(RULES_STAGE_FILE)
        except Exception:
            pass
        return None
    try:
        os.replace(RULES_STAGE_FILE, COMPILED_RULES)
    except Exception as e:
        print(f"[!] commit stage: {e}")
        return None
    return rules


def refuse_downgrade(existing_info, incoming_stamp):
    prev = (existing_info or {}).get("updated") if isinstance(existing_info, dict) else None
    if not prev:
        return False
    try:
        return str(incoming_stamp) <= str(prev)
    except Exception:
        return False


def load_rules():
    """Загружает скомпилированные правила; перекомпилирует, если исходники новее.

    На диске rules.yarc XOR-encoded; декод во временный файл (короткоживущий), plain-first fallback для старых баз.
    """
    try:
        import yara
    except ImportError:
        print("[!] Библиотека yara-python не установлена — проверка правилами YARA отключена.")
        return None
    sources = _rule_sources()
    if not sources:
        return None
    newest = max(os.path.getmtime(p) for p in sources.values())
    if os.path.isfile(COMPILED_RULES) and os.path.getmtime(COMPILED_RULES) >= newest:
        return _load_rules_disk()
    print("[*] Компилирую правила YARA…")
    return compile_rules()


def count_rules(rules):
    try:
        return sum(1 for _ in rules)
    except Exception:
        return 0


# Тестовая строка EICAR хранится в перевёрнутом и закодированном виде,
# чтобы настоящий антивирус не принял сам сканер за тестовый файл.
_EICAR_REV_B64 = ("KkgrSCQhRUxJRi1UU0VULVNVUklWSVROQS1EUkFETkFUUy1SQUNJRSR9NylDQzcpXlAo"
                  "NDVYWlBcNFtQQUAlUCFPNVg=")
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def has_pe_header(head):
    """Проверяет, что данные начинаются с заголовка исполняемого файла Windows (MZ + PE)."""
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    return 0 < e_lfanew < len(head) - 4 and head[e_lfanew:e_lfanew + 4] == b"PE\0\0"


def eicar_bytes():
    return base64.b64decode(_EICAR_REV_B64)[::-1]

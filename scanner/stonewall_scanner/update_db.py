#!/usr/bin/env python3
"""Обновление баз сканера.

  * Хеши известных вредоносов — MalwareBazaar (abuse.ch). Нужен бесплатный ключ
    с https://auth.abuse.ch/ — укажите его в config.json («abusech_auth_key»),
    путь к файлу показывает StoneWall Desktop.
    Полную выгрузку abuse.ch просит скачивать не чаще раза в час.
  * Правила YARA — сборка YARA Forge (core / extended / full).
"""
import datetime
import io
import os
import re
import urllib.error
import urllib.parse
import time
import urllib.request
import zipfile

from . import common

# С 2026 года abuse.ch отдаёт выгрузки только по новому адресу, ключ вставляется в путь.
MB_FULL_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/sha256_full.txt.zip"
FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-{}.zip"
HEX64 = re.compile(rb"^[0-9a-fA-F]{64}$")


def download(url, headers=None, label=""):
    req = urllib.request.Request(url, headers={"User-Agent": "stonewall-desktop-updater/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r:
        total = int(r.headers.get("Content-Length") or 0)
        buf = io.BytesIO()
        done = 0
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            buf.write(chunk)
            done += len(chunk)
            mb = done / 1048576
            msg = f"\r    {label}: {mb:.1f} МБ" + (f" из {total / 1048576:.1f} МБ" if total else "")
            print(msg, end="", flush=True)
        print()
        return buf.getvalue()


def blob_preview(data, n=128):
    head = data[:n]
    hex_part = head[:32].hex() + ("…" if len(head) > 32 else "")
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in head)
    return f"{len(data)} байт, первые {min(len(head), n)}: {hex_part} | {printable}"


def update_hashes(auth_key):
    if not auth_key:
        print("[!] Нет ключа abuse.ch — база хешей не обновлена.")
        print("    Получите бесплатный ключ на https://auth.abuse.ch/ и впишите его в файл настроек:")
        print(f"    {common.CONFIG_FILE}")
        return None
    print("[*] Скачиваю базу хешей MalwareBazaar…")
    try:
        raw = download(MB_FULL_URL.format(key=urllib.parse.quote(auth_key.strip(), safe="")),
                       {"Auth-Key": auth_key.strip()}, "MalwareBazaar")
    except urllib.error.HTTPError as e:
        hint = {401: "ключ не принят", 403: "ключ не принят", 404: "адрес выгрузки не найден",
                410: "адрес выгрузки устарел", 429: "слишком частые запросы, подождите час"}.get(e.code, "")
        print(f"[!] MalwareBazaar ответил ошибкой {e.code}" + (f" ({hint})" if hint else "") + ".")
        return None
    except Exception as e:
        print(f"[!] Не удалось скачать базу хешей: {str(e).replace(auth_key, '***')}")
        return None

    hashes = set()
    last_error = "неизвестная ошибка"
    for attempt in range(2):
        try:
            raw = download(MB_FULL_URL.format(key=urllib.parse.quote(auth_key.strip(), safe="")),
                           {"Auth-Key": auth_key.strip()}, "MalwareBazaar")
            if len(hashes) == 0:
                try:
                    with zipfile.ZipFile(io.BytesIO(raw)) as z:
                        for name in z.namelist():
                            with z.open(name) as f:
                                for line in f:
                                    line = line.strip()
                                    if HEX64.match(line):
                                        hashes.add(bytes.fromhex(line.decode()))
                except zipfile.BadZipFile:
                    for line in raw.splitlines():
                        line = line.strip()
                        if HEX64.match(line):
                            hashes.add(bytes.fromhex(line.decode()))
        except urllib.error.HTTPError as e:
            last_error = f"HTTP {e.code}"
        except Exception as e:
            last_error = str(e).replace(auth_key, "***")
        if len(hashes) >= 1000:
            break
        if attempt == 0:
            print(f"    Повторная попытка через 5 секунд ({last_error})…")
            time.sleep(5)
    if len(hashes) < 1000:
        print(f"[!] В ответе слишком мало хешей ({len(hashes)}) — похоже, сервер вернул ошибку. База не изменена.")
        print("    " + blob_preview(raw if 'raw' in dir() else b"", 160))
        return None
    hashes.add(bytes.fromhex(common.EICAR_SHA256))  # для самопроверки
    data = b"".join(sorted(hashes))
    os.makedirs(common.DB_DIR, exist_ok=True)
    tmp = common.HASHES_FILE + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, common.HASHES_FILE)
    print(f"[+] Хешей в базе: {len(hashes):,}".replace(",", " "))
    return len(hashes)


def update_rules(package):
    print(f"[*] Скачиваю правила YARA Forge ({package})…")
    try:
        raw = download(FORGE_URL.format(package), label="YARA Forge")
    except Exception as e:
        print(f"[!] Не удалось скачать правила: {e}")
        return False
    os.makedirs(common.RULES_DIR, exist_ok=True)
    found = False
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for name in z.namelist():
            if name.lower().endswith(".yar"):
                # Оставляем только одну сборку, чтобы правила не дублировались.
                for old in os.listdir(common.RULES_DIR):
                    if old.startswith("yara-forge-"):
                        os.remove(os.path.join(common.RULES_DIR, old))
                with z.open(name) as src, open(os.path.join(common.RULES_DIR, f"yara-forge-{package}.yar"),
                                               "wb") as dst:
                    dst.write(src.read())
                found = True
                break
    if not found:
        print("[!] В архиве не нашлось файла с правилами.")
    return found


def add_arguments(ap):
    ap.add_argument("--rules", choices=["core", "extended", "full"], default="core",
                    help="набор правил YARA Forge: core — меньше ложных срабатываний (по умолчанию)")
    ap.add_argument("--skip-hashes", action="store_true", help="не обновлять базу хешей")
    ap.add_argument("--skip-rules", action="store_true", help="не обновлять правила YARA")
    ap.add_argument("--auth-key", help="ключ abuse.ch (иначе берётся из config.json)")


def run(args):
    cfg = common.load_config()
    incoming_stamp = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")
    info = common.load_db_info()
    if common.refuse_downgrade(info, incoming_stamp):
        print("[!] Откат запрещён: сохранённый пакет баз новее или равен входящему. Базы не изменены.")
        return 1
    if not args.skip_hashes:
        n = update_hashes(args.auth_key or cfg.get("abusech_auth_key"))
        if n:
            info["hashes"] = n
            info["hashes_updated"] = incoming_stamp
    _eicar = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "golden", "fixture", "eicar.com")
    if not os.path.isfile(_eicar):
        _eicar = None
    print("[*] Компилирую правила YARA (staged: stage → smoke на системных файлах/фикстуре → commit только при ok)…")
    try:
        rules = common.compile_rules_staged(smoke_paths=[_eicar] if _eicar else None)
    except ImportError:
        print("[!] Не установлена библиотека yara-python: pip install yara-python")
        return 1
    except Exception as e:
        print(f"[!] staged compile/smoke: {e}")
        return 1
    n_rules = common.count_rules(rules) if rules else 0
    print(f"[+] Правил YARA: {n_rules}")
    info["rules"] = n_rules
    info["updated"] = incoming_stamp
    common.save_db_info(info)
    print("[+] Готово. Проверить базы: stonewall self-test")
    print("    Запустить проверку компьютера: stonewall scan --elevate")
    return 0


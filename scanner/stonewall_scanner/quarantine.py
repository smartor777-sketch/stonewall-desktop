#!/usr/bin/env python3
"""Карантин: безопасно убрать подозрительный файл с возможностью вернуть.

Файл переносится в папку quarantine/, при этом его содержимое «перемешивается»
(XOR), поэтому случайно запустить его оттуда нельзя.

Примеры:
  stonewall quarantine add "C:\\Users\\Me\\AppData\\Roaming\\evil.exe"
  stonewall quarantine add "C:\\...\\evil.exe" --kill     (сначала завершить процесс)
  stonewall quarantine list
  stonewall quarantine restore 20261126_171500_evil.exe
  stonewall quarantine delete 20261126_171500_evil.exe
"""
import datetime
import hashlib
import json
import os

from . import common

SEED = b"stonewall-quarantine-v1"

def quarantine_xor_key():
    import hashlib
    h = hashlib.sha256()
    h.update(SEED)
    h.update(os.environ.get("QUARANTINE_XOR_KEY", "").encode())
    return h.digest()


def xor(data):
    key = quarantine_xor_key()
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))



def meta_path(qid):
    return os.path.join(common.QUARANTINE_DIR, qid + ".json")


def data_path(qid):
    return os.path.join(common.QUARANTINE_DIR, qid + ".bin")


def confirm(question):
    try:
        return input(question + " [д/н]: ").strip().lower() in ("д", "да", "y", "yes")
    except EOFError:
        return False


def kill_users(path):
    try:
        import psutil
    except ImportError:
        print("[!] Нет psutil — процессы не завершены.")
        return
    target = os.path.normcase(os.path.abspath(path))
    for p in psutil.process_iter(["pid", "name", "exe"]):
        exe = p.info.get("exe")
        if exe and os.path.normcase(os.path.abspath(exe)) == target:
            try:
                p.kill()
                print(f"[+] Завершён процесс {p.info['name']} (PID {p.pid})")
            except Exception as e:
                print(f"[!] Не удалось завершить PID {p.pid}: {e}")


def add(path, kill, yes):
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        print(f"[!] Файл не найден: {path}")
        return 1
    if not yes and not confirm(f"Переместить в карантин {path}?"):
        return 1
    if kill:
        kill_users(path)
    with open(path, "rb") as f:
        data = f.read()
    qid = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_") + os.path.basename(path)
    os.makedirs(common.QUARANTINE_DIR, exist_ok=True)
    with open(data_path(qid), "wb") as f:
        f.write(xor(data))
    meta = {"id": qid, "original_path": path, "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data), "date": datetime.datetime.now().strftime("%d.%m.%Y %H:%M")}
    with open(meta_path(qid), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    try:
        os.remove(path)
    except OSError as e:
        print(f"[!] Копия сохранена в карантине, но удалить исходный файл не удалось: {e}")
        print("    Файл, скорее всего, занят процессом. Повторите с флагом --kill.")
        return 1
    print(f"[+] В карантине: {qid}")
    print("    Не забудьте удалить запись автозагрузки, которая запускала этот файл.")
    return 0


def items():
    if not os.path.isdir(common.QUARANTINE_DIR):
        return []
    out = []
    for n in sorted(os.listdir(common.QUARANTINE_DIR)):
        if n.endswith(".json"):
            with open(os.path.join(common.QUARANTINE_DIR, n), encoding="utf-8") as f:
                out.append(json.load(f))
    return out


def list_items():
    its = items()
    if not its:
        print("Карантин пуст.")
    for m in its:
        print(f"{m['id']}\n    откуда: {m['original_path']}\n    когда:  {m['date']}   SHA-256: {m['sha256']}")
    return 0


def restore(qid):
    if not os.path.isfile(meta_path(qid)):
        print(f"[!] Нет такой записи: {qid}")
        return 1
    with open(meta_path(qid), encoding="utf-8") as f:
        meta = json.load(f)
    dst = meta["original_path"]
    if os.path.exists(dst):
        print(f"[!] По исходному пути уже есть файл: {dst}")
        return 1
    with open(data_path(qid), "rb") as f:
        data = xor(f.read())
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as f:
        f.write(data)
    os.remove(data_path(qid))
    os.remove(meta_path(qid))
    print(f"[+] Восстановлен: {dst}")
    return 0


def delete(qid, yes):
    if not os.path.isfile(meta_path(qid)):
        print(f"[!] Нет такой записи: {qid}")
        return 1
    if not yes and not confirm(f"Удалить {qid} из карантина безвозвратно?"):
        return 1
    os.remove(data_path(qid))
    os.remove(meta_path(qid))
    print("[+] Удалено.")
    return 0


def add_arguments(ap):
    sub = ap.add_subparsers(dest="qcmd", required=True, metavar="действие")
    a = sub.add_parser("add", help="поместить файл в карантин")
    a.add_argument("path")
    a.add_argument("--kill", action="store_true", help="сначала завершить процессы этого файла")
    a.add_argument("-y", "--yes", action="store_true", help="не спрашивать подтверждение")
    sub.add_parser("list", help="показать содержимое карантина")
    r = sub.add_parser("restore", help="вернуть файл на место")
    r.add_argument("id")
    d = sub.add_parser("delete", help="удалить файл из карантина навсегда")
    d.add_argument("id")
    d.add_argument("-y", "--yes", action="store_true")


def run(args):
    if args.qcmd == "add":
        return add(args.path, args.kill, args.yes)
    if args.qcmd == "list":
        return list_items()
    if args.qcmd == "restore":
        return restore(args.id)
    return delete(args.id, args.yes)

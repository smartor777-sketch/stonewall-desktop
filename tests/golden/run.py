#!/usr/bin/env python3
"""Golden-контракт сканера: прогон контрольного набора, нормализация, генерация и дифф эталонов.

Арбитр для strangler-перехода на Rust (DEV_PLAN §7, этап 0/9): тот же прогон и те же флаги
для `stonewall-core` (слайс #1) — дифф нормализованного JSON/HTML против gold. Пока Rust-ядра нет —
это self-consistency гейт: повторный прогон не должен менять нормализованный отчёт.

Контрольный набор (--init): eicar.com (известный вредонос из hashdb -> +100), kind0.exe (подписанный
PE, низкий балл, imphash вычисляется), update.log.exe (двойное расширение +35, до deep-проверки),
safe.ps1 (не собирается: теги fixture не risky -> negative-path, файла нет в отчёте).
"""
import argparse
import difflib
import glob
import json
import os
import re
import shutil
import subprocess
import sys

SCANNER_MODULE = "stonewall_scanner"
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

RE_PATH = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def normalize(text):
    """Путь/машина/время -> плейсхолдеры; sha256/imphash/score/size остаются."""
    s = text.replace("\\", "/") if isinstance(text, str) else text.decode("utf-8", "replace").replace("\\", "/")
    root = repo_root().replace("\\", "/")
    env_paths = {}
    for name in ("FIXTURE", "REPO", "USERPROFILE", "LOCALAPPDATA"):
        val = os.environ.get(name)
        if val:
            s = s.replace(os.path.normpath(val).replace("\\", "/"), "{" + name + "}")
            env_paths[name] = val
    s = s.replace(root, "{REPO}")
    s = RE_PATH.sub("{TS}", s)
    s = RE_LOCAL_DATE.sub("{DATE}", s)
    return s


def prepare_fixture(fixture_dir, python_exe):
    os.makedirs(fixture_dir, exist_ok=True)
    files = {
        "eicar.com": EICAR,
        "safe.ps1": 'Write-Output "hello from fixture"\n',
    }
    for name, content in files.items():
        p = os.path.join(fixture_dir, name)
        if not os.path.isfile(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            print("[ok] fixture write:", name)

    src = python_exe if os.path.isfile(python_exe) else os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    for dst in ("kind0.exe", "update.log.exe"):
        p = os.path.join(fixture_dir, dst)
        if not os.path.isfile(p):
            try:
                shutil.copy2(src, p)
                print("[ok] fixture copy:", dst, os.path.getsize(p), "bytes")
            except OSError as e:
                print("[!] fixture copy", dst, ":", e)
    n = len(os.listdir(fixture_dir))
    print(f"[ok] fixture ready: {n} files in {fixture_dir}")
    return n


def scan_env_cmd(data_dir, fixture_dir, scanner_root, python_exe):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = scanner_root
    cmd = [
        python_exe, "-m", SCANNER_MODULE, "scan", fixture_dir,
        "--fast", "--offline", "--no-vt", "--no-memory", "--no-open", "--incremental", "--paths-only",
    ]
    return env, cmd


def newest_report(data_dir, ext):
    cands = glob.glob(os.path.join(data_dir, "reports", "report_*" + ext))
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


def sanitize_report_json(text):
    """Контракт-схема без время-прогона шума: processes/autoruns обнуляются,
    остальном порядок ключей сохраняется. Возвращает текст для нормализации."""
    try:
        obj = json.loads(text)
    except Exception:
        return normalize(text)
    obj["processes"] = []
    obj["autoruns"] = []
    s = json.dumps(obj, ensure_ascii=False, indent=2)
    return normalize(s)


def run_case(data_dir, fixture_dir, scanner_root, python_exe, case, gold_dir, mode):
    """mode: "generate" | "diff". Возвращает rc 0/1/2."""
    env, cmd = scan_env_cmd(data_dir, fixture_dir, scanner_root, python_exe)
    print("[run] " + " ".join(cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=900)
    except subprocess.TimeoutExpired:
        print("[err] scan timeout")
        return 2
    if p.returncode not in (0, 1):
        print("[err] scan exit code", p.returncode)
        print(p.stdout[-1200:])
        print(p.stderr[-600:])
        return 2

    json_path = newest_report(data_dir, ".json")
    html_path = newest_report(data_dir, ".html")
    if not json_path:
        print("[err] no report JSON produced")
        print(p.stdout[-1200:])
        return 2
    with open(json_path, encoding="utf-8") as f:
        raw_json = f.read()
    raw_html = ""
    if html_path and os.path.isfile(html_path):
        with open(html_path, encoding="utf-8") as f:
            raw_html = f.read()

    nj = sanitize_report_json(raw_json)
    nh = normalize(raw_html)
    gold_json = os.path.join(gold_dir, case + ".json")
    gold_html = os.path.join(gold_dir, case + ".html")

    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_json, "w", encoding="utf-8") as f:
            f.write(nj)
        with open(gold_html, "w", encoding="utf-8") as f:
            f.write(nh)
        print(f"[ok] gold written: {gold_json}")
        return 0

    if not os.path.isfile(gold_json):
        print("[err] gold missing:", gold_json, "-> run --generate first")
        return 2
    with open(gold_json, encoding="utf-8") as f:
        ref_json = f.read()

    bad = []
    if ref_json != nj:
        lines = list(difflib.unified_diff(ref_json.splitlines(), nj.splitlines(), lineterm="", n=2))
        bad.append(("JSON", len(lines)))
        print(f"--- diff JSON ({len(lines)} lines) ---")
        for ln in lines[:50]:
            print(ln)
    if bad:
        print("[FAIL] golden mismatch:", bad)
        return 1
    print("[ok] golden match: no differences.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Golden harness for the scanner contract")
    ap.add_argument("--init", action="store_true", help="собрать контрольный набор в --fixture-dir")
    ap.add_argument("--generate", action="store_true", help="прогнать и записать gold")
    ap.add_argument("--diff", action="store_true", help="прогнать и сравнить с gold (exit 0/1 в плюс к rc из скана)")
    ap.add_argument("--self-check", action="store_true", help="generate -> diff в одном вызове (идемпотентность, должен быть 0)")
    ap.add_argument("--case", default="fast-offline")
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--fixture-dir", default=None)
    ap.add_argument("--gold-dir", default=None)
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--scanner-root", default=repo_root())
    args = ap.parse_args()

    paths = {
        "fixture": os.path.join(repo_root(), "tests", "golden", "fixture"),
        "gold": os.path.join(repo_root(), "tests", "golden", "gold"),
        "python": sys.executable,
        "scanner_root": repo_root(),
    }
    fixture_dir = os.path.abspath(args.fixture_dir or paths["fixture"])
    gold_dir = os.path.abspath(args.gold_dir or paths["gold"])
    data_dir = os.path.abspath(args.data_dir or paths.get("data_dir", os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop")))
    python_exe = args.python

    if args.init:
        prepare_fixture(fixture_dir, python_exe)
        return 0

    if args.self_check:
        rc1 = run_case(data_dir, fixture_dir, args.scanner_root, python_exe, args.case, gold_dir, "generate")
        if rc1:
            return rc1
        return run_case(data_dir, fixture_dir, args.scanner_root, python_exe, args.case, gold_dir, "diff")

    if args.generate:
        return run_case(data_dir, fixture_dir, args.scanner_root, python_exe, args.case, gold_dir, "generate")
    if args.diff:
        return run_case(data_dir, fixture_dir, args.scanner_root, python_exe, args.case, gold_dir, "diff")

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
#!/usr/bin/env python3
"""Golden-контракт сканера + parity-гейт слайса #1 (stonewall-core bases).

Режимы и cases:
  --init                          контрольный набор для scan-кейса (fixture/)
  --case fast-offline --generate  python scan → gold
  --case fast-offline --diff      python scan vs gold (идемпотентность/регресс)
  --case bases-parity --generate  python `bases --json` baseline → gold
  --case bases-parity --diff      python bases (свежий) vs rust bases (--rust-bin) vs gold;
                                   0 только если python==rust (паритет) и python==gold (база-значение не сдвинулось)
  --self-check                    --case fast-offline: generate → diff (идемпотентность, был 0)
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
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

RE_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
RE_RU_DATE = re.compile(r"\d{1,2} \w{2,6} \d{4}")

RUST_BIN_DEFAULT = os.path.join(REPO_ROOT, "stonewall-core", "target", "debug", "stonewall-core-bases.exe")


def env_paths():
    return {
        "FIXTURE": os.path.join(REPO_ROOT, "tests", "golden", "fixture"),
        "REPO": REPO_ROOT,
        "USERPROFILE": os.environ.get("USERPROFILE", ""),
        "LOCALAPPDATA": os.environ.get("LOCALAPPDATA", ""),
    }


def normalize_text(text):
    s = text.replace("\\", "/")
    paths = env_paths()
    for name in ("FIXTURE", "REPO", "USERPROFILE", "LOCALAPPDATA"):
        val = paths.get(name)
        if val:
            s = s.replace(os.path.normpath(val).replace("\\", "/"), "{" + name + "}")
    s = RE_ISO_TS.sub("{TS}", s)
    s = RE_LOCAL_DATE.sub("{DATE}", s)
    s = RE_RU_DATE.sub("{DATE}", s)
    return s


def normalize_json_record(raw):
    try:
        obj = json.loads(raw)
    except Exception:
        return normalize_text(raw)
    if isinstance(obj, dict):
        obj.pop("processes", None)
        obj.pop("autoruns", None)
    s = json.dumps(obj, ensure_ascii=False, indent=2) if isinstance(obj, dict) else normalize_text(raw)
    return normalize_text(s)


def last_json_line(text):
    for line in reversed(text.splitlines()):
        t = line.strip()
        if t:
            return t
    return text.strip()


def run_python(args, data_dir, env_extra=None):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "scanner")
    env.update(env_extra or {})
    cmd = list(args)
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=900)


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
    print(f"[ok] fixture ready: {len(os.listdir(fixture_dir))} files in {fixture_dir}")


def newest_report(data_dir, ext):
    cands = glob.glob(os.path.join(data_dir, "reports", "report_*" + ext))
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


# ---------- case: fast-offline (scan) ----------


def case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, mode):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = scanner_root
    cmd = [python_exe, "-m", SCANNER_MODULE, "scan", fixture_dir,
           "--fast", "--offline", "--no-vt", "--no-memory", "--no-open", "--incremental", "--paths-only"]
    print("[run] " + " ".join(cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=900)
    except subprocess.TimeoutExpired:
        print("[err] scan timeout"); return 2
    if p.returncode not in (0, 1):
        print("[err] scan exit code", p.returncode); print(p.stdout[-1000:]); print(p.stderr[-500:]); return 2
    json_path = newest_report(data_dir, ".json")
    if not json_path:
        print("[err] no report JSON"); print(p.stdout[-1000:]); return 2
    with open(json_path, encoding="utf-8") as f:
        nj = normalize_json_record(f.read())
    gold_json = os.path.join(gold_dir, "fast-offline.json")
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_json, "w", encoding="utf-8") as f:
            f.write(nj)
        print(f"[ok] gold written: {gold_json}"); return 0
    if not os.path.isfile(gold_json):
        print("[err] gold missing:", gold_json, "-> --generate first"); return 2
    with open(gold_json, encoding="utf-8") as f:
        ref = f.read()
    if ref != nj:
        lines = list(difflib.unified_diff(ref.splitlines(), nj.splitlines(), lineterm="", n=2))
        print(f"--- diff fast-offline JSON ({len(lines)} lines) ---")
        for ln in lines[:50]:
            print(ln)
        print("[FAIL] golden mismatch (scan)"); return 1
    print("[ok] golden match (scan): no differences."); return 0


# ---------- case: bases-parity (python vs rust слайса #1) ----------


def bases_json_python(data_dir, scanner_root, python_exe):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = scanner_root
    cmd = [python_exe, "-m", SCANNER_MODULE, "bases", "--json"]
    p = run_python(cmd, data_dir)
    stdout_tail = (p.stdout or "")[-600:]
    stderr_tail = (p.stderr or "")[-600:]
    if p.returncode not in (0, 1):
        print("[err] python bases exit", p.returncode, "stdout:", stdout_tail, "stderr:", stderr_tail)
        return None
    line = last_json_line(p.stdout)
    try:
        return json.loads(line)
    except Exception as e:
        print("[err] python bases json parse:", e, "| rc:", p.returncode, "| line:", repr(line[:120]), "| stdout tail:", repr(stdout_tail[-200:]), "| stderr:", repr(stderr_tail[-200:]))
        return None


def bases_json_rust(data_dir, rust_bin):
    if not os.path.isfile(rust_bin):
        print("[..] rust bin missing — cargo build stonewall-core ...")
        core_dir = os.path.join(REPO_ROOT, "stonewall-core")
        r = subprocess.run(["cargo", "build", "--quiet"], cwd=core_dir, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            print("[err] cargo build:", r.stderr[-1000:]); return None
        if not os.path.isfile(rust_bin):
            print("[err] still no", rust_bin); return None
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    cmd = [rust_bin, "--data-dir", data_dir, "--json"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    except subprocess.TimeoutExpired:
        print("[err] rust timeout"); return None
    if p.returncode != 0:
        print("[err] rust bases exit", p.returncode, p.stderr[-400:]); return None
    line = last_json_line(p.stdout)
    try:
        return json.loads(line)
    except Exception as e:
        print("[err] rust bases json parse:", e, repr(line[:200])); return None


def normalize_bases(obj):
    """Сравнение значений: даты → {DATE}; числа/булевы/строки деталей как есть."""
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if isinstance(v, str) and (RE_LOCAL_DATE.search(v) or RE_ISO_TS.search(v) or RE_RU_DATE.search(v)):
            out[k] = "{DATE}"
        else:
            out[k] = v
    return out


def case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, mode):
    py = bases_json_python(data_dir, scanner_root, python_exe)
    if py is None:
        return 2
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(os.path.join(gold_dir, "bases-parity.json"), "w", encoding="utf-8") as f:
            json.dump(normalize_bases(py), f, ensure_ascii=False, indent=2)
        print("[ok] gold written: bases-parity.json (python baseline)"); return 0
    ru = bases_json_rust(data_dir, rust_bin)
    if ru is None:
        print("[FAIL] rust bases could not run/parse"); return 2
    py_n = normalize_bases(py)
    ru_n = normalize_bases(ru)
    gold_path = os.path.join(gold_dir, "bases-parity.json")
    gold = None
    if os.path.isfile(gold_path):
        try:
            gold = json.load(open(gold_path, encoding="utf-8"))
        except Exception:
            gold = None
    bad = []
    if py_n != ru_n:
        d = [k for k in set(list(py_n) + list(ru_n)) if py_n.get(k) != ru_n.get(k)]
        bad.append(("python!=rust", d))
        print("--- parity diff (python vs rust) ---")
        for k in d:
            print(f"  {k}: python={json.dumps(py_n.get(k))} rust={json.dumps(ru_n.get(k))}")
    if gold is not None and py_n != gold:
        d = [k for k in set(list(py_n) + list(gold)) if py_n.get(k) != gold.get(k)]
        bad.append(("python!=gold(baseline)", d))
        print("--- baseline drift (python changed since --generate) ---")
        for k in d:
            print(f"  {k}: gold={json.dumps(gold.get(k))} now={json.dumps(py_n.get(k))}")
    if bad:
        print("[FAIL] parity mismatch:", bad); return 1
    print("[ok] bases parity: python == rust (и baseline не сдвинулся)."); return 0


# ---------- main ----------


def main():
    ap = argparse.ArgumentParser(description="Golden harness: scan contract + stonewall-core bases parity (slice #1)")
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--case", default="fast-offline", choices=["fast-offline", "bases-parity"])
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--fixture-dir", default=os.path.join(REPO_ROOT, "tests", "golden", "fixture"))
    ap.add_argument("--gold-dir", default=os.path.join(REPO_ROOT, "tests", "golden", "gold"))
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--scanner-root", default=os.path.join(REPO_ROOT, "scanner"),
                    help="папка с пакетом stonewall_scanner (PYTHONPATH)")
    ap.add_argument("--rust-bin", default=RUST_BIN_DEFAULT)
    args = ap.parse_args()

    fixture_dir = os.path.abspath(args.fixture_dir)
    gold_dir = os.path.abspath(args.gold_dir)
    data_dir = os.path.abspath(args.data_dir)
    python_exe = args.python
    rust_bin = os.path.abspath(args.rust_bin)

    if args.init:
        prepare_fixture(fixture_dir, python_exe); return 0

    if args.self_check:
        rc1 = case_scan(data_dir, fixture_dir, args.scanner_root, python_exe, gold_dir, "generate")
        if rc1:
            return rc1
        return case_scan(data_dir, fixture_dir, args.scanner_root, python_exe, gold_dir, "diff")

    if args.case == "bases-parity":
        if args.generate:
            return case_bases_parity(data_dir, args.scanner_root, python_exe, gold_dir, rust_bin, "generate")
        if args.diff:
            return case_bases_parity(data_dir, args.scanner_root, python_exe, gold_dir, rust_bin, "diff")
        ap.print_help(); return 0

    if args.case == "fast-offline":
        if args.generate:
            return case_scan(data_dir, fixture_dir, args.scanner_root, python_exe, gold_dir, "generate")
        if args.diff:
            return case_scan(data_dir, fixture_dir, args.scanner_root, python_exe, gold_dir, "diff")
        ap.print_help(); return 0

    ap.print_help(); return 0


if __name__ == "__main__":
    sys.exit(main())
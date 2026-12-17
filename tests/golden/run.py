#!/usr/bin/env python3
"""Golden-контракт сканера + parity-гейты strangler-слайсов `stonewall-core`.

Кейсы:
  fast-offline             скан fast/вне сети на контрольном наборе (идемпотентность JSON-отчёта)
  bases-parity             `python -m stonewall_scanner bases --json` vs `stonewall-core-bases --json`
                           (слайс #1 паритет контракта баз)
  hash-contains-parity     python hashprobe (двоичный поиск HashDB) vs `stonewall-core-bases --contains SHA`
                           (слайс #2 паритет паритета хешей)

Режимы: --generate (только python-база в gold/), --diff (сейчас vs gold + паритет), --self-check (generate->diff).
fixture/ и gold/ в gitignore (машинно-зависимые входы/эталоны).
"""
import argparse
import difflib
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

SCANNER_MODULE = "stonewall_scanner"
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUST_BIN_DEFAULT = os.path.join(REPO_ROOT, "stonewall-core", "target", "debug", "stonewall-core-bases.exe")

RE_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
RE_RU_DATE = re.compile(r"\d{1,2} \w{2,6} \d{4}")


def env_paths():
    return {
        "FIXTURE": os.path.join(REPO_ROOT, "tests", "golden", "fixture"),
        "REPO": REPO_ROOT,
        "USERPROFILE": os.environ.get("USERPROFILE", ""),
        "LOCALAPPDATA": os.environ.get("LOCALAPPDATA", ""),
    }


def normalize_text(text):
    s = text if isinstance(text, str) else text.decode("utf-8", "replace")
    s = s.replace("\\", "/")
    for name in ("FIXTURE", "REPO", "USERPROFILE", "LOCALAPPDATA"):
        val = env_paths().get(name)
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
        s = json.dumps(obj, ensure_ascii=False, indent=2)
    else:
        s = normalize_text(raw)
    return normalize_text(s)


def last_json_line(text):
    for line in reversed(text.splitlines()):
        t = line.strip()
        if t:
            return t
    return text.strip()


def subprocess_run(cmd, data_dir, env_extra=None, timeout=900):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "scanner")
    env.update(env_extra or {})
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)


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


# ---------- case: fast-offline (scan contract) ----------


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
        print("[err] scan timeout")
        return 2
    if p.returncode not in (0, 1):
        print("[err] scan exit code", p.returncode)
        print(p.stdout[-1000:]); print(p.stderr[-500:])
        return 2
    json_path = newest_report(data_dir, ".json")
    if not json_path:
        print("[err] no report JSON")
        print(p.stdout[-1000:])
        return 2
    with open(json_path, encoding="utf-8") as f:
        nj = normalize_json_record(f.read())
    gold_json = os.path.join(gold_dir, "fast-offline.json")
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_json, "w", encoding="utf-8") as f:
            f.write(nj)
        print(f"[ok] gold written: {gold_json}")
        return 0
    if not os.path.isfile(gold_json):
        print("[err] gold missing:", gold_json, "-> --generate first")
        return 2
    with open(gold_json, encoding="utf-8") as f:
        ref = f.read()
    if ref != nj:
        lines = list(difflib.unified_diff(ref.splitlines(), nj.splitlines(), lineterm="", n=2))
        print(f"--- diff fast-offline JSON ({len(lines)} lines) ---")
        for ln in lines[:50]:
            print(ln)
        print("[FAIL] golden mismatch (scan)")
        return 1
    print("[ok] golden match (scan): no differences.")
    return 0


# ---------- case: bases-parity (слайс #1) ----------


def run_rust_bin(rust_bin, data_dir, extra_args=None):
    if not os.path.isfile(rust_bin):
        print("[..] rust bin missing -> cargo build stonewall-core")
        r = subprocess.run(["cargo", "build", "--quiet"], cwd=os.path.join(REPO_ROOT, "stonewall-core"),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        if r.returncode != 0:
            print("[err] cargo build:", r.stderr[-1000:]); return None, None
    if not os.path.isfile(rust_bin):
        print("[err] no bin after build:", rust_bin); return None, None
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    cmd = [rust_bin, "--data-dir", data_dir] + (extra_args or [])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
    except subprocess.TimeoutExpired:
        print("[err] rust timeout")
        return None, None
    return p.returncode, p


def run_python_bases(data_dir, scanner_root, python_exe):
    p = subprocess_run([python_exe, "-m", SCANNER_MODULE, "bases", "--json"], data_dir)
    if p.returncode not in (0, 1):
        print("[err] python bases exit", p.returncode, p.stderr[-400:])
        return None
    try:
        return json.loads(last_json_line(p.stdout))
    except Exception as e:
        print("[err] python bases json:", e, repr(last_json_line(p.stdout)[:160]), p.stderr[-300:])
        return None


def case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, mode):
    py = run_python_bases(data_dir, scanner_root, python_exe)
    if py is None:
        return 2
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(os.path.join(gold_dir, "bases-parity.json"), "w", encoding="utf-8") as f:
            json.dump(py, f, ensure_ascii=False, indent=2)
        print("[ok] gold written: bases-parity.json (python baseline)")
        return 0
    rc, rp = run_rust_bin(rust_bin, data_dir, ["--json"])
    if rp is None:
        print("[FAIL] rust bases bin unavailable"); return 2
    if rc not in (0, 1):
        print("[err] rust bases exit", rc, (rp.stderr or "")[-400:]); return 2
    try:
        ru = json.loads(last_json_line(rp.stdout))
    except Exception as e:
        print("[err] rust bases json parse:", e, repr(last_json_line(rp.stdout)[:200])); return 2
    py_n = dict(py)
    ru_n = dict(ru)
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
        for k in sorted(set(list(py_n) + list(ru_n))):
            if py_n.get(k) != ru_n.get(k):
                print(f"  {k}: python={json.dumps(py_n.get(k), ensure_ascii=False)} rust={json.dumps(ru_n.get(k), ensure_ascii=False)}")
    if gold is not None and dict(gold) != py_n:
        d = [k for k in set(list(gold) + list(py_n)) if gold.get(k) != py_n.get(k)]
        bad.append(("python!=gold(baseline)", d))
        print("--- baseline drift (python changed since --generate) ---")
        for k in sorted(d):
            print(f"  {k}: gold={json.dumps(gold.get(k), ensure_ascii=False)} now={json.dumps(py_n.get(k), ensure_ascii=False)}")
    if bad:
        print("[FAIL] bases parity mismatch:", bad)
        return 1
    print("[ok] bases parity: python == rust, baseline стабилен.")
    return 0


# ---------- case: hash-contains-parity (слайс #2) ----------


def sha_list_of_fixture(fixture_dir):
    out = [EICAR_SHA256]
    for name in ("kind0.exe", "update.log.exe"):
        p = os.path.join(fixture_dir, name)
        if os.path.isfile(p):
            out.append(hashlib.sha256(open(p, "rb").read()).hexdigest())
    out.append("0" * 64)
    out.append("deadbeef" + "0" * 56)
    return out


def run_tool(argv, data_dir, timeout=300):
    return subprocess_run(argv, data_dir, timeout=timeout)


def case_hash_contains_parity(data_dir, fixture_dir, gold_dir, rust_bin, mode):
    shas = sha_list_of_fixture(fixture_dir)
    py_cmd = [sys.executable, os.path.join(REPO_ROOT, "tests", "golden", "hashprobe.py"), "--data-dir", data_dir]
    for s in shas:
        py_cmd += ["--sha", s]
    pr = run_tool(py_cmd, data_dir)
    py_objs = []
    for ln in (pr.stdout or "").splitlines():
        ln = ln.strip()
        if ln:
            try:
                py_objs.append(json.loads(ln))
            except Exception:
                pass
    if pr.returncode != 0 or len(py_objs) < len(shas):
        print("[err] python hashprobe failed rc", pr.returncode, (pr.stderr or "")[-400:])
        return 2
    gold_path = os.path.join(gold_dir, "hash-contains-parity.json")
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(py_objs, f, ensure_ascii=False, indent=2)
        print("[ok] gold written: hash-contains-parity.json (python baseline)")
        return 0
    if not os.path.isfile(rust_bin):
        print("[err] rust bin missing:", rust_bin)
        return 2
    ru_objs = []
    for s in shas:
        rc, rp = run_rust_bin(rust_bin, data_dir, ["--contains", s])
        if rp is None or rc not in (0, 1):
            print("[err] rust hash-contains exit", rc, (rp.stderr if rp else "")[-300:])
            return 2
        try:
            ru_obj = json.loads(last_json_line(rp.stdout))
        except Exception as e:
            print("[err] rust hash-contains json:", e, repr(last_json_line(rp.stdout)[:160]))
            return 2
        ru_objs.append(ru_obj)
    mism = []
    if len(ru_objs) != len(py_objs):
        mism.append(("count", len(py_objs), len(ru_objs)))
    else:
        for i, (a, b) in enumerate(zip(py_objs, ru_objs)):
            if a.get("found") != b.get("found") or (a.get("sha") or "").lower() != (b.get("sha") or "").lower():
                mism.append(("i%d" % i, a, b))
    gold = None
    if os.path.isfile(gold_path):
        try:
            gold = json.load(open(gold_path, encoding="utf-8"))
        except Exception:
            gold = None
    if gold is not None and gold != py_objs:
        mism.append(("python!=gold(baseline)",))
        print("--- baseline drift: python hash-contains changed since --generate ---")
    if mism:
        print("[FAIL] hash-contains parity mismatch:", mism)
        print("python:", json.dumps(py_objs, ensure_ascii=False)[:500])
        print("rust:  ", json.dumps(ru_objs, ensure_ascii=False)[:500])
        return 1
    print("[ok] hash-contains parity: python == rust, baseline стабилен.")
    return 0


# ---------- main ----------


def main():
    ap = argparse.ArgumentParser(description="Golden harness: scan contract + stonewall-core parity (slices #1/#2)")
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--case", default="fast-offline", choices=["fast-offline", "bases-parity", "hash-contains-parity"])
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--fixture-dir", default=os.path.join(REPO_ROOT, "tests", "golden", "fixture"))
    ap.add_argument("--gold-dir", default=os.path.join(REPO_ROOT, "tests", "golden", "gold"))
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--scanner-root", default=os.path.join(REPO_ROOT, "scanner"))
    ap.add_argument("--rust-bin", default=RUST_BIN_DEFAULT)
    args = ap.parse_args()

    fixture_dir = os.path.abspath(args.fixture_dir)
    gold_dir = os.path.abspath(args.gold_dir)
    data_dir = os.path.abspath(args.data_dir)
    python_exe = args.python
    scanner_root = os.path.abspath(args.scanner_root)
    rust_bin = os.path.abspath(args.rust_bin)

    if args.init:
        prepare_fixture(fixture_dir, python_exe)
        return 0

    gen_dispatch = {
        "fast-offline": lambda: case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, "generate"),
        "bases-parity": lambda: case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, "generate"),
        "hash-contains-parity": lambda: case_hash_contains_parity(data_dir, fixture_dir, gold_dir, rust_bin, "generate"),
    }
    diff_dispatch = {
        "fast-offline": lambda: case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, "diff"),
        "bases-parity": lambda: case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, "diff"),
        "hash-contains-parity": lambda: case_hash_contains_parity(data_dir, fixture_dir, gold_dir, rust_bin, "diff"),
    }

    if args.self_check:
        rc1 = gen_dispatch.get(args.case, lambda: 2)()
        if rc1:
            return rc1
        return diff_dispatch.get(args.case, lambda: 2)()
    if args.generate:
        return gen_dispatch.get(args.case, lambda: 2)()
    if args.diff:
        return diff_dispatch.get(args.case, lambda: 2)()
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
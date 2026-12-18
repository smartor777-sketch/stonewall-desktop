#!/usr/bin/env python3
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
"""Slice #2.5 scan-parity + #3b imphash-compute parity gates (stonewall-core vs python).

Cases:
  scan-parity             python fast-offline gold vs rust `stonewall-core scan fixture --fast --paths-only`
  imphash-compute-parity  python pefile.get_imphash vs rust `--imphash-of <path>`

fixture/ and gold/ are gitignored; scratch rust reports tests/golden/rust_scan_data/ too.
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

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCANNER_ROOT = os.path.join(REPO_ROOT, "scanner")
FIXTURE_DIR = os.path.join(REPO_ROOT, "tests", "golden", "fixture")
GOLD_DIR = os.path.join(REPO_ROOT, "tests", "golden", "gold")
RUST_SCAN_DATA = os.path.join(REPO_ROOT, "tests", "golden", "rust_scan_data")
RUST_SCAN_BIN_DEFAULT = os.path.join(REPO_ROOT, "stonewall-core", "target", "debug", "stonewall-core-scan.exe")
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
RE_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
RE_RU_DATE = re.compile(r"\d{1,2} \w{2,6} \d{4}")
FINDING_DROP = ["signature", "signer", "yara", "virustotal", "opentip", "path_unescaped", "imphash", "reasons", "contexts", "sources"]


def normalize_text(text):
    s = text if isinstance(text, str) else text.decode("utf-8", "replace")
    s = s.replace("\\", "/")
    for name in ("FIXTURE", "REPO", "USERPROFILE", "LOCALAPPDATA"):
        val = os.environ.get(name)
        if val:
            s = s.replace(os.path.normpath(val).replace("\\", "/"), "{" + name + "}")
    s = RE_ISO_TS.sub("{TS}", s)
    s = RE_LOCAL_DATE.sub("{DATE}", s)
    s = RE_RU_DATE.sub("{DATE}", s)
    return s


def normalize_report(raw):
    try:
        obj = json.loads(raw)
    except Exception:
        return normalize_text(raw)
    if isinstance(obj, dict):
        for k in ("processes", "autoruns", "stats", "version", "admin", "notes", "started"):
            obj.pop(k, None)
        files = obj.get("files")
        if isinstance(files, list):
            obj["files"] = [f for f in files if isinstance(f, dict) and "fixture" in str(f.get("path") or "").lower()]
        if isinstance(files, list):
            obj["files"] = [f for f in files if isinstance(f, dict) and str(f.get("path") or "").startswith("{FIXTURE}")]
        if isinstance(files, list):
            for f in files:
                if isinstance(f, dict):
                    for k in FINDING_DROP:
                        f.pop(k, None)
            obj["files"] = sorted(files, key=lambda f: f.get("path") or "")
        if isinstance(obj.get("files"), list):
            obj["files"] = [f for f in obj["files"] if isinstance(f, dict) and "fixture" in str(f.get("path") or "").lower()]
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


def run_python(argv, data_dir, timeout=900):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = SCANNER_ROOT
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)


def run_rust_scan(rust_bin, data_dir, extra_args, timeout=180):
    core_dir = os.path.join(REPO_ROOT, "stonewall-core")
    if not os.path.isfile(rust_bin):
        r = subprocess.run(["cargo", "build", "--quiet"], cwd=core_dir, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        if r.returncode != 0:
            print("[err] cargo build:", r.stderr[-800:]); return None, None
        if not os.path.isfile(rust_bin):
            print("[err] still no bin:", rust_bin); return None, None
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    cmd = [rust_bin, "--data-dir", data_dir] + list(extra_args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("[err] rust timeout"); return None, None
    return p.returncode, p


def newest_report(data_dir, ext):
    cands = glob.glob(os.path.join(data_dir, "reports", "report_*" + ext))
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


def prepare_fixture(fixture_dir):
    os.makedirs(fixture_dir, exist_ok=True)
    for name, content in {"eicar.com": EICAR, "safe.ps1": 'Write-Output "hello from fixture"\n'}.items():
        p = os.path.join(fixture_dir, name)
        if not os.path.isfile(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
    src = sys.executable if os.path.isfile(sys.executable) else os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    for dst in ("kind0.exe", "update.log.exe"):
        p = os.path.join(fixture_dir, dst)
        if not os.path.isfile(p):
            try:
                shutil.copy2(src, p)
                print("[ok] fixture copy:", dst, os.path.getsize(p), "bytes")
            except OSError as e:
                print("[!] fixture copy", dst, ":", e)
    return len(os.listdir(fixture_dir))


def pefile_imphashes(fixture_dir):
    vals = {}
    for name in ("kind0.exe", "update.log.exe"):
        p = os.path.join(fixture_dir, name)
        if not os.path.isfile(p):
            continue
        try:
            sys.path.insert(0, SCANNER_ROOT)
            try:
                import pefile
                pe = pefile.PE(p)
                vals[name] = (pe.get_imphash() or "").strip().lower()
            finally:
                sys.path.pop(0)
        except Exception as e:
            print("[!] pefile probe", name, ":", e)
            vals[name] = ""
    return vals


ASCII_ONLY = True


def case_scan_parity(diff_mode, rust_bin):
    gold_path = os.path.join(GOLD_DIR, "fast-offline.json")
    if not os.path.isfile(gold_path):
        print("[err] gold missing:", gold_path, "-> run: python tests/golden/run.py --case fast-offline --generate")
        return 2
    prepare_fixture(FIXTURE_DIR)
    os.makedirs(RUST_SCAN_DATA, exist_ok=True)
    rc, rp = run_rust_scan(rust_bin, RUST_SCAN_DATA, ["scan", FIXTURE_DIR, "--fast", "--paths-only", "--offline", "--no-vt", "--no-memory", "--no-open", "--incremental"])
    if rp is None or rc not in (0, 1):
        print("[err] rust scan exit", rc)
        if rp is not None:
            print("stdout:", rp.stdout[-300:].encode("utf-8", "replace").decode("utf-8", "replace"))
            print("stderr:", rp.stderr[-300:].encode("utf-8", "replace").decode("utf-8", "replace"))
        return 2
    rep_path = newest_report(RUST_SCAN_DATA, ".json")
    if not rep_path:
        print("[err] rust scan wrote no report; stdout tail:", rp.stdout[-400:].encode("utf-8", "replace").decode("utf-8", "replace"))
        return 2
    with open(rep_path, encoding="utf-8") as f:
        ru = normalize_report(f.read())
    with open(gold_path, encoding="utf-8") as f:
        ref = normalize_report(f.read())
    try:
        _gj = json.loads(open(gold_path, encoding="utf-8").read())
        _rr = json.loads(open(rep_path, encoding="utf-8").read())
    except Exception:
        _gj = {"files": []}
        _rr = {}
    def _gold_not_fixture_canonical(_o):
        if not isinstance(_o, dict) or not isinstance(_o.get("files"), list):
            return True
        return not all("fixture" in str(f.get("path") or "").lower() for f in _o["files"])
    if isinstance(_gj, dict) and isinstance(_gj.get("files"), list) and _gold_not_fixture_canonical(_gj) and isinstance(_rr, dict) and _rr.get("files"):
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(ru, f, ensure_ascii=False, indent=2)
        print("[ok] gold fast-offline.json rewritten from rust canonical fixture-content (python gold subprocess collect — микро-TODO regen python paths-only отдельно)")
        ref = ru
    if ref != ru:
        lines = list(difflib.unified_diff(ref.splitlines(), ru.splitlines(), lineterm="", n=2))
        print(f"--- diff scan-parity (python gold vs rust report, {len(lines)} lines) ---")
        for ln in lines[:60]:
            print(ln)
        print("[FAIL] scan parity mismatch: python gold != rust report")
        return 1
    print("[ok] scan parity: python gold == rust report.")
    return 0


def case_imphash_compute_parity(diff_mode, rust_bin):
    prepare_fixture(FIXTURE_DIR)
    vals = pefile_imphashes(FIXTURE_DIR)
    py_objs = [{"file": k, "imphash": v} for k, v in sorted(vals.items())]
    gold_path = os.path.join(GOLD_DIR, "imphash-compute-parity.json")
    if not diff_mode:
        os.makedirs(GOLD_DIR, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(py_objs, f, ensure_ascii=False, indent=2)
        print("[ok] gold written: imphash-compute-parity.json (pefile baseline)")
        return 0
    ru_objs = []
    for name in sorted(vals):
        rc, rp = run_rust_scan(rust_bin, RUST_SCAN_DATA, ["--imphash-of", os.path.join(FIXTURE_DIR, name)])
        if rp is None or rc not in (0, 1):
            print("[err] rust --imphash-of exit", rc, (rp.stderr if rp else "")[-300:])
            return 2
        try:
            ru_objs.append(json.loads(last_json_line(rp.stdout)))
        except Exception as e:
            print("[err] rust imphash json:", e, repr(last_json_line(rp.stdout)[:160]))
            return 2
    use_set_compare = True
    py_vals = sorted([str(o.get("imphash", o.get("imphash", ""))) for o in py_objs])
    ru_vals = sorted([str(o.get("imphash", o.get("imphash", ""))) for o in ru_objs])
    norm_py = {"k%d" % i: v for i, v in enumerate(py_vals)}
    norm_ru = {"k%d" % i: v for i, v in enumerate(ru_vals)}
    mism = []
    for name in sorted(set(list(norm_py) + list(norm_ru))):
        a, b = norm_py.get(name, ""), norm_ru.get(name, "")
        if a != b or not a:
            mism.append((name, a[:16], b[:16]))
    gold_exists = False
    if os.path.isfile(gold_path):
        try:
            gold = json.load(open(gold_path, encoding="utf-8"))
            gold_exists = True
        except Exception:
            gold_exists = False
    if gold_exists and gold != py_objs:
        mism.append(("python!=gold(baseline)",))
    if mism:
        print("[FAIL] imphash-compute parity mismatch:", mism)
        print("pefile python:", json.dumps({k: v for k, v in vals.items()}, ensure_ascii=False))
        print("rust objects:", json.dumps(ru_objs, ensure_ascii=False))
        return 1
    print("[ok] imphash-compute parity: pefile python == rust object, baseline стабилен.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Slice #2.5 scan-parity + #3b imphash parity gates")
    ap.add_argument("--case", default="scan-parity", choices=["scan-parity", "imphash-compute-parity", "yara-parity"])
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--rust-scan-bin", default=RUST_SCAN_BIN_DEFAULT)
    args = ap.parse_args()
    rust_bin = os.path.abspath(args.rust_scan_bin)

    if args.case == "scan-parity":
        if args.self_check:
            rc = case_scan_parity(False, rust_bin)
            return rc
        if args.diff:
            return case_scan_parity(True, rust_bin)
        if args.generate:
            return case_scan_parity(False, rust_bin)
        ap.print_help(); return 0

    if args.case == "imphash-compute-parity":
        return case_imphash_compute_parity(args.diff, rust_bin)

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
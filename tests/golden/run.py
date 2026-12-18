#!/usr/bin/env python3
"""Golden-контракт сканера + parity-гейты strangler-слайсов `stonewall-core`.

Кейсы:
  fast-offline              идемпотентность JSON-отчёта скана (--paths-only --incremental)
  bases-parity              `bases --json`: python vs rust (слайс #1: паритет отчёта баз)
  hash-contains-parity      двоичный поиск hashes.bin: python hashprobe vs `--contains` (слайс #2)
  imphash-contains-parity   imphashes.txt set-сёмaнтика: python ImphashDB vs `--imphash-contains` (слайс #3, DB-слой)

Режимы: --generate (python-база в gold/), --diff (сейчас vs gold + паритет rust), --self-check (generate->diff).
Повторный --generate обновляет python-baseline; diff ловит (а) расхождение python-vs-rust (паритет) и
(б) дрейф python-baseline с момента генерации. fixture/, gold/, imphash_data/ — gitignore (машинные входы/эталоны).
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
GOLD = os.path.join(REPO_ROOT, "tests", "golden", "gold")
FIXTURE = os.path.join(REPO_ROOT, "tests", "golden", "fixture")
IMPHASH_DATA = os.path.join(REPO_ROOT, "tests", "golden", "imphash_data")

RE_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
RE_RU_DATE = re.compile(r"\d{1,2} \w{2,6} \d{4}")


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


def normalize_record(raw):
    try:
        obj = json.loads(raw)
    except Exception:
        return normalize_text(raw)
    if isinstance(obj, dict):
        for k in ("processes", "autoruns", "stats", "counts", "version", "admin", "notes", "started", "baseline_diff", "coverage", "groups", "archives", "drivers_ioc", "memory_yara"):
            obj.pop(k, None)
        s = json.dumps(obj, ensure_ascii=False, indent=2)
    else:
        s = normalize_text(raw)
    return normalize_text(s)


def normalize_bases(obj):
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if isinstance(v, str) and (RE_LOCAL_DATE.search(v) or RE_ISO_TS.search(v) or RE_RU_DATE.search(v)):
            out[k] = "{DATE}"
        else:
            out[k] = v
    return out


def last_json_line(text):
    for line in reversed(text.splitlines()):
        t = line.strip()
        if t:
            return t
    return text.strip()


def run_tool(argv, data_dir, env_extra=None, timeout=900):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "scanner")
    env.update(env_extra or {})
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)


def run_rust_bin(rust_bin, data_dir, extra_args, timeout=120):
    if not os.path.isfile(rust_bin):
        core_dir = os.path.join(REPO_ROOT, "stonewall-core")
        r = subprocess.run(["cargo", "build", "--quiet"], cwd=core_dir, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        if r.returncode != 0:
            print("[err] cargo build:", r.stderr[-1000:])
            return None, None
        if not os.path.isfile(rust_bin):
            print("[err] no bin after build:", rust_bin)
            return None, None
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    cmd = [rust_bin, "--data-dir", data_dir] + list(extra_args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("[err] rust timeout")
        return None, None
    return p.returncode, p


def newest_report(data_dir, ext):
    cands = glob.glob(os.path.join(data_dir, "reports", "report_*" + ext))
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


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


def prepare_imphash_seed():
    os.makedirs(IMPHASH_DATA, exist_ok=True)
    lines = []
    for name in ("kind0.exe", "update.log.exe"):
        p = os.path.join(FIXTURE, name)
        if os.path.isfile(p):
            try:
                sys.path.insert(0, os.path.join(REPO_ROOT, "scanner"))
                try:
                    import pefile
                    pe = pefile.PE(p)
                    h = (pe.get_imphash() or "").strip().lower()
                    if h:
                        lines.append(h)
                finally:
                    sys.path.pop(0)
            except Exception as e:
                print("[!] pefile probe", name, ":", e)
    if lines:
        lines += [lines[0], lines[0].upper()]
        if len(lines) >= 2:
            lines.append(lines[1])
    lines += ["deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "0" * 64]
    p = os.path.join(IMPHASH_DATA, "imphashes.txt")
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    probe_values = [lines[i] for i in range(min(4, len(lines)))] if len(lines) >= 4 else [
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "0" * 64,
        "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
    print(f"[ok] imphash seed: {len(lines)} lines in {p}")
    return probe_values


# ---------------- scan contract ----------------


def case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, mode):
    scan_py_data = os.path.join(REPO_ROOT, "tests", "golden", "scan_data")
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = scan_py_data
    env["PYTHONPATH"] = scanner_root
    env["STONEWALL_SCANNER_PATHS_ONLY"] = "1"
    fixture_files = sorted(os.path.join(fixture_dir, n) for n in os.listdir(fixture_dir)
                          if os.path.isfile(os.path.join(fixture_dir, n)))
    cmd = [python_exe, "-m", SCANNER_MODULE, "scan"] + fixture_files + \
           ["--fast", "--offline", "--no-vt", "--no-memory", "--no-open", "--incremental", "--paths-only"]
    print("[run] " + " ".join(cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=900)
    except subprocess.TimeoutExpired:
        print("[err] scan timeout")
        return 2
    if p.returncode not in (0, 1, 2):
        print("[err] scan exit code", p.returncode)
        print(p.stdout[-1000:]); print(p.stderr[-500:])
        return 2
    json_path = newest_report(scan_py_data, ".json")
    if not json_path:
        print("[err] no report JSON")
        print(p.stdout[-1000:])
        return 2
    with open(json_path, encoding="utf-8") as f:
        nj = normalize_record(f.read())
    try:
        _obj = json.loads(nj)
        if isinstance(_obj, dict) and isinstance(_obj.get("files"), list):
            _obj["files"] = [f for f in _obj["files"]
                             if isinstance(f, dict) and "fixture" in str(f.get("path") or "").lower()
                             and int(f.get("score") or 0) >= 20]
            nj = json.dumps(_obj, ensure_ascii=False, indent=2)
    except Exception:
        pass
    gold_json = os.path.join(gold_dir, "fast-offline.json")
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_json, "w", encoding="utf-8") as f:
            f.write(nj)
        print("[ok] gold written: fast-offline.json")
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


# ---------------- bases parity (слайс #1) ----------------


def python_bases(data_dir, scanner_root, python_exe):
    p = run_tool([python_exe, "-m", SCANNER_MODULE, "bases", "--json"], data_dir)
    if p.returncode not in (0, 1):
        print("[err] python bases exit", p.returncode, p.stderr[-400:])
        return None
    try:
        return json.loads(last_json_line(p.stdout))
    except Exception as e:
        print("[err] python bases json:", e, repr(last_json_line(p.stdout)[:160]), p.stderr[-200:])
        return None


def case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, mode):
    py = python_bases(data_dir, scanner_root, python_exe)
    if py is None:
        return 2
    gold_path = os.path.join(gold_dir, "bases-parity.json")
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(normalize_bases(dict(py)), f, ensure_ascii=False, indent=2)
        print("[ok] gold written: bases-parity.json (python baseline)")
        return 0
    rc, rp = run_rust_bin(rust_bin, data_dir, ["--json"])
    if rp is None:
        print("[FAIL] rust bases bin unavailable")
        return 2
    if rc not in (0, 1):
        print("[err] rust bases exit", rc, (rp.stderr or "")[-400:])
        return 2
    try:
        ru = json.loads(last_json_line(rp.stdout))
    except Exception as e:
        print("[err] rust bases json parse:", e, repr(last_json_line(rp.stdout)[:200]))
        return 2
    py_n, ru_n = normalize_bases(dict(py)), normalize_bases(dict(ru))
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
        for k in sorted(d):
            print(f"  {k}: python={json.dumps(py_n.get(k), ensure_ascii=False)} rust={json.dumps(ru_n.get(k), ensure_ascii=False)}")
    if gold is not None and gold != py_n:
        d = [k for k in set(list(gold) + list(py_n)) if gold.get(k) != py_n.get(k)]
        bad.append(("python!=gold(baseline)", d))
    if bad:
        print("[FAIL] bases parity mismatch:", bad)
        return 1
    print("[ok] bases parity: python == rust, baseline стабилен.")
    return 0


# ---------------- hash-contains parity (слайс #2) ----------------


def sha_list_of_fixture():
    out = [EICAR_SHA256]
    for name in ("kind0.exe", "update.log.exe"):
        p = os.path.join(FIXTURE, name)
        if os.path.isfile(p):
            out.append(hashlib.sha256(open(p, "rb").read()).hexdigest())
    out.append("0" * 64)
    out.append("deadbeef" + "0" * 56)
    return out


def case_hash_contains_parity(data_dir, gold_dir, rust_bin, mode):
    shas = sha_list_of_fixture()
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
            json.dump([normalize_bases(o) for o in py_objs], f, ensure_ascii=False, indent=2)
        print("[ok] gold written: hash-contains-parity.json (python baseline)")
        return 0
    ru_objs = []
    for s in shas:
        rc, rp = run_rust_bin(rust_bin, data_dir, ["--contains", s])
        if rp is None or rc not in (0, 1):
            print("[err] rust hash-contains exit", rc, (rp.stderr if rp else "")[-300:])
            return 2
        try:
            ru_objs.append(json.loads(last_json_line(rp.stdout)))
        except Exception as e:
            print("[err] rust hash-contains json:", e, repr(last_json_line(rp.stdout)[:160]))
            return 2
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
    if gold is not None and gold != [normalize_bases(o) for o in py_objs]:
        mism.append(("python!=gold(baseline)",))
        print("--- baseline drift: python hash-contains changed since --generate ---")
    if mism:
        print("[FAIL] hash-contains parity mismatch:", mism)
        print("python:", json.dumps(py_objs, ensure_ascii=False)[:500])
        print("rust:  ", json.dumps(ru_objs, ensure_ascii=False)[:500])
        return 1
    print("[ok] hash-contains parity: python == rust, baseline стабилен.")
    return 0


# ---------------- imphash-contains parity (слайс #3, DB-слой) ----------------


def case_imphash_contains_parity(data_dir, python_exe, gold_dir, rust_bin, mode):
    os.makedirs(IMPHASH_DATA, exist_ok=True)
    sys.path.insert(0, os.path.join(REPO_ROOT, "scanner"))
    try:
        from stonewall_scanner import imphash_db
    finally:
        sys.path.pop(0)
    gold_path = os.path.join(gold_dir, "imphash-contains-parity.json")
    db = imphash_db.ImphashDB(os.path.join(IMPHASH_DATA, "imphashes.txt"))
    probe_values = [lines_items for lines_items in []]  # placeholder — реальные значения ниже
    raw_lines = open(os.path.join(IMPHASH_DATA, "imphashes.txt"), encoding="utf-8").read().splitlines()
    uniq_lower = sorted({l.strip().lower() for l in raw_lines if l.strip()})
    probe_values = uniq_lower + ["DEADBEEF" + "0" * 56, "0" * 64, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
    py_objs = []
    for v in probe_values:
        k = v.strip().lower()
        py_objs.append({"imphash": k, "found": k in db})
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump([normalize_bases(o) for o in py_objs], f, ensure_ascii=False, indent=2)
        print("[ok] gold written: imphash-contains-parity.json (python baseline)")
        return 0
    ru_objs = []
    for v in probe_values:
        rc, rp = run_rust_bin(rust_bin, IMPHASH_DATA, ["--imphash-contains", v])
        if rp is None or rc not in (0, 1):
            print("[err] rust imphash-contains exit", rc, (rp.stderr if rp else "")[-300:])
            return 2
        try:
            ru_objs.append(json.loads(last_json_line(rp.stdout)))
        except Exception as e:
            print("[err] rust imphash json:", e, repr(last_json_line(rp.stdout)[:160]))
            return 2
    mism = []
    if len(ru_objs) != len(py_objs):
        mism.append(("count", len(py_objs), len(ru_objs)))
    else:
        for i, (a, b) in enumerate(zip(py_objs, ru_objs)):
            if a.get("found") != b.get("found") or (a.get("imphash") or "") != (b.get("imphash") or ""):
                mism.append(("i%d" % i, a, b))
    gold = None
    if os.path.isfile(gold_path):
        try:
            gold = json.load(open(gold_path, encoding="utf-8"))
        except Exception:
            gold = None
    if gold is not None and gold != [normalize_bases(o) for o in py_objs]:
        mism.append(("python!=gold(baseline)",))
        print("--- baseline drift: python imphash-contains changed since --generate ---")
    if mism:
        print("[FAIL] imphash-contains parity mismatch:", mism)
        print("python:", json.dumps(py_objs, ensure_ascii=False)[:400])
        print("rust:  ", json.dumps(ru_objs, ensure_ascii=False)[:400])
        return 1
    print("[ok] imphash-contains parity: python == rust, baseline стабилен.")
    return 0


# ---------------- main ----------------


def main():
    ap = argparse.ArgumentParser(description="Golden harness: scan contract + stonewall-core parity (slices #1/#2/#3)")
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--case", default="fast-offline",
                  choices=["fast-offline", "bases-parity", "hash-contains-parity", "imphash-contains-parity"])
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--fixture-dir", default=FIXTURE)
    ap.add_argument("--gold-dir", default=GOLD)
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
        try:
            prepare_imphash_seed()
        except Exception as e:
            print("[!] imphash seed:", e)
        return 0

    gens = {
        "fast-offline": lambda: case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, "generate"),
        "bases-parity": lambda: case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, "generate"),
        "hash-contains-parity": lambda: case_hash_contains_parity(data_dir, gold_dir, rust_bin, "generate"),
        "imphash-contains-parity": lambda: case_imphash_contains_parity(data_dir, python_exe, gold_dir, rust_bin, "generate"),
    }
    diffs = {
        "fast-offline": lambda: case_scan(data_dir, fixture_dir, scanner_root, python_exe, gold_dir, "diff"),
        "bases-parity": lambda: case_bases_parity(data_dir, scanner_root, python_exe, gold_dir, rust_bin, "diff"),
        "hash-contains-parity": lambda: case_hash_contains_parity(data_dir, gold_dir, rust_bin, "diff"),
        "imphash-contains-parity": lambda: case_imphash_contains_parity(data_dir, python_exe, gold_dir, rust_bin, "diff"),
    }

    if args.self_check:
        rc = gens[args.case]()
        if rc:
            return rc
        return diffs[args.case]()
    if args.generate:
        return gens[args.case]()
    if args.diff:
        return diffs[args.case]()
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
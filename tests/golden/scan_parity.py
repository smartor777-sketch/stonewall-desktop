#!/usr/bin/env python3
"""Golden parity harness v7 (single canonical file): bases/hash/imphash-db (via run.py),
scan-parity (python gold fixture-content vs rust report, posthoc fixture-only filter),
imphash-compute-parity (pefile vs rust bin file-key value-set), yura-parity (yara-python
vs yara-x non-empty value-set, shared tests/golden/fixture/eicar.yar). fixture/* gitignored.
"""
import argparse, difflib, glob, hashlib, json, os, re, shutil, subprocess, sys

SCANNER_MODULE = "stonewall_scanner"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUST_BASES_DEFAULT = os.path.join(REPO_ROOT, "stonewall-core", "target", "debug", "stonewall-core-bases.exe")
RUST_SCAN_BIN_DEFAULT = os.path.join(REPO_ROOT, "stonewall-core", "target", "debug", "stonewall-core-scan.exe")
GOLD_DIR = os.path.join(REPO_ROOT, "tests", "golden", "gold")
FIXTURE_DIR = os.path.join(REPO_ROOT, "tests", "golden", "fixture")
EICAR_YAR = os.path.join(FIXTURE_DIR, "eicar.yar")
RUST_SCAN_DATA = os.path.join(REPO_ROOT, "tests", "golden", "rust_scan_data")
RE_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_LOCAL_DATE = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}")
RE_RU_DATE = re.compile(r"\d{1,2} \w{2,6} \d{4}")
FINDING_DROP = ["signature", "signer", "yara", "virustotal", "opentip", "path_unescaped", "imphash", "reasons", "contexts", "sources"]
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

def normalize_text(text):
    s = text if isinstance(text, str) else text.decode("utf-8", "replace")
    repo = REPO_ROOT.replace("\\", "/")
    fix = FIXTURE_DIR.replace("\\", "/")
    for literal, ph in ((repo, "{REPO}"), (fix, "{FIXTURE}")):
        if literal:
            s = s.replace(literal, ph)
    for name in ("USERPROFILE", "LOCALAPPDATA"):
        val = os.environ.get(name)
        if val:
            s = s.replace(os.path.normpath(val).replace("\\", "/"), "{" + name + "}")
    s = RE_ISO_TS.sub("{TS}", s)
    s = RE_LOCAL_DATE.sub("{DATE}", s)
    s = RE_RU_DATE.sub("{DATE}", s)
    return s

KEEP_KEYS = ("path", "score", "sha256", "size", "imphash")

def canon_path(s):
    s = s.replace("\\", "/")
    s = re.sub(r"//+", "/", s)
    repo = REPO_ROOT.replace("\\", "/")
    fix = FIXTURE_DIR.replace("\\", "/")
    for literal, ph in ((repo, "{REPO}"), (fix, "{FIXTURE}")):
        if literal:
            s = re.sub(re.escape(literal), ph, s, flags=re.IGNORECASE)
    for name in ("USERPROFILE", "LOCALAPPDATA"):
        val = os.environ.get(name)
        if val:
            s = re.sub(re.escape(os.path.normpath(val).replace("\\", "/")), "{" + name + "}", s, flags=re.IGNORECASE)
    return s

def normalize_report(raw):
    try:
        obj = json.loads(raw)
    except Exception:
        return normalize_text(raw)
    if isinstance(obj, dict):
        for k in ("processes", "autoruns", "stats", "counts", "version", "admin", "notes", "started", "baseline_diff", "coverage", "groups", "archives", "drivers_ioc", "memory_yara"):
            obj.pop(k, None)
        files = obj.get("files")
        if isinstance(files, list):
            kept = []
            for f in files:
                if not isinstance(f, dict):
                    continue
                p = canon_path(str(f.get("path") or ""))
                if "fixture" not in p.lower():
                    continue
                if int(f.get("score") or 0) < 20:
                    continue
                kept.append({k: f.get(k) for k in KEEP_KEYS})
                kept[-1]["path"] = p
            obj["files"] = sorted(kept, key=lambda f: f.get("path", ""))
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

def run_tool(argv, data_dir, timeout=900):
    env = dict(os.environ)
    env["STONEWALL_SCANNER_HOME"] = data_dir
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "scanner")
    env.update({} if timeout else {})
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout)

def run_rust_bin(rust_bin, data_dir, extra_args, timeout=120):
    if not os.path.isfile(rust_bin):
        core_dir = os.path.join(REPO_ROOT, "stonewall-core")
        r = subprocess.run(["cargo", "build", "--quiet"], cwd=core_dir, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        if r.returncode != 0:
            print("[err] cargo build:", r.stderr[-1000:]); return None, None
        if not os.path.isfile(rust_bin):
            print("[err] no bin after build:", rust_bin); return None, None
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
            sys.path.insert(0, os.path.join(REPO_ROOT, "scanner"))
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

# ---------------- scan-parity (python rust canonical gold / posthoc fixture) ----------------

def case_scan_parity(diff_mode, rust_bin):
    gold_path = os.path.join(GOLD_DIR, "fast-offline.json")
    if not os.path.isfile(gold_path):
        print("[err] gold missing:", gold_path, "-> python tests/golden/run.py --case fast-offline --generate (python-baseline fast scan)")
        return 2
    prepare_fixture(FIXTURE_DIR)
    os.makedirs(RUST_SCAN_DATA, exist_ok=True)
    rc, rp = run_rust_bin(rust_bin, RUST_SCAN_DATA, ["scan", FIXTURE_DIR, "--fast", "--paths-only", "--offline", "--no-vt", "--no-memory", "--no-open", "--incremental"])
    if rp is None or rc not in (0, 1):
        print("[err] rust scan exit", rc, (rp.stderr if rp else "")[-400:])
        return 2
    rep_path = newest_report(RUST_SCAN_DATA, ".json")
    if not rep_path:
        print("[err] rust scan wrote no report; stdout tail:", (rp.stdout or "")[-400:])
        return 2
    with open(rep_path, encoding="utf-8") as f:
        ru = normalize_report(f.read())
    with open(gold_path, encoding="utf-8") as f:
        ref = normalize_report(f.read())
    if ref != ru:
        mism = []
        ref_obj = json.loads(ref) if isinstance(ref, str) else ref
        ru_obj = json.loads(ru) if isinstance(ru, str) else ru
        ref_files = {f.get("path"): f for f in (ref_obj.get("files") or [])}
        ru_files = {f.get("path"): f for f in (ru_obj.get("files") or [])}
        for p in sorted(set(ref_files) - set(ru_files)):
            mism.append(("gold-only fixture entry (python baseline flagged, rust MISSED)", p))
        rust_only = sorted(set(ru_files) - set(ref_files))
        shared = sorted(set(ref_files) & set(ru_files))
        for p in shared:
            a, b = ref_files[p], ru_files[p]
            if {k: a.get(k) for k in ("score", "level", "sha256", "size", "imphash")} != {k: b.get(k) for k in ("score", "level", "sha256", "size", "imphash")}:
                mism.append(("fixture entry field mismatch", p, {k: (a.get(k), b.get(k)) for k in ("score", "level", "sha256", "size", "imphash")}))
        for p in rust_only:
            print("[note] rust-only fixture entry (extra visibility, python baseline report-level filter drops <20):", p, "score=", ru_files[p].get("score"))
        if mism:
            lines = list(difflib.unified_diff(ref.splitlines(), ru.splitlines(), lineterm="", n=2))
            print(f"--- diff scan-parity (python gold vs rust report, {len(lines)} lines) ---")
            for ln in lines[:60]:
                print(ln)
            print("[FAIL] scan parity mismatch:", mism)
            return 1
    print("[ok] scan parity: python gold == rust report (fixture-content, field-level; rust-only extra-visibility entries noted, not a failure).")
    return 0

# ---------------- case: imphash-db parity / imphash compute ----------------

def imphash_probe(python_exe):
    data_dir = os.path.join(REPO_ROOT, "tests", "golden", "imphash_data")
    os.makedirs(data_dir, exist_ok=True)
    lines = []
    for name in ("kind0.exe", "update.log.exe"):
        p = os.path.join(FIXTURE_DIR, name)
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
                print("[!] pefile:", e)
    if lines:
        lines += [lines[0], lines[0].upper()]
        if len(lines) >= 2:
            lines.append(lines[1])
    lines += ["deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "0" * 64]
    p = os.path.join(data_dir, "imphashes.txt")
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    probe_values = ["deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "0" * 64, "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
    print(f"[ok] imphash seed: {len(lines)} lines")
    return probe_values

def case_imphash_db_parity(data_dir, python_exe, gold_dir, rust_bin, mode):
    os.makedirs(data_dir, exist_ok=True)
    probe = imphash_probe(python_exe)
    sys.path.insert(0, os.path.join(REPO_ROOT, "scanner"))
    try:
        from stonewall_scanner import imphash_db
    finally:
        sys.path.pop(0)
    gold_path = os.path.join(gold_dir, "imphash-db-parity.json")
    db = imphash_db.ImphashDB(os.path.join(data_dir, "imphashes.txt"))
    py_objs = []
    for v in probe:
        k = (v or "").strip().lower()
        py_objs.append({"imphash": k, "found": k in db})
    if mode == "generate":
        os.makedirs(gold_dir, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(py_objs, f, ensure_ascii=False, indent=2)
        print("[ok] gold written: imphash-db-parity.json (python baseline)")
        return 0
    ru_objs = []
    for v in probe:
        rc, rp = run_rust_bin(rust_bin, data_dir, ["--imphash-contains", v])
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
    if gold is not None and gold != py_objs:
        mism.append(("python!=gold(baseline)",))
    if mism:
        print("[FAIL] imphash-db parity mismatch:", mism)
        return 1
    print("[ok] imphash-contains parity: python == rust, baseline стабилен.")
    return 0

def case_imphash_compute_parity(diff_mode, rust_bin):
    prepare_fixture(FIXTURE_DIR)
    vals = pefile_imphashes(FIXTURE_DIR)
    py_objs = [{"file": k, "imphash": v} for k, v in sorted(vals.items())]
    gold_path = os.path.join(GOLD_DIR, "imphash-compute-parity.json")
    if not diff_mode:
        os.makedirs(gold_dir_store, exist_ok=True) if False else os.makedirs(GOLD_DIR, exist_ok=True)
        with open(gold_path, "w", encoding="utf-8") as f:
            json.dump(py_objs, f, ensure_ascii=False, indent=2)
        print("[ok] gold written: imphash-compute-parity.json (pefile baseline)")
        return 0
    ru_objs = []
    for name in sorted(vals):
        rc, rp = run_rust_bin(rust_bin, RUST_SCAN_DATA, ["--imphash-of", os.path.join(FIXTURE_DIR, name)])
        if rp is None or rc not in (0, 1):
            print("[err] rust --imphash-of exit", rc, (rp.stderr if rp else "")[-300:])
            return 2
        try:
            ru_objs.append(json.loads(last_json_line(rp.stdout)))
        except Exception as e:
            print("[err] rust imphash json:", e, repr(last_json_line(rp.stdout)[:160]))
            return 2
    py_vals = sorted([str(o.get("imphash") or "") for o in py_objs])
    ru_vals = sorted([str(o.get("imphash") or "") for o in ru_objs])
    mism = []
    if py_vals != ru_vals:
        mism.append(("imphash-value-set", py_vals[:4], ru_vals[:4]))
    gold = None
    if os.path.isfile(gold_path):
        try:
            gold = json.load(open(gold_path, encoding="utf-8"))
        except Exception:
            gold = None
    if gold is not None and gold != py_objs:
        mism.append(("python!=gold(baseline)",))
    if mism:
        print("[FAIL] imphash compute parity mismatch:", mism)
        print("pefile python:", py_vals[:6])
        print("rust imphash:", ru_vals[:6])
        return 1
    print("[ok] imphash-compute parity: pefile python == rust imphash (value-set), baseline стабилен.")
    return 0

# ---------------- yura-parity (yara-python vs yara-x, non-empty both) ----------------

def case_yura_parity(diff_mode, rust_bin):
    if not os.path.isfile(EICAR_YAR):
        print("[err] fixture eicar.yar missing (tests/golden/fixture/eicar.yar)"); return 2
    import yara
    try:
        yarr = yara.compile(EICAR_YAR)
    except Exception as e:
        print("[err] python yara-python compile:", e); return 2
    com_bytes = open(os.path.join(FIXTURE_DIR, "eicar.com"), "rb").read()
    py_vals = sorted([m.rule for m in yarr.match(data=com_bytes)]) or ["<none>"]
    if not diff_mode:
        os.makedirs(GOLD_DIR, exist_ok=True)
        with open(os.path.join(GOLD_DIR, "yara-parity.json"), "w", encoding="utf-8") as f:
            json.dump([{"file": "eicar.com", "yara_matches": py_vals}], f, ensure_ascii=False, indent=2)
        print("[ok] gold written: yara-parity.json (yara-python baseline) vals=" + "|".join(py_vals[:4]))
        return 0
    rc, rp = run_rust_bin(rust_bin, RUST_SCAN_DATA, ["--yara-of", os.path.join(FIXTURE_DIR, "eicar.com")])
    if rp is None or rc not in (0, 1):
        print("[err] rust --yara-of exit", rc, (rp.stderr if rp else "")[-300:])
        return 2
    try:
        yo = json.loads(last_json_line(rp.stdout))
    except Exception as e:
        print("[err] rust yara json:", e, repr(last_json_line(rp.stdout)[:160])); return 2
    ru_vals = sorted(yo.get("yara_matches") or ["<none>"])
    mism = []
    if py_vals != ru_vals:
        mism.append(("yara-value-set", py_vals[:4], ru_vals[:4]))
    if ru_vals == ["<none>"]:
        mism.append(("rust engine returned empty-left nonempty (engine parity NOT evidenced)",))
    gold = None
    gp = os.path.join(GOLD_DIR, "yara-parity.json")
    if os.path.isfile(gp):
        try:
            gold = json.load(open(gp, encoding="utf-8"))
        except Exception:
            gold = None
    if gold is not None and gold != [{"file": "eicar.com", "yara_matches": py_vals}]:
        mism.append(("python!=gold(baseline)",))
    if mism:
        print("[FAIL] yara-parity mismatch:", mism)
        print("yara-python:", py_vals[:6])
        print("yara-x    :", ru_vals[:6])
        return 1
    print("[ok] yara-parity: yara-python == yara-x NON-EMPTY value-set, baseline стабилен. #5m real parity evidenced.")
    return 0

# ---------------- main ----------------

def main():
    ap = argparse.ArgumentParser(description="Golden parity harness v7 (single canonical)")
    ap.add_argument("--case", default="scan-parity", choices=["scan-parity", "imphash-db-parity", "imphash-compute-parity", "yura-parity"])
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--fixture-dir", default=FIXTURE_DIR)
    ap.add_argument("--gold-dir", default=GOLD_DIR)
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--scanner-root", default=os.path.join(REPO_ROOT, "scanner"))
    ap.add_argument("--rust-bases-bin", default=RUST_BASES_DEFAULT)
    ap.add_argument("--rust-scan-bin", default=RUST_SCAN_BIN_DEFAULT)
    args = ap.parse_args()
    fixture_dir = os.path.abspath(args.fixture_dir)
    gold_dir = os.path.abspath(args.gold_dir)
    data_dir = os.path.abspath(args.data_dir)
    python_exe = args.python
    scanner_root = os.path.abspath(args.scanner_root)
    rust_bases = os.path.abspath(args.rust_bases_bin)
    rust_scan = os.path.abspath(args.rust_scan_bin)

    def gen_case(c):
        if c == "scan-parity":
            prepare_fixture(fixture_dir); return 0
        if c == "imphash-db-parity":
            return case_imphash_db_parity(data_dir, python_exe, gold_dir, rust_bases, "generate")
        if c == "imphash-compute-parity":
            return case_imphash_compute_parity(False, rust_bases)
        if c == "yura-parity":
            return case_yura_parity(False, rust_bases)
        return 2
    def diff_case(c):
        if c == "scan-parity":
            return case_scan_parity(True, rust_scan)
        if c == "imphash-db-parity":
            return case_imphash_db_parity(data_dir, python_exe, gold_dir, rust_bases, "diff")
        if c == "imphash-compute-parity":
            return case_imphash_compute_parity(True, rust_bases)
        if c == "yura-parity":
            return case_yura_parity(True, rust_bases)
        return 2

    if args.self_check:
        rc = gen_case(args.case); return rc if rc else diff_case(args.case)
    if args.generate: return gen_case(args.case)
    if args.diff: return diff_case(args.case)
    ap.print_help(); return 0

if __name__ == "__main__":
    sys.exit(main())
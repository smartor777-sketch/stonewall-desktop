import os, subprocess, sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

os.environ["STONEWALL_SCANNER_HOME"] = os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop")
os.environ["PYTHONPATH"] = "scanner"
os.environ["STONEWALL_SCANNER_PATHS_ONLY"] = "1"
root = r"C:\Users\Alex\NewProject\stonewall-desktop"

def one(label, cmd):
    p = subprocess.run(cmd, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    tail = (p.stdout + p.stderr).splitlines()
    last = tail[-1].strip() if tail else ""
    print(f"[{label}] rc={p.returncode} | {last}")
    return p.returncode

rcs = []
rcs.append(one("v5-fast-offline-self", [sys.executable, "tests/golden/run.py", "--case", "fast-offline", "--self-check"]))
rcs.append(one("bases-parity", [sys.executable, "tests/golden/run.py", "--case", "bases-parity", "--diff"]))
rcs.append(one("hash-contains", [sys.executable, "tests/golden/run.py", "--case", "hash-contains-parity", "--diff"]))
rcs.append(one("imphash-db", [sys.executable, "tests/golden/run.py", "--case", "imphash-contains-parity", "--diff"]))
rcs.append(one("scan-parity", [sys.executable, "tests/golden/scan_parity.py", "--case", "scan-parity", "--diff"]))
rcs.append(one("imphash-compute", [sys.executable, "tests/golden/scan_parity.py", "--case", "imphash-compute-parity", "--diff"]))
print("BUNDLE ALL rc0" if all(r == 0 for r in rcs) else f"BUNDLE FAIL rcs={rcs}")
sys.exit(0 if all(r == 0 for r in rcs) else 1)
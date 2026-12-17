#!/usr/bin/env python3
"""Python-эталон алгоритма `HashDB.__contains__` (bases.py двоичный поиск по 32-байтовым записям) —
parity-арбитр для Rust `stonewall_core::hashes_contains` (слайс #2).

Запуск: python hashprobe.py --data-dir DIR --sha SHA256 [--sha SHA...]  (последняя json-строка на stdout:
{"found": bool, "sha": "<lowercase hex>"})
"""
import argparse
import json
import os
import sys

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


class HashDB:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        if len(self.data) % 32:
            raise ValueError("файл базы хешей повреждён")
        self.n = len(self.data) // 32

    def __contains__(self, hexdigest):
        try:
            key = bytes.fromhex(hexdigest)
        except (ValueError, TypeError):
            return False
        if len(key) != 32:
            return False
        lo, hi = 0, self.n
        data = self.data
        while lo < hi:
            mid = (lo + hi) // 2
            cur = data[mid * 32:mid * 32 + 32]
            if cur < key:
                lo = mid + 1
            elif cur > key:
                hi = mid
            else:
                return True
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=os.path.join(os.environ.get("LOCALAPPDATA", ""), "stonewall-desktop"))
    ap.add_argument("--sha", action="append", default=None)
    ap = ap.parse_args()
    path = os.path.join(ap.data_dir, "db", "hashes.bin")
    try:
        db = HashDB(path)
    except Exception as e:
        for s in ap.sha or []:
            print(json.dumps({"found": False, "sha": (s or "").strip().lower()}, ensure_ascii=False))
        return
    shas = ap.sha or [EICAR_SHA256]
    for s in shas:
        s = (s or "").strip().lower()
        print(json.dumps({"found": s in db, "sha": s}, ensure_ascii=False))


if __name__ == "__main__":
    main()
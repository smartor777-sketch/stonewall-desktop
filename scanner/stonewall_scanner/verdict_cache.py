"""Кэш вердиктов сканера: содержание -> результат дорогих проверок + индекс путей.

Ускоряет повторные проверки двумя способами:

1. **Индекс путей** (`sha256` не пересчитывается): для файла, у которого
   размер и mtime не изменились с прошлого раза, SHA-256 берётся из кэша,
   а не перечитывается с диска.
2. **Кэш вердиктов** (тяжёлый YARA не гоняется повторно): для известного
   SHA-256 возвращаются причины/баллы/content-признаки прошлой проверки.

Живёт рядом с базами: `<STONEWALL_SCANNER_HOME>/cache/scan_cache.json`
(Rust передаёт сканеру STONEWALL_SCANNER_HOME = папка данных StoneWall Desktop).
Записи вердиктов протухают по TTL (по умолчанию 7 дней) — старый вердикт
не переживает обновление баз. Кэш — чистый ускоритель: если он повреждён
или недоступен, сканер просто работает без него.
"""
import json
import os
import time

TTL_SECONDS = 7 * 24 * 3600
CACHE_FILE = "scan_cache.json"


class VerdictCache:
    def __init__(self, dir_path, ttl=TTL_SECONDS):
        self.path = os.path.join(dir_path, "cache", CACHE_FILE)
        self.ttl = ttl
        self.verdicts = {}  # sha256 -> {is_pe, reasons, yara, ts}
        self.paths = {}     # absolute path -> {size, mtime_ns, sha256, ts}
        self.dirs = {}      # directory path -> {mtime_ns, ts} (инкремент: целые папки)
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            verdicts = data.get("verdicts") if isinstance(data, dict) else None
            paths = data.get("paths") if isinstance(data, dict) else None
            dirs = data.get("dirs") if isinstance(data, dict) else None
            if isinstance(verdicts, dict):
                self.verdicts = verdicts
            if isinstance(paths, dict):
                self.paths = paths
            if isinstance(dirs, dict):
                self.dirs = dirs
            self.prune()
        except Exception:
            self.verdicts, self.paths, self.dirs = {}, {}, {}

    def prune(self):
        now = time.time()
        self.verdicts = {k: v for k, v in self.verdicts.items()
                         if isinstance(v, dict) and now - v.get("ts", 0) <= self.ttl}
        self.paths = {k: v for k, v in self.paths.items()
                      if isinstance(v, dict) and now - v.get("ts", 0) <= self.ttl}
        self.dirs = {k: v for k, v in self.dirs.items()
                     if isinstance(v, dict) and now - v.get("ts", 0) <= self.ttl}

    def save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"verdicts": self.verdicts, "paths": self.paths, "dirs": self.dirs}, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def clear(self):
        self.verdicts, self.paths, self.dirs = {}, {}, {}
        try:
            if os.path.isfile(self.path):
                os.remove(self.path)
        except Exception:
            pass

    def get_verdict(self, sha256):
        v = self.verdicts.get(sha256)
        if v is None:
            return None
        if not isinstance(v, dict) or time.time() - v.get("ts", 0) > self.ttl:
            self.verdicts.pop(sha256, None)
            return None
        return v

    def put_verdict(self, sha256, is_pe, reasons, yara):
        self.verdicts[sha256] = {
            "is_pe": bool(is_pe),
            "reasons": dict(reasons),
            "yara": list(yara),
            "ts": time.time(),
        }

    def known_path(self, key, size, mtime_ns):
        p = self.paths.get(key)
        if p and p.get("size") == size and p.get("mtime") == mtime_ns:
            return p.get("sha256")
        return None

    def put_path(self, key, size, mtime_ns, sha256):
        self.paths[key] = {"size": size, "mtime": mtime_ns, "sha256": sha256, "ts": time.time()}

    def known_dir(self, key, size, mtime_ns):
        p = self.dirs.get(key)
        return p is not None and p.get("size") == size and p.get("mtime") == mtime_ns

    def put_dir(self, key, size, mtime_ns):
        self.dirs[key] = {"size": size, "mtime": mtime_ns, "ts": time.time()}

    @property
    def counts(self):
        return {"verdicts": len(self.verdicts), "paths": len(self.paths), "dirs": len(self.dirs)}
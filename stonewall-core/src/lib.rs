//! stonewall-core — первый слайс strangler-перехода (DEV_PLAN §7, срез #1).
//!
//! Паритет-контракт с Python `stonewall_scanner bases --json`: те же ключи (ok/hashdb/rules/imphashes/updated/detail),
//! та же семантика — hashes.bin: счёт по размеру файла (кратен 32; двоичный поиск — слайс #2), imphashes.txt: set в нижнем
//! регистре (как ImphashDB), rules/updated из db/info.json (пишет `update` Python). YARA не подключаем — слайс #5.

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub const IMPHASH_FILE: &str = "imphashes.txt";
pub const HASHES_FILE: &str = "hashes.bin";
pub const INFO_FILE: &str = "info.json";

pub fn data_dir(arg: Option<&str>) -> PathBuf {
    if let Some(v) = arg {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(v) = std::env::var("STONEWALL_SCANNER_HOME") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    std::env::var("LOCALAPPDATA")
        .map(|base| PathBuf::from(base).join("stonewall-desktop"))
        .unwrap_or_else(|_| PathBuf::from("stonewall-desktop"))
}

pub fn group_space(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    let mut count = 0usize;
    for ch in s.chars().rev() {
        if count > 0 && count % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
        count += 1;
    }
    out.chars().rev().collect()
}

fn db_path(dir: &Path, name: &str) -> PathBuf {
    dir.join("db").join(name)
}

fn read_info(dir: &Path) -> (u64, String) {
    let mut rules: u64 = 0;
    let mut updated = String::new();
    let path = db_path(dir, INFO_FILE);
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(obj) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(o) = obj.as_object() {
                rules = o.get("rules").and_then(|v| v.as_u64()).unwrap_or(0);
                updated = o.get("updated").and_then(|v| v.as_str()).unwrap_or("").to_string();
            }
        }
    }
    (rules, updated)
}

fn hashdb_count(dir: &Path) -> u64 {
    match std::fs::metadata(db_path(dir, HASHES_FILE)) {
        Ok(m) => (m.len() / 32) as u64,
        Err(_) => 0,
    }
}

fn imphash_count(dir: &Path) -> u64 {
    imphashes_load(dir).len() as u64
}

pub fn imphashes_load(dir: &Path) -> std::collections::HashSet<String> {
    let mut seen = std::collections::HashSet::new();
    let path = dir.join(IMPHASH_FILE);
    if let Ok(f) = std::fs::File::open(&path) {
        for line in BufReader::new(f).lines().flatten() {
            let t = line.trim().to_lowercase();
            if !t.is_empty() {
                seen.insert(t);
            }
        }
    }
    seen
}

/// Слайс #3 (DB-слой imphash, файл `imphashes.txt` общий с Python `ImphashDB`): `contains` с set-семантикой
/// (дубли/регистр одной строкой), lowercase-ключ как `imphash_db.learn`.
pub fn imphashes_contains(dir: &Path, imphash: &str) -> bool {
    let key = imphash.trim().to_lowercase();
    if key.is_empty() {
        return false;
    }
    imphashes_load(dir).contains(&key)
}

fn error_detail(dir: &Path, hash_count: u64, rules_count: u64) -> String {
    let hashes = db_path(dir, HASHES_FILE);
    if hashes.exists() {
        if let Ok(m) = std::fs::metadata(&hashes) {
            if m.len() % 32 != 0 {
                return "база хешей повреждена".to_string();
            }
        }
    } else if hash_count == 0 && rules_count == 0 {
        return "базы не загружены — нажмите «Обновить базы» в StoneWall Desktop".to_string();
    }
    String::new()
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BasesReport {
    pub ok: bool,
    pub hashdb: u64,
    pub rules: u64,
    pub imphashes: u64,
    pub updated: String,
    pub detail: String,
}

/// Тот же контракт, что Python `bases_probe(json_output=True)` (без `--json` влияние — stdout руками).
pub fn bases_report(dir: &Path) -> BasesReport {
    let (rules, updated) = read_info(dir);
    let hash_count = hashdb_count(dir);
    let imphashes = imphash_count(dir);
    let error = error_detail(dir, hash_count, rules);
    let ready = error.is_empty() && (hash_count + rules) > 0;
    let detail = if ready {
        format!("{} хешей, {} правил", group_space(hash_count), group_space(rules))
    } else if !error.is_empty() {
        error
    } else {
        "базы не загружены — нажмите «Обновить базы» в StoneWall Desktop".to_string()
    };
    BasesReport {
        ok: ready,
        hashdb: hash_count,
        rules,
        imphashes,
        updated,
        detail,
    }
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    for chunk in hex.as_bytes().chunks(2) {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return None,
        };
        out.push(hi * 16 + lo);
    }
    Some(out)
}

/// Слайс #2: тот же двоичный поиск, что `HashDB.__contains__` в Python — файл 32-байтовых записей,
/// лексикографическое сравнение сырых байтов (hex-вход → 32 байта, нижний регистр).
pub fn hashes_contains(dir: &Path, sha_hex: &str) -> bool {
    let data = match std::fs::read(db_path(dir, HASHES_FILE)) {
        Ok(d) => d,
        Err(_) => return false,
    };
    if data.len() % 32 != 0 {
        return false;
    }
    let key = match hex_to_bytes(sha_hex) {
        Some(k) => k,
        None => return false,
    };
    let records = data.len() / 32;
    let mut lo: i64 = 0;
    let mut hi: i64 = records as i64;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let cur = &data[mid as usize * 32..(mid as usize + 1) * 32];
        match cur.cmp(&key[..]) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}
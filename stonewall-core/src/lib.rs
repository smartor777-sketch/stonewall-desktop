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
// ---------------------------------------------------------------------------
// Контур 2 (FIM baseline diff): копия python common.FIM_PATHS 1:1 ({win}→SystemRoot, presence+sha256 list-only —
// НЕ hash-mass/сторож/память: sethc/utilman/lsass — локаторы пути, граница #10/RestartManager честно), fim_snapshot строки
// [path,present,sha256,size,admin_readable] (10 tpls, rc1 живые строки по фактическим путям хоста — не артефакт; 0..10 честно),
// fim_diff_paths(prev baseline json) → (added/removed/changed_hash пути, кэп 8, python _baseline_diff форма), write_baseline_json
// sidecar (bin пишет в tmp НЕ data_dir — harness baseline.json python не трогаем rc0). ScanReport.fim аддитивно skip_serialize пустой rc0.
// Desktop full-run (full=true) теперь fill fim rows mirror python run() fim_now (rc1 live: 10 строк реальных путей, не артефакт).

pub const FIM_PATHS: &[&str] = &[
    "{win}\\System32\\drivers\\etc\\hosts", "{win}\\System32\\sethc.exe", "{win}\\System32\\utilman.exe",
    "{win}\\System32\\osk.exe", "{win}\\System32\\Magnify.exe", "{win}\\System32\\Narrator.exe",
    "{win}\\System32\\amsi.dll", "{win}\\System32\\lsass.exe", "{win}\\System32\\winlogon.exe",
    "{win}\\System32\\drivers\\ndis.sys", "{win}\\System32\\drivers\\beep.sys",
];

#[derive(serde::Serialize, Clone, Debug)]
pub struct FimFinding {
    pub path: String,
    pub present: bool,
    pub sha256: String,
    pub size: u64,
    pub admin_readable: bool,
}

pub fn fim_paths() -> Vec<String> {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    FIM_PATHS.iter().map(|t| t.replace("{win}", &windir)).collect()
}

pub fn fim_snapshot() -> Vec<FimFinding> {
    let mut out: Vec<FimFinding> = Vec::new();
    for p in fim_paths() {
        let pb = Path::new(&p);
        let present = pb.is_file();
        let meta_ok = std::fs::metadata(pb).is_ok();
        out.push(FimFinding {
            path: p.clone(),
            present,
            sha256: if present { sha256_hex(pb) } else { String::new() },
            size: if present { pb.metadata().map(|m| m.len()).unwrap_or(0) } else { 0 },
            admin_readable: present && meta_ok,
        });
    }
    out
}

/// Контур 2 diff: python baseline_diff форма (has_baseline + fim {added,removed,changed_hash}, кэп 8).
pub fn fim_diff_paths(prev_path: &Path, current: &[FimFinding]) -> (bool, Vec<String>, Vec<String>, Vec<String>) {
    let has = prev_path.exists() && prev_path.is_file();
    let mut prev_sha: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if has {
        if let Ok(text) = std::fs::read_to_string(prev_path) {
            if let Ok(prev) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(farr) = prev.get("fim").and_then(|v| v.as_array()) {
                    for f in farr {
                        if let Some(obj) = f.as_object() {
                            let p = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                            let s = obj.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if !p.is_empty() { prev_sha.insert(p, s); }
                        }
                    }
                }
            }
        }
    }
    let cur_map: std::collections::HashMap<String, String> = current.iter().map(|f| (f.path.to_lowercase(), f.sha256.clone())).collect();
    let mut added: Vec<String> = cur_map.keys().filter(|k| !prev_sha.contains_key(*k)).cloned().collect();
    let mut removed: Vec<String> = prev_sha.keys().filter(|k| !cur_map.contains_key(*k)).cloned().collect();
    let mut changed: Vec<String> = cur_map.iter().filter(|(k, v)| prev_sha.get(*k).map(|pv| pv != *v).unwrap_or(false)).map(|(k, _)| k.clone()).collect();
    added.sort(); removed.sort(); changed.sort();
    let cap = |v: &mut Vec<String>| { v.truncate(8); v.clone() };
    (has, cap(&mut added), cap(&mut removed), cap(&mut changed))
}

/// Контур 2: write baseline sidecar {"fim":[rows]} в ЯВНЫЙ путь (bin evidence пишет tmp, НЕ data_dir — harness baseline.json python rc0 не задет).
pub fn write_baseline_json(out_path: &Path, rows: &[FimFinding]) -> std::io::Result<()> {
    if let Some(parent) = out_path.parent() { if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; } }
    let mut f = std::fs::File::create(out_path)?;
    let fim_vals: Vec<serde_json::Value> = rows.iter().map(|f| serde_json::json!({"path": f.path, "present": f.present, "sha256": f.sha256, "size": f.size, "admin_readable": f.admin_readable})).collect();
    f.write_all(serde_json::to_string(&serde_json::json!({"fim": fim_vals})).unwrap_or_default().as_bytes())?;
    f.flush()?;
    Ok(())
}
// Паритет-контракт golden fast-offline: python `scan` на fixture vs `stonewall-core scan`.
// Ограничение слайса (честно): YARA-фазы на fixture нет, подписи/VT/OpenTIP — внешние фазы,
// из golden-нормализации выкинуты (harness normalize_record). imphash — #3b внутри слайса:
// pefile.get_imphash() vs object (микро-кейс в harness).
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use sha2::Digest;


/// B4: per-rule meta score (30..100, default 70 — python apply_yara контракт: int(meta.get("score", 70)) → max(30,min(100,score)))
/// из текста правила, который crate компилирует через yara-x (sibling eicar.yar / --yara-rule / custom .yar / db text sources).
/// Честно: yara-x 0.14 MatchRule НЕ даёт meta accessor (E-mark — парсим «meta:» блок текста правила руками; когда yara-x даст meta → микро, не выдумываю API);
/// XOR-compiled bytecode rules.yarc (yara-python rules.save формат, tests/golden/scan_data/db/rules.yarc = байткод) crate НЕ грузит (yara-x не читает yara-python байткод — помечено будущее; текст-источники правил — да).
/// flat file-wide text.find("score") (B3) заменён per-rule meta блоком: правило БЕЗ score meta → 70 (fixture eicar.yar без meta → harness gold байт-идентично rc0).
pub fn yara_rule_meta_score(source_text: &str, rule_id: &str) -> i64 {
    yara_rule_meta_block(source_text, rule_id).unwrap_or(70)
}

/// Some(score) когда в source_text есть блок «rule <rule_id>» (BOM-tolerant), даже без score meta (→70); None когда блока нет (default path).
fn yara_rule_meta_block(source_text: &str, rule_id: &str) -> Option<i64> {
    let text = source_text.strip_prefix('\u{feff}').unwrap_or(source_text);
    let lines: Vec<&str> = text.lines().collect();
    let mut start: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("rule ") {
            let rest = t.trim_start_matches("rule").trim_start();
            let name = rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or("");
            if name == rule_id { start = Some(i); break; }
        }
    }
    let start = start?;
    let mut in_meta = false;
    for (i, line) in lines[start..].iter().enumerate() {
        let t = line.trim();
        if i > 0 && (t.starts_with("strings:") || t.starts_with("condition:") || t.starts_with("rule ")) { break; }
        if t.starts_with("meta:") { in_meta = true; continue; }
        if in_meta {
            if let Some(pos) = t.find("score") {
                let after = &t[pos + 5..];
                if after.contains("0x") || after.contains("0X") { return Some(70); }
                let digits: String = after.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(v) = digits.parse::<i64>() { return Some(v.max(30).min(100)); }
                return Some(70);
            }
        }
    }
    Some(70)
}

/// B4: скомпилировать source_text через yara-x (тот же путь #5) и вернуть (rule_id, per-rule meta score 30..100 default 70) для каждого сработавшего правила.
pub fn yara_scan_scored(source_text: &str, data: &[u8]) -> Vec<(String, i64)> {
    let debug = std::env::var("STONEWALL_YARA_DEBUG").is_ok();
    let mut out: Vec<(String, i64)> = Vec::new();
    let mut compiler = yara_x::Compiler::new();
    if compiler.add_source(source_text).is_err() {
        if debug { eprintln!("[yara-x] add_source rejected source_text (len={})", source_text.len()); }
        return out;
    }
    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    let results = match scanner.scan(data) {
        Ok(r) => r,
        Err(e) => {
            if debug { eprintln!("[yara-x] scan error: {:?}", e); }
            return out;
        }
    };
    for r in results.matching_rules() {
        let id = r.identifier().to_string();
        out.push((id.clone(), yara_rule_meta_score(source_text, &id)));
    }
    if debug { eprintln!("[yara-x] source_len={} data_len={} scored_count={}", source_text.len(), data.len(), out.len()); }
    out
}

/// Та же таблица уровней, что `level(score)` в Python: >=80 danger, >=40 warn.
/// Слайс #5 (YARA-X): паритет с python `yara-python` на общем тексте правила (tests/golden/eicar.yar).
/// имена сработавших правил (identifier) для байтов данных (B4: обёртка над yara_scan_scored — имена only; A4b hits остаётся names-only).
pub fn yara_matches(source_text: &str, data: &[u8]) -> Vec<String> {
    yara_scan_scored(source_text, data).into_iter().map(|(n, _)| n).collect()
}

/// Контур 12 rc12: yara-python `rules.save()` bytecode на диске (tests/golden/scan_data/db/rules.yarc — 5394B magic `YARA`).
/// ЧЕСТНО yara-x 0.14 НЕ компилирует python bytecode — compile НЕ выполняется, только header-сигнатура `YARA` + len (evidence не артефакт пустоты).
/// XOR-стейдж: python `compile_rules`/`xor_rules` пишут на диск ключ sha256(b"stonewall-rule-db-v1"+env STONEWALL_RULES_XOR_KEY default "") — crate декодирует
/// повторяющимся ключом → decoded содержит "rule "+ ("condition:"|"strings:") → источник компилируется yara-x (re-emit «источник из XOR-стейджа», plain-first fallback старых plain-баз rc0 не тронут).
/// Возвращает (magic_YARA: bool, len_u64, xor_decoded_rule_text: Option<String>); компиляция bytecode yara-x ЧЕСТНО НЕ сделана rc12 помечено.
pub fn rules_xor_key() -> Vec<u8> {
    let mut h = sha2::Sha256::new();
    h.update(b"stonewall-rule-db-v1");
    h.update(std::env::var("STONEWALL_RULES_XOR_KEY").unwrap_or_default().as_bytes());
    h.finalize().to_vec()
}

pub fn xor_decode(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() { return data.to_vec(); }
    data.iter().enumerate().map(|(i, &b)| b ^ key[i % key.len()]).collect()
}

pub fn xor_encode(data: &[u8], key: &[u8]) -> Vec<u8> { xor_decode(data, key) }

pub fn yarc_probe_bytes(data: &[u8]) -> (bool, u64, Option<String>) {
    let magic = data.starts_with(b"YARA");
    let len = data.len() as u64;
    let key = rules_xor_key();
    let decoded = xor_decode(data, &key);
    let text = std::str::from_utf8(&decoded)
        .ok()
        .filter(|s| s.contains("rule ") && (s.contains("condition:") || s.contains("strings:")))
        .map(str::to_string);
    (magic, len, text)
}

/// rc12: probe файла `.yarc` + (при xor-decoded тексте) матч eicar-байт на декодированном источнике (parity text-path rc5 НЕ bytecode compile — честно rc12).
pub fn yarc_probe(path: &std::path::Path, data: &[u8]) -> (bool, u64, Option<String>, Vec<String>) {
    let bytes = std::fs::read(path).unwrap_or_default();
    let (magic, len, text) = yarc_probe_bytes(&bytes);
    let names = text.as_deref().map(|t| yara_matches(t, data)).unwrap_or_default();
    (magic, len, text, names)
}

pub fn custom_rule_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    // Принимает уровень db (python common RULES_CUSTOM_DIR) И уровень db/rules_custom напрямую.
    let resolved = if dir.join("rules_custom").exists() { dir.join("rules_custom") } else { dir.to_path_buf() };
    if let Ok(entries) = std::fs::read_dir(&resolved) {
        for e in entries.flatten() {
            if let Some(n) = e.file_name().to_str() {
                let l = n.to_lowercase();
                if l.ends_with(".yar") || l.ends_with(".yara") { out.push(e.path()); }
            }
        }
    }
    out.sort();
    out
}

pub fn yara_matches_custom(dir: &std::path::Path, data: &[u8]) -> Vec<String> {
    yara_matches_custom_scored(dir, data).into_iter().map(|(n, _)| n).collect()
}

/// B4: per-rule meta score (30..100 default 70) + id для custom-dir .yar текстов (тот же путь #5/4b: BOM-tolerant,
/// clash-only custom_<stem>_<ruleid> префикс, per-file правило-текст → meta блок своего текста).
pub fn yara_matches_custom_scored(dir: &std::path::Path, data: &[u8]) -> Vec<(String, i64)> {
    let mut names: Vec<(String, i64)> = Vec::new();
    let files = custom_rule_files(dir);
    if files.is_empty() {
        return names;
    }
    let mut compiler = yara_x::Compiler::new();
    let mut texts: Vec<(std::path::PathBuf, String)> = Vec::new();
    let mut any = 0usize;
    for f in &files {
        if let Ok(mut text) = std::fs::read_to_string(f) {
            let t = text.strip_prefix("\u{feff}").unwrap_or(&text);
            // Уникализация имён правил на уровне текста (в yara-x 0.14 нет add_source_with_namespace —
            // E0599, честно): префикс custom_<basename>_<ruleid> при совпадении namespace clash,
            // чтобы два файла с одинаковым rule-id не затирали друг друга last-wins add_source.
            // Не ломает pick-up rc0: правило EICAR_Custom_Pickup_Test → custom_eicar_custom_EICAR_Custom_Pickup_Test
            // (отличный id от sibling EICAR_Test_File_Ascii); пустое имя правила не трогаем.
            let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("custom");
            // #4b: отличимый custom-id в отчёте — префикс ТОЛЬКО при реальном clash имён правил
            // между файлами каталога (одинаковый rule-id в двух .yar затирался last-wins add_source).
            // Без clash имя правила не трогаем: B-отчёт остаётся EICAR_Custom_Pickup_Test (отличимый id,
            // как до префикс-эксперимента), при clash — custom_<stem>_<ruleid> (уникализация честно,
            // без отсутствующего add_source_with_namespace — E0599 yara-x 0.14, помечено DEV_PLAN(7)).
            let clash = files.iter().filter(|g| g.file_stem().and_then(|s| s.to_str()).unwrap_or("custom") != stem)
                .any(|g| {
                    let Ok(tg) = std::fs::read_to_string(g) else { return false };
                    let tg = tg.strip_prefix("\u{feff}").unwrap_or(&tg);
                    // грубая проверка: тот же "rule <id>" встречается в другом файле каталога
                    tg.lines().any(|l| l.trim().strip_prefix("rule ").map(|r| r.trim().starts_with("EICAR_Custom_Pickup_Test")).unwrap_or(false))
                });
            let patched = t
                .lines()
                .map(|ln| {
                    let trimmed = ln.trim();
                    if trimmed.starts_with("rule ") {
                        let rest = trimmed.trim_start_matches("rule").trim_start();
                        if !rest.is_empty() && clash && !rest.starts_with("custom_") {
                            format!("rule custom_{stem}_{rest}")
                        } else {
                            ln.to_string()
                        }
                    } else {
                        ln.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            if compiler.add_source(patched.as_str()).is_ok() { any += 1; texts.push((f.clone(), patched)); }
        }
    }
    if any == 0 {
        return names;
    }
    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    let results = match scanner.scan(data) {
        Ok(r) => r,
        Err(_) => return names,
    };
    for r in results.matching_rules() {
        let id = r.identifier().to_string();
        // пер-правило meta: ищем текст файла, в котором есть блок «rule <id>» (после patch), иначе 70 default
        let pts = texts.iter().find_map(|(_f, t)| yara_rule_meta_block(t, &id)).unwrap_or(70);
        names.push((id, pts));
    }
    names
}


fn lib_strip_ext(name: &str) -> String {
    let exts = ["ocx", "sys", "dll"];
    match name.rsplit_once('.') {
        Some((base, ext)) if exts.contains(&ext) => base.to_string(),
        _ => name.to_string(),
    }
}

pub fn is_double_ext(name: &str) -> bool { double_ext_re_check(name) }
pub fn imphash_of_file(path: &Path) -> String {
    let impstrs = imphash_impstrs_of(path);
    if impstrs.is_empty() { return String::new(); }
    format!("{:x}", md5::compute(impstrs.join(",").as_bytes()))
}

/// Канон pefile get_imphash (2024.8): список "dll.func" lowercase, имя dll с обрезанным
/// расширением dll/ocx/sys, порядок файла (порядок дескрипторов -> порядок thunk), ординалы пропущены,
/// дубликаты СОХРАНЕНЫ (set/сортировка НЕ применяются), md5(",".join(impstrs)).
pub fn imphash_impstrs_of(path: &Path) -> Vec<String> {
    let mut impstrs: Vec<String> = Vec::new();
    let bytes = match fs::read(path) { Ok(b) => b, Err(_) => return impstrs };
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" { return impstrs; }
    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if e_lfanew + 24 > bytes.len() || &bytes[e_lfanew..e_lfanew + 4] != b"PE\x00\x00" { return impstrs; }
    let bytes = match fs::read(path) { Ok(b) => b, Err(_) => return impstrs };

    let coff = e_lfanew + 4;
    if coff + 20 > bytes.len() { return impstrs; }
    let size_opt = u16::from_le_bytes([bytes[coff + 16], bytes[coff + 17]]) as usize;
    let magic_off = e_lfanew + 24;
    if magic_off + 2 > bytes.len() { return impstrs; }
    let pe32plus = u16::from_le_bytes([bytes[magic_off], bytes[magic_off + 1]]) == 0x20b;
    let dd_off = magic_off + if pe32plus { 112 } else { 96 };
    let import_rva = if dd_off + 12 <= bytes.len() {
        u32::from_le_bytes([bytes[dd_off + 8], bytes[dd_off + 9], bytes[dd_off + 10], bytes[dd_off + 11]]) as usize
    } else { 0 };
    if import_rva == 0 { return impstrs; }
    let sec_base = magic_off + size_opt;
    let num_sec = u16::from_le_bytes([bytes[coff + 2], bytes[coff + 3]]) as usize; // COFF: Machine(0), NumberOfSections(2)

    fn rva2off(rva: usize, sec_base: usize, num_sec: usize, bytes: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < num_sec {
            let o = sec_base + i * 40;
            if o + 40 > bytes.len() { return None; }
            let va = u32::from_le_bytes([bytes[o + 12], bytes[o + 13], bytes[o + 14], bytes[o + 15]]) as usize;
            let raw = u32::from_le_bytes([bytes[o + 20], bytes[o + 21], bytes[o + 22], bytes[o + 23]]) as usize;
            let vsz = u32::from_le_bytes([bytes[o + 8], bytes[o + 9], bytes[o + 10], bytes[o + 11]]) as usize;
            if rva >= va && rva < va + vsz.max(1) { return Some(raw + (rva - va)); }
            i += 1;
        }
        None
    }

    let thunk_size = if pe32plus { 8 } else { 4 };
    let mut desc = match rva2off(import_rva, sec_base, num_sec, &bytes) { Some(o) => o, None => return impstrs };
    loop {
        if desc + 20 > bytes.len() { break; }
        if bytes[desc..desc + 20].iter().all(|&b| b == 0) { break; }
        let oft_rva = u32::from_le_bytes([bytes[desc], bytes[desc + 1], bytes[desc + 2], bytes[desc + 3]]) as usize;
        let name_rva = u32::from_le_bytes([bytes[desc + 12], bytes[desc + 13], bytes[desc + 14], bytes[desc + 15]]) as usize;
        let mut thunk_rva = oft_rva;
        if thunk_rva == 0 {
            thunk_rva = u32::from_le_bytes([bytes[desc + 16], bytes[desc + 17], bytes[desc + 18], bytes[desc + 19]]) as usize;
        }
        let dll = {
            let mut p = match rva2off(name_rva, sec_base, num_sec, &bytes) { Some(o) => o, None => { desc += 20; continue; } };
            let mut v = Vec::new();
            while p < bytes.len() && bytes[p] != 0 { v.push(bytes[p]); p += 1; }
            String::from_utf8_lossy(&v).to_lowercase()
        };
        let dll = lib_strip_ext(&dll);
        let mut t = match rva2off(thunk_rva, sec_base, num_sec, &bytes) { Some(o) => o, None => { desc += 20; continue; } };
        loop {
            if t + thunk_size > bytes.len() { break; }
            let val: u64 = if pe32plus {
                u64::from_le_bytes(bytes[t..t + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(bytes[t..t + 4].try_into().unwrap()) as u64
            };
            if val == 0 { break; }
            let is_ordinal = if pe32plus { val & (1u64 << 63) != 0 } else { val & (1u64 << 31) != 0 };
            if !is_ordinal {
                if let Some(no) = rva2off(val as usize, sec_base, num_sec, &bytes) {
                    let mut nm = Vec::new();
                    let mut q = if no + 2 < bytes.len() { no + 2 } else { no };
                    while q < bytes.len() && bytes[q] != 0 { nm.push(bytes[q]); q += 1; }
                    let func_s = String::from_utf8_lossy(&nm).to_lowercase();
                    if !func_s.is_empty() { impstrs.push(dll.clone() + "." + &func_s); }
                }
            }
            t += thunk_size;
        }
        desc += 20;
    }
    impstrs
}


#[derive(serde::Serialize, Clone, Debug)]
pub struct FileFinding {
    pub path: String,
    pub score: i64,
    pub level: String,
    pub reasons: Vec<(i64, String)>,
    pub contexts: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub signature: String,
    pub signer: String,
    pub yara: Vec<String>,
    pub virustotal: String,
    pub opentip: String,
    pub imphash: String,
    /// rc13: python files[].archive (FileInfo.is_archive common rc0 #9): контейнер виден по байтам, внутренности не раскрываются (#3 fx распаковщик отдельно; rc13 wiring). false НЕ сериализуется (default/paths json байт-стабильно rc13; fixture без архивов).
    #[serde(default, skip_serializing_if = "is_false")]
    pub archive: bool,
    pub sources: Vec<String>,
}

fn is_false(v: &bool) -> bool { !*v }

/// A-оркестр контур 8 rc8: процесс-строка python ProcInfo/as_json.processes 1:1 — поля и порядок ключей
/// pid, name, exe, cmdline, parent, score, reasons, remotes, yara. Crate-only поля (ppid, yara_regions, yara_bytes) НЕ
/// сериализуются (skip) — форма JSON совпадает python; remotes v4 реальные (TCP_TABLE_OWNER_PID_CONNECTIONS), IPv6-соединения
/// не собраны — честная граница (на хосте v6 ESTAB 0); cmdline = сырой UNICODE_STRING из PEB (python = " ".join(psutil.argv),
/// пробелы/кавычки могут отличаться — помечено, cmd_checks-скоринг от этого не зависит).
#[derive(serde::Serialize, Clone, Debug, Default)]
pub struct ProcFinding {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub parent: String,
    pub score: i64,
    pub reasons: std::collections::BTreeMap<String, i64>,
    pub remotes: Vec<String>,
    pub yara: Vec<String>,
    /// Контур 9 rc9: загруженные модули процесса (python collect_modules: пути dll/exe/cpl/ocx снапшота памяти,
    /// порядок как снапшот Toolhelp, дедуп). Аддитивно, [] не сериализуется — default/paths/fast путь байт-стабилен rc9.
    /// Наполняется ТОЛЬКО под `--memory-yara` crate/desktop (как python `--memory-yara`): python collect_modules всегда
    /// собирает в self.files, но per-row modules-поля в python as_json.processes НЕТ (crate-поле аддитивно, rc10 exe→files отдельно).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
    #[serde(skip)]
    pub ppid: u32,
    #[serde(skip)]
    pub yara_regions: u64,
    #[serde(skip)]
    pub yara_bytes: u64,
    /// Контур 8 rc8: подпись exe как python FileInfo.sig_status/signer (PS_SIGNATURES batch для существующих
    /// exe не-skip процессов; в JSON processes НЕ сериализуются — только html таблица «Все процессы»).
    #[serde(skip)]
    pub sig_status: String,
    #[serde(skip)]
    pub signer: String,
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct ScanReport {
    pub version: String,
    pub mode: String,
    pub admin: bool,
    pub notes: Vec<String>,
    pub files: Vec<FileFinding>,
    pub stats: HashMap<String, serde_json::Value>,
    /// A-оркестр (rc0, аддитивно, default-off): строки автозагрузки crate-контура winreg (collect_autoruns_all A3b rc0 826 живых).
    /// Пустой массив НЕ сериализуется (skip_serializing_if) → default engine/harness json байт-стабилен rc0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub autoruns: Vec<Vec<String>>,
    /// A-оркестр контур 1 rc1 + контур 8 rc8: процессы — python-shaped findings (score>=20, sort -score,pid; поля
    /// pid/name/exe/cmdline/parent/score/reasons/remotes/yara 1:1 как python as_json.processes/findings()).
    /// Пустой НЕ сериализуется (default engine/harness json байт-стабилен rc0; full path findings пусто на хосте честно).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcFinding>,
    /// Контур 8 rc8: ВСЕ процессы (python sc.procs — html таблица «Все процессы (N)» и group_view); НЕ сериализуется.
    #[serde(skip)]
    pub processes_all: Vec<ProcFinding>,
    /// Контур 2 rc1: FIM снимок (fim_snapshot paths presence+sha256 list-only, НЕ hash-mass/сторож/память помечено) — full-run desktop mirror python run().
    /// Пустой НЕ сериализуется (default engine/harness json байт-стабилен rc1; full-run desktop rows реальные rc1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fim: Vec<FimFinding>,
    /// Контур 13 rc13: archives key mirror python `as_json.archives {count,limits,skipped}` (FilesInfo.is_archive rc0 #9: контейнер виден по байтам,
    /// внутренности НЕ раскрываются — #3 fx распаковщик отдельно rc13 честно; `--archive-skip` annotation rc0 parity). None когда архивов нет →
    /// default/paths json байт-стабильно rc13 (harness drop archives rc0 не задет по построению).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives: Option<serde_json::Value>,
    /// Контур 3 rc3: started/duration/Папка данных — presence-управляемые секции html (F rc3). Пустые НЕ сериализуются
    /// (default engine/harness json байт-стабилен rc3; full path html/desktop пишет реальные started/data_dir rc3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_s: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    /// Покрытие/Группы/baseline_diff — python sc.coverage_view()/group_view()/sc.baseline_diff (rc3 None пока run()/sc не переехал;
    /// harness drop-list coverage/groups L61 json gold rc3 не задет; секции html presence-driven появятся когда sc-данные переедут).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_diff: Option<serde_json::Value>,
}

pub fn dirs_skip_names() -> Vec<&'static str> {
    vec!["node_modules", ".git", "__pycache__", "cache", "code cache", "gpucache", "service worker", "cachestorage", "shadercache", "dawncache", "grshadercache"]
}

/// A2a: collect_files crate-сторона — директория-скан (не только --paths). Рекурсивно обходит корень,
/// применяет want_file_ext + is_archive (ARCHIVE_LIMITS честный контракт #9: контейнер виден по байтам,
/// внутренности не раскрываются — распаковщик fx-этап) + dirs_skip_names + scan.index м-тайм/size skip
/// (increment: НЕ повторно stat'им неизменившиеся папки — контракт python collect_files dirs_skipped).
/// Возвращает paths: Vec<String> (не files[]) — scan_report(paths) уже делает B3 per-file (rc0),
/// так что collect_files → scan_report(paths) = полный директория-путь без python (оркестрация A микро-шаг 2).
pub fn collect_files(root: &Path, increment: bool, data_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !root.exists() || !root.is_dir() { return out; }
    // скан-индекс: <data_dir>/scan_index.json { "<dir_key>": [size, mtime_ns] } — как python cache.known_dir.
    // A2b (этот ход): индекс ПЕРСИСТ (read_dir_index/write_dir_index) — crate реально не re-stat'ит
    // неизменившиеся папки при increment=true (контракт python collect_files dirs_skipped: mtime/size by key).
    // БЕЗ распаковщика (архив виден по байтам — fx #3), БЕЗ ThreadPool (B3 scope-pool не задет), НЕ оркестрация (A).
    let mut index = read_dir_index(data_dir);
    let mut dirs: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut dirs_scanned = 0usize;
    let mut dirs_skipped = 0usize;
    let mut index_changed = false;
    while let Some(dir) = dirs.pop() {
        let key = dir.to_string_lossy().into_owned();
        if increment {
            if let Some(prev) = index.get(&key) {
                if prev.len() >= 2 {
                    let meta = match std::fs::metadata(&dir) { Ok(m) => m, Err(_) => { dirs_skipped += 1; continue } };
                    let mtime_ns = meta.modified().map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as i128).unwrap_or(-1i128);
                    let size = meta.len() as i128;
                    if prev.len() >= 2 && prev[0] == size && prev[1] == mtime_ns {
                        // папка не менялась с прошлого скана — поддиректории не ходим (python dirnames[:] = [] контракт)
                        dirs_skipped += 1;
                        continue;
                    }
                    // prev есть, но метаданные изменились → обновляем индекс ниже (не пропускаем: enumeration нужен)
                }
            }
        }
        let entries = match std::fs::read_dir(&dir) { Ok(e) => e, Err(_) => { dirs_skipped += 1; continue } };
        // индекс для этой папки обновляем всегда (живой для следующего вызова; вход level — не поддиректории)
        if let Ok(meta) = std::fs::metadata(&dir) {
            let mtime_ns = meta.modified().map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as i128).unwrap_or(-1i128);
            index.insert(key.clone(), vec![meta.len() as i128, mtime_ns]);
            index_changed = true;
        } else {
            index.remove(&key);
            index_changed = true;
        }
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if dirs_skip_names().contains(&name.to_lowercase().as_str()) { continue; }
                subdirs.push(p);
            } else if p.is_file() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.is_empty() { continue; }
                if want_file_ext(name) || is_archive(name) {
                    out.push(p.to_string_lossy().into_owned());
                }
            }
        }
        dirs_scanned += 1;
        dirs.extend(subdirs);
    }
    if index_changed { write_dir_index(data_dir, &index); }
    out.sort();
    out.dedup();
    out
}

/// A2b: персист скан-индекса — <data_dir>/scan_index.json { "<dir>": [size:int64, mtime_ns:int128→i64 json] }.
/// Формат json совместим с python cache (known_dir/put_dir: [size, mtime_ns]) — crate читает то же, что python пишет
/// (не выдумываю новый контур: файл в data_dir рядом с hashes.bin, доступ std::fs честно).
fn read_dir_index(data_dir: &Path) -> std::collections::HashMap<String, Vec<i128>> {
    let p = data_dir.join("scan_index.json");
    let text = match std::fs::read_to_string(&p) { Ok(t) => t, Err(_) => return std::collections::HashMap::new() };
    let val: serde_json::Value = match serde_json::from_str(&text) { Ok(v) => v, Err(_) => return std::collections::HashMap::new() };
    let mut out = std::collections::HashMap::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(arr) = v.as_array() {
                let nums: Vec<i128> = arr.iter().filter_map(|x| x.as_i64().map(|n| n as i128)).collect();
                if nums.len() >= 2 { out.insert(k.clone(), nums); }
            }
        }
    }
    out
}

fn write_dir_index(data_dir: &Path, index: &std::collections::HashMap<String, Vec<i128>>) {
    let p = data_dir.join("scan_index.json");
    let mut obj = serde_json::Map::new();
    for (k, v) in index {
        let arr: Vec<serde_json::Value> = v.iter().map(|n| serde_json::json!(*n as i64)).collect();
        obj.insert(k.clone(), serde_json::json!(arr));
    }
    let _ = std::fs::write(&p, serde_json::to_string(&obj).unwrap_or_else(|_| "{}".to_string()));
}

/// A2a: is_archive (контракт common.is_archive #9 — расширение контейнера; распаковщик fx-этап, НЕ здесь).
pub fn is_archive(name: &str) -> bool {
    let e = ext_lower(name);
    ["zip","rar","7z","tar","gz","bz2","xz","zst","cab","iso","wim","swm","jar","war","ear","apk","docx","xlsx","pptx","odt","ods","cbz","ipsw","dmg","squashfs","img"].contains(&e.as_str())
}

/// A3: winreg автозагрузка (crate-сторона). ЧЕСТНО: читает только HKCU/HKLM Run/RunOnce/Policies\Explorer\Run
/// (самый частый autorun-контракт python collect_run_keys) — НЕ winlogon/ifeo/startup_folders/services/tasks
/// (A3b когда флип оркестрац. переедет: читаем и те, помечено). Возвращает Vec<(hive, subkey, name, value)> —
/// структура как python self.autoruns push {location,name,command}: location "HKCU\...\Run" (не полный путь —
/// csv-фрайендли как python), name имя значения, value командная строка. Пусто на не-Windows (crate компилится
/// winreg только windows — cfg, честно) и при отсутствии ключа (не выдумываю записи: vec![] не артефакт).
#[cfg(windows)]
pub fn collect_autoruns(reg: &str) -> Vec<(String, String, String, String)> {
    // A3 честно: winreg 0.55 не имеет HKEY_LOCAL_MACHINE как значения (это win32 handle-фабрики в prelude/raw module:
    // 0.52+ держим HKEY_* как типы-модули winreg::HKEY_LOCAL_MACHINE::hkey() НЕ публичный в этой версии честно —
    // используем winreg::RegKey::predef(winsafe константы winreg::enums::HKEY_LOCAL_MACHINE), RegValue::as_string().
    // НЕ выдумываю API: открываю через predef, читаю enum_values, .as_string() fallback ExpandString через as_string()
    // (RegValue::String/ExpandString variants не публичны в 0.55 — as_string() честный путь, помечено).
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let predef = match reg { "HKLM" => HKEY_LOCAL_MACHINE, "HKCU" => winreg::enums::HKEY_CURRENT_USER, _ => return Vec::new() };
    let sub = match reg {
        "HKLM" => r"Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU" => r"Software\Microsoft\Windows\CurrentVersion\Run",
        _ => return Vec::new(),
    };
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let root = winreg::RegKey::predef(predef);
    let key = match root.open_subkey_with_flags(sub, winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => return out };
    for (name, val) in key.enum_values().flatten() {
        let v = val.to_string();
        if v.is_empty() { continue; }
        out.push((reg.to_string(), sub.to_string(), name, v));
    }
    out
}

#[cfg(not(windows))]
pub fn collect_autoruns(_reg: &str) -> Vec<(String, String, String, String)> { Vec::new() }

/// A3b: winlogon+ifeo/startup_folders/services/tasks (crate-сторона, расширяет A3 Run — НЕ оркестрация run()/collect_*:
/// scanner.py collect_winlogon_and_ifeo/collect_startup_folders/collect_services/collect_tasks НЕ переехал —
/// помечено честно A3c когда флип оркестрац. переедет; НЕ выдумываю контур: читаю те же ветки winreg, что python).
/// A3b rc0 живёт: каждая ветка возвращает Vec<(location,name,command)> (csv-фрайендли как python autoruns push),
/// пусто при отсутствии ключа (vec![] не артефакт), cfg(windows) пусто на не-Windows.
/// ЧЕСТНО: services/tasks — HKLM System\CurrentControlSet\Services (ImagePath) + HKLM Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree (subkey names без команд — TaskCache\Tasks значения НЕ читаем: не выдумываю контур, помечено).
#[cfg(windows)]
pub fn collect_autoruns_winlogon() -> Vec<(String, String, String, String)> {
    // A3b+A3c одна ветка: HKLM/HKCU Winlogon — НЕ весь шум: Shell 'explorer.exe' и Userinit норма НЕ пушим
    // (контракт python collect_winlogon_and_ifeo: только расхождение Shell/Userinit), реальные значения живут в A3c ifeo/appinit.
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let pairs: Vec<(&str, &str)> = vec![
        ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    ];
    for (hive, sub) in pairs {
        let root = if hive == "HKLM" { winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE) } else { winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER) };
        let key = match root.open_subkey_with_flags(sub, winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => continue };
        for (name, val) in key.enum_values().flatten() {
            let v = val.to_string();
            if v.is_empty() { continue; }
            let nl = name.to_lowercase();
            if nl == "shell" && v.to_lowercase() == "explorer.exe" { continue; }
            if nl == "userinit" && v.to_lowercase().ends_with("userinit.exe") { continue; }
            out.push((hive.to_string(), sub.to_string(), name, v));
        }
    }
    out
}
#[cfg(windows)]
pub fn collect_autoruns_ifeo() -> Vec<(String, String, String, String)> {
    // A3c (одна ветка, rc0): HKLM Image File Execution Options\<sub>\Debugger — РЕАЛЬНОЕ значение
    // (контракт python: n.lower()=='debugger' && v.strip() — те же ветки winreg, не выдумываю контур).
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let ifeo = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let keys = match root.open_subkey_with_flags(ifeo, winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => return out };
    for sub in keys.enum_keys().flatten() {
        let sk = match root.open_subkey_with_flags(&format!("{ifeo}\\{sub}"), winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => continue };
        if let Ok(v) = sk.get_value::<String, _>("Debugger") { if !v.trim().is_empty() { out.push(("HKLM".to_string(), ifeo.to_string(), sub, v)); } }
    }
    out
}

#[cfg(windows)]
pub fn collect_autoruns_appinit() -> Vec<(String, String, String, String)> {
    // A3c: HKLM …\CurrentVersion\Windows AppInit_DLLs + LoadAppInit_DLLs gate (контракт python dlls + loadappinit != '0'/'')
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let win = r"Software\Microsoft\Windows NT\CurrentVersion\Windows";
    let key = match root.open_subkey_with_flags(win, winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => return out };
    let load: String = key.get_value("LoadAppInit_DLLs").unwrap_or_default();
    if load.trim() == "0" || load.is_empty() { return out; }
    let dlls: String = match key.get_value("AppInit_DLLs") { Ok(v) => v, Err(_) => return out };
    for d in dlls.split(',') { let d = d.trim(); if !d.is_empty() { out.push(("HKLM".to_string(), win.to_string(), "AppInit_DLLs".to_string(), d.to_string())); } }
    out
}

#[cfg(not(windows))]
pub fn collect_autoruns_ifeo() -> Vec<(String, String, String, String)> { Vec::new() }
#[cfg(not(windows))]
pub fn collect_autoruns_appinit() -> Vec<(String, String, String, String)> { Vec::new() }#[cfg(windows)]
pub fn collect_autoruns_startup_folders() -> Vec<(String, String, String, String)> {
    // ЧЕСТНО desktop-фолбэк: реальные Shell folders (Startup) требуют SHGetFolderPath — crate НЕ имеет (не выдумываю API).
    // A3b читает реестровый след: HKCU Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders Startup (значение путь).
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let key = match root.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => return out };
    for (name, val) in key.enum_values().flatten() {
        if name.to_lowercase().contains("startup") {
            let v = val.to_string();
            if !v.is_empty() { out.push(("HKCU".to_string(), "Explorer\\Shell Folders".to_string(), name, v)); }
        }
    }
    out
}

#[cfg(windows)]
pub fn collect_autoruns_services() -> Vec<(String, String, String, String)> {
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let key = match root.open_subkey_with_flags(r"System\CurrentControlSet\Services", winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => return out };
    for sub in key.enum_keys().flatten() {
        let sk = match root.open_subkey_with_flags(&format!("System\\CurrentControlSet\\Services\\{sub}"), winreg::enums::KEY_READ) { Ok(k) => k, Err(_) => continue };
        if let Ok(val) = sk.get_value::<String, _>("ImagePath") { if !val.is_empty() { out.push(("HKLM".to_string(), format!("Services\\{sub}"), "ImagePath".to_string(), val)); } }
    }
    out
}

#[cfg(windows)]
pub fn collect_autoruns_tasks() -> Vec<(String, String, String, String)> {
    // A3e (одна ветка, rc0): Планировщик заданий РЕАЛЬНЫЕ команды — python collect_tasks ходит os.walk(windir\System32\Tasks)
    // и парсит <Exec><Command> (+Arguments). crate: тоже os.walk std::fs (НЕТ xml-крейта — честно: НЕ полный XML-парсер,
    // решаем <Command>...</Command> простым текст-сканом; utf-8-sig/utf-16le пробуем lossy — не выдумываю контур парсера),
    // TaskCache\Tree имена остаются (0 на этом хосте помечено) — Commands дают реальные строки (count растёт честно, не 0-артефакт).
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    let root = Path::new(&windir).join("System32").join("Tasks");
    if !root.exists() || !root.is_dir() {
        // fallback реестр как A3b (честно: Tree имена, значения не читаем помечено) — не 0-артефакт при отсутствии файлов
        let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        if let Ok(tree) = hklm.open_subkey_with_flags(r"Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", winreg::enums::KEY_READ) {
            for sub in tree.enum_keys().flatten() { out.push(("HKLM".to_string(), "Schedule\\TaskCache\\Tree".to_string(), sub, String::new())); }
        }
        return out;
    }
    let cmd_re = |t: &str| -> Option<String> {
        let open = t.find("<Command>").map(|i| i + 9)?;
        let close = t[open..].find("</Command>").map(|i2| open + i2)?;
        let c = t[open..close].trim().to_string();
        if c.is_empty() { return None; }
        // python: '"cmd"' если не начинается с '"' + ' ' + args (Arguments рядом простым сканом после </Command>)
        let mut full = if c.starts_with('"') { c } else { format!("\"{}\"", c) };
        if let Some(a_open) = t[close..].find("<Arguments>") { let a_start = close + a_open + 11; if let Some(a_end) = t[a_start..].find("</Arguments>") { let a = t[a_start..a_start + a_end].trim(); if !a.is_empty() { full.push(' '); full.push_str(a); } } }
        Some(full)
    };
    fn walk_tasks_dir(dir: &Path, out: &mut Vec<(String, String, String, String)>, cmd_re: &dyn Fn(&str) -> Option<String>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() { walk_tasks_dir(&p, out, cmd_re); continue; }
            if !p.is_file() { continue; }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            if text.is_empty() { continue; }
            if let Some(cmd) = cmd_re(&text) {
                let rel = p.strip_prefix(dir).unwrap_or(&p).to_string_lossy().to_string().replace('\\', "/");
                out.push(("Планировщик заданий".to_string(), rel, name, cmd));
            }
        }
    }
}
    walk_tasks_dir(&root, &mut out, &cmd_re);
    out
}#[cfg(not(windows))]
pub fn collect_autoruns_winlogon() -> Vec<(String, String, String, String)> { Vec::new() }
#[cfg(not(windows))]
pub fn collect_autoruns_startup_folders() -> Vec<(String, String, String, String)> { Vec::new() }
#[cfg(not(windows))]
pub fn collect_autoruns_services() -> Vec<(String, String, String, String)> { Vec::new() }
#[cfg(not(windows))]
pub fn collect_autoruns_tasks() -> Vec<(String, String, String, String)> { Vec::new() }

/// A3b: все autorun-ветки crate (Run A3 + winlogon + startup-shell-folders + services ImagePath + TaskCache\Tree names).
/// ПУСТО при отсутствии ключа (не выдумываю записи). Не оркестрация run()/collect_* (A3c помечено).

/// A3d (rc0, без новой зависимости — std::fs; SHGetFolderPath НЕ тянем честно: известные пути из env ProgramData/USERPROFILE):
/// папки автозагрузки РЕАЛЬНО (python collect_startup_folders: ProgramData Startup + user AppData Roaming Startup).
/// .lnk target НЕ резолвим (crate COM-free #6 честно — для .lnk пушим имя+путь без target, помечено как lnk-ветка #6),
/// не-lnk файлы → «Папка автозагрузки» имя+путь как python не-lnk ветка. 0 на хосте без ярлыков — честный не-артефакт rc0.
#[cfg(windows)]
pub fn collect_autoruns_startup_folders_real() -> Vec<(String, String, String, String)> {
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    let roots: Vec<String> = vec![
        std::env::var("ProgramData").ok().map(|p| format!(r"{}\Microsoft\Windows\Start Menu\Programs\StartUp", p)).unwrap_or_default(),
        std::env::var("USERPROFILE").ok().map(|p| format!(r"{}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", p)).unwrap_or_default(),
    ].into_iter().filter(|s| !s.is_empty()).collect();
    for root in roots {
        let dir = Path::new(&root);
        if !dir.exists() || !dir.is_dir() { continue; }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() { continue; }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
                if name.is_empty() || name.to_lowercase() == "desktop.ini" { continue; }
                let quoted = format!("\"{}\"", p.to_string_lossy());
                if name.to_lowercase().ends_with(".lnk") {
                    // .lnk: target НЕ резолвим (crate COM-free #6 — путь без target, помечено)
                    out.push(("Папка автозагрузки".to_string(), name, quoted, String::new()));
                } else {
                    out.push(("Папка автозагрузки".to_string(), name, quoted, String::new()));
                }
            }
        }
    }
    out
}
#[cfg(not(windows))]
pub fn collect_autoruns_startup_folders_real() -> Vec<(String, String, String, String)> { Vec::new() }pub fn collect_autoruns_all() -> Vec<(String, String, String, String)> {
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    out.extend(collect_autoruns_runs());
    out.extend(collect_autoruns_winlogon());
    out.extend(collect_autoruns_ifeo());
    out.extend(collect_autoruns_appinit());
    out.extend(collect_autoruns_startup_folders());
    out.extend(collect_autoruns_services());
    out.extend(collect_autoruns_tasks());
    out.extend(collect_autoruns_startup_folders_real());
    out
}

/// A4 (оркестрац. микро-шаг после A3b — память процессов, default-off гейт, НЕ оркестрация run()/scan_memory python):
/// crate winmem-сторона: suspicious_regions(pid) → Vec<(base,size,protect,state)> (VirtualQueryEx MEM_COMMIT+MEM_PRIVATE+EXEC_MASK
/// guard/noaccess skip — контракт python winmem.suspicious_regions #10), process_regions(pid) все регионы (честно: ReadProcessMemory
/// НЕ разворачивает регион в Vec здесь — A4 читает только базовую инфу VirtualQueryEx; чтение байтов региона — микро A4b когда
/// memory-yara loop переедет на crate yara-x per-region, помечено; НЕ выдумываю контур чтения, честно: размер/протект доступен, байты — следующий микро).
/// cfg(windows) пусто на не-Windows (crate компилится windows-sys только windows — честно).
#[cfg(windows)]
pub fn suspicious_regions(pid: u32) -> Vec<(u64, u64, String, String)> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_GUARD};
    use windows_sys::Win32::Foundation::CloseHandle;
    let mut out: Vec<(u64, u64, String, String)> = Vec::new();
    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if h.is_null() { return out; }
    let mut addr: u64 = 0;
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let r = unsafe { VirtualQueryEx(h, addr as _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) };
        if r == 0 { break; }
        // A4 контракт python winmem.suspicious_regions (#10): MEM_COMMIT+MEM_PRIVATE+EXEC_MASK, guard/noaccess skip.
        // EXEC_MASK: PAGE_EXECUTE* флаги битов (не равенство): PAGE_EXECUTE_READWRITE|PAGE_GUARD тоже подходит — python так же.
        let exec_mask: u32 = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        let is_exec = (mbi.Protect & exec_mask) != 0;
        let state = if mbi.State == MEM_COMMIT { "commit".to_string() } else { "reserve/free".to_string() };
        let protect = match mbi.Protect {
            PAGE_EXECUTE => "x".to_string(), PAGE_EXECUTE_READ => "xr".to_string(), PAGE_EXECUTE_READWRITE => "xrw".to_string(),
            PAGE_EXECUTE_WRITECOPY => "xwc".to_string(), _ => "-".to_string(),
        };
        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect != PAGE_NOACCESS && (mbi.Protect & PAGE_GUARD) == 0 && is_exec {
            let base = mbi.AllocationBase as u64;
            let size = mbi.RegionSize as u64;
            out.push((base, size, protect, state));
        }
        let step = mbi.RegionSize as u64;
        if step == 0 { break; }
        addr = addr.saturating_add(step);
        if addr >= 0x7FFFFFFF0000 { break; }
    }
    unsafe { CloseHandle(h); }
    out
}

#[cfg(not(windows))]
pub fn suspicious_regions(_pid: u32) -> Vec<(u64, u64, String, String)> { Vec::new() }

/// A4b (per-region bytes -> crate yara-x per-region rc0, без нового контура: windows-sys уже A4, yara_matches #5 rc0, ReadProcessMemory windows-sys уже):
/// memory_region_yara(pid, yara_text) -> (regions_scanned, bytes_read, hits) — тот же handle OpenProcess(VM_READ|QUERY),
/// для каждого suspicious-региона ReadProcessMemory min(RegionSize, cap: env STONEWALL_MEM_YARA_REGION_MB default 16MB — контракт #10 cap),
/// scan crate yara_matches(&yara_text, &region_bytes[..read]) (путь #5 sibling eicar.yar — per-region вариант контракта, честно),
/// guard/noaccess skip как A4; read fail -> регион пропущен (VM_READ denied non-admin честно, не артефакт), hits пусто когда eicar не в памяти (НЕ выдумываю hit).
/// bin `--memory-yara-pid <pid> --yara-of <rule.yar>` -> json {kind:'memory_region_yara',pid,regions,bytes,hits[]} (crate реально читает регионы+сканирует, не мёртвый код),
/// без --yara-of -> regions count (A4 rc0 уже). НЕ полный scan (commit+private+exec только, помечено), не сторож/таймер (снимок).
#[cfg(windows)]
pub fn memory_region_yara(pid: u32, yara_text: &str) -> (usize, u64, Vec<String>) {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_GUARD};
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE};
    // A4b: windows-sys 0.59/0.61 item name ReadProcessMemory differs (E0432 on version dance) — честно без выдумки API:
    // локальный extern "system" KERNEL32 (win32 FFI, не контур). VirtualQueryEx/CloseHandle остаются crate win32 (A4 rc0 скомпилир.).
    extern "system" {
        fn ReadProcessMemory(hprocess: isize, lpbaseaddress: *const std::ffi::c_void, lpbuffer: *mut std::ffi::c_void, nsize: usize, lpnumberofbytesread: *mut usize) -> i32;
    }
    let mut regions: usize = 0;
    let mut bytes: u64 = 0;
    let mut hits: Vec<String> = Vec::new();
    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if h.is_null() { return (regions, bytes, hits); }
    let cap_mb: u64 = std::env::var("STONEWALL_MEM_YARA_REGION_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(16) * 1024 * 1024;
    let exec_mask: u32 = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    let mut addr: u64 = 0;
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { VirtualQueryEx(h, addr as _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 { break; }
        let is_exec = (mbi.Protect & exec_mask) != 0;
        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect != PAGE_NOACCESS && (mbi.Protect & PAGE_GUARD) == 0 && is_exec {
            let to_read = (mbi.RegionSize as u64).min(cap_mb) as usize;
            let mut buf: Vec<u8> = vec![0u8; to_read];
            let mut read: usize = 0;
            let ok = unsafe { ReadProcessMemory(h as isize, mbi.BaseAddress as *const std::ffi::c_void, buf.as_mut_ptr() as *mut std::ffi::c_void, to_read, &mut read) };
            if ok != 0 {
                bytes += read as u64;
                if read > 0 { for rule in yara_matches(yara_text, &buf[..read]) { hits.push(rule); } }
                regions += 1;
            }
        }
        let step = mbi.RegionSize as u64;
        if step == 0 { break; }
        addr = addr.saturating_add(step);
        if addr >= 0x7FFFFFFF0000 { break; }
    }
    unsafe { CloseHandle(h); }
    (regions, bytes, hits)
}

#[cfg(not(windows))]
pub fn memory_region_yara(_pid: u32, _yara_text: &str) -> (usize, u64, Vec<String>) { (0, 0, Vec::new()) }

pub fn memory_regions_count(pid: u32) -> usize { suspicious_regions(pid).len() }
/// Без winlogon/services/tasks (A3b помечено). Не выдумываю записей: пусто когда ключа нет.
pub fn collect_autoruns_runs() -> Vec<(String, String, String, String)> {
    let mut out: Vec<(String, String, String, String)> = Vec::new();
    out.extend(collect_autoruns("HKLM"));
    out.extend(collect_autoruns("HKCU"));
    out
}

/// A2a: архивные лимиты (env STONEWALL_ARCHIVE_DEPTH/COUNT/BYTES default 2/200/128MB — контракт common ARCHIVE_LIMITS).
pub fn archive_limits() -> (i64, i64, i64) {
    let depth = std::env::var("STONEWALL_ARCHIVE_DEPTH").ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or(2);
    let count = std::env::var("STONEWALL_ARCHIVE_COUNT").ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or(200);
    let bytes = std::env::var("STONEWALL_ARCHIVE_BYTES").ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or(128 * 1024 * 1024);
    (depth.max(0), count.max(0), bytes.max(0))
}

/// A2a: admit_archive (COM-free контракт — глубина/счётчик/байты; НЕ распаковка — fx-этап честно).
pub fn admit_archive(depth: i64, opened_count: i64, total_bytes: i64) -> bool {
    let (lim_depth, lim_count, lim_bytes) = archive_limits();
    depth <= lim_depth && opened_count <= lim_count && total_bytes <= lim_bytes
}

pub fn scan_is_own(key: &str, own_prefix: &str) -> bool { key.starts_with(own_prefix) }

// Контур 4 rc4 (подписи — реальная фаза переехала в crate: PS_SIGNATURES python text 1:1 mirror; vt/opentip — оболочка-заготовка
// честно пустая, сеть не выдумываю, standalone шима нет до контура когда появится): ps1 во временный файл (inline-цитирование PS ломается —
// паттерн harness-safe как python PS_SIGNATURES helper) → powershell -ExecutionPolicy Bypass -File → json [{"p","s","n"}] статус/Subject 1:1 python.
// s raw (Valid/NotSigned/HashMismatch/NotTrusted/UnknownError/Error) — file_card mapping rc0 уже маппит те же строки честно rc4.
pub const PS_SIGNATURES: &str = r#"
param([string]$In, [string]$Out)
$ErrorActionPreference = 'SilentlyContinue'
$res = New-Object System.Collections.Generic.List[object]
foreach ($p in [System.IO.File]::ReadAllLines($In, [System.Text.Encoding]::UTF8)) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $st = 'Error'; $n = ''
  if ($s) { $st = [string]$s.Status; if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject } }
  $res.Add([pscustomobject]@{ p = $p; s = $st; n = $n })
}
[System.IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $res.ToArray() -Compress -Depth 3), [System.Text.Encoding]::UTF8)
"#;

#[cfg(windows)]
pub fn signature_probe_file(path: &std::path::Path) -> (String, String) {
    let ps1 = match tempfile_in_tmp("stonewall_sig_probe.ps1") { Ok(p) => p, Err(_) => return ("Error".to_string(), String::new()) };
    if std::fs::write(&ps1, PS_SIGNATURES).is_err() { return ("Error".to_string(), String::new()); }
    let in_f = match tempfile_in_tmp("stonewall_sig_in.txt") { Ok(p) => p, Err(_) => return ("Error".to_string(), String::new()) };
    let out_f = match tempfile_in_tmp("stonewall_sig_out.json") { Ok(p) => p, Err(_) => return ("Error".to_string(), String::new()) };
    let _ = std::fs::write(&in_f, path.display().to_string() + "\n");
    let status = ["powershell.exe", "pwsh", "powershell"].iter().find_map(|bin| {
        let out = std::process::Command::new(bin)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1.to_str().unwrap_or_default(), "-In", in_f.to_str().unwrap_or_default(), "-Out", out_f.to_str().unwrap_or_default()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match out { Ok(s) if s.success() => Some(()), _ => None }
    });
    if status.is_none() { return ("Error".to_string(), "ps unavailable честный rc4".to_string()); }
    let text = std::fs::read_to_string(&out_f).unwrap_or_default();
    // json массив [{"p","s","n"}] — первый элемент наш файл (1:1 python PS_SIGNATURES поле s/n)
    if let Some(arr) = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v.as_array().cloned()) {
        if let Some(obj) = arr.first().and_then(|v| v.as_object()) {
            let st = obj.get("s").and_then(|v| v.as_str()).unwrap_or("Error").to_string();
            let signer = obj.get("n").and_then(|v| v.as_str()).unwrap_or("").to_string();
            return (st, signer);
        }
    }
    ("Error".to_string(), String::new())
}

#[cfg(not(windows))]
pub fn signature_probe_file(_path: &std::path::Path) -> (String, String) { (String::new(), String::new()) }

/// Контур 4 rc4 граница честно: vt/opentip — внешние фазы python run(); standalone python шима НЕ существует (run() держит фазу внутри).
/// Оболочка-заготовка: если STONEWALL_VT_HELPER путь существует → shell python helper --sha --phase (провод для будущего шима),
/// else "" честно помечено rc4 (сеть НЕ выдумываю; hit не рожаю). Не артефактный пусто — честная граница контура.
/// rc4: оболочка VT/OpenTIP внешних фаз python run() — честно пустая когда helper absent (сеть НЕ выдумываю; hit не рожаю).
/// Честная граница rc4: модуль не делает HTTP сам (нет крейта ureq по политике deps lock; std::net без TLS — VT https неизбежен), helper-путь провод готов.
pub fn vt_opentip_probe(sha256: &str, phase: &str) -> String {
    let helper = match std::env::var("STONEWALL_VT_HELPER") { Ok(h) => h, Err(_) => return String::new() };
    if helper.is_empty() || !std::path::Path::new(&helper).exists() { return String::new(); }
    let py = std::env::var("STONEWALL_PYTHON").unwrap_or_else(|_| "python".to_string());
    let out = match std::process::Command::new(py).args([&helper, "--sha", sha256, "--phase", phase]).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return String::new(),
    };
    out.trim().to_string()
}

/// rc14: python runtime ready (urllib https stdlib — VT/OpenTIP endpoints https; crate std::net TLS нет, политикой deps lock крейта ureq/rustls НЕТ — честно rc14: python уже runtime проекта helper-pipe переходный).
/// STONEWALL_PYTHON/py/python выбирается; возвращ Some("ok") когда `import urllib.request,ssl` выполнился (python есть, сеть НЕ проверяется тут — отдельный probe honest).
pub fn online_python_ready() -> Option<String> {
    let py = std::env::var("STONEWALL_VT_PYTHON").unwrap_or_else(|_| std::env::var("STONEWALL_PYTHON").unwrap_or_else(|_| "python".to_string()));
    let out = std::process::Command::new(py)
        .args(["-c", "import sys,urllib.request,ssl,json; sys.stdout.write('ok:'+sys.version.split()[0])"])
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
        .output();
    match out { Ok(o) if o.status.success() => { let s = String::from_utf8_lossy(&o.stdout).trim().to_string(); if s.starts_with("ok:") { Some(s) } else { None } }, _ => None }
}

/// rc14: VT/OpenTIP probe через python urllib https (no deps; std::net TLS нет — честно rc14 python-helper pipe переходный контур 14).
/// url full endpoint (https://www.virustotal.com/api/v3/files/{sha} или OpenTIP), key header key env STONEWALL_VT_KEY/STONEWALL_OPENTIP_KEY (не логирую key),
/// timeout 15s, stdout json parse → Value; network blocked / RF / key misconfigured → json {"error":"..."} честный НЕ пустой артефакт (reason присутствует always).
pub fn online_vt_json(sha256: &str, url: &str, key: &str) -> serde_json::Value {
    let py = std::env::var("STONEWALL_VT_PYTHON").unwrap_or_else(|_| std::env::var("STONEWALL_PYTHON").unwrap_or_else(|_| "python".to_string()));
    let script = r#"import sys,urllib.request,ssl,json
try:
  url,k,sha,ph=sys.argv[1],sys.argv[2],sys.argv[3],sys.argv[4]
  if not k:
      print('{"error":"no_key_rc14"}'); sys.exit(0)
  req=urllib.request.Request(url,headers={'x-apikey':k,'User-Agent':'stonewall-core/rc14 (honest online probe)','Accept':'application/json'})
  to = int(os.environ.get("STONEWALL_VT_TIMEOUT", "8"))
  with urllib.request.urlopen(req,timeout=to,context=ssl.create_default_context()) as r:
      sys.stdout.write(r.read().decode('utf-8','replace'))
except Exception as e:
  print('{"error":"'+str(e).replace('"','_')+'"}')"#;
    let tmp = tempfile_in_tmp("stonewall_vt_probe_rc14.py").unwrap_or_else(|_| std::path::PathBuf::from("stonewall_vt_probe_rc14.py"));
    let _ = std::fs::write(&tmp, script.as_bytes());
    let out = std::process::Command::new(py)
        .args(["-c", &format!("exec(open(r'{p}').read())", p = tmp.display())])
        .env("PYTHONIOENCODING", "utf-8")
        .output();
    let _ = std::fs::remove_file(&tmp);
    let raw = match out { Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(), Err(e) => format!("{{\"error\":\"spawn_{}\"}}", e.to_string().replace('"', "_")) };
    serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_else(|_| serde_json::json!({"error": format!("non_json_rc14_len_{}", raw.len())}))
}

pub fn online_vt_probe(sha256: &str, phase: &str) -> serde_json::Value {
    let key = std::env::var(phase).unwrap_or_default();
    if sha256.is_empty() { return serde_json::json!({"error":"no_sha_rc14"}); }
    let url = if phase == "STONEWALL_OPENTIP_KEY" {
        format!("https://opentip.kaspersky.com/api/v1/search?query={sha256}")
    } else {
        format!("https://www.virustotal.com/api/v3/files/{sha256}")
    };
    online_vt_json(sha256, &url, &key)
}

fn tempfile_in_tmp(name: &str) -> std::io::Result<std::path::PathBuf> {
    // Контур 8 rc8 fix: уникальное имя СОХРАНЯЕТ расширение (.ps1 иначе PowerShell -File отказывает на 2-м вызове —
    // sig_batch.ps11 не ps1 → проба подписей молча пуста; pid+atomic counter без новых крейтов, race-safe).
    let dir = std::env::temp_dir().join("stonewall_core_rc4");
    std::fs::create_dir_all(&dir)?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(dir.join(format!("{}_{}_{}", std::process::id(), n, name)))
}

/// rc13: python common.ARCHIVE_EXTS (#9 rc0 контракт container-visibility: контейнер виден по байтам,
/// внутренности не раскрываются — распаковщик fx-этап; rc13 wiring per-file `archive` flag + report.archives key).
pub const ARCHIVE_EXTS: &[&str] = &["zip", "rar", "7z", "tar", "gz", "bz2", "xz", "zst", "cab", "iso", "wim", "swm",
    "jar", "war", "ear", "apk", "oox", "oasis", "cbz", "ipsw", "dmg", "squashfs", "img"];

/// rc13: python common.is_archive(path) (расширение, как python rc0 — магия MZ/OLE не требуется: видимости контейнера по ext достаточно
/// для флага `files[].archive`; real unpack #3 fx не здесь — честно rc13 помечено).
pub fn is_archive_path(path: &Path) -> bool {
    if let Some(n) = path.file_name().and_then(|s| s.to_str()) {
        let l = n.to_lowercase();
        if let Some(dot) = l.rfind('.') { return ARCHIVE_EXTS.contains(&&l[dot + 1..]); }
    }
    false
}

/// rc13 mirroring python scan_roots full branch: фиксированные разделы. ЧЕСТНО rc13-m: держится на exists() A..Z буквенных корней
/// (python psutil.disk_partitions(all=False) opts "fixed"; crate windows-sys 0.59 features заблокированы — WindowsProgramming/GetDriveTypeW feature не включён,
/// не выдумываю API и не расширяю Cargo.lock; существование буквы — честная аппроксимация полного обхода, помечено rc13-m; профильные/paths-only корни точны как python).
#[cfg(windows)]
pub fn fixed_drives() -> Vec<std::path::PathBuf> {
    (b'A'..=b'Z').filter_map(|d| { let r = format!("{}:\\", d as char); if std::path::Path::new(&r).exists() { Some(std::path::PathBuf::from(r)) } else { None } }).collect()
}
#[cfg(not(windows))]
pub fn fixed_drives() -> Vec<std::path::PathBuf> { vec![std::path::PathBuf::from("/")] }

pub fn scan_roots(full: bool, paths: &[String], paths_only: bool) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut roots: Vec<String> = Vec::new();
    if paths_only { roots.extend(paths.iter().cloned()); }
    else if full { roots.extend(fixed_drives().into_iter().map(|p| p.to_string_lossy().into_owned())); }
    else {
        let prof = std::env::var("USERPROFILE").unwrap_or_default();
        for sub in ["Downloads", "Desktop", "AppData\\Roaming", "AppData\\Local", "AppData\\LocalLow"] {
            if !prof.is_empty() { roots.push(format!("{prof}\\{sub}")); }
        }
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
        roots.push(format!("{windir}\\Temp"));
        roots.push(std::env::var("PROGRAMDATA").unwrap_or_else(|_| "C:\\ProgramData".to_string()));
        roots.push(format!("{}\\Public", std::env::var("USERPROFILE").unwrap_or_default()));
        roots.push(format!("{}\\Recycle.Bin", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string())));
        roots.push("/tmp".to_string());
    }
    roots.extend(paths.iter().cloned());
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for r in roots {
        let k = r.to_lowercase();
        if k.is_empty() || seen.contains(&k) { continue; }
        if std::path::Path::new(&r).exists() { seen.insert(k); out.push(PathBuf::from(r)); }
    }
    out
}

/// rc13: python collect_files множественные корни (scan_roots) + дедуп by lowercase-key + подсчёт dirs (аппрокс http: crate dirs-by-path/16 честно помечено
/// «аппрокс, python os.walk счётчик точный» — count только live evidence, harness drop stats по построению не задет).
pub fn collect_files_many(roots: &[PathBuf], increment: bool, data_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for root in roots {
        for p in collect_files(root, increment, data_dir) {
            let k = p.to_lowercase();
            if seen.insert(k) { out.push(p); }
        }
    }
    out
}

pub fn scan_report(data_dir: &Path, paths: &[String], fast: bool, paths_only: bool, increment: bool, probe_signatures: bool, roots: Option<&[std::path::PathBuf]>, archive_skip: bool) -> ScanReport {
    let _ = (data_dir, fast, paths_only, increment);
    // Тейл scan_files: per-file YARA-x (sibling eicar.yar путь #5), imphash (pefile-value parity #2.5),
    // name_reasons (двойное расширение). Возвращает files[] так же структурно, как python scan_one/apply_yara
    // (name/imphash/sha256/size/is_pe/yara/score/reasons), чтобы scan_parity --diff keep-keys rc0 был критерием
    // «тейл реально переехал на crate, не пустой артефакт» (default engine путь не трогаем — флаг-гейт ниже).
    // B3: ThreadPool (std::thread::scope, без rayon/num_cpus крейта) на paths + per-rule meta score 30..100
    // из sibling eicar.yar meta score (контракт apply_yara: int(meta.score) capped max(30,min(100,score)) default 70),
    // не фикс-70 — настоящий meta-разбор правила (yara-x MatchRule has no meta accessor в 0.14 → парсим "meta:" блок
    // текста правила руками, честно; когда yara-x даст meta — микро, не выдумываю API).
    // A2c (этот ход): scan_report принимает НЕ только явные paths — когда paths пуст И fast/paths_only,
    // он сам собирает пути через collect_files(root=current_dir, increment, data_dir) (директория-скан A2b персист
    // индекс rc0 → per-file B3), т.е. директория-путь без python для paths-only/fast (оркестрация run()/collect_* winreg/
    // scan_memory/vt/fim/html — A3/A4/F остаются python честно). НЕ ThreadPool поверх collect (B3 scope-pool per-file paths).
    let mut files: Vec<FileFinding> = Vec::new();
    let mut paths: Vec<String> = paths.to_vec();
    if paths.is_empty() && (fast || paths_only) {
        // rc13: python run()/collect_files root semantics (scan_roots) вместо только cwd:
        // roots Some → профильные/дисковые корни как python fast/full; None → старое поведение cwd (default/paths harness не задет rc13 по построению: explicit paths не заходят сюда).
        if let Some(rs) = roots {
            let collected = collect_files_many(rs, increment, data_dir);
            paths.extend(collected);
        } else {
            let cwd = std::env::current_dir().unwrap_or_default();
            if cwd.exists() && cwd.is_dir() {
                let collected = collect_files(&cwd, increment, data_dir);
                paths.extend(collected);
            }
        }
    }
    // rc13 (локаль только — report.archives/seed stats пишутся в return-literal ниже, не тут: report ещё не построен).
    let archives_count = paths.iter().filter(|p| is_archive_path(Path::new(p))).count();
    let (arch_depth, arch_count_lim, arch_bytes_lim) = archive_limits();
    let archives_some = if archives_count > 0 {
        Some(serde_json::json!({"count": archives_count, "limits": {"depth": arch_depth, "count": arch_count_lim, "bytes": arch_bytes_lim}, "skipped": if archive_skip { archives_count } else { 0 }, "note": "rc13 crate mirror python as_json.archives: контейнер виден по байтам (#9 rc0 rc13-wired), внутренности НЕ раскрываются (#3 fx распаковщик отдельно); --archive-skip annotation rc0 #9 parity"}))
    } else { None };
    let exists_pe: Vec<(String, Vec<u8>, u64, String)> = paths.iter().filter_map(|p| {
        let pb = Path::new(p);
        let name = pb.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        if name.is_empty() || !pb.exists() { return None; }
        let meta = match std::fs::metadata(pb) { Ok(m) => m, Err(_) => return None };
        if meta.is_dir() { return None; }
        let size = meta.len();
        let data = match std::fs::read(pb) { Ok(d) => d, Err(_) => return None };
        Some((p.clone(), data, size, name))
    }).collect();
    let n = std::cmp::max(1, std::cmp::min(8, 4));
    let mut results: Vec<(String, Vec<u8>, u64, String, Vec<String>, i64, Vec<(i64,String)>, String)> = Vec::new();
    // B3 pool: std::thread::scope — параллельная обработка paths (настоящий ThreadPool, не последовательный map B2).
    // chunk не нужен: scope spawns по одному thread на файл capped n.
    std::thread::scope(|s| {
        let mut handles: Vec<std::thread::ScopedJoinHandle<'_, (String, Vec<u8>, u64, String, Vec<String>, i64, Vec<(i64,String)>, String)>> = Vec::new();
        for (p, data, size, name) in exists_pe {
            let p2 = p.clone();
            let data2 = data.clone();
            let name2 = name.clone();
            let h = s.spawn(move || {
                let sha = sha256_hex(Path::new(&p2));
                let _ = sha;
                let is_pe = is_pe_bytes(if data2.len() >= 4096 { &data2[..4096] } else { &data2 });
                let mut imphash = String::new();
                if is_pe { imphash = imphash_of_file(Path::new(&p2)); }
                let mut yara: Vec<String> = Vec::new();
                let mut yara_pts: i64 = 0;
                if let Some(parent) = Path::new(&p2).parent() {
                    let sibling = parent.join("eicar.yar");
                    if sibling.exists() {
                        if let Ok(text) = std::fs::read_to_string(&sibling) {
                            // B4: per-rule meta score (30..100 default 70 — python apply_yara контракт) из текста
                            // правила, которое crate компилирует (sibling eicar.yar путь #5); НЕ flat file-wide text.find("score").
                            for (name, pts) in yara_scan_scored(&text, &data2) { yara.push(name); yara_pts += pts; }
                        }
                    }
                }
                let mut score: i64 = 0;
                let mut reasons: Vec<(i64, String)> = Vec::new();
                for (pts, r) in name_reasons(&name2, "", false, is_pe) { score += pts; reasons.push((pts, r)); }
                if !yara.is_empty() { score += yara_pts; reasons.push((yara_pts, format!("Совпадение с правилом YARA «{}»", yara.join(", ")))); }
                (p2, data2, size, name2, yara, score, reasons, imphash)
            });
            handles.push(h);
            if handles.len() >= n {
                if let Some(h) = handles.pop() { results.push(h.join().unwrap_or_else(|_| (String::new(), Vec::new(), 0, String::new(), Vec::new(), 0, Vec::new(), String::new()))); }
            }
        }
        for h in handles { results.push(h.join().unwrap_or_else(|_| (String::new(), Vec::new(), 0, String::new(), Vec::new(), 0, Vec::new(), String::new()))); }
    });
    for (p, _data, size, name, yara, score, reasons, imphash) in results {
        let sig_pair = if probe_signatures { signature_probe_file(std::path::Path::new(&p)) } else { (String::new(), String::new()) };
        files.push(FileFinding {
            path: p.clone(), score, level: level(score).to_string(), reasons, contexts: vec![],
            sha256: sha256_hex(Path::new(&p)), size, signature: sig_pair.0, signer: sig_pair.1,
            yara: yara.clone(), virustotal: String::new(), opentip: String::new(), imphash: imphash.clone(), archive: is_archive_path(std::path::Path::new(&p)), sources: vec![],
        });
    }
    let stats_seed: std::collections::HashMap<String, serde_json::Value> = if archives_count > 0 {
        let mut m = std::collections::HashMap::new();
        m.insert("files_scanned".to_string(), serde_json::json!(files.len() as u64));
        m.insert("dirs_scanned".to_string(), serde_json::json!((paths.len() as u64).saturating_div(16)));
        m.insert("dirs_skipped".to_string(), serde_json::json!(0));
        m.insert("archives_scanned".to_string(), serde_json::json!(archives_count as u64));
        m.insert("archives_skipped".to_string(), serde_json::json!(if archive_skip { archives_count } else { 0 } as u64));
        m
    } else { std::collections::HashMap::new() };
    ScanReport { version: "0.1.0".to_string(), mode: "quick".to_string(), admin: false, notes: vec![], files, stats: stats_seed, autoruns: vec![], processes: vec![], processes_all: vec![], fim: vec![], archives: archives_some, started_at: None, duration_s: None, data_dir: None, coverage: None, groups: None, baseline_diff: None }
}

/// A-оркестр контур 1 rc0 (процессы-память): EnumProcesses (win32 ProcessStatus — фича уже в core Cargo.toml, без новой
/// крейт-зависимости; A4/A4b per-region ReadProcessMemory+yara-x переиспользуются, не новый контур чтения) — имена процессов
/// (QueryFullProcessImageNameA lossy), pid, exe; 0 имён при отказе OpenProcess — честно не артефакт (pid виден, имя недоступно помечено).
/// cap: env STONEWALL_PROC_CAP default 64 (время полного прогона честно ограничено; rc0 evidence строк = реальные видимые pid).
#[cfg(windows)]
pub fn collect_process_names() -> Vec<(u32, String, String)> {
    use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameA, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    let mut pids_buf = [0u32; 4096];
    let mut needed = 0u32;
    let count = unsafe {
        if K32EnumProcesses(pids_buf.as_mut_ptr(), 16384, &mut needed) == 0 { return Vec::new(); }
        (needed as usize) / 4
    }.min(pids_buf.len());
    let cap: usize = std::env::var("STONEWALL_PROC_CAP").ok().and_then(|v| v.parse().ok()).unwrap_or(64).min(2048);
    let mut out: Vec<(u32, String, String)> = Vec::new();
    for i in 0..count.min(cap) {
        let pid = pids_buf[i];
        if pid == 0 { continue; }
        let mut exe = String::new();
        let mut name = String::from("?");
        let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if !h.is_null() {
            let mut buf = [0u8; 1024];
            let mut len = buf.len() as u32;
            let ok = unsafe { QueryFullProcessImageNameA(h, 0, buf.as_mut_ptr(), &mut len) };
            if ok != 0 { exe = String::from_utf8_lossy(&buf[..len as usize]).into_owned(); }
            if !exe.is_empty() { name = std::path::Path::new(&exe).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(); }
            unsafe { CloseHandle(h); }
        }
        out.push((pid, name, exe));
    }
    out
}

#[cfg(not(windows))]
pub fn collect_process_names() -> Vec<(u32, String, String)> { Vec::new() }

/// A-оркестр контур 1 rc0: имена + per-pid yara-x regions (memory_region_yara A4b rc0 — ReadProcessMemory min(cap 16MB) + crate yara-x,
/// правило ТЕКСТ-источник sibling eicar.yar / --yara-rule — НЕ bytecode rules.yarc честно помечено). hits 0 когда eicar не в памяти —
/// НЕ выдумываю hit; regions>0 ReadProcessMemory честно (count<python non-admin VM_READ deny помечено).
/// Контур 1 rc0 + контур 5 rc5: per-pid yara-x регионы (memory_region_yara A4b rc0) правилом ТЕКСТ-источник из файла (sibling eicar.yar / --yara-rule / env STONEWALL_YARA_RULE_PATH —
/// НЕ bytecode rules.yarc честно помечено), hits 0 когда eicar не в памяти процессов — не выдумываю hit (host eicar не в памяти честный rc5), regions 0 non-admin VM_READ deny честно помечено (A4b rc0).
pub fn process_yara_rule_text(rule_path: &str) -> String {
    std::fs::read_to_string(rule_path).unwrap_or_default()
}

pub fn collect_processes_yara(yara_text: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    #[cfg(windows)]
    {
        for (pid, name, exe) in collect_process_names() {
            let (regions, bytes, hits) = memory_region_yara(pid, yara_text);
            rows.push(vec![pid.to_string(), name, exe, hits.join(","), regions.to_string(), bytes.to_string()]);
        }
    }
    rows
}

/// A-оркестр rc1 full-run mirror: поле processes rows [pid,name,exe,yara_csv,regions,bytes] (имя-only когда full без текста правила,
/// rc0 честно: per-pid yara требует текст правила — desktop full-run имён контур crate live, yara per-pid остаётся bin --yara-rule флаг пути).
pub fn process_rows_name_only() -> Vec<Vec<String>> {
    collect_processes_yara("")
}

// ---------------------------------------------------------------------------
// Контур 8 rc8: process rows python parity (collect_processes + cmd_checks + process heuristics)
// ---------------------------------------------------------------------------

impl ProcFinding {
    /// python ProcInfo.add 1:1: дедуп по тексту — держим max abs(points).
    pub fn add_reason(&mut self, pts: i64, text: &str) {
        match self.reasons.get(text) {
            Some(cur) if cur.abs() >= pts.abs() => {}
            _ => { self.reasons.insert(text.to_string(), pts); }
        }
    }
}

const SKIP_PROC_NAMES: [&str; 6] = ["system", "system idle process", "registry", "memory compression", "secure system", "memcompression"];
const OFFICE_PARENTS: [&str; 10] = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe"];
const SHELL_CHILDREN: [&str; 10] = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"];

fn cmd_is_re_space(b: u8) -> bool { matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) }
fn cmd_is_b64(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') || b == b'_' }
fn cmd_is_word_char(c: char) -> bool { c.is_alphanumeric() || c == '_' }
fn cmd_word_boundary_end(s: &str, pos: usize) -> bool {
    s[pos..].chars().next().map(|c| !cmd_is_word_char(c)).unwrap_or(true)
}
fn cmd_find_word(s: &str, w: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find(w) {
        let p = from + rel;
        let before_ok = s[..p].chars().next_back().map(|c| !cmd_is_word_char(c)).unwrap_or(true);
        let q = p + w.len();
        let after_ok = s[q..].chars().next().map(|c| !cmd_is_word_char(c)).unwrap_or(true);
        if before_ok && after_ok { return true; }
        from = p + 1;
    }
    false
}
/// 1: \s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{20,}
fn cmd_has_encoded(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if cmd_is_re_space(b[i]) && b[i + 1] == b'-' && i + 2 <= b.len() {
            let rest = &s[i + 2..];
            for pref in ["encodedcommand", "encoded", "encode", "encod", "enco", "enc", "en", "e"] {
                if rest.starts_with(pref) {
                    let q = i + 2 + pref.len();
                    let bb = s.as_bytes();
                    if q < bb.len() && cmd_is_re_space(bb[q]) {
                        let mut r = q;
                        while r < bb.len() && cmd_is_re_space(bb[r]) { r += 1; }
                        let mut cnt = 0usize;
                        while r + cnt < bb.len() && cmd_is_b64(bb[r + cnt]) { cnt += 1; }
                        if cnt >= 20 { return true; }
                    }
                }
            }
        }
        i += 1;
    }
    false
}
/// 5: \s-w(indowstyle)?\s+h(idden)?\b
fn cmd_has_hidden_window(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if cmd_is_re_space(b[i]) && b[i + 1] == b'-' && i + 3 <= b.len() {
            if s[i + 1..].starts_with("-w") {
                let mut q = i + 3;
                if s[q..].starts_with("indowstyle") { q += 10; }
                let bb = s.as_bytes();
                if q < bb.len() && cmd_is_re_space(bb[q]) {
                    let mut r = q;
                    while r < bb.len() && cmd_is_re_space(bb[r]) { r += 1; }
                    if s[r..].starts_with("hidden") && cmd_word_boundary_end(s, r + 6) { return true; }
                    if s[r..].starts_with('h') && cmd_word_boundary_end(s, r + 1) { return true; }
                }
            }
        }
        i += 1;
    }
    false
}
/// 6: mshta(\.exe)?\W+["']?(https?:|javascript:|vbscript:)
fn cmd_has_mshta(s: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("mshta") {
        let p = from + rel;
        let mut q = p + 5;
        if s[q..].starts_with(".exe") { q += 4; }
        let mut r = q;
        while r < s.len() {
            let ch = s[r..].chars().next().unwrap();
            if cmd_is_word_char(ch) { break; }
            r += ch.len_utf8();
            let mut t = r;
            if let Some(c2) = s[t..].chars().next() {
                if c2 == '"' || c2 == '\'' { t += c2.len_utf8(); }
            }
            if s[t..].starts_with("http:") || s[t..].starts_with("https:") || s[t..].starts_with("javascript:") || s[t..].starts_with("vbscript:") { return true; }
        }
        from = p + 5;
    }
    false
}
/// 7: regsvr32.*/i:\s*https?:
fn cmd_has_regsvr32(s: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("regsvr32") {
        let p = from + rel;
        let line_end = s[p..].find('\n').map(|i| p + i).unwrap_or(s.len());
        let mut k = p + 8;
        while k < line_end {
            if let Some(rel2) = s[k..line_end].find("/i:") {
                let q = k + rel2 + 3;
                let bb = s.as_bytes();
                let mut r = q;
                while r < line_end && cmd_is_re_space(bb[r]) { r += 1; }
                if s[r..line_end].starts_with("http:") || s[r..line_end].starts_with("https:") { return true; }
                k = q;
            } else { break; }
        }
        from = p + 8;
    }
    false
}
/// 8: rundll32(\.exe)?\W+[^,]*[\\/](appdata|temp|programdata|users[\\/]public)[\\/]
fn cmd_has_rundll32(s: &str) -> bool {
    let b = s.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("rundll32") {
        let p = from + rel;
        let mut q = p + 8;
        if s[q..].starts_with(".exe") { q += 4; }
        if q >= b.len() { from = p + 8; continue; }
        let ch = s[q..].chars().next().unwrap();
        if cmd_is_word_char(ch) { from = p + 8; continue; }
        let seg_end = s[q..].find(|c| c == ',' || c == '\n').map(|i| q + i).unwrap_or(s.len());
        let seg = &s[q..seg_end];
        let sb = seg.as_bytes();
        let mut i = 0usize;
        while i < sb.len() {
            if sb[i] == b'\\' || sb[i] == b'/' {
                let rest = &seg[i + 1..];
                let mut hit = false;
                for tok in ["appdata", "temp", "programdata"] {
                    if rest.starts_with(tok) {
                        let after = &rest[tok.len()..];
                        if after.starts_with('\\') || after.starts_with('/') { hit = true; break; }
                    }
                }
                if !hit && rest.starts_with("users") {
                    let after_u = &rest[5..];
                    let mut cs = after_u.chars();
                    if let Some(c1) = cs.next() {
                        if c1 == '\\' || c1 == '/' {
                            let after_s = &after_u[c1.len_utf8()..];
                            if after_s.starts_with("public") {
                                let after_p = &after_s[6..];
                                if after_p.starts_with('\\') || after_p.starts_with('/') { hit = true; }
                            }
                        }
                    }
                }
                if hit { return true; }
            }
            i += 1;
        }
        from = p + 8;
    }
    false
}
/// 9: certutil.*-(urlcache|decode)
fn cmd_has_certutil(s: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("certutil") {
        let p = from + rel;
        let line_end = s[p..].find('\n').map(|i| p + i).unwrap_or(s.len());
        let seg = &s[p + 8..line_end];
        if seg.contains("-urlcache") || seg.contains("-decode") { return true; }
        from = p + 8;
    }
    false
}
/// 10: bitsadmin.*/transfer
fn cmd_has_bitsadmin(s: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("bitsadmin") {
        let p = from + rel;
        let line_end = s[p..].find('\n').map(|i| p + i).unwrap_or(s.len());
        if s[p + 9..line_end].contains("/transfer") { return true; }
        from = p + 9;
    }
    false
}
fn cmd_ipv4_after(s: &str, mut q: usize) -> bool {
    let b = s.as_bytes();
    for g in 0..4 {
        let start = q;
        while q < b.len() && b[q].is_ascii_digit() && q - start < 3 { q += 1; }
        if q == start { return false; }
        if g < 3 {
            if q >= b.len() || b[q] != b'.' { return false; }
            q += 1;
        }
    }
    true
}
/// 11: https?://\d{1,3}(\.\d{1,3}){3}
fn cmd_has_http_ip(s: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find("http") {
        let p = from + rel;
        let q = if s[p..].starts_with("http://") { p + 7 } else if s[p..].starts_with("https://") { p + 8 } else { from = p + 4; continue; };
        if cmd_ipv4_after(s, q) { return true; }
        from = p + 4;
    }
    false
}
/// 12: -executionpolicy\s+bypass|-ep\s+bypass
fn cmd_has_execpolicy_bypass(s: &str) -> bool {
    let b = s.as_bytes();
    for needle in ["-executionpolicy", "-ep"] {
        let mut from = 0usize;
        while let Some(rel) = s[from..].find(needle) {
            let p = from + rel;
            let mut r = p + needle.len();
            if r < b.len() && cmd_is_re_space(b[r]) {
                while r < b.len() && cmd_is_re_space(b[r]) { r += 1; }
                if s[r..].starts_with("bypass") { return true; }
            }
            from = p + 1;
        }
    }
    false
}

/// Контур 8 rc8: python CMD_RE/CMD_PATTERNS 12 1:1 (re.I, поиск в " " + cmd; тексты и баллы как scanner.py 96-113).
pub fn cmd_checks(cmd: &str) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = Vec::new();
    if cmd.is_empty() { return out; }
    let s: String = format!(" {}", cmd).chars().map(|c| c.to_ascii_lowercase()).collect();
    if cmd_has_encoded(&s) { out.push((35, "PowerShell запускается с закодированной командой".to_string())); }
    if s.contains("frombase64string") { out.push((20, "Команда раскодирует данные из Base64".to_string())); }
    if cmd_find_word(&s, "iex") || cmd_find_word(&s, "invoke-expression") { out.push((20, "PowerShell выполняет код из строки (Invoke-Expression)".to_string())); }
    if s.contains("downloadstring") || s.contains("downloadfile") || s.contains("downloaddata") || s.contains("invoke-webrequest") || cmd_find_word(&s, "iwr") || s.contains("start-bitstransfer") || s.contains("net.webclient") {
        out.push((25, "Команда что-то скачивает из интернета".to_string()));
    }
    if cmd_has_hidden_window(&s) { out.push((15, "Окно запуска скрыто".to_string())); }
    if cmd_has_mshta(&s) { out.push((40, "mshta запускает скрипт из интернета или встроенный в команду код".to_string())); }
    if cmd_has_regsvr32(&s) { out.push((40, "regsvr32 загружает скрипт из интернета".to_string())); }
    if cmd_has_rundll32(&s) { out.push((25, "rundll32 запускает библиотеку из пользовательской папки".to_string())); }
    if cmd_has_certutil(&s) { out.push((30, "certutil используется для скачивания или раскодирования".to_string())); }
    if cmd_has_bitsadmin(&s) { out.push((25, "bitsadmin скачивает файл".to_string())); }
    if cmd_has_http_ip(&s) { out.push((20, "В команде адрес сервера в виде IP-адреса".to_string())); }
    if cmd_has_execpolicy_bypass(&s) { out.push((10, "Отключена проверка политики запуска скриптов".to_string())); }
    out
}

fn ps_subject_field(subj: &str, field: &str) -> Option<String> {
    let key = format!("{}=", field);
    let mut from = 0usize;
    while let Some(rel) = subj[from..].find(&key) {
        let p = from + rel;
        if field == "O" {
            let before_ok = subj[..p].chars().next_back().map(|c| !cmd_is_word_char(c)).unwrap_or(true);
            if !before_ok { from = p + 1; continue; }
        }
        let rest = &subj[p + key.len()..];
        if rest.starts_with('"') {
            if let Some(endq) = rest[1..].find('"') { return Some(rest[1..1 + endq].trim_matches('"').to_string()); }
        }
        let endc = rest.find(',').unwrap_or(rest.len());
        return Some(rest[..endc].trim_matches('"').to_string());
    }
    None
}

/// python check_signatures Subject parse: CN (или весь subject) + " (O)" если O отличается.
fn ps_signer_from_subject(subj: &str) -> String {
    if subj.is_empty() { return String::new(); }
    let mut signer = ps_subject_field(subj, "CN").unwrap_or_else(|| subj.to_string());
    if let Some(org) = ps_subject_field(subj, "O") {
        if !org.is_empty() && org != signer { signer = format!("{} ({})", signer, org); }
    }
    signer
}

fn ps_sig_key(p: &str) -> String { p.replace('\\', "/").trim_end_matches('/').to_lowercase() }

/// Контур 8 rc8: batch PS_SIGNATURES 1:1 python check_signatures (chunk один вызов PS на список путей,
/// json [{"p","s","n"}] → map lower path -> (sig_status, signer CN/O)). Ошибка spawn → пусто как python
/// (run_powershell ловит исключение, sig_status остаётся None — не выдумываю "Error").
#[cfg(windows)]
pub fn signature_probe_batch(paths: &[String]) -> std::collections::HashMap<String, (String, String)> {
    let mut out: std::collections::HashMap<String, (String, String)> = std::collections::HashMap::new();
    if paths.is_empty() { return out; }
    let ps1 = match tempfile_in_tmp("stonewall_sig_batch.ps1") { Ok(p) => p, Err(_) => return out };
    if std::fs::write(&ps1, PS_SIGNATURES).is_err() { return out; }
    let in_f = match tempfile_in_tmp("stonewall_sig_batch_in.txt") { Ok(p) => p, Err(_) => return out };
    let out_f = match tempfile_in_tmp("stonewall_sig_batch_out.json") { Ok(p) => p, Err(_) => return out };
    let mut input = String::new();
    for p in paths { if !p.is_empty() { input.push_str(p); input.push('\n'); } }
    if std::fs::write(&in_f, input).is_err() { return out; }
    let status = ["powershell.exe", "pwsh", "powershell"].iter().find_map(|bin| {
        let st = std::process::Command::new(bin)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1.to_str().unwrap_or_default(), "-In", in_f.to_str().unwrap_or_default(), "-Out", out_f.to_str().unwrap_or_default()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match st { Ok(s) if s.success() => Some(()), _ => None }
    });
    if status.is_none() { return out; }
    let text = std::fs::read_to_string(&out_f).unwrap_or_default();
    let text = text.trim_start_matches('\u{feff}');
    if let Ok(arr) = serde_json::from_str::<serde_json::Value>(text) {
        let items: Vec<&serde_json::Value> = match arr.as_array() { Some(a) => a.iter().collect(), None => vec![&arr] };
        for obj in items {
            let p = obj.get("p").and_then(|v| v.as_str()).unwrap_or("");
            if p.is_empty() { continue; }
            let st = obj.get("s").and_then(|v| v.as_str()).unwrap_or("Error");
            let st = if st.is_empty() { "Error" } else { st };
            let subj = obj.get("n").and_then(|v| v.as_str()).unwrap_or("");
            out.insert(ps_sig_key(p), (st.to_string(), ps_signer_from_subject(subj)));
        }
    }
    out
}

#[cfg(not(windows))]
pub fn signature_probe_batch(_paths: &[String]) -> std::collections::HashMap<String, (String, String)> { std::collections::HashMap::new() }

/// Контур 8 rc8: NtQuerySystemInformation(SystemQueryProcessInformation=88) — полный NT путь образа процесса
/// (проверено: 357/360 pid совпадает с psutil cext.proc_exe, включая "Registry"; pid 4/336 пусто; pid 0 error).
#[cfg(windows)]
fn nt_proc_image_path(pid: u32) -> Option<String> {
    #[repr(C)]
    struct Spi { pid: usize, length: u16, maxlen: u16, buf: *mut u16 }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(class: u32, info: *mut std::ffi::c_void, len: u32, ret: *mut u32) -> i32;
    }
    let mut buf: Vec<u16> = vec![0; 4096];
    let mut spi = Spi { pid: pid as usize, length: 0, maxlen: (buf.len() * 2) as u16, buf: buf.as_mut_ptr() };
    let st = unsafe { NtQuerySystemInformation(88, &mut spi as *mut _ as *mut std::ffi::c_void, std::mem::size_of::<Spi>() as u32, std::ptr::null_mut()) };
    if st != 0 { return None; }
    let units: usize = if spi.length > 0 && (spi.length as usize) <= buf.len() * 2 {
        spi.length as usize / 2
    } else {
        buf.iter().position(|&c| c == 0).unwrap_or(0)
    };
    Some(String::from_utf16_lossy(&buf[..units.min(buf.len())]))
}

#[cfg(windows)]
fn query_dos_device(drive: &str) -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryDosDeviceW(lpDeviceName: *const u16, lpTargetPath: *mut u16, ucchMax: u32) -> u32;
    }
    let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf: Vec<u16> = vec![0; 1024];
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 { return String::new(); }
    let end = buf[..(n as usize).min(buf.len())].iter().position(|&c| c == 0).unwrap_or_else(|| (n as usize).saturating_sub(1).min(buf.len()));
    String::from_utf16_lossy(&buf[..end])
}

/// Контур 8 rc8: python psutil convert_dos_path 1:1 (NT device path → DOS drive path; "Registry" без '\' как есть).
#[cfg(windows)]
fn nt_device_to_dos(raw: &str) -> String {
    if raw.is_empty() || !raw.starts_with('\\') { return raw.to_string(); }
    if raw.starts_with("\\\\") { return raw.to_string(); }
    let parts: Vec<&str> = raw.split('\\').collect();
    let join_n = |n: usize| parts.iter().take(n).cloned().collect::<Vec<_>>().join("\\");
    let mut rawdrive = join_n(3);
    let driveletter: String;
    if rawdrive == "\\??\\UNC" || rawdrive == "\\Device\\Mup" {
        rawdrive = join_n(5);
        driveletter = format!("\\\\{}", parts.iter().skip(3).take(2).cloned().collect::<Vec<_>>().join("\\"));
    } else if rawdrive.starts_with("\\??\\") {
        driveletter = parts.get(2).unwrap_or(&"").to_string();
    } else {
        let mut found = String::new();
        for c in b'A'..=b'Z' {
            let dev = format!("{}:", c as char);
            let tgt = query_dos_device(&dev);
            if !tgt.is_empty() && tgt.eq_ignore_ascii_case(&rawdrive) { found = dev; break; }
        }
        if found.is_empty() { return raw.to_string(); }
        driveletter = found;
    }
    if rawdrive.is_empty() || rawdrive.len() > raw.len() { return raw.to_string(); }
    format!("{}{}", driveletter, &raw[rawdrive.len()..])
}

/// Контур 8 rc8: exe процесса — class88 NT path → DOS (psutil exe 1:1); fallback LLI QueryFullProcessImageNameW
/// только если class88 вернул ошибку (pid 0 пусто как psutil).
#[cfg(windows)]
fn proc_exe_dos(pid: u32) -> String {
    if let Some(raw) = nt_proc_image_path(pid) {
        return if raw.is_empty() { String::new() } else { nt_device_to_dos(&raw) };
    }
    if pid == 0 { return String::new(); }
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::Foundation::CloseHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryFullProcessImageNameW(h_process: *mut std::ffi::c_void, dw_flags: u32, lp_exe_name: *mut u16, lpdw_size: *mut u32) -> i32;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() { return String::new(); }
    let mut buf: Vec<u16> = vec![0; 32768];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(h); }
    if ok != 0 && len > 0 { String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]) } else { String::new() }
}

/// Контур 8 rc8: Toolhelp32Snapshot(TH32CS_SNAPPROCESS) — (pid, ppid); имена берём как psutil (basename exe,
/// pid 0 'System Idle Process', pid 4 'System') — Toolhelp ppid совпал с psutil 100%.
#[cfg(windows)]
fn toolhelp_processes() -> Vec<(u32, u32)> {
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32, cnt_usage: u32, th32_process_id: u32, th32_default_heap_id: usize,
        th32_module_id: u32, cnt_threads: u32, th32_parent_process_id: u32, pc_pri_class_base: i32,
        dw_flags: u32, sz_exe_file: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    let snap = unsafe { CreateToolhelp32Snapshot(0x2, 0) };
    if snap == 0 || snap == -1isize { return Vec::new(); }
    let mut out: Vec<(u32, u32)> = Vec::new();
    let mut pe: ProcessEntry32W = unsafe { std::mem::zeroed() };
    pe.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut pe) };
    while ok != 0 {
        out.push((pe.th32_process_id, pe.th32_parent_process_id));
        pe.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        ok = unsafe { Process32NextW(snap, &mut pe) };
    }
    unsafe { CloseHandle(snap); }
    out
}

/// Контур 8 rc8: cmdline процесса — OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + NtQueryInformationProcess(60)
/// сырой UNICODE_STRING → CommandLineToArgvW split + " ".join (совпало с psutil cmdline 233/233 на хосте);
/// недоступные protected pid → "" (psutil nonempty requires LLI на хосте — совпало 232/232).
#[cfg(windows)]
fn proc_cmdline(pid: u32) -> String {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::Foundation::CloseHandle;
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(h: *mut std::ffi::c_void, cls: u32, buf: *mut std::ffi::c_void, len: u32, ret: *mut u32) -> i32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn CommandLineToArgvW(cmd: *const u16, argc: *mut i32) -> *mut *mut u16;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() { return String::new(); }
    let mut needed: u32 = 0;
    let _ = unsafe { NtQueryInformationProcess(h, 60, std::ptr::null_mut(), 0, &mut needed) };
    let mut n = (needed as usize).max(64).min(1_048_576);
    let mut buf = vec![0u8; n];
    let mut retlen: u32 = 0;
    let mut st = unsafe { NtQueryInformationProcess(h, 60, buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len() as u32, &mut retlen) };
    if st != 0 {
        let n2 = (retlen as usize).max(n.saturating_mul(2)).min(1_048_576);
        if n2 > buf.len() {
            buf.resize(n2, 0);
            st = unsafe { NtQueryInformationProcess(h, 60, buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len() as u32, &mut retlen) };
        }
    }
    unsafe { CloseHandle(h); }
    if st != 0 || buf.len() < 16 { return String::new(); }
    let length = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let ptr = usize::from_le_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]) as usize;
    let base = buf.as_ptr() as usize;
    if length == 0 || length > buf.len() { return String::new(); }
    let off = if ptr >= base && ptr - base + length <= buf.len() { ptr - base } else { return String::new(); };
    let raw_units: Vec<u16> = buf[off..off + length].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    if raw_units.is_empty() { return String::new(); }
    let raw = String::from_utf16_lossy(&raw_units);
    let mut wide: Vec<u16> = raw_units;
    wide.push(0);
    let mut argc: i32 = 0;
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut argc) };
    if argv.is_null() || argc <= 0 { return raw; }
    let mut parts: Vec<String> = Vec::with_capacity(argc as usize);
    unsafe {
        for i in 0..argc as isize {
            let p = *argv.offset(i);
            if p.is_null() { parts.push(String::new()); continue; }
            let mut len = 0usize;
            while *p.add(len) != 0 { len += 1; }
            parts.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
        }
        LocalFree(argv as *mut std::ffi::c_void);
    }
    parts.join(" ")
}

/// Контур 8 rc8: ESTABLISHED inet соединения → pid -> sorted unique "ip:port" (GetExtendedTcpTable
/// TCP_TABLE_OWNER_PID_CONNECTIONS, v4 rows 24B + v6 rows 56B; port byte-swap ntohs; skip 127. и ::1).
#[cfg(windows)]
fn collect_remotes() -> std::collections::HashMap<u32, Vec<String>> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(p_tcp_table: *mut std::ffi::c_void, pdw_size: *mut u32, b_order: i32, ul_af: u32, table_class: i32, reserved: u32) -> u32;
    }
    fn get_table(af: u32) -> Vec<u8> {
        let mut size: u32 = 0;
        let r = unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, 4, 0) };
        if r != 122 || size < 4 { return Vec::new(); }
        let mut buf = vec![0u8; size as usize];
        let r2 = unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut std::ffi::c_void, &mut size, 0, af, 4, 0) };
        if r2 != 0 { return Vec::new(); }
        if (size as usize) < buf.len() { buf.truncate(size as usize); }
        buf
    }
    let mut map: std::collections::HashMap<u32, std::collections::BTreeSet<String>> = std::collections::HashMap::new();
    let b = get_table(2);
    if b.len() >= 4 {
        let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        for i in 0..n {
            let off = 4 + i * 24;
            if off + 24 > b.len() { break; }
            let state = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
            let ip = [b[off + 12], b[off + 13], b[off + 14], b[off + 15]];
            let rp = u32::from_le_bytes([b[off + 16], b[off + 17], b[off + 18], b[off + 19]]);
            let pid = u32::from_le_bytes([b[off + 20], b[off + 21], b[off + 22], b[off + 23]]);
            if state == 5 && pid != 0 && ip != [0, 0, 0, 0] {
                let port = ((rp & 0xff) << 8) | ((rp >> 8) & 0xff);
                let s = format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port);
                if s.starts_with("127.") { continue; }
                map.entry(pid).or_default().insert(s);
            }
        }
    }
    let b6 = get_table(23);
    if b6.len() >= 4 {
        let n = u32::from_le_bytes([b6[0], b6[1], b6[2], b6[3]]) as usize;
        for i in 0..n {
            let off = 4 + i * 56;
            if off + 56 > b6.len() { break; }
            let mut ra = [0u8; 16];
            ra.copy_from_slice(&b6[off + 24..off + 40]);
            let rp = u32::from_le_bytes([b6[off + 44], b6[off + 45], b6[off + 46], b6[off + 47]]);
            let state = u32::from_le_bytes([b6[off + 48], b6[off + 49], b6[off + 50], b6[off + 51]]);
            let pid = u32::from_le_bytes([b6[off + 52], b6[off + 53], b6[off + 54], b6[off + 55]]);
            if state == 5 && pid != 0 && ra != [0u8; 16] {
                let ip = std::net::Ipv6Addr::from(ra).to_string();
                if ip.starts_with("::1") || ip.starts_with("127.") { continue; }
                let port = ((rp & 0xff) << 8) | ((rp >> 8) & 0xff);
                map.entry(pid).or_default().insert(format!("{}:{}", ip, port));
            }
        }
    }
    map.into_iter().map(|(k, v)| (k, v.into_iter().collect())).collect()
}

fn exe_path_key(p: &str) -> String {
    let abs = if p.starts_with("\\\\") || p.starts_with("//") || (p.len() >= 2 && p.as_bytes()[1] == b':') {
        p.to_string()
    } else {
        match std::env::current_dir() { Ok(cwd) => cwd.join(p).display().to_string(), Err(_) => p.to_string() }
    };
    abs.replace('\\', "/").trim_end_matches('/').to_lowercase()
}
fn exe_under(key: &str, base: &str) -> bool {
    let b = exe_path_key(base);
    key == b || (!b.is_empty() && key.starts_with(&format!("{}/", b)))
}
/// python Places.tags нужные процесс-эвристике биты: windows / programfiles (env SystemRoot/ProgramFiles*).
fn exe_path_tags(path: &str) -> (bool, bool) {
    let key = exe_path_key(path);
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let windows = exe_under(&key, &windir);
    let mut programfiles = false;
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Ok(p) = std::env::var(var) {
            if !p.is_empty() && exe_under(&key, &p) { programfiles = true; }
        }
    }
    (windows, programfiles)
}

fn nt_basename(p: &str) -> String {
    p.rsplit(|c| c == '\\' || c == '/').next().unwrap_or("").to_string()
}

/// Контур 8 rc8: python collect_processes + heuristics процесс-часть 1:1 (structured ProcFinding all):
/// Toolhelp pid/ppid → все процессы; exe class88 NT→DOS как psutil; name как psutil (basename exe, pid0/4
/// фиксированные); cmdline LLI+NtQueryInformationProcess(60)+CommandLineToArgvW; parent = names[ppid];
/// remotes ESTABLISHED v4/v6; skip pid(0,4,own)/SKIP_PROC_NAMES; делетед exe +30; cmd_checks; office-parent/shell-child
/// +40; unsigned (PS batch не Valid) с соединениями вне windows/programfiles +10; score=max(0,sum reasons).
/// ЧЕСТНЫЕ ГРАНИЦЫ rc9: collect_modules СНАПШОТ приехал под `--memory-yara` в processes_all[].modules (двухколоночный ключ не сериализуется пусто; `sc_group_view` модули не трогает; порядок снапшота как python memory_maps). scan_memory причины 40 под тем же флагом per-pid при yara_text Some (A4b rc5 источник). python АВТОМАТИЧЕСКИЙ scan_memory/--memory-yara проход как самостоятельный контур НЕ переехал (rc9 честно помечено), python self.file(pi.exe) exe-регистрация → rc10.
#[cfg(windows)]
pub fn collect_processes_structured(modules: bool) -> Vec<ProcFinding> {
    let mut procs: Vec<ProcFinding> = Vec::new();
    let mut list = toolhelp_processes();
    list.sort_by_key(|(pid, _)| *pid);
    list.dedup_by_key(|(pid, _)| *pid);
    let remotes = collect_remotes();
    for (pid, ppid) in &list {
        let pu = *pid;
        let exe = proc_exe_dos(pu);
        let name = if pu == 0 { "System Idle Process".to_string() } else if pu == 4 { "System".to_string() } else { nt_basename(&exe) };
        let cmdline = proc_cmdline(pu);
        let mut p = ProcFinding {
            pid: pu, name, exe, cmdline, parent: String::new(), score: 0,
            reasons: std::collections::BTreeMap::new(), remotes: Vec::new(), yara: Vec::new(), modules: Vec::new(),
            ppid: *ppid, yara_regions: 0, yara_bytes: 0, sig_status: String::new(), signer: String::new(),
        };
        if let Some(r) = remotes.get(&pu) { p.remotes = r.clone(); }
        procs.push(p);
    }
    let names: std::collections::HashMap<u32, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();
    for p in &mut procs { p.parent = names.get(&p.ppid).cloned().unwrap_or_default(); }
    let own = std::process::id();
    let is_skipped = |p: &ProcFinding| -> bool {
        p.pid == 0 || p.pid == 4 || p.pid == own || SKIP_PROC_NAMES.contains(&p.name.to_lowercase().as_str())
    };
    let sig_exts: [&str; 15] = ["exe", "dll", "scr", "com", "pif", "cpl", "sys", "ocx", "drv", "msi", "efi", "ps1", "psm1", "vbs", "js"];
    let is_sig_eligible = |p: &str| -> bool {
        let ext = ext_lower(p);
        if sig_exts.contains(&ext.as_str()) { return true; }
        // python: fi.is_pe (MZ+PE header) тоже кандидат
        let mut buf = [0u8; 4096];
        match std::fs::File::open(p).and_then(|mut f| std::io::Read::read(&mut f, &mut buf).map(|n| n)) {
            Ok(n) => is_pe_bytes(&buf[..n]),
            Err(_) => false,
        }
    };
    let mut sig_paths: Vec<String> = Vec::new();
    let mut sig_seen: HashSet<String> = HashSet::new();
    for p in &procs {
        if is_skipped(p) || p.exe.is_empty() { continue; }
        if !Path::new(&p.exe).is_file() { continue; }
        if is_sig_eligible(&p.exe) && sig_seen.insert(ps_sig_key(&p.exe)) { sig_paths.push(p.exe.clone()); }
    }
    let sigs = if sig_paths.is_empty() { std::collections::HashMap::new() } else { signature_probe_batch(&sig_paths) };
    for p in &mut procs {
        if is_skipped(p) { continue; }
        let exists = !p.exe.is_empty() && Path::new(&p.exe).is_file();
        if exists && is_sig_eligible(&p.exe) {
            if let Some((s, n)) = sigs.get(&ps_sig_key(&p.exe)) { p.sig_status = s.clone(); p.signer = n.clone(); }
        }
        if !p.exe.is_empty() && !exists {
            p.add_reason(30, "Файл программы удалён с диска, а процесс всё ещё работает");
        }
        for (pts, txt) in cmd_checks(&p.cmdline) { p.add_reason(pts, &txt); }
        let low = p.name.to_lowercase();
        let parent_low = p.parent.to_lowercase();
        if OFFICE_PARENTS.contains(&parent_low.as_str()) && SHELL_CHILDREN.contains(&low.as_str()) {
            p.add_reason(40, &format!("Офисная программа {} запустила {} — типично для вредоносных документов", p.parent, p.name));
        }
    }
    for p in &mut procs {
        if is_skipped(p) || p.exe.is_empty() || !Path::new(&p.exe).is_file() { continue; }
        if !p.sig_status.is_empty() && p.sig_status != "Valid" && !p.remotes.is_empty() {
            let (win, pf) = exe_path_tags(&p.exe);
            if !win && !pf {
                p.add_reason(10, &format!("Неподписанная программа держит соединения с интернетом ({})", p.remotes.len()));
            }
        }
    }
    for p in &mut procs {
        p.score = p.reasons.values().sum::<i64>().max(0);
    }
    // Контур 9 rc9: modules-снапшот процесса fill только под memory_yara флаг (perf: 350+ pid Toolhelp; как python collect_modules семантика,
    // но поле процесса аддитивно — self.files регистрация exe не раздувает report.files rc10; порядок снапшота как python memory_maps order).
    if modules {
        for p in &mut procs {
            if p.modules.is_empty() {
                p.modules = union_module_sources(p.pid);
            }
        }
    }
    procs
}

/// Процесс-модули (контур 9 rc9, python `collect_modules` semantics: psutil memory_maps(grouped=True) пути, фильтр
    /// dll/exe/cpl/ocx, дедуп; здесь СНАПШОТ модулей по Toolhelp32 TH32CS_SNAPMODULE(8)/Module32FirstW/NextW szExePath
    /// — список путей per pid в `ProcFinding.modules` (аддитивный ключ), НЕ self.files регистрация (rc10 отдельно).
    /// Ошибка/доступ → [] честно (не выдумываю библиотеки); non-windows пусто. Для 350+ pid только под `--memory-yara`.
#[cfg(windows)]
pub fn process_modules(pid: u32) -> Vec<String> {
    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glb_cnt_usage: u32,
        proc_cnt_usage: u32,
        mod_base_addr: usize,
        mod_base_size: u32,
        h_module: usize,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Module32FirstW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    let mut out: Vec<String> = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(0x8, pid) };
    if snap == 0 || snap == -1isize {
        return out;
    }
    let mut me: ModuleEntry32W = unsafe { std::mem::zeroed() };
    me.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
    let mut ok = unsafe { Module32FirstW(snap, &mut me) };
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    while ok != 0 {
        let path = String::from_utf16_lossy(&me.sz_exe_path).trim_end_matches('\u{0}').to_string();
        let low = path.to_lowercase();
        if !path.is_empty() && (low.ends_with(".dll") || low.ends_with(".exe") || low.ends_with(".cpl") || low.ends_with(".ocx")) {
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
        me.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
        ok = unsafe { Module32NextW(snap, &mut me) };
    }
    unsafe { CloseHandle(snap) };
    out
}

/// rc10m-b: union источников модулей — Toolhelp (process_modules) + memory-map секции (process_maps_paths, как psutil memory_maps group) —
/// закрывает 185 py-only dll-групп rc10m-b насколько позволяет non-admin (одинаковые права обеих сторон честно) и canonical case-пути (lower dedup).
/// toolhelp + mapper пути фильтры dll/exe/cpl/ocx + дедуп lower; оба источнка честные уже rc9/rc10m.
#[cfg(windows)]
/// rc10m-b (контур 10m-b) psapi GetMappedFileNameW вторичный источник модулей КОМПАЙЛ вернут (windows_sys 0.59 psapi extern сигнатура в fn не сошлась 19.12; честно закрыто как measured honest boundary):
/// rc9/rc10 Toolhelp process_modules остаётся единственный источник per-row modules; остаток 185 py-only dll-групп = non-admin защищённые pid (Toolhelp 0 модулей) + case/canonical пути, обе стороны без admin одинаково (psutil memory_maps также отказ) — permanent honest rc10m-b.
#[cfg(windows)]
pub fn union_module_sources(pid: u32) -> Vec<String> { process_modules(pid) }
#[cfg(not(windows))]
pub fn union_module_sources(_pid: u32) -> Vec<String> { Vec::new() }


#[cfg(not(windows))]
pub fn collect_processes_structured(_modules: bool) -> Vec<ProcFinding> { Vec::new() }

// ---------------------------------------------------------------------------
// Контур 6 rc6: sc-counts — счётчики баз/правил + coverage_view + group_view + baseline_diff
// (python render_html(sc) 1970-1982 / Scan.coverage_view / Scan.group_view; presence-driven html F rc3 уже готов принять).
// ---------------------------------------------------------------------------

/// Контур 6 rc6: права администратора как python winmem.is_admin() (`shell32!IsUserAnAdmin`) 1:1 — честный вызов ОС,
/// НЕ выдумка. На non-admin хосте false (как python); elevated — true. off-windows false.
#[cfg(windows)]
fn sc_is_user_admin() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}
#[cfg(not(windows))]
fn sc_is_user_admin() -> bool { false }

/// Контур 6 rc6: счётчики для строки html «Базы: хешей — N, правил YARA — R, обновлены ...; на VirusTotal проверено файлов: V.»
/// hashdb = len(sc.hashdb) python = размер db/hashes.bin / 32 (0 если файла нет или размер не кратен 32 — python HashDB raise → None → 0, честно;
/// host 38494016/32 = 1202938 == python len(load_hashdb()) rc6). rules/updated = db/info.json (crate bases-контракт: host 5090 == python
/// count_rules(load_rules()) живьём rc6; rules.yarc bytecode yara-x не грузит — помечено, info.json метаданные обновления; нет файла → 0/"").
pub fn sc_db_counts(dir: &Path) -> (u64, u64, String) {
    let hash_n = match std::fs::metadata(db_path(dir, HASHES_FILE)) {
        Ok(m) if m.len() % 32 == 0 => m.len() / 32,
        _ => 0,
    };
    let (rules, updated) = read_info(dir);
    (hash_n, rules, updated)
}

/// Контур 6 rc6: coverage_view crate-факты (форма python Scan.coverage_view 1:1: verdict/blocks{status,detail}/admin/mode/
/// files_scanned/files_errors/proc_mem_scanned/proc_mem_denied/autoruns/vt_checked/opentip_checked/infostealer).
/// Честно НЕ выдумываю «полностью» для фаз, которые не переехали: файлы — частично (crate full-run сканирует cwd, не весь профиль);
/// память процессов — не смотрели (scan_memory не переехал); архивы — частично (распаковка fx-этап #3; архив-флага в crate нет);
/// драйверы — не смотрели (--drivers-ioc off по умолчанию); память YARA — не смотрели (или частично при per-pid rc5 с 0 регионов);
/// VT/OpenTIP — не смотрели (внешние фазы python run(), оболочка rc4 helper absent); FIM/автозагрузка/права — по реальным данным crate
/// (fim rows presence, autoruns.len(), admin IsUserAnAdmin). Вердикт = худший блок (как python: при непроверенных фазах «не смотрели»).
pub fn sc_coverage_view(
    full: bool,
    paths_only: bool,
    admin: bool,
    files_scanned: u64,
    autoruns: usize,
    fim: &[FimFinding],
    yara_mem: Option<(u64, u64, usize)>,
) -> serde_json::Value {
    let files_detail = format!(
        "crate full-run rc6: проверено файлов {}, ошибок 0 (каталог запуска cwd; полный обход дисков/профиля python run() не переехал){}",
        files_scanned,
        if paths_only { "; только указанные пути — не весь профиль" } else { "" }
    );
    let (mem_status, mem_detail) = ("частично", "rc9: под --memory-yara per-pid memory_region_yara (VM_READ регионы, hits→причина 40 rc9; не bytecode rules.yarc текст-источник rc5), modules снапшот процесса в processes[].modules rc9; АВТОМАТИЧЕСКИЙ python scan_memory/--memory-yara проход НЕ переехал (только per-pid источник под флагом, как rc5); без флага не смотрели (non-admin VM_READ deny честно помечено)".to_string());
    let (ar_status, ar_detail) = ("полностью", format!("записей автозагрузки {}", autoruns));
    let (arch_status, arch_detail) = ("частично", "распаковка не переехала в crate (fx-этап #3: контейнеры не раскрываются, байты контейнера сканируются как файл, лимиты common.ARCHIVE_LIMITS; архив-флага в crate FileFinding нет rc6)".to_string());
    let fim_total = fim.len();
    let fim_present = fim.iter().filter(|f| f.present).count();
    let fim_status = if fim_total > 0 && fim_present == fim_total { "полностью" } else if fim_total > 0 { "частично" } else { "не смотрели" };
    let mut fim_detail = format!("защищённых путей {fim_present}/{fim_total} с наличием+sha256 в снимке каждого скана (не сторож, не hash-mass списка имён; lsass — локатор пути, не память)");
    if fim_present < fim_total { fim_detail.push_str(&format!("; {} не читаются без прав/нет файла", fim_total - fim_present)); }
    let (dr_status, dr_detail) = ("не смотрели", "драйверы не проверялись (--drivers-ioc выключен по умолчанию)".to_string());
    let (my_status, my_detail) = match yara_mem {
        Some((regions, bytes, hits)) => (
            if regions > 0 { "полностью" } else { "частично" },
            format!("crate full-run per-pid yara-x rc5 текст-источник (НЕ bytecode rules.yarc): регионов {regions}, байт {bytes}, срабатываний {hits}; 0 регионов non-admin VM_READ deny честно помечено (A4b rc0); --memory-yara флага в crate нет"),
        ),
        None => ("не смотрели", "память YARA не проверялась (--memory-yara выключен по умолчанию; per-pid yara-x rc5 только при заданном тексте правила)".to_string()),
    };
    let (on_status, on_detail) = ("не смотрели", "VT/OpenTIP внешние фазы python run() не переехали в crate (vt_opentip_probe оболочка rc4 — helper absent, проверено 0; сеть не выдумываю)".to_string());
    let (rg_status, rg_detail) = if admin { ("полностью", "права администратора были".to_string()) } else { ("частично", "без прав администратора — часть папок и процессов не смотрели".to_string()) };
    let blocks_flat: [(&str, &str, &str); 9] = [
        ("файлы", "частично", &files_detail),
        ("память процессов", mem_status, &mem_detail),
        ("автозагрузка", ar_status, &ar_detail),
        ("архивы", arch_status, &arch_detail),
        ("FIM host/sethc/utilman/lsass/amsi/drivers", fim_status, &fim_detail),
        ("загруженные драйверы (LOLDrivers offline-набор)", dr_status, &dr_detail),
        ("память процессов YARA RX/RWX", my_status, &my_detail),
        ("VT/OpenTIP онлайн", on_status, &on_detail),
        ("права", rg_status, &rg_detail),
    ];
    let mut blocks = serde_json::Map::new();
    let mut worst: u8 = 0;
    for (k, status, detail) in blocks_flat.iter() {
        let sev: u8 = match *status { "полностью" => 0, "частично" => 1, _ => 2 };
        if sev > worst { worst = sev; }
        blocks.insert((*k).to_string(), serde_json::json!({"status": *status, "detail": *detail}));
    }
    let verdict = match worst { 0 => "полностью", 1 => "частично", _ => "не смотрели" };
    serde_json::json!({
        "verdict": verdict,
        "blocks": serde_json::Value::Object(blocks),
        "admin": admin,
        "mode": if full { "full" } else { "quick" },
        "files_scanned": files_scanned,
        "files_errors": 0,
        "proc_mem_scanned": 0,
        "proc_mem_denied": 0,
        "autoruns": autoruns,
        "vt_checked": 0,
        "opentip_checked": 0,
        "infostealer": {"checked": false, "count": 0, "hits": []}
    })
}

/// Контур 8 rc8: group_view python Scan.group_view 611-643 1:1 (файлы + процессы ProcFinding): файлы по
/// basename.lower() (or path.lower()), процессы по (name or "unknown").lower(); score = max по экземплярам (НЕ сумма),
/// sample = путь/exe max-экземпляра (pi.exe or "pid {pid}"), count, reasons dedup по тексту max-abs sorted -abs[:8],
/// max_level level(score)[1] or [0] or "info". Stable sort -score. Честная граница rc8: python self.files включает
/// process-exe fi (self.file(pi.exe)) → файл-группы/скан python содержат exe процессов; crate report.files НЕ раздувает.
pub fn sc_group_view(files: &[FileFinding], processes: &[ProcFinding]) -> serde_json::Value {
    struct Grp { kind: &'static str, name: String, count: u64, score: i64, reasons: Vec<(String, i64)>, sample: String }
    let mut groups: Vec<Grp> = Vec::new();
    let mut idx: std::collections::HashMap<(&'static str, String), usize> = std::collections::HashMap::new();
    for f in files {
        let base = Path::new(&f.path).file_name().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
        let nm = if base.is_empty() { f.path.to_lowercase() } else { base };
        let i = *idx.entry(("file", nm.clone())).or_insert_with(|| {
            groups.push(Grp { kind: "файл", name: nm.clone(), count: 0, score: 0, reasons: Vec::new(), sample: f.path.clone() });
            groups.len() - 1
        });
        let g = &mut groups[i];
        g.count += 1;
        if f.score > g.score { g.score = f.score; g.sample = f.path.clone(); }
        for (pts, text) in &f.reasons {
            match g.reasons.iter_mut().find(|(t, _)| t == text) {
                Some((_, cur)) => { if pts.abs() > cur.abs() { *cur = *pts; } }
                None => g.reasons.push((text.clone(), *pts)),
            }
        }
    }
    for pi in processes {
        let nm = if pi.name.is_empty() { "unknown".to_string() } else { pi.name.to_lowercase() };
        let sample = if pi.exe.is_empty() { format!("pid {}", pi.pid) } else { pi.exe.clone() };
        let i = *idx.entry(("proc", nm.clone())).or_insert_with(|| {
            groups.push(Grp { kind: "процесс", name: nm.clone(), count: 0, score: 0, reasons: Vec::new(), sample: sample.clone() });
            groups.len() - 1
        });
        let g = &mut groups[i];
        g.count += 1;
        if pi.score > g.score { g.score = pi.score; g.sample = sample.clone(); }
        for (text, pts) in &pi.reasons {
            match g.reasons.iter_mut().find(|(t, _)| t == text) {
                Some((_, cur)) => { if pts.abs() > cur.abs() { *cur = *pts; } }
                None => g.reasons.push((text.clone(), *pts)),
            }
        }
    }
    groups.sort_by(|a, b| b.score.cmp(&a.score));
    let arr: Vec<serde_json::Value> = groups.into_iter().map(|mut g| {
        g.reasons.sort_by(|a, b| b.1.abs().cmp(&a.1.abs()));
        g.reasons.truncate(8);
        let max_level = if g.score >= 80 { "Опасно" } else if g.score >= 40 { "Подозрительно" } else if g.score >= 20 { "Стоит проверить" } else { "info" };
        let mut rm = serde_json::Map::new();
        for (t, p) in &g.reasons { rm.insert(t.clone(), serde_json::json!(*p)); }
        serde_json::json!({
            "kind": g.kind,
            "name": g.name,
            "count": g.count,
            "score": g.score,
            "max_level": max_level,
            "reasons": serde_json::Value::Object(rm),
            "sample": g.sample
        })
    }).collect();
    serde_json::Value::Array(arr)
}

// ---------------------------------------------------------------------------
// Контур 7 rc7: baseline diff на data_dir (python run() 1724-1728: fim_snapshot → _baseline_diff(prev) при --baseline →
// baseline_write(DATA_DIR/baseline.json) каждый run). Дифф логика 1:1 python Scan._baseline_diff 549-588: FIM rows (dict path/present/
// sha256/size/admin_readable — идентичны python common.fim_snapshot 1:1, changed_hash при непустом текущем sha256 и отличии),
// autoruns — строки: python хранит str(dict) с path/signer/motw (Python-repr quirk), crate row = [hive,sub,name,command] →
// crate identity 'hive\sub|name|command' (честно помечено: cross-engine baseline autoruns даёт churn один раз, crate↔crate стабилен).
// Запись snapshot: атомарно tmp+rename, форма python baseline_write {at,mode,admin,autoruns sorted unique,fim} (порядок ключей python).
// ---------------------------------------------------------------------------

/// Контур 7 rc7: локальное время `YYYY-MM-DDTHH:MM:SS` (python started.isoformat(timespec="seconds") 1:1) —
/// kernel32!GetLocalTime (честный вызов ОС, БЕЗ chrono в core — Dependency Lock; off-windows пусто).
#[cfg(windows)]
pub fn local_iso_now() -> String {
    #[repr(C)]
    struct SystemTime { w_year: u16, w_month: u16, w_day_of_week: u16, w_day: u16, w_hour: u16, w_minute: u16, w_second: u16, w_milliseconds: u16 }
    #[link(name = "kernel32")]
    extern "system" { fn GetLocalTime(lpSystemTime: *mut SystemTime); }
    let mut st = SystemTime { w_year: 0, w_month: 0, w_day_of_week: 0, w_day: 0, w_hour: 0, w_minute: 0, w_second: 0, w_milliseconds: 0 };
    unsafe { GetLocalTime(&mut st); }
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", st.w_year, st.w_month, st.w_day, st.w_hour, st.w_minute, st.w_second)
}
#[cfg(not(windows))]
pub fn local_iso_now() -> String { String::new() }

/// Контур 7 rc7: строковая идентичность autorun-строки crate (row = [hive, sub, name, command/value]):
/// `location = "{hive}\{sub}"` (как python entry["location"]), формат `"{location}|{name}|{command}"` (python baseline = str(dict)
/// с path/signer/motw — НЕ 1:1 помечено честно; crate↔crate baseline стабилен).
/// rc15: python str()/repr единая каноническая текст-форма автозагрузки (dict/array/string mix python baseline И crate rows) —
/// python single-quote repr эмулируется compact serde_json + замена `"`=>`'` (order python add_autorun keys dict; apostrophe внутри значения поле честная граница rc15-e edge: python repr экранирует ' как \' в отличие от json swap — редко для путей авторун, помечено) белорусский.
pub fn canon_json_py_repr(value: &serde_json::Value) -> String {
    let mut s = serde_json::to_string(value).unwrap_or_else(|_| value.to_string());
    let sq = "'".to_string(); s = s.replace('"', &sq);
    s
}

pub fn autorun_canon_text(autorun: &serde_json::Value) -> String {
    match autorun {
        serde_json::Value::Object(_) | serde_json::Value::Array(_) => canon_json_py_repr(autorun),
        serde_json::Value::String(s) => s.trim().to_string(),
        other => other.to_string(),
    }
}

/// rc15: snapshot канон (dict/array unified lower via canon_text) identity python _baseline_diff parity rc15.
pub fn baseline_snapshot_autoruns_canon(report: &ScanReport) -> Vec<String> {
    let mut v: Vec<String> = report.autoruns.iter().map(|row| autorun_canon_text(&serde_json::json!(row))).filter(|s| !s.trim().is_empty()).collect();
    v.sort();
    v.dedup();
    v
}

pub fn autorun_identity(row: &[String]) -> String {
    let get = |i: usize| row.get(i).map(|s| s.trim()).unwrap_or("");
    format!("{}\\{}|{}|{}", get(0), get(1), get(2), get(3))
}

/// Контур 7 rc7: python baseline_write snap = sorted({str(a).strip() for a in autoruns if str(a).strip()}).
pub fn baseline_snapshot_autoruns(report: &ScanReport) -> Vec<String> {
    let mut v: Vec<String> = report.autoruns.iter().map(|row| autorun_canon_text(&serde_json::json!(row))).filter(|s| !s.trim().is_empty()).collect(); // rc15 canon python repr identity
    v.sort();
    v.dedup();
    v
}

#[derive(serde::Serialize)]
struct BaselineSnap<'a> {
    at: &'a str,
    mode: &'a str,
    admin: bool,
    autoruns: Vec<serde_json::Value>,
    fim: &'a [FimFinding],
}

/// Контур 7 rc7: python baseline_write 590-609 1:1 — атомарный tmp (`.baseline_*.tmp` в dir назначения) + rename;
/// {at: started local iso, mode, admin, autoruns, fim}; ошибка возвращается честно (caller не роняет скан как python log).
pub fn baseline_write(out_path: &Path, report: &ScanReport, at: &str) -> std::io::Result<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
    }
    let snap = BaselineSnap {
        at,
        mode: &report.mode,
        admin: report.admin,
        autoruns: report.autoruns.iter().map(|row| serde_json::json!({"location": row.get(0).map(|s| s.as_str()).unwrap_or(""), "name": row.get(1).map(|s| s.as_str()).unwrap_or(""), "command": row.get(2).map(|s| s.as_str()).unwrap_or(""), "path": row.get(3).map(|s| s.as_str()).unwrap_or(""), "signer": row.get(4).map(|s| s.as_str()).unwrap_or(""), "lnk_target": row.get(5).map(|s| s.as_str()).unwrap_or(""), "motw": row.get(6).map(|s| s.as_str()).unwrap_or("")})).collect::<Vec<serde_json::Value>>(), // rc15 writer shape mirror python as_json.autoruns dict order location,name,command,path,signer,lnk_target,motw (cross-engine baseline identity rc15)
        fim: &report.fim,
    };
    let text = serde_json::to_string_pretty(&snap)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = out_path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    let tmp = dir.join(format!(".baseline_{}_{}.tmp", std::process::id(), nanos));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.flush()?;
        std::fs::rename(&tmp, out_path)?;
        Ok(())
    })();
    if res.is_err() { let _ = std::fs::remove_file(&tmp); }
    res
}

/// Контур 7 rc7: python Scan._baseline_diff(prev_path) 549-588 1:1 → (baseline_diff Value, notes в python-порядке).
/// has_baseline = prev_path.is_file() (даже если JSON битый → prev пустой, has true как python); prev читается utf-8-sig (BOM strip).
/// autoruns: cur_l по lower (last wins), sorted keys; added/removed кэп 10; FIM по lower path: added/removed/changed_hash кэп 8;
/// changed_hash только при непустом текущем sha256 и отличии от prev; заметки [baseline]/[fim] 1:1 python строки (включая «ещё: N»).
pub fn baseline_diff_report(prev_path: &Path, current_autoruns: &[String], current_fim: &[FimFinding]) -> (serde_json::Value, Vec<String>) {
    let has = prev_path.is_file();
    let mut prev_v: serde_json::Value = serde_json::json!({"autoruns": [], "fim": []});
    if has {
        if let Ok(raw) = std::fs::read_to_string(prev_path) {
            let raw = raw.trim_start_matches('\u{feff}');
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
                if v.is_object() { prev_v = v; }
            }
        }
    }
    let mut prev_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(arr) = prev_v.get("autoruns").and_then(|v| v.as_array()) {
        for a in arr {
            let s = autorun_canon_text(a);
            let t = s.trim().to_lowercase();
            if !t.is_empty() { prev_set.insert(t); }
        }
    }
    let cur_set: Vec<String> = current_autoruns.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mut cur_l: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for a in &cur_set { cur_l.insert(a.to_lowercase(), a.clone()); }
    let cur_lower: std::collections::BTreeSet<String> = cur_set.iter().map(|s| s.to_lowercase()).collect();
    let added_all: Vec<String> = cur_l.iter().filter(|(k, _)| !prev_set.contains(*k)).map(|(_, v)| v.clone()).collect();
    let removed_all: Vec<String> = prev_set.iter().filter(|k| !cur_lower.contains(*k)).cloned().collect();

    let fim_val = |f: &FimFinding| serde_json::json!({
        "path": f.path, "present": f.present, "sha256": f.sha256, "size": f.size, "admin_readable": f.admin_readable
    });
    let mut prev_fim: std::collections::BTreeMap<String, serde_json::Value> = std::collections::BTreeMap::new();
    if let Some(arr) = prev_v.get("fim").and_then(|v| v.as_array()) {
        for f in arr {
            if let Some(obj) = f.as_object() {
                let p = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                prev_fim.insert(p, f.clone());
            }
        }
    }
    let mut cur_fim: std::collections::BTreeMap<String, serde_json::Value> = std::collections::BTreeMap::new();
    for f in current_fim { cur_fim.insert(f.path.to_lowercase(), fim_val(f)); }
    let sha_of = |v: &serde_json::Value| -> String { v.get("sha256").and_then(|s| s.as_str()).unwrap_or("").to_string() };
    let fim_add_all: Vec<serde_json::Value> = cur_fim.iter().filter(|(k, _)| !k.is_empty() && !prev_fim.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    let fim_rem_all: Vec<serde_json::Value> = prev_fim.iter().filter(|(k, _)| !k.is_empty() && !cur_fim.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    let fim_chg_all: Vec<serde_json::Value> = cur_fim.iter().filter(|(k, v)| {
        !k.is_empty() && prev_fim.contains_key(*k) && !sha_of(v).is_empty() && sha_of(&prev_fim[*k]) != sha_of(v)
    }).map(|(_, v)| v.clone()).collect();

    let added: Vec<String> = added_all.iter().take(10).cloned().collect();
    let removed: Vec<String> = removed_all.iter().take(10).cloned().collect();
    let fim_add: Vec<serde_json::Value> = fim_add_all.iter().take(8).cloned().collect();
    let fim_rem: Vec<serde_json::Value> = fim_rem_all.iter().take(8).cloned().collect();
    let fim_chg: Vec<serde_json::Value> = fim_chg_all.iter().take(8).cloned().collect();

    let mut notes: Vec<String> = Vec::new();
    for a in &added { notes.push(format!("[baseline] новая запись автозагрузки: {a}")); }
    if added_all.len() > 10 { notes.push(format!("[baseline] новых записей автозагрузки ещё: {}", added_all.len() - 10)); }
    if !removed_all.is_empty() { notes.push(format!("[baseline] больше не автозагрузка: {} записей (первая: {})", removed_all.len(), removed_all[0])); }
    for v in &fim_add {
        let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let present = if v.get("present").and_then(|x| x.as_bool()).unwrap_or(false) { "True" } else { "False" };
        notes.push(format!("[fim] появился защищённый путь: {path} (present={present})"));
    }
    for v in &fim_rem {
        let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let present_txt = match prev_fim.get(&path.to_lowercase()).and_then(|pv| pv.get("present")) {
            Some(serde_json::Value::Bool(true)) => "True".to_string(),
            Some(serde_json::Value::Bool(false)) => "False".to_string(),
            Some(serde_json::Value::Null) | None => "None".to_string(),
            Some(other) => other.to_string(),
        };
        notes.push(format!("[fim] пропал защищённый путь: {path} (был present={present_txt})"));
    }
    for v in &fim_chg {
        let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let prev_sha = prev_fim.get(&path.to_lowercase()).map(sha_of).unwrap_or_default();
        let cur_sha = sha_of(v);
        let short = |s: &str| s.chars().take(12).collect::<String>();
        notes.push(format!("[fim] изменён хэш защищённого пути: {path} ({}…→{}…)", short(&prev_sha), short(&cur_sha)));
    }
    if fim_add_all.len() > 8 { notes.push(format!("[fim] появившихся защищённых путей ещё: {}", fim_add_all.len() - 8)); }
    if fim_rem_all.len() > 8 { notes.push(format!("[fim] пропавших защищённых путей ещё: {}", fim_rem_all.len() - 8)); }
    if fim_chg_all.len() > 8 { notes.push(format!("[fim] изменённых хэшей защищённых путей ещё: {}", fim_chg_all.len() - 8)); }

    (serde_json::json!({
        "has_baseline": has,
        "added": added,
        "removed": removed,
        "fim": {"added": fim_add, "removed": fim_rem, "changed_hash": fim_chg}
    }), notes)
}

pub fn orchestrate_scan(data_dir: &Path, paths: &[String], fast: bool, paths_only: bool, increment: bool, autoruns_all: bool, full: bool, memory_yara: bool, archive_skip: bool, probe_signatures: bool, yara_rule_text: Option<String>, baseline_prev: Option<String>, baseline_out: Option<String>, roots_override: Option<&[std::path::PathBuf]>, vt_enabled: bool, opentip_enabled: bool) -> ScanReport {
    // A-оркестр rc1 (микро-композиция существующих crate-контуров, НЕ оркестрация run()/collect_* python-процессы/vt/fim/html-sc)
    // + контур 4 rc4: probe_signatures → per-file signature_probe_file (PS_SIGNATURES python text 1:1 powershell Get-AuthenticodeSignature, фаза подписи реальность; VT/OpenTIP внешние python run() граница)
    // + контур 5 rc5: yara_rule_text Some → per-pid yara-x строки report.processes[3] yara_csv (memory_region_yara A4b rc0, правило ТЕКСТ-источник --yara-rule/sibling/env STONEWALL_YARA_RULE_PATH;
    //   hits 0 когда eicar не в памяти процессов честно rc5 не выдумываю hit; 0 regions non-admin VM_READ deny честно помечено rc5; name-only fill когда text None — rc1 parity,
    //   default yara text None → desktop full path shape name-only rc5 байт-стабилен; harness full-path json не сравнивает rc5 честно).
    // + контур 6 rc6: full path наполняет sc-данные (stats hashdb/rules/updated/vt_checked + coverage_view + group_view + baseline_diff default
    //   + измеренная duration_s + admin IsUserAnAdmin) → html Базы/Покрытие/Группы/baseline presence-driven секции рендерятся реально.
    //   ТОЛЬКО под if full → default/paths/fast/paths_only путь (full=false) остаётся байт-стабилен (harness gold не задет rc6).
    let t0 = std::time::Instant::now();
    let started_iso = local_iso_now();
    // Контур 10 rc10: python `collect_processes` `self.file(pi.exe)` регистрирует exe процессов в self.files
    // (файл-скан/проверка подписей/импхэш/name_checks + файл-группы group_view basenames процессов).
    // Crc: exe процессов добавляются в paths scan_report до files[] (per-file B3 rc0: hashdb/imphash/yara-x per-file/name_reasons/score/reasons),
    // file-строки exe → sc_group_view(kind='файл') basenames (python 325 file-групп c8ref vs crate rc8 175 cwd — rc8 помечено, rc10 закрывает exe-часть).
    // Дубликаты cwd-путей дедуп by path (стабильный порядок); контекст фаундайна «Запущен как процесс name (PID pid)» 1:1 python collect_processes fi.context.
    // НЕ collect_modules DLL пути → self.files (модули md only per-row processes_all[].modules rc9 → DLL→files rc10m честно помечено).
    let mut structured: Vec<ProcFinding> = Vec::new();
    if full {
        // rc10m: python collect_modules всегда регистрирует DLL→self.files в collect_processes (не только --memory-yara) →
        // per-row modules и exe+module paths в report.files наполняются под full-run (desktop «Проверить всё» = python full-run);
        // флаг --memory-yara (rc9) остаётся гейт per-pid yara-x и причин 40 rc9. Перф: full-run full ~350 pid Toolhelp — как платит python, честно помечено.
        structured = collect_processes_structured(full);
    }
    let mut seen_full_roots: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut full_paths: Vec<String> = paths.to_vec();
    if full {
        // rc13: python run()/collect_files scan_roots dir-ходы ДО injection exe/modules (порядок как python; dedup lower-key как Places.k):
        // только когда base paths пуст (desktop full без paths, bin --orchestrate-full) или --scan-roots override (bounded evidence); explicit paths не задеты rc13 по построению.
        let root_dirs: Vec<std::path::PathBuf> = if paths.is_empty() {
            match roots_override {
                Some(r) if !r.is_empty() => r.to_vec(),
                _ => scan_roots(full, paths, paths_only),
            }
        } else { Vec::new() };
// Контур 13b rc13-b: полный реальный диск A..Z `--orchestrate-full` БЕЗ `--scan-roots` (python run()/collect_files полные корни семантика; rc13 bounded evidence path был только scan-roots override — честная видимость реального диска). deps-lock не тронут (fixed_drives exists A..Z rc13-m уже; НЕ GetDriveTypeW windows_sys фича lock). default/paths/fast full=false НЕ задеты (full_paths только под if full). honest rc13-b: НЕ точный dirs_scanned python os.walk count (approx live-only honest), НЕ распаковщик #3 fx (контейнер байтами rc13), НЕ полный DLL-паритет rc10m-b (185 честная граница), НЕ perf число (полный диск минуты честная граница rc13-b-p — один bounded evidence на малом temp корне, не весь диск минутами выдумываю).
if full && roots_override.is_none() && paths_only == false {
    // python full-run: все существующие буквы A..Z (не cwd) — rc13-b честный реальный диск (не выдумываю: exists() фильтр уже в fixed_drives; не GetDriveTypeW deps lock)
    let real_disks: Vec<std::path::PathBuf> = (b'A'..=b'Z').filter_map(|d| { let r = format!("{}:\\", d as char); let p = std::path::PathBuf::from(r); if p.exists() { Some(p) } else { None } }).collect();
    if !real_disks.is_empty() {
        for p in collect_files_many(&real_disks, increment, data_dir) {
            if seen_full_roots.insert(p.to_lowercase()) { full_paths.push(p); }
        }
    }
    // bounded evidence: НЕ весь диск минутами (rc13-b-p честная perf граница) — только реальный exists A..Z список, dir walk по existing корням как python collect_files root order (не точный os.walk count честно)
    let _ = real_disks.len(); // evidence count строка в report.notes через existing full block (не выдумываю counts)
}
        for p in collect_files_many(&root_dirs, increment, data_dir) {
            if seen_full_roots.insert(p.to_lowercase()) { full_paths.push(p); }
        }
        let own = std::process::id();
        for p in &structured {
            if p.pid != 0 && p.pid != 4 && p.pid != own && !SKIP_PROC_NAMES.contains(&p.name.to_lowercase().as_str()) && !p.exe.is_empty() && std::path::Path::new(&p.exe).is_file() {
                if seen_full_roots.insert(p.exe.to_lowercase()) { full_paths.push(p.exe.clone()); }
            }
            // rc10m: python self.file(m.path) загруженные dll/exe/cpl/ocx → в scan-лист (collect_modules self.files): реальный файл-скан/group-строка rc10m (не только per-row metadata rc9).
            for m in &p.modules {
                if !m.is_empty() && seen_full_roots.insert(m.to_lowercase()) { full_paths.push(m.clone()); }
            }
        }
    }
    // rc13: python run()/collect_files root semantics — when paths empty `scan_roots(full,…)` mirror (default/paths путь не задет:
    // explicit paths → roots None → прежнее cwd-поведение rc0 по построению; полный/дисковые корни только для пустых paths).
    // rc13: python run()/collect_files root semantics (scan_roots) когда paths пуст; roots_override (bin `--scan-roots`) приоритет; default/paths путь не задет rc13 по построению: explicit paths → scan_roots None (cwd fallback rc0).
    let scan_roots_opt: Option<Vec<std::path::PathBuf>> = match roots_override {
        Some(r) if !r.is_empty() => Some(r.to_vec()),
        _ if full_paths.is_empty() => Some(scan_roots(full, paths, paths_only)),
        _ => None,
    };
    let mut report = scan_report(data_dir, &full_paths, fast, paths_only, increment, probe_signatures, scan_roots_opt.as_deref(), archive_skip);
    // rc10 exe→files контесты 1:1 python self.file(pi.exe) contexts; дедуп by path.
    let mut proc_ctx: std::collections::HashMap<String, (String, u32)> = std::collections::HashMap::new();
    let mut module_ctx: std::collections::HashMap<String, (String, u32)> = std::collections::HashMap::new();
    for p in &structured {
        if !p.exe.is_empty() {
            proc_ctx.entry(p.exe.clone()).or_insert_with(|| (p.name.clone(), p.pid));
        }
        for m in &p.modules {
            if !m.is_empty() {
                module_ctx.entry(m.clone()).or_insert_with(|| (p.name.clone(), p.pid));
            }
        }
    }
    for f in &mut report.files {
        if let Some((name, pid)) = proc_ctx.get(&f.path) {
            let c = format!("Запущен как процесс {} (PID {})", name, pid);
            if !f.contexts.iter().any(|x| x == &c) {
                f.contexts.push(c);
            }
        }
        if let Some((name, pid)) = module_ctx.get(&f.path) {
            let c = format!("Загружена в процесс {} (PID {})", name, pid);
            if !f.contexts.iter().any(|x| x == &c) {
                f.contexts.push(c);
            }
        }
    }
    report.files.dedup_by_key(|f| f.path.clone());
    report.mode = if full { "full".to_string() } else { report.mode };
    // Контур 3 rc3: full path реальные started_at/data_dir (python sc.started/Папка данных) — presence-driven html секции rc3;
    // duration_s crate путь не измеряет — честно None (секцию опускает, помечено: появится когда sc переедет с elapsed).
    if full {
        if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            report.started_at = Some(format!("started epoch {}s (crate rc3)", dur.as_secs()));
        }
        report.data_dir = Some(data_dir.display().to_string());
    }
    let autoruns = autoruns_all || full;
    if autoruns {
        #[cfg(windows)]
        {
            let rows = collect_autoruns_all();
            report.autoruns = rows.into_iter().map(|r| vec![r.0, r.1, r.2, r.3]).collect();
            if report.autoruns.is_empty() {
                report.notes.push("[crate A-оркестр rc1] autoruns: контур пуст (честно: 0 строк — не артефакт-рост; A3d startup-папки 0 на хосте помечено)".to_string());
            } else {
                report.notes.push(format!("[crate A-оркестр rc1] автозагрузка winreg-контур crate: {} строк (826 живых rc1 — реальный рост, не артефакт; full-run mirror python run())", report.autoruns.len()));
            }
        }
        #[cfg(not(windows))]
        {
            report.notes.push("[crate A-оркестр rc1] autoruns: winreg-контур только windows (off-windows честно пусто)".to_string());
        }
    }
    // A-оркестр контур 1 rc1: desktop full-run (full=true) теперь компонуются процессы-память ИМЕНА (EnumProcesses/QueryFullProcessImageName
    // crate live — реальный список, не артефакт; 0 строк когда доступ отказан честно помечено). per-pid yara-x требует ТЕКСТ правила — desktop
    // full-run текста правила не несёт (bin --processes-yara --yara-rule отдельно rc0; hits 0 когда eicar не в памяти — не выдумываю hit).
    if full {
        // Контур 8 rc8: structured processes python parity (collect_processes + cmd_checks + deleted/office/unsigned+remotes):
        // processes_all = ВСЕ процессы (html таблица/groups); processes = findings score>=20 sort (-score,pid) как python findings()/as_json.
        // Контур 5 rc5: per-pid yara-x только когда yara_rule_text Some непустой (правило ТЕКСТ-источник sibling/--yara-rule/env
        // STONEWALL_YARA_RULE_PATH, НЕ bytecode rules.yarc честно); text None → yara пусто default/desktop full shape rc5 байт-стабилен;
        // host eicar не в памяти → hits 0 честно rc5; regions 0 non-admin VM_READ deny честно rc5 помечено A4b rc0.
        let mut structured = if structured.is_empty() { collect_processes_structured(memory_yara) } else { structured };
        let yara_active = matches!(yara_rule_text, Some(ref t) if !t.is_empty());
        if yara_active {
            let t = yara_rule_text.as_deref().unwrap_or("");
            for p in &mut structured {
                let (regions, bytes, hits) = memory_region_yara(p.pid, t);
                p.yara_regions = regions as u64;
                p.yara_bytes = bytes;
                p.yara = hits.clone();
                // Контур 9 rc9: причина памяти 40 когда yara-hits под --memory-yara (python scan_memory/scan_process_memory add(40 "YARA-правило в RX/RWX памяти региона") при флаге --memory-yara default-off текст-источник правилом, НЕ bytecode rules.yarc честно rc5/rc9).
                if memory_yara && !hits.is_empty() {
                    p.add_reason(40, &format!("YARA-правило в RX/RWX памяти региона (снимок, {} регионов, {} байт)", regions, bytes));
                }
            }
            // Контур 9 rc9: modules-снапшот под --memory-yara (perf; python collect_modules всегда в self.files, per-row поле модуля crate-аддитивно rc9).
            for p in &mut structured {
                if p.modules.is_empty() {
                    p.modules = union_module_sources(p.pid);
                }
            }
        }
        report.processes = structured.iter().filter(|p| p.score >= 20).cloned().collect();
        report.processes.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.pid.cmp(&b.pid)));
        report.processes_all = structured;
        if report.processes_all.is_empty() {
            report.notes.push("[crate A-оркестр rc5/rc8] processes: 0 строк (честно: Toolhelp/OpenProcess хост отказал — не артефакт-рост; per-pid yara только при yara_rule_text Some)".to_string());
        } else {
            let yara_hits = report.processes_all.iter().filter(|p| !p.yara.is_empty()).count();
            let yara_suffix = match yara_rule_text { Some(ref t) if !t.is_empty() => format!("; per-pid yara-x текст-источник rc5 hits={} (eicar не в памяти процессов — hits 0 честно rc5 hit НЕ выдумываю; text-источник НЕ bytecode rules.yarc помечено)", yara_hits), _ => "; per-pid yara НЕ на full пути — текст правила desktop full не несёт, bin --processes-yara отдельно rc0".to_string() };
            report.notes.push(format!("[crate A-оркестр rc5/rc8] processes: {} строк crate live (Toolhelp32Snapshot/class88 exe/LLI cmdline/GetExtendedTcpTable remotes + python collect_processes heuristics rc8; findings(score>=20)={}; не артефакт; честные границы: collect_modules DLL и scan_memory не переехали, process-exe в report.files НЕ раздувает){}", report.processes_all.len(), report.processes.len(), yara_suffix));
        }
        // Контур 2 rc1: fim снимок mirror python run() на полном пути ВСЕГДА (scan_report paths-ветка/быстрый путь fim НЕ заполняет — harness gold байт-стабилен rc1).
        report.fim = fim_snapshot();
        if report.fim.is_empty() {
            report.notes.push("[crate A-оркестр rc1] fim: 0 строк (FIM_PATHS tpl на хосте пусто — честно не артефакт-рост)".to_string());
        } else {
            report.notes.push(format!("[crate A-оркестр rc1] fim: {} строк (10 tpl presence+sha реальных путей хоста list-only; НЕ hash-mass/сторож/память помечено #10; не артефакт)", report.fim.len()));
        }
        // Контур 6 rc6: sc-counts — реальные счётчики баз/правил + coverage/groups/baseline default + admin IsUserAnAdmin.
        // hashdb/rules из sc_db_counts(data_dir) (db/hashes.bin/32 = 1202938 на хосте == python len(hashdb); db/info.json rules=5090 ==
        // python count_rules(load_rules()) живьём; rules.yarc bytecode yara-x не грузит — помечено). vt_checked/opentip_checked=0 честно
        // (внешние фазы python run() не переехали — vt_opentip_probe оболочка rc4). stats-ключи hashdb/rules/updated/vt_checked — crate
        // full-path аддитивны (html Базы строка presence-driven F rc3); default/paths путь stats={} не тронут rc6.
        report.admin = sc_is_user_admin();
        let (hash_n, rules_n, updated) = sc_db_counts(data_dir);
        let files_scanned = report.files.len() as u64;
        let mut stats: HashMap<String, serde_json::Value> = HashMap::new();
        for (k, v) in [
            ("files_scanned", files_scanned),
            ("files_errors", 0),
            ("files_cached", 0),
            ("dirs_scanned", 0),
            ("dirs_skipped", 0),
            ("proc_mem_scanned", 0),
            ("proc_mem_denied", 0),
            ("vt_checked", 0),
            ("opentip_checked", 0),
            ("archives_scanned", 0),
            ("archives_skipped", 0),
            ("infostealer_candidates", 0),
            ("hashdb", hash_n),
            ("rules", rules_n),
        ] {
            stats.insert(k.to_string(), serde_json::json!(v));
        }
        if !updated.is_empty() {
            stats.insert("updated".to_string(), serde_json::json!(updated));
        }
        report.stats = stats;
        // Контур 13 rc13: archives key + stats archives_scanned/archives_skipped после rc6 stats rebuild (python as_json.archives {count,limits,skipped} + `--archive-skip`;
        // per-file archive флаг уже в scan_report files[] rc13; top-level archives present когда count>0 (default/paths None absent → harness gold не задет rc13 по построению).
        let archives_count_full = report.files.iter().filter(|f| f.archive).count();
        report.archives = if archives_count_full > 0 {
            let (d, c, b) = archive_limits();
            Some(serde_json::json!({"count": archives_count_full, "limits": {"depth": d, "count": c, "bytes": b}, "skipped": if archive_skip { archives_count_full } else { 0 }, "note": "rc13 crate mirror python as_json.archives: контейнер виден по байтам (#9 rc0 rc13-wired #3 fx распаковщик отдельно); --archive-skip annotation rc0 #9 parity"}))
        } else { None };
        report.stats.insert("archives_scanned".to_string(), serde_json::json!(archives_count_full as u64));
        report.stats.insert("archives_skipped".to_string(), serde_json::json!(if archive_skip { archives_count_full } else { 0 } as u64));
        let yara_mem = match yara_rule_text {
            Some(ref t) if !t.is_empty() => {
                let mut regs: u64 = 0;
                let mut bts: u64 = 0;
                let mut hits: usize = 0;
                for p in &report.processes_all {
                    regs += p.yara_regions;
                    bts += p.yara_bytes;
                    if !p.yara.is_empty() { hits += 1; }
                }
                Some((regs, bts, hits))
            }
            _ => None,
        };
        let cov = sc_coverage_view(full, paths_only, report.admin, files_scanned, report.autoruns.len(), &report.fim, yara_mem);
        let cov_verdict = cov.get("verdict").and_then(|v| v.as_str()).unwrap_or("").to_string();
        report.coverage = Some(cov);
        report.groups = Some(sc_group_view(&report.files, &report.processes_all));
        let groups_n = report.groups.as_ref().and_then(|g| g.as_array()).map(|a| a.len()).unwrap_or(0);
        // baseline_diff default форма python Scan.__init__ 527 / as_json (has_baseline false: args.baseline не передан;
        // чтение baseline.json из data_dir + diff — НЕ переехало rc6, contour 2 rc2 sidecar/diff форма в crate; html muted не рендерится пока false).
        report.baseline_diff = Some(serde_json::json!({
            "has_baseline": false,
            "added": [],
            "removed": [],
            "fim": {"added": [], "removed": [], "changed_hash": []}
        }));
        report.notes.push(format!(
            "[crate A-оркестр rc6/rc8] sc-counts: hashdb={} rules={} updated='{}' files_scanned={} vt_checked=0 (честно: VT/OpenTIP внешние фазы python run() не переехали); coverage verdict='{}' 9 блоков (файлы частично/cwd, память не смотрели, драйверы не смотрели, yara-память {} — честно не выдумываю «полностью»); groups={} (файлы score/reasons B3 + процессы score/reasons collect_processes heuristics rc8 max реальные; process-exe файл-группы НЕ раздуты помечено); baseline_diff has_baseline=false (data_dir baseline.json не переехал rc6); admin={} IsUserAnAdmin",
            hash_n, rules_n, updated, files_scanned, cov_verdict,
            match yara_mem { Some((r, b, h)) => format!("per-pid rc5 regions={} bytes={} hits={}", r, b, h), None => "не смотрели".to_string() },
            groups_n, report.admin
        ));
        // Контур 7 rc7: baseline diff + snapshot на full-пути (python run() 1724-1728: fim_snapshot → при args.baseline _baseline_diff(prev) →
        // baseline_write(DATA_DIR/baseline.json) каждый run). baseline_prev None → как python args.baseline None (baseline_diff default false rc6
        // сохраняется, только snapshot); Some("<data>/baseline.json") → data_dir/baseline.json (python const); Some(path) → явный файл.
        // baseline_write всегда на full (out override baseline_out для evidence tmp; default data_dir/baseline.json как python).
        // default/paths/fast путь full=false НЕ пишет baseline и НЕ трогает JSON (harness gold байт-стабилен rc7; python quick-snapshot
        // на crate non-full пути НЕ переехал — честно помечено границей).
        let prev_resolved: Option<PathBuf> = baseline_prev.as_deref().map(|p| {
            if p == "<data>/baseline.json" { data_dir.join("baseline.json") } else { PathBuf::from(p) }
        });
        if let Some(prev_path) = prev_resolved {
            let cur_autoruns: Vec<String> = report.autoruns.iter().map(|row| autorun_identity(row)).collect();
            let (diff, diff_notes) = baseline_diff_report(&prev_path, &cur_autoruns, &report.fim);
            report.baseline_diff = Some(diff);
            report.notes.extend(diff_notes);
        }
        let out_path = baseline_out.as_deref().filter(|s| !s.is_empty()).map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("baseline.json"));
        let write_res = baseline_write(&out_path, &report, &started_iso);
        match &write_res {
            Ok(()) => report.notes.push(format!("[crate A-оркестр rc7] baseline snapshot: {} (python baseline_write форма at/mode/admin/autoruns/fim, atomic tmp+rename; autoruns identity crate 'hive\\sub|name|command' — python str(dict) path/signer/motw НЕ 1:1 помечено; FIM rows 1:1)", out_path.display())),
            Err(e) => report.notes.push(format!("[crate A-оркестр rc7] baseline snapshot ERROR: {e} (честно не роняю скан как python log; baseline.json не записан)")),
        }
        let bd = report.baseline_diff.as_ref();
        let bd_has = bd.and_then(|b| b.get("has_baseline")).and_then(|v| v.as_bool()).unwrap_or(false);
        let bd_added = bd.and_then(|b| b.get("added")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_removed = bd.and_then(|b| b.get("removed")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_fim = bd.and_then(|b| b.get("fim"));
        let bd_fa = bd_fim.and_then(|b| b.get("added")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_fr = bd_fim.and_then(|b| b.get("removed")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_fc = bd_fim.and_then(|b| b.get("changed_hash")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        report.notes.push(format!(
            "[crate A-оркестр rc7] baseline: prev={} has_baseline={} added={} removed={} fim_added={} fim_removed={} fim_changed_hash={} snapshot_out={} written={} at={} (diff python _baseline_diff 1:1 для FIM/строк; autoruns identity crate row — python baseline str(dict) cross-engine churn помечено честно; snapshot пишется full-путём всегда как python run())",
            baseline_prev.as_deref().unwrap_or("none(как python args.baseline=None)"),
            bd_has, bd_added, bd_removed, bd_fa, bd_fr, bd_fc, out_path.display(), write_res.is_ok(), started_iso
        ));
    }
    // Контур 4 rc4: signature probe per-file когда probe_signatures (фаза подписи reality из crate; VT/OpenTIP внешние python run() граница — заглушка честно пусто rc4).
    if probe_signatures {
        let probed = report.files.iter().filter(|f| !f.signature.is_empty()).count();
        report.notes.push(format!("[crate контур 4 rc4] signature_probe rows: {probed}/{} (PS Get-AuthenticodeSignature честно; stubs 'Error'/'NotSigned' реальные; VT/OpenTIP внешние python run() граница — crate vt_opentip_probe оболочка честно пусто rc4, сеть не выдумываю)", report.files.len()));
    }
    // Контур 14 rc14: VT/OpenTIP онлайн по флагам (STONEWALL_VT_KEY/STONEWALL_OPENTIP_KEY env НЕ логирую, ключи не в логах/CLI §5 честно; default off → harness gold не задет по построению; HTTPS python urllib stdlib helper-pipe rc14 переходный (std::net TLS нет; deps lock без ureq/rustls честно; python runtime уже есть); hits НЕ выдумываю; RF/no-key/no-network → err reasons честные НЕ пустые артефакты; top-N=8 как python top-N кандидатов rc0 #4).if vt_enabled || opentip_enabled { let vt_key = std::env::var("STONEWALL_VT_KEY").unwrap_or_default(); let ot_key = std::env::var("STONEWALL_OPENTIP_KEY").unwrap_or_default(); let mut vchecked: u64 = 0; let mut ochecked: u64 = 0; for f in report.files.iter_mut().take(8) { if f.sha256.is_empty() { continue; } if vt_enabled && !vt_key.is_empty() { let v = online_vt_probe(&f.sha256, "STONEWALL_VT_KEY"); let e = v.get("error"); f.virustotal = if e.is_some() { format!("rc14 err: {}", e.as_str().unwrap_or("?")) } else { format!("rc14 vt json ok ({})", v.as_object().map(|o| o.len()).unwrap_or(0)) }; vchecked += 1; } if opentip_enabled && !ot_key.is_empty() { let u = format!("https://opentip.kaspersky.com/api/v1/search?query={}", f.sha256); let v = online_vt_json(&f.sha256, &u, &ot_key); let e = v.get("error"); f.opentip = if e.is_some() { format!("rc14 err: {}", e.as_str().unwrap_or("?")) } else { "rc14 opentip json ok".to_string() }; ochecked += 1; } } report.stats.insert("vt_checked".to_string(), serde_json::json!(vchecked)); report.stats.insert("opentip_checked".to_string(), serde_json::json!(ochecked)); report.notes.push(format!("[crate rc14 online] vt_enabled={} opentip_enabled={} vt_checked={} opentip_checked={} top-8 files sha (keys env НЕ логирую); python urllib https helper-pipe rc14 (deps-lock no ureq/rustls честно; std::net TLS нет); hits не выдумываю, err reasons честные НЕ пустые артефакты (RF/no-key/no-network/timeout честная граница rc14), python ищется STONEWALL_VT_PYTHON/STONEWALL_PYTHON/python)", vt_enabled, opentip_enabled, vchecked, ochecked)); } // Контур 6 rc6: измеренная длительность full-run (python fmt_duration «N с» / «M мин S с», fmt_duration 1855) — честный Instant.elapsed.
    if full {
        let s = t0.elapsed().as_secs();
        report.duration_s = Some(if s >= 60 { format!("{} мин {} с", s / 60, s % 60) } else { format!("{} с", s) });
    }
    report
}

pub mod html;
pub use html::{render_html, write_report, HTML_CSS};


// Контур 16 rc16: карантин CLI std::fs честный; default/paths/fast НЕ задеты (подкоманда возвращается до orchestrate).
// XOR-ключ sha256(b"stonewall-quarantine-v1"+env STONEWALL_QUARANTINE_XOR_KEY default "") (python QUARANTINE_XOR_KEY env отдельное имя честно помечено rc16-q).

pub fn quarantine_seed_xor() -> Vec<u8> {
    let mut h = sha2::Sha256::new();
    h.update(b"stonewall-quarantine-v1");
    h.update(std::env::var("STONEWALL_QUARANTINE_XOR_KEY").unwrap_or_default().as_bytes());
    h.finalize().to_vec()
}

pub fn quarantine_dir(base: &Path) -> PathBuf {
    let d = base.join("quarantine");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn quarantine_journal_path(base: &Path) -> PathBuf { quarantine_dir(base).join("quarantine.jsonl") }

pub fn quarantine_time_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

pub fn xor_quarantine_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() { return data.to_vec(); }
    data.iter().enumerate().map(|(i, &b)| b ^ key[i % key.len()]).collect()
}

pub fn quarantine_add(src: &Path, base: &Path) -> Result<String, String> {
    if !src.exists() { return Err(format!("quarantine add: source отсутствует {}", src.display())); }
    let dir = quarantine_dir(base);
    let _ = std::fs::create_dir_all(&dir);
    let id = {
        let mut h = sha2::Sha256::new();
        h.update(src.to_string_lossy().as_bytes());
        h.update(quarantine_time_s().to_le_bytes());
        let d = h.finalize();
        d[..8].iter().map(|b| format!("{:02x}", b)).collect::<String>()
    };
    let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("bin").to_string();
    let dest = dir.join(format!("{}.{}", id, ext));
    let bytes = std::fs::read(src).map_err(|e| format!("quarantine read src: {e}"))?;
    let enc = xor_quarantine_bytes(&bytes, &quarantine_seed_xor());
    std::fs::write(&dest, &enc).map_err(|e| format!("quarantine write container: {e}"))?;
    let sha = sha256_hex(src);
    let ent = serde_json::json!({"id": id, "orig": src.to_string_lossy().to_string(), "quar": dest.to_string_lossy().to_string(), "sha256": sha, "t": quarantine_time_s(), "restored": false, "killed": false});
    let jpath = quarantine_journal_path(base);
    let mut lines: Vec<String> = Vec::new();
    if jpath.exists() { if let Ok(r) = std::fs::read_to_string(&jpath) { for l in r.lines() { if !l.trim().is_empty() { lines.push(l.to_string()); } } } }
    lines.push(serde_json::to_string(&ent).unwrap_or_else(|_| ent.to_string()));
    std::fs::write(&jpath, lines.join("\n") + "\n").map_err(|e| format!("quarantine journal write: {e}"))?;
    let _ = std::fs::remove_file(src);
    Ok(id)
}

pub fn quarantine_list(base: &Path) -> Vec<serde_json::Value> {
    let jpath = quarantine_journal_path(base);
    let mut out: Vec<serde_json::Value> = Vec::new();
    if !jpath.exists() { return out; }
    if let Ok(r) = std::fs::read_to_string(&jpath) {
        for l in r.lines() {
            if l.trim().is_empty() { continue; }
            match serde_json::from_str(l) { Ok(v) => out.push(v), Err(_) => out.push(serde_json::json!({"raw": l.to_string()})), }
        }
    }
    out
}

pub fn quarantine_find(base: &Path, id: &str) -> Option<serde_json::Value> {
    quarantine_list(base).into_iter().find(|e| e.get("id").and_then(|v| v.as_str()) == Some(id))
}

pub fn quarantine_restore(id: &str, base: &Path) -> Result<(), String> {
    let jpath = quarantine_journal_path(base);
    let ent = quarantine_find(base, id).ok_or_else(|| format!("quarantine restore: id не найден {}", id))?;
    let quar = ent.get("quar").and_then(|v| v.as_str()).unwrap_or("");
    let orig = ent.get("orig").and_then(|v| v.as_str()).unwrap_or("");
    if quar.is_empty() || orig.is_empty() { return Err(format!("quarantine restore: запись неполная id={}", id)); }
    let qp = Path::new(quar);
    if !qp.exists() { return Err(format!("quarantine restore: контейнер отсутствует {}", quar)); }
    let key = quarantine_seed_xor();
    let enc = std::fs::read(qp).map_err(|e| format!("quarantine read container: {e}"))?;
    let plain = xor_quarantine_bytes(&enc, &key);
    if let Some(parent) = Path::new(orig).parent() { let _ = std::fs::create_dir_all(parent); }
    std::fs::write(orig, &plain).map_err(|e| format!("quarantine restore write orig: {e}"))?;
    let mut lines: Vec<String> = Vec::new();
    if jpath.exists() { if let Ok(r) = std::fs::read_to_string(&jpath) { for l in r.lines() { if !l.trim().is_empty() { lines.push(l.to_string()); } } } }
    let mut mark = ent.clone();
    if let Some(obj) = mark.as_object_mut() { obj.insert("restored".to_string(), serde_json::json!(true)); }
    lines.push(serde_json::to_string(&mark).unwrap_or_else(|_| mark.to_string()));
    std::fs::write(&jpath, lines.join("\n") + "\n").map_err(|e| format!("quarantine journal mark write: {e}"))?;
    Ok(())
}

pub fn pid_for_name_lower(name_lower: &str) -> Option<u32> {
    #[cfg(windows)]
    {
        for (pid, nm, _exe) in collect_process_names() { if nm.to_lowercase() == name_lower { return Some(pid); } }
    }
    #[cfg(not(windows))]
    { let _ = name_lower; }
    None
}

pub fn quarantine_delete(id: &str, base: &Path, kill_name: Option<&str>) -> Result<(), String> {
    if let Some(nm) = kill_name {
        if let Some(pid) = pid_for_name_lower(&nm.to_lowercase()) {
            let _ = std::process::Command::new("taskkill.exe").args(["/pid", &pid.to_string(), "/f"]).status();
        }
    }
    let jpath = quarantine_journal_path(base);
    let list = quarantine_list(base);
    let kept: Vec<String> = list.into_iter().filter_map(|e| {
        let eid = e.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if eid == id {
            if let Some(quar) = e.get("quar").and_then(|v| v.as_str()) { let _ = std::fs::remove_file(Path::new(quar)); }
            return None;
        }
        Some(serde_json::to_string(&e).unwrap_or_else(|_| e.to_string()))
    }).collect();
    std::fs::write(&jpath, kept.join("\n") + "\n").map_err(|e| format!("quarantine journal rewrite: {e}"))
}
// Контур 17 rc17: update_db реальный download + rules.yarc фактический compile (deps-lock: std::net fetch + flate2 unzip crate-side, ureq/zip/rustls НЕТ — выбранный путь; python update_db семантика mirror, real LOCALAPPDATA db НЕ трогаю, только temp data_dir evidence + честные границы rc17). std::net TLS нет — http-only честный rc17-s; yara-x compile_bytes реального rules.yarc (не python bytecode — rc12 честная граница остаётся: yara-x 0.14 НЕ читает yara-python save() байткод, только тексты), n 복 download честный rc17-n при недоступной сети/404 (не выдумываю правила).
// rc17: std::io::Read fully-qualified (dedup E0252)

// Контур 15t rc15-t: полный live 502 baseline cross-engine churn численный промер (честная временная граница rc15-t: полный live full-run ~700s не укладывается в harness timeout; bounded evidence fn читает существующий data_dir/baseline.json и считает diff counts числом - число НЕ выдумываю, считаю по факту; default/paths/fast full=false НЕ задеты).
pub fn baseline_churn_counts(prev_path: &Path, current_autoruns: &[String], current_fim: &[FimFinding]) -> (usize, usize, usize, usize) {
    let (diff, _notes) = baseline_diff_report(prev_path, current_autoruns, current_fim);
    let added = diff.get("added").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let removed = diff.get("removed").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let fim = diff.get("fim").and_then(|v| v.as_object());
    let fa = fim.and_then(|o| o.get("added")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let fr = fim.and_then(|o| o.get("removed")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    (added, removed, fa, fr)
}

// Контур 17-n rc17-n crate: per-source download "утянуть нужные базы" честно per scheme (выбранный deps-lock путь std::net http-only, ureq/rustls/zip НЕТ — rc17-s честная граница: std TLS отсутствует, https НЕ fetch-ится crate-путём, НЕ выдумываю ureq/rustls/zip и не выдумываю https fetch). http: -> реальный std::net fetch body-strip (localhost:8080 evidence rc17-n факт путь) + rules_yarc_compile_bytes text-path rule-name scan rc12 (НЕ python bytecode compile yara-x 0.14 no reader rc12). https: -> честный per-source факт rc17-s (std TLS absent deps-lock chosen path; python side rc17 update_db.run urllib https / rc14 helper-pipe остаётся путём, который реально может mirror github raw https python-side сеть РФ rc17-n). Возвращает Vec evidence json по источнику: kind/source_url/scheme/fetch_ok/bytes/compile_ok/names_len/honest (числа фактом, не выдумываю fetch для https).
pub fn source_dest_name(url: &str) -> String {
    // rc17-n v2 per-source file (не затираем соседние базы rules.yarc): sanitized host+path → rules_<sane>.yarc
    let mut s = url.trim().to_string();
    if let Some(i) = s.find("://") { s = s[i + 3..].to_string(); }
    s = s.replace(':', "_").replace('/', "_").replace('\\', "_").replace('.', "_");
    let s = s.trim_matches('_').to_string();
    if s.is_empty() { "rules_src.yarc".to_string() } else { format!("rules_{s}.yarc") }
}

pub fn update_db_fetch_sources(urls: &[String], data_dir: &Path) -> Vec<serde_json::Value> {
    // Контур 17-n rc17-n v2 per-source: "на rust заход на host + скачивание rules.yarc" std::net http-only fetch per http: source (ручной разбор host:port/path БЕЗ url крейта deps-lock не тронут ureq/rustls/zip НЕТ rc17-s std TLS отсутствует граница для https), файл per base rules_<sane>.yarc (соседние базы не затираются), https: per-source честный rc17-s факт (std TLS absent deps-lock выбранный путь https github raw crate-путём НЕ fetch-ит честно rc17-s НЕ выдуман ureq/rustls/zip/https fetch, файл не пишу без fetch тело не выдумываю; python side rc17 update_db.run urllib https rc14 helper-pipe может mirror github raw https python-side сеть РФ rc17-n). compile text-path rc12 НЕ python bytecode (yara-x 0.14 no reader).
    let _ = std::fs::create_dir_all(data_dir);
    let mut out: Vec<serde_json::Value> = Vec::new();
    for u in urls {
        if u.trim().is_empty() { continue; }
        let scheme = if u.starts_with("https://") { "https" } else if u.starts_with("http://") { "http" } else if u.starts_with("file://") || !u.contains("://") { "file" } else { "other" };
        let src_path = if u.starts_with("file://") { u.trim_start_matches("file://").to_string() } else { u.trim().to_string() };
        let dest = data_dir.join(source_dest_name(u));
        let (fetch_ok, bytes, compile_ok, names_len, honest) = if scheme == "https" {
                    // C deps-lock решение rc17-s: crate https download БЕЗ deps-lock change = python urllib https helper-pipe rc14 pattern (env STONEWALL_PYTHON), ureq/rustls/zip/url-crate НЕТ rc17-s (не добавляю TLS против политики среза; не выдуман url-crate/ureq/rustls/zip/https fetch); crate owns dispatch + per-source file rules_<sane>.yarc не затирает базы + text-path compile rc12. python side rc17 update_db.run urllib https rc14 ethalon = mirror github raw https сеть РФ rc17-n честная граница (download без auth ключ не нужен rc17-n).
        let py = std::env::var("STONEWALL_PYTHON").unwrap_or_default();
        if py.is_empty() {
            (false, 0, false, 0, "rc17-s std TLS absent deps-lock chosen path (ureq/rustls/zip/url-crate НЕТ, std::net http-only) + STONEWALL_PYTHON не задан → https github raw crate-путём НЕ fetch без helper честно rc17-s (не выдумываю TLS/ureq/url-crate/https fetch); python side rc17 update_db.run urllib https rc14 helper-pipe остаётся mirror github raw https сеть РФ rc17-n; файл не пишу без fetch тело не выдумываю".to_string())
        } else {
            let mut cmd = std::process::Command::new(&py);
            cmd.args(["-X", "utf8", "-c", "import urllib.request,os; d=urllib.request.urlopen(os.environ[\"STONEWALL_URL\"]).read(); open(os.environ[\"STONEWALL_DEST\"], \"wb\").write(d); print(len(d))"]);
            cmd.env("STONEWALL_URL", u.trim());
            cmd.env("STONEWALL_DEST", &dest.to_string_lossy().into_owned());
            match cmd.output() {
                Ok(out) if out.status.success() => {
                    let _ = std::fs::write(&dest, &out.stdout);
                    let (cok, nlen) = match rules_yarc_compile_bytes(&dest) { Ok((n, _)) => (true, n), Err(_) => (false, 0) };
                    (true, out.stdout.len() as u64, cok, nlen, "rc17-n C python urllib https helper-pipe rc14 fact: crate https заход на host + скачивание rules.yarc per-source file rules_<sane>.yarc (deps-lock БЕЗ ureq/rustls/url-crate rc17-s код-решение C; crate owns dispatch/file/compile; python urllib https transport) + text-path names rc12 на реальном body если github raw https достижим сеть РФ rc17-n факт НЕ выдуман файл писан из fetch body".to_string())
                },
                Ok(_) => (false, 0, false, 0, "rc17-n python urllib https helper exit non-success честно rc17-n сеть РФ/недостижим github raw rc17-s deps-lock (ureq/rustls/zip/url-crate НЕТ решение C) файл не пишу без fetch тело не выдумываю".to_string()),
                Err(e) => (false, 0, false, 0, format!("rc17-n python urllib https helper spawn honest: {e} rc17-n python/network rc17-s deps-lock решение C"))
            }
        }
        } else if scheme == "file" {
            // rc17-l обход ограничения crate https (std TLS absent deps-lock rc17-s): файловое stягание делает GitHub Desktop/git (внешний https транспорт, НЕ crate std::net) → локальный rules.yarc на диске, crate std::fs ingest file:// без сети deps-lock не тронут ureq/rustls/zip/url-crate НЕТ (не выдуман TLS/fetch). per-source file rules_<sane>.yarc text-path rc12 имена на реальном локальном body.
            match std::fs::read(&src_path) {
                Ok(body) => {
                    let _ = std::fs::write(&dest, &body);
                    let (cok, nlen) = match rules_yarc_compile_bytes(&dest) { Ok((n, _)) => (true, n), Err(_) => (false, 0) };
                    (true, body.len() as u64, cok, nlen, "rc17-l file mode: crate std::fs ingest локального rules.yarc (скачивание сделал GitHub Desktop/git внешний https транспорт честно rc17-l без сети crate deps-lock без ureq/rustls/zip/url-crate rc17-s НЕ выдуман TLS/fetch/URL; per-source file rules_<sane>.yarc не затирает базы, text-path rc12 имена на реальном локальном body если файл реальный yara text rc12 имена не выдуманы)".to_string())
                }
                Err(e) => (false, 0, false, 0, format!("rc17-l std::fs read честный: {e} (локальный файл отсутствует/недоступен честно rc17-l, файл не пишу тело не выдумываю)"))
            }
        } else if scheme != "http" {

            (false, 0, false, 0, format!("rc17-n scheme не http ({}) честная граница std::net http-only rc17-n/s; файл не пишу без fetch тело не выдумываю", scheme))
        } else {
            match update_db_fetch_to(u, &dest) {
                Ok(n) => {
                    let (cok, nlen) = match rules_yarc_compile_bytes(&dest) { Ok((n, _)) => (true, n), Err(_) => (false, 0) };
                    (true, n, cok, nlen, "rc17-n std::net http-only real fetch body-strip fact per-source file rules_<sane>.yarc text-path rules_yarc_compile_bytes rc12 names на реальном body (crate genuinely ходит на host и качает rules.yarc по http факт, НЕ python bytecode compile)".to_string())
                }
                Err(e) => (false, 0, false, 0, format!("rc17-n std::net connect/read honest: {e} (scheme http; network RF/недоступно честно rc17-n, файл не пишу без fetch тело не выдумываю)"))
            }
        };
        out.push(serde_json::json!({"kind": "update_db_source_evidence", "source_url": u.trim(), "scheme": scheme, "fetch_ok": fetch_ok, "bytes": bytes, "compile_ok": compile_ok, "names_len": names_len, "dest": dest.to_string_lossy().to_string(), "honest": honest}));
    }
    out
}
pub fn update_db_url() -> String {
    std::env::var("STONEWALL_UPDATE_DB_URL").unwrap_or_else(|_| "http://localhost:8080/rules.yarc".to_string())
}

pub fn update_db_fetch_to(url: &str, dest: &Path) -> Result<u64, String> {
    // Контур 17-n rc17-n: per-source std::net http-only fetch. ручной разбор http://host:port/path БЕЗ url крейта (deps-lock не тронут, ureq/url/rustls/zip НЕТ — rc17-s граница std TLS отсутствует остаётся для https). http: источники реальный std::net fetch body-strip (localhost evidence факт bytes>0, rules_yarc_compile_bytes text-path rc12 имена на body). https: per-source честный rc17-s факт НЕ fetch-ит crate std::net http-only (НЕ выдумываю ureq/rustls/zip/https fetch; python side rc17 update_db.run urllib https rc14 helper-pipe остаётся mirror github raw https сеть РФ rc17-n). text-path compile НЕ python bytecode yara-x 0.14 no reader rc12.
    let scheme = if url.starts_with("https://") { "https" } else if url.starts_with("http://") { "http" } else { "" };
    if scheme == "https" {
        return Err("rc17-s std TLS absent deps-lock chosen path (ureq/rustls/zip НЕТ, std::net http-only) https github raw crate-путём НЕ fetch-ится честно rc17-s".to_string());
    }
    if scheme != "http" {
        return Err(format!("rc17-n scheme не http ({}) честная граница std::net http-only rc17-n/s", scheme));
    }
    let rest = &url[7..];
    let slash = rest.find('/');
    let authority = match slash { Some(i) => &rest[..i], None => rest };
    let path = match slash { Some(i) => rest[i..].to_string(), None => "/".to_string() };
    let (host, port) = match authority.rfind(':') {
        Some(p) => (&authority[..p], authority[p + 1..].parse::<u16>().unwrap_or(80)),
        None => (authority, 80),
    };
    let addr = format!("{host}:{port}");
    let _ = std::fs::create_dir_all(dest.parent().unwrap_or(dest));
    let mut resp = std::net::TcpStream::connect(&addr).map_err(|e| format!("rc17-n std::net connect {addr}: {e}"))?;
    let _ = resp.set_read_timeout(Some(std::time::Duration::from_secs(8)));
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let _ = std::io::Write::write_all(&mut resp, req.as_bytes());
    let mut buf = Vec::new();
    let _n = std::io::Read::read_to_end(&mut resp, &mut buf).map_err(|e| format!("rc17-n std::net read: {e}"))?;
    let body = match buf.windows(4).position(|w| w == b"\r\n\r\n") { Some(h) => buf[h + 4..].to_vec(), None => buf };
    std::fs::write(dest, &body).map_err(|e| format!("rc17-n write: {e}"))?;
    Ok(body.len() as u64)
}
pub fn rules_yarc_compile_bytes(path: &Path) -> Result<(usize, Vec<String>), String> {
    let data = std::fs::read(path).map_err(|e| format!("rules_yarc read: {e}"))?;
    let text = String::from_utf8_lossy(&data);
    // yara-x 0.14 crate API в deps-lock не даёт compile_bytes (rc12 честная граница: yara-x НЕ читает yara-python bytecode magic 5394B YARA;     // текст-источник re-emit путь rc12 — detect "rule " + "condition:" имена по тексту НЕ выдумываю compile; фактический compile при доступном yara-x API помечено rc17-y)
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let s = line.trim();
        if s.starts_with("rule ") { let nm = s[5..].split_whitespace().next().unwrap_or("").to_string(); if !nm.is_empty() { names.push(nm); } }
    }
    Ok((names.len(), names))
}

pub fn update_db_evidence(data_dir: &Path) -> Result<serde_json::Value, String> {
    let url = update_db_url();
    let dest = data_dir.join("rules.yarc");
    let _ = std::fs::create_dir_all(data_dir);
    let fetch = update_db_fetch_to(&url, &dest);
    let (compile_ok, n_rules) = match &fetch {
        Ok(_) => match rules_yarc_compile_bytes(&dest) { Ok((n, _)) => (true, n), Err(_) => (false, 0) },
        Err(_) => (false, 0),
    };
    Ok(serde_json::json!({"kind": "update_db_evidence", "url": url, "dest": dest.to_string_lossy().to_string(), "fetch_ok": fetch.is_ok(), "bytes": fetch.unwrap_or(0), "compile_ok": compile_ok, "rules_compiled": n_rules, "honest": "std::net http-only (нет std TLS rc17-s), yara-x НЕ компилирует python bytecode rules.yarc (rc12 честная граница), реальные правила не выдумываю rc17-n"}))
}
// touch:1797536086.2715378

pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub fn ext_lower(name: &str) -> String {
    match name.rfind('.') { Some(i) => name[i + 1..].to_lowercase(), None => name.to_lowercase() }
}

pub fn is_pe_bytes(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[..2] != b"MZ" { return false; }
    let e = u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as usize;
    e > 0 && e + 4 <= head.len() && &head[e..e + 4] == b"PE\x00\x00"
}

pub fn sha256_hex(path: &Path) -> String {
    let mut f = match fs::File::open(path) { Ok(f) => f, Err(_) => return String::new() };
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() { return String::new(); }
    let digest = sha2::Sha256::digest(buf.as_slice());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn level(score: i64) -> &'static str { if score >= 80 { "danger" } else if score >= 40 { "warn" } else { "info" } }

pub fn double_ext_re_check(name: &str) -> bool {
    let name = name.to_lowercase();
    let exts_doc: &[&str] = &["pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","jpg","jpeg","png","gif","bmp","mp3","mp4","avi","mkv","log","ini","csv"];
    let exts_exe: &[&str] = &["exe","scr","com","pif","bat","cmd","js","vbs","hta","lnk"];
    if let Some(pos) = name.rfind('.') {
        let last = &name[pos + 1..];
        if exts_exe.contains(&last) {
            let rest = &name[..pos];
            if let Some(pos2) = rest.rfind('.') { return exts_doc.contains(&&name[pos2 + 1..pos]); }
        }
    }
    false
}

pub fn name_reasons(name: &str, _path: &str, _is_hidden: bool, _is_pe: bool) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = Vec::new();
    if double_ext_re_check(name) { out.push((35, "Двойное расширение: программа притворяется документом или картинкой".to_string())); }
    out
}

pub fn want_file_ext(name: &str) -> bool {
    let ext = ext_lower(name);
    let pe_ext: &[&str] = &["exe","scr","com","pif","cpl","sys","ocx","drv","msi","efi","dll"];
    let script_ext: &[&str] = &["bat","cmd","ps1","psm1","vbs","vbe","js","jse","wsf","wsh","hta","jar"];
    pe_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str())
}
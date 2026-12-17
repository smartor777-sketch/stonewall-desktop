//! `stonewall-core scan` — слайс #2.5 (scan-путь под `--engine rust`).
//!
//! Паритет-контракт golden fast-offline: те же поля findings, что Python `scan` (score/reasons-дикт
//! {text:score}/level/sha256/size/imphash/contexts/sources/пустые внешние фазы), тот же JSON-отчёт
//! в `reports/report_*.json` data-dir. Внешние фазы (подписи/VT/OpenTIP/YARA-на-cfixture) пусты —
//! честное ограничение слайса (golden-нормализация их не сравнивает).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use stonewall_core::EICAR_SHA256;
use stonewall_core::{ext_lower, imphash_of_file, imphashes_contains, is_double_ext, is_pe_bytes, level, name_reasons, sha256_hex, want_file_ext};

fn skip_dir(name: &str) -> bool {
    let lower = name.to_lowercase();
    [
        "node_modules", ".git", "__pycache__", "cache", "code cache", "gpucache", "service worker",
        "cachestorage", "shadercache", "dawncache", "grshadercache",
    ]
    .contains(&lower.as_str())
}

fn walk_collect(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    if let Some(n) = p.file_name().and_then(|n| n.to_str()) {
                        if skip_dir(n) { continue; }
                    }
                    stack.push(p);
                } else if let Some(n) = p.file_name().and_then(|n| n.to_str()) {
                    if want_file_ext(n) { out.push(p); }
                }
            }
        }
    }
}

fn env_data_dir(arg: Option<String>) -> PathBuf {
    if let Some(v) = arg { if !v.is_empty() { return PathBuf::from(v); } }
    if let Ok(v) = std::env::var("STONEWALL_SCANNER_HOME") { if !v.is_empty() { return PathBuf::from(v); } }
    PathBuf::from("stonewall-desktop")
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let mut data_arg: Option<String> = None;
    let mut fast = true;
    let mut full = false;
    let mut memory = false;
    let mut imphash_of: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => { data_arg = args.get(i + 1).cloned(); i += 2; }
            "--fast" => { fast = true; full = false; i += 1; }
            "--full" => { full = true; fast = false; i += 1; }
            "--memory" => { memory = true; fast = false; i += 1; }
            "--imphash-of" => { imphash_of = args.get(i + 1).cloned(); i += 2; }
            "--paths-only" | "--incremental" | "--offline" | "--no-vt" | "--no-memory" | "--no-open" => { i += 1; }
            other if other.starts_with("--") => { i += 1; }
            pos => { paths.push(pos.to_string()); i += 1; }
        }
    }

    if let Some(p) = imphash_of {
        println!("{}", serde_json::json!({ "imphash": imphash_of_file(Path::new(&p)) }));
        return;
    }

    let data_dir = env_data_dir(data_arg);
    let mode = if memory { "memory" } else if full { "full" } else { "quick" };
    let mut file_paths: Vec<PathBuf> = Vec::new();
    for p in &paths { walk_collect(Path::new(p), &mut file_paths); }
    file_paths.sort();

    let mut findings: Vec<serde_json::Value> = Vec::new();
    for p in &file_paths {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let bytes = fs::read(p).unwrap_or_default();
        let size = bytes.len() as u64;
        let is_pe = is_pe_bytes(&bytes[..bytes.len().min(4096)]);
        let sha = sha256_hex(p);
        let imphash = imphash_of_file(p);
        let imphash_hit = imphashes_contains(&data_dir, &imphash);
        let mut reasons: HashMap<String, i64> = HashMap::new();
        let mut score: i64 = 0;
        for (pts, txt) in name_reasons(name, &p.to_string_lossy(), false, is_pe) {
            reasons.insert(txt, pts);
            score += pts;
        }
        let known_bad = !sha.is_empty() && sha == EICAR_SHA256
            || !sha.is_empty() && stonewall_core::hashes_contains(&data_dir, &sha);
        if known_bad { reasons.insert("Файл есть в базе известных вредоносов (MalwareBazaar)".to_string(), 100); score += 100; }
        if imphash_hit { reasons.insert("Хеш импортов совпадает с известным вредоносным (локальная база imphash)".to_string(), 25); score += 25; }
        findings.push(serde_json::json!({
            "path": p.to_string_lossy().replace("\\", "/"),
            "path_unescaped": p.to_string_lossy(),
            "score": score,
            "level": level(score),
            "reasons": reasons,
            "contexts": Vec::<String>::new(),
            "sha256": sha,
            "size": size,
            "signature": "",
            "signer": "",
            "yara": Vec::<String>::new(),
            "virustotal": "",
            "opentip": "",
            "imphash": imphash,
            "sources": Vec::<String>::new(),
        }));
    }
    findings.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rep_dir = data_dir.join("reports");
    let _ = fs::create_dir_all(&rep_dir);
    let rep_path = rep_dir.join(format!("report_{}.json", now_secs));
    let report = serde_json::json!({
        "version": "0.1.0",
        "mode": mode,
        "admin": false,
        "notes": Vec::<String>::new(),
        "stats": serde_json::json!({}),
        "files": findings,
    });
    let _ = fs::write(&rep_path, serde_json::to_string_pretty(&report).unwrap_or_default());
    println!("{}", rep_path.to_string_lossy());
}
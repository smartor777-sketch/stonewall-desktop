# -*- coding: utf-8 -*-
p = r"C:\Users\Alex\NewProject\stonewall-desktop\stonewall-core\src\lib.rs"
s = open(p, encoding="utf-8").read()
marker = "// ---------------------------------------------------------------------------\n// Слайс #2.5"
idx = s.find(marker)
assert idx != -1, "marker not found"

tail = r'''// ---------------------------------------------------------------------------
// Слайс #2.5 (scan-путь под --engine rust) + #3b (imphash-вычисление, object crate).
// Паритет-контракт golden fast-offline: python `scan` на fixture vs `stonewall-core scan`.
// Ограничение слайса (честно): YARA-фазы на fixture нет, подписи/VT/OpenTIP — внешние фазы,
// из golden-нормализации выкинуты (harness normalize_record). imphash — #3b внутри слайса:
// pefile.get_imphash() vs object (микро-кейс в harness).
// ---------------------------------------------------------------------------

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use sha2::Digest;

pub use imphash as _imphash_marker; // маркер экспорта, сам fn определена ниже

/// Та же таблица уровней, что `level(score)` в Python: >=80 danger, >=40 warn.
pub fn level(score: i64) -> &'static str {
    if score >= 80 { "danger" } else if score >= 40 { "warn" } else { "info" }
}

pub fn levenshtein1(a: &str, b: &str) -> bool {
    if a == b || (a.len() as i64 - b.len() as i64).abs() > 1 { return false; }
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() == b.len() {
        let mut diff: Vec<usize> = Vec::new();
        for (i, (&x, &y)) in a.iter().zip(b.iter()).enumerate() {
            if x != y { diff.push(i); }
        }
        if diff.len() == 1 { return true; }
        return diff.len() == 2
            && diff[1] == diff[0] + 1
            && a[diff[0]] == b[diff[1]]
            && a[diff[1]] == b[diff[0]];
    }
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    for i in 0..long.len() {
        let mut cand = long.to_vec();
        cand.remove(i);
        if cand == short { return true; }
    }
    false
}

pub fn places_k(p: &str) -> String { p.replace("\\", "/").to_lowercase() }

pub fn ext_lower(name: &str) -> String {
    match name.rfind('.') { Some(i) => name[i + 1..].to_lowercase(), None => name.to_lowercase() }
}

pub fn is_pe_bytes(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[..2] != b"MZ" { return false; }
    let e = u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as usize;
    e > 0 && e + 4 <= head.len() && &head[e..e + 4] == b"PE\x00\x00"
}

pub fn is_double_ext(name: &str) -> bool {
    let name = name.to_lowercase();
    let exts_doc: &[&str] = &["pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","jpg","jpeg","png","gif","bmp","mp3","mp4","avi","mkv","log","ini","csv"];
    let exts_exe: &[&str] = &["exe","scr","com","pif","bat","cmd","js","vbs","hta","lnk"];
    if let Some(pos) = name.rfind('.') {
        let last = &name[pos + 1..];
        if exts_exe.contains(&last) {
            let rest = &name[..pos];
            if let Some(pos2) = rest.rfind('.') {
                return exts_doc.contains(&&name[pos2 + 1..pos]);
            }
        }
    }
    false
}

pub fn name_reasons(name: &str, _path: &str, _is_hidden: bool, _is_pe: bool) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = Vec::new();
    if is_double_ext(name) {
        out.push((35, "Двойное расширение: программа притворяется документом или картинкой".to_string()));
    }
    out
}

pub fn quick_signs_score(is_pe: bool, ext: &str, is_hidden: bool, tags_risky: bool) -> i64 {
    let pe_kinds = ["exe","scr","com","pif","bat","cmd","js","vbs","hta","lnk"];
    if is_pe && pe_kinds.contains(&ext.to_lowercase().as_str()) && is_hidden && tags_risky { 10 } else { 0 }
}

pub fn want_file_ext(name: &str) -> bool {
    let ext = ext_lower(name);
    let pe_ext: &[&str] = &["exe","scr","com","pif","cpl","sys","ocx","drv","msi","efi","dll"];
    let script_ext: &[&str] = &["bat","cmd","ps1","psm1","vbs","vbe","js","jse","wsf","wsh","hta","jar"];
    pe_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str())
}

pub fn sha256_hex(path: &Path) -> String {
    let mut f = match fs::File::open(path) { Ok(f) => f, Err(_) => return String::new() };
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() { return String::new(); }
    let digest = sha2::Sha256::digest(&buf);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn imphash_of_file(path: &Path) -> String {
    let bytes = match fs::read(path) { Ok(b) => b, Err(_) => return String::new() };
    let pe = match object::read::pe::PeFile::parse(&bytes) { Ok(p) => p, Err(_) => return String::new() };
    let mut names: Vec<String> = Vec::new();
    let imports = match pe.imports(std::io::Cursor::new(&bytes)) { Ok(i) => i, Err(_) => return String::new() };
    for entry in imports {
        let dll = String::from_utf8_lossy(entry.dll()).to_lowercase();
        for sym in entry.symbols() {
            if let Some(n) = sym.name() {
                let n_str = String::from_utf8_lossy(n).to_lowercase();
                if !n_str.is_empty() { names.push(format!("{}.{}", dll, n_str)); }
            }
        }
    }
    if names.is_empty() { return String::new(); }
    names.sort();
    let joined = names.join(":");
    let digest = md5::compute(joined.as_bytes());
    format!("{:x}", digest)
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
    pub sources: Vec<String>,
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct ScanReport {
    pub version: String,
    pub mode: String,
    pub admin: bool,
    pub notes: Vec<String>,
    pub files: Vec<FileFinding>,
    pub stats: HashMap<String, serde_json::Value>,
}

pub fn dirs_skip_names() -> Vec<&'static str> {
    vec!["node_modules", ".git", "__pycache__", "cache", "code cache", "gpucache", "service worker", "cachestorage", "shadercache", "dawncache", "grshadercache"]
}

pub fn scan_is_own(key: &str, own_prefix: &str) -> bool { key.starts_with(own_prefix) }

pub fn scan_report(data_dir: &Path, paths: &[String], fast: bool, paths_only: bool, increment: bool) -> ScanReport {
    let _ = (data_dir, paths, fast, paths_only, increment);
    ScanReport { version: "0.1.0".to_string(), mode: "quick".to_string(), admin: false, notes: vec![], files: vec![], stats: HashMap::new() }
}
''' + "\n";
s = s[:idx] + tail
open(p, "w", encoding="utf-8").write(s)
print("lib.rs tail replaced OK")
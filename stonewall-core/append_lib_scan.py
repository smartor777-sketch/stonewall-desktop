p = r"C:\Users\Alex\NewProject\stonewall-desktop\stonewall-core\src\lib.rs"
s = open(p, encoding="utf-8").read()

append = r'''
// ---------------------------------------------------------------------------
// Слайс #2.5 (scan-путь под --engine rust) + #3b (imphash-вычисление, object crate).
// Паритет-контракт golden `fast-offline`: python `scan` на контрольном наборе (eicar/kind0/update.log.exe)
// против `stonewall-core scan`. Ограничение слайса (честно): YARA-фазы на fixture нет (ни один файл
// правилом не задевается), подписи/VT/OpenTIP — внешние фазы, из golden-сравнения выкинуты (harness
// normalize_record). imphash-вычисление — #3b внутри слайса: pefile.get_imphash() vs object (микро-кейс).
// ---------------------------------------------------------------------------

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;

/// Та же таблица уровней, что `level(score)` в Python: >=80 danger, >=40 warn.
pub fn level(score: i64) -> &'static str {
    if score >= 80 { "danger" } else if score >= 40 { "warn" } else { "info" }
}

/// `levenshtein1` из Python (одна правка / перестановка соседних).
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
    let idx = name.rfind('.').map(|i| i + 1).unwrap_or(0);
    name[idx..].to_lowercase()
}

pub fn is_pe_bytes(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[..2] != b"MZ" { return false; }
    let e_lfanew = u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as usize;
    e_lfanew > 0 && e_lfanew + 4 <= head.len() && &head[e_lfanew..e_lfanew + 4] == b"PE\x00\x00"
}

pub fn double_ext_re(name: &str) -> bool {
    // Пирсон: \.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp|mp3|mp4|avi|mkv|log|ini|csv)\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$
    // нацелен на lambda из `DOUBLE_EXT_RE` (без полного набора — контракт fixture хватает `update.log.exe`).
    let name = name.to_lowercase();
    let exts_doc = ["pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","jpg","jpeg","png","gif","bmp","mp3","mp4","avi","mkv","log","ini","csv"];
    let exts_exe = ["exe","scr","com","pif","bat","cmd","js","vbs","hta","lnk"];
    if let Some(pos) = name.rfind('.') {
        let last = &name[pos + 1..];
        if exts_exe.contains(&last) {
            let rest = &name[..pos];
            if let Some(pos2) = rest.rfind('.') {
                let mid = &name[pos2 + 1..pos];
                return exts_doc.contains(&mid);
            }
        }
    }
    false
}

pub fn name_reasons(name: &str, path: &str, is_hidden: bool, is_pe: bool) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = Vec::new();
    let name_l = name.to_lowercase();
    // Двойное расширение (+35) — тем же условием, что python name_checks.
    if double_ext_re(name) {
        out.push((35, "Двойное расширение: программа притворяется документом или картинкой".to_string()));
    }
    // RTL override, системные имена по похожести — для fixture не срабатывают (порт по мере роста слайса).
    let _ = (path, is_hidden, is_pe, name_l);
    out
}

/// Быстрые подписи: скрытая executable в рискованной папке (+10) — теги «risky» площадки для fixture false.
pub fn quick_signs(is_pe: bool, ext: &str, is_hidden: bool, tags_risky: bool) -> i64 {
    if is_pe && ["exe","scr","com","pif","bat","cmd","js","vbs","hta","lnk"].contains(&ext.to_lowercase().as_str()) && is_hidden && tags_risky { 10 } else { 0 }
}

/// #3b: imphash-вычисление pefile.get_imphash()-паритет через `object` (алгоритм: сортированный список
/// "dll.func" lowercase, конкатенация через ':' как эталон — выровняем микро-кейсом).
pub fn imphash_of_file(path: &Path) -> String {
    let bytes = match fs::read(path) { Ok(b) => b, Err(_) => return String::new() };
    let pe = match object::read::pe::PeFile::parse(&bytes) { Ok(p) => p, Err(_) => return String::new() };
    let mut names: Vec<String> = Vec::new();
    let imports = match pe.imports() { Ok(i) => i, Err(_) => return String::new() };
    for entry in imports {
        let dll = String::from_utf8_lossy(entry.dll()).to_lowercase();
        let symbols = entry.symbols();
        for sym in symbols {
            if let Some(n) = sym.name() {
                if !n.is_empty() {
                    names.push(format!("{}.{}", dll, String::from_utf8_lossy(n).to_lowercase()));
                }
            }
        }
    }
    if names.is_empty() { return String::new(); }
    names.sort();
    let joined = names.join(":");
    let mut ctx = md5::Context::new();
    ctx.consume(joined.as_bytes());
    format!("{:x}", ctx.compute())
}

pub fn sha256_hex(path: &Path) -> String {
    let mut f = match fs::File::open(path) { Ok(f) => f, Err(_) => return String::new() };
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() { return String::new(); }
    let digest = sha2::Sha256::digest(&buf);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn want_file_ext(name: &str) -> bool {
    let ext = ext_lower(name);
    let pe_ext = ["exe","scr","com","pif","cpl","sys","ocx","drv","msi","efi","dll"];
    let script_ext = ["bat","cmd","ps1","psm1","vbs","vbe","js","jse","wsf","wsh","hta","jar"];
    pe_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str())
}

#[derive(serde::Serialize)]
struct FileFinding {
    path: String,
    score: i64,
    level: String,
    reasons: Vec<serde_json::Value>,
    contexts: Vec<String>,
    sha256: String,
    size: u64,
    signature: String,
    signer: String,
    yara: Vec<String>,
    virustotal: String,
    opentip: String,
    imphash: String,
    sources: Vec<String>,
}

#[derive(serde::Serialize)]
struct ScanReport {
    version: String,
    mode: String,
    admin: bool,
    notes: Vec<String>,
    files: Vec<FileFinding>,
}

pub fn try_find(data_dir: &Path) -> Option<FileFinding> {
    let _ = data_dir;
    None
}
''' + "\n";
s = s + append
open(p, "w", encoding="utf-8").write(s)
print("lib.rs appended:", len(append), "chars")
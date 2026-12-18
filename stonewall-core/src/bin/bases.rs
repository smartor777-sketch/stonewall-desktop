//! `stonewall-core-bases` — слайсы #1/#2: базы + `hashes_contains`.
//! Режимы:
//!   --data-dir <DIR> [--json]                 — bases-отчёт (слайс #1, паритет `bases --json`)
//!   --data-dir <DIR> --contains <sha256>      — `hashes_contains` (слайс #2), одна JSON-строка {"found":bool,"sha":"..."}

use std::path::{Path, PathBuf};
use stonewall_core::{bases_report, data_dir, hashes_contains};

fn main() {
    let mut data_arg: Option<String> = None;
    let mut json_mode = true;
    let mut contains: Option<String> = None;
    let mut imphash_contains: Option<String> = None;
    let mut imphash_of: Option<String> = None;
    let mut yara_of: Option<String> = None;
    let mut imphash_dump: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => data_arg = args.next(),
            "--json" => json_mode = true,
            "--contains" => contains = args.next(),
            "--imphash-contains" => imphash_contains = args.next(),
            "--yara-of" => { yara_of = args.next(); }
            "--imphash-of" => imphash_of = args.next(),
            "--imphash-dump" => imphash_dump = args.next(),
            _ => {}
        }
    }
    let dir = data_dir(data_arg.as_deref());
    if let Some(v) = imphash_dump {
        let found = stonewall_core::imphash_of_file(Path::new(&v));
        let names = stonewall_core::imphash_impstrs_of(Path::new(&v));
        println!("{}", serde_json::to_string(&serde_json::json!({"imphash": found, "names": names})).expect("json"));
        return;
    }
    if let Some(v) = imphash_of {
        let fnm = Path::new(&v).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        let _fn = Path::new(&v).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        println!("{}", serde_json::to_string(&serde_json::json!({"file": _fn, "imphash": stonewall_core::imphash_of_file(Path::new(&v))})).expect("json"));
        return;
    }
    if let Some(p) = yara_of {
        let yara_file = std::path::Path::new(&p).with_file_name("eicar.yar");
        let rul = std::fs::read_to_string(&yara_file).unwrap_or_default();
        let data = std::fs::read(&p).unwrap_or_default();
        let names = stonewall_core::yara_matches(&rul, &data);
        let fnm = Path::new(&p).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        println!("{}", serde_json::to_string(&serde_json::json!({"file": fnm, "yara_matches": names})).expect("json"));
        return;
    }
    if let Some(v) = imphash_contains {
        let found = stonewall_core::imphashes_contains(&dir, &v);
        println!("{}", serde_json::to_string(&serde_json::json!({"imphash": v.trim().to_lowercase(), "found": found})).expect("json"));
        return;
    }
    if let Some(sha) = contains {
        let found = hashes_contains(&dir, &sha);
        println!("{}", serde_json::to_string(&serde_json::json!({"found": found, "sha": sha.to_lowercase()})).expect("json"));
        return;
    }
    if json_mode {
        println!("{}", serde_json::to_string(&bases_report(&dir)).expect("report json"));
    } else {
        let r = bases_report(&dir);
        if r.ok {
            println!("[+] Базы: {} хешей, {} правил, {} imphash", r.hashdb, r.rules, r.imphashes);
        } else {
            println!("[!] {}", r.detail);
        }
    }
}
// imphash-file-key bin recompile touch marker


// imphash gold regen touch

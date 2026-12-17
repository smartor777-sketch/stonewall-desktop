//! `stonewall-core-bases` — слайс #1: CLI-паритет Python `python -m stonewall_scanner bases --json`.
//! Вызов: stonewall-core-bases --data-dir <DIR> [--json]. env STONEWALL_SCANNER_HOME (как в сканере) тоже работает.
//! Вывод: одна JSON-строка — byte-контракт с Python (те же ключи в том же порядке).

use std::path::PathBuf;
use stonewall_core::{bases_report, data_dir};

fn main() {
    let mut data_arg: Option<String> = None;
    let mut json_mode = true;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => {
                data_arg = args.next();
            }
            "--json" => json_mode = true,
            _ => {}
        }
    }
    let dir = data_dir(data_arg.as_deref());
    if json_mode {
        println!("{}", serde_json::to_string(&bases_report(&dir)).expect("report json"));
    } else {
        let r = bases_report(&dir);
        if r.ok {
            println!(
                "[+] Базы: {} хешей, {} правил, {} imphash{}",
                r.hashdb,
                r.rules,
                r.imphashes,
                if r.updated.is_empty() { String::new() } else { format!(" (обновлены {})", r.updated) }
            );
        } else {
            println!("[!] {}", r.detail);
        }
    }
}
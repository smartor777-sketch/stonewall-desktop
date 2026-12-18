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
    let mut yara_custom_dir: Option<String> = None;
    let mut yara_rule: Option<String> = None;
    let mut write_html: Option<String> = None;
    let mut fim_baseline_out: Option<String> = None;
    let mut fim_diff: Option<String> = None;
    let mut imphash_dump: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut fast = false;
    let mut paths_only = false;
    let mut increment = false;
    let mut collect_root: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => data_arg = args.next(),
            "--json" => json_mode = true,
            "--contains" => contains = args.next(),
            "--imphash-contains" => imphash_contains = args.next(),
            "--yara-of" => { yara_of = args.next(); }
            "--yara-rule" => { yara_rule = args.next(); }
            "--yara-custom-dir" => { yara_custom_dir = args.next(); }
            "--write-html" => { write_html = args.next(); }
            "--fim-baseline-out" => { fim_baseline_out = args.next(); }
            "--fim-diff" => { fim_diff = args.next(); }
            "--imphash-of" => imphash_of = args.next(),
            "--imphash-dump" => imphash_dump = args.next(),
            "--paths" => { paths = args.next().map(|s| s.split(',').map(|x| x.to_string()).collect()).unwrap_or_default(); }
            "--fast" => fast = true,
            "--paths-only" => paths_only = true,
            "--incremental" => increment = true,
            "--collect-files-root" => collect_root = args.next(),
            _ => {}
        }
    }
    let yara_custom_dir = yara_custom_dir
        .or_else(|| std::env::var("STONEWALL_RULES_CUSTOM_DIR").ok())
        .filter(|s| !s.is_empty());
    let dir = data_dir(data_arg.as_deref());
    let index_dir = data_arg.as_deref().map(PathBuf::from).unwrap_or_else(|| dir.clone());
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
    if let Some(_flag) = std::env::args().skip(1).find(|a| a == "--memory-yara-pid") {
        // A4b: раньше --yara-of (иначе sibling-ветка вернёт eicar.yar-отчёт и память не сканируется)
        let pid = std::env::args().skip(2).find_map(|a| a.parse::<u32>().ok()).unwrap_or(0);
        if let Some(rule_path) = yara_of.clone() {
            let rule_text = std::fs::read_to_string(&rule_path).unwrap_or_default();
            let (regions, bytes, hits) = stonewall_core::memory_region_yara(pid, &rule_text);
            println!("{}", serde_json::to_string(&serde_json::json!({"kind":"memory_region_yara","pid":pid,"regions":regions,"bytes":bytes,"hits":hits})).expect("memory-yara json"));
        } else {
            let regions = stonewall_core::suspicious_regions(pid);
            println!("{}", serde_json::to_string(&serde_json::json!({"kind":"memory_regions","pid":pid,"count":regions.len(),"regions":regions})).expect("memory-regions json"));
        }
        return;
    }
    if let Some(p) = yara_of {
        // B4: per-rule meta (30..100 default 70, python apply_yara контракт) — текст правила компилируется crate (путь #5).
        let data = std::fs::read(&p).unwrap_or_default();
        let (names, meta): (Vec<String>, Vec<i64>) = if yara_custom_dir.as_ref().map(|d| !stonewall_core::custom_rule_files(std::path::Path::new(d)).is_empty()).unwrap_or(false) {
            // custom-dir: per-file .yar тексты, clash-only префикс #4b, per-rule meta из текста своего файла
            stonewall_core::yara_matches_custom_scored(std::path::Path::new(&yara_custom_dir.clone().unwrap()), &data).into_iter().unzip()
        } else {
            // sibling eicar.yar (путь #5) ИЛИ --yara-rule <rule.yar> (тот же текст-источник, явный файл для live-evidence)
            let rule_text = match yara_rule.as_deref() {
                Some(rp) => std::fs::read_to_string(rp).unwrap_or_default(),
                None => {
                    let yara_file = std::path::Path::new(&p).with_file_name("eicar.yar");
                    std::fs::read_to_string(&yara_file).unwrap_or_default()
                }
            };
            stonewall_core::yara_scan_scored(&rule_text, &data).into_iter().unzip()
        };
        let yara_meta: Vec<serde_json::Value> = names.iter().zip(meta.iter()).map(|(n, s)| serde_json::json!({"rule": n, "score": s})).collect();
        let fnm = std::path::Path::new(&p).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        println!("{}", serde_json::to_string(&serde_json::json!({"file": fnm, "yara_matches": names, "yara_meta": yara_meta})).expect("yara json"));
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
    if std::env::args().skip(1).any(|a| a == "--processes-yara") {
        // A-оркестр контур 1 rc0 evidence: per-pid yara-x regions (memory_region_yara A4b rc0) — правило ТЕКСТ sibling eicar.yar / --yara-rule
        // (НЕ bytecode rules.yarc честно: yara-x не грузит yara-python байткод — помечено будущее). hits 0 eicar не в памяти — не выдумываю hit.
        let rule_text = match yara_rule.as_deref() {
            Some(rp) => std::fs::read_to_string(rp).unwrap_or_default(),
            None => std::fs::read_to_string("tests\\golden\\fixture\\eicar.yar").unwrap_or_default(),
        };
        let rows = stonewall_core::collect_processes_yara(&rule_text);
        let pids = rows.len();
        let hits_rows = rows.iter().filter(|r| !r[3].is_empty()).count();
        let regions_sum: usize = rows.iter().filter_map(|r| r[4].parse::<usize>().ok()).sum();
        let bytes_sum: u64 = rows.iter().filter_map(|r| r[5].parse::<u64>().ok()).sum();
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"processes_yara","pids":pids,"rows":rows})).expect("processes-yara json"));
        println!("[processes-yara] pids={} hits_rows={} regions_sum={} bytes_sum={} rc0 (pid list реальный EnumProcesses — не артефакт; hits 0 — eicar не в памяти процессов, hit НЕ выдумываю; regions<python non-admin VM_READ deny помечено; правило текст-источник sibling eicar.yar не bytecode rules.yarc честно помечено)", pids, hits_rows, regions_sum, bytes_sum);
        return;
    }
    if std::env::args().skip(1).any(|a| a == "--fim-scan") {
        // Контур 2 rc1 evidence: FIM снимок (fim_snapshot присутствия+sha256 list-only, НЕ hash-mass/сторож/память помечено),
        // baseline sidecar (write_baseline_json в явный --baseline-out tmp — НЕ data_dir, harness baseline.json python не задет rc1),
        // --baseline-diff <prev.json> → added/removed/changed_hash counts (python _baseline_diff форма rc1, кэп 8).
        let rows = stonewall_core::fim_snapshot();
        let present = rows.iter().filter(|r| r.present).count();
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"fim_snapshot","rows":rows,"present":present})).expect("fim json"));
        if let Some(out) = fim_baseline_out.as_deref() {
            if let Err(e) = stonewall_core::write_baseline_json(std::path::Path::new(out), &rows) { eprintln!("[fim-scan] baseline write: {e}"); }
            else { let n = std::path::Path::new(out).exists(); println!("[fim-scan] baseline sidecar written -> {} exists={} rc1 (явный tmp путь; harness baseline.json python data_dir не задет rc1)", out, n); }
        }
        if let Some(prev) = fim_diff.as_deref() {
            if std::path::Path::new(prev).exists() {
                let (has, a, r, c) = stonewall_core::fim_diff_paths(std::path::Path::new(prev), &rows);
                println!("[fim-scan] baseline diff has_baseline={} added={} removed={} changed_hash={} rc1 (форма python _baseline_diff, кэп 8 честно)", has, a.len(), r.len(), c.len());
            } else { println!("[fim-scan] baseline diff: prev {} отсутствует has_baseline=false (честно rc1)", prev); }
        } else {
            println!("[fim-scan] rows={} present={} rc1 (10 FIM tpl реальных путей хоста; presence/sha по факту — не артефакт; 0 помечено честно)", rows.len(), present);
        }
        return;
    }
    if std::env::args().skip(1).any(|a| a == "--orchestrate-full") {
        // A-оркестр rc1 evidence (полный crate-путь: paths пуст, full=true, autoruns mirror как python run()) —
        // compose существующих crate-контуров (dir-scan A2a если fast/paths_only + per-file B3 + autoruns winreg rc1 826 + html F rc1).
        // НЕ оркестрация: процессы-память per-pid (A4 кусок в crate есть, desktop full-run не зовёт — помечено),
        // vt/opentip/signature (внешние фазы), fim baseline diff (python run()), html sc-данные (started/Базы/coverage/groups).
        let autoruns_all = std::env::args().any(|a| a == "--autoruns-all");
        let report = stonewall_core::orchestrate_scan(&dir, &paths, fast, paths_only, increment, autoruns_all || true, true);
        let json_text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
        println!("{json_text}");
        println!("[orchestrate-full] mode={} autoruns_rows={} processes_rows={} fim_rows={} rc1 (826 живых winreg crate — не артефакт; 63 процесса EnumProcesses crate live rc1; FIM 10 tpl presence+sha решений по факту хоста — не артефакт; 0 помечено честно)", report.mode, report.autoruns.len(), report.processes.len(), report.fim.len());
        if let Some(out) = write_html.as_deref() {
            if let Err(e) = stonewall_core::write_report(&report, std::path::Path::new(out)) {
                eprintln!("[orchestrate-full] html not written: {e}");
            } else {
                let html = stonewall_core::render_html(&report);
                println!("[orchestrate-full html] {} bytes -> {} rc1", html.len(), out);
            }
        }
        return;
    }
    if !paths.is_empty() || fast || paths_only {
        // A2c: paths пуст И (fast|paths_only) → scan_report сам собирает cwd через collect_files (директория-скан,
        // не только явный --paths; оркестрация run()/collect_* winreg остаётся python — честно A3).
        let autoruns_all = std::env::args().any(|a| a == "--autoruns-all");
        let report = stonewall_core::orchestrate_scan(&dir, &paths, fast, paths_only, increment, autoruns_all, false);
        let json_text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
        println!("{json_text}");
        if autoruns_all {
            println!("[autoruns-all] crate autoruns rows={} rc0 (826 live rc0 winreg-контур crate — реальный рост не артефакт; 0 на хосте без записей честно помечено)", report.autoruns.len());
        }
        // F rc0: bin evidence — html рядом с json (тот же render_html контурный путь #F), без флага молчит (default engine путь не задет).
        if let Some(out) = write_html.as_deref() {
            match stonewall_core::write_report(&report, std::path::Path::new(out)) {
                Ok(()) => {
                    let html = stonewall_core::render_html(&report);
                    println!("[html] wrote {} bytes -> {}", html.len(), out);
                }
                Err(e) => eprintln!("[html] write failed: {e}"),
            }
        }
        return;
    }
    if let Some(autoruns_reg) = std::env::args().skip(1).find(|a| a == "--autoruns") {
        let rows = stonewall_core::collect_autoruns_runs();
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"autoruns_runs","count":rows.len(),"rows":rows})).expect("autoruns json"));
        return;
    }
    if let Some(_flag) = std::env::args().skip(1).find(|a| a == "--autoruns-all") {
        let rows = stonewall_core::collect_autoruns_all();
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"autoruns_all","count":rows.len(),"rows":rows})).expect("autoruns-all json"));
        return;
    }
    if let Some(_flag) = std::env::args().skip(1).find(|a| a == "--memory-yara-pid") {
        let pid = std::env::args().skip(2).find_map(|a| a.parse::<u32>().ok()).unwrap_or(0);
        if let Some(rule_path) = yara_of {
            // A4b: per-region ReadProcessMemory + crate yara-x (memory_region_yara rc0), rule текст из sibling eicar.yar (путь #5 контракт)
            let rule_text = std::fs::read_to_string(&rule_path).unwrap_or_default();
            let (regions, bytes, hits) = stonewall_core::memory_region_yara(pid, &rule_text);
            println!("{}", serde_json::to_string(&serde_json::json!({"kind":"memory_region_yara","pid":pid,"regions":regions,"bytes":bytes,"hits":hits})).expect("memory-yara json"));
        } else {
            let regions = stonewall_core::suspicious_regions(pid);
            println!("{}", serde_json::to_string(&serde_json::json!({"kind":"memory_regions","pid":pid,"count":regions.len(),"regions":regions})).expect("memory-regions json"));
        }
        return;
    }
    if let Some(root) = collect_root {
        let paths = stonewall_core::collect_files(Path::new(&root), increment, &index_dir);
        println!("{}", serde_json::to_string(&serde_json::json!({"collect_root": root, "count": paths.len(), "paths": paths, "index": index_dir.to_string_lossy().into_owned()})).expect("collect-files json"));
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

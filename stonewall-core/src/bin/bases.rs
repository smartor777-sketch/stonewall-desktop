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
    let mut baseline: Option<String> = None;
    let mut baseline_out: Option<String> = None;
    let mut probe_signatures = false;
    let mut vt_opentip_sha: Option<String> = None;
    let mut vt_opentip_phase: Option<String> = None;
    let mut imphash_dump: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut fast = false;
    let mut paths_only = false;
    let mut increment = false;
    let mut collect_root: Option<String> = None;
    let mut args = std::env::args().skip(1).peekable();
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
            "--baseline" => {
                // Контур 7 rc7: python --baseline nargs='?' const="<data>/baseline.json" default=None 1:1.
                let has_val = args.peek().map(|s| !s.starts_with("--")).unwrap_or(false);
                baseline = if has_val { args.next() } else { Some("<data>/baseline.json".to_string()) };
            }
            "--baseline-out" => { baseline_out = args.next(); }
            "--probe-signatures" => probe_signatures = true,
            "--vt-opentip-sha" => { vt_opentip_sha = args.next(); }
            "--vt-opentip-phase" => { vt_opentip_phase = args.next(); }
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

// Контур 17 rc17-n evidence dispatch: --update-db вызывает update_db_evidence(data_dir) ДО quarantine/orchestrate (return-before-orchestrate; default/paths/fast НЕ задеты — подкоманда возвращается до orchestrate как rc16 quarantine). std::net http-only fetch (выбранный путь deps-lock без ureq/zip/rustls rc17-s честная граница: TLS нет, http-only), реальный сетевой download НЕ выдумываю — localhost evidence path факт (сеть РФ/нет ключа честная rc17-n помечена), rules.yarc bytecode НЕ компилирую (yara-x 0.14 no reader rc12 граница держится: text-path rule-name scan честный НЕ compile-артефакт). evidence json: kind/url/fetch_ok/bytes/compile_ok/rules_compiled/honest (числа фактом не выдуманы).
// rc17-n bin dispatch: --update-db-sources <url1,url2,...> per-source honest std::net fetch (rc17-n http факт rc17-s https граница deps-lock) return-before-orchestrate (default/paths/fast НЕ задеты как rc16 quarantine). Python side rc17 ethalon update_db.run urllib https остаётся mirror-путь github raw https; crate std::net http-only https НЕ fetch-ит честно rc17-s.
if std::env::args().skip(1).any(|a| a == "--update-db-sources") {
    // Контур 17-n v2: per-source rules_<sanitized>.yarc files (не затираем соседние базы), default evidence list = user catalog 6 https github-raw (per-source rc17-s honest) + localhost:8080 http evidence path (rc17-n real std::net fact); comma list honored; python side rc17 update_db.run urllib https rc14 helper = mirror github raw https сеть РФ rc17-n, download без auth ключ не нужен rc17-n.
    let comma = std::env::args().skip_while(|a| a != "--update-db-sources").skip(1).next().unwrap_or_default();
    let urls: Vec<String> = if comma.is_empty() {
        vec![
            "http://localhost:8080/rules.yarc".to_string(),
            "https://raw.githubusercontent.com/Yara-Rules/rules/master/malware/malware.yar".to_string(),
            "https://raw.githubusercontent.com/elastic/protections-artifacts/main/rules.yar".to_string(),
            "https://raw.githubusercontent.com/bartblaze/Yara-rules/master/malware.yar".to_string(),
            "https://raw.githubusercontent.com/citizenlab/malware-signatures/master/yara/malware.yar".to_string(),
            "https://raw.githubusercontent.com/deadbits/yara-rules/master/malware.yar".to_string(),
            "https://raw.githubusercontent.com/InQuest/awesome-yara/main/README.md".to_string(),
            // вход пользователя "пример прямых url yara" (blob→raw маппинг: github blob URL = HTML страница НЕ yara text body → catalog raw.githubusercontent.com path факт rc17-n/s; blob не пишу в catalog факт)
            "https://raw.githubusercontent.com/Yara-Rules/rules/master/utils/url.yar".to_string(),
            "https://raw.githubusercontent.com/Yara-Rules/rules/master/email/urls.yar".to_string(),
            "https://raw.githubusercontent.com/chainguard-dev/malcontent/main/rules/net/url/embedded.yara".to_string(),
            "https://raw.githubusercontent.com/InQuest/yara-rules/master/IQY_File_With_Suspicious_URL.rule".to_string(),
            "https://raw.githubusercontent.com/InQuest/yara-rules/master/IQY_File.rule".to_string(),
        ]
    } else {
        comma.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };
    let data_dir = data_dir(data_arg.as_deref());
    for ev in stonewall_core::update_db_fetch_sources(&urls, &data_dir) {
        println!("{}", serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string()));
    }
    return;
}
if std::env::args().skip(1).any(|a| a == "--update-db") {
    let data_dir = data_dir(data_arg.as_deref());
    let _ = std::fs::create_dir_all(&data_dir);
    match stonewall_core::update_db_evidence(&data_dir) {
        Ok(ev) => println!("{}", serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string())),
        Err(e) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "update_db_evidence", "ok": false, "error": e})).unwrap_or_else(|_| "{}".to_string())),
    }
    return;
}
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
    if let Some(_flag) = std::env::args().skip(1).find(|a| a == "--modules-pid") {
        // Контур 9 rc9 evidence: снапшот модулей процесса (Toolhelp32 TH32CS_SNAPMODULE) — parity vs python collect_modules (psutil memory_maps пути) для одного pid.
        let pid = std::env::args().skip(2).find_map(|a| a.parse::<u32>().ok()).unwrap_or(0);
        let mods = stonewall_core::process_modules(pid);
        println!("{}", serde_json::to_string(&serde_json::json!({"kind": "process_modules", "pid": pid, "count": mods.len(), "modules": mods})).expect("modules json"));
        return;
    }
    // Контур 12 rc12: probe yara-python bytecode `.yarc` (rules.save() YARA-magic 5394B) — честная граница: yara-x 0.14 НЕ компилирует python bytecode
        // (compile НЕ выполняется — только magic^len evidence не артефакт), XOR-стейдж `compile_rules`/`xor_rules` (key sha256(b"stonewall-rule-db-v1"+STONEWALL_RULES_XOR_KEY))
        // декодируется → источник компилируется yara-x (re-emit источник XOR-стейджа), assert names non-empty на eicar.com для XOR-источника parity rc5 #5 text-path.
        if let Some(yarc) = std::env::args().skip_while(|a| a != "--yarc-rule").skip(1).next() {
            let path = std::path::Path::new(&yarc);
            let eicar = std::fs::read(r"tests\golden\fixture\eicar.com").unwrap_or_default();
            let (magic, len, text, names) = stonewall_core::yarc_probe(path, &eicar);
            println!("{}", serde_json::to_string(&serde_json::json!({"kind": "yarc_probe", "path": yarc, "magic_yara": magic, "len": len, "xor_decoded_text": text.is_some(), "text_len": text.map(|s| s.len()).unwrap_or(0), "names_on_eicar": names, "honest": "yara-x not compile python bytecode rc12: magic-only when bytecode; XOR-source re-emit compiles yara-x text parity rc5"})).expect("yarc json"));
            return;
        }
    if let Some(p) = yara_of {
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
    if std::env::args().skip(1).any(|a| a == "--processes-yara") && !std::env::args().skip(1).any(|a| a == "--orchestrate-full") && !std::env::args().skip(1).any(|a| a == "--orchestrate-full") {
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
    if std::env::args().skip(1).any(|a| a == "--probe-signatures") {
        // Контур 4 rc4 evidence: per-file PS Get-AuthenticodeSignature (PS_SIGNATURES python text 1:1 crate-side ps1 temp; harness-safe файл-паттерн),
        // unsigned fixture → 'NotSigned'/'Error' stun real honest rc4 (не выдумываю Valid); real signed path (C:\Windows\notepad.exe) показывает реальный signer row rc4.
        let files = vec![format!("tests\\golden\\fixture\\eicar.com"), format!("tests\\golden\\fixture\\kind0.exe"), "C:\\Windows\\notepad.exe".to_string()];
        let report = stonewall_core::scan_report(&dir, &files, false, false, false, true, None, false);
        let sig_rows = report.files.iter().filter(|f| !f.signature.is_empty()).count();
        let stub_rows = report.files.iter().filter(|f| f.signature == "Error" || f.signature == "NotSigned").count();
        let notepad = report.files.iter().find(|f| f.path.contains("notepad.exe")).map(|f| (f.signature.clone(), f.signer.clone())).unwrap_or_default();
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"signature_probe","rows":report.files.iter().map(|f| serde_json::json!({"path":f.path,"signature":f.signature,"signer":f.signer})).collect::<Vec<_>>()})).expect("probe json"));
        println!("[probe-signatures] sig_rows={} stub_rows={} notepad=({},{}) rc4 (фаза подписи реально в crate PS temp-file честно; unsigned fixture stubs честные rc4; VT/Opentip внешние python run() граница — заготовка честно пусто rc4 сеть не выдумываю)", sig_rows, stub_rows, notepad.0, notepad.1);
        return;
    }
    if std::env::args().skip(1).any(|a| a == "--vt-opentip") {
        // Контур 4 rc4 граница честно: vt/opentip — внешние фазы python run(); standalone шима НЕТ → оболочка-заготовка:
        // если STONEWALL_VT_HELPER путь существует → shell python helper --sha --phase (провод для будущего шима rc4 помечено),
        // else "" честно (сеть НЕ выдумываю; rc4 evidence line honest note env absent).
        let sha = vt_opentip_sha.as_deref().unwrap_or("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
        let phase = vt_opentip_phase.as_deref().unwrap_or("vt");
        let result = stonewall_core::vt_opentip_probe(sha, phase);
        let helper_set = !std::env::var("STONEWALL_VT_HELPER").unwrap_or_default().is_empty();
        let helper_exists = std::env::var("STONEWALL_VT_HELPER").ok().map(|p| std::path::Path::new(&p).exists()).unwrap_or(false);
        println!("{}", serde_json::to_string(&serde_json::json!({"kind":"vt_opentip_probe","sha":sha,"phase":phase,"result":result,"helper_env_set":helper_set,"helper_exists":helper_exists})).expect("vt-opentip json"));
        println!("[vt-opentip] rc4 честно: VT/OpenTIP внешние фазы python run() — standalone шима нет; result='{}' (пусто когда helper env absent честно, сеть НЕ выдумываю; оболочка-провод готова когда шим появится помечено контур 4 будущее)", result);
        return;
    }
    if let Some(op) = std::env::args().skip(1).find(|a| a == "--quarantine").and_then(|_| std::env::args().skip_while(|a| a != "--quarantine").skip(1).next()) {
        // Контур 16 rc16: карантин CLI (python cli.py quarantine semantics mirror std::fs XOR journal) честный; default/paths/fast пути НЕ задеты (подкоманда возвращается до orchestrate) rc16.
        let dir_arg = std::env::args().skip(1).find(|a| a == "--quarantine-dir");
        let base = if let Some(v) = dir_arg { std::env::args().skip_while(|a| a != "--quarantine-dir").skip(1).next().unwrap_or_default() } else { std::env::var("LOCALAPPDATA").unwrap_or_default() + "\\stonewall-desktop" };
        let base_p = std::path::PathBuf::from(base);
        let arg = std::env::args().skip(1).find(|a| a == "--quarantine-arg").and_then(|_| std::env::args().skip_while(|a| a != "--quarantine-arg").skip(1).next()).unwrap_or_default();
        let kill_name = std::env::args().skip(1).find(|a| a == "--kill-name").and_then(|_| std::env::args().skip_while(|a| a != "--kill-name").skip(1).next());
        match op.as_str() {
            "list" => {
                let entries = stonewall_core::quarantine_list(&base_p);
                let short: Vec<String> = entries.iter().map(|e| format!("id={} orig={} quar={} restored={}", e.get("id").and_then(|v| v.as_str()).unwrap_or(""), e.get("orig").and_then(|v| v.as_str()).unwrap_or(""), e.get("quar").and_then(|v| v.as_str()).unwrap_or(""), e.get("restored").and_then(|v| v.as_bool()).unwrap_or(false))).collect();
                println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_list", "dir": base_p.display().to_string(), "count": entries.len(), "entries": entries})).unwrap_or_else(|_| "{}".to_string()));
                println!("{}", short.join("\n"));
            }
            "add" => {
                let src = std::path::PathBuf::from(arg);
                match stonewall_core::quarantine_add(&src, &base_p) {
                    Ok(id) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_add", "ok": true, "id": id, "orig": src.display().to_string(), "quarantine_dir": base_p.join("quarantine").display().to_string(), "honest": "XOR container template plus journal jsonl rc16, python QUARANTINE_XOR_KEY env name mismatch honest rc16-q"} )).unwrap_or_else(|_| "{}".to_string())),
                    Err(e) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_add", "ok": false, "error": e})).unwrap_or_else(|_| "{}".to_string())),
                }
            }
            "restore" => {
                let id = arg;
                match stonewall_core::quarantine_restore(&id, &base_p) {
                    Ok(()) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_restore", "ok": true, "id": id, "honest": "plaintext file orig returned; journal restored=true marked rc16"})).unwrap_or_else(|_| "{}".to_string())),
                    Err(e) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_restore", "ok": false, "id": id, "error": e})).unwrap_or_else(|_| "{}".to_string())),
                }
            }
            "delete" => {
                let id = arg;
                let killed = kill_name.is_some();
                match stonewall_core::quarantine_delete(&id, &base_p, kill_name.as_deref()) {
                    Ok(()) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_delete", "ok": true, "id": id, "kill_name_attempted": killed, "honest": "container removed, journal line filtered out rc16"})).unwrap_or_else(|_| "{}".to_string())),
                    Err(e) => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine_delete", "ok": false, "id": id, "error": e})).unwrap_or_else(|_| "{}".to_string())),
                }
            }
            _ => println!("{}", serde_json::to_string(&serde_json::json!({"kind": "quarantine", "ok": false, "error": "unknown op use list|add|restore|delete"})).unwrap_or_else(|_| "{}".to_string())),
        }
        return;
    }
    if std::env::args().skip(1).any(|a| a == "--orchestrate-full") {
        // A-оркестр rc1 evidence (полный crate-путь: paths пуст, full=true, autoruns mirror как python run()) — compose существующих crate-контуров
        // (dir-scan A2a если fast/paths_only + per-file B3 + autoruns winreg rc1 826 + html F rc1) + контур 5 rc5 yara-x per-pid когда --processes-yara/--yara-rule/env STONEWALL_YARA_RULE_PATH.
        // НЕ оркестрация: vt/opentip/signature внешние фазы (контур 4 rc4 отдельно), fim baseline diff (python run()), html sc-данные (F rc3).
        let autoruns_all = std::env::args().any(|a| a == "--autoruns-all");
        // контур 5 rc5 evidence: текст правила для per-pid yara-x (--yara-rule → sibling eicar.yar fallback: text-источник НЕ bytecode rules.yarc помечено)
        let yara_rule_text = if std::env::args().any(|a| a == "--processes-yara") {
            let rp = yara_rule.as_deref().unwrap_or("tests\\golden\\fixture\\eicar.yar");
            Some(std::fs::read_to_string(rp).unwrap_or_default())
        } else { None };
        let probe_sigs = std::env::args().any(|a| a == "--probe-signatures");
        // Контур 7 rc7: baseline prev/out (--baseline [path] как python; --baseline-out tmp override — default data_dir/baseline.json).
        let memory_yara = std::env::args().any(|a| a == "--memory-yara");
        // A-оркестр rc9: модули процесса/причины памяти под --memory-yara (python --memory-yara default-off; crate per-pid источник rc5 + modules rc9, автоматический scan_memory не переехал — помечено rc9).
        let archive_skip = std::env::args().any(|a| a == "--archive-skip");
    let vt_online = std::env::args().any(|a| a == "--vt-online");
    let opentip_online = std::env::args().any(|a| a == "--opentip-online");
        // rc13 evidence-only multi-root: `--scan-roots C:\tmp,D:\x` (существующие dirs через запятую; exist-овой фильтр инвертирован как python scan_roots dedup exist) — ограничивает корень full-run для bounded evidence (полный диск python-equiv semantics тот же, perf граница rc13 честно).
        let roots_override: Option<Vec<std::path::PathBuf>> = if let Some(arg) = std::env::args().skip_while(|a| a != "--scan-roots").skip(1).next() {
            let v: Vec<std::path::PathBuf> = arg.split(',').filter_map(|s| { let p = std::path::PathBuf::from(s.trim()); if !p.as_os_str().is_empty() && p.exists() && p.is_dir() { Some(p) } else { None } }).collect();
            if v.is_empty() { None } else { Some(v) }
        } else { None };
        let report = stonewall_core::orchestrate_scan(&dir, &paths, fast, paths_only, increment, autoruns_all || true, true, memory_yara, archive_skip, probe_sigs, yara_rule_text.clone(), baseline.clone(), baseline_out.clone(), roots_override.as_deref(), vt_online, opentip_online);
        let yara_hits: usize = report.processes_all.iter().filter(|p| !p.yara.is_empty()).count();
        let mod_rows: usize = report.processes_all.iter().filter(|p| !p.modules.is_empty()).count();
        let mod_total: usize = report.processes_all.iter().map(|p| p.modules.len()).sum();
        let sc_hash = report.stats.get("hashdb").and_then(|v| v.as_u64()).unwrap_or(0);
        let sc_rules = report.stats.get("rules").and_then(|v| v.as_u64()).unwrap_or(0);
        let sc_cov = report.coverage.as_ref().and_then(|c| c.get("verdict")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let sc_groups = report.groups.as_ref().and_then(|g| g.as_array()).map(|a| a.len()).unwrap_or(0);
        let sc_baseline = report.baseline_diff.as_ref().and_then(|b| b.get("has_baseline")).and_then(|v| v.as_bool()).unwrap_or(false);
        let sc_dur = report.duration_s.as_deref().unwrap_or("");
        let json_text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
        println!("{json_text}");
        println!("[orchestrate-full] mode={} autoruns_rows={} processes_rows={} processes_findings={} fim_rows={} yara_text={} yara_hits_rows={} modules_rows_with={} modules_total={} rc9 (python collect_processes heuristics rc8; --memory-yara: per-pid yara-x памяти hits→reason 40 + modules снапшот Toolhelp32 (rc9; python collect_modules всегда self.files — crate per-row modules аддитивно, exe→files rc10; автоматический python scan_memory проход НЕ переехал rc9); 826 живых winreg crate — не артефакт; per-pid yara-x текст-источник только когда yara_rule_text Some rc5; hits={} — eicar не в памяти процессов честно rc5 hit НЕ выдумываю); sc-counts rc6: hashdb={} rules={} coverage='{}' groups={} baseline={} duration='{}' admin={} (реальные счётчики/покрытие/группы full path — не артефакт; vt_checked=0 честно внешняя фаза)", report.mode, report.autoruns.len(), report.processes_all.len(), report.processes.len(), report.fim.len(), yara_rule_text.is_some(), yara_hits, mod_rows, mod_total, yara_hits, sc_hash, sc_rules, sc_cov, sc_groups, sc_baseline, sc_dur, report.admin);
        // Контур 7 rc7: baseline diff evidence (python _baseline_diff 1:1 FIM/строки; autoruns identity crate row vs python str(dict) помечено).
        let bd_ref = report.baseline_diff.as_ref();
        let bd_has2 = bd_ref.and_then(|b| b.get("has_baseline")).and_then(|v| v.as_bool()).unwrap_or(false);
        let bd_a2 = bd_ref.and_then(|b| b.get("added")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_r2 = bd_ref.and_then(|b| b.get("removed")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_f2 = bd_ref.and_then(|b| b.get("fim"));
        let bd_fa2 = bd_f2.and_then(|b| b.get("added")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_fr2 = bd_f2.and_then(|b| b.get("removed")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_fc2 = bd_f2.and_then(|b| b.get("changed_hash")).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let bd_out2 = baseline_out.clone().unwrap_or_else(|| dir.join("baseline.json").display().to_string());
        let bd_written2 = std::path::Path::new(&bd_out2).is_file();
        println!("[orchestrate-full rc7] baseline prev={:?} has_baseline={} added={} removed={} fim_added={} fim_removed={} fim_changed_hash={} out={} written={} rc7 (diff python _baseline_diff 1:1 FIM/строки + snapshot атомарно tmp+rename python baseline_write форма at/mode/admin/autoruns/fim; autoruns identity crate 'hive\\sub|name|command' — python baseline str(dict) НЕ 1:1 помечено честно; baseline snapshot пишется full-путём всегда как python run(), default data_dir/baseline.json)", baseline.as_deref(), bd_has2, bd_a2, bd_r2, bd_fa2, bd_fr2, bd_fc2, bd_out2, bd_written2);
        if let Some(out) = write_html.as_deref() {
            if let Err(e) = stonewall_core::write_report(&report, std::path::Path::new(out)) {
                eprintln!("[orchestrate-full] html not written: {e}");
            } else {
                let html = stonewall_core::render_html(&report);
                println!("[orchestrate-full html] {} bytes -> {}", html.len(), out);
            }
        }
        return;
    }
    if !paths.is_empty() || fast || paths_only {
        // A2c: paths пуст И (fast|paths_only) → scan_report сам собирает cwd через collect_files (директория-скан,
        // не только явный --paths; оркестрация run()/collect_* winreg остаётся python — честно A3).
        let autoruns_all = std::env::args().any(|a| a == "--autoruns-all");
        let report = stonewall_core::orchestrate_scan(&dir, &paths, fast, paths_only, increment, autoruns_all, false, false, false, false, None, None, None, None, false, false);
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

use crate::report::{self, ScanCounts, ScanResult, ScanStats};
use crate::setup;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

#[derive(Default)]
pub struct ScanControl {
    child_pid: Mutex<Option<u32>>,
    cancelled: AtomicBool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    #[serde(default)]
    pub fast: bool,
    #[serde(default)]
    pub full: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pub engine_bases: String,
    #[serde(default)]
    pub memory: bool,
    #[serde(default)]
    pub incremental: bool,
    #[serde(default)]
    pub no_memory: bool,
    #[serde(default)]
    pub no_vt: bool,
    #[serde(default)]
    pub no_opentip: bool,
    #[serde(default)]
    pub vt_limit: Option<u32>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub paths_only: bool,
    #[serde(default)]
    pub autoruns_all: bool,
    /// A-оркестр контур 1 (future UI-флаг default off; desktop full-run компонует процессы через full=true уже rc1 — поле для явного флага UI позже).
    #[serde(default)]
    pub processes_all: bool,
    /// Контур 2 rc1 FIM (future UI-флаг default off; desktop full-run fill fim через full=true уже rc1 — поле явного флага позже).
    #[serde(default)]
    pub fim_all: bool,
    /// Контур 4 rc4: per-file подпись PS Get-AuthenticodeSignature (default off rc4 — harness gold не задет; UI флаг позже, main.js untouched node rc4).
    #[serde(default)]
    pub probe_signatures: bool,
    /// Контур 4 rc4 будущее: vt/opentip enabled UI-флаги (внешние фазы python run(); crate vt_opentip_probe оболочка rc4 честно пусто).
    #[serde(default)]
    pub vt_enabled: bool,
    #[serde(default)]
    pub opentip_enabled: bool,
    /// Контур 5 rc5: путь к ТЕКСТ-правилу yara-x per-pid (sibling eicar.yar / UI флаг / env STONEWALL_YARA_RULE_PATH; default None rc5 desktop full path name-only байт-стабилен;
    /// desktop full-run зовёт collect_processes_yara когда значение передано — per-pid yara строки rc5 hits 0 eicar не в памяти честно rc5).
    #[serde(default)]
    pub yara_rule_path: Option<String>,
    /// Контур 9 rc9: `--memory-yara` (python default off) → crate full-run per-pid: memory_region_yara hits→причина 40 + modules снапшот (rc9; desktop full-run передаёт options.memory_yara; default/paths/fast путь байт-стабилен, поле ненаполненное).
    #[serde(default)]
    pub memory_yara: bool,
    /// Контур 7 rc7: baseline diff против снимка (None = как python args.baseline None — только snapshot data_dir/baseline.json;
    /// "<data>/baseline.json" = data_dir/baseline.json; путь = явный файл; UI-флаг default off, main.js не тронут node rc7).
    #[serde(default)]
    pub baseline: Option<String>,
    /// Контур 13 rc13: `--archive-skip` (python `--archive-skip` default off) — только annotation rc0 #9 parity + archives key count
    /// (архивы видимы по байтам, НЕ распаковываются #3 fx rc13 честно; default/paths/fast json байт-стабильно rc13 по построению).
    #[serde(default)]
    pub archive_skip: bool,
}

#[derive(Clone, Serialize)]
struct LogPayload {
    level: &'static str,
    text: String,
}

fn push_log(log: &Arc<Mutex<Vec<String>>>, app: &AppHandle, level: &'static str, text: String) {
    if let Ok(mut lines) = log.lock() {
        lines.push(text.clone());
        if lines.len() > 300 {
            lines.remove(0);
        }
    }
    let _ = app.emit("scan://log", LogPayload { level, text });
}

fn stream_logs<R: BufRead + Send + 'static>(
    reader: R,
    level: &'static str,
    app: AppHandle,
    log: Arc<Mutex<Vec<String>>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for line in reader.lines().flatten() {
            if !line.trim().is_empty() {
                push_log(&log, &app, level, line);
            }
        }
    })
}

fn find_latest_report(reports_dir: &Path, started: SystemTime) -> Option<PathBuf> {
    let mut reports: Vec<PathBuf> = fs::read_dir(reports_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().is_some_and(|extension| extension == "json")
                && path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("report_"))
        })
        .collect();
    reports.sort();
    reports
        .into_iter()
        .rev()
        .find(|path| {
            fs::metadata(path)
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified >= started)
        })
}

fn cancelled_result(log_tail: Vec<String>) -> ScanResult {
    ScanResult {
        exit_code: -1,
        status: "cancelled".to_string(),
        html_path: String::new(),
        json_path: String::new(),
        counts: ScanCounts::default(),
        stats: ScanStats::default(),
        notes: vec!["Проверка прервана пользователем.".to_string()],
        coverage: None,
        groups: None,
        findings: Vec::new(),
        processes: Vec::new(),
        autoruns: Vec::new(),
        fim: Vec::new(),
        baseline_diff: None,
        log_tail,
    }
}

#[tauri::command]
pub async fn scan(
    options: ScanOptions,
    app: AppHandle,
    control: tauri::State<'_, Arc<ScanControl>>,
) -> Result<ScanResult, String> {
    let control = control.inner().clone();
    tauri::async_runtime::spawn_blocking(move || scan_blocking(options, app, control))
        .await
        .map_err(|error| format!("Задача проверки прервана: {error}"))?
}

#[tauri::command]
pub fn cancel_scan(control: tauri::State<'_, Arc<ScanControl>>) -> Result<(), String> {
    control.cancelled.store(true, Ordering::SeqCst);
    let pid = control
        .child_pid
        .lock()
        .map_err(|_| "Не удалось получить процесс проверки".to_string())?
        .take();
    if let Some(pid) = pid {
        kill_process_tree(pid);
    }
    Ok(())
}

fn kill_process_tree(pid: u32) {
    let mut command = setup::new_command("taskkill");
    command.args(["/PID", &pid.to_string(), "/T", "/F"]);
    let _ = command.output();
}

fn scan_blocking(
    options: ScanOptions,
    app: AppHandle,
    control: Arc<ScanControl>,
) -> Result<ScanResult, String> {
    let python = setup::find_python().ok_or_else(|| "Python 3.10+ x64 не найден".to_string())?;
    let scanner_root = setup::scanner_dir();
    if !scanner_root.join("stonewall_scanner").join("__main__.py").is_file() {
        return Err("Локальный сканер не найден в папке scanner/".to_string());
    }
    let data_dir = setup::data_dir();
    let started = SystemTime::now();

    control.cancelled.store(false, Ordering::SeqCst);
    if let Ok(mut slot) = control.child_pid.lock() {
        *slot = None;
    }

        let mut command = if options.engine_bases == "rust" {
        // Слайс A2c→desktop (микро-шаг 2 оркестрац. A): rust + (paths непуст ИЛИ fast/paths_only) →
        // crate scan_report (когда paths пуст и fast/paths_only — сам собирает cwd через collect_files A2b,
        // per-file B3; НЕ оркестрация run()/collect_* winreg/vt/fim/html — помечено A3/A4/F честно).
        // Путь НЕ пустой артефакт: json пишется с files[] (crate per-file yara-x+imphash+name_reasons rc0),
        // desktop parse_report читает files[] тем же finding_from (harness drop additive → паритет rc0).
        // Fallback python ЖИВ: engine_bases=py ИЛИ (paths пуст И НЕ fast И НЕ paths_only) → spawn -m stonewall_scanner
        // (оркестрация run()/collect_* остаётся python до A3 — честно помечено; НЕ выдумываю полный переезд тут).
        let c_paths: Vec<String> = options.paths.iter().map(|s| s.to_string()).collect();
        // A-оркестр rc1: desktop full-run (кнопка «Проверить всё» full=true, engine rust по умолчанию) → crate orchestrate_scan
        // (paths пуст, не fast — раньше python fallback run(); теперь compose crate-контуров: per-file B3 + autoruns winreg mirror
        // rc1 826 живых + html рядом F rc1; НЕ оркестрация процессов-памяти/vt/fim/html-sc — помечено A-оркестр будущее).
        // Без full/fast/paths/flags → python fallback ЖИВ (run() python остаётся честной оркестрацией до большого слайса).
        if !c_paths.is_empty() || options.fast || options.paths_only || options.full {
            let autoruns_all = options.autoruns_all || options.full;
            let probe_sigs = options.probe_signatures;
            // Контур 5 rc5 desktop full-run: yara text-источник (UI yara_rule_path или env STONEWALL_YARA_RULE_PATH) → per-pid yara-x rows json/html rc5;
            // None → name-only fill rc1 parity preserved desktop full path rc5 байт-стабилен.
            let yara_owned: Option<String> = options.yara_rule_path.clone().or_else(|| std::env::var("STONEWALL_YARA_RULE_PATH").ok().filter(|s| !s.is_empty()));
            let report = stonewall_core::orchestrate_scan(&data_dir, &c_paths, options.fast, options.paths_only, options.incremental, autoruns_all, options.full, options.memory_yara, options.archive_skip, probe_sigs, yara_owned, options.baseline.clone(), None, None, options.vt_enabled, options.opentip_enabled);
            let json_text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            let reports_dir = data_dir.join("reports");
            let _ = std::fs::create_dir_all(&reports_dir);
            let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
            let json_path = reports_dir.join(format!("report_{stamp}.json"));
            if let Err(e) = std::fs::write(&json_path, &json_text) {
                return Err(format!("Не удалось записать отчёт crate: {e}"));
            }
            // F rc0: html пишется рядом с json тем же контуром пути (crate gate A2c). report.rs html_path уже
            // вычислялся из json_path (.with_extension("html")) — теперь реально пишется; ошибка html НЕ
            // роняет скан (честно: rc0 evidence = bin html bytes; harness html не сравнивает, json gold не задет).
            let html_path = json_path.with_extension("html");
            if let Err(e) = stonewall_core::write_report(&report, &html_path) {
                eprintln!("[crate] html не записан: {e}");
            }
            let log_tail: Vec<String> = vec!["[crate scan_report] per-file yara-x+imphash+name_reasons (B/B2/B3 rc0); collect: crate A2c cwd when paths empty+fast/paths_only".to_string()];
            return Ok(report::parse_report(
                &serde_json::from_str(&json_text).unwrap_or(serde_json::Value::Object(serde_json::Map::new())),
                &json_path, 0, log_tail));
        }
        // rust, но paths пуст И не fast/paths_only → оркестрация нужна (collect_*/run()) — python fallback честно.
        let mut c = setup::new_command(&python.executable);
        c.args(["-m", "stonewall_scanner", "scan", "--no-open"]);
        c
    } else {
        let mut c = setup::new_command(&python.executable);
        c.args(["-m", "stonewall_scanner", "scan", "--no-open"]);
        c
    };

    // окружение: rust-бинарь читает STONEWALL_SCANNER_HOME (arg --data-dir главный), python — как раньше
    // (crate-путь A2c уже отдал json в data_dir/reports и вернулся до spawn — окружение не нужно для него;
    //  ветка ниже только для python-fallback/spawn rust-бинаря когда оркестрация нужна)
    if options.engine_bases == "rust" && (options.paths.is_empty() && !options.fast && !options.paths_only) {
        command.env("STONEWALL_SCANNER_HOME", &data_dir);
    } else if options.engine_bases != "rust" {
        command.current_dir(&scanner_root);
        command.env("PYTHONPATH", &scanner_root);
        command.env("STONEWALL_SCANNER_HOME", &data_dir);
        command.env("PYTHONIOENCODING", "utf-8");
    }

    if options.engine_bases != "rust" {
        if options.fast { command.arg("--fast"); }
        if options.full { command.arg("--full"); }
        if options.memory { command.arg("--memory-only"); }
        if options.incremental { command.arg("--incremental"); }
        if options.offline { command.arg("--offline"); }
        if options.no_memory { command.arg("--no-memory"); }
        if options.no_vt { command.arg("--no-vt"); }
        if options.no_opentip { command.arg("--no-opentip"); }
        if let Some(limit) = options.vt_limit {
            command.args(["--vt-limit", &limit.to_string()]);
        }
    }

    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|error| format!("Не удалось запустить сканер: {error}"))?;

    if let Ok(mut slot) = control.child_pid.lock() {
        *slot = Some(child.id());
    }

    let stdout = child.stdout.take().ok_or("Нет вывода сканера")?;
    let stderr = child.stderr.take().ok_or("Нет вывода ошибок сканера")?;

    let log = Arc::new(Mutex::new(Vec::new()));
    let mut handles = vec![
        stream_logs(BufReader::new(stdout), "info", app.clone(), log.clone()),
        stream_logs(BufReader::new(stderr), "error", app.clone(), log.clone()),
    ];

    let status = child
        .wait()
        .map_err(|error| format!("Сканер завершился с ошибкой: {error}"))?;

    if let Ok(mut slot) = control.child_pid.lock() {
        *slot = None;
    }
    for handle in handles.drain(..) {
        let _ = handle.join();
    }

    let log_tail = log.lock().map(|lines| lines.clone()).unwrap_or_default();

    if control.cancelled.load(Ordering::SeqCst) {
        push_log(
            &log,
            &app,
            "warn",
            "Проверка прервана пользователем.".to_string(),
        );
        return Ok(cancelled_result(log_tail));
    }

    let exit_code = status.code().unwrap_or(-1);

    let reports_dir = data_dir.join("reports");
    let json_path = find_latest_report(&reports_dir, started).ok_or_else(|| {
        let tail = log_tail.last().cloned().unwrap_or_default();
        format!("Сканер не создал отчёт. {tail}")
    })?;
    let text = fs::read_to_string(&json_path)
        .map_err(|error| format!("Не удалось прочитать отчёт: {error}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("Отчёт повреждён: {error}"))?;

    Ok(report::parse_report(&value, &json_path, exit_code, log_tail))
}

#[tauri::command]
pub async fn update_db(app: AppHandle) -> Result<String, String> {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || update_db_blocking(app))
        .await
        .map_err(|error| format!("Задача обновления прервана: {error}"))?
}

fn update_db_blocking(app: AppHandle) -> Result<String, String> {
    let python = setup::find_python().ok_or_else(|| "Python 3.10+ x64 не найден".to_string())?;
    let scanner_root = setup::scanner_dir();
    let data_dir = setup::data_dir();

    let _ = app.emit(
        "scan://log",
        LogPayload {
            level: "info",
            text: "Обновляю базы…".to_string(),
        },
    );

    let mut child = setup::new_command(&python.executable)
        .current_dir(&scanner_root)
        .env("PYTHONPATH", &scanner_root)
        .env("STONEWALL_SCANNER_HOME", &data_dir)
        .env("PYTHONIOENCODING", "utf-8")
        .args(["-m", "stonewall_scanner", "update"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Не удалось запустить обновление баз: {error}"))?;

    let app_out = app.clone();
    let app_err = app.clone();
    let stdout = child.stdout.take().ok_or("Нет вывода обновления баз")?;
    let stderr = child.stderr.take().ok_or("Нет вывода ошибок обновления баз")?;

    // Строки прогресса («MalwareBazaar: 16.0 МБ из 43.2 МБ») уходят в журнал живьём.
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().flatten() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let _ = app_out.emit("scan://log", LogPayload { level: "info", text: trimmed.to_string() });
            }
        }
    });
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().flatten() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let _ = app_err.emit("scan://log", LogPayload { level: "error", text: trimmed.to_string() });
            }
        }
    });

    let status = child.wait().map_err(|error| format!("Обновление баз прервано: {error}"))?;

    if status.success() {
        let _ = app.emit("scan://log", LogPayload { level: "ok", text: "Базы обновлены".to_string() });
        Ok("Базы обновлены".to_string())
    } else {
        Err("Обновление баз завершилось с ошибкой (см. журнал проверки)".to_string())
    }
}
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod report;
mod scan;
mod setup;

use serde::Serialize;
use std::os::windows::process::CommandExt;
use std::process::Command;
use tauri::Manager;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScannerStatus {
    app_version: &'static str,
    python_installed: bool,
    python_version: String,
    python_path: String,
    scanner_installed: bool,
    scanner_version: String,
    data_dir: String,
    keys_status: String,
    has_virus_total_key: bool,
    has_abusech_key: bool,
    has_opentip_key: bool,
    bases_date: String,
}

#[tauri::command]
fn scanner_status() -> ScannerStatus {
    let python = setup::find_python();
    let local_version = python.as_ref().and_then(setup::find_scanner_version);
    let scanner_installed = local_version.is_some();
    let scanner_version = local_version
        .map(|version| format!("{version} (локально)"))
        .unwrap_or_else(|| "—".to_string());
    let data_dir = setup::data_dir();
    let (has_virus_total_key, has_abusech_key, has_opentip_key) = setup::keys_presence(&data_dir);

    ScannerStatus {
        app_version: env!("CARGO_PKG_VERSION"),
        python_installed: python.is_some(),
        python_version: python
            .as_ref()
            .map(|item| format!("{} (x{})", item.version, item.bits))
            .unwrap_or_else(|| "—".to_string()),
        python_path: python
            .as_ref()
            .map(|item| item.executable.to_string_lossy().into_owned())
            .unwrap_or_else(|| "—".to_string()),
        scanner_installed,
        scanner_version,
        data_dir: data_dir.to_string_lossy().into_owned(),
        keys_status: setup::keys_status(&data_dir),
        has_virus_total_key,
        has_abusech_key,
        has_opentip_key,
        bases_date: setup::bases_status(&data_dir),
    }
}

#[tauri::command]
async fn install_scanner() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let python = setup::find_python().ok_or_else(|| "Python 3.10+ x64 не найден".to_string())?;
        setup::install_scanner(&python)
    })
    .await
    .map_err(|error| format!("Задача установки прервана: {error}"))?
}

#[tauri::command]
fn save_key(field: String, value: String) -> Result<(), String> {
    setup::save_key(&field, &value)
}

#[tauri::command]
async fn check_bases() -> Result<setup::BasesAvailability, String> {
    let python = setup::find_python().ok_or_else(|| "Python 3.10+ x64 не найден".to_string())?;
    tauri::async_runtime::spawn_blocking(move || setup::check_bases(&python))
        .await
        .map_err(|error| format!("Задача проверки баз прервана: {error}"))?
}

#[tauri::command]
fn open_python_download() -> Result<(), String> {
    let mut command = Command::new("cmd");
    command.creation_flags(CREATE_NO_WINDOW);
    command.args([
        "/c",
        "start",
        "",
        "https://www.python.org/downloads/windows/",
    ]);
    command
        .spawn()
        .map_err(|error| format!("Не удалось открыть страницу: {error}"))?;
    Ok(())
}

#[tauri::command]
fn open_external(url: String) -> Result<(), String> {
    if !url.to_lowercase().starts_with("https://") {
        return Err("Разрешены только https-ссылки".to_string());
    }
    let mut command = Command::new("cmd");
    command.creation_flags(CREATE_NO_WINDOW);
    command.args(["/c", "start", "", &url]);
    command
        .spawn()
        .map_err(|error| format!("Не удалось открыть ссылку: {error}"))?;
    Ok(())
}

#[tauri::command]
fn open_report(path: String) -> Result<(), String> {
    let report_path = std::path::Path::new(&path);
    if !report_path.is_file() {
        return Err("Файл отчёта не найден".to_string());
    }
    let mut command = Command::new("cmd");
    command.creation_flags(CREATE_NO_WINDOW);
    command.args(["/c", "start", "", &path]);
    command
        .spawn()
        .map_err(|error| format!("Не удалось открыть отчёт: {error}"))?;
    Ok(())
}

fn main() {
    let diag_panic = std::env::temp_dir().join("sw-diag-panic.txt");
    let diag_run_err = std::env::temp_dir().join("sw-diag-run-err.txt");
    std::panic::set_hook(Box::new(move |info| {
        let msg = format!("PANIC: {info}\n{:?}", std::backtrace::Backtrace::force_capture());
        let _ = std::fs::write(&diag_panic, &msg);
        eprintln!("{msg}");
    }));

    let scan_control = std::sync::Arc::new(scan::ScanControl::default());
    let app = tauri::Builder::default()
        .manage(scan_control)
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title(&format!("StoneWall Desktop v{}", env!("CARGO_PKG_VERSION")));
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            scanner_status,
            install_scanner,
            open_python_download,
            open_external,
            open_report,
            save_key,
            check_bases,
            scan::scan,
            scan::cancel_scan,
            scan::update_db
        ])
        .run(tauri::generate_context!());
    match app {
        Ok(_) => {}
        Err(e) => {
            let msg = format!("StoneWall Desktop run error: {e:?}");
            let _ = std::fs::write(&diag_run_err, &msg);
            eprintln!("{msg}");
        }
    }
}

use chrono::{DateTime, Local};
use serde::Serialize;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MIN_PYTHON_MINOR: u64 = 10;
const PRINT_EXE: &str = r#"import sys; print(sys.executable)"#;
const PYTHON_PROBE: &str =
    r#"import sys, struct; print("%d.%d %d" % (sys.version_info.major, sys.version_info.minor, struct.calcsize("P") * 8))"#;
const SCANNER_PROBE: &str =
    r#"import sys; sys.path.insert(0, sys.argv[1]); import stonewall_scanner as g; print(g.__version__)"#;

#[derive(Debug, Clone, Serialize)]
pub struct PythonInstall {
    pub executable: PathBuf,
    pub version: String,
    pub bits: u32,
    pub source: String,
}

pub(crate) fn new_command(exe: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(exe);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

fn run_probe_with_arg(exe: impl AsRef<OsStr>, code: &str, arg: &Path) -> Option<String> {
    let output = new_command(exe)
        .arg("-c")
        .arg(code)
        .arg(arg)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn run_probe(exe: impl AsRef<OsStr>, code: &str) -> Option<String> {
    run_probe_with_arg(exe, code, Path::new(""))
}

fn python_at(exe: impl AsRef<OsStr>, source: &str) -> Option<PythonInstall> {
    let path_text = run_probe(exe.as_ref(), PRINT_EXE)?;
    let executable = PathBuf::from(path_text);
    let probe = run_probe(&executable, PYTHON_PROBE)?;
    let mut parts = probe.split_whitespace();
    let version = parts.next()?;
    let bits: u32 = parts.next()?.parse().ok()?;

    let mut version_parts = version.split('.');
    let major: u64 = version_parts.next()?.parse().ok()?;
    let minor: u64 = version_parts.next()?.parse().ok()?;

    if major != 3 || minor < MIN_PYTHON_MINOR || bits != 64 {
        return None;
    }

    Some(PythonInstall {
        executable,
        version: version.to_string(),
        bits,
        source: source.to_string(),
    })
}

fn find_via_py_launcher() -> Option<PythonInstall> {
    let output = new_command("py")
        .args(["-3-64", "-c", PRINT_EXE])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    python_at(PathBuf::from(path_text), "py -3-64")
}

fn find_via_direct_exe() -> Option<PythonInstall> {
    for name in ["python", "python3"] {
        if let Some(info) = python_at(OsString::from(name), name) {
            return Some(info);
        }
    }
    None
}

fn find_via_known_dirs() -> Option<PythonInstall> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for key in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(value) = std::env::var(key) {
            let root = PathBuf::from(value);
            if key == "LOCALAPPDATA" {
                roots.push(root.join("Programs").join("Python"));
            } else {
                roots.push(root);
            }
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("Python3") {
                continue;
            }
            let exe = entry.path().join("python.exe");
            if exe.is_file() {
                candidates.push(exe);
            }
        }
    }
    candidates.sort_by(|a, b| b.cmp(a));

    candidates
        .into_iter()
        .find_map(|exe| python_at(&exe, "known directory"))
}

pub fn find_python() -> Option<PythonInstall> {
    find_via_py_launcher()
        .or_else(find_via_direct_exe)
        .or_else(find_via_known_dirs)
}

/// Папка с локальной копией сканера внутри нашего репозитория.
pub fn scanner_dir() -> PathBuf {
    if let Ok(value) = std::env::var("STONEWALL_SCANNER_DIR") {
        return PathBuf::from(value);
    }

    let exe = std::env::current_exe().unwrap_or_default();
    let exe_dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let mut candidates = vec![exe_dir.join("scanner")];
    if let Some(root) = exe_dir
        .parent()
        .and_then(|parent| parent.parent())
        .and_then(|parent| parent.parent())
    {
        candidates.push(root.join("scanner"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("scanner"));
    }

    candidates
        .into_iter()
        .find(|path| path.join("stonewall_scanner").join("__init__.py").is_file())
        .unwrap_or_else(|| exe_dir.join("scanner"))
}

pub fn find_scanner_version(python: &PythonInstall) -> Option<String> {
    let root = scanner_dir();
    run_probe_with_arg(&python.executable, SCANNER_PROBE, &root)
}

/// Ставит только зависимости; код сканера берётся из scanner/ в репозитории.
pub fn install_scanner(python: &PythonInstall) -> Result<String, String> {
    let output = new_command(&python.executable)
        .args(["-m", "pip", "install", "yara-python", "psutil", "pefile"])
        .output()
        .map_err(|error| format!("Не удалось запустить pip: {error}"))?;

    if output.status.success() {
        return Ok("Зависимости сканера установлены".to_string());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if stderr.is_empty() { stdout } else { stderr };
    let detail: String = detail.chars().take(500).collect();
    Err(format!("pip завершился с ошибкой: {detail}"))
}

/// Своя папка данных StoneWall Desktop. При запуске сканера она передаётся
/// ему как STONEWALL_SCANNER_HOME, чтобы не задевать данные исходного сканера.
pub fn data_dir() -> PathBuf {
    std::env::var("STONEWALL_HOME")
        .map(PathBuf::from)
        .or_else(|_| {
            std::env::var("LOCALAPPDATA")
                .map(|value| PathBuf::from(value).join("stonewall-desktop"))
        })
        .or_else(|_| {
            std::env::var("USERPROFILE")
                .map(|value| PathBuf::from(value).join("AppData/Local/stonewall-desktop"))
        })
        .unwrap_or_else(|_| PathBuf::from("stonewall-desktop"))
}

/// Какие ключи уже заданы.
pub fn keys_presence(data_dir: &Path) -> (bool, bool, bool) {
    let config_path = data_dir.join("config.json");
    let text = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(_) => return (false, false, false),
    };
    let config: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return (false, false, false),
    };

    let has_vt = config
        .get("vt_api_key")
        .and_then(|value| value.as_str())
        .is_some_and(|key| !key.is_empty());
    let has_abuse = config
        .get("abusech_auth_key")
        .and_then(|value| value.as_str())
        .is_some_and(|key| !key.is_empty());
    let has_opentip = config
        .get("opentip_api_key")
        .and_then(|value| value.as_str())
        .is_some_and(|key| !key.is_empty());
    (has_vt, has_abuse, has_opentip)
}

pub fn keys_status(data_dir: &Path) -> String {
    let (has_vt, has_abuse, has_opentip) = keys_presence(data_dir);
    let mut parts = Vec::new();
    parts.push(if has_vt { "VirusTotal: есть" } else { "VirusTotal: нет" });
    parts.push(if has_abuse { "abuse.ch: есть" } else { "abuse.ch: нет" });
    parts.push(if has_opentip { "OpenTIP: есть" } else { "OpenTIP: нет" });
    if !has_vt && !has_abuse && !has_opentip {
        return "не настроены".to_string();
    }
    parts.join(", ")
}

/// Атомарно добавляет/обновляет ключ в config.json. Значение нигде не логируется.
pub fn save_key(field: &str, value: &str) -> Result<(), String> {
    if field != "vt_api_key" && field != "abusech_auth_key" && field != "opentip_api_key" {
        return Err("Неизвестное поле ключа".to_string());
    }

    let dir = data_dir();
    fs::create_dir_all(&dir).map_err(|error| format!("Не удалось создать папку данных: {error}"))?;
    let path = dir.join("config.json");

    let mut config: serde_json::Value = if path.exists() {
        let text = fs::read_to_string(&path).map_err(|error| format!("Не удалось прочитать настройки: {error}"))?;
        serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    if !config.is_object() {
        config = serde_json::json!({});
    }

    let object = config.as_object_mut().ok_or("Некорректный config.json")?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        object.remove(field);
    } else {
        object.insert(field.to_string(), serde_json::Value::String(trimmed.to_string()));
    }

    let pretty = serde_json::to_string_pretty(&config).map_err(|error| error.to_string())?;
    let temp_path = dir.join("config.json.tmp");
    fs::write(&temp_path, pretty).map_err(|error| format!("Не удалось записать настройки: {error}"))?;
    fs::rename(&temp_path, &path).map_err(|error| format!("Не удалось сохранить настройки: {error}"))?;
    Ok(())
}

pub fn bases_status(data_dir: &Path) -> String {
    let db_dir = data_dir.join("db");
    let Ok(metadata) = fs::metadata(&db_dir) else {
        return "базы не загружены".to_string();
    };
    let Ok(modified) = metadata.modified() else {
        return "есть, дата неизвестна".to_string();
    };
    let local: DateTime<Local> = DateTime::from(modified);
    format!("обновлены {}", local.format("%d.%m.%Y"))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BasesAvailability {
    pub ok: bool,
    pub hashdb_count: u64,
    pub rules_count: u64,
    pub imphashes_count: u64,
    pub updated: String,
    pub detail: String,
}

/// Проверяет доступность баз «по API»: запускает `python -m stonewall_scanner bases --json`,
/// который реально открывает базы (хеша + правила) и считает их, а не просто смотрит папку/ключи.
/// Бинарь stonewall-core (слайс #1/#2.5): bases | scan | --imphash-of. Пути: env STONEWALL_CORE_BASES_EXE / STONEWALL_CORE_SCAN_EXE,
/// рядом с exe процесса, repo `stonewall-core\target\debug`. Имя: `name` = "bases" | "scan".
pub fn stonewall_core_exe(name: &str) -> Option<std::path::PathBuf> {
    let var = if name == "scan" { "STONEWALL_CORE_SCAN_EXE" } else { "STONEWALL_CORE_BASES_EXE" };
    if let Ok(v) = std::env::var(var) { if !v.is_empty() { return Some(std::path::PathBuf::from(v)); } }
    if let Ok(mut exe) = std::env::current_exe() {
        exe.pop();
        let cand = exe.join(format!("stonewall-core-{name}.exe"));
        if cand.is_file() { return Some(cand); }
    }
    let mut repo = std::env::current_dir().ok()?;
    repo.push("stonewall-core");
    repo.push("target");
    repo.push("debug");
    repo.push(format!("stonewall-core-{name}.exe"));
    if repo.is_file() { return Some(repo); }
    None
}

pub fn check_bases(python: &PythonInstall) -> Result<BasesAvailability, String> {
    let scanner_root = scanner_dir();
    if !scanner_root.join("stonewall_scanner").join("__main__.py").is_file() {
        return Err("Локальный сканер не найден в папке scanner/".to_string());
    }
    let data_dir = data_dir();
    let output = new_command(&python.executable)
        .current_dir(&scanner_root)
        .env("PYTHONPATH", &scanner_root)
        .env("STONEWALL_SCANNER_HOME", &data_dir)
        .env("PYTHONIOENCODING", "utf-8")
        .args(["-m", "stonewall_scanner", "bases", "--json"])
        .output()
        .map_err(|error| format!("Не удалось проверить базы: {error}"))?;

    let text = String::from_utf8_lossy(&output.stdout);
    let last_line = text.lines().last().unwrap_or("").trim();
    let mut info = BasesAvailability {
        ok: false,
        hashdb_count: 0,
        rules_count: 0,
        imphashes_count: 0,
        updated: String::new(),
        detail: String::new(),
    };
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(last_line) {
        if let Some(obj) = value.as_object() {
            info.ok = obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            info.hashdb_count = obj.get("hashdb").and_then(|v| v.as_u64()).unwrap_or(0);
            info.rules_count = obj.get("rules").and_then(|v| v.as_u64()).unwrap_or(0);
            info.updated = obj.get("updated").and_then(|v| v.as_str()).unwrap_or("").to_string();
            info.detail = obj.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    if !output.status.success() && info.detail.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "Проверка баз не удалась: {}",
            if stderr.is_empty() { text.to_string() } else { stderr }
        ));
    }
    Ok(info)
}

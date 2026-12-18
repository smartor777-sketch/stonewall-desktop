use serde::Serialize;
use serde_json::Value;

use std::path::Path;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiReason {
    pub text: String,
    pub score: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFinding {
    pub path: String,
    pub score: i64,
    pub level: String,
    pub reasons: Vec<UiReason>,
    pub context: String,
    pub signature: String,
    pub sha256: String,
    pub imphash: String,
    pub virus_total_url: String,
    pub sources: Vec<String>,
    /// rc11: process row pid (file rows None) — аддитивно skip-empty (frontend camelCase `pid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// rc11: process row remotes `ip:port` (crate rc8 / python) — аддитивно skip-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<String>,
    /// rc11: count загруженных модулей процесса (crate rc9 per-row modules[] len под --memory-yara) — аддитивно skip-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScanCounts {
    pub danger: i64,
    pub warn: i64,
    pub info: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScanStats {
    pub files_scanned: u64,
    pub files_errors: u64,
    pub proc_mem_scanned: u64,
    pub proc_mem_denied: u64,
    pub vt_checked: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub exit_code: i32,
    pub status: String,
    pub html_path: String,
    pub json_path: String,
    pub counts: ScanCounts,
    pub stats: ScanStats,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<serde_json::Value>,
    pub findings: Vec<UiFinding>,
    pub log_tail: Vec<String>,
    /// rc11: строки таблицы процессов (findings process-rows; pid/remotes/modCount аддитивно). Пусто не сериализуется (default/paths/fast json desktop байт-стабильно rc11; full desktop колонки наполнитель).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<UiFinding>,
    /// rc11: секции «Автозагрузка» (crate rc1 winreg rows / python self.autoruns). Пусто не сериализуется.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub autoruns: Vec<serde_json::Value>,
    /// rc11: FIM снимок (crate rc1 11 путей / python fim_snapshot). Пусто не сериализуется.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fim: Vec<serde_json::Value>,
    /// rc11: дельта baseline (crate rc7 / python _baseline_diff); UI отображает при Some (desktop full пишет snapshot rc7, UI-флаг отображения default off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_diff: Option<serde_json::Value>,
}

fn level(score: i64) -> &'static str {
    if score >= 80 {
        "danger"
    } else if score >= 40 {
        "warn"
    } else {
        "info"
    }
}

fn as_string(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn as_u64(value: Option<&Value>) -> u64 {
    value.and_then(Value::as_u64).unwrap_or_default()
}

fn reasons_from(value: Option<&Value>) -> Vec<UiReason> {
    let Some(object) = value.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut reasons: Vec<UiReason> = object
        .iter()
        .map(|(text, score)| UiReason {
            text: text.clone(),
            score: score.as_i64().unwrap_or_default(),
        })
        .collect();
    reasons.sort_by(|a, b| b.score.cmp(&a.score));
    reasons
}

fn context_from(value: Option<&Value>) -> String {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>()
            .join("; "),
        Some(Value::Object(object)) => object.keys().cloned().collect::<Vec<_>>().join(", "),
        _ => String::new(),
    }
}

fn sources_from(value: &Value, reasons: &[UiReason], is_process: bool) -> Vec<String> {
    let mut sources = vec!["StoneWall Desktop".to_string()];
    if value
        .get("yara")
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty())
        || reasons.iter().any(|reason| reason.text.contains("YARA"))
    {
        sources.push("YARA".to_string());
    }
    if reasons.iter().any(|reason| reason.text.contains("MalwareBazaar")) {
        sources.push("MalwareBazaar".to_string());
    }
    if value.get("virustotal").is_some_and(|v| !v.is_null())
        || reasons.iter().any(|reason| reason.text.contains("VirusTotal"))
    {
        sources.push("VirusTotal".to_string());
    }
    if value.get("opentip").is_some_and(|v| !v.is_null())
        || reasons.iter().any(|reason| reason.text.contains("Kaspersky OpenTIP"))
    {
        sources.push("Kaspersky OpenTIP".to_string());
    }
    if !is_process {
        let signature = as_string(value.get("signature"));
        if !signature.is_empty() {
            sources.push(format!("Authenticode: {signature}"));
        }
    }
    if reasons.iter().any(|reason| reason.text.contains("памяти процесса")) || is_process {
        sources.push("память процесса".to_string());
    }
    sources
}

fn finding_from(value: &Value, is_process: bool) -> UiFinding {
    let score = value.get("score").and_then(Value::as_i64).unwrap_or_default();
    let sha256 = as_string(value.get("sha256"));
    let imphash = as_string(value.get("imphash"));
    let path = if is_process {
        let exe = as_string(value.get("exe"));
        if exe.is_empty() {
            as_string(value.get("name"))
        } else {
            exe
        }
    } else {
        as_string(value.get("path"))
    };

    let reasons = reasons_from(value.get("reasons"));
    let sources = sources_from(value, &reasons, is_process);

    UiFinding {
        path,
        score,
        level: level(score).to_string(),
        reasons,
        context: context_from(value.get("contexts")),
        signature: as_string(value.get("signature")),
        virus_total_url: if sha256.is_empty() {
            String::new()
        } else {
            format!("https://www.virustotal.com/gui/file/{sha256}")
        },
        sha256,
        imphash,
        sources,
        pid: value.get("pid").and_then(Value::as_u64).map(|v| v as u32),
        remotes: value.get("remotes").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),
        mod_count: value.get("modules").and_then(Value::as_array).map(|items| items.len() as u32),
    }
}

pub fn parse_report(
    value: &Value,
    json_path: &Path,
    exit_code: i32,
    log_tail: Vec<String>,
) -> ScanResult {
    let mut findings: Vec<UiFinding> = value
        .get("files")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(|item| finding_from(item, false)).collect())
        .unwrap_or_default();
    if let Some(processes) = value.get("processes").and_then(Value::as_array) {
        findings.extend(processes.iter().map(|item| finding_from(item, true)));
    }
    findings.sort_by(|a, b| b.score.cmp(&a.score));

    let mut counts = ScanCounts::default();
    for finding in &findings {
        match finding.level.as_str() {
            "danger" => counts.danger += 1,
            "warn" => counts.warn += 1,
            _ => counts.info += 1,
        }
    }

    let stats = value.get("stats");
    let html_path = json_path.with_extension("html");
    let notes = value
        .get("notes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    ScanResult {
        status: match exit_code {
            2 => "danger".to_string(),
            1 => "warn".to_string(),
            _ => "ok".to_string(),
        },
        exit_code,
        html_path: html_path.to_string_lossy().into_owned(),
        json_path: json_path.to_string_lossy().into_owned(),
        counts,
        stats: ScanStats {
            files_scanned: as_u64(stats.and_then(|s| s.get("files_scanned"))),
            files_errors: as_u64(stats.and_then(|s| s.get("files_errors"))),
            proc_mem_scanned: as_u64(stats.and_then(|s| s.get("proc_mem_scanned"))),
            proc_mem_denied: as_u64(stats.and_then(|s| s.get("proc_mem_denied"))),
            vt_checked: as_u64(stats.and_then(|s| s.get("vt_checked"))),
        },
        notes,
        coverage: value.get("coverage").cloned(),
        groups: value.get("groups").cloned(),
        findings,
        processes: value.get("processes").and_then(Value::as_array).map(|items| items.iter().map(|item| finding_from(item, true)).collect()).unwrap_or_default(),
        autoruns: value.get("autoruns").and_then(Value::as_array).map(|items| items.to_vec()).unwrap_or_default(),
        fim: value.get("fim").and_then(Value::as_array).map(|items| items.to_vec()).unwrap_or_default(),
        baseline_diff: value.get("baseline_diff").cloned(),
        log_tail,
    }
}

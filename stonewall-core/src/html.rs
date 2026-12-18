//! F: crate html-рендер отчёта (rc0-микро слайс; НЕ оркестрация run()/collect_* — помечено A-оркестр).
//! Python-контракт: scanner.py render_html/write_report (REPORTS_DIR report_<stamp>.html) — тот же CSS const
//! (html_report.css — копия CSS из scanner.py 1:1, include_str! без runtime-чтения, никакого нового контура),
//! file_card/reasons_html/«Как читать отчёт» (html_how_to_read.ru.html — include_str!), «Все процессы (N)» /
//! «Вся автозагрузка (N)» таблицы.
//!
//! Честно (DEV_PLAN F): секции, чьи данные живут в run()/sc (started/duration/Папка данных, Базы hashdb/rules/
//! vt_checked, coverage_view блоки, group_view, baseline_diff has_baseline, Процессы h2 карточки) НЕ рендерятся —
//! ScanReport их не несёт (coverage Option<Value> json НЕ добавляется — harness gold rc0 не задет; когда run()/sc
//! переедет — большой слайс A-оркестр — html станет полным). rc0 = структура+cards+notes+Как читать+Все процессы
//! (0)/автозагрузка (0) таблицы + live bytes>0 + python-template parity на секциях, которые несёт ScanReport
//! (normalize: заведомо известные A-оркестр дельты title/started/muted/Базы/Покрытие/Группы/baseline/notes).

use std::io::Write;

/// CSS — копия scanner.py CSS const 1:1 (включая ведущий \n и завершающий \n python triple-quote).
pub const HTML_CSS: &str = concat!("\n", include_str!("html_report.css"), "\n");

/// «Как читать отчёт» пункты — копия scanner.py parts 1994-2004 1:1 (без <ul> обёртки; render ставит <ul>).
const HOW_TO_READ_LI: &str = include_str!("html_how_to_read.ru.html");

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
}

fn fmt_thousands(mut n: u64) -> String {
    if n == 0 { return "0".to_string(); }
    let mut out = String::new();
    let mut cnt = 0usize;
    while n > 0 {
        out.push(char::from(b'0' + (n % 10) as u8));
        n /= 10;
        cnt += 1;
        if n > 0 && cnt % 3 == 0 { out.push(' '); }
    }
    out.chars().rev().collect()
}

/// python level(score): >=80 danger/Опасно, >=40 warn/Подозрительно, >=20 info/Стоит проверить, <20 → None (findings-фильтр).
fn finding_cls(score: i64) -> Option<(&'static str, &'static str)> {
    if score >= 80 { Some(("danger", "Опасно")) }
    else if score >= 40 { Some(("warn", "Подозрительно")) }
    else if score >= 20 { Some(("info", "Стоит проверить")) }
    else { None }
}

fn reasons_html(reasons: &[(i64, String)]) -> String {
    let mut items: Vec<(i64, String)> = reasons.iter().map(|(p, t)| (*p, t.clone())).collect();
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    let mut out = String::from("<ul>");
    for (pts, text) in items {
        if pts == 0 { continue; }
        let cls = if pts < 0 { " class=\"minus\"" } else { "" };
        // python: f"−{abs(pts)}" — U+2212 MINUS, не ASCII '-'. Сверено 1:1.
        let sign = if pts > 0 { format!("+{pts}") } else { format!("−{}", pts.unsigned_abs()) };
        let mut li = String::from("<li");
        li.push_str(cls);
        li.push('>');
        let text_esc = html_esc(text.as_str());
        li.push_str(text_esc.as_str());
        li.push_str("<span class='pts'>");
        li.push_str(sign.as_str());
        li.push_str("</span></li>");
        out.push_str(&li);
    }
    out.push_str("</ul>");
    out
}

fn file_card(f: &crate::FileFinding) -> String {
    let (cls, label) = match finding_cls(f.score) { Some(c) => c, None => return String::new() };
    let mut meta: Vec<String> = Vec::new();
    if !f.contexts.is_empty() {
        let mut list = String::from("<b>Где встречается:</b><ul>");
        for c in f.contexts.iter().take(8) { list.push_str(&format!("<li>{}</li>", html_esc(c.as_str()))); }
        if f.contexts.len() > 8 { list.push_str(&format!("<li>…и ещё {}</li>", f.contexts.len() - 8)); }
        list.push_str("</ul>");
        meta.push(list);
    }
    if !f.signature.is_empty() {
        let sig = match f.signature.as_str() {
            "Valid" => "действительная", "NotSigned" => "нет подписи", "HashMismatch" => "повреждена",
            "NotTrusted" => "недоверенная", "UnknownError" => "не удалось проверить", s => s,
        };
        let signer_suffix = if f.signer.is_empty() { String::new() } else { format!(" — {}", html_esc(&f.signer)) };
        meta.push(format!("Подпись: {}{}", html_esc(sig), signer_suffix));
    }
    meta.push(format!("Размер: {} байт", fmt_thousands(f.size)));
    if !f.imphash.is_empty() { meta.push(format!("Imphash: <code>{}</code>", html_esc(&f.imphash))); }
    if !f.sha256.is_empty() {
        meta.push(format!("SHA-256: <code>{}</code> · <a href='https://www.virustotal.com/gui/file/{}' target='_blank'>открыть на VirusTotal</a>", html_esc(&f.sha256), html_esc(&f.sha256)));
    }
    format!("<div class='card {cls}'><span class='badge {cls}'>{label} · {score}</span><span class='path'>{path}</span>{reasons}<div class='meta'>{meta}</div></div>",
            score = f.score, path = html_esc(&f.path), reasons = reasons_html(&f.reasons), meta = meta.join("<br>"))
}

/// F: render_html(&ScanReport) — разделы: head(CSS)/h1/muted/summary tiles/Ограничения notes/
/// Результат|Файлы и записи автозагрузки cards (findings >=20, python findings()-эквивалент)/Как читать отчёт/
/// Все процессы (0)/Вся автозагрузка (0)/footer. Процессы карточки h2 — только при непустых procs (crate: нет —
/// помечено A-оркестр).
pub fn render_html(report: &crate::ScanReport) -> String {
    let mut counts = [0usize, 0usize, 0usize]; // danger/warn/info
    let mut cards: Vec<String> = Vec::new();
    let mut files_sorted: Vec<&crate::FileFinding> = report.files.iter().collect();
    files_sorted.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase())));
    for f in &files_sorted {
        if let Some((cls, _)) = finding_cls(f.score) {
            counts[if cls == "danger" { 0 } else if cls == "warn" { 1 } else { 2 }] += 1;
            cards.push(file_card(f));
        }
    }
    let files_scanned = report.stats.get("files_scanned").and_then(|v| v.as_u64()).unwrap_or(report.files.len() as u64) as usize;
    let mode_label = if report.mode == "full" { "полная проверка дисков" } else { "быстрая проверка" };
    let admin_label = if report.admin { "с правами администратора" } else { "без прав администратора" };
    let mut parts: Vec<String> = Vec::new();
    parts.push(String::from("<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"));
    parts.push(String::from("<meta name='viewport' content='width=device-width,initial-scale=1'>"));
    // A-оркестр честно: started/duration/Папка данных — не в ScanReport (помечено); title статичный (python: sc.started).
    parts.push(format!("<title>Отчёт сканера — stonewall-core F rc0 (started: A-оркестр позже)</title><style>{css}</style></head><body><main>", css = HTML_CSS));
    parts.push(format!("<h1>Отчёт о проверке</h1><div class='muted'>— · {mode_label} · длительность — (crate: помечено A-оркестр) · {admin_label}<br>Папка данных: <span class='path'>— (A-оркестр)</span></div>"));
    parts.push(String::from("<div class='summary'>"));
    parts.push(format!("<div class='tile danger'><b>{danger}</b>Опасно</div>", danger = counts[0]));
    parts.push(format!("<div class='tile warn'><b>{warn}</b>Подозрительно</div>", warn = counts[1]));
    parts.push(format!("<div class='tile info'><b>{info}</b>Стоит проверить</div>", info = counts[2]));
    parts.push(format!("<div class='tile'><b>{n}</b>файлов проверено</div>", n = files_scanned));
    parts.push(String::from("<div class='tile'><b>0</b>процессов</div>"));
    parts.push(String::from("<div class='tile'><b>0</b>записей автозагрузки</div></div>"));
    if !report.notes.is_empty() {
        parts.push(format!("<h2>Ограничения этой проверки</h2><div class='notes'><ul>{}</ul></div>",
            report.notes.iter().map(|n| format!("<li>{}</li>", html_esc(n))).collect::<Vec<_>>().join("")));
    }
    if cards.is_empty() {
        parts.push(String::from("<h2>Результат</h2><div class='ok'>Подозрительного не найдено. Это хороший знак, но не гарантия: сканер не видит руткиты и новые вирусы, которых ещё нет в базах.</div>"));
    } else {
        parts.push(String::from("<h2>Файлы и записи автозагрузки</h2>") + &cards.join(""));
    }
    parts.push(String::from("<h2>Как читать отчёт</h2><ul>"));
    parts.push(HOW_TO_READ_LI.to_string());
    parts.push(String::from("</ul>"));
    parts.push(String::from("<details><summary>Все процессы (0)</summary><table><tr><th>PID</th><th>Имя</th><th>Файл</th><th>Подпись</th><th>Соед.</th></tr></table></details>"));
    parts.push(String::from("<details><summary>Вся автозагрузка (0)</summary><table><tr><th>Где</th><th>Имя</th><th>Команда</th><th>Подпись</th></tr></table></details>"));
    parts.push(String::from("</main></body></html>"));
    parts.join("")
}

/// F: write_report — html рядом с json (crate path кладёт report_<stamp>.html в data_dir/reports; desktop report.rs
/// html_path уже вычислялся из json_path — теперь реально пишется; harness html не сравнивает, json gold rc0 не задет).
pub fn write_report(report: &crate::ScanReport, html_path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = html_path.parent() { if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; } }
    let html = render_html(report);
    let mut f = std::fs::File::create(html_path)?;
    f.write_all(html.as_bytes())?;
    f.flush()?;
    Ok(())
}
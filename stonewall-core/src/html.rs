//! F rc3: crate html-рендер отчёта (rc0 секции carried, rc3 presence-driven sc-секции: title/muted started/duration/Папка данных,
//! Базы line когда stats несёт hashdb/rules/vt_checked, Покрытие/Группы/baseline muted когда coverage/groups/baseline_diff Some;
//! rc3 None пока run()/sc данные не переехали — html станет полным когда sc переедет честно помечено). Процессы/автозагрузка таблицы
//! N реальные rc3 (processess.len()/autoruns.len()) + строки rows (crate full path 63/826 — не артефакт). Json ScanReport поля аддитивно skip_none rc3.
//! НЕ оркестрация run()/collect_* python-контуры — помечено A-оркестр. python template render_html структура 1:1 где данные несут.

use std::io::Write;

/// CSS — копия scanner.py CSS const 1:1 (включая ведущий \n и завершающий \n python triple-quote) через include_str!, без runtime-чтения.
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
        let text_esc = html_esc(&text);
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
        for c in f.contexts.iter().take(8) { list.push_str(&format!("<li>{}</li>", html_esc(c))); }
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
    // python file_card НЕ имеет YARA-строки в meta — crate тоже НЕТ (честно 1:1; yara уже в reasons тексте rc0).
    format!("<div class='card {cls}'><span class='badge {cls}'>{label} · {score}</span><span class='path'>{path}</span>{reasons}<div class='meta'>{meta}</div></div>",
            score = f.score, path = html_esc(&f.path), reasons = reasons_html(&f.reasons), meta = meta.join("<br>"))
}

/// F rc3 + контур 6 rc6: render_html(&ScanReport) — presence-driven секции sc-данных:
/// head/<title>«Отчёт сканера — {started}» (started_at Some → честный reformаt iso→d.m.Y H:M best-effort rc3, else placeholder rc3 честно),
/// h1/muted started · mode · duration (duration_s Some → измеренная full-run rc6 «N с»/«M мин S с», else honest placeholder) · admin · Папка данных,
/// summary tiles (Опасно/Подозрительно/Стоит проверить/файлов проверено counts files_scanned/len, процессов/автозагрузки counts report.processes.len()/autoruns.len() rc3 реальные 63/826 full path не артефакт),
/// Базы line — только если stats несёт hashdb/rules/vt_checked ключи; rc6 full-run: хешей — 1 202 938 (пробел-группировка group_space),
/// правил YARA — 5090, «, обновлены <updated>» из db/info.json, «; на VirusTotal проверено файлов: 0.» (python 1971-1973 1:1; default stats={} → опускается),
/// Покрытие (coverage verdict/mode/admin/blocks li python форма 1:1, блоки в python-порядке rc6) — rc6 full-run Some реально (9 блоков, честные статусы),
/// Группы (group_view li форма) — rc6 full-run Some реально (файлы B3 + процессы max 0/info), baseline muted (has_baseline added/removed python форма 1966) — rc6 full-run Some default has_baseline=false (не рендерится),
/// Ограничения notes rc0 (rc6 note sc-counts), Результат ok / «Файлы и записи автозагрузки» h2+file_card findings>=20 rc0, Как читать li 1:1 rc0,
/// Все процессы (N реальное rc3) таблица rows pid/name/exe/подпись/соединение (yara_csv/regions/bytes честно json не html таблица rc3), Вся автозагрузка (N реальное rc3) rows location/name/command/signer, footer.
pub fn render_html(report: &crate::ScanReport) -> String {
    let mut counts = [0usize, 0usize, 0usize];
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
    let started_show = report.started_at.as_deref().map(|s| {
        if s.len() >= 19 { format!("{}.{}.{} {}:{} (crate rc3)", &s[8..10], &s[5..7], &s[0..4], &s[11..13], &s[14..16]) } else { format!("{s} (crate rc3)") }
    }).unwrap_or_else(|| "— (rc3 A-оркестр: started наполнится когда sc переедет)".to_string());
    let dur_show = report.duration_s.as_deref().unwrap_or("— (rc3 crate-путь длительность не измеряет честно)");
    let data_show = report.data_dir.as_deref().unwrap_or("(rc3 A-оркестр)");
    let title_started = report.started_at.as_deref().unwrap_or("rc3 A-оркестр позже");
    let mut parts: Vec<String> = Vec::new();
    parts.push(String::from("<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"));
    parts.push(String::from("<meta name='viewport' content='width=device-width,initial-scale=1'>"));
    parts.push(format!("<title>Отчёт сканера — {title_started}</title><style>{css}</style></head><body><main>", css = HTML_CSS));
    parts.push(format!("<h1>Отчёт о проверке</h1><div class='muted'>{started_show} · {mode_label} · длительность {dur_show} · {admin_label}<br>Папка данных: <span class='path'>{data_show}</span></div>"));
    parts.push(String::from("<div class='summary'>"));
    parts.push(format!("<div class='tile danger'><b>{danger}</b>Опасно</div>", danger = counts[0]));
    parts.push(format!("<div class='tile warn'><b>{warn}</b>Подозрительно</div>", warn = counts[1]));
    parts.push(format!("<div class='tile info'><b>{info}</b>Стоит проверить</div>", info = counts[2]));
    parts.push(format!("<div class='tile'><b>{n}</b>файлов проверено</div>", n = files_scanned));
    parts.push(format!("<div class='tile'><b>{n}</b>процессов</div>", n = report.processes_all.len()));
    parts.push(format!("<div class='tile'><b>{n}</b>записей автозагрузки</div></div>", n = report.autoruns.len()));
    // Базы строка — presence-driven (hashdb/rules/vt_checked ключи): rc6 crate full-run несёт реальные hashdb/rules/updated/vt_checked;
    // default/paths путь stats={} → строка опускается честно (gold rc3 не задет). Формат python 1971-1973 1:1: хешей с пробел-группировкой,
    // «, обновлены {updated}» когда db/info.json updated есть, «; на VirusTotal проверено файлов: {vt}.».
    let hashdb = report.stats.get("hashdb").or_else(|| report.stats.get("hashes"));
    let rules = report.stats.get("rules");
    if hashdb.is_some() || rules.is_some() || report.stats.contains_key("vt_checked") {
        let h = hashdb.and_then(|v| v.as_u64()).unwrap_or(0);
        let r = rules.and_then(|v| v.as_u64()).unwrap_or(0);
        let vt = report.stats.get("vt_checked").and_then(|v| v.as_u64()).unwrap_or(0);
        let updated = report.stats.get("updated").and_then(|v| v.as_str()).unwrap_or("");
        let upd_html = if updated.is_empty() { String::new() } else { format!(", обновлены {}", html_esc(updated)) };
        parts.push(format!("<div class='muted'>Базы: хешей — {h}, правил YARA — {r}{upd_html}; на VirusTotal проверено файлов: {vt}.</div>", h = crate::group_space(h)));
    }
    // Покрытие — python форма 1:1 когда report.coverage Some (rc6 crate full-run наполняет реально, rc3 default путь None).
    // Порядок блоков как python dict coverage_view (файлы → память → автозагрузка → архивы → FIM → драйверы → YARA-память → VT → права),
    // т.к. serde_json Map без preserve_order сортирует ключи — рендерим в python-порядке, extras после.
    if let Some(cov) = &report.coverage {
        let verdict = cov.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        let cmode = cov.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        let cadm = cov.get("admin").and_then(|v| v.as_bool()).unwrap_or(false);
        let cadm_label = if cadm { "да" } else { "нет" };
        const COV_ORDER: [&str; 9] = [
            "файлы", "память процессов", "автозагрузка", "архивы",
            "FIM host/sethc/utilman/lsass/amsi/drivers",
            "загруженные драйверы (LOLDrivers offline-набор)",
            "память процессов YARA RX/RWX",
            "VT/OpenTIP онлайн", "права",
        ];
        let mut rows_html = String::new();
        if let Some(obj) = cov.get("blocks").and_then(|b| b.as_object()) {
            let mut ordered: Vec<(&str, &serde_json::Value)> = Vec::new();
            for k in COV_ORDER.iter() {
                if let Some(v) = obj.get(*k) { ordered.push((*k, v)); }
            }
            for (k, v) in obj.iter() {
                if !COV_ORDER.contains(&k.as_str()) { ordered.push((k.as_str(), v)); }
            }
            for (k, v) in ordered {
                let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
                let detail = v.get("detail").and_then(|s| s.as_str()).unwrap_or("");
                rows_html.push_str(&format!("<li><b>{}</b> — {}: {}</li>", html_esc(k), html_esc(status), html_esc(detail)));
            }
        }
        parts.push(format!("<div class='summary'><h2>Покрытие этой проверки</h2><p class='muted'>Вердикт покрытия: <b>{verdict}</b> (режим {cmode}, админ: {cadm_label}). Не нашли — не значит не смотрели: каждый блок честно помечен.</p><ul>{rows_html}</ul></div>", verdict = html_esc(verdict)));
    }
    // Группы — python форма group_view li только когда groups Some (rc3 None пока sc не переехал)
    if let Some(grp) = &report.groups {
        if let Some(arr) = grp.as_array() {
            if !arr.is_empty() {
                let rows_html = arr.iter().filter_map(|g| g.as_object()).map(|g| {
                    let kind = g.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let score = g.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
                    let max_level = g.get("max_level").and_then(|v| v.as_str()).unwrap_or("");
                    let count = g.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
                    let sample = g.get("sample").and_then(|v| v.as_str()).unwrap_or("");
                    format!("<li><b>{kind} {name}</b> — max <b>{score}</b> ({max_level}, {count} шт.) — {sample}</li>", kind = html_esc(kind), name = html_esc(name), score = score, max_level = html_esc(max_level), count = count, sample = html_esc(sample))
                }).collect::<Vec<_>>().join("");
                parts.push(format!("<div class='summary'><h2>Группы (max по экземплярам, не сумма)</h2><ul>{rows_html}</ul></div>"));
            }
        }
    }
    // baseline muted python форма 1966-1969 только когда baseline_diff Some && has_baseline true (rc3 None пока sc baseline не переехал)
    if let Some(bd) = &report.baseline_diff {
        if bd.get("has_baseline").and_then(|v| v.as_bool()).unwrap_or(false) {
            let added = bd.get("added").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            let removed = bd.get("removed").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            parts.push(format!("<div class='muted'>Базовая дельта автозагрузки: новых записей — <b>{added}</b>, больше не автозагрузка — <b>{removed}</b> (новая persistence — это WARN-заметка, оценка по правилам остаётся).</div>"));
        }
    }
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
    // Контур 8 rc8: Все процессы (len(processes_all) — python len(sc.procs)) таблица python 2006-2013 1:1:
    // sorted(sc.procs, key=lambda p: p.name.lower()) (stable), строки PID, Имя, Файл, Подпись (signer or "нет подписи"
    // если sig_status=="NotSigned"; skipped/без exe → пусто как pi.file None), Соед. (len(remotes) or '').
    let n_procs = report.processes_all.len();
    let own_pid = std::process::id();
    let proc_skipped = |p: &crate::ProcFinding| -> bool {
        p.pid == 0 || p.pid == 4 || p.pid == own_pid || p.exe.is_empty()
            || matches!(p.name.to_lowercase().as_str(), "system" | "system idle process" | "registry" | "memory compression" | "secure system" | "memcompression")
    };
    let mut procs_sorted: Vec<&crate::ProcFinding> = report.processes_all.iter().collect();
    procs_sorted.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    let mut procs_rows = String::from("<tr><th>PID</th><th>Имя</th><th>Файл</th><th>Подпись</th><th>Соед.</th></tr>");
    for p in procs_sorted {
        let signer = if proc_skipped(p) {
            String::new()
        } else if !p.signer.is_empty() {
            html_esc(&p.signer)
        } else if p.sig_status == "NotSigned" {
            "нет подписи".to_string()
        } else {
            String::new()
        };
        let rem = if p.remotes.is_empty() { String::new() } else { p.remotes.len().to_string() };
        procs_rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td class='path'>{}</td><td>{}</td><td>{}</td></tr>",
            p.pid, html_esc(&p.name), html_esc(&p.exe), signer, rem));
    }
    parts.push(format!("<details><summary>Все процессы ({n_procs})</summary><table>{procs_rows}</table></details>"));
    // Вся автозагрузка (N реальное rc3) rows [location,name,command,signer]
    let n_autoruns = report.autoruns.len();
    let mut autoruns_rows = String::from("<tr><th>Где</th><th>Имя</th><th>Команда</th><th>Подпись</th></tr>");
    for row in &report.autoruns {
        let loc = row.get(0).map(|s| html_esc(s)).unwrap_or_default();
        let name = row.get(1).map(|s| html_esc(s)).unwrap_or_default();
        let cmd = row.get(2).map(|s| html_esc(s)).unwrap_or_default();
        let signer = row.get(3).map(|s| html_esc(s)).unwrap_or_default();
        autoruns_rows.push_str(&format!("<tr><td>{loc}</td><td>{name}</td><td class='path'>{cmd}</td><td>{signer}</td></tr>"));
    }
    parts.push(format!("<details><summary>Вся автозагрузка ({n_autoruns})</summary><table>{autoruns_rows}</table></details>"));
    parts.push(String::from("</main></body></html>"));
    parts.join("")
}

/// F rc0: write_report — html рядом с json (crate path кладёт report_<stamp>.html в data_dir/reports, desktop report.rs html_path
/// уже вычислялся из json_path — теперь реально пишется; harness html не сравнивает, json gold не задет rc0).
pub fn write_report(report: &crate::ScanReport, html_path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = html_path.parent() { if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; } }
    let html = render_html(report);
    let mut f = std::fs::File::create(html_path)?;
    f.write_all(html.as_bytes())?;
    f.flush()?;
    Ok(())
}
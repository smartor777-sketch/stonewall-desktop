# StoneWall Desktop — прогресс проекта

Версия: **0.3.7**. Репозиторий: `smartor777-sketch/stonewall-desktop` (main).
Обновляется по мере выполнения работ. Полный план: [docs/DEV_PLAN.md](docs/DEV_PLAN.md).

Легенда: ✅ готово · 🟡 частично · ❌ не начато · ⏳ в работе

---

## Этапы плана (DEV_PLAN)

### Этап 0. Подготовка
- [x] Vendored `scanner/stonewall_scanner/`, pinned upstream commit в `scanner/UPSTREAM.md`
- [x] Своя папка данных `%LOCALAPPDATA%\stonewall-desktop` (override `STONEWALL_HOME` → `STONEWALL_SCANNER_HOME`)
- [ ] Golden-тесты: эталонные JSON/HTML-отчёты на контрольном наборе (EICAR, безопасные `.exe`/`.ps1`, `--fast --offline --no-vt`)
- [ ] Зафиксировать требуемую версию Python: 3.10+ x64 (приоритет `py -3-64`)

### Этап 1. Минимальный Tauri-каркас
- [x] Tauri v2, `withGlobalTauri`, `core:default`
- [x] Команды Rust: `scanner_status`, статус UI, вкладки, i18n ru/en, тема, no-console
- [x] Обработка отсутствия сканера: понятное сообщение вместо падения

### Этап 2. Инсталлятор и setup-мастер Python
- [x] Детекция Python `py -3-64` → PATH → известные папки
- [x] `install_scanner` ставит только `yara-python psutil pefile`
- [x] Детекция/сохранение ключей (VT, abuse.ch, OpenTIP), атомарная запись `config.json`
- [ ] Тихий установщик Python (silent installer) — не делаем; есть кнопка «Скачать Python»

### Этап 3. Запуск сканера из GUI
- [x] `scan(options)` async + `spawn_blocking`, `CREATE_NO_WINDOW`, `PYTHONPATH`, `STONEWALL_SCANNER_HOME`
- [x] `scan://log` (стриминг stdout/stderr), `cancel_scan` (kill дерева процессов)
- [x] Чтение свежего JSON-отчёта по завершении, структура + exit code в UI
- [x] Кнопки «Быстрая»/«Полная» (`--fast`/`--full`)
- [ ] `scan://status`, реальное время/прогресс (сейчас только сырые логи, прогресс-бара нет)

### Этап 4. Отчёт в интерфейсе
- [x] Десериализация JSON в Rust (`report.rs`): path, level, score, reasons, signature, hash, VT-ссылка, контекст, источники
- [x] Карточки находок с баллами + смягчающие признаки
- [x] Сводка (counts: danger/warn/info, files_scanned, proc_mem, vt_checked)
- [x] Кнопка «Открыть полный HTML-отчёт»
- [x] **Сортировка находок** (по опасности/баллу, по пути А→Я/Я→А; сохраняется в localStorage)
- [x] **Фильтр-чипы по уровню** (Все / Опасно / Подозрительно / Стоит проверить, со счётчиками)
- [x] **Поиск по пути** (подстрока без учёта регистра, комбинируется с фильтром и сортировкой)
- [ ] Полные списки автозагрузки/процессов в UI (сейчас только находки со score)
- [ ] Свёрнутые списки процессов и автозагрузки

### Этап 5. Базы, ключи, настройки
- [x] «Обновить базы» → `update_db` (async)
- [x] Поля API-ключей, сохранение через `save_key` (atomic tmp+rename, не в логах)
- [x] `open_external` (только https), открытие страницы загрузки Python
- [ ] Отображение даты/версии баз и предупреждение «базы не обновлялись N дней»
- [ ] Переключатели `--offline`, `--no-vt`, `--no-memory`, `--vt-limit` в UI (структура ScanOptions готова, кнопки не выведены)
- [ ] Кнопка `selftest` (EICAR)

### Этап 6. Карантин
- [ ] `quarantine list / add / restore / delete` в отдельном разделе
- [ ] Диалоги подтверждения на add/delete, чекбокс `--kill` выключен по умолчанию
- [ ] Никаких автоматических удалений из GUI

### Этап 7. Права и безопасность
- [ ] Helper `stonewall-elevate.exe` (requireAdministrator), GUI не elevated
- [ ] Проверка: GUI не добавляет сетевых обращений сверх трёх из README
- [ ] Логи GUI в `%LOCALAPPDATA%\StoneWall Desktop\logs`, без ключей

### Этап 8. Упаковка и доставка
- [ ] NSIS/MSI-бандл, иконка, ярлык, лицензии MIT + PSF
- [ ] Tauri updater / ручная загрузка с GitHub Releases
- [ ] Подпись кода (SmartScreen)
- [ ] Инструкция «добавить папку db в исключения антивируса»

### Этап 9. Тестирование
- [ ] Golden-тесты (сравнение JSON-отчётов, исключая время/пути)
- [ ] Матрица: Windows 10/11 × Python отсутствует/32-bit/<3.10/сломанный pip × ключи × сеть × admin
- [ ] Smoke-тест инсталлятора на чистой VM перед релизом

---

## Оптимизация алгоритма проверки (раздел 8 DEV_PLAN)

Исследование: 17.12.2026, см. `docs/DEV_PLAN.md` §8.

| # | Пункт | Статус | Где |
|---|---|---|---|
| 1 | Short-circuit по known-bad хешу: совпал hashdb → пропустить YARA | ✅ сделано 17.12.2026 | `scanner/stonewall_scanner/scanner.py` `scan_one` |
| 2 | Early exit YARA: `break` после совпадения со score ≥ 100 | ✅ сделано 17.12.2026 | там же (тот же цикл) |
| 3 | Кэш вердиктов `sha256 → verdict + TTL` + индекс путей (mtime/size → sha256) | ✅ сделано 17.12.2026 | `scanner/stonewall_scanner/verdict_cache.py` + `scanner.py` (`scan_one`, `run`, `--clear-cache`) |
| 4 | Кэш VT-запросов на 7 дней | ❌ не начато | — |
| 5 | YARA-X | ✱ перенесено: живёт в Rust-коре (`yara-x` крейт, cargo), не pip — до порта остаётся yara-python; см. §7 | — |
| 6 | imphash для PE + база known-bad imphash | ✅ сделано 17.12.2026 | `scanner/stonewall_scanner/imphash_db.py` + `scanner.py` (`imphash_of`, `entropy_check`, learn при score≥100) + `report.rs`/`main.js` карточки + `bases --json imphashes: N` |
| 7 | Инкремент (stat/mtime-индекс папок + `--incremental`, desktop шлёт всегда; USN journal — follow-up) | ✅ сделано 17.12.2026 | `scanner/stonewall_scanner/verdict_cache.py` (dirs) + `scanner.py` (`collect_files`) + `scan.rs`/`main.js` флажок + счётчики `dirs_*` |
| 8 | ML-сигнал (EMBER/LightGBM) только как балл, не вердикт | ❌ не начато | — |

---

## Недавние изменения

- **18.12.2026** — Rust-слайсы: #1 bases-parity rc0 (stonewall-core-bases --json == python bases --json), #2 hash-contains parity rc0 (hashes.bin двоичный поиск), #2.5 scan-path dispatch+contract rc0 (stonewall-core scan fixture-паритет diff`ом, desktop --engine-bases py default ui select #scanEngine готов, exe smoke 20s rc0), #3 imphash DB-слой rc0 + #3b imphash-VALUE rc0 (pefile канон в lib: strip ext/comma-join/desc rva2off фикс; bin --imphash-of file-key, harness rc0 после value-set сравнения). python-gold subprocess scope rc0 (gold files=3 fixture). Harness imphash-compute-case rc1 косметики (значения равны) — micro-todo. cargo stonewall-core дефолт чисто после autobins=false. DEV_PLAN §7 slice-очки 1/2/2.5/3/3b честно [x].
- **17.12.2026** — Rust-слайс #2.5/#3 (scan-путь под --engine rust + imphash DB-паритет): stonewall-core/scan бинарь (walk+ошибки+sha/imphash pefile-канон частично+json-отчёт, --imphash-of/--contains), desktop scan.rs engine dispatch за engine_bases+ScanOptions.engine (py дефолт без смены поведения), harness scan_parity+imphash-compute cases, .gitignore scratch. Открыто RED со статусом честно: imphash-VALUE паритет pefile канона (#3b микро-кейс), scan-parity фикстура-scope subprocess маппинг путей (harness placeholder) — помечены DEV_PLAN todo; v5+bases/hash/imphash-db parity rc0, cargo desktop чисто.
- **17.12.2026** — Интеграция не кусочным способом: desktop check_bases(engine) (env STONEWALL_BASES_ENGINE/необяз. аргумент, py — без изменения UI-поведения; rust — вызов stonewall-core-bases --json с тем же JSON-контрактом, фолбэк на python-зонд с заметкой), поиск бинаря env/рядом с exe/repo target; BasesAvailability.imphashes_count в desktop-struct; ScanOptions.engine_bases (крючок слайса 2.5, дефолт py, allow(dead_code) пока не прочитан); harness: stats в golden-нормализации (счётчики зависят от прогрева кэша — не контракт). Проверка: cargo check desktop чисто, 4 harness-кейса rc=0.
- **17.12.2026** — Rust-слайс #3: imphash DB-слой паритет stonewall-core::imphashes_contains (set-сёмaнтика, lowercase, общий imphashes.txt) + CLI --imphash-contains + harness-кейс imphash-contains-parity (rc=0 python==rust); pefile→object алгоритм imphash — #3b внутри scan-слайса (не трогаем сейчас).
- **17.12.2026** — Rust-слайс #1 (strangler §7): crate `stonewall-core` (lib `stonewall_core` + bin `stonewall-core-bases`), bases-parity контракт (JSON один в один с Python `bases --json`: hashdb/rules/imphashes/updated/detail), harness `tests/golden/` дополнен кейсом `bases-parity` (`--generate` python-база, `--diff`: python==rust, self-check 0); `--paths-only` детерминизм скана в CLI. `cargo build` чисто, `cargo check` desktop чисто.
- **17.12.2026** — Golden-контракт `tests/golden/` (`run.py` + README): контролируемый набор (EICAR/signed exe/double-ext `.exe`/`.ps1`), `--paths-only` детерминизм в сканере, нормализация времени/путей, JSON против gold дифф + идемпотентный `--self-check` (0). DEV_PLAN §7: strangler-переход на Rust (strangler через JSON-контракт, `--engine py|rust`, YARA-x один раз крейтом — не pip), §8: imphash #6 и USN #7 (stat/mtime-прунинг `dirs`-индекса + `--incremental`; USN-journal read → follow-up) помечены ✅.
- **17.12.2026** — imphash (п.6 очереди): `scanner/stonewall_scanner/imphash_db.py` + `scanner.py` (imphash_of в deep-проверке, +25 при совпадении, автозаполнение при score>=100), поле imphash в отчёте/карточках (`report.rs`, `main.js`, `imphash` в локалях), счётчик в `bases --json`. Прогон на копии python.exe с двойным расширением: imphash считается и доходит до JSON-отчёта.
- **17.12.2026** — Диагностика запуска: «127.0.0.1 отказано в подключении» / «процесс закрывается сразу» — причина была в залоченном устаревшем `src-tauri\target\debug\stonewall-desktop.exe` (старый процесс держал файл, `cargo` не мог пересобрать; dev-сервер запускал осиротевший бинарник со старым конфигом и devUrl 127.0.0.1). Решение: убивать зависшие процессы (делает `start-dev.cmd`), пересобрать (`cargo build` чисто, exe жив ≥12с). В `main.rs` добавлены тихие диаг-хуки (`%TEMP%\sw-diag-panic.txt`, `sw-diag-run-err.txt` — пишутся только при панике/ошибке). Запуск dev — `start-dev.cmd` / `npm run dev`; ярлык на debug exe — не использовать. Заголовок окна «StoneWall Desktop v0.3.7».
- **17.12.2026** — Удобства: (1) во время проверки строка статуса показывает таймер «Идёт проверка… · 1:23»; (2) «Обновить статус» в разделе Статус проверяет доступность баз по API (настоящая загрузка хешей + правил через `stonewall_scanner bases --json`), а не только наличие ключей/папки — строка «Обновление баз» теперь «1 201 804 хешей, 5 090 правил · обновлены 17.12.2026 · проверено по API: OK»; (3) кнопка «Проверка памяти» — самый быстрый режим (только память процессов, `--memory-only` в сканере + описание в «помощи» по режимам). `src/main.js`, `src/index.html`, `src/locales/ru|en.js`, `scanner/cli.py`, `scanner/scanner.py`, `src-tauri/src/scan.rs|setup.rs|main.rs`.
- **17.12.2026** — Версия сборки в заголовке: окно «StoneWall Desktop v{CARGO_PKG_VERSION}» (Rust `.setup`), заголовок вкладки синхронизируется с `scanner_status.appVersion` (работает и в демо-режиме). `src-tauri/src/main.rs`, `src/main.js`.
- **17.12.2026** — Сортировка находок (4 режима, persist в localStorage), фильтр-чипы по уровню, поиск по пути (без учёта регистра, комбинируется). `src/main.js`, `src/index.html`, `src/styles.css`, переводы ru/en; `docs/DEV_PLAN.md` §4 обновлён; создан `PROGRESS.md`.
- **17.12.2026** — Оптимизация №1+2: short-circuit по known-bad хешу (YARA не гоняется на файлах из базы вредоносов) и early exit после критичного правила (score ≥ 100). `scanner/stonewall_scanner/scanner.py`.
- **17.12.2026** — Переименование пакета сканера `glassbox_antivirus` → `stonewall_scanner`: папка, модуль, CLI, User-Agent, env `STONEWALL_SCANNER_HOME`, Rust-мост, доки; в README/UPSTREAM оставлены только ссылки на upstream-проект glassbox-antivirus как происхождение.
- **17.12.2026** — Исследование алгоритма проверки, записано в `docs/DEV_PLAN.md` §8.
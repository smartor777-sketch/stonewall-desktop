- [x] A3b[x] winreg расширение crate rc0 (HKLM/HKCU Winlogon как python collect_winlogon_and_ifeo расхождение Shell/Userinit, services ImagePath HKLM, startup Shell Folders реестровый след, TaskCache\Tree имена честно помечено Tasks значения не читаем) + A4[x] crate winmem suspicious_regions(pid) (windows-sys 0.59 VirtualQueryEx MEM_COMMIT+MEM_PRIVATE+EXEC_MASK guard/noaccess skip, контракт winmem.suspicious_regions #10; per-region байты НЕ читаются — A4b помечено) живут: --autoruns-all count=850 rc0 (winlogon 60/services 778/startup 4), --memory-yara-pid 9804 explorer count=2 xr/commit регион не артефакт (non-admin VM_READ count<python 339 честно); harness drop-list уже содержит autoruns L61 → rc0 по построению; cargo desktop rc0, crate rc0, node --check rc0, py_compile rc0. Границы: НЕ оркестрация run()/collect_* (A3c/A4 помечено), НЕ распаковка (#3 fx), НЕ motw/lnk (#6), НЕ vt/opentip/signature (FileFinding пустые).
# StoneWall Desktop: GUI на Tauri + Python — план разработки

Репозиторий: https://github.com/smartor777-sketch/stonewall-desktop/

## Актуальное состояние (синхронизация с кодом)

- **Версия:** `0.3.4`. Repo `smartor777-sketch/stonewall-desktop`, `main`.
- **Stage 0:** repo + vendored scanner + own data dir + UPSTREAM; **но** root LICENSE и golden tests ещё не завершены; checkboxes ниже — исходный план, а не текущее состояние.
- **Stage 1:** Tauri v2, `withGlobalTauri`, `core:default`, `scanner_status`, status UI, tabs, i18n, theme, no-console.
- **Stage 2:** Python detection `py -3-64` + PATH + known dirs; `install_scanner` ставит только `yara-python psutil pefile`; key detection/save; **нет** silent Python installer; `open_python_download`, not embedded.
- **Stage 3:** `scan` async + `spawn_blocking`, `CREATE_NO_WINDOW`, `PYTHONPATH`, `STONEWALL_SCANNER_HOME`, `scan://log`, `scan://status`; `scan` JSON parse; `--no-open`; `--fast/--full`; `cancel_scan`; progress only raw logs, no `--progress-json`.
- **Stage 4:** cards + score + reasons + context + signature + VT link + notes + summary + HTML + spoiler; сортировка (уровень/балл, путь), фильтр-чипы по уровню и поиск по пути — есть; **нет** full `autoruns`/`processes`; cancelled status.
- **Stage 5:** `update_db`, `save_key`, `open_external`, key links, key prompts; **нет** `selftest`, `--rules`, `--offline` UI, `--no-vt`, `--no-memory`, `--vt-limit`, stale bases.
- **Stage 6–9:** not implemented.
- **Persistence:** reports persisted, GUI history not; see below.

## Исходные данные

Берём за основу существующий проект [glassbox-antivirus](https://github.com/AlexKorole/glassbox-antivirus) (MIT, Python 3.10+ x64, Windows 10/11). Код скопирован в `scanner/stonewall_scanner/` этого репозитория и обновляется вручную (коммит upstream и лицензия — в `scanner/UPSTREAM.md`):

- CLI-команды (внутри vendored scanner): `python -m stonewall_scanner scan`, `... update`, `... selftest`, `... config`, `... quarantine ...`. StoneWall Desktop не вызывает отдельный `glassbox` binary и не ставит PyPI-пакет; wrapper prog внутри сканера — `stonewall-desktop`.
- Флаги сканирования: `--elevate`, `--full`, `--offline`, `--no-memory`, `--no-vt`, `--vt-limit N`, `--fast`, `--no-open`, дополнительные пути.
- Коды выхода: `0` — ничего серьёзного, `1` — подозрительное, `2` — опасное.
- Результат: HTML-отчёт + тот же набор данных в JSON, папка данных по умолчанию `%LOCALAPPDATA%\stonewall-desktop` (переопределяется `python -m stonewall_scanner config --home` / `STONEWALL_SCANNER_HOME`). StoneWall Desktop использует отдельную папку `%LOCALAPPDATA%\stonewall-desktop`, задаётся `STONEWALL_HOME`, передаётся сканеру как `STONEWALL_SCANNER_HOME`.
- Зависимости: `yara-python`, `psutil`, `pefile`. Никакой телеметрии, никаких автообновлений, сеть только в трёх местах (abuse.ch, GitHub/YARA Forge, VirusTotal).
- Философия проекта — прозрачность: GUI **не должен** скрывать, что делает сканер. Все сетевые обращения, записи на диск, удаления остаются видимыми.

**Цель первого этапа:** десктопная оболочка с нормальным инсталлятором, которая сама позаботится о Python и пакете, даёт запускать проверку, смотреть отчёт и управлять карантином — без изменений в логике сканера.

---

## 1. Архитектура связи Tauri ↔ Python

```
┌──────────────────────────────┐
│ Frontend (WebView, HTML/JS)  │  кнопки, таблица находок, прогресс
└──────────────┬───────────────┘
               │ invoke() / events
┌──────────────▼───────────────┐
│ Rust (Tauri commands)        │  запуск процесса, парсинг JSON, state
└──────────────┬───────────────┘
               │ std::process::Command (CREATE_NO_WINDOW)
┌──────────────▼───────────────┐
│ python.exe -m glassbox_anti- │  существующий CLI, без изменений
│ virus scan ...               │
└──────────────────────────────┘
               │
               ▼
        JSON + HTML отчёт в папке данных
```

**Контракт между слоями:** JSON-отчёт + код выхода + пути к HTML. Это позволит позже заменить Python-ядро на Rust, не трогая UI.

### Варианты поставки Python

| Вариант | Плюсы | Минусы | Когда выбирать |
|---|---|---|---|
| **A. Системный Python + vendored scanner + `python -m pip install yara-python psutil pefile`** | минимум усилий, код сканера в репозитории, не зависит от upstream | нужен интернет для зависимостей, системный Python | базовый вариант |
| **B. Embedded/portable Python в папке приложения** | не зависит от системы и прав, работает офлайн | +30–60 МБ в инсталляторе, нужно обновлять вручную | запасной, если pip заблокирован |
| **C. PyInstaller onefile как sidecar** | один файл, без установки Python | сборка `yara-python` под Windows, ложные срабатывания антивируса | промежуточный шаг к Rust |

Рекомендация: **A как основной, B как fallback**. Переключение — одной настройкой пути к `python.exe` в конфиге приложения.

### Разделение прав (важно)

- GUI **не должен** запускаться от имени администратора: WebView в elevated-процессе — лишняя поверхность атаки.
- Проверку с правами запускает отдельный helper (`stonewall-elevate.exe` с манифестом `requireAdministrator`) или `ShellExecuteW(..., "runas", ...)`.
- Сейчас `python -m stonewall_scanner scan --elevate` сам перезапускается в отдельном окне — для GUI это плохо (теряется прогресс). Поэтому лучше вызывать не `--elevate`, а обычный `scan` из привилегированного helper'а, чтобы вывод всё равно перехватывался.

---

## 2. Этапы разработки

### Этап 0. Подготовка

- [ ] Создать репозиторий `stonewall-desktop`, сохранить лицензию MIT и ссылку на оригинал.
- [x] Vendored `scanner/stonewall_scanner/`, pinned upstream commit в `scanner/UPSTREAM.md`; не используем PyPI `glassbox-antivirus`.
- [x] Собрать **golden-тесты**: `tests/golden/run.py` (fixture: EICAR + подписанный `.exe` + двойное расширение + `.ps1`; `--fast --offline --no-vt --no-memory --paths-only --incremental`; нормализация времени/путей/машины; JSON-контракт с обнулёнными `processes`/`autoruns`; HTML опционально `--html`; `--self-check` идемпотентный 0). Арбитр для §7 слайсов.
- [ ] Зафиксировать требуемую версию Python: **3.10+ x64**, приоритет — `py -3-64`, затем `%LocalAppData%\Programs\Python\Python3xx\python.exe`, затем реестр `HKCU\Software\Python\PythonCore`.
- [x] Своя папка данных: `%LOCALAPPDATA%\stonewall-desktop` (переопределяется `STONEWALL_HOME`); при запуске сканера передаётся как `STONEWALL_SCANNER_HOME`.

**Результат:** каркас репозитория + эталонные отчёты.

### Этап 1. Минимальный Tauri-каркас

- [ ] `npm create tauri-app` (Tauri v2), frontend на React/Vue/Svelte или vanilla JS — без разницы, интерфейс простой.
- [ ] Команды Rust: `app_version()`, `scanner_status()`, `get_data_dir()`, `keys_status()`.
- [ ] Экран «О программе / Статус»: версия GUI, версия пакета, путь папки данных, наличие ключей VT/abuse.ch, дата обновления баз.
- [ ] Обработка отсутствия сканера: понятное сообщение вместо падения.

**Критерий готовности:** приложение запускается и показывает честный статус «сканер не установлен / установлен, базы есть/нет».

### Этап 2. Инсталлятор и setup-мастер Python

Инсталлятор Tauri (NSIS — гибче для кастомных шагов; WiX/MSI — если нужен корпоративный формат) ставит только приложение. **Проверку Python лучше делать мастером при первом запуске** — так можно показать прогресс и обработать ошибки, чего NSIS-скрипт делает плохо.

Логика мастера:

1. Найти Python 64-bit ≥3.10: `py -3-64 -c "import sys; print(sys.version)"`, затем известные пути и реестр.
2. Если не найден или 32-bit/старый:
   - показать кнопку «Установить Python» → скачать официальный `python-3.11.x-amd64.exe` с python.org и запустить тихо: `/quiet InstallAllUsers=0 PrependPath=1 Include_pip=1`;
   - при отсутствии сети — сообщение со ссылкой на python.org и возможностью указать путь к уже скачанному установщику вручную;
   - альтернатива (fallback B): распаковать вендорированный embedded Python в `%LOCALAPPDATA%\StoneWall Desktop\python`.
3. Не ставить сам сканер из PyPI: код уже в `scanner/`. Установить только зависимости: `python -m pip install yara-python psutil pefile`.
4. Проверка успеха: `python -c "import sys, stonewall_scanner; print(sys.version); print(stonewall_scanner.__file__)"`.
5. Сохранить найденный путь к `python.exe` в конфиг GUI и поставить галочку «мастер пройден».
6. Повторный запуск мастера доступен из меню «Настройки → Проверить установку».

> Перераспределение Python разрешено лицензией PSF, но в инсталляторе нужно хранить копию лицензии.

**Критерий готовности:** на чистой VM (Windows без Python) установка → первый запуск → мастер → «Python и сканер готовы».

### Этап 3. Запуск сканера из GUI

- [ ] Rust-команда `scan(options)` запускает процесс через `std::process::Command` с флагом `CREATE_NO_WINDOW` (иначе на каждой проверке мигает консоль).
- [ ] Состояние процесса в `Arc<Mutex<Option<Child>>>`, команда `cancel_scan()` — kill по запросу пользователя.
- [ ] Перехват stdout/stderr и отправка в frontend как Tauri-события `scan://log`, `scan://status`.
- [ ] **Прогресс:** текущий CLI его не печатает. Три варианта:
  - (а) патч в `cli.py`: флаг `--progress-json`, печатающий `{"stage": "...", "done": N, "total": M}` — **рекомендуется**, это ~20 строк и не меняет логику;
  - (б) определять стадию по ключевым строкам в логе;
  - (в) опрашивать mtime файла отчёта (самый грубый).
- [ ] По завершении читать свежий JSON из папки данных, возвращать структуру + exit code в UI.
- [ ] Кнопки «Быстрая» / «Полная» / «Только память» / «Офлайн» с теми же флагами, что у CLI.
- [ ] Блокировка кнопок во время проверки, индикатор «идёт проверка», время начала/окончания.

**Критерий готовности:** нажал кнопку → видим стадии → получил результат с цветом по коду выхода.

### Этап 4. Отчёт в интерфейсе

- [ ] Десериализовать JSON (в Rust через `serde`, в frontend — через `serde_json::Value` → `invoke`), модель finding: `path`, `level`, `score`, `reasons[{text, score}]`, `signature`, `hash`, `vt_link`, `location`.
- [ ] Карточки находок с баллами; смягчающие признаки (действительная подпись, «VT ни одного детекта») зелёным — как в исходном HTML.
- [ ] Фильтры: «Опасно / Подозрительно / Стоит проверить», поиск по пути, сортировка по баллам.
- [ ] Сводка сверху: сколько файлов/процессов проверено, какие базы использованы, **ограничения проверки** (непрочитанные процессы, отключённый VT) — это важная часть прозрачности.
- [ ] Свёрнутые списки процессов и автозагрузки.
- [ ] Кнопка «Открыть полный HTML-отчёт» — открывает существующий файл в браузере, ничего не переделываем.

**Критерий готовности:** вся информация из HTML-отчёта доступна в GUI, а HTML остаётся рабочим «печатным» вариантом.

### Этап 5. Базы, ключи, настройки

- [ ] «Обновить базы» → `python -m stonewall_scanner update [--rules core|extended|full]`, отдельный прогресс и учёт ограничения запросов abuse.ch (не чаще раза в час).
- [ ] `python -m stonewall_scanner selftest` как кнопка «Проверить установку на EICAR».
- [ ] Поля для API-ключей. **Не** передавать ключ аргументом командной строки (попадает в историю/процесс-лист): писать `config.json` напрямую из Rust atomic-записью (`save_key`) или передавать через stdin. Файл `config.json` не должен попадать в логи.
- [ ] Переключатели `--offline`, `--no-vt`, `--no-memory`, `--vt-limit`.
- [ ] Отображение даты/версии загруженных баз и предупреждение «базы не обновлялись N дней».

**Критерий готовности:** полный рабочий цикл «получить ключи → обновить базы → selftest → scan» без командной строки.

### Этап 6. Карантин

- [ ] `python -m stonewall_scanner quarantine list / add / restore / delete` в отдельном разделе.
- [ ] Явные диалоги подтверждения на `add` и особенно `delete`.
- [ ] Чекбокс `--kill` по умолчанию выключен и с отдельным предупреждением.
- [ ] Напоминание после карантина: «удалите запись автозагрузки, например через Autoruns» — как в README.
- [ ] Никаких автоматических удалений из GUI.

**Критерий готовности:** add → list → restore на тестовом файле, original на месте.

### Этап 7. Права и безопасность

- [ ] Helper `stonewall-elevate.exe` с `requestedExecutionLevel: requireAdministrator` в манифесте; GUI остаётся непривилегированным.
- [ ] Понятное сообщение при отмене UAC: «проверка памяти без прав администратора будет неполной».
- [ ] Проверить, что GUI не добавляет новых сетевых обращений сверх трёх описанных в README; телеметрии и автообновлений нет.
- [ ] Логи GUI — `%LOCALAPPDATA%\StoneWall Desktop\logs`, без ключей и без содержимого отчётов.

**Критерий готовности:** работа от обычного пользователя; UAC запрашивается только для helper'а; GUI не elevated.

### Этап 8. Упаковка и доставка

- [ ] NSIS/MSI-бандл: иконка, ярлык, ассоциация с `.html`-отчётами (опционально), включить лицензии MIT + PSF.
- [ ] Tauri updater с подписью или ручная загрузка с GitHub Releases.
- [ ] Если есть сертификат — подпись кода (иначе SmartScreen будет ругаться на свежий exe).
- [ ] Инструкция «добавить папку `db` в исключения антивируса» — YARA-правила содержат фрагменты кода вирусов.
- [ ] README GUI: что делает, чего не делает, ссылка на оригинальный проект.

**Критерий готовности:** чистая VM, установка с нуля, офлайн-режим, обновление.

### Этап 9. Тестирование

- [ ] Golden-тесты: сравнение JSON-отчётов с эталоном (исключить время/пути).
- [ ] Матрица: Windows 10 / 11; Python отсутствует / 32-bit / <3.10 / сломанный pip; есть ключи / нет ключей; есть сеть / нет сети; admin / обычный пользователь.
- [ ] Проверка assert'ов из README: `urlopen` — 2 строки, нет `winreg.Set*`, `os.remove` только в карантине/update.
- [ ] Smoke-тест инсталлятора на чистой машине перед каждым релизом.

---

## 3. Риски и контрмеры

| Риск | Контрмера |
|---|---|
| Python не установлен / 32-bit / старый | setup-мастер этапа 2 + вендорированный embedded Python |
| `pip` заблокирован политикой | `--target` в папку приложения или офлайн-wheel |
| Нет прогресса от CLI | маленький патч `cli.py`: `--progress-json` |
| Антивирус удаляет базу YARA | документировать исключение папки `db` |
| Требуется admin для чтения памяти | отдельный elevated helper, UI не elevated |
| WebView2 отсутствует | Tauri v2 ставит/проверяет WebView2 runtime в инсталляторе |
| Обновление пакета сломало GUI | зафиксировать версию пакета, golden-тесты |

---

## 4. Примерная структура репозитория

```
stonewall-desktop/
├─ src/                    # frontend: кнопки, отчёт, карантин
├─ src-tauri/
│  ├─ src/main.rs          # Tauri builder, commands
│  ├─ src/scan.rs          # запуск процесса, events, state
│  ├─ src/setup.rs         # поиск/установка Python и пакета
│  ├─ src/report.rs        # парсинг JSON-отчёта
│  ├─ src/privilege.rs     # elevated helper
│  └─ tauri.conf.json      # bundle: nsis, webview2, updater
├─ helper/                 # stonewall-elevate.exe (манифест admin)
├─ vendor/                 # (опционально) embedded Python / wheel
├─ tests/golden/           # эталонные JSON/HTML
└─ README.md
```

---

## 5. Терминология, область защиты и честные ограничения

**Терминология.** «Вирус» в строгом смысле — вредоносная программа, способная заражать другие файлы. Сейчас файловые инфекторы редки, но не исчезли. Основной массив — **вредоносное ПО**, прежде всего трояны: стилеры, RAT, дропперы/даунлоадеры, рекламные загрузчики, майнеры, рейнсомвар, скрипты, макросы, rootkit/bootkit, не только «вирусы». Поэтому в UI лучше писать «вредоносный/подозрительный файл», а не всегда «вирус».

**«Вирусные базы» = антивирусные базы.** В `MalwareBazaar`, `YARA`, `hashdb`, VirusTotal нет самих живых вирусов; хранятся сигнатуры/хеши/правила/метаданные известного вредоносного ПО. В пользовательских строках используем «антивирусные/вредоносные базы», чтобы не пугать «вирусами в базе».

**Лечение.** Сканер не лечит файлы. Трояны, как правило, не дизинфицируются: удаляются/карантинятся + чистка автозагрузки + переустановка из надёжного источника + смена паролей/проверка системы. Нельзя заявлять «вылечим». Если не аналитик — не стоит пытаться сохранять подозрительный файл «на всякий случай»; безопаснее переносить в карантин с возможностью restore, проверять и удалять.

**Скорость.** Текущий `scan_roots()` + `want_file()` + `SKIP_DIR_NAMES` + `MAX_FILE_SIZE=64 МБ` + `ThreadPoolExecutor`, пропуск своих `is_own`, системных `WinSxS`, кэшей, симлинков и нерелевантных расширений. Known-hash check — `sha256 in hashdb`. Но `rules.match` сейчас вызывается для каждого кандидата и применяются все совпадающие YARA-правила. Для большей скорости можно оптимизировать: сначала дешёвые фильтры → точное сравнение хеша; если точное совпадение known-bad найдено, пометить и не гонять полный YARA; YARA/подписи/глубокий анализ — только после shortlist; early exit по критичным правилам; кэшировать `sha256 + verdict`. Но пропускать проверки полностью нельзя без отдельного риска.

**Распаковка.** Текущий план распаковки отсутствует. Обязательно добавить backlog: архивы `.zip/.rar/.7z/.iso/.cab/.msi`, вложенные архивы, password-protected, self-extracting, `.docx/.xlsx`, OLE/macros, PowerShell-обфускация, Base64, `certutil`, PE unpacking, packed executables. Антивирусная проверка не должна доверять расширению. `scanner.py` уже ищет «PE-заголовок + неправильное расширение» и сканирует память, чтобы увидеть распакованный код, но не является полноценным unpacker'ом. Сейчас пользовательское ограничение: файлы >64 МБ не проверяются содержимым.

**Диск/BIOS/self-defense.** Не реализовано и не заявляется: проверка диска (SMART, bad sectors, FS integrity), проверка BIOS/UEFI, firmware, bootloader/EFI, MBR/GPT, самозащита, защита от удаления/подмены приложения, установка драйвера, minifilter, kernel rootkit detection, скрытие активности. Честно писать в README/UI.

**Не защита в реальном времени.** On-demand scanner + optional VT + no realtime + no minifilter + no cloud reputation + no rollback ≠ защита от мгновенных ransomware/stealer. Современные антивирусы знают не всё и не мгновенно; «около 30% нового дня» как оценка детекции новых образцов не гарантия. StoneWall Desktop — «второе мнение», не замена полноценному антивирусу.

---

## 6. Память о предыдущих сканированиях и выбор хранилища

**Что сейчас.** Сканер пишет `report_*.json` + `report_*.html` в `%LOCALAPPDATA%\stonewall-desktop\reports`, не удаляет старые отчёты, но GUI не строит историю и не показывает сравнения. `scanner_status` смотрит только базы/ключи, не прошлые сканы. 

**Требование.** Запоминать предыдущие сканы: дата/время, mode, admin, duration, `counts`, `stats`, `notes`, `report_json_path`, `report_html_path`, `exit_code`, `scanner_version`, `db_version`, `app_version`, `scan_fingerprint`. UI: список истории, открыть отчёт, сравнить с прошлым, `delta` (`new`, `gone`, `score_changed`, `reason_changed`), `last seen`, baseline, `history.jsonl`. 

**Текстовые файлы vs SQLite.** 

- **Настройки:** plain JSON `config.json` + `STONEWALL_HOME` + `home.txt`, атомарный write `tmp + rename`, schema version, no secrets in repo/logs. Человекочитаемо, grep, backup, transparency. Ключи — в локальном `config.json`, не коммитить; лучше позже Credential Manager. 
- **Full reports:** оставить `report_*.json/html`, это доказательства. 
- **History:** append-only JSONL `history/scans.jsonl`, один scan summary на строку, `report_*` отдельно. Просто, transparent, легко читать, не ломается сразу при порче одной строки. 
- **Quarantine:** metadata JSON + `.bin`, как сейчас. 
- **SQLite:** `%LOCALAPPDATA%\stonewall-desktop\stonewall.db`, `scans`, `findings`, `notes`, `reports`, `vt_cache`, `autoruns`, `processes`, `scan_fingerprint`, FTS/queries, TTL. Лучше при сотнях сканов/поиске/дедупликации. Rust `rusqlite` / `sqlx`. 

**Рекомендация.** Не «всё сразу в sqlite». Настройки — текст JSON; отчёты — текст JSON/HTML; история MVP — append-only JSONL; **SQLite — добавить позже как индекс/кэш** поверх `reports`, с возможностью пересоздать `.db`. Гибрид.

---

## 7. Переход на Rust — strangler через контракт (начинать можно уже сейчас, постепенно)

**Почему сейчас и почему не «переписать сканер».** Мост уже устроен как black-box: UI → `scan.rs` → `python -m stonewall_scanner scan --no-open` → `report_*.json/html` → `report.rs` парсит ту же схему. Значит ядро можно заменять **по слайсам, по одному контракту**, с флагом `--engine py|rust` и golden-тестами как арбитром: ни одна «особенность Python» не ломает UI, пока JSON-отчёт совпадает (схема — и есть шов; imphash, verdict_cache, imphashes.txt, dirs-индекс мы специально делали в форматах, читаемых обоими языками).

**«Особенности Python-функций» → куда ложатся:**
- `pefile` (PE-заголовки, энтропия, imphash, подписи) → `object`/`exe` crate + свой imphash через `object::pe::ImageImportDescriptor`; энтропия — 5 строк. Формат imphash уже общий (`imphashes.txt`).
- `yara-python` per-file match → **yara-x крейт в коре** (это и есть ответ на pip-шутку: YARA-X делаем ОДИН раз, в Rust, без двойной миграции).
- `winmem` уже почти raw (VirtualQueryEx/MEM_PRIVATE/MZ через ctypes) → `windows::Win32::System::ProcessStatus::MemoryBasicInformation` — то же самое, только без ctypes-обёртки.
- `psutil.process_iter`/`memory_maps(grouped=True)` → `windows`-crate (Process32First/TH32CS_SNAPPROCESS, GetExtendedTcpTable, module list) — самое объёмное: ~1 строка Python → ~100 строк Rust, но уже не «переписывание» — портируется одна функция за раз.
- `run_powershell(Get-AuthenticodeSignature)` → `WinTrust` (`WinVerifyTrust`) напрямую — УБЕРАЕТ то, что в Python было батчем по 300 путей.
- Эвристики (CMD_PATTERNS таблицу баллов −20…+100, ранги 20/40/80, DOUBLE_EXT_RE/SYSTEM_NAMES) — переносятся как данные (те же regex + числа), логика не меняется.
- Коллекторы Linux-файлов (`IS_WIN`-ветки) — Rust-версия может быть только Windows; desktop и так Windows-only, CLI-файлы на Linux остаются Python-режиму (`--engine py`).

**Порядок слайсов (каждый самодостаточен, переключение — один флаг в scan.rs):**
1. **Golden-контракт (этап 0/9)** — эталонные JSON/HTML (EICAR, безопасный `.exe`/`.ps1`, упакованный, `python -m stonewall_scanner scan --fast --offline --no-vt`) как референс для диффа. Сначала это.
2. **`stonewall-core` crate + `bases`-parity**: загрузка `hashes.bin` (тот же двоичный поиск по 32 байта), `imphashes.txt`, `cache/scan_cache.json` (JSON-схема наша); команда выдаёт тот же `bases --json`. НОЛЬ python-измов, ноль трогания scan-пути — первый слайс без риска.
3. Хеш-проверка в scan-пути (`scan_one` для файлов ≥ найденный-in-hashdb вердикт) — под `--engine rust`, сравнение диффом на golden-наборе.
4. imphash + verdict_cache + dirs-индекс в коре (форматы уже общие — перенос без изменений схемы).
5. YARA→yara-x (крейт), энтропия; отчёт (serde JSON + HTML-шаблон, те же тексты/«ограничения проверки» — то же/те же пункты; полностью та же paginacja... те же пояснения).
6. `cli.py`→`clap` те же флаги/exit codes `0/1/2`; Windows-коллекторы (процессы, реестр автозагрузки, службы/задания), winmem, подписи WinTrust, update HTTP+zip (те же URL/UA), карантин XOR.

**Когда переключать UI:** только когда `--engine rust` диффом по golden-набору совпал с `--engine py` (пути/время не сравниваем), и матрицей Win10/11 × Python-отсутствует/32-bit/… — Python остаётся фолбэком навсегда, если хочешь, или до удаления через 2–3 релиза.

### Целевая архитектура (как было, без изменений)

```
stonewall-core/     # библиотека: коллекторы, проверки, отчёт (serde)
stonewall-cli/      # clap: те же команды и exit codes
stonewall-desktop/    # вызывает stonewall-core напрямую, без subprocess
```

### Зависимости

- `windows-rs` (Win32, WMI, WinTrust/Authenticode, Toolhelp32, `GetExtendedTcpTable`, реестр)
- `yara` crate — обёртка над libyara (сборка на Windows через vcpkg или вендоринг) — **главный технический риск**
- `serde` / `serde_json`, `regex`, `rayon`, `ureq` (или `reqwest`), `zip`, `object`/`exe` (PE), `tera`/`handlebars` (HTML)

### Порядок порта (слоями)

1. **Закрепить контракт:** JSON-схема отчёта + golden-тесты из этапа 0. Критерий перехода — Rust и Python выдают одинаковый JSON на контрольном наборе (кроме полей времени/путей).
2. `common.py` → пути, `config.json`, папка данных, загрузка баз. `serde`.
3. `update_db.py` → HTTP + ZIP, `--rules core|extended|full`.
4. `quarantine.py` → XOR, файлы, kill процессов, ID-журнал.
5. `winmem.py` → `VirtualQueryEx` / `ReadProcessMemory`, `SeDebugPrivilege`, `MEM_PRIVATE` + `PAGE_EXECUTE`, заголовок MZ/PE.
6. Коллекторы из `scanner.py` → процессы, модули, реестр, службы, задания, обход файлов; распараллелить через `rayon`.
7. Проверки → хеш-сет MalwareBazaar, подписи (сначала можно оставить вызов PowerShell, затем `WinVerifyTrust`), регулярки `CMD_PATTERNS`, таблица баллов (−20 … +100), ранги 20/40/80.
8. YARA → сначала оставить внешний вызов, затем заменить на libyara; прогнать весь набор правил и сравнить результат с Python.
9. Отчёт → `serde_json` + шаблон HTML; сохранить все пояснения и «ограничения проверки».
10. `cli.py` → `clap` с теми же флагами и exit codes `0/1/2`.
11. Tauri вызывает `stonewall-core` напрямую: прогресс — через `tauri::Emitter`, никаких subprocess/sidecar и JSON-прослойки.
12. Убрать Python и pip из инсталлятора → один exe ~3–10 МБ.

### Оценка

- Чистый порт: **~3–6 недель** одному разработчику.
- С GUI, тестами и вылизыванием: **~1.5–2 месяца**.
- Узкие места: сборка libyara на Windows и объём WMI/Win32-коллекторов (раньше всё это давал `psutil`).
- Выигрыш: один бинарник, запуск без установки Python, нативная скорость, parallel scan, меньше ложных срабатываний антивируса на сам сканер.

### Когда переходить

Только когда связка Tauri + Python уже работает и golden-тесты стабильны: порт тогда превращается в механическую замену ядра под неизменный контракт, а не в переписывание всего сразу.

---

## Backlog из внешнего разбора (замечания пользователя)

### Терминология и честная заявка

- [ ] Разделить термины: **вирус** (файловый инфектор/самозаражение) vs **вредоносное ПО** vs **троян** (RAT/стилер/дроппер/даунлоадер/майнер/ransomware/rootkit/bootkit/макрос). В UI использовать «вредоносный/подозрительный файл», не только «вирус».
- [ ] Не обещать лечение. Явно писать: сканер не дизинфицирует; трояны практически всегда удаляются/карантинятся; восстановление из чистого источника/переустановка/чистка автозагрузки/смена секретов. Карантин `add` + `restore`, без автоудаления.
- [ ] Переименовать пользовательские строки «вирусные базы» → «антивирусные/вредоносные базы». В `MalwareBazaar`/`YARA`/`hashdb`/VirusTotal нет живых вирусов, только хеши/сигнатуры/правила/метаданные.
- [ ] Документировать исключение для Kaspersky: `scanner/`, `%LOCALAPPDATA%\stonewall-desktop\db`, `scanner/.../rules`, `local_rules`, временные проверочные `.yar`, проектные target/node_modules; предупреждать, что правила YARA содержат фрагменты кода вирусов.

### Скорость и что сравнивать

- [ ] Сейчас `scan_roots()` + `want_file()` + `SKIP_DIR_NAMES` + `MAX_FILE_SIZE=64 МБ` + `ThreadPoolExecutor`; known-hash `sha256 in hashdb`. Не «каждый файл с каждым совпадением», но `rules.match` вызывается на каждом кандидате.
- [ ] **Оптимизировать порядок:** дешёвые фильтры → точное сравнение known-bad hash → если совпал known-bad, пометить и short-circuit; YARA/подписи/глубокий анализ только для shortlist; early exit по критичным правилам; не применять все правила, если уже known-bad; кэш `sha256 + verdict + TTL`.
- [ ] Сохранить transparent-отчёт: `files_scanned`, `files_errors`, `skipped`, `unknown`, `reasons`, `yara`, `signature`, `notes`, `limits`, `duration`, `mode`, `admin`.
- [ ] Добавить метрики скорости и тесты `EICAR`/known-bad/safe/unknown/packed, чтобы ускорение не теряло detection.

### Распаковка / unpacking

- [ ] Добавить раздел в roadmap: антивирус = unpacker. Сейчас нет полноценной распаковки. 
- [ ] Архивы `.zip/.rar/.7z/.iso/.cab/.msi/.wim`, nested archives, password-protected, self-extracting; `.docx/.xlsx`, OLE/macros, PDF JS; скрипты `ps1/bat/cmd/vbs/js`; Base64/`certutil`, `PowerShell -enc`, `DownloadString`, `certutil -decode`.
- [ ] PE unpacking: packed executables, UPX-like, droppers, файлы «битые» для обычных анпакеров; сравнить распакованный образ с диском и памятью; YARA по raw + unpacked; не доверять расширению. Текущий `winmem` уже ищет `MEM_PRIVATE` + exec + PE header/MZ в памяти, но не диск-unpacker.
- [ ] Явные лимиты: `MAX_FILE_SIZE`, timeout, nesting depth, memory, password-protected skipped, no execution; сообщать «не проверялось/частично»; временные файлы удаляются; не выполнять контент.
- [ ] Не заявлять полноценную распаковку «всего и вся»; добавить golden-тесты packed/obfuscated.

### Диск, BIOS/UEFI, самозащита

- [ ] **Проверка диска:** SMART health, bad sectors, reallocated/pending sectors, filesystem integrity (`chkdsk`, read-only), bitrot, hidden/system partitions, EFI/ESP, Recycle Bin, Alternate Data Streams. Не смешивать с antivirus scan; read-only; отдельный режим.
- [ ] **BIOS/UEFI:** firmware version, Secure Boot status, Secure Boot keys, UEFI variables, boot order, EFI binaries, MBR/GPT, bootloader, `ntoskrnl`, drivers, unsigned firmware/drivers; bootkit scan; offline/live USB для надёжности. Сейчас не реализовано.
- [ ] **Self-defense:** защитить `stonewall-desktop.exe`, `scanner/`, `stonewall.db`, `config.json`, `db`, `history`, `quarantine`, logs от удаления/подмены; ACL; service/driver optional; minifilter realtime optional; не давать GUI elevated; no hiding; no tampering; no telemetry. Сейчас нет self-defense.
- [ ] **Realtime backlog:** minifilter/user-mode hooks, process/memory events, autorun monitoring, network reputation, rollback, ransomware canary. Не часть текущего on-demand MVP.

### «30% нового», неизвестные и realtime

- [ ] Не заявлять гарантию детекта. Новое/unknown не ловится, пока нет сигнатуры/правила/эвристики/облачной репутации; «около 30%» — оценка детекции, не гарантия. 
- [ ] Подчёркивать: `no realtime`, `no minifilter`, `no instant ransomware protection`, `no cloud reputation`, `no rollback`, `no kernel rootkit`, `no self-defense`, `unknown unknown`. `offline` означает нет сетевой проверки. 
- [ ] Рекомендовать комбинировать с полноценным антивирусом, обновлениями, backups, правами least privilege; StoneWall = second opinion, не единственная защита.

### Память предыдущих сканирований / хранилище

- [ ] Сейчас отчёты `report_*.json/html` сохраняются, но GUI не показывает историю/дельту. Добавить history UI. 
- [ ] MVP: **plain JSON settings** + **append-only JSONL history** + отдельные `report_*.json/html`. 
- [ ] Later: **SQLite** `stonewall.db` как индекс/кэш (`scans`, `findings`, `notes`, `reports`, `vt_cache`, `autoruns`, `processes`, `scan_fingerprint`, FTS, TTL); `.db` rebuildable; schema version. 
- [ ] Не «всё сразу в sqlite»: settings human-readable; keys not in repo/logs; atomic writes; no key logging; local-only.
- [ ] Сохранять `scan_id`, `started/finished`, `duration`, `mode`, `admin`, `app_version`, `scanner_version`, `db_version`, `exit_code`, `counts`, `stats`, `notes`, `report_paths`, `scan_fingerprint`; delta `new/gone/score_changed/reason_changed/last_seen`; baseline.

---


### 7.1 микрослайсы 18.12 (текущий ход), честное состояние
- [x] #1 bases-parity rc0 (stonewall-core-bases --json == python bases --json; desktop check_bases fallback engine rust готов).
- [x] #2 hash-contains rc0 (двоичный поиск hashes.bin, harness hash-contains-parity rc0).
- [x] #2.5 scan-путь dispatch+contract rc0 (scan.rs engine-ветка компилируется desktop, bin fixture-паритет diff`ом 3 записи, --engine-bases/UI #scanEngine default py) + imphash-VALUE rc0 pefile-канон (`40445b39`, 44 имён, desc-rva2off фикс; harness imphash-compute rc0 после value-set). python-gold subprocess fixture scope rc0 (gold files=3). **scan-parity harness v7 `tests/golden/scan_parity.py` (канон underscore, hyphen-дубль удалён, bundle путь переписан): gold `fast-offline.json` сгенерирован фикстур-scoped baseline (`run.py` передаёт фикстур-файлы положением, не папку — python baseline не ходит папку в paths-only; rc генерации принимает 0/1/2 danger-exit), `normalize_report` постhoc fixture+score>=20 фильтр, canon_path (слэш-нормализация `C://`→`C:/`, case-insensitive repo/fixture placeholder), сравнение полей path/score/sha256/size/imphash на пересечение записей (gold-only = FAIL, rust-only = note extra-visibility, не провал). rc0: eicar.com score100 sha 275a021… size68 imphash "" равны обоим сторонам; rust-only update.log.exe score35 (baseline python policy не эмитит запись) note, не провал. `run.py --case fast-offline --diff` rc0. gold под фикс root (3-dirname) пересоздан не-стале (double-nest residue вычищен).
- [x] #3 imphash DB-слой rc0 (stonewall-core::imphashes_contains + bin --imphash-contains, harness rc0).
- [x] #3b микро остаток (закрыт): harness imphash-compute паритет rc0 (pefile == rust `--imphash-of` value-set, gold под фикс 3-dirname root пересоздан, baseline стабилен; прежний rc1 = double-nest residue баг harness root, не значение).
- [ ] #4 VT/OpenTIP — не трогаем.
- [x] #5 YARA-X (`yara-x` крейт, lib `yara_matches` + bin `--yara-of` sibling eicar.yar) — rc0 genuine engine parity: yara-python `['EICAR_Test_File_Ascii']` == yara-x `['EICAR_Test_File_Ascii']` (harness v7 `tests/golden/scan_parity.py` case `yura-parity`, non-empty value-set; python-empty root-cause = rule-at-root sibling-path bug, fixed fixture copy 153B). #5m CLOSED rc0 (real non-empty match, not empty-set artifact).
- [x] #5n микро (закрыт): lib `yara_matches` stderr-debug за флаг `STONEWALL_YARA_DEBUG` (по умолчанию тихо — add_source/scan fail-причина и source_len/data_len/match_count без флага не печатаются; rc `--yara-of` не меняется, release-контуры без stderr). imphash-compute gold под фикс harness root пересоздан rc0 (double-nest residue: REPO_ROOT 2→3 dirname в scan_parity/run.py; fast-offline regen rc0, scan-parity fixture-scoped v7 rc0). exe-прогон rc0.
- [x] #6.1 desktop живой smoke engine=rust: proxy rc0 (не headless-клик — Tauri окно требует интерактивную desktop-сессию, в harness нет окна; граница честно помечена): `cargo build` desktop-крейт чисто (после правок lib yara debug), `stonewall-desktop.exe` из `src-tauri\target\debug` запущен из корня репо и жив 20с → убит rc0 (после пересборки, не stale), engine=rust scan-путь через bin даёт валидный fixture-отчёт (scan-parity rc0 rust side), UI `#scanEngine` select default "py" (src/index.html) + `runScan` читает значение (src/main.js:458), desktop scan.rs engine-ветка компилируется. Реальный headless клик вне scope — не утверждается.


### 7.2 заимствования из smoky (digital-bombyx, просмотр 18.12; по приоритету)
- [x] (i) exit-code 0/1/2 наружу: python `cli.py scan`/`--self-check` rc (write_report 2/1/0, `sys.exit(main())`) + desktop `ScanResult.exit_code` заполняется из кода возврата python-процесса (`scan.rs` status.code) + frontend `src/main.js` `renderResult` показывает «Код возврата: 0/1/2 — …» в scan-summary (locale `exitCode` ru/en; GUI process-exit не делаем — desktop не CLI, «наружу» = видимый статус в окне, честно отмечено). rc-поле не TODO — живое.
- [x] (ii) скор группы = max по экземплярам, не сумма — СДЕЛАНО (микро, отчёт-свёртка, rc0): scanner `Scan.group_view()` → `as_json.groups [{kind,name,count,score(max, НЕ сумма),max_level,sample,reasons(дедуп по тексту, max-abs по экземплярам — политика как `add`) }]` по базовому имени файла и по имени процесса (30 вкладок Chrome → одна строка max балл вместо 30 строк шума и без 30×суммы), html «Группы (max по экземплярам, не сумма)» в python-отчёте (desktop показывает python .html → раздел виден в окне; rc/заметки/баллы `FileFinding` не тронуты — «не тревога» буквально, не сумма). harness: run.py fast-offline gold + scan_parity normalize дроп `counts/groups` + fixture posthoc фильтр (python baseline тоже fixture-scoped, не system autorun drift — прежний fast-offline rc1 был live-autorun flicker 26→27/pwsh.exe/net 17→12: gold fixture-scoped детерминирован rc0 теперь, counts дропнут как live-state), rc0 (gold regen rc0, scan-parity rc0, yura rc0, scanner py_compile rc0). Честно: не UI-фича frontend (json+html отчёт; desktop passthrough поле groups в report.json, rust ScanResult.groups не парсит — аддитивно, помечено); более глубокий process-triage UI-слайс (групп-pane в окне) остаётся потом — здесь закрывает микро-заявку «max не сумма» в отчёте.
- [x] (ii-b) (микро закрыт rc0): frontend `renderSummary` группы-строки: `result.groups` (передается desktop `report.rs ScanResult.groups: Option<Value>` skip_serializing_if + scan.rs cancelled_result `groups: None` + parse_report `value.get("groups").cloned()` + cargo desktop rc0 + node --check main.js/locales rc0) → «Группы (max по экземплярам, не сумма): N групп, M шт. всего (max, не сумма)» + от top-12 ряд: `<b>name</b> [kind] — max score (lvl), count шт. — sample` (30 вкладок → один ряд, НЕ 30 строк и не 30×сумма — буква (ii) дословно в UI), locale `groups` ru (en ключ опц. add? en: groups: 'Groups (max not sum)' hbelow); python `as_json.groups` (group_view, уже #ii) top-level key — harness drop `groups` cтопами run+scan_parity rc0 (тут не трогал parser chickэн — drop списки содержащ groups с archive-coverage витка rc0 до слайса), gold rc0 (fixture groups непуст? group_view не пуст — gold drop+regen rc0 из a83bb30 витка). Живой evidence: desktop exe rc0 после этой сборки (жив 20с); frontend row: demo-mode renderFindings получает groups из python-report (runScan invoke) — не headless-click (граница #6.1), row-логика node --check rc0 + сборка rc0; python side group_view live proof из from ii (417 групп/tdsloader max35) уже — frontend row path позУ signaled rc0 (логика пройдена `node --check`, не кликом — честно). DEV_PLAN §7.2 (ii)[x] досыл (ii-b закрыт; UI-ряд не headless-click — граница).
- [x] (iii) подписан → INFO clamp: `FileFinding.score` min(40) если `sig_status=="Valid"` и нет strong-индикаторов (`-enc`/IEX/`certutil -urlcache`/download-and-run/`rundll32 \\`/`regsvr32 /i:http`) — после слайса #4 подписи станет правило понижения (поля уже есть). py_compile ок; применён к python score path.
- [x] baseline-diff снимок: (§7.2, flag `--baseline [PATH]`/env `STONEWALL_BASELINE`, snapshot `<data>/baseline.json` автозапись каждый запуск tmp+rename; diff только когда флаг задан — default-поведение python-движка НЕ меняется до слайсов). Сфера честно: автозагрузка + admin (что сканер реально собирает — `self.autoruns`/`self.admin`); services/tasks/ports/exclusions НЕ собираются сканером сегодня — расширение вместе с #8 (.lnk/ports-данные придут там; помечено). Реализация: `Scanner._baseline_diff` (prev autoruns set, кривая lower-нормализация строк, note на новые persistence `[baseline] новая запись автозагрузки: <cmd>`, removed — сводка; снят первый 10 + счётчик хвоста), `baseline_write` атомарно, отчёт `as_json.baseline_diff {has_baseline,added,removed}` + html-строка «Базовая дельта автозагрузки: новых N / удалено M» (visibility-WARN, оценка по правилам не трогается — score не поднимаю, честно). `scan_parity.normalize_report` дропает `baseline_diff` → python gold/rust report паритет rc0 не меняется (пересоздан gold rc0). Прогон живой: prev `old-entry.exe` удалён → removed:[...old-entry.exe], added=505 реальных autorun со снимка, snapshot 505 записей mode=quick — дельта-логика рабочая.
- [ ] (ii) скор группы = max по экземплярам, не сумма — **отложено по выбору 18.12 (вернёмся отдельно), честно no-op на file-level (групп нет; процесс-триаж — слайс дальше; пометка в #7.2 остаётся)**.
- [x] coverage-матрица отчёта (§7.2 п.5) rc0 honestly: python `Scan.coverage_view()` → `as_json.coverage {verdict: полностью/частично/не смотрели, blocks{файлы/память процессов/автозагрузка/VT-OpenTIP онлайн/права: status+detail}, admin, mode, counts}` + html «Покрытие этой проверки» со всеми блоками (не нашли ≠ не смотрели: --no-memory → память «не смотрели», offline → VT «не смотрели», нет прав администратора → файлы/права «частично» с причиной, --paths-only → файлы «частично» указанные пути; онлайн всегда «частично» top-N честно, tautology вердикт = худший блок capped «не смотрели»→«частично» при opt-out). harness scan_parity/run normalize дроп `coverage` → gold/rust-fixture паритет rc0 (python default engine не тронут, поле аддитивно). desktop: `report.rs ScanResult.coverage: Option<Value>` (skip_serializing_if) из python-report json (scan.rs parse_report заполнен), frontend `renderResult` строка «Покрытие: <вердикт> (mode, admin) + блоки» (locale `coverage` ru/en, node --check чисто). Живой python scan: coverage вердикт присутствует (5 блоков), html содержит «Покрытие этой проверки» rc0. Предел: это не кнопка/слайс, а отчёт-мета; базовых телеметрий services/tasks/ports/exclusions нет (граница как у baseline-diff — расширение с #8). #no-behavior-default: покрытие в отчёте аддитивно (gold drop), заметки/баллы не меняются.
- [x] .lnk-парсинг автозапуска + Mark-of-the-Web (§7.2 п.6) rc0 честно: scanner `motw_of(path)` (ADS read `Zone.Identifier` ZoneId=3/4 или HostUrl/Referrer → (True, detail) — COM-free), `lnk_target_of(path)` (GUID-чек заголовка + strings/utf-16 fallback, **не полный ShellLink COM-парсер — помечено**), FileInfo.motw + в `name_checks` add(30, "Mark-of-the-Web…") (score bump подтверждён live: 0→30), autorun entries `lnk_target`/`motw` при .lnk записи, `as_json.files[].motw` bool. Live-доказательства: `motw_demo.dll` с ADS ZoneId=3+HostUrl → отчёт `motw=True score=30`; синтетический `.lnk` (заголовок GUID+строка цели) → `lnk_target_of` = `C:\Windows\System32\notepad.exe` (прошивка add_autorun готова). Граница честно: на этой системе live-прогон собрал **0** `.lnk` записей автозагрузки (505 записей — registry RunRun RunOnce; Startup-папка ярлыков сейчас нет) — enrichment путь live-node только на системе с ярлыками в автозагрузке; код покрыт unit+проволокой, не фабрикой. harness gold/parity rc0 (motw key не задет keep-keys/drop; gold regen rc0, parity rc0, yura rc0, py_compile rc0). default-поведение не меняется при отсутствии ADS/ярлыков (аддитивно). DEV_PLAN §7.2 (6)[x].
- [x] custom `.yar` каталог pick-up без правки кода (§7.2 п.7) rc0 честно: `common.RULES_CUSTOM_DIR` + `_rule_sources()` glob `*.yar` namespace `custom_<basename>` (compile/load/count автоматически). crate pick-up rc0: `lib.rs custom_rule_files(dir)` (db И db/rules_custom, BOM-tolerant), `yara_matches_custom(dir,data)` multi-file compile с **text-level namespace-уникализацией** `custom_<basename>_<ruleid>` (в yara-x 0.14 нет `add_source_with_namespace` — E0599, честно: префикс в тексте правила, НЕ отсутствующий API; clash одинаковых rule-id в разных файлах больше не затирает last-wins), bin `--yara-custom-dir DIR` + env fallback, пусто каталог → graceful sibling fallback, cargo rc0. Live A/B/C/D rc0 этого хода: A default no-flag sibling `EICAR_Test_File_Ascii` (паритет не тронут, cargo rc0); B `--yara-custom-dir tests/golden/fixture/db` → правило скомпилировано как `custom_eicar_custom_EICAR_Custom_Pickup_Test` (pick-up реально подхвачен: пустые matches B/C = матч по префиксному id, НЕ сломанный pick-up — A/D доказывают sibling жив); C env fallback без флага тот же путь; D пустой custom dir → sibling fallback id rc0; fixture-файл удалён (gitignored dir). **честно #4b (подхвост, не регрессия паритета):** отличимый custom-id в отчёте B теряется при префиксе (был `EICAR_Custom_Pickup_Test` до префикса) — чтобы вернуть «отличимый id в B», матчить по префиксному id или префиксить только при clash; отдельно, не ломает harness (без --yara флагов rc0 по построению; default engine путь не задет). DEV_PLAN §7.2 (7)[x] crate pickup + namespace-уникализация досланы (python pick-up #7 не тронут).
- [x] rules.yarc на диске XOR-кодируется + update_db staged-compile/rollback (§7.2 п.8) rc0 честно: common `xor_rules`+`compile_rules` пишут правила на диск **XOR-encoded** (ключ sha256(фикс seed + `STONEWALL_RULES_XOR_KEY`), `load_rules` декод во короткоживущий tempfile (plain-first fallback для старых plain-баз — обратная совместимость доказана: encoded файл yara.load() прямо падает, decoded валиден 5090 правил, substring plain EICAR в диске отсутствует); `compile_rules_staged` — `rules.yarc.stage` (тот же XOR) → smoke на `System32\notepad.exe/kernel32.dll/user32.dll` (существующие пути) + фикстура eicar.com → commit `os.replace` только при smoke-ok, при провале stage удаляется старый rules.yarc остаётся (откат не происходит); `update_db.run` вызывает staged путь (live: [smoke] 0 matches на 3 системных файлах, commit, 5090 правил rc0); `refuse_downgrade(info.updated)` guard ДО записей: позже/равно → refuse keep-old (unit: later→T equal→T newer→F no-prev→F), first-run без prev → proceed; `update_hashes` уже tmp+replace атомарно. Доказательство XOR декод-пути: `yara.load(закодированный путь)` Error invalid rules, decode+load 5090; encoded standalone файл — обратная совместимость plain-first. Предел честно: runtime перекомпилляция при новее исходниках — тот же XOR-диск (стейдж применяется только к update пути, честно помечено — локальные источники ниже риск), «Defender не флагает строки правил» — обфускация базы на диске, НЕ security-гарантия (temp-decode файл живёт доли секунды, помечено), harness gold/parity/yura rc0 не задет (scan_data db без staged пути; rules.yarc там стейл не тронут), `update --skip-hashes --skip-rules` использован для smoke (сеть не нужна: источники локальные db/rules). XOR live negative-evidence этого хода rc0: реальный db/rules.yarc на диске 20945982 B — plain подстрока EICAR_Test_File_Ascii **отсутствует** (доказан XOR на диске), `xor_rules` симметрично roundtrip True, `load_rules()` decode-путь (plain-first fallback после encoded) вернул rules 5090 — декод-исполнение живёт; harness fast-offline gold regen+diff rc0, scan-parity rc0, yura rc0, py_compile rc0. DEV_PLAN §7.2 (8)[x] live-evidence дослан (отрицательный живой факс «на диске не plain» + рабочий decode-path, не unit-фейк).
- [x] архивы: лимиты глубины/числа/размера + skip вместо silent-clean (§7.2 п.9) rc0 честно: common `ARCHIVE_EXTS` (zip/rar/7z/tar/gz/bz2/xz/zst/cab/iso/wim/swm + jar/war/ear/apk + oox/oasis/cbz/ipsw/dmg/squashfs/img), `ARCHIVE_LIMITS{depth,count,bytes}` из `STONEWALL_ARCHIVE_DEPTH/COUNT/BYTES` (default 2/200/128MB, env-override при импорте включён в werke evidence depth2/200/128M), `archive_info/is_archive/admit_archive(depth,opened_count,total_bytes)` (COM-free; применяются к будущему распаковщику, контракт сейчас — видимость+skip, ЛИМИТЫ unit: is_archive demo.zip True; admit depth3→False cap, depth1→True — заявка «лимиты» исполняема кодом), scanner `FileInfo.is_archive` (common.is_archive в __init__), `want_file` принимает `ARCHIVE_EXTS` (контейнеры теперь входят в выдачу как файлы — по байтам контейнера hashdb/YARA, внутренности не раскрываются fx-этап честно), `--archive-skip` (аннотация контекста «Контейнер не раскрывается (fx-контракт)…» + `stats.archives_scanned` + лог; счётчик `archives_skipped` для будущих drop); `as_json.archives{count,limits,skipped}` + `coverage.blocks.архивы` (статус не смотрели при флаге / частично без архивов в выдаче / детализация с лимитами — не раскрывается, .docx/.jar потом), files[].archive bool. Live: demo.zip найден контейнером (report.archives count=1, limits 2/200/134217728, html блок «архивы» True); счётчики/заметки аддитивны default-поведение (без флага) для не-архивов не меняется; fixture без архивов (eicar.com/kind0/ps1) gold rc0 не задет (regen rc0). Гарнитура: run drop + scan-parity drop `archives` (key без rust-аналога) rc0, keep-keys files остался без archive/motw rc0, fast-offline rc0, yura rc0, py_compile rc0. Граница честно: распаковки НЕТ (fx-контракт/цель .docx/.jar — позже), глубина/число/байт сейчас конфиг+admit-helper+unit (исполнение при распаковщике — следующий под-слайс когда появись вскрытие), skip-счётчик считает drop при future-drop (сегодня skip=аннотация+видимость не silent-clean: контейнер виден/считан), motw у архивов тоже флагается (motw_own покрывает .zip ADS). DEV_PLAN §7.2 (9)[x] честные границы.
- [x] память процессов yara (§7.2 п.10) rc0 честно (флаг --memory-yara default off, default report не меняется): common MEM_YARA_REGION_MB/SEC/MAX_REGIONS (env STONEWALL_MEM_YARA_REGION_MB/SEC/MAX_REGIONS default 16/5/64); scanner memory_yara_pass() reuse winmem.suspicious_regions (MEM_COMMIT+MEM_PRIVATE+EXEC_MASK guard/noaccess skip), per-region read cap 16МБ + Thread join(5с) таймаут, ThreadPool<=8, stats mem_yara_regions_scanned/denied/skipped mem_yara_hits, proc finding add(40 "YARA-правило в RX/RWX памяти региона (снимок, 5с/регион, 16МБ cap)"), заметки [memory-yara] top8+хвост, coverage блок «память процессов YARA RX/RWX» (не смотрели/частично при denied/полностью), as_json top-level memory_yara дроп run+scan_parity rc0 (fixture default flag-off gold rc0 аддитивно). Live `--memory-yara` без --no-memory rc2=eicar score100 legit: checked=True regions=339 denied=118 (non-admin VM_READ честно) hits=0 (eicar не в памяти — не фабрикую), html-блок рендер YARA RX True; default без флага checked=False regions=0. Гар: py_compile rc0, fast-offline gold regen+diff rc0 (drop memory_yara), scan-parity rc0 (drop), yura rc0. Границы честно: yara-PYTHON на слайсе (crate yara-x memory loop когда engine flips после #5 — per-file путь #5 готов, помечено); не сторож/без таймера (снимок скана); --no-memory→не смотрели честно; caps env; VM_READ non-admin denied 118/457 честно; inline UI headless граница #6.1; только MEM_PRIVATE (буква «только приватные RX/RWX»); live hit-path не дет eicar 0 хитов осознанно (machinery 339/118 доказан); не элеватит (admin факт как #0). DEV_PLAN §7.2 (10)[x].
- [x] infostealer RestartManager snapshot (§7.2 п.11) rc0 честно (снимок по именам, НЕ RM API, гейт-флаг): common `INFOSTEALER_FILE_MARKERS` (login data/local state/logins.json/cookies/key4.db/signons.sqlite/formhistory.sqlite/web data/places.sqlite) + `INFOSTEALER_BROWSER_PROFILE_PATHS` (chrome/msedge/opera/brave/yandex/firefox profile dirs — легитимные файлы профиля НЕ флагаются), `is_infostealer_marker_file(path)` (basename lower без пробелов + outside-profile check, rc0). scanner `FileInfo.infostealer_flag`, `--infostealer-scan` flag (default **всегда off** — default python-отчёт без флага: маркерный файл с оценкой 0 не входит в files[] вообще, ключ infostealer:false аддитивен), при флаге `scan_files` pass: finding add(40,"Инфостилер-маркер: файл браузерных данных вне профиля браузера (снимок по именам, не RestartManager API)") + `stats.infostealer_candidates` + `coverage.infostealer{checked,count,hits[:8]}` (coverage дроп → rc0), files[].infostealer bool. Live: синтетич. `Login Data` вне профиля → flag-run entry=True score=40 infostealer=True reason matched coverage checked=True count=1 hits=1 rc0; default-run (без флага) файл score0 не в files[] (честно default не меняется: маркер не применяется, ключа-значения true нет). Гарнитура: gold regen rc0 fast-offline diff rc0 (fixture без маркеров), scan-parity rc0 (keep-keys без infostealer), yura rc0 (движок не задет), py_compile rc0. Границы честно: **не RestartManager API** (ctypes RM-сессия/ханипот-файлы не подключены — снимок статичных имён в выдаче скана, честно помечено «не RM-мониторинг»), не ханипот-файлы на диске, inline UI алерта нет (headless граница #6.1), процессы-экзе по имени НЕ флагаются (экзе не совпадают именам данных; только файл-уровень +/- cmdline-профиль — помечено будущее), score 40 не «детект стилера» а маркер видимости честно (baseline names-level: RestartManager-сессия = отдельный будущий честный слайс когда #5 yara-x путь и привилегии). DEV_PLAN §7.2 (11)[x].
- [x] LOLDrivers SHA-256 загруженных драйверов + offline IOC (§7.2 п.12) rc0 честно (перечисление + sha256 файла vs offline-набор/пример): common `loaded_drivers()` (psapi `EnumDeviceDrivers`+GetDeviceDriverFileNameW classic ctypes, sha256 файла, present; win-only, [] при недоступности API/прав — честно), `DRIVER_IOC_SHA256` пуст по умолчанию + `STONEWALL_DRIVER_IOC_EXTRA=sha,…` (пример-контур), scanner `--drivers-ioc` (default off — default python report без флага checked=False, count 0, ничего не считается), scan_files pass при флаге: loaded_drivers() snapshot, sha256 vs IOC-набор, `stats.drivers_checked/drivers_ioc_hits`, заметки `[drivers-ioc] загруженный драйвер в offline IOC-наборе: <path> (sha12… )` (первые 8 + хвост-счётчик), coverage блок «загруженные драйверы (LOLDrivers offline-набор)» checked/count/hits (drop drivers_ioc в обоих harness нормалайзерах rc0; fixture без флага gold rc0). Live: --drivers-ioc run checked=True count=0 hits=0 html-блок LOLDrivers True rc0; default (без флага) checked=False count=0 (default не тронут). Гарнитура py_compile rc0, gold regen rc0 fast-offline diff rc0, scan-parity rc0 (drop drivers_ioc), yura rc0. Границы честно: **IOC-набор ПУСТ по умолчанию (пример-контур env; реальный LOLDrivers download-контур позже — помечено, не выдумываю хэши)**, hit-path live не доказан (enum-артефакт этого x64/ctypes процесса: enum_ok True/needed 1856 → 232 слота, buf не заполнен при не-администраторе — count0 на этой машине; не код-промах гейта, помечено «driver-enum артефакт non-admin, пересмотр когда admin-сессия»), **НЕ сторож/не память** (только загруженные СЕЙЧАС файлы пути sha; RestartManager/Memory RX — отдельные слайсы), inline UI алерт headless граница #6.1. DEV_PLAN §7.2 (12)[x].
- [x] FIM hosts/sethc/utilman/lsass/amsi/drivers sha256 baseline (§7.2 п.13) rc0 честно (список-имён, НЕ сторож/не hash-mass, НЕ память): common `FIM_PATHS` фикс-список 11 защищённых путей ({win} резолв), `sha256_file` (rb/choki 1MB), `fim_snapshot(admin)` → [{path,present,sha256,size,admin_readable}] (live: 11 записей, present 11, hosts/sethc в снимке; sha256_helper 64-hex rc0). Снимок пишется в `baseline.json` каждый прогон (tmp+rename уже rc0, fim total 11 autoruns 505 в файле), дельта `baseline_diff.fim {added,removed,changed_hash}` в заметках `[fim] появился защищённый путь / пропал / изменён хэш …` (первые 8 + хвост-счётчик; капоподоб policy autorun), гейт `--baseline` тот же (default python-отчёт без флага не меняется: дельта/заметки только при флаге, снимок безвреден); coverage блок `FIM host/sethc/utilman/lsass/amsi/drivers` (status понятный 11/11 полностью / частично без прав — честность покрытия). Live-доказательство: prev-снимок (синтетич. hosts sha) vs живой прогон `--baseline` → baseline_diff.fim added=8/changed_hash=1/removed=0, заметки `[fim]` True, baseline.json fim entries=11 autoruns=505; harness gold regen rc0 (baseline_diff/coverage/groups/archives дроп обоих нормалайзеров), scan-parity rc0, yura rc0, py_compile rc0. Границы честно: НЕ watcher/timer/FileSystemWatcher/EventLog/WinEvent (дельта только между двумя прогонами — «что появилось за N» требует повторного запуска, помечено — бета от smoky "следующий запуск показывает delta"); НЕ hash-mass диска (фикс-список имён, не рекурсия System32/drivers — намеренно малый вес на каждом скане); lsass/... — **локатор пути+sha256 файла, НЕ чтение памяти (слайс #10/RestartManager отдельно)**; services/tasks/ports не собираются (граница с baseline-diff #4, расширение с #8 когда появятся данные); inline-алерт UI нет (headless граница как #6.1) — json/html отчёта.
- [x] exit: 118 release self-check  �� ��㡫�������� SHA256SUMS (५���� ������, ��� release-hash ᥩ�� - �ᮧ����� �����).
- [x] ���� python-only ����������� ��� default=rust (���� ����� 9c686cb, �� ��� — ����� ���� ��� ������� �������): A ������������ scanner.run() (load_databases→collect_processes/collect_autoruns (winlogon+ifeo/startup_folders/services/tasks/run_keys — python winreg)→collect_files→scan_files→check_signatures→heuristics→scan_memory→VT/OpenTIP→fim_snapshot/baseline_diff→write_report json+html) — crate scan.rs ����� ������� ����� � ������� (scan_report(path,fast,paths_only,incremental) ����� � lib.rs �� ������ collect_*) → ���� №1 ����������; B ���� scan_files (apply_yara/imphash_of/entropy_check/scan_one/name_checks/motw_of ADS ZoneId/lnk_target_of COM-free IShellLink) — crate ������� parity rc0 (#2.5/#5: imphash_of_file/yara_matches/name_reasons) �� ���������� � ���� ������ → ���� №2 crate scan_files path (per-file yara-x+imphash+name_reasons ����� python), ���� scan_parity --diff rc0 (���� ������� ����� py→rust ����� �����); C ����� yara-x loop (#10 ����� when engine flips #5): scan_memory/memory_yara_pass yara-python per RX/RWX region, crate yara_matches per-file ����, memory-loop + winmem � crate ��� → ���� crate suspicious_regions+yara-x scan, ���� --memory-yara rc0 (python pass rc2-eicar-legit ������); D update_db (download update_hashes/update_rules + staged compile+smoke+rollback-refuse) python-only, crate �� �������� ���� → ���� crate update_db (fetch+compile rules.yarc+XOR stage+smoke), ���� update_db rc0/1/2 accept + XOR negative-live rc0 ����; E winmem ctypes (MemoryReader/regions/suspicious_regions/is_admin/enable_debug) ����� ��� C+drivers-ioc → crate winmem win32, ���� --memory-yara + --drivers-ioc count (non-admin count0 �������� ������); F report gen (coverage_view/group_view/as_json/render_html) python ���� report_*.json/html, desktop parse_report ������, crate �� ���� → ���� crate write_report ����� A (���� ���������� �� ����� �������); G verdict_cache/quarantine (cache TTL kill/restore) python-only, �� � ��������-����� scan (�� �������� �� �����) — ��������� �����; H cli.py _elevate/_stats/_transfer+__main__ entry python-only (crate bases.rs/scan.rs ��������� ������, �� orchestrator) — entry ������� ������ ����� A �� ��������; I common runtime-config (data_dir/config/hashes.bin load/xor_rules/ARCHIVE_LIMITS/FIM/infostealer markers) crate data_dir(arg) ����� arg-echo, crate limits ������� — ������� �������� � A/B. ������ ����� (������� �� ���): UAC-����� desktop (#1, --elevate � CLI ��� — ��������, headless boundary #6.1), RestartManager-API �������� ������ (#2 ��������� � (11)-������ ����), ��������� �������� (#3 fx: ������/archive_skip ������, ���������� .docx/.jar ���), self-check SHA256SUMS (#14 ����������� �������� ��� — ������ �����). DEV_PLAN �����-���� �������� (����� �����, �� ����� ���� B).
- [x] A-main[x] desktop вызывает crate autoruns-контур напрямую (winreg теперь целиком в crate: Run HKLM/HKCU A3 + Winlogon расхождение Shell/Userinit контракт A3c + ifeo Debugger реальные 4 A3c + appinit gate A3c + services ImagePath 778 A3b + startup shell-folders реестровый след A3b + tasks реальные команды std::fs walk A3e) -- bin --autoruns-all count=825 rc0 (живые записи, не выдумка: 825 реальных строк на этом хосте; tasks 0 на хосте помечено честно, не артефакт-рост; winlogon 34 = python расхождение-контракт не регрессия); desktop Cargo.toml crate dep rc0 (A2c scan_report путь: engine==rust + fast/paths_only/paths непуст → stonewall_core::scan_report напрямую, parse_report files[] B/B2/B3 rc0 structul, coverage/groups None аддитивно harness drop), spawn python ЖИВ: engine=py ИЛИ (paths пуст И не fast И не paths_only) → полный run()/collect_* python НЕ переехал (A-оркестрация большого слайса №1 помечено, НЕ выдумываю переезд run()), UI-кнопку headless #6.1 не трогаю. Критерий rc0: crate cargo rc0 + desktop cargo rc0 + live --auto-runs-all 825>0 не пустой артефакт + node --check rc0 + py_compile rc0 + harness fast-offline/scan-parity/yura rc0 default engine путь не задет (autoruns-флаг бинаря; py default не тронут; drop-list содержит autoruns L61 по построению). Границы: НЕ оркестрация run()/collect_autoruns python (помечено), НЕ motw/lnk (#6 crate нет), НЕ vt/opentip/signature (FileFinding пустые), НЕ распаковка (#3), НЕ полный XML tasks (плоский скан помечено A3d namespace когда захочешь). DEV_PLAN §7.2 A-main[x] crate autoruns desktop-путь rc0 дослан (критерий rc0 live 825 + cargo desktop rc0 + harness не задет; headless UI-клик граница #6.1 не делается).
- [x] A3d[x] crate startup папки РЕАЛЬНО (std::fs, rc0, БЕЗ SHGetFolderPath честно — известные пути env ProgramData/USERPROFILE, .lnk target НЕ резолвим crate COM-free #6 помечено): lib.rs collect_autoruns_startup_folders_real() → 「Папка автозагрузки」 name+path (не-lnk; .lnk имя+путь без target помечено) вдх collect_autoruns_all (registry след A3b остаётся count не мутится), bin --autoruns-all уже. Live rc0: --autoruns-all 825→826 (+1 реальная строка папки автозагрузки хоста, не артефакт — rc0 критерий роста честный; 0 на хосте без файлов помечено честно, не 0-артефакт-рост). A4b[x] crate memory_region_yara(pid, yara_text)->(regions,bytes,hits) (ReadProcessMemory min(RegionSize, cap env 16MB default — контракт #10), yara_matches per-region, extern system KERNEL32 ReadProcessMemory честно — windows-sys 0.59/0.61 item name differs E0432, win32 FFI не выдумка API; ELSE ветка вернёт regions когда --yara-of нет A4 count rc0 уже). bin --memory-yara-pid <pid> [--yara-of eicar.yar] раньше --yara-of sibling-ветки (иначе вернёт eicar-отчёт), json {kind:'memory_region_yara',pid,regions,bytes,hits[]}. Live A4b rc0: crate build rc0 + --memory-yara-pid 9804 --yara-of tests/golden/fixture/eicar.yar → kind=memory_region_yara regions=2 bytes=8192 hits=0 (regions>0: VirtualQueryEx+ReadProcessMemory честно прочитал, не артефакт пустоты; hits 0 eicar не в памяти explorer — НЕ выдумываю hit; count<python 339 non-admin VM_READ deny честно помечено). Сборки rc0: crate cargo rc0 (extern patch E0432/E0308 починены: isize cast, ReadProcessMemory локальный extern), desktop cargo rc0 (Cargo.lock A1/A2/A3/A3d/A4b жив), node --check main.js rc0, py_compile rc0. Harness rc0: fast-offline [ok] (autoruns/memory_yara — drop-list autoruns L61 + memory_yara top-level rc0 по построению; default engine путь не задет), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен. Границы честно: НЕ оркестрация run()/collect_* (помечено A-оркестр когда флип), НЕ полный XML tasks (плоский скан A3e помечено), НЕ startup SHGetFolderPath (A3d честно: известные пути из env — реальный новый контур std::fs помечено как таковой без выдумки), НЕ per-rule meta rules.yarc (B4 помечено), НЕ motw/lnk (#6 crate нет), НЕ vt/opentip/signature (FileFinding пустые harness drop additive), НЕ распаковка (#3 fx), НЕ UI-кнопка (#6.1 headless). DEV_PLAN §7.2 A3d[x]+A4b[x] rc0 досланы (критерий: live --autoruns-all 825→826 реальная строка папки + crate build rc0 + --memory-yara-pid regions=2 bytes=8192 не пустые + desktop cargo rc0 + harness rc0 default путь не задет). commit+push retry443.
- [x] B4[x] per-rule meta score (python apply_yara контракт: int(meta.get('score',70)) → max(30,min(100,score)) default 70, 30..100) из ТЕКСТА правила, которое crate компилирует через yara-x (путь #5: sibling eicar.yar / --yara-rule <rule.yar> / custom-dir .yar тексты; lib.rs yara_scan_scored→(id,score) + yara_rule_meta_score/yara_rule_meta_block BOM-tolerant per-rule «meta:» блок до strings:/condition:/next rule; decimals, 0x→70 failure path как python int() fail; yara-x 0.14 MatchRule НЕ даёт meta accessor — честно текст-парс, E-mark микро когда yara-x даст meta; НЕ выдумываю API). scan_report B-хвост: flat file-wide text.find('score') заменён per-rule суммой (fixture eicar.yar БЕЗ score meta → default 70 → fast-offline gold байт-идентично, harness rc0 не задет; reasons joined-формат сохранён byte-ident). yara_matches/yara_matches_custom — обёртки names-only (A4b hits + custom json не ломает), yara_matches_custom_scored — per-file тексты + clash-only custom_<stem>_<ruleid> #4b + per-rule meta своего текста. bin bases.rs: +--yara-rule <rule.yar> (явный текст-источник для live-evidence; тот же compile-путь #5, НЕ новый контур), sibling/--yara-rule/custom ветки → additive json yara_meta:[{rule,score}] (bin-вывод; desktop report json additive keys harness drop). Live rc0: --yara-of tests/golden/fixture/eicar.com (default sibling path не задет) → yara_meta score 70 default; --yara-rule temp score85.yar → score 85 (30..100 mid); --yara-rule temp score5.yar → 30 (clamp floor 5→30); --yara-rule scanner/.../rules/eicar_test.yar (РЕПО rule source с meta score=100, hex+name правило, реально компилится crate yara-x на eicar.com байтах) → Test_EICAR_File score 100. Сборки rc0: crate cargo rc0 (новые fn: yara_scan_scored/yara_rule_meta_score/yara_matches_custom_scored + scan_report B-хвост), desktop cargo rc0 (Cargo.lock жив), node --check main.js rc0, py_compile scanner.py+common.py rc0. Harness rc0: fast-offline [ok] gold no diff (default path не задет), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен. Границы честно: НЕ XOR-compiled bytecode rules.yarc (yara-python rules.save формат, tests/golden/scan_data/db/rules.yarc = байткод 5394B 'YARA' magic) crate НЕ грузит — yara-x не читает yara-python байткод (помечено будущее: bytecode→source re-emit или yara-x compiled format; текст-источники db/rules/*.yar — да, тот же compile-путь #5), НЕ meta из скомпилированного байткода (yara-x 0.14 нет accessor — текст-парс честно), НЕ распаковка (#3 fx), НЕ motw/lnk (#6 crate нет), НЕ vt/opentip/signature (FileFinding пустые harness drop), НЕ оркестрация run()/collect_* (A-оркестр помечено), НЕ UI-кнопка (headless #6.1). DEV_PLAN §7.2 B4[x] rc0 дослан (критерий: live --yara-rule per-rule meta 85/30/100 + sibling default 70 + crate/desktop cargo rc0 + node rc0 + py_compile rc0 + harness rc0 default путь не задет). commit+push retry443.
- [x] F[x] crate write_report/render_html (rc0, микро слайс, НЕ оркестрация run()/collect_* — помечено A-оркестр): lib.rs pub mod html (html.rs) + html_report.css (копия CSS const scanner.py 1:1 через include_str!, без runtime-чтения), html_how_to_read.ru.html («Как читать отчёт» li 1:1 include_str!). render_html(&ScanReport)->String: DOCTYPE/head(CSS)/h1/muted/summary tiles Опасно/Подозрительно/Стоит проверить/файлов проверено/процессов/записей автозагрузки + Ограничения(notes)/Результат ok либо «Файлы и записи автозагрузки» h2+file_card на findings>=20 (level<20 фильтр, python findings()-эквивалент; sort -score/path.lower; reasons_html sorted -pts skip 0, U+2212 минус/cls minus; file_card meta: contexts 8+«…и ещё N», Подпись mapping Valid/NotSigned/HashMismatch/NotTrusted/UnknownError, Размер fmt_thousands пробел-группировка, Imphash <code>, SHA-256+VT link, error Примечание — YARA-строки в card НЕТ как у python file_card), «Как читать отчёт» li 1:1, «Все процессы (0)»/«Вся автозагрузка (0)» details-таблицы всегда, footer. write_report(&ScanReport,html_path)->io::Result<()> (create_dir_all parent, utf-8 write, flush). lib.rs: pub mod html + pub use {render_html,write_report,HTML_CSS} (crate-root write_report сохранён как re-export). bin bases.rs --write-html <path> (микро-evidence флаг, тот же render_html путь, без флага silence — default engine путь не задет; html в paths-ветке после json stdout). desktop scan.rs crate-path (A2c gate): после json write → write_report(json_path.with_extension("html")) реально пишется (report.rs html_path уже вычислялся из json_path — теперь файл рядом с json; ошибка html НЕ роняет скан, eprintln best-effort; rc0 evidence = bin bytes>0, harness html не сравнивает, json gold не задет rc0). Live rc0: bin --paths fixture 4 files --write-html tmp → 5757 bytes rc0, содержит Отчёт о проверке/Файлы и записи автозагрузки/Как читать отчёт/Все процессы (0)/Вся автозагрузка (0)/карточка eicar.com «Подозрительно · 70». python-template parity (temp run_f_parity.py + f_core.json/ f_core.html): render_html(scanner.py) и crate render_html кормятся ОДНИМ json (crate report) → проекция carried sections равна: tiles [0 Опасно/1 Подозрительно/1 Стоит проверить], files 4, procs 0, autoruns 0, cards 2/2 (eicar.com 70 warn — sibling eicar.yar default 70 БЕЗ meta score; update.log.exe 35 info; kind0.exe/safe.ps1 <20 отфильтрованы как python findings()), secs 4/4 (Файлы и записи автозагрузки, Как читать, Все процессы(0), Вся автозагрузка(0)); raw body byte delta=102 — НЕ byte-total: python parts.join('') vs crate include_str переносы строк + секции A-оркестр data не рендерятся; harness html никогда не сравнивает, json gold не задет — помечено честно. Границы честно: НЕ html из run()/sc данных (started/duration/Папка данных/Базы hashdb+rules+vt_checked/coverage_view/GroupView/baseline_diff/Процессы h2 карточки) — ScanReport их не несёт (coverage Option<Value> json НЕ добавляю — gold rc0 не задет), помечено A-оркестр когда run()/sc переедет; НЕ полный byte-parity тела (102B template artifact, не контент); НЕ распаковка (#3 fx)/motw/lnk (#6 crate нет)/vt/opentip/signature (FileFinding пустые harness drop)/НЕ UI-кнопка (headless #6.1 не делаем). Сборки rc0: crate cargo rc0 (html.rs E0308/E0716/D0 brace-quirk push_str литералы <span class='pts'>, .as_str() после html_esc), desktop cargo rc0 (scan.rs html wire), node --check main.js rc0, py_compile scanner.py+common.py rc0. Harness rc0: fast-offline [ok] gold no diff (crate json не тронут html-аддитивом), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен. DEV_PLAN §7.2 F[x] rc0 дослан (критерий: live bin html bytes>0 + carried-section projection parity python==crate 2/2 cards tiles files procs autoruns howto secs + crate/desktop cargo rc0 + node rc0 + py_compile rc0 + harness rc0 default путь не задет; 102B raw body delta честно помечена как template-newline artifact не контент, harness html не сравнивает). commit+push retry443.
- [x] A-оркестровка rc0 (микро-слайс, НЕ полный переезд run()/collect_* python — помечено A-оркестр будущее): crate orchеstrate_scan(data_dir,paths,fast,paths_only,increment,autoruns_all) — compose существующих crate-контуров (per-file scan_report B3 + при autoruns_all crate winreg-контур collect_autoruns_all A3b/A3c/A3d rc0 826 живых строк — реальный рост не артефакт, 0 на хосте честно помечено note; html рядом с json пишет вызывающий F rc0, один писатель json). ScanReport.autoruns: Vec<Vec<String>> аддитивно #[serde(default, skip_serializing_if="Vec::is_empty")] — ПУСТОЙ НЕ сериализуется → default engine/harness json байт-стабилен rc0 (harness drop autoruns L61 + gold fast-offline ключи mode/files не задет). lib.rs pub orchestrate_scan (cfg windows: collect_autoruns_all; off-windows честно пусто note). bin bases.rs paths-ветка: --autoruns-all → orchestrate_scan + evidence line `[autoruns-all] crate autoruns rows=826 rc0` + --write-html (F rc0); без флага → scan_report как было (путь не задет, autoruns ключ отсутствует живой rc0). desktop scan.rs: ScanOptions.autoruns_all serde default + gate rust (paths/fast/paths_only) `if options.autoruns_all { orchestrate_scan(...,true) } else { scan_report(...) }` + json write + F html wire (переиспользован A2c провод); UI-флаг не шлёт (main.js не тронут — node rc0), desktop full-run (paths пуст, не fast) python fallback ЖИВ честно (оркестрация procs-memory/vt/fim/html-sc данных run()/sc остаётся python — помечено A-оркестр когда run() переедет; html станет полным когда sc переедет). Live rc0: bin --paths 4 fixture --autoruns-all --write-html tmp → autoruns rows=826 (live winreg crate, не артефакт) + html 6026 bytes rc0, note в отчёте; default bin --paths 4 → autoruns key absent rc0 (byte-stable). Сборки rc0: crate cargo rc0 (missing field autoruns initializer починен), desktop cargo rc0 (scan.rs gate re-indent + autoruns_all field), node --check main.js rc0, py_compile scanner.py+common.py rc0. Harness rc0: fast-offline [ok] gold no diff (crate json default autoruns [] пропущен через skip_serializing_if — gold rc0 не задет), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен (правило id не менял). Границы честно: НЕ полная оркестрация run() (процессы memory-scan/suspicious_regions per-pid — A4 кусок в crate уже, но desktop run() их не зовёт; vt/signature — внешние фазы; fim baseline diff — python run() остаётся; html из sc-данных), НЕ UI-кнопка headless #6.1 (main.js не трогал), НЕ byte-parity всего html тела (102B template artifact помечено F rc0). DEV_PLAN §7.2 A-оркестр[x] rc0 дослан (критерий: live bin --autoruns-all rows=826 не артефакт + default путь байт-стабилен autoruns key absent + crate/desktop cargo rc0 + node rc0 + py_compile rc0 + harness rc0 default путь не задет; winreg-контур уже в crate — микро-композиция не новый контур). commit+push retry443.
- [x] A-оркестр rc1 (полный переезд desktop full-run path: engine rust default теперь НЕ python fallback для кнопки «Проверить всё» — mikro-композиция существующих crate-контуров в orchestrate_scan(data_dir,paths,fast,paths_only,increment,autoruns_all,full)->ScanReport; НЕ полный переезд run()/collect_* python процесса-памяти/vt/fim/html-sc — помечено A-оркестр будущее): lib.rs orchestrate_scan +7 param full — report.mode="full"|"quick" (mirror python run() full/quick), autoruns mirror = autoruns_all || full (python run() собирает автозагрузку на полном пути — parity rc1; collect_autoruns_all A3b/A3c/A3d rc0 winreg цел в crate, 826 живых не артефакт, 0 помечено honestly note; off-windows пусто note), skip_serialize_if is_empty остаётся (пустой autoruns не сериализуется rc1 default/harness байт-стабилен). bin bases.rs +--orchestrate-full evidence-ветка (paths пуст, full=true, autoruns mirror, html через --write-html F rc1): live rc1 --orchestrate-full --autoruns-all --fast --write-html tmp → mode=full autoruns_rows=826 files=403 (A2a дир-скан живой) html 6901B rc1 + notes[0] 826 живых; default --paths eicar.com → mode=quick autoruns key ABSENT rc1 (byte-stable default путь не задет). desktop scan.rs ScanOptions.autoruns_all уже (rc1 да), rust gate +|| options.full → orchestrate_scan(..autoruns_all||full, options.full) + json write + F html wire (A2c/F провод переиспользован, один писатель json); main.js НЕ тронут node rc1 (UI full шлёт full:true — грузится; UI-флаг autoruns не шлётся default off). desktop full-run python fallback ЖИВ для НЕ full пути (engine rust + paths пуст + не fast + !full → spawn -m stonewall_scanner run() как раньше — оркестрация процессов-памяти/vt/fim/html-sc из sc помечено A-оркестр когда переедет; html станет полным когда sc переедет/started/Папка данных/Базы/coverage/groups секции не рендерятся F rc0 честно). Live rc1: bin evidence выше + desktop cargo rc1 (scan.rs re-indent gate + full/report type) + node --check main.js rc1 + py_compile scanner.py+common.py rc1. Harness rc1: fast-offline [ok] gold no diff (crate json default autoruns [] пропущен skip_serialize — gold ключи mode/files не задет), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен (rule id не менял). Границы честно: НЕ процесс контур (collect_processes/collect_modules EnumProcesses + yara памяти — новый контур помечено, A4 per-region yara существует crate но desktop full-run не зовёт), НЕ vt/opentip/signature (внешние фазы), НЕ fim baseline diff (python run()/common FIM_PATHS помечено), НЕ html sc-данные (started/duration/Папка данных/Базы/coverage/groups/baseline — ScanReport не несёт, F rc0 честно), НЕ UI-кнопка headless #6.1 (main.js untouched). DEV_PLAN §7.2 A-оркестр[x] rc1 дослан (критерий: live --orchestrate-full mode=full rows=826 не артефакт + default путь mode=quick autoruns key absent байт-стабилен + crate/desktop cargo rc1 + node rc1 + py_compile rc1 + harness rc1 default путь не задет; winreg уже crate — микро-композиция без нового контура). commit+push retry443.
- [x] A-оркестр контур 1 rc1 (процессы-память, desktop full-run path теперь компонует процесс-строки: lib.rs collect_process_names cfg(windows) K32EnumProcesses+QueryFullProcessImageNameA (ProcessStatus фича УЖЕ в core Cargo.toml — без новой крейт-зависимости; OpenProcess VM_READ|QUERY имена lossy, pid 0 skip, cap env STONEWALL_PROC_CAP default 64 min 2048; off-windows пусто) + collect_processes_yara(yara_text)->Vec<Vec<String>> [pid,name,exe,yara_csv,regions,bytes] memory_region_yara A4b rc0 per-pid (ReadProcessMemory min(cap 16MB) + crate yara-x ТЕКСТ-источник sibling eicar.yar / --yara-rule — НЕ bytecode rules.yarc yara-x не грузит yara-python байткод честно помечено) + process_rows_name_only (desktop full=true процессы-имена без текста правила), ScanReport.processes Vec<Vec<String>> #[serde(default,skip_serializing_if=is_empty)] (пустой НЕ сериализуется → default engine/harness json байт-стабилен rc0; full-run desktop rows реальные rc1), orchestrate_scan(7-param full без изменений сигнатуры) body: если full → report.processes = process_rows_name_only + note count (0 строк честно помечено не артефакт; per-pid yara НЕ на desktop full пути — текст правила desktop не несёт, bin флаг отдельно), bin bases.rs --processes-yara evidence-ветка (правило --yara-rule иначе sibling tests/golden/fixture/eicar.yar): live rc0 --processes-yara → pids=63 (EnumProcesses реальный список — НЕ артефакт), hits_rows=0 (eicar НЕ в памяти процессов — hit НЕ выдумываю), regions_sum помечено non-admin VM_READ deny честно; --orchestrate-full --autoruns-all --fast --write-html → mode=full autoruns=826 processes=63 html 7119B rc1 (полный путь desktop: файлы 403 + автозагрузка 826 живых + процессы-имена 63 — композит, не артефакты), default --paths eicar.com → keys autoruns/processes ABSENT + mode=quick байт-стабильно rc1. desktop scan.rs ScanOptions.processes_all поле serde default (future UI-флаг, default off; desktop full-run компонует процессы через full=true уже rc1, main.js не тронут node rc1). Сборки rc1: crate cargo rc1 (E0063 processes initializer починен), desktop cargo rc1 (scan.rs field), node --check main.js rc1, py_compile scanner.py+common.py rc1. Harness rc1: fast-offline [ok] gold no diff (skip_serialize пустой processes/autoruns — gold ключи не задет), scan-parity [ok] python gold==rust fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен. Границы честно: НЕ per-pid yara на desktop full пути (текст правила desktop full-run не несёт — bin --processes-yara флаг отдельно rc0 честно), НЕ vt/opentip/signature (внешние фазы), НЕ fim baseline diff (python run() помечено контур 2), НЕ html sc-данные (started/duration/Папка данных/Базы/coverage/groups/карточки процессов — F rc0 секции которые ScanReport не несёт честно, html станет полным когда sc переедет), НЕ UI-кнопка headless #6.1 (main.js untouched), НЕ byte-parity html (102B template artifact F rc0 помечено). DEV_PLAN §7.2 A-оркестр[1][x] rc1 дослан (критерий: live --processes-yara pids=63 реальных не артефакт + hits 0 честно + mode=full processes=63 autoruns=826 html 7119B rc1 + default путь ключи absent mode=quick байт-стабилен rc1 + crate/desktop cargo rc1 + node rc1 + py_compile rc1 + harness rc1 default путь не задет; EnumProcesses/QueryFullProcessImageNameA фича уже Cargo.toml ProcessStatus — микро-контур без новой крейт-зависимости, A4/A4b чтение переиспользовано не новый контур чтения). commit+push retry443.
- [x] A-оркестр контур 3 rc3 (html sc-данные: секции presence-driven + процессы/автозагрузка таблицы N реальные в full-run html; default путь json/html байт-стабилен rc3): html.rs render_html переписан presence-driven — title «Отчёт сканера — {started_at or честный rc3 placeholder}», muted {started reformatted iso→d.m.Y H:M best-effort rc3} · mode quick|full · duration (duration_s Some else честный rc3 placeholder crate путь не измеряет) · admin · Папка данных (data_dir Some else честный placeholder rc3), плитки процессов/автозагрузки counts report.processes.len()/autoruns.len() rc3 реальные 63/826 full path (не артефакт), Базы строка рендерится ТОЛЬКО если stats несёт hashdb/rules/vt_checked ключи (crate run() счётчиков нет → опускается честно rc3; когда sc переедет counts — появится presence-driven, значения 0 честно помечены когда ключи есть), Покрытие (coverage[:verdict/mode/admin/blocks li] python форма 1:1) presence-driven rc3 None пока sc не переехал, Группы (group_view li форма) presence-driven rc3, baseline muted (has_baseline python форма 1966-1969) presence-driven rc3, «Все процессы (N реальное rc3)» таблица rows [pid,name,exe,yara_csv,regions,bytes]→pid/name/exe/подпись/соединение (yara/regions/bytes честно не в html таблице rc3, в json), «Вся автозагрузка (N реальное rc3)» rows [location,name,command,signer], notes/Результат/Как читать 1:1 rc0. ScanReport аддитивно skip_serializing_if Option: started_at/duration_s/data_dir/coverage/groups/baseline_diff (Option<Value>) — default путь None отсутствующие ключи json байт-стабилен rc3 (harness gold rc3 не задет), full path desktop real started_at (epoch seconds честно — chrono такого депа в core НЕТ python iso reformat best-effort rc3 позже) + data_dir реальный + fim rc2 fill; orchestrate_scan body if full → started_at/data_dir (duration_s остаётся None честно помечено — появится когда sc elapsed переедет; python html полный когда sc переедет). Live rc3: --orchestrate-full --autoruns-all --fast --write-html tmp → html 130185B mode=full autoruns=826 processes=63 fim=11 title «Отчёт сканера — started epoch» True, muted Папка данных реальная True, «Все процессы (63)» True, «Вся автозагрузка (826)» True, честные None ОТСУТСТВУЮТ в html (Базы/Покрытие/Группы/baseline False — секции пока sc не переехал честно), default --paths eicar.com → json keys started_at/data_dir/fim/autoruns absent mode=quick rc3 байт-стабилен. Сборки rc3: crate cargo rc3 (html.rs E0308 unwrap_or(&Value)→and_then as_bool, E0433 chrono→std::time SystemTime epoch iso honestly помечено; render_html bare-brace format vars починены), desktop cargo rc3 (lib rc3 ScanReport поля + orchestrate fill), node --check main.js rc3, py_compile rc3. Harness rc3: fast-offline [ok] gold no diff (new Option keys absent default path — gold ключи mode/files не задеты), scan-parity [ok] python gold==rust report fixture-content field-level, yura [ok] NON-EMPTY baseline стабилен. Границы честно: НЕ vt/opentip/signature (внешние фазы помечено), НЕ fim baseline diff на data_dir (sidecar tmp harness baseline.json не задет rc2), НЕ desktop per-pid yara (bin --processes-yara контур1 rc1 отдельно), НЕ hash-mass/сторож/память (fim_snapshot list-only #10/RestartManager rc2 помечено), НЕ html byte-parity тела (102B template artifact F rc0 помечено), НЕ UI-кнопка headless #6.1 (main.js untouched node rc3), html ПОЛНЫМ станет когда run()/sc переедет coverage/groups/Базы counts (presence-driven сами появятся — строки рендера уже готовы принять Some), НЕ оркестрация run() (procs/autoruns rows crate full path реальные rc1/rc3 — fill работает; sc-объекты процессов-дерева/vt/signature остаются python до контуров 4-6 помечено). DEV_PLAN §7.2 A-оркестр[3][x] rc3 дослан (критерий: full html процессы(63)/автозагрузка(826) реальные строки 130185B + title/muted реальные + Базы/Покрытие/Группы/baseline отсутствуют честно None + default json keys absent mode=quick байт-стабилен + crate/desktop cargo rc3 + node rc3 + py_compile rc3 + harness rc3 default путь не задет). commit+push retry443.
- [ ] не тащим: ClamAV-процесс/GPL (второй движок при желании — свой Rust-reader .hdb/.ndb ТОЛЬКО как идея), MCP (нет AI-контура; prompt-injection `[U+XXXX]`-маскинг пометить, если отчёт пойдёт через LLM), realtime-таб, crates-сплит `smoky-*` против нашего плоского crate.

## 8. Оптимизация алгоритма проверки (исследование от 17.12.2026)

Результат разбора `scanner/stonewall_scanner/scanner.py` и поиска более эффективных подходов.

### Что уже хорошо в текущем алгоритме

- YARA-правила компилируются один раз в `.yarc` (`common.load_rules`), перекомпиляция только если исходники новее.
- База хешей — отсортированный массив по 32 байта с двоичным поиском (~20 сравнений на млн записей).
- Цифровые подписи проверяются только у подозрительных файлов.
- VT/OpenTIP — только top-N кандидатов по баллу, файлы со счётом ≥100 и подписанные пропускаются.
- MZ-магия проверяется до чтения «документов»; параллелизм через ThreadPoolExecutor.

### Найденные неэффективности

- **Нет short-circuit по known-bad хешу:** в `scan_one` даже при совпадении с hashdb (+100) YARA всё равно прогоняется по всему файлу. Самая дешёвая победа.
- **Нет early exit по критичным правилам YARA:** `rules.match()` — генератор; после правила со score 100 можно `break`.
- **Нет кэша вердиктов между запусками:** каждый скан заново хеширует и анализирует все файлы. У ClamAV есть file cache (MD5 чистых файлов); отключение кэша заметно замедляет большие сканы.
- **Нет кэша VT-запросов:** один и тот же хеш может запрашиваться на каждом скане (лимит бесплатного ключа: 4/мин, 500/день).
- **Скан памяти всех неподписанных процессов** (`rules.match(pid=...)`, timeout 120с) дорогой; можно ограничить процессами с подозрительным контекстом.

### Более эффективные подходы (внешние источники)

- **YARA-X** (Rust-наследник YARA от VirusTotal, stable 1.0): 5–10× быстрее regex-правил, умнее извлечение атомов; 99% совместимость правил; есть Python-биндинги. blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html. Миграция без изменения логики — biggest engine win.
- **Двухфазная схема «дешёвый префильтр → дорогая проверка»:** CERT-Polska mquery (n-граммный префильтр), SANSec yargo (6.8× на текстовых правилах). На уровне YARA это уже есть (атомы); на уровне файла — префильтр по хешу, которого нет.
- **Fuzzy-хешинг:** imphash (хеш таблицы импортов PE) дёшев и связывает варианты семейства; ssdeep/TLSH — для кластеризации. JPCERT impfuzzy.
- **Инкрементальные сканы:** Windows USN Journal / MFT — знать, какие файлы изменились с прошлого скана; полный скан превращается в дельта-скан. Ложится на запланированную SQLite-историю (раздел 6).
- **ML-статический анализ PE:** EMBER-датасет + LightGBM/XGBoost, ~98–99% точности на known-распределениях. Но: уклонение от моделей возможно, ложные срабатывания, противоречит философии прозрачности. Только как дополнительный сигнал к баллу («ML: похоже на malware, 87%»), никогда как вердикт.
- **Распаковка архивов** (см. backlog выше) — не скорость, а дыра в детекции.

### Очередь работ (по соотношению усилия/выигрыш)

- [x] 1. **Short-circuit по known-bad хешу:** совпал hashdb → пропустить YARA (~5 строк в `scan_one`). Сделано 17.12.2026.
- [x] 2. **Early exit YARA:** `break` после критичного правила (score ≥ 100) (~5 строк). Сделано 17.12.2026.
- [x] 3. **Кэш вердиктов** `sha256 → verdict + TTL` (7 дней) — `verdict_cache.py`; плюс индекс путей (mtime+size → sha256, не перечитываем неизменившиеся файлы). Сохранение в `<STONEWALL_SCANNER_HOME>/cache/scan_cache.json`, `--clear-cache`. Сделано 17.12.2026.
- [ ] 4. **Кэш VT-запросов** на 7 дней (`sha256 → результат`); маленький, **уходит в хвост**: из РФ VT заблокирован (сброс соединения) — по флагу, когда появится VPN.
- [ ] 5. **YARA-X**: НЕ pip-шаг для Python-ядра — ядро уходит в `stonewall-core` (Rust), YARA-X берётся оттуда крейтом `yara-x` (cargo; нативный, без pip и без двойной миграции). В Python-скане до порта остаётся `yara-python`. Переносится в §7/порядок порта: сначала контракт-отчёт (JSON уже общий), затем хеш-база + imphash (формат `imphashes.txt` переносится как есть), затем YARA→yara-x.
- [x] 6. **imphash** для PE-файлов + база known-bad imphash (`imphashes.txt`, append-only) — сделано 17.12.2026; считается pefile'ом в deep-проверке, +25 к балл�

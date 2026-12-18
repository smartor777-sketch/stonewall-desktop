# StoneWall Desktop

Десктопная оболочка (Tauri + Python) для открытого сканера [glassbox-antivirus](https://github.com/AlexKorole/glassbox-antivirus) + Rust crate `stonewall-core` (strangler-переход, паритет гейты golden-harness).

StoneWall Desktop **не заменяет** полноценный антивирус. Это «второе мнение» по запросу. Код сканера лежит в `scanner/` и обновляется вручную — пакет `glassbox-antivirus` из PyPI **не** используется; ставятся только зависимости `yara-python`, `psutil`, `pefile`. Rust-крейт движка: `stonewall-core` (cargo build из `stonewall-desktop\stonewall-core`).

**Что честно не обещается:** нет реального времени, нет minifilter-драйвера, нет kernel/rootkit detection, нет лечения/дизинфекции, нет проверки диска/SMART/FS, нет проверки BIOS/UEFI/bootloader, нет self-defense/самозащиты, нет офлайн-выгрузки VirusTotal, нет гарантии новых/unknown. Трояны, как правило, удаляются/карантинятся, а не «лечатся». «Вирусные базы» в смысле сигнатур/хешей содержат не живые вирусы, а знания о вредоносном ПО.

**Сеть и удаление:** никакой телеметрии и фоновой работы. Файлы не загружаются; на VirusTotal уходит только SHA-256 + ключ, если включена VT-проверка. `offline`/`no-vt` отключают сеть. `update` скачивает базы. Ничего не удаляется без пользователя; карантин — с подтверждением и возможностью restore.

GitHub: https://github.com/smartor777-sketch/stonewall-desktop/

## Версия и статус

**v0.3.4**. Подробный план и актуальное состояние: [docs/DEV_PLAN.md](docs/DEV_PLAN.md).

- Этап 1 — Tauri-мост, статус, вкладки, i18n, тема
- Этап 2 — Python 3.10+ x64 detection, зависимости, ключи
- Этап 3 — scan async + cancel + отчёт; частично прогресс
- Этап 4 — карточки/сводка/HTML; частично (сортировка, фильтр по уровню и поиск по пути есть)
- Этап 5 — update DB + keys; частично
- Слайсы strangler-перехода (rc0, честно в DEV_PLAN §7): #1 bases JSON-паритет, #2 hashes.bin бинарный поиск, #2.5 scan-path контракт + imphash VALUE `40445b39…` (pefile≡rust, 44 имени), #3 imphash DB-слой, **#5 YARA-X — оба движка непустой матч `EICAR_Test_File_Ascii` (yara-python ≡ yara-x, harness v7 `tests/golden/scan_parity.py` case `yura-parity`)**; #4 VT/OpenTIP — не трогаем.
- История прошлых сканов и SQLite — в плане, ещё не реализовано

## Запуск

```
npm install
npm run tauri dev
```

Или ярлык `StoneWall Desktop`. Открыть `src/index.html` обычным браузером даёт demo-режим.

Проверка JS:

```
npm run check:js
```

Rust-крейт (движок-паритет):

```
cd stonewall-core
cargo build
```

## Данные и настройки

`%LOCALAPPDATA%\stonewall-desktop` (`STONEWALL_HOME` override; сканеру передаётся `STONEWALL_SCANNER_HOME`):

- `config.json` — `vt_api_key`, `abusech_auth_key`, атомарно `tmp+rename`, **не коммитить**;
- `db`, `reports`, `quarantine`, `local_rules`, `logs`, (план) `history`, (план) `stonewall.db`.

**Хранение:** настройки — plain JSON; отчёты — `report_*.json/html`; история MVP — append-only JSONL; SQLite — позже как индекс/кэш. Отдельный `scanner/VERSION` — версия локального сканера, не версия GUI.

## Golden-harness (паритет-гейты)

`tests/golden/run.py` (v5, bundle 6/6 rc0 внешний процесс), `tests/golden/scan_parity.py` (v7 канон: imphash-db/imphash-compute/scan-parity/yura-parity). Фикстуры `tests/golden/fixture/*` gitignored. Прогон из корня репозитория (cwd-чувствительность bin fixture-путей).

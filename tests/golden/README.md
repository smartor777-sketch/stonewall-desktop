# Golden-контракт (арбитр для strangler-перехода на Rust, DEV_PLAN §7 и этап 0/9)

Назначение: эталонные отчёты Python-сканера на контрольном наборе, с которыми диффится Rust-коре
(`--engine rust`) на слайсе #1 (bases-parity) и дальше. Пока Rust-ядра нет — это self-consistency
гейт Python-части: повторный прогон не должен менять нормализованный отчёт.

## Структура

```
tests/golden/
  run.py          — генератор+дифф (два режима: --generate, --diff, --self-check)
  README.md       — этот файл
  fixture/        — контрольный набор (генерируется: run.py --init; НЕ коммитится)
  gold/<case>.{json,html}  — нормализованные эталоны (НЕ коммитятся: машинно-зависимые sha же входа)
```

## Контрольный набор (fixture)

- `eicar.com` — EICAR (в hashdb после «Обновить базы» → вердикт опасности, +100 known-bad).
- `kind0.exe` — подписанный системный/интерпретатор exe (копия sys.executable; чистый файл, низкий балл).
- `update.log.exe` — PE с двойным расширением (`.log` + `.exe`) → +35 маскировки + imphash в deep-проверке (тренирует `imphash_of` + файловую часть).
- `safe.ps1` — скрипт в fixture (НЕ собирается: теги папки не risky — проверка negative-path: файл не в отчёте).

Ожидаемые утверждения в `--diff`: eicar.com в списке файлов со score>=100; у kind0.exe imphash непустой; update.log.exe в списке (PE собирается независимо от тегов).

## Нормализация (normalize.py логика в run.py)

- `started`, даты вида `dd.mm.YYYY HH:MM`, re-ISO timestamps → `{TS}`/`{DATE}`;
- абсолютные пути: `os.getcwd()` репо, `USERPROFILE`, `LOCALAPPDATA`, сам fixture → `{FIXTURE}` (обратные слэши тоже);
- sha256/imphash/score/size остаются (детерминированы на том же fixture);
- процессы/autoruns не трогаются (pain: пустой набор в fast-режиме).

Важно: путь данных для прогона — **реальный** `%LOCALAPPDATA%\stonewall-desktop` (как у desktop),
чтобы parity-слайс сравнивал одинаковые базы. `imphash learn` пишет только в imphashes.txt (в отчёт не попадает),
поэтому повторный прогон нормализованно стабилен.

## Запуск

```
python tests\golden\run.py --init            # собрать fixture (повторяемо)
python tests\golden\run.py --generate        # прогон + записать gold (1 case: fast-offline)
python tests\golden\run.py --diff            # прогон + сравнить с gold (exit 0/1; unified-хвост)
python tests\golden\run.py --self-check      # generate → diff (должен быть 0: идемпотентность)
python tests\golden\run.py --diff --case fast-offline
```

Флаги: `--python PY`, `--data-dir DIR`, `--fixture DIR`, `--gold-dir DIR`, `--scanner-root DIR` (по умолчанию репо).

## Заметки для Rust-слайса

- Тот же прогон для `stonewall-core` (CLI: same flags+exit codes `0/1/2`) → те же gold, тот же `run.py --diff` (case один и тот же). Контракт — JSON от `_case`; HTML не обязателен для машинного диффа, но `--diff` сравнивает оба, чтобы ловить регрессии рендера.
- Cross-machine: gold не коммитится намеренно (нулевой срез — локальный дифф; пиннинг fixture для матрицы Win10/11 — этап 9).
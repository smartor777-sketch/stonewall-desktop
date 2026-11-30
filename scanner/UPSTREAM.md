# Локальная копия сканера

Содержимое `scanner/glassbox_antivirus/` — снимок открытого проекта
[glassbox-antivirus](https://github.com/AlexKorole/glassbox-antivirus),
коммит `1bebafbc449d728398aa785bca427a1f74318f8c` от 27 ноября 2026 года.

Лицензия исходного кода — MIT, текст в `scanner/LICENSE`.

StoneWall Desktop **не ставит пакет `glassbox-antivirus` из PyPI** и не зависит от
обновлений upstream: все проверки и эвристики берутся из этой папки репозитория.
Если в исходном проекте появятся новые функции, их нужно вручную сравнить и
перенести сюда, после чего зафиксировать новую версию в `scanner/VERSION`.

Зависимости (`yara-python`, `psutil`, `pefile`) ставятся в найденный Python
кнопкой «Установить сканер» — код сканера при этом остаётся локальным.

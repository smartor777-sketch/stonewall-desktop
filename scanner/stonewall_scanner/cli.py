"""Командная строка: stonewall scan | update | selftest | quarantine | config."""
import argparse
import getpass
import os
import re
import shutil
import subprocess
import sys

from . import common, quarantine, scanner, update_db


def _elevate(argv):
    """Перезапускает команду в новом окне с правами администратора (Windows)."""
    import ctypes

    args = [a for a in argv if a != "--elevate"] + ["--pause"]
    # Окно с правами администратора не наследует ни текущую папку, ни переменные окружения.
    # Поэтому явно передаём, где лежит код (важно при запуске без установки)
    # и какую папку данных использовать.
    pkg_parent = os.path.dirname(common.PKG_DIR)
    code = (f"import os,sys;sys.path.insert(0,{pkg_parent!r});"
            f"os.environ['STONEWALL_SCANNER_HOME']={common.DATA_DIR!r};"
            f"os.environ['STONEWALL_SCANNER_HOME_FROM']={common.DATA_DIR_SOURCE!r};"
            "from stonewall_scanner.cli import main;sys.exit(main(sys.argv[1:]))")
    params = subprocess.list2cmdline(["-c", code] + args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    if rc <= 32:
        print("[!] Не удалось получить права администратора (запрос отклонён или ошибка).")
        return 1
    print("Проверка запущена в отдельном окне с правами администратора.")
    return 0


def _same_path(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


# Что сканер хранит в папке данных. Переносятся и удаляются только эти объекты,
# поэтому чужие файлы в выбранной папке (например, если выбран целый диск) не трогаются.
DATA_ITEMS = ("config.json", "db", "reports", "quarantine", "local_rules")


def _stats(path):
    """(число файлов, общий размер) для файла или папки — для проверки копии."""
    if os.path.isfile(path):
        return 1, os.path.getsize(path)
    count = size = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            count += 1
            size += os.path.getsize(os.path.join(root, f))
    return count, size


def _remove(path):
    if os.path.isdir(path):
        shutil.rmtree(path)
    elif os.path.exists(path):
        os.remove(path)


def _transfer(old, new, keep_old):
    """Копирует данные сканера из old в new, проверяет копию и (если не keep_old) удаляет оригиналы."""
    items = [n for n in DATA_ITEMS if os.path.exists(os.path.join(old, n))]
    done = []
    try:
        for name in items:
            src, dst = os.path.join(old, name), os.path.join(new, name)
            if os.path.isdir(src):
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
            done.append(name)
            if _stats(src) != _stats(dst):
                raise OSError(f"копия «{name}» не совпадает с оригиналом")
    except OSError as e:
        for name in done:
            _remove(os.path.join(new, name))
        print(f"[!] Не удалось перенести данные: {e}")
        print("    Ничего не изменено, сканер продолжает работать со старой папкой.")
        return None
    if not keep_old:
        for name in items:
            _remove(os.path.join(old, name))
    return items


def _set_home(value, force, keep_old):
    """Выбирает свою папку данных или возвращает папку по умолчанию и переносит туда данные."""
    default = common.default_data_dir()
    new = default if value.strip().lower() in ("default", "по-умолчанию", "умолчание") else common.normalize_path(value)
    if os.path.isfile(new):
        print(f"[!] Это файл, а нужна папка: {new}")
        return 1
    pkg = common.PKG_DIR
    if _same_path(new, pkg) or os.path.normcase(new).startswith(os.path.normcase(pkg) + os.sep):
        print("[!] Нельзя хранить данные внутри папки с кодом сканера: при обновлении они пропадут.")
        return 1
    if common.inside_git_repo(new) and not force:
        print(f"[!] Папка {new} находится внутри git-репозитория.")
        print("    Там лежит config.json с ключами, и его легко случайно опубликовать.")
        print("    Выберите другую папку или повторите команду с --force, если понимаете риск.")
        return 1

    old = common.DATA_DIR
    if _same_path(new, old):
        print(f"[i] Эта папка уже используется: {new}")
        return 0
    os.makedirs(new, exist_ok=True)

    moved = None
    occupied = [n for n in DATA_ITEMS if os.path.exists(os.path.join(new, n))]
    if occupied:
        print(f"[i] В {new} уже есть данные сканера ({', '.join(occupied)}), переносить ничего не буду.")
        print(f"    Старые данные остались в {old} — удалите их вручную, если они не нужны.")
    elif os.path.isdir(old):
        moved = _transfer(old, new, keep_old)
        if moved is None:
            return 1

    if _same_path(new, default):
        if os.path.isfile(common.HOME_POINTER_FILE):
            os.remove(common.HOME_POINTER_FILE)
        print(f"[+] Папка данных — по умолчанию: {new}")
    else:
        os.makedirs(os.path.dirname(common.HOME_POINTER_FILE), exist_ok=True)
        with open(common.HOME_POINTER_FILE, "w", encoding="utf-8") as f:
            f.write(new + "\n")
        print(f"[+] Папка данных теперь: {new}")
        print(f"    Выбор запомнен в файле {common.HOME_POINTER_FILE}")

    if moved:
        if keep_old:
            print(f"    Скопировал данные из {old}. Старая копия оставлена (--keep-old).")
        else:
            print(f"    Перенёс данные из {old}: {', '.join(moved)}.")
            # Опустевшую свою папку убираем; папку по умолчанию оставляем — там может лежать home.txt.
            if not _same_path(old, default):
                try:
                    os.rmdir(old)
                except OSError:
                    pass
    if common.DATA_DIR_SOURCE == "env":
        print("[!] Сейчас задана переменная окружения STONEWALL_SCANNER_HOME — пока она есть, используется она.")
    return 0


def _ask_secret(label):
    try:
        return getpass.getpass(f"Вставьте ключ {label} (символы не отображаются) и нажмите Enter: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _set_keys(args):
    try:
        cfg = common.read_config_file()
    except Exception as e:
        print(f"[!] Не удалось прочитать {common.CONFIG_FILE}: {e}")
        print("    Исправьте файл вручную или удалите его, он создастся заново.")
        return 1
    for field, value, label in (("vt_api_key", args.vt_key, "VirusTotal"),
                                ("abusech_auth_key", args.abusech_key, "abuse.ch")):
        if value is None:
            continue
        if value == "-":
            value = _ask_secret(label)
            if value is None:
                continue
        value = value.strip()
        cfg[field] = value
        if not value:
            print(f"[+] Ключ {label} удалён.")
            continue
        print(f"[+] Ключ {label} сохранён (заканчивается на …{value[-4:]}).")
        if field == "vt_api_key" and not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            print("    Внимание: ключ VirusTotal обычно состоит из 64 символов 0–9 и a–f. "
                  "Проверьте, что скопировали его целиком.")
    common.write_config_file(cfg)
    return 0


def _config(args):
    keys_given = args.vt_key is not None or args.abusech_key is not None
    if args.home is not None:
        if keys_given:
            print("[!] Сначала смените папку (--home), а ключи задайте отдельной командой.")
            return 1
        return _set_home(args.home, args.force, args.keep_old)
    if keys_given:
        rc = _set_keys(args)
        if rc:
            return rc
        print()

    cfg = common.load_config()
    info = common.load_db_info()
    print(f"Папка данных:   {common.DATA_DIR}  ({common.data_dir_source_text()})")
    print(f"Файл настроек:  {common.CONFIG_FILE}")
    print(f"Свои правила:   {common.LOCAL_RULES_DIR}")
    print(f"Отчёты:         {common.REPORTS_DIR}")
    print(f"Карантин:       {common.QUARANTINE_DIR}")
    print()
    print(f"Ключ VirusTotal: {'задан' if cfg.get('vt_api_key') else 'не задан'}")
    print(f"Ключ abuse.ch:   {'задан' if cfg.get('abusech_auth_key') else 'не задан'}")
    if info.get("updated"):
        print(f"Базы обновлены:  {info['updated']} (хешей: {info.get('hashes', 0)}, правил: {info.get('rules', 0)})")
    else:
        print("Базы ещё не скачаны: нажмите «Обновить базы» в StoneWall Desktop.")
    print()
    if not (cfg.get("vt_api_key") and cfg.get("abusech_auth_key")):
        print("Задать ключи:       в настройках StoneWall Desktop")
    if not info.get("updated"):
        print("Скачать базы:       «Обновить базы» в StoneWall Desktop")
    print("Запустить проверку: «Быстрая проверка» или «Полная проверка» в StoneWall Desktop")
    if args.open:
        if common.IS_WIN:
            subprocess.Popen(["notepad.exe", common.CONFIG_FILE])
        else:
            print(f"Откройте файл в редакторе: {common.CONFIG_FILE}")
    return 0


class RuParser(argparse.ArgumentParser):
    """argparse с русскими заголовками справки."""

    def __init__(self, *args, **kwargs):
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        self._positionals.title = "команды и аргументы"
        self._optionals.title = "параметры"
        self.add_argument("-h", "--help", action="help", help="показать эту справку")

    def format_usage(self):
        return super().format_usage().replace("usage:", "запуск:", 1)

    def format_help(self):
        return super().format_help().replace("usage:", "запуск:", 1)

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: ошибка: {message}\n")


QUICK_START = """быстрый старт:
  сохранить ключи VirusTotal и abuse.ch в настройках StoneWall Desktop
  «Обновить базы»                 скачать базы
  «Быстрая проверка» / «Полная проверка»   проверить компьютер
  «Проверка памяти»              самая быстрая проверка — только память процессов

подробнее о команде: КОМАНДА -h"""


def build_parser():
    ap = RuParser(
        prog="stonewall-desktop",
        description="StoneWall Desktop — лёгкий антивирусный сканер для Windows. Ничего не удаляет без вашего подтверждения.",
        epilog=QUICK_START,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"StoneWall Desktop scanner {common.__version__}",
                    help="показать версию")
    sub = ap.add_subparsers(dest="cmd", metavar="команда")

    s = sub.add_parser("scan", help="проверить компьютер",
                       epilog="обычный запуск: «Быстрая проверка» в StoneWall Desktop")
    scanner.add_arguments(s)
    s.add_argument("--elevate", action="store_true", help="перезапуститься с правами администратора")
    s.add_argument("--pause", action="store_true", help=argparse.SUPPRESS)

    u = sub.add_parser("update", help="скачать или обновить базы")
    update_db.add_arguments(u)

    sub.add_parser("selftest", help="проверить, что базы и правила работают")

    b = sub.add_parser("bases", help="проверить доступность баз (хеши + правила), без проверки файлов")
    b.add_argument("--json", action="store_true", help="машиночитаемый вывод — одна строка JSON")

    q = sub.add_parser("quarantine", help="карантин: add, list, restore, delete")
    quarantine.add_arguments(q)

    c = sub.add_parser("config", help="настройки: папка данных и ключи")
    c.add_argument("--open", action="store_true", help="открыть файл настроек в Блокноте")
    c.add_argument("--home", metavar="ПАПКА",
                   help="хранить данные в своей папке; «default» — вернуть папку по умолчанию")
    c.add_argument("--keep-old", action="store_true",
                   help="при смене папки скопировать данные и оставить старую копию")
    c.add_argument("--force", action="store_true", help="разрешить папку данных внутри git-репозитория")
    c.add_argument("--vt-key", nargs="?", const="-", metavar="КЛЮЧ",
                   help="сохранить ключ VirusTotal; без значения спросит его скрытым вводом; \"\" — удалить")
    c.add_argument("--abusech-key", nargs="?", const="-", metavar="КЛЮЧ",
                   help="сохранить ключ abuse.ch; без значения спросит его скрытым вводом; \"\" — удалить")
    return ap


def main(argv=None):
    common.setup_console()
    argv = sys.argv[1:] if argv is None else argv
    ap = build_parser()
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 0
    if args.cmd != "config" or args.home is None:
        created = common.ensure_data_dir()
        if args.cmd != "config":
            print(f"[i] Папка данных: {common.DATA_DIR} ({common.data_dir_source_text()}). "
                  "Сменить в настройках StoneWall Desktop")
        if created:
            print(f"[i] Создан файл настроек: {common.CONFIG_FILE}")
            print("    Ключи можно задать в настройках StoneWall Desktop")

    if args.cmd == "scan":
        if common.IS_WIN:
            from . import winmem
            if not winmem.is_admin():
                if args.elevate:
                    return _elevate(argv)
                print("[i] Совет: для полной проверки запустите StoneWall Desktop от имени администратора.")
        rc = scanner.run(args)
        if args.pause:
            try:
                input("\nНажмите Enter, чтобы закрыть окно…")
            except EOFError:
                pass
        return rc
    if args.cmd == "update":
        return update_db.run(args)
    if args.cmd == "selftest":
        return scanner.selftest()
    if args.cmd == "bases":
        return scanner.bases_probe(bool(getattr(args, "json", False)))
    if args.cmd == "quarantine":
        return quarantine.run(args)
    if args.cmd == "config":
        return _config(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

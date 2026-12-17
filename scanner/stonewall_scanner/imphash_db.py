"""Локальная база known-bad imphash (хеш таблицы импортов PE).

Формат: append-only текстовый файл `imphashes.txt` в папке данных сканера —
по одному imphash на строку (нижний регистр hex). Человеко-читаемо, grep, легко
отозвать/редактировать, прозрачно (никаких живых вирусов, только хеши импортов).
Пополняется автоматически: файл, получивший на скане подтверждённый вердикт
(score >= 100: хеш из MalwareBazaar или критичное правило YARA), оставляет свой
imphash в базе, и следующие файлы того же семейства (та же таблица импортов)
матчатся локально, без сети.
"""
import os

FILE_NAME = "imphashes.txt"


class ImphashDB:
    def __init__(self, path=None):
        self.path = path or os.path.join("", FILE_NAME)
        self.seen = set()
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip().lower()
                    if line:
                        self.seen.add(line)
                    if len(self.seen) > 200000:
                        break
        except OSError:
            self.seen = set()

    def save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            lines = sorted(self.seen)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                for h in lines:
                    f.write(h + "\n")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def clear(self):
        self.seen = set()
        try:
            if os.path.isfile(self.path):
                os.remove(self.path)
        except OSError:
            pass

    def __contains__(self, value):
        if not value:
            return False
        return str(value).strip().lower() in self.seen

    def learn(self, value):
        """Дописывает imphash в базу (если новый) и в память. Возвращает True, если добавлен."""
        key = (value or "").strip().lower()
        if not key or key in self.seen:
            return False
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(key + "\n")
        except OSError:
            return False
        self.seen.add(key)
        return True

    def __len__(self):
        return len(self.seen)
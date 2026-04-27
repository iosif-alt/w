#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import json
import argparse
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

# Наборы ключей, которые считаются идентификаторами пользователя
USERNAME_KEYS = {
    "username", "user", "login", "email", "mail", "userid",
    "user_id", "account", "account_name", "member", "nickname"
}

# Наборы ключей, которые считаются паролем
PASSWORD_KEYS = {
    "password", "pass", "pwd", "passwd", "passcode"
}

# Регулярные выражения для простых key=value / key:value конструкций
KV_REGEX = re.compile(
    r'(?P<key>[A-Za-z0-9_.\-]{2,50})\s*[:=]\s*(?P<val>"[^"]*"|\'[^\']*\'|[^&,\s;]+)'
)

# Признаки того, что строка похожа на бинарный мусор
BINARY_HINT_REGEX = re.compile(r'[\x00-\x08\x0B\x0C\x0E-\x1F]')


def normalize_key(key: str) -> str:
    """Приведение имени поля к нормализованному виду."""
    return key.strip().lower()


def strip_quotes(value: str) -> str:
    """Удаление внешних кавычек у значения."""
    value = value.strip()
    if len(value) >= 2 and ((value[0] == '"' and value[-1] == '"') or (value[0] == "'" and value[-1] == "'")):
        return value[1:-1]
    return value


def mask_value(value: str, max_visible: int = 2) -> str:
    """
    Маскирование чувствительного значения.
    Полное значение никогда не возвращается.
    """
    if value is None:
        return "<none>"

    value = str(value)
    if value == "":
        return "<empty>"

    # Специальная маскировка для email
    if "@" in value and len(value) >= 5:
        local, _, domain = value.partition("@")
        local_masked = (local[:max_visible] + "*" * max(1, len(local) - max_visible)) if local else "*"
        domain_masked = domain[:1] + "*" * max(1, len(domain) - 1) if domain else "*"
        return f"{local_masked}@{domain_masked}"

    # Общая маскировка
    if len(value) <= max_visible:
        return "*" * len(value)

    return value[:max_visible] + "*" * (len(value) - max_visible)


def classify_password_value(value: str) -> str:
    """
    Безопасная эвристика для типа значения пароля.
    Никаких попыток восстановления или проверки не делается.
    """
    if not value:
        return "empty"

    v = value.strip()

    # Современные хеш-форматы
    if v.startswith("$2a$") or v.startswith("$2b$") or v.startswith("$2y$"):
        return "bcrypt"
    if v.startswith("$argon2"):
        return "argon2"
    if v.lower().startswith("pbkdf2"):
        return "pbkdf2"

    # Hex-like длины популярных хешей
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "hex-hash-like-32"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "hex-hash-like-40"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "hex-hash-like-64"
    if re.fullmatch(r"[0-9a-fA-F]{128}", v):
        return "hex-hash-like-128"

    # Base64-подобная строка
    if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", v):
        return "base64-like"

    # Похоже на открытый текст
    if len(v) < 128:
        return "plain-or-unknown"

    return "unknown"


def extract_from_json(line: str) -> dict:
    """
    Попытка извлечь поля из строки как из JSON.
    Возвращает словарь {key: [values]}.
    """
    result = {}

    text = line.strip()
    if not text or text[0] not in "{[":
        return result

    try:
        obj = json.loads(text)
    except Exception:
        return result

    def walk(node, prefix=""):
        if isinstance(node, dict):
            for k, v in node.items():
                nk = normalize_key(str(k))
                walk(v, nk if not prefix else f"{prefix}.{nk}")
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)
        else:
            if prefix:
                result.setdefault(prefix, []).append(str(node))

    walk(obj)
    return result


def extract_from_query_or_form(line: str) -> dict:
    """
    Извлечение параметров из query string или form-urlencoded тела.
    Возвращает словарь {key: [values]}.
    """
    result = {}

    candidate_parts = []

    # Вариант 1: строка целиком похожа на form-urlencoded
    if "=" in line and "&" in line:
        candidate_parts.append(line.strip())

    # Вариант 2: URL с query string
    if "?" in line:
        try:
            parts = urlsplit(line.strip())
            if parts.query:
                candidate_parts.append(parts.query)
        except Exception:
            pass

    # Вариант 3: вытащить часть после ? до пробела
    m = re.search(r"\?([^ ]+)", line)
    if m:
        candidate_parts.append(m.group(1))

    for part in candidate_parts:
        try:
            for k, v in parse_qsl(part, keep_blank_values=True):
                nk = normalize_key(k)
                result.setdefault(nk, []).append(v)
        except Exception:
            continue

    return result


def extract_from_kv_text(line: str) -> dict:
    """
    Извлечение из обычного текста вида key=value / key:value.
    Возвращает словарь {key: [values]}.
    """
    result = {}
    for match in KV_REGEX.finditer(line):
        key = normalize_key(match.group("key"))
        val = strip_quotes(match.group("val"))
        result.setdefault(key, []).append(val)
    return result


def merge_maps(*maps) -> dict:
    """Объединение нескольких словарей вида {key: [values]}."""
    result = {}
    for m in maps:
        for k, values in m.items():
            result.setdefault(k, []).extend(values)
    return result


def find_username_password_pair(fields: dict):
    """
    Поиск пары username-like и password-like полей.
    Возвращает структуру с безопасными данными или None.
    """
    username_hits = []
    password_hits = []

    for key, values in fields.items():
        base_key = key.split(".")[-1]

        if base_key in USERNAME_KEYS:
            for value in values:
                username_hits.append((key, value))

        if base_key in PASSWORD_KEYS:
            for value in values:
                password_hits.append((key, value))

    if not username_hits or not password_hits:
        return None

    # Берем первые найденные значения для безопасного отчета
    user_key, user_val = username_hits[0]
    pass_key, pass_val = password_hits[0]

    return {
        "username_key": user_key,
        "username_masked": mask_value(user_val),
        "password_key": pass_key,
        "password_masked": mask_value(pass_val, max_visible=0),
        "password_type": classify_password_value(pass_val),
        "username_candidates_count": len(username_hits),
        "password_candidates_count": len(password_hits),
    }


def is_probably_text(line: str) -> bool:
    """Грубая проверка, что строка похожа на текст, а не бинарный мусор."""
    return not bool(BINARY_HINT_REGEX.search(line))


def scan_file(file_path: Path, max_line_length: int = 20000):
    """
    Сканирование одного файла построчно.
    Возвращает найденные безопасные совпадения.
    """
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.rstrip("\n")

                if not line:
                    continue

                if len(line) > max_line_length:
                    line = line[:max_line_length]

                if not is_probably_text(line):
                    continue

                # Намеренно не декодируем Authorization: Basic ...
                # Только можно отметить, что такая строка существует, но не извлекать секреты.
                if "authorization: basic " in line.lower():
                    continue

                fields_json = extract_from_json(line)
                fields_qs = extract_from_query_or_form(line)
                fields_kv = extract_from_kv_text(line)

                fields = merge_maps(fields_json, fields_qs, fields_kv)
                if not fields:
                    continue

                pair = find_username_password_pair(fields)
                if pair:
                    findings.append({
                        "file": str(file_path),
                        "line": line_no,
                        "match": pair,
                        "keys_found": sorted(list(fields.keys()))[:30],
                    })

    except Exception as exc:
        findings.append({
            "file": str(file_path),
            "line": None,
            "error": str(exc),
        })

    return findings


def should_scan_file(file_path: Path) -> bool:
    """
    Фильтр по расширениям.
    При необходимости можно расширить список.
    """
    allowed = {
        ".txt", ".log", ".json", ".jsonl", ".csv", ".tsv",
        ".req", ".http", ".har", ".out", ".dump"
    }

    if file_path.is_dir():
        return False

    # Если расширение отсутствует, тоже можно пробовать сканировать
    return file_path.suffix.lower() in allowed or file_path.suffix == ""


def scan_root(root: Path):
    """Рекурсивный проход по каталогу."""
    total_files = 0
    total_findings = 0

    for path in root.rglob("*"):
        if not should_scan_file(path):
            continue

        total_files += 1
        findings = scan_file(path)

        for item in findings:
            yield item
            if "match" in item:
                total_findings += 1

    # Итог здесь не возвращается отдельно, потому что результат идет потоком


def main():
    parser = argparse.ArgumentParser(
        description="Безопасный аудит файлов: поиск строк, где в одном запросе есть username-like и password-like поля."
    )
    parser.add_argument("root", help="Корневая папка для рекурсивного сканирования")
    parser.add_argument(
        "--report",
        default="audit_report.jsonl",
        help="Файл безопасного отчета в формате JSONL"
    )

    args = parser.parse_args()

    root = Path(args.root)
    if not root.exists():
        print(f"[ERROR] Путь не найден: {root}")
        return 1

    findings_count = 0
    files_seen = 0

    scanned_files = set()

    with open(args.report, "w", encoding="utf-8") as out:
        for item in scan_root(root):
            file_name = item.get("file")
            if file_name and file_name not in scanned_files:
                scanned_files.add(file_name)
                files_seen += 1

            out.write(json.dumps(item, ensure_ascii=False) + "\n")

            if "match" in item:
                findings_count += 1

    print(f"[OK] Проверено файлов: {files_seen}")
    print(f"[OK] Найдено совпадений: {findings_count}")
    print(f"[OK] Отчет записан: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
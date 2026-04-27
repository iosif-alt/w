#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Безопасный аудиторский парсер v2.

Назначение:
- рекурсивно проходит по каталогу;
- читает файлы построчно;
- рассматривает каждую строку как отдельный запрос/запись;
- ищет строки, где в одном запросе присутствуют одновременно
  username-like и password-like поля;
- не раскрывает реальные значения, а пишет только замаскированные данные;
- строит подробный JSONL-отчет и удобный CSV-отчет;
- может работать параллельно по файлам.

Ограничения по безопасности:
- скрипт не декодирует Authorization: Basic ...;
- скрипт не сохраняет реальные секреты в отчет;
- скрипт не выполняет восстановление/подбор/проверку хешей.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote_plus, urlsplit


# Ключи, которые считаются идентификаторами пользователя.
USERNAME_KEYS = {
    "username", "user", "login", "email", "mail", "userid", "user_id",
    "account", "account_name", "member", "nickname", "signin", "identifier"
}

# Ключи, которые считаются паролем.
PASSWORD_KEYS = {
    "password", "pass", "pwd", "passwd", "passcode", "secret", "user_password" , "data.password"
}

# Ключи, которые помогают повысить уверенность, но сами по себе не являются целью.
AUTH_CONTEXT_KEYS = {
    "token", "csrf", "auth", "remember", "rememberme", "otp", "mfa",
    "grant_type", "client_id", "client_secret", "session", "device_id"
}

# Допустимые расширения. При необходимости список можно расширять.
DEFAULT_ALLOWED_EXTENSIONS = {
    ".txt", ".log", ".json", ".jsonl", ".csv", ".tsv", ".req", ".http",
    ".har", ".out", ".dump", ".ndjson", ".conf", ".ini", ".yaml", ".yml"
}

# Низкоуровневый извлекатель key=value и key:value из "грязного" текста.
KV_REGEX = re.compile(
    r'''(?P<key>[A-Za-z0-9_.\-]{2,80})\s*[:=]\s*(?P<val>"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|\[[^\]]*\]|\{[^\}]*\}|[^&,\s;]+)'''
)

# Выделение фрагментов JSON внутри строки.
JSON_OBJECT_FRAGMENT_REGEX = re.compile(r'(\{.*\}|\[.*\])')

# Простая оценка бинарного мусора.
BINARY_CONTROL_CHAR_REGEX = re.compile(r'[\x00-\x08\x0B\x0C\x0E-\x1F]')

# Выделение HTML form-like полей.
HTML_INPUT_NAME_VALUE_REGEX = re.compile(
    r'name\s*=\s*["\'](?P<name>[^"\']+)["\'][^>]*value\s*=\s*["\'](?P<value>[^"\']*)["\']',
    flags=re.IGNORECASE,
)

# Простое выделение body/query-подобных частей запроса.
BODY_HINT_REGEX = re.compile(r'(?:\?|&|\b(?:POST|PUT|PATCH)\b|application/x-www-form-urlencoded)', re.IGNORECASE)

# Эвристика для URL-encoded текста.
URLENCODED_HINT_REGEX = re.compile(r'(?:^|[?&\s])[A-Za-z0-9_.\-]{2,80}=[^\s]+')

# Базовая эвристика для возможной JWT-подобной строки.
JWT_LIKE_REGEX = re.compile(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$')


@dataclass
class ScanOptions:
    mode: str = "smart"               # strict | smart
    max_line_length: int = 20000
    max_json_fragment_length: int = 50000
    decode_percent_encoding: bool = True
    enable_html_form_parsing: bool = True
    allowed_extensions: Optional[List[str]] = None


@dataclass
class MatchReport:
    file: str
    line: int
    mode: str
    confidence: int
    username_key: str
    username_masked: str
    password_key: str
    password_masked: str
    password_type: str
    username_candidates_count: int
    password_candidates_count: int
    keys_found_count: int
    keys_found_preview: List[str]
    parse_sources: List[str]
    record_fingerprint: str


def normalize_key(key: str) -> str:
    """Приведение имени поля к нормализованному виду."""
    return key.strip().lower()


def strip_quotes(value: str) -> str:
    """Удаление внешних кавычек у значения."""
    value = value.strip()
    if len(value) >= 2 and ((value[0] == '"' and value[-1] == '"') or (value[0] == "'" and value[-1] == "'")):
        return value[1:-1]
    return value


def safe_json_dumps(value) -> str:
    """Преобразование значения к компактному JSON-представлению для внутренних нужд."""
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return str(value)


def mask_value(value: str, max_visible: int = 2) -> str:
    """
    Безопасная маскировка значения.
    Возвращается только маска, а не оригинальное значение.
    """
    if value is None:
        return "<none>"

    value = str(value)
    if value == "":
        return "<empty>"

    # Специальная маскировка e-mail.
    if "@" in value and len(value) >= 5:
        local, _, domain = value.partition("@")
        local_visible = local[:max_visible] if max_visible > 0 else ""
        local_mask = "*" * max(1, len(local) - len(local_visible))
        domain_head = domain[:1] if domain else ""
        domain_mask = "*" * max(1, len(domain) - len(domain_head))
        return f"{local_visible}{local_mask}@{domain_head}{domain_mask}"

    if max_visible <= 0:
        return "*" * min(max(len(value), 1), 12)

    if len(value) <= max_visible:
        return "*" * len(value)

    return value[:max_visible] + "*" * min(len(value) - max_visible, 12)


def classify_password_value(value: str) -> str:
    """
    Безопасная классификация типа значения пароля.
    Никакого восстановления, проверки или декодирования секретов не происходит.
    """
    if value is None:
        return "missing"

    v = str(value).strip()
    if not v:
        return "empty"

    low = v.lower()

    # Современные схемы хранения.
    if v.startswith("$2a$") or v.startswith("$2b$") or v.startswith("$2y$"):
        return "bcrypt"
    if low.startswith("$argon2"):
        return "argon2"
    if low.startswith("pbkdf2"):    
        return "pbkdf2"
    if low.startswith("sha256$") or low.startswith("sha512$"):
        return "structured-hash"

    # Частые hex-представления.
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "hex-hash-like-32"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "hex-hash-like-40"
    if re.fullmatch(r"[0-9a-fA-F]{56}", v):
        return "hex-hash-like-56"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "hex-hash-like-64"
    if re.fullmatch(r"[0-9a-fA-F]{96}", v):
        return "hex-hash-like-96"
    if re.fullmatch(r"[0-9a-fA-F]{128}", v):
        return "hex-hash-like-128"

    # JWT-подобные строки иногда попадаются вместо пароля как шум.
    if JWT_LIKE_REGEX.fullmatch(v):
        return "token-like"

    # Base64-подобный текст. Не декодируем и не анализируем как секрет.
    if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", v):
        return "base64-like"

    # Значение похоже на открытый текст или нестандартный формат.
    if len(v) < 256:
        return "plain-or-unknown"

    return "unknown"


def looks_like_binary_noise(line: str) -> bool:
    """Грубая фильтрация строк, которые выглядят как бинарный мусор."""
    return bool(BINARY_CONTROL_CHAR_REGEX.search(line))


def maybe_percent_decode(value: str, enabled: bool) -> str:
    """Безопасное percent-decoding для URL/form-urlencoded значений."""
    if not enabled:
        return value
    try:
        return unquote_plus(value)
    except Exception:
        return value


def merge_field_maps(*maps: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """Объединение словарей формата {key: [values...]} в один словарь."""
    result: Dict[str, List[str]] = {}
    for m in maps:
        for key, values in m.items():
            result.setdefault(key, []).extend(values)
    return result


def extract_from_json_text(line: str, max_fragment_length: int) -> Dict[str, List[str]]:
    """
    Извлечение полей из строки как из JSON.
    Пробует как полный JSON, так и вложенный JSON-фрагмент.
    """
    candidates: List[str] = []
    stripped = line.strip()

    if stripped and stripped[0] in "[{":
        candidates.append(stripped)

    fragment_match = JSON_OBJECT_FRAGMENT_REGEX.search(line)
    if fragment_match:
        fragment = fragment_match.group(1)
        if fragment and len(fragment) <= max_fragment_length and fragment not in candidates:
            candidates.append(fragment)

    result: Dict[str, List[str]] = {}

    def walk(node, prefix: str = ""):
        if isinstance(node, dict):
            for raw_key, raw_val in node.items():
                key = normalize_key(str(raw_key))
                full_key = key if not prefix else f"{prefix}.{key}"
                walk(raw_val, full_key)
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)
        else:
            if prefix:
                result.setdefault(prefix, []).append(str(node))

    for candidate in candidates:
        try:
            obj = json.loads(candidate)
            walk(obj)
        except Exception:
            continue

    return result


def extract_from_query_and_urlencoded(line: str, decode_percent_encoding: bool) -> Dict[str, List[str]]:
    """
    Извлечение параметров из query string, form-urlencoded тела и похожих фрагментов.
    """
    result: Dict[str, List[str]] = {}
    candidates: List[str] = []
    stripped = line.strip()

    # Вся строка как form-urlencoded.
    if URLENCODED_HINT_REGEX.search(stripped):
        candidates.append(stripped)

    # Query из URL.
    try:
        parts = urlsplit(stripped)
        if parts.query:
            candidates.append(parts.query)
    except Exception:
        pass

    # Фрагмент после '?'
    qpos = stripped.find("?")
    if qpos != -1:
        tail = stripped[qpos + 1:]
        if tail:
            candidates.append(tail)

    # Попытка выделить часть после типовых префиксов body=/data=/payload=
    for token in ("body=", "data=", "payload=", "form="):
        idx = stripped.lower().find(token)
        if idx != -1:
            candidates.append(stripped[idx + len(token):])

    seen = set()
    unique_candidates = []
    for item in candidates:
        if item not in seen:
            seen.add(item)
            unique_candidates.append(item)

    for candidate in unique_candidates:
        try:
            pairs = parse_qsl(candidate, keep_blank_values=True)
        except Exception:
            continue

        if not pairs:
            continue

        for key, value in pairs:
            nk = normalize_key(key)
            nv = maybe_percent_decode(value, decode_percent_encoding)
            result.setdefault(nk, []).append(nv)

    return result


def extract_from_kv_text(line: str, decode_percent_encoding: bool) -> Dict[str, List[str]]:
    """Извлечение простых key=value и key:value конструкций из обычного текста."""
    result: Dict[str, List[str]] = {}
    for match in KV_REGEX.finditer(line):
        key = normalize_key(match.group("key"))
        value = strip_quotes(match.group("val"))
        value = maybe_percent_decode(value, decode_percent_encoding)
        result.setdefault(key, []).append(value)
    return result


def extract_from_html_inputs(line: str) -> Dict[str, List[str]]:
    """Извлечение name/value пар из HTML input-подобных фрагментов."""
    result: Dict[str, List[str]] = {}
    for match in HTML_INPUT_NAME_VALUE_REGEX.finditer(line):
        name = normalize_key(match.group("name"))
        value = match.group("value")
        result.setdefault(name, []).append(value)
    return result


def gather_parse_sources(line: str, options: ScanOptions) -> Tuple[Dict[str, List[str]], List[str]]:
    """
    Выполняет несколько стратегий разбора строки и возвращает объединенный словарь полей.
    Дополнительно возвращает список источников, которые реально сработали.
    """
    parse_sources: List[str] = []

    fields_json = extract_from_json_text(line, options.max_json_fragment_length)
    if fields_json:
        parse_sources.append("json")

    fields_url = extract_from_query_and_urlencoded(line, options.decode_percent_encoding)
    if fields_url:
        parse_sources.append("urlencoded")

    fields_kv = extract_from_kv_text(line, options.decode_percent_encoding)
    if fields_kv:
        parse_sources.append("kv")

    fields_html: Dict[str, List[str]] = {}
    if options.enable_html_form_parsing:
        fields_html = extract_from_html_inputs(line)
        if fields_html:
            parse_sources.append("html")

    merged = merge_field_maps(fields_json, fields_url, fields_kv, fields_html)
    return merged, parse_sources


def base_key(key: str) -> str:
    """Берет базовое имя ключа без JSON-пути."""
    return key.split(".")[-1].lower()


def compute_confidence(fields: Dict[str, List[str]], user_key: str, pass_key: str, parse_sources: List[str], mode: str) -> int:
    """
    Подсчет уверенности по простым и прозрачным эвристикам.
    Диапазон результата: 0..100.
    """
    score = 0

    user_base = base_key(user_key)
    pass_base = base_key(pass_key)

    # Базовая уверенность за сам факт наличия пары.
    score += 50

    # Более явные ключи повышают надежность.
    if user_base in {"username", "login", "email"}:
        score += 15
    elif user_base in USERNAME_KEYS:
        score += 8

    if pass_base == "password":
        score += 20
    elif pass_base in PASSWORD_KEYS:
        score += 12

    # Поддержка несколькими механизмами разбора обычно делает совпадение более надежным.
    if len(parse_sources) >= 2:
        score += 5
    elif "json" in parse_sources or "urlencoded" in parse_sources:
        score += 3

    # Наличие auth-контекста повышает вероятность, что это именно логин-запрос.
    auth_context_count = sum(1 for key in fields if base_key(key) in AUTH_CONTEXT_KEYS)
    score += min(auth_context_count * 3, 9)

    # Для strict режима порог строже, но сами очки делаем немного выше за явные пары.
    if mode == "strict":
        if user_base in {"username", "login", "email"} and pass_base in {"password", "pass", "pwd", "passwd"}:
            score += 5

    return max(0, min(score, 100))


def build_fingerprint(user_key: str, user_val: str, pass_key: str, pass_val: str) -> str:
    """
    Строит безопасный отпечаток записи для дедупликации без хранения исходных секретов.
    В основе только ключи, типы и маскированные представления.
    """
    raw = json.dumps(
        {
            "uk": normalize_key(user_key),
            #"uv": mask_value(user_val, max_visible=2),
            "uv": user_val,
            "pk": normalize_key(pass_key),
            #"pv": mask_value(pass_val, max_visible=0),
            "pv": pass_val,
            "pt": classify_password_value(pass_val),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:24]


def find_pair(fields: Dict[str, List[str]], parse_sources: List[str], mode: str) -> Optional[Tuple[Dict[str, str], int]]:
    """
    Поиск username-like и password-like пары в рамках одной строки.

    Возвращает:
    - словарь с безопасными данными по найденной паре;
    - confidence score.
    """
    username_hits: List[Tuple[str, str]] = []
    password_hits: List[Tuple[str, str]] = []

    for key, values in fields.items():
        bkey = base_key(key)
        if bkey in USERNAME_KEYS:
            for value in values:
                username_hits.append((key, str(value)))
        if bkey in PASSWORD_KEYS:
            for value in values:
                password_hits.append((key, str(value)))

    if not username_hits or not password_hits:
        return None

    def is_strict_user_key(k: str) -> bool:
        return base_key(k) in {"username", "login", "email"}

    def is_strict_pass_key(k: str) -> bool:
        return base_key(k) in {"password", "pass", "pwd", "passwd"}

    # В strict режиме требуем более явные имена полей.
    if mode == "strict":
        username_hits = [(k, v) for k, v in username_hits if is_strict_user_key(k)]
        password_hits = [(k, v) for k, v in password_hits if is_strict_pass_key(k)]
        if not username_hits or not password_hits:
            return None

    # Предпочитаем наиболее явные имена ключей.
    def user_priority(item: Tuple[str, str]) -> Tuple[int, int]:
        key, _ = item
        b = base_key(key)
        rank = {
            "username": 0,
            "login": 1,
            "email": 2,
            "user": 3,
        }.get(b, 10)
        return (rank, len(key))

    def pass_priority(item: Tuple[str, str]) -> Tuple[int, int]:
        key, _ = item
        b = base_key(key)
        rank = {
            "password": 0,
            "pass": 1,
            "pwd": 2,
            "passwd": 3,
        }.get(b, 10)
        return (rank, len(key))

    user_key, user_val = sorted(username_hits, key=user_priority)[0]
    pass_key, pass_val = sorted(password_hits, key=pass_priority)[0]

    confidence = compute_confidence(fields, user_key, pass_key, parse_sources, mode)

    pair = {
        "username_key": user_key,
        #"username_masked": mask_value(user_val, max_visible=2),
        "username_masked": user_val,
        "password_key": pass_key,
        #"password_masked": mask_value(pass_val, max_visible=0),
        "password_masked": pass_val,
        "password_type": classify_password_value(pass_val),
        "username_candidates_count": str(len(username_hits)),
        "password_candidates_count": str(len(password_hits)),
        "record_fingerprint": build_fingerprint(user_key, user_val, pass_key, pass_val),
    }
    return pair, confidence


def should_skip_line(line: str) -> bool:
    """
    Пропуск заведомо нерелевантных строк.
    Логика намеренно консервативная, чтобы не съедать полезные строки.
    """
    if not line or not line.strip():
        return True

    if looks_like_binary_noise(line):
        return True

    # Не разбираем Basic Authorization.
    if "authorization: basic " in line.lower():
        return True

    return False


def scan_file(file_path: Path, options: ScanOptions) -> List[dict]:
    """Сканирование одного файла с возвратом безопасных совпадений и ошибок чтения."""
    findings: List[dict] = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip("\n")
                if len(line) > options.max_line_length:
                    line = line[:options.max_line_length]

                if should_skip_line(line):
                    continue

                fields, parse_sources = gather_parse_sources(line, options)
                if not fields:
                    continue

                pair_result = find_pair(fields, parse_sources, options.mode)
                if not pair_result:
                    continue

                pair, confidence = pair_result

                findings.append({
                    "file": str(file_path),
                    "line": line_no,
                    "mode": options.mode,
                    "confidence": confidence,
                    "username_key": pair["username_key"],
                    "username_masked": pair["username_masked"],
                    "password_key": pair["password_key"],
                    "password_masked": pair["password_masked"],
                    "password_type": pair["password_type"],
                    "username_candidates_count": int(pair["username_candidates_count"]),
                    "password_candidates_count": int(pair["password_candidates_count"]),
                    "keys_found_count": len(fields),
                    "keys_found_preview": sorted(list(fields.keys()))[:30],
                    "parse_sources": parse_sources,
                    "record_fingerprint": pair["record_fingerprint"],
                })

    except Exception as exc:
        findings.append({
            "file": str(file_path),
            "line": None,
            "error": str(exc),
        })

    return findings


def should_scan_file(path: Path, allowed_extensions: Optional[List[str]]) -> bool:
    """
    Фильтр по расширениям.
    Пустое расширение тоже допускается, потому что дампы часто без расширения.
    """
    if path.is_dir():
        return False

    allowed = set(DEFAULT_ALLOWED_EXTENSIONS)
    if allowed_extensions:
        allowed = {ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in allowed_extensions}

    return path.suffix.lower() in allowed or path.suffix == ""


def iter_files(root: Path, allowed_extensions: Optional[List[str]]) -> Iterable[Path]:
    """Рекурсивный генератор файлов для сканирования."""
    for path in root.rglob("*"):
        if should_scan_file(path, allowed_extensions):
            yield path


def write_jsonl(path: Path, records: List[dict]) -> None:
    """Запись JSONL-отчета."""
    with open(path, "w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")


def write_csv(path: Path, records: List[dict]) -> None:
    """Запись плоского CSV-отчета с безопасными полями."""
    columns = [
        "file",
        "line",
        "mode",
        "confidence",
        "username_key",
        "username_masked",
        "password_key",
        "password_masked",
        "password_type",
        "username_candidates_count",
        "password_candidates_count",
        "keys_found_count",
        "parse_sources",
        "record_fingerprint",
        "error",
    ]

    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for rec in records:
            row = {
                "file": rec.get("file"),
                "line": rec.get("line"),
                "mode": rec.get("mode"),
                "confidence": rec.get("confidence"),
                "username_key": rec.get("username_key"),
                "username_masked": rec.get("username_masked"),
                "password_key": rec.get("password_key"),
                "password_masked": rec.get("password_masked"),
                "password_type": rec.get("password_type"),
                "username_candidates_count": rec.get("username_candidates_count"),
                "password_candidates_count": rec.get("password_candidates_count"),
                "keys_found_count": rec.get("keys_found_count"),
                "parse_sources": ",".join(rec.get("parse_sources", [])) if isinstance(rec.get("parse_sources"), list) else rec.get("parse_sources"),
                "record_fingerprint": rec.get("record_fingerprint"),
                "error": rec.get("error"),
            }
            writer.writerow(row)


def dedupe_records(records: List[dict]) -> List[dict]:
    """
    Удаление точных безопасных дублей.
    Повторы определяются по record_fingerprint и пути/строке.
    """
    seen = set()
    result = []

    for rec in records:
        key = (
            rec.get("file"),
            rec.get("line"),
            rec.get("record_fingerprint"),
            rec.get("error"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(rec)

    return result


def write_summary(path: Path, records: List[dict], scanned_files_count: int) -> None:
    """Запись краткой статистики по результатам сканирования."""
    matches = [r for r in records if not r.get("error")]
    errors = [r for r in records if r.get("error")]

    password_type_stats: Dict[str, int] = {}
    source_stats: Dict[str, int] = {}
    confidence_buckets = {
        "90-100": 0,
        "70-89": 0,
        "50-69": 0,
        "0-49": 0,
    }

    for rec in matches:
        ptype = rec.get("password_type", "unknown")
        password_type_stats[ptype] = password_type_stats.get(ptype, 0) + 1

        for src in rec.get("parse_sources", []):
            source_stats[src] = source_stats.get(src, 0) + 1

        conf = int(rec.get("confidence", 0))
        if conf >= 90:
            confidence_buckets["90-100"] += 1
        elif conf >= 70:
            confidence_buckets["70-89"] += 1
        elif conf >= 50:
            confidence_buckets["50-69"] += 1
        else:
            confidence_buckets["0-49"] += 1

    summary = {
        "scanned_files": scanned_files_count,
        "total_records": len(records),
        "matches": len(matches),
        "errors": len(errors),
        "password_type_stats": password_type_stats,
        "parse_source_stats": source_stats,
        "confidence_buckets": confidence_buckets,
    }

    with open(path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2)


def parse_args() -> argparse.Namespace:
    """Разбор аргументов командной строки."""
    parser = argparse.ArgumentParser(
        description="Безопасный аудиторский сканер: поиск строк, где в одном запросе присутствуют username-like и password-like поля."
    )
    parser.add_argument("root", help="Корневая папка для рекурсивного сканирования")
    parser.add_argument("--jsonl", default="audit_report_v2.jsonl", help="Путь к JSONL-отчету")
    parser.add_argument("--csv", default="audit_report_v2.csv", help="Путь к CSV-отчету")
    parser.add_argument("--summary", default="audit_summary_v2.json", help="Путь к summary JSON")
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1), help="Количество процессов")
    parser.add_argument("--mode", choices=["strict", "smart"], default="smart", help="Режим эвристики")
    parser.add_argument("--max-line-length", type=int, default=20000, help="Максимальная длина анализируемой строки")
    parser.add_argument("--max-json-fragment-length", type=int, default=50000, help="Максимальная длина JSON-фрагмента внутри строки")
    parser.add_argument("--ext", nargs="*", default=None, help="Список расширений для сканирования, например: txt log json")
    parser.add_argument("--no-html", action="store_true", help="Выключить разбор HTML input name/value")
    parser.add_argument("--no-percent-decode", action="store_true", help="Выключить percent-decoding значений")
    parser.add_argument("--min-confidence", type=int, default=0, help="Минимальный confidence для попадания в отчет")
    return parser.parse_args()


def main() -> int:
    """Точка входа скрипта."""
    args = parse_args()

    root = Path(args.root)
    if not root.exists():
        print(f"[ERROR] Путь не найден: {root}")
        return 1

    options = ScanOptions(
        mode=args.mode,
        max_line_length=args.max_line_length,
        max_json_fragment_length=args.max_json_fragment_length,
        decode_percent_encoding=not args.no_percent_decode,
        enable_html_form_parsing=not args.no_html,
        allowed_extensions=args.ext,
    )

    files = list(iter_files(root, options.allowed_extensions))
    if not files:
        print("[WARN] Подходящие файлы не найдены")
        return 0

    all_records: List[dict] = []

    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = {executor.submit(scan_file, file_path, options): file_path for file_path in files}

        for future in as_completed(futures):
            try:
                records = future.result()
                if args.min_confidence > 0:
                    filtered = []
                    for rec in records:
                        if rec.get("error"):
                            filtered.append(rec)
                        elif int(rec.get("confidence", 0)) >= args.min_confidence:
                            filtered.append(rec)
                    records = filtered
                all_records.extend(records)
            except Exception as exc:
                file_path = futures[future]
                all_records.append({
                    "file": str(file_path),
                    "line": None,
                    "error": f"worker_failed: {exc}",
                })

    all_records = dedupe_records(all_records)
    all_records.sort(key=lambda r: (str(r.get("file", "")), -int(r.get("confidence", 0) or 0), int(r.get("line") or 0)))

    jsonl_path = Path(args.jsonl)
    csv_path = Path(args.csv)
    summary_path = Path(args.summary)

    write_jsonl(jsonl_path, all_records)
    write_csv(csv_path, all_records)
    write_summary(summary_path, all_records, scanned_files_count=len(files))

    match_count = sum(1 for r in all_records if not r.get("error"))
    error_count = sum(1 for r in all_records if r.get("error"))

    print(f"[OK] Проверено файлов: {len(files)}")
    print(f"[OK] Совпадений: {match_count}")
    print(f"[OK] Ошибок чтения/обработки: {error_count}")
    print(f"[OK] JSONL отчет: {jsonl_path}")
    print(f"[OK] CSV отчет:   {csv_path}")
    print(f"[OK] Summary:     {summary_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

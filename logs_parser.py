from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import re
import sqlite3
import statistics
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET


LOG_EXTENSIONS = {
    ".log",
    ".txt",
    ".out",
    ".err",
    ".trace",
    ".json",
    ".jsonl",
    ".ndjson",
    ".csv",
    ".tsv",
    ".xml",
    ".evtx",
}

COMMON_LOG_DIRS = {
    "Windows": [
        r"C:\Windows\Logs",
        r"C:\Windows\System32\winevt\Logs",
    ],
    "Linux": [
        "/var/log",
        "/var/log/journal",
    ],
}

KEY_VALUE_RE = re.compile(r"(?P<key>[A-Za-z0-9_.:-]+)=(?P<value>\"[^\"]*\"|\S+)")
SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\[]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)
WINDOWS_EVENT_RE = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
    r".*?(?P<level>Information|Warning|Error|Critical|Verbose|SuccessAudit|FailureAudit)"
    r".*?(?P<message>.*)$",
    re.IGNORECASE,
)
APACHE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+"(?P<referrer>[^"]*)"\s+"(?P<agent>[^"]*)"$'
)


@dataclass
class LogRecord:
    source_file: str
    line_no: int
    timestamp: str
    level: str
    process: str
    pid: str
    thread: str
    component: str
    host: str
    message: str
    raw_line: str
    detected_format: str
    os_name: str
    message_len: int
    token_count: int
    digit_count: int
    upper_ratio: float
    anomaly_score: float
    is_anomaly: int


def detect_environment() -> str:
    system = platform.system()
    if system not in COMMON_LOG_DIRS:
        return system
    return system


def default_roots() -> list[str]:
    system = detect_environment()
    return [candidate for candidate in COMMON_LOG_DIRS.get(system, []) if Path(candidate).exists()]


def discover_log_files(paths: Iterable[str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if not path.exists():
            continue
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen and is_log_file(resolved):
                files.append(resolved)
                seen.add(resolved)
            continue
        for file_path in path.rglob("*"):
            if file_path.is_file() and is_log_file(file_path):
                resolved = file_path.resolve()
                if resolved not in seen:
                    files.append(resolved)
                    seen.add(resolved)
    return sorted(files)


def is_log_file(path: Path) -> bool:
    suffix = path.suffix.lower()
    return suffix in LOG_EXTENSIONS or "log" in path.name.lower()


def read_text_lines(path: Path) -> list[str]:
    encodings = ("utf-8-sig", "utf-8", "utf-16", "cp1252", "latin-1")
    for encoding in encodings:
        try:
            with path.open("r", encoding=encoding, errors="strict") as handle:
                return handle.read().splitlines()
        except UnicodeError:
            continue
        except OSError:
            return []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def parse_json_line(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    if isinstance(value, dict):
        return value
    return None


def parse_xml_line(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped.startswith("<") or not stripped.endswith(">"):
        return None
    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return None

    values: dict[str, Any] = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if elem.text and elem.text.strip():
            values[tag] = elem.text.strip()
    return values or None


def parse_key_value(line: str) -> dict[str, Any] | None:
    matches = list(KEY_VALUE_RE.finditer(line))
    if not matches:
        return None
    values: dict[str, Any] = {}
    for match in matches:
        value = match.group("value")
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        values[match.group("key").lower()] = value
    return values


def parse_syslog_line(line: str) -> dict[str, Any] | None:
    match = SYSLOG_RE.match(line)
    if not match:
        return None
    values = match.groupdict()
    values["detected_format"] = "syslog"
    return values


def parse_windows_event_line(line: str) -> dict[str, Any] | None:
    match = WINDOWS_EVENT_RE.search(line)
    if not match:
        return None
    values = match.groupdict()
    values["detected_format"] = "windows-event"
    return values


def parse_apache_line(line: str) -> dict[str, Any] | None:
    match = APACHE_RE.match(line)
    if not match:
        return None
    values = match.groupdict()
    values["detected_format"] = "apache"
    return values


def normalize_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def extract_fields(line: str) -> tuple[dict[str, Any], str]:
    json_data = parse_json_line(line)
    if json_data is not None:
        return json_data, "json"

    xml_data = parse_xml_line(line)
    if xml_data is not None:
        return xml_data, "xml"

    apache_data = parse_apache_line(line)
    if apache_data is not None:
        return apache_data, "apache"

    syslog_data = parse_syslog_line(line)
    if syslog_data is not None:
        return syslog_data, "syslog"

    windows_data = parse_windows_event_line(line)
    if windows_data is not None:
        return windows_data, "windows-text"

    kv_data = parse_key_value(line)
    if kv_data is not None:
        return kv_data, "key-value"

    return {}, "raw"


def feature_vector(message: str, raw_line: str) -> dict[str, float]:
    text = message or raw_line
    letters = [c for c in text if c.isalpha()]
    uppers = sum(1 for c in letters if c.isupper())
    digits = sum(1 for c in raw_line if c.isdigit())
    tokens = re.findall(r"\w+", text)
    upper_ratio = uppers / len(letters) if letters else 0.0
    return {
        "message_len": float(len(text)),
        "token_count": float(len(tokens)),
        "digit_count": float(digits),
        "upper_ratio": float(upper_ratio),
    }


def z_score(value: float, mean: float, stdev: float) -> float:
    if stdev == 0:
        return 0.0
    return (value - mean) / stdev


def compute_anomaly_scores(records: list[LogRecord]) -> tuple[list[LogRecord], list[dict[str, Any]]]:
    if not records:
        return records, []

    features = ["message_len", "token_count", "digit_count", "upper_ratio"]
    matrix = {feature: [] for feature in features}
    row_features: list[dict[str, float]] = []

    for record in records:
        values = feature_vector(record.message, record.raw_line)
        row_features.append(values)
        for feature in features:
            matrix[feature].append(values[feature])

    stats: dict[str, tuple[float, float]] = {}
    for feature in features:
        values = matrix[feature]
        mean = statistics.fmean(values)
        stdev = statistics.pstdev(values)
        stats[feature] = (mean, stdev)

    feature_importance = defaultdict(
        lambda: {"hits": 0, "abs_z_sum": 0.0, "max_abs_z": 0.0, "count": 0}
    )

    scored_records: list[LogRecord] = []
    for record, values in zip(records, row_features):
        z_values: dict[str, float] = {}
        abs_scores = []
        for feature in features:
            mean, stdev = stats[feature]
            z = z_score(values[feature], mean, stdev)
            z_values[feature] = z
            abs_z = abs(z)
            abs_scores.append(abs_z)
            feature_importance[feature]["count"] += 1
            feature_importance[feature]["abs_z_sum"] += abs_z
            feature_importance[feature]["max_abs_z"] = max(
                feature_importance[feature]["max_abs_z"], abs_z
            )
            if abs_z >= 3.0:
                feature_importance[feature]["hits"] += 1

        score = sum(abs_scores) / len(abs_scores)
        is_anomaly = int(score >= 2.0 or any(abs(z) >= 3.0 for z in z_values.values()))
        updated = asdict(record)
        updated.update(
            {
                "message_len": int(values["message_len"]),
                "token_count": int(values["token_count"]),
                "digit_count": int(values["digit_count"]),
                "upper_ratio": round(values["upper_ratio"], 6),
                "anomaly_score": round(score, 4),
                "is_anomaly": is_anomaly,
            }
        )
        scored_records.append(
            LogRecord(**updated)
        )

    important_columns = []
    for feature in features:
        summary = feature_importance[feature]
        hits = summary["hits"]
        count = summary["count"] or 1
        avg_abs_z = summary["abs_z_sum"] / count
        important_columns.append(
            {
                "feature_name": feature,
                "anomaly_hits": hits,
                "avg_abs_z": round(avg_abs_z, 4),
                "max_abs_z": round(summary["max_abs_z"], 4),
            }
        )

    important_columns.sort(key=lambda item: (item["anomaly_hits"], item["avg_abs_z"]), reverse=True)
    return scored_records, important_columns


def parse_structured_file(path: Path, system_name: str) -> list[LogRecord]:
    suffix = path.suffix.lower()
    if suffix in {".json", ".jsonl", ".ndjson"}:
        return parse_json_file(path, system_name)
    if suffix == ".csv":
        return parse_csv_file(path, system_name)
    if suffix == ".tsv":
        return parse_delimited_file(path, system_name, delimiter="\t")
    if suffix == ".xml":
        return parse_xml_file(path, system_name)
    if suffix == ".evtx":
        return parse_evtx_file(path, system_name)
    return parse_text_file(path, system_name)


def parse_json_file(path: Path, system_name: str) -> list[LogRecord]:
    lines = read_text_lines(path)
    if not lines:
        return []

    text = "\n".join(lines).strip()
    records: list[dict[str, Any]] = []
    if text.startswith("["):
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            loaded = []
        if isinstance(loaded, list):
            records = [row for row in loaded if isinstance(row, dict)]
    else:
        for line in lines:
            row = parse_json_line(line)
            if row is not None:
                records.append(row)

    return build_records_from_dicts(path, records, system_name, "json")


def parse_csv_file(path: Path, system_name: str) -> list[LogRecord]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                rows.append({key.lower(): value for key, value in row.items() if key})
    except OSError:
        return []
    return build_records_from_dicts(path, rows, system_name, "csv")


def parse_delimited_file(path: Path, system_name: str, delimiter: str) -> list[LogRecord]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle, delimiter=delimiter)
            for row in reader:
                rows.append({key.lower(): value for key, value in row.items() if key})
    except OSError:
        return []
    return build_records_from_dicts(path, rows, system_name, "tsv")


def parse_xml_file(path: Path, system_name: str) -> list[LogRecord]:
    rows: list[dict[str, Any]] = []
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except (ET.ParseError, OSError):
        return []

    for element in root.iter():
        row: dict[str, Any] = {}
        for child in list(element):
            tag = child.tag.split("}")[-1].lower()
            row[tag] = (child.text or "").strip()
        if row:
            rows.append(row)
    return build_records_from_dicts(path, rows, system_name, "xml")


def parse_evtx_file(path: Path, system_name: str) -> list[LogRecord]:
    try:
        from Evtx.Evtx import Evtx  # type: ignore
    except ImportError:
        return []

    rows: list[dict[str, Any]] = []
    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                xml_text = record.xml()
                try:
                    root = ET.fromstring(xml_text)
                except ET.ParseError:
                    continue
                row: dict[str, Any] = {}
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1].lower()
                    if elem.text and elem.text.strip():
                        row[tag] = elem.text.strip()
                if row:
                    rows.append(row)
    except OSError:
        return []
    return build_records_from_dicts(path, rows, system_name, "evtx")


def parse_text_file(path: Path, system_name: str) -> list[LogRecord]:
    records: list[LogRecord] = []
    lines = read_text_lines(path)
    for index, line in enumerate(lines, start=1):
        parsed, detected_format = extract_fields(line)
        message = normalize_text(
            parsed.get("message")
            or parsed.get("msg")
            or parsed.get("eventdata")
            or parsed.get("description")
            or line
        )
        timestamp = normalize_text(
            parsed.get("timestamp")
            or parsed.get("time")
            or parsed.get("datetime")
            or parsed.get("date")
        )
        record = LogRecord(
            source_file=str(path),
            line_no=index,
            timestamp=timestamp,
            level=normalize_text(parsed.get("level") or parsed.get("severity") or parsed.get("loglevel")),
            process=normalize_text(parsed.get("process") or parsed.get("application") or parsed.get("service")),
            pid=normalize_text(parsed.get("pid") or parsed.get("processid") or parsed.get("process_id")),
            thread=normalize_text(parsed.get("thread") or parsed.get("threadid") or parsed.get("thread_id")),
            component=normalize_text(parsed.get("component") or parsed.get("module") or parsed.get("logger")),
            host=normalize_text(parsed.get("host") or parsed.get("hostname") or parsed.get("computer")),
            message=message,
            raw_line=line,
            detected_format=detected_format,
            os_name=system_name,
            message_len=0,
            token_count=0,
            digit_count=0,
            upper_ratio=0.0,
            anomaly_score=0.0,
            is_anomaly=0,
        )
        records.append(record)
    return records


def build_records_from_dicts(
    path: Path, rows: list[dict[str, Any]], system_name: str, detected_format: str
) -> list[LogRecord]:
    records: list[LogRecord] = []
    for index, row in enumerate(rows, start=1):
        raw_line = json.dumps(row, ensure_ascii=True, default=str)
        message = normalize_text(
            row.get("message")
            or row.get("msg")
            or row.get("eventdata")
            or row.get("description")
            or raw_line
        )
        record = LogRecord(
            source_file=str(path),
            line_no=index,
            timestamp=normalize_text(row.get("timestamp") or row.get("time") or row.get("date") or row.get("created_at")),
            level=normalize_text(row.get("level") or row.get("severity") or row.get("loglevel")),
            process=normalize_text(row.get("process") or row.get("application") or row.get("service")),
            pid=normalize_text(row.get("pid") or row.get("processid") or row.get("process_id")),
            thread=normalize_text(row.get("thread") or row.get("threadid") or row.get("thread_id")),
            component=normalize_text(row.get("component") or row.get("module") or row.get("logger")),
            host=normalize_text(row.get("host") or row.get("hostname") or row.get("computer")),
            message=message,
            raw_line=raw_line,
            detected_format=detected_format,
            os_name=system_name,
            message_len=0,
            token_count=0,
            digit_count=0,
            upper_ratio=0.0,
            anomaly_score=0.0,
            is_anomaly=0,
        )
        records.append(record)
    return records


def write_csv(records: list[LogRecord], output_csv: Path) -> None:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(asdict(records[0]).keys()) if records else [])
        if records:
            writer.writeheader()
            for record in records:
                writer.writerow(asdict(record))
        else:
            handle.write("")


def init_database(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_file TEXT NOT NULL,
            line_no INTEGER NOT NULL,
            timestamp TEXT,
            level TEXT,
            process TEXT,
            pid TEXT,
            thread TEXT,
            component TEXT,
            host TEXT,
            message TEXT,
            raw_line TEXT NOT NULL,
            detected_format TEXT NOT NULL,
            os_name TEXT NOT NULL,
            message_len INTEGER NOT NULL,
            token_count INTEGER NOT NULL,
            digit_count INTEGER NOT NULL,
            upper_ratio REAL NOT NULL,
            anomaly_score REAL NOT NULL,
            is_anomaly INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS important_columns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            feature_name TEXT NOT NULL,
            anomaly_hits INTEGER NOT NULL,
            avg_abs_z REAL NOT NULL,
            max_abs_z REAL NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS anomaly_rows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_file TEXT NOT NULL,
            line_no INTEGER NOT NULL,
            anomaly_score REAL NOT NULL,
            raw_line TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    return conn


def store_database(
    records: list[LogRecord], important_columns: list[dict[str, Any]], db_path: Path
) -> None:
    conn = init_database(db_path)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        conn.execute("DELETE FROM logs")
        conn.execute("DELETE FROM important_columns")
        conn.execute("DELETE FROM anomaly_rows")

        conn.executemany(
            """
            INSERT INTO logs (
                source_file, line_no, timestamp, level, process, pid, thread, component, host,
                message, raw_line, detected_format, os_name, message_len, token_count,
                digit_count, upper_ratio, anomaly_score, is_anomaly
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    record.source_file,
                    record.line_no,
                    record.timestamp,
                    record.level,
                    record.process,
                    record.pid,
                    record.thread,
                    record.component,
                    record.host,
                    record.message,
                    record.raw_line,
                    record.detected_format,
                    record.os_name,
                    record.message_len,
                    record.token_count,
                    record.digit_count,
                    record.upper_ratio,
                    record.anomaly_score,
                    record.is_anomaly,
                )
                for record in records
            ],
        )

        conn.executemany(
            """
            INSERT INTO important_columns (
                feature_name, anomaly_hits, avg_abs_z, max_abs_z, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    item["feature_name"],
                    item["anomaly_hits"],
                    item["avg_abs_z"],
                    item["max_abs_z"],
                    now,
                )
                for item in important_columns
            ],
        )

        conn.executemany(
            """
            INSERT INTO anomaly_rows (
                source_file, line_no, anomaly_score, raw_line, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    record.source_file,
                    record.line_no,
                    record.anomaly_score,
                    record.raw_line,
                    now,
                )
                for record in records
                if record.is_anomaly
            ],
        )
        conn.commit()
    finally:
        conn.close()


def process_logs(paths: list[str], output_csv: Path, db_path: Path) -> dict[str, Any]:
    system_name = detect_environment()
    discovered = discover_log_files(paths)
    all_records: list[LogRecord] = []

    for path in discovered:
        all_records.extend(parse_structured_file(path, system_name))

    scored_records, important_columns = compute_anomaly_scores(all_records)
    write_csv(scored_records, output_csv)
    store_database(scored_records, important_columns, db_path)

    return {
        "environment": system_name,
        "files_processed": len(discovered),
        "rows_processed": len(scored_records),
        "anomalies": sum(record.is_anomaly for record in scored_records),
        "csv_path": str(output_csv),
        "db_path": str(db_path),
        "important_columns": important_columns,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Process Windows and Linux logs into CSV and SQLite with anomaly scoring."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Log files or directories to scan. Defaults to common log locations for the OS.",
    )
    parser.add_argument(
        "--folder",
        dest="folders",
        action="append",
        default=[],
        help="Directory to scan for logs. Use multiple times to add more folders.",
    )
    parser.add_argument(
        "--file",
        dest="files",
        action="append",
        default=[],
        help="Individual log file to process. Use multiple times to add more files.",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        default="processed_logs.csv",
        help="Output CSV path.",
    )
    parser.add_argument(
        "--db",
        dest="db_path",
        default="logs.db",
        help="SQLite database path.",
    )
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    paths = args.paths + args.folders + args.files or default_roots()

    discovered = discover_log_files(paths)
    if not discovered:
        parser.error("No log files found in the provided paths.")

    summary = process_logs(paths, Path(args.csv_path), Path(args.db_path))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

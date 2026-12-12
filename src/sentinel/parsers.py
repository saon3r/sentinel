"""Streaming, privacy-preserving parsers for authentication telemetry."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from sentinel.models import AuthEvent, HourlyAccumulator, HourlyFeatures, ResultKind

# Matches OpenSSH sshd lines in ISO-8601 or RFC-3164 syslog formats.
_SYSLOG_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))"
    r"\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<verb>Accepted|Failed)\s+\S+\s+for\s+(?:invalid user\s+)?\S+\s+from\s+(?P<src>\S+)"
)


def pseudonymize(raw_source: str, salt: str = "") -> str:
    """Hash raw IP/client identifiers locally so PII never enters memory long-term."""
    digest = hashlib.sha256(f"{salt}:{raw_source}".encode("utf-8")).hexdigest()
    return f"src-{digest[:12]}"


def _normalize_timestamp(raw: str) -> datetime:
    stamp = datetime.fromisoformat(raw)
    if stamp.tzinfo is None:
        raise ValueError("timestamp must include an explicit timezone offset or Z")
    return stamp.astimezone(UTC)


def parse_jsonl(lines: Iterable[str], *, hash_sources: bool = False, salt: str = "") -> Iterator[AuthEvent]:
    """Parse UTF-8 JSON Lines events without echoing raw payloads on error."""
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
            if not isinstance(row, dict):
                raise ValueError
            ts = _normalize_timestamp(row["time"])
            source = row["source"]
            result = row["result"]
            if (
                not isinstance(source, str)
                or not source.strip()
                or result not in ("ok", "fail")
            ):
                raise ValueError
            source_id = pseudonymize(source.strip(), salt) if hash_sources else source.strip()
            typed_result: ResultKind = "ok" if result == "ok" else "fail"
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            raise ValueError(f"invalid event on line {line_no}") from exc
        yield AuthEvent(timestamp=ts, source_id=source_id, result=typed_result)


def parse_csv(lines: Iterable[str], *, hash_sources: bool = False, salt: str = "") -> Iterator[AuthEvent]:
    """Parse CSV files with header columns: time,source,result."""
    reader = csv.DictReader(lines)
    required = {"time", "source", "result"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise ValueError("CSV input must include header columns: time, source, result")
    for line_no, row in enumerate(reader, start=2):
        try:
            ts = _normalize_timestamp(str(row["time"]).strip())
            source = str(row["source"]).strip()
            result = str(row["result"]).strip()
            if not source or result not in ("ok", "fail"):
                raise ValueError
            source_id = pseudonymize(source, salt) if hash_sources else source
            typed_result: ResultKind = "ok" if result == "ok" else "fail"
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            raise ValueError(f"invalid event on line {line_no}") from exc
        yield AuthEvent(timestamp=ts, source_id=source_id, result=typed_result)


def parse_syslog(lines: Iterable[str], *, hash_sources: bool = True, salt: str = "") -> Iterator[AuthEvent]:
    """Parse ISO-8601 OpenSSH sshd auth log lines (Accepted / Failed)."""
    matched = 0
    for raw_line in lines:
        m = _SYSLOG_ISO_RE.match(raw_line.strip())
        if not m:
            continue
        matched += 1
        ts = _normalize_timestamp(m.group("ts"))
        raw_src = m.group("src")
        source_id = pseudonymize(raw_src, salt) if hash_sources else raw_src
        result: ResultKind = "ok" if m.group("verb") == "Accepted" else "fail"
        yield AuthEvent(timestamp=ts, source_id=source_id, result=result)
    if matched == 0:
        raise ValueError("no OpenSSH sshd authentication records matched in syslog input")


def read_events(
    path: Path,
    fmt: str = "auto",
    *,
    hash_sources: bool = False,
    salt: str = "",
) -> list[AuthEvent]:
    """Read and parse authentication events from a local file."""
    resolved = fmt
    if resolved == "auto":
        suffix = path.suffix.lower()
        if suffix == ".csv":
            resolved = "csv"
        elif suffix in (".log", ".syslog"):
            resolved = "syslog"
        else:
            resolved = "jsonl"

    with path.open(encoding="utf-8-sig") as handle:
        if resolved == "jsonl":
            return list(parse_jsonl(handle, hash_sources=hash_sources, salt=salt))
        if resolved == "csv":
            return list(parse_csv(handle, hash_sources=hash_sources, salt=salt))
        if resolved == "syslog":
            return list(parse_syslog(handle, hash_sources=True if not hash_sources else hash_sources, salt=salt))
    raise ValueError(f"unsupported input format: {fmt}")


def aggregate_hours(events: Iterable[AuthEvent]) -> dict[datetime, HourlyFeatures]:
    """Aggregate normalized events into UTC hourly feature buckets."""
    buckets: dict[datetime, HourlyAccumulator] = {}
    for ev in events:
        hour = ev.timestamp.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
        acc = buckets.get(hour)
        if acc is None:
            acc = HourlyAccumulator()
            buckets[hour] = acc
        acc.add(ev)
    return {hour: buckets[hour].freeze(hour) for hour in sorted(buckets)}

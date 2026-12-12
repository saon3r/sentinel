"""Core domain models for authentication telemetry and anomaly findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

FEATURE_NAMES: tuple[str, ...] = ("events", "failure_rate", "sources", "burst_ratio")
ResultKind = Literal["ok", "fail"]
Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """Normalized, privacy-safe authentication event."""

    timestamp: datetime
    source_id: str
    result: ResultKind


@dataclass(slots=True)
class HourlyAccumulator:
    """Streaming per-hour state used during log ingestion."""

    events: int = 0
    failures: int = 0
    sources: set[str] = field(default_factory=set)
    per_minute: dict[int, int] = field(default_factory=dict)

    def add(self, event: AuthEvent) -> None:
        self.events += 1
        if event.result == "fail":
            self.failures += 1
        self.sources.add(event.source_id)
        minute = event.timestamp.minute
        self.per_minute[minute] = self.per_minute.get(minute, 0) + 1

    def freeze(self, hour: datetime) -> HourlyFeatures:
        if self.events == 0:
            raise ValueError("cannot freeze an empty hourly bucket")
        mean_per_minute = self.events / 60.0
        peak_minute = max(self.per_minute.values(), default=0)
        burst_ratio = peak_minute / mean_per_minute
        return HourlyFeatures(
            hour=hour,
            events=self.events,
            failure_rate=self.failures / self.events,
            sources=len(self.sources),
            burst_ratio=burst_ratio,
        )


@dataclass(frozen=True, slots=True)
class HourlyFeatures:
    """Aggregated hourly feature vector with no raw identifiers."""

    hour: datetime
    events: int
    failure_rate: float
    sources: int
    burst_ratio: float = 1.0

    def as_vector(self) -> tuple[float, float, float, float]:
        return (
            float(self.events),
            self.failure_rate,
            float(self.sources),
            self.burst_ratio,
        )

    @property
    def hour_iso(self) -> str:
        return self.hour.strftime("%Y-%m-%dT%H:00Z")


@dataclass(frozen=True, slots=True)
class Finding:
    """Ranked anomaly finding with per-feature attribution."""

    hour: str
    detector: str
    score: float
    severity: Severity
    driver: str | None
    contributions: dict[str, float]
    events: int
    failure_rate: float
    sources: int
    burst_ratio: float

    def to_dict(self) -> dict[str, object]:
        return {
            "hour": self.hour,
            "detector": self.detector,
            "score": round(self.score, 4),
            "severity": self.severity,
            "driver": self.driver,
            "contributions": {k: round(v, 4) for k, v in self.contributions.items()},
            "events": self.events,
            "failure_rate": round(self.failure_rate, 6),
            "sources": self.sources,
            "burst_ratio": round(self.burst_ratio, 4),
        }


def classify_severity(score: float) -> Severity:
    """Map calibrated anomaly score to triage severity band."""
    if score >= 25.0:
        return "critical"
    if score >= 12.0:
        return "high"
    if score >= 6.0:
        return "medium"
    return "low"

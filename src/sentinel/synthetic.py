"""Deterministic synthetic authentication log generator for demos & evaluation."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from random import Random

from sentinel.models import AuthEvent, HourlyFeatures
from sentinel.parsers import aggregate_hours


@dataclass(frozen=True, slots=True)
class InjectedIncident:
    """Ground-truth synthetic attack window."""

    hour_iso: str
    kind: str
    expected_driver: str


def generate_demo_dataset(
    seed: int = 23,
    baseline_days: int = 7,
) -> tuple[dict[datetime, HourlyFeatures], dict[datetime, HourlyFeatures], list[InjectedIncident]]:
    """Build *baseline_days* of diurnal traffic plus a 24h evaluation window with 3 anomalies.

    Injected anomalies on day N+1:
      - 03:00 UTC: credential stuffing (high failure rate)
      - 15:00 UTC: distributed password spray (distinct source cardinality spike)
      - 21:00 UTC: automated burst probe (tight sub-minute clustering)
    """
    rng = Random(seed)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    baseline_hours = baseline_days * 24

    def generate_window(first_hour: int, stop_hour: int) -> list[AuthEvent]:
        events: list[AuthEvent] = []
        for idx in range(first_hour, stop_hour):
            hour = start + timedelta(hours=idx)
            diurnal = 70 + int(22 * math.sin((hour.hour - 7) * math.pi / 12))
            count = diurnal + rng.randint(-6, 6)
            source_pool = 24
            fail_prob = 0.04
            burst_window_seconds = 3590

            offset = idx - baseline_hours
            if offset == 3:
                fail_prob = 0.46
            elif offset == 15:
                source_pool = 96
            elif offset == 21:
                burst_window_seconds = 180

            for n in range(count):
                if burst_window_seconds < 3590:
                    sec = rng.randrange(burst_window_seconds)
                else:
                    sec = int((n / max(count, 1)) * 3540) + rng.randint(0, 45)
                events.append(
                    AuthEvent(
                        timestamp=hour + timedelta(seconds=sec),
                        source_id=f"client-{rng.randrange(source_pool)}",
                        result="fail" if rng.random() < fail_prob else "ok",
                    )
                )
        return events

    sample_day = start + timedelta(hours=baseline_hours)
    incidents = [
        InjectedIncident((sample_day + timedelta(hours=3)).strftime("%Y-%m-%dT%H:00Z"), "credential_stuffing", "failure_rate"),
        InjectedIncident((sample_day + timedelta(hours=15)).strftime("%Y-%m-%dT%H:00Z"), "password_spray", "sources"),
        InjectedIncident((sample_day + timedelta(hours=21)).strftime("%Y-%m-%dT%H:00Z"), "automated_burst", "burst_ratio"),
    ]

    baseline = aggregate_hours(generate_window(0, baseline_hours))
    sample = aggregate_hours(generate_window(baseline_hours, baseline_hours + 24))
    return baseline, sample, incidents

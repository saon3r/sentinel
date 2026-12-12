"""Reproducible throughput and detection-quality benchmark harness."""

from __future__ import annotations

import time
from dataclasses import dataclass

from sentinel.detectors import create_detector
from sentinel.synthetic import generate_demo_dataset


@dataclass(frozen=True, slots=True)
class BenchmarkRow:
    detector: str
    top_k_recall: float
    driver_accuracy: float
    avg_latency_ms: float
    hours_per_sec: float


def run_benchmark(seeds: int = 20) -> list[BenchmarkRow]:
    """Evaluate all detectors across *seeds* randomized diurnal+attack simulations."""
    datasets = [generate_demo_dataset(seed=100 + i) for i in range(seeds)]
    rows: list[BenchmarkRow] = []

    for name in ("knn-mad", "ewma", "ensemble"):
        detector = create_detector(name)
        hits = 0
        driver_hits = 0
        total_incidents = 0
        total_sample_hours = 0

        t0 = time.perf_counter()
        for baseline, sample, incidents in datasets:
            findings = detector.score(baseline, sample)
            top_n = {f.hour: f for f in findings[: len(incidents)]}
            for inc in incidents:
                total_incidents += 1
                if inc.hour_iso in top_n:
                    hits += 1
                    if top_n[inc.hour_iso].driver == inc.expected_driver:
                        driver_hits += 1
            total_sample_hours += len(sample)
        elapsed = time.perf_counter() - t0

        rows.append(
            BenchmarkRow(
                detector=name,
                top_k_recall=hits / total_incidents,
                driver_accuracy=driver_hits / total_incidents,
                avg_latency_ms=(elapsed / seeds) * 1000.0,
                hours_per_sec=total_sample_hours / max(elapsed, 1e-9),
            )
        )
    return rows


def format_benchmark(rows: list[BenchmarkRow]) -> str:
    lines = [
        "Detector    Top-3 Recall   Driver Accuracy   Avg Latency   Throughput",
        "-" * 71,
    ]
    for r in rows:
        lines.append(
            f"{r.detector:<10}  {r.top_k_recall:11.1%}   {r.driver_accuracy:15.1%}   "
            f"{r.avg_latency_ms:9.2f} ms   {r.hours_per_sec:9,.0f} hrs/s"
        )
    return "\n".join(lines)

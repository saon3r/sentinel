"""Interpretable anomaly detectors for hourly authentication telemetry."""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from datetime import datetime
from heapq import nsmallest
from statistics import median

from sentinel.models import FEATURE_NAMES, Finding, HourlyFeatures, classify_severity

# Minimum scale floors prevent division-by-zero on constant baselines.
FEATURE_FLOORS: tuple[float, ...] = (1.0, 0.01, 1.0, 0.25)


def validate_windows(
    baseline: dict[datetime, HourlyFeatures],
    sample: dict[datetime, HourlyFeatures],
    min_baseline_hours: int,
) -> None:
    """Ensure baseline and sample windows are non-empty and strictly non-overlapping."""
    if len(baseline) < min_baseline_hours or not sample:
        raise ValueError(
            f"need at least {min_baseline_hours} baseline hours and 1 sample hour"
        )
    if max(baseline) >= min(sample):
        raise ValueError("all baseline hours must strictly precede sample hours")


def robust_mad_scales(vectors: list[tuple[float, ...]]) -> tuple[float, ...]:
    """Compute per-feature Median Absolute Deviation (MAD) with safe floors."""
    scales: list[float] = []
    for col, floor in zip(zip(*vectors), FEATURE_FLOORS):
        med = median(col)
        mad = median(abs(x - med) for x in col)
        scales.append(max(floor, mad))
    return tuple(scales)


def _select_driver(contributions: dict[str, float], score: float) -> str | None:
    if score <= 0.0:
        return None
    return max(contributions, key=lambda name: contributions[name])


class Detector(ABC):
    """Abstract base class for explainable hourly anomaly detectors."""

    name: str

    @abstractmethod
    def score(
        self,
        baseline: dict[datetime, HourlyFeatures],
        sample: dict[datetime, HourlyFeatures],
    ) -> list[Finding]:
        """Rank sample hours from most anomalous to least anomalous."""


class KnnMadDetector(Detector):
    """Non-parametric k-NN detector using MAD-scaled L1 (Manhattan) distance.

    Each sample hour is compared against its *k* nearest historical baseline hours.
    Because diurnal patterns (morning ramp, afternoon peak, overnight trough) cluster
    naturally in feature space, comparing to nearest neighbors captures multi-modal
    traffic shapes without assuming Gaussianity or periodicity.
    """

    name = "knn-mad"

    def __init__(self, k: int = 5) -> None:
        if k < 1:
            raise ValueError("k must be at least 1")
        self.k = k

    def score(
        self,
        baseline: dict[datetime, HourlyFeatures],
        sample: dict[datetime, HourlyFeatures],
    ) -> list[Finding]:
        validate_windows(baseline, sample, min_baseline_hours=self.k)
        ref_vectors = [feat.as_vector() for feat in baseline.values()]
        scales = robust_mad_scales(ref_vectors)

        findings: list[Finding] = []
        for feat in sample.values():
            point = feat.as_vector()

            def scaled_diff(ref: tuple[float, ...]) -> tuple[float, ...]:
                return tuple(abs(a - b) / s for a, b, s in zip(point, ref, scales))

            nearest = nsmallest(self.k, map(scaled_diff, ref_vectors), key=sum)
            mean_diffs = [sum(col) / self.k for col in zip(*nearest)]
            total = sum(mean_diffs)
            contributions = dict(zip(FEATURE_NAMES, mean_diffs))
            findings.append(
                Finding(
                    hour=feat.hour_iso,
                    detector=self.name,
                    score=total,
                    severity=classify_severity(total),
                    driver=_select_driver(contributions, total),
                    contributions=contributions,
                    events=feat.events,
                    failure_rate=feat.failure_rate,
                    sources=feat.sources,
                    burst_ratio=feat.burst_ratio,
                )
            )
        return sorted(findings, key=lambda item: (-item.score, item.hour))


class EwmaDetector(Detector):
    """Exponentially Weighted Moving Average (EWMA) drift detector.

    Tracks smoothed level and variance per feature over the ordered baseline,
    then scores sample hours by standardized positive/absolute deviation.
    Excels at detecting sustained regime shifts and gradual credential stuffing.
    """

    name = "ewma"

    def __init__(self, alpha: float = 0.2) -> None:
        if not 0.0 < alpha < 1.0:
            raise ValueError("alpha must be in (0, 1)")
        self.alpha = alpha

    def score(
        self,
        baseline: dict[datetime, HourlyFeatures],
        sample: dict[datetime, HourlyFeatures],
    ) -> list[Finding]:
        validate_windows(baseline, sample, min_baseline_hours=5)
        ordered = [baseline[h].as_vector() for h in sorted(baseline)]
        n_features = len(FEATURE_NAMES)

        mean = list(ordered[0])
        var = [floor * floor for floor in FEATURE_FLOORS]
        for vec in ordered[1:]:
            for i in range(n_features):
                diff = vec[i] - mean[i]
                mean[i] += self.alpha * diff
                var[i] = (1.0 - self.alpha) * (var[i] + self.alpha * diff * diff)

        stds = [max(floor, math.sqrt(v)) for v, floor in zip(var, FEATURE_FLOORS)]

        findings: list[Finding] = []
        for feat in sample.values():
            point = feat.as_vector()
            z_scores = [abs(x - m) / s for x, m, s in zip(point, mean, stds)]
            # Scale slightly to stay calibrated with knn-mad severity bands.
            weighted = [z * 1.35 for z in z_scores]
            total = sum(weighted)
            contributions = dict(zip(FEATURE_NAMES, weighted))
            findings.append(
                Finding(
                    hour=feat.hour_iso,
                    detector=self.name,
                    score=total,
                    severity=classify_severity(total),
                    driver=_select_driver(contributions, total),
                    contributions=contributions,
                    events=feat.events,
                    failure_rate=feat.failure_rate,
                    sources=feat.sources,
                    burst_ratio=feat.burst_ratio,
                )
            )
        return sorted(findings, key=lambda item: (-item.score, item.hour))


class EnsembleDetector(Detector):
    """Weighted combination of k-NN MAD (local shape) and EWMA (temporal drift)."""

    name = "ensemble"

    def __init__(self, k: int = 5, alpha: float = 0.2, knn_weight: float = 0.65) -> None:
        if not 0.0 <= knn_weight <= 1.0:
            raise ValueError("knn_weight must be between 0 and 1")
        self._knn = KnnMadDetector(k=k)
        self._ewma = EwmaDetector(alpha=alpha)
        self._knn_weight = knn_weight
        self._ewma_weight = 1.0 - knn_weight

    def score(
        self,
        baseline: dict[datetime, HourlyFeatures],
        sample: dict[datetime, HourlyFeatures],
    ) -> list[Finding]:
        knn_map = {f.hour: f for f in self._knn.score(baseline, sample)}
        ewma_map = {f.hour: f for f in self._ewma.score(baseline, sample)}

        findings: list[Finding] = []
        for hour, kf in knn_map.items():
            ef = ewma_map[hour]
            contributions = {
                name: self._knn_weight * kf.contributions[name]
                + self._ewma_weight * ef.contributions[name]
                for name in FEATURE_NAMES
            }
            total = sum(contributions.values())
            findings.append(
                Finding(
                    hour=hour,
                    detector=self.name,
                    score=total,
                    severity=classify_severity(total),
                    driver=_select_driver(contributions, total),
                    contributions=contributions,
                    events=kf.events,
                    failure_rate=kf.failure_rate,
                    sources=kf.sources,
                    burst_ratio=kf.burst_ratio,
                )
            )
        return sorted(findings, key=lambda item: (-item.score, item.hour))


def create_detector(name: str, *, k: int = 5, alpha: float = 0.2) -> Detector:
    """Instantiate a detector by CLI name."""
    if name == "knn-mad":
        return KnnMadDetector(k=k)
    if name == "ewma":
        return EwmaDetector(alpha=alpha)
    if name == "ensemble":
        return EnsembleDetector(k=k, alpha=alpha)
    raise ValueError(f"unknown detector: {name!r} (expected knn-mad, ewma, or ensemble)")

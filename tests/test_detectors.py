import unittest
from datetime import UTC, datetime

from sentinel.detectors import EnsembleDetector, EwmaDetector, KnnMadDetector, create_detector
from sentinel.models import HourlyFeatures
from sentinel.synthetic import generate_demo_dataset


class DetectorTests(unittest.TestCase):
    def test_demo_recovers_all_three_injected_incidents(self):
        baseline, sample, incidents = generate_demo_dataset(seed=23)
        expected = {(inc.hour_iso, inc.expected_driver) for inc in incidents}

        for detector_name in ("knn-mad", "ensemble"):
            detector = create_detector(detector_name)
            findings = detector.score(baseline, sample)
            self.assertEqual(len(findings), 24)
            top_three = {(f.hour, f.driver) for f in findings[:3]}
            self.assertEqual(top_three, expected, f"failed for {detector_name}")

    def test_ewma_scores_elevated_failure_rate_high(self):
        baseline, sample, incidents = generate_demo_dataset(seed=23)
        findings = EwmaDetector(alpha=0.25).score(baseline, sample)
        top_hours = {f.hour for f in findings[:3]}
        incident_hours = {inc.hour_iso for inc in incidents}
        self.assertEqual(top_hours, incident_hours)

    def test_window_separation_and_minimum_size_enforced(self):
        baseline, sample, _ = generate_demo_dataset(seed=7)
        detector = KnnMadDetector(k=5)
        small = dict(list(baseline.items())[:4])
        for b, s in [(baseline, baseline), (sample, baseline), (small, sample), (baseline, {})]:
            with self.assertRaises(ValueError):
                detector.score(b, s)

    def test_constant_baseline_handles_zero_mad_without_nan(self):
        def h(i: int) -> datetime:
            return datetime(2026, 1, 1, i, tzinfo=UTC)

        base = {h(i): HourlyFeatures(h(i), 10, 0.0, 4, 1.0) for i in range(6)}
        sample = {
            h(7): HourlyFeatures(h(7), 10, 0.0, 4, 1.0),
            h(8): HourlyFeatures(h(8), 25, 0.0, 4, 1.0),
        }
        findings = EnsembleDetector().score(base, sample)
        self.assertEqual(findings[0].hour, "2026-01-01T08:00Z")
        self.assertEqual(findings[0].driver, "events")
        self.assertEqual(findings[1].score, 0.0)
        self.assertIsNone(findings[1].driver)


if __name__ == "__main__":
    unittest.main()

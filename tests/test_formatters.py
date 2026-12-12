import json
import unittest

from sentinel.detectors import EnsembleDetector
from sentinel.formatters import SARIF_SCHEMA, format_json, format_sarif, format_table
from sentinel.synthetic import generate_demo_dataset


class FormatterTests(unittest.TestCase):
    def setUp(self) -> None:
        baseline, sample, _ = generate_demo_dataset(seed=23)
        self.findings = EnsembleDetector().score(baseline, sample)

    def test_table_contains_headers_and_rows(self):
        text = format_table(self.findings[:3])
        self.assertIn("Primary driver", text)
        self.assertIn("2026-01-08T15:00Z", text)

    def test_json_output_is_valid_and_contains_contributions(self):
        parsed = json.loads(format_json(self.findings[:2]))
        self.assertEqual(len(parsed), 2)
        self.assertIn("contributions", parsed[0])
        self.assertIn("severity", parsed[0])

    def test_sarif_output_conforms_to_2_1_0_structure(self):
        doc = json.loads(format_sarif(self.findings, artifact_uri="auth.jsonl", min_score=6.0))
        self.assertEqual(doc["$schema"], SARIF_SCHEMA)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Sentinel")
        self.assertGreaterEqual(len(run["results"]), 3)
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "auth.jsonl",
        )


if __name__ == "__main__":
    unittest.main()

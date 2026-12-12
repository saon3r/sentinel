import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.cli import main


class CliTests(unittest.TestCase):
    def test_demo_json_and_sarif(self):
        with redirect_stdout(io.StringIO()) as out:
            code = main(["demo", "--top", "3", "--output", "json"])
        self.assertEqual(code, 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(len(rows), 3)

        with redirect_stdout(io.StringIO()) as out:
            code = main(["demo", "--top", "3", "--output", "sarif"])
        self.assertEqual(code, 0)
        sarif = json.loads(out.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")

    def test_scan_fail_above_threshold_and_privacy(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "baseline.jsonl"
            sample = root / "sample.jsonl"
            baseline.write_text(
                "\n".join(
                    json.dumps({"time": f"2026-01-01T0{i}:00:00Z", "source": "client-1", "result": "ok"})
                    for i in range(6)
                ),
                encoding="utf-8",
            )
            sample.write_text(
                json.dumps({"time": "2026-01-01T10:00:00Z", "source": "sensitive-user-ip", "result": "fail"}),
                encoding="utf-8",
            )

            with redirect_stdout(io.StringIO()) as out:
                code = main(
                    [
                        "scan",
                        "--baseline",
                        str(baseline),
                        "--sample",
                        str(sample),
                        "--output",
                        "json",
                        "--fail-above",
                        "5.0",
                        "--hash-sources",
                    ]
                )
            self.assertEqual(code, 1)
            self.assertNotIn("sensitive-user-ip", out.getvalue())

    def test_bench_subcommand(self):
        with redirect_stdout(io.StringIO()) as out:
            code = main(["bench", "--seeds", "3"])
        self.assertEqual(code, 0)
        self.assertIn("ensemble", out.getvalue())

    def test_invalid_arguments_exit_2(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(["demo", "--top", "0"])
        self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

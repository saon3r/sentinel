import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, UTC
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel import demo, main, rank, read_hours


def event(stamp, source="example", result="ok"):
    return json.dumps(dict(time=stamp, source=source, result=result))


class LogTests(unittest.TestCase):
    def test_timezone_grouping_and_distinct_sources(self):
        rows = read_hours([event("2026-03-01T01:57+01:00"),
                           event("2026-03-01T00:01Z", result="fail"),
                           event("2026-03-01T00:04Z", "other")])
        self.assertEqual(rows, {datetime(2026, 3, 1, tzinfo=UTC): (3, 1/3, 2)})

    def test_invalid_input_does_not_echo_source(self):
        for bad in ["{", "[]", "null", "{}", event("2026-01-01T00:00"),
                    event("2026-01-01T00:00Z", " "), event("2026-01-01T00:00Z", "private", "x")]:
            with self.assertRaisesRegex(ValueError, "^invalid event on line 2$"):
                read_hours([event("2026-01-01T00:00Z"), bad])

    def test_demo_recovers_both_injected_changes(self):
        rows = rank(*demo())
        self.assertEqual(len(rows), 24)
        self.assertEqual({(r["hour"], r["driver"]) for r in rows[:2]},
                         {("2026-01-08T03:00Z", "failure_rate"),
                          ("2026-01-08T15:00Z", "sources")})

    def test_baseline_separation(self):
        baseline, sample = demo()
        for a, b in [(baseline, baseline), (sample, baseline), ({}, sample),
                     (dict(list(baseline.items())[:4]), sample), (baseline, {})]:
            with self.assertRaises(ValueError):
                rank(a, b)

    def test_constant_baseline_and_order(self):
        hour = lambda i: datetime(2026, 1, 1, i, tzinfo=UTC)
        point = (7, 0, 3)
        rows = rank({hour(i): point for i in range(5)},
                    {hour(8): point, hour(7): point, hour(6): (10, 0, 3)})
        self.assertEqual([r["score"] for r in rows], [3, 0, 0])
        self.assertEqual([r["driver"] for r in rows], ["events", None, None])
        self.assertLess(rows[1]["hour"], rows[2]["hour"])

    def test_cli_json_only_contains_aggregates(self):
        with TemporaryDirectory() as directory:
            baseline, sample = Path(directory)/"old", Path(directory)/"new"
            baseline.write_text("\n".join(event(f"2026-01-01T0{i}:00Z") for i in range(6)))
            sample.write_text(event("2026-01-01T10:00Z", "secret", "fail"))
            with redirect_stdout(io.StringIO()) as out:
                main(["--baseline", str(baseline), "--sample", str(sample), "--json"])
            self.assertNotIn("secret", out.getvalue())
            self.assertEqual(json.loads(out.getvalue())[0]["driver"], "failure_rate")

    def test_invalid_cli_usage(self):
        for args in [[], ["--demo", "--top", "0"], ["--demo", "--sample", "a"]]:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                main(args)
            self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

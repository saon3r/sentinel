import unittest
from datetime import UTC, datetime

from sentinel.parsers import aggregate_hours, parse_csv, parse_jsonl, parse_syslog, pseudonymize


class ParserTests(unittest.TestCase):
    def test_jsonl_timezone_normalization_and_burst_ratio(self):
        lines = [
            '{"time":"2026-03-01T01:02:00+01:00","source":"a","result":"ok"}',
            '{"time":"2026-03-01T00:02:30Z","source":"a","result":"fail"}',
            '{"time":"2026-03-01T00:45:00Z","source":"b","result":"ok"}',
        ]
        hours = aggregate_hours(parse_jsonl(lines))
        bucket = hours[datetime(2026, 3, 1, 0, tzinfo=UTC)]
        self.assertEqual(bucket.events, 3)
        self.assertAlmostEqual(bucket.failure_rate, 1 / 3)
        self.assertEqual(bucket.sources, 2)
        self.assertGreater(bucket.burst_ratio, 1.0)

    def test_jsonl_error_does_not_leak_sensitive_payload(self):
        bad_cases = [
            "{",
            "[]",
            '{"time":"2026-01-01T00:00","source":"secret-host","result":"ok"}',
            '{"time":"2026-01-01T00:00Z","source":"   ","result":"ok"}',
            '{"time":"2026-01-01T00:00Z","source":"secret-ip","result":"unknown"}',
        ]
        for bad in bad_cases:
            with self.assertRaisesRegex(ValueError, "^invalid event on line 2$"):
                list(parse_jsonl(['{"time":"2026-01-01T00:00Z","source":"ok","result":"ok"}', bad]))

    def test_csv_parsing_with_pseudonymization(self):
        lines = [
            "time,source,result",
            "2026-04-01T10:00:00Z,10.0.0.1,ok",
            "2026-04-01T10:15:00Z,10.0.0.1,fail",
            "2026-04-01T10:20:00Z,10.0.0.2,ok",
        ]
        events = list(parse_csv(lines, hash_sources=True, salt="test-salt"))
        self.assertEqual(len(events), 3)
        self.assertTrue(all(ev.source_id.startswith("src-") for ev in events))
        self.assertEqual(events[0].source_id, events[1].source_id)
        self.assertNotEqual(events[0].source_id, events[2].source_id)
        self.assertNotEqual(pseudonymize("10.0.0.1", "a"), pseudonymize("10.0.0.1", "b"))

    def test_syslog_openssh_parser(self):
        lines = [
            "2026-05-01T08:10:00Z bastion sshd[1201]: Accepted publickey for ops from 203.0.113.10 port 51200 ssh2",
            "2026-05-01T08:11:02Z bastion sshd[1202]: Failed password for invalid user admin from 198.51.100.7 port 44312 ssh2",
            "2026-05-01T08:11:05Z bastion kernel: unrelated log line ignored",
        ]
        events = list(parse_syslog(lines, hash_sources=True))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].result, "ok")
        self.assertEqual(events[1].result, "fail")
        self.assertNotIn("203.0.113.10", events[0].source_id)

    def test_syslog_raises_when_empty(self):
        with self.assertRaises(ValueError):
            list(parse_syslog(["2026-05-01T08:11:05Z host kernel: nothing here"]))


if __name__ == "__main__":
    unittest.main()

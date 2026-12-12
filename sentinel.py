"""Rank unusual hours in a local authentication log. Python 3.11+."""

import argparse
import json
import math
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from heapq import nsmallest
from pathlib import Path
from random import Random
from statistics import median

FEATURES = ("events", "failure_rate", "sources")
K = 5


@dataclass
class Bucket:
    events: int = 0
    failures: int = 0
    sources: set[str] = field(default_factory=set)

    def values(self):
        return self.events, self.failures / self.events, len(self.sources)


def read_hours(lines):
    buckets = {}
    for number, line in enumerate(lines, 1):
        try:
            row = json.loads(line)
            stamp = datetime.fromisoformat(row["time"])
            source = row["source"]
            result = row["result"]
            if (stamp.tzinfo is None or not isinstance(source, str)
                    or not source.strip() or result not in ("ok", "fail")):
                raise ValueError
            hour = stamp.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            # Do not echo potentially sensitive log contents.
            raise ValueError(f"invalid event on line {number}") from exc
        bucket = buckets.setdefault(hour, Bucket())
        bucket.events += 1
        bucket.failures += result == "fail"
        bucket.sources.add(source)
    return {hour: buckets[hour].values() for hour in sorted(buckets)}


def scales(reference):
    # Median absolute deviation with a floor for constant or discrete features.
    result = []
    for column, floor in zip(zip(*reference), (1, 0.01, 1)):
        center = median(column)
        result.append(max(floor, median(abs(x - center) for x in column)))
    return result


def rank(reference, sample):
    if len(reference) < K or not sample:
        raise ValueError(f"need at least {K} observed baseline hours and one sample hour")
    if max(reference) >= min(sample):
        raise ValueError("baseline hours must precede all sample hours")
    spread = scales(reference.values())
    rows = []
    for hour, point in sample.items():
        def differences(other):
            return tuple(abs(a - b) / s for a, b, s in zip(point, other, spread))

        neighbors = nsmallest(K, map(differences, reference.values()), key=sum)
        distances = [sum(column) / K for column in zip(*neighbors)]
        score = sum(distances)
        driver = FEATURES[distances.index(max(distances))] if score else None
        rows.append(dict(hour=hour.strftime("%Y-%m-%dT%H:00Z"),
                         score=round(score, 4), driver=driver,
                         events=point[0], failure_rate=round(point[1], 6),
                         sources=point[2]))
    return sorted(rows, key=lambda row: (-row["score"], row["hour"]))


def demo():
    """Generate seven days of baseline events and one day for inspection."""
    rng = Random(23)
    start = datetime(2026, 1, 1, tzinfo=UTC)

    def records(first, stop):
        for i in range(first, stop):
            hour = start + timedelta(hours=i)
            volume = 70 + int(22 * math.sin((hour.hour - 7) * math.pi / 12))
            count, pool, probability = volume + rng.randint(-7, 7), 24, 0.04
            if i == 168 + 3:
                probability = 0.46
            if i == 168 + 15:
                pool = 95
            for n in range(count):
                yield json.dumps({
                    "time": (hour + timedelta(seconds=n * 30)).isoformat(),
                    "source": f"client-{rng.randrange(pool)}",
                    "result": "fail" if rng.random() < probability else "ok",
                })

    return read_hours(records(0, 168)), read_hours(records(168, 192))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="use synthetic events")
    parser.add_argument("--baseline", type=Path, help="earlier JSONL file")
    parser.add_argument("--sample", type=Path, help="later JSONL file")
    parser.add_argument("--top", type=int, default=5, help="hours to return (default 5)")
    parser.add_argument("--json", action="store_true", help="print a JSON array")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be positive")
    if args.demo and (args.baseline or args.sample):
        parser.error("--demo cannot be combined with files")
    if not args.demo and not (args.baseline and args.sample):
        parser.error("use --demo or provide both --baseline and --sample")
    try:
        if args.demo:
            reference, sample = demo()
        else:
            with args.baseline.open(encoding="utf-8-sig") as file:
                reference = read_hours(file)
            with args.sample.open(encoding="utf-8-sig") as file:
                sample = read_hours(file)
        rows = rank(reference, sample)[:args.top]
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print("Hour (UTC)           Score   Events   Failed   Sources   Largest difference")
        for r in rows:
            print(f"{r['hour']}   {r['score']:6.2f}   {r['events']:6}   "
                  f"{r['failure_rate']:6.1%}   {r['sources']:7}   {r['driver'] or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

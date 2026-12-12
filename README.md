# Sentinel

Find unusual hours in authentication logs and see which measurement changed most. Sentinel runs locally with Python 3.11+ and the standard library. No accounts, model downloads or network calls.

![Synthetic demo showing two peaks in the hourly anomaly score, at 03:00 and 15:00 UTC](docs/demo.svg)

## Try it in a minute

```sh
git clone https://github.com/saon3r/sentinel.git
cd sentinel
python sentinel.py --demo --top 2
```

```text
Hour (UTC)           Score   Events   Failed   Sources   Largest difference
2026-01-08T15:00Z    39.13       91     2.2%        63   sources
2026-01-08T03:00Z    20.72       53    43.4%        23   failure_rate
```

The seeded demo builds a week of reference traffic, then changes two hours on the eighth day. At 15:00, more distinct sources appear. At 03:00, a larger share of events fail. Both hours rise to the top of the report. This example tests the pipeline on synthetic data. Real-world accuracy is unknown.

## Use your own data

Prepare two UTF-8 JSON Lines files from one service. Use an earlier, representative period for the baseline and a later period for the sample. Each line is one event.

```json
{"time":"2026-01-08T05:30:00Z","source":"client-17","result":"ok"}
{"time":"2026-01-08T05:32:00Z","source":"client-04","result":"fail"}
```

- `time` is an ISO 8601 timestamp with an explicit UTC offset or Z.
- `source` is a stable pseudonym. Omit names, addresses, tokens and raw log messages.
- `result` is either `ok` or `fail`.

```sh
python sentinel.py --baseline earlier.jsonl --sample later.jsonl --top 10 --json
```

Use at least five distinct observed UTC hours in the baseline and one in the sample. All baseline hours must precede the sample. Invalid input stops the run with status 2. A successful run returns 0 even if the scores are high. Reports contain hourly aggregates. Keep both inputs and reports private.

## How scoring works

```text
Earlier events  ->  UTC hours  ->  reference vectors and scales
                                       |
Later events    ->  UTC hours  ->  five nearest hours  ->  ranked report
```

1. For each observed hour, count events and distinct sources, then compute the fraction of failures.
2. Scale each feature using the baseline median absolute deviation. Floors of one event, one percentage point and one source keep constant features usable.
3. Find the five closest reference hours using Manhattan distance on the scaled features. The score is their mean distance. The largest mean feature difference explains the ranking. A perfect match has no driver.

**Interpretation.** Use the ranking to decide what to inspect. A high score can reflect a rollout or a change in traffic. The score has no probability interpretation. The model skips missing hours, treats partial hours as complete, and does not model time of day. A noisy baseline can hide changes. Comparing every sample hour against every baseline hour suits small offline investigations.

## Development

```sh
python -m unittest -v
python render_demo.py
```

The tests cover UTC aggregation, malformed records, separated time windows, constant features, JSON output and both changes in the demo. The renderer rebuilds the figure from the actual rankings.

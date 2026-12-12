# Sentinel

[![CI](https://github.com/saon3r/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/saon3r/sentinel/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-1f2328)
![License: MIT](https://img.shields.io/badge/license-MIT-1f2328)

Local-first, interpretable anomaly detection and forensics for authentication logs. Zero third-party runtime dependencies, deterministic feature attribution, and native SARIF 2.1.0 output for CI and SIEM pipelines.

![Sentinel ensemble anomaly scores over 24 UTC hours](docs/demo.svg)

## Why Sentinel

- **Offline by design**: Runs entirely on Python 3.11+ standard library. No cloud APIs, model downloads, or outbound telemetry.
- **Additive feature attribution**: Every score decomposes cleanly across four behavioral signals — `events`, `failure_rate`, `sources`, and sub-hour `burst_ratio` (peak-to-average minute ratio) — so responders know immediately *what* shifted.
- **Multiple detectors**: Choose between non-parametric `knn-mad` (captures multi-modal diurnal traffic without Gaussian assumptions), `ewma` (exponentially weighted temporal drift), or `ensemble` (weighted rank fusion).
- **Production ingest & export**: Parses JSONL, CSV, and OpenSSH `sshd` syslog streams with optional SHA-256 source pseudonymization; emits aligned tables, JSON, or **SARIF 2.1.0**.

## Quickstart

```sh
git clone https://github.com/saon3r/sentinel.git
cd sentinel
pip install --no-build-isolation --no-deps -e .

sentinel demo --top 5
```

```text
Hour (UTC)           Score   Severity   Events   Failed   Sources   Burst   Primary driver
-------------------------------------------------------------------------------------------
2026-01-08T21:00Z    74.54   critical       55     1.8%        18   21.82x   burst_ratio
2026-01-08T15:00Z    36.72   critical       91     5.5%        57   1.98x   sources
2026-01-08T03:00Z    30.16   critical       57    56.1%        21   2.11x   failure_rate
2026-01-08T11:00Z     3.79   low            91     5.5%        24   1.32x   failure_rate
2026-01-08T00:00Z     3.74   low            44     2.3%        21   1.36x   events
```

## Scanning Your Logs

Sentinel accepts JSONL, CSV (`time,source,result`), or ISO-8601 OpenSSH `sshd` syslog files. Baseline and sample windows must be strictly non-overlapping.

```sh
# Scan JSONL logs with SHA-256 pseudonymization and CI threshold gating
sentinel scan \
  --baseline baseline.jsonl \
  --sample sample.jsonl \
  --detector ensemble \
  --hash-sources \
  --fail-above 12.0

# Export findings as SARIF 2.1.0 for GitHub Code Scanning / SIEM ingestion
sentinel scan \
  --baseline auth-prev.log \
  --sample auth-curr.log \
  --format syslog \
  --output sarif > sentinel.sarif
```

## Benchmarks

Measured with `sentinel bench --seeds 25` on Python 3.13 across 25 randomized 8-day diurnal simulations (3 injected incidents per day: credential stuffing, distributed password spray, and automated sub-hour burst):

| Detector | Top-3 Recall | Driver Accuracy | Avg Latency (24h window) | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `knn-mad` | 100.0% | 100.0% | 3.07 ms | 7,822 hrs/s |
| `ewma` | 100.0% | 100.0% | 0.24 ms | 101,992 hrs/s |
| `ensemble` | 100.0% | 100.0% | 3.44 ms | 6,971 hrs/s |

See [docs/architecture.md](docs/architecture.md) for the mathematical formulation, feature scaling floors, and privacy guarantees.

## Development

```sh
python -m unittest discover -s tests -v
python scripts/render_demo.py
```

## License

MIT

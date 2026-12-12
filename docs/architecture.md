# Sentinel Architecture

## Design Goals

1. **Zero external network surface**: Authentication logs contain sensitive operational metadata. Sentinel runs entirely offline using Python 3.11+ standard library primitives.
2. **Interpretable scoring over black-box opacity**: Every anomaly score decomposes linearly into per-feature contributions (`events`, `failure_rate`, `sources`, `burst_ratio`), allowing responders to immediately see *why* an hour surfaced.
3. **Deterministic, CI-friendly execution**: Supports exit-code gating (`--fail-above`) and SARIF 2.1.0 output for GitHub Code Scanning and SIEM ingestion.

## Pipeline

```text
  [JSONL / CSV / OpenSSH syslog]
                 │
                 ▼  (optional SHA-256 source pseudonymization)
       Hourly UTC Aggregation
       ┌──────────────────────────────┐
       │ events       (total count)   │
       │ failure_rate (fail / events) │
       │ sources      (cardinality)   │
       │ burst_ratio  (peak / mean m) │
       └──────────────────────────────┘
                 │
                 ├──► KnnMadDetector  (non-parametric diurnal shape)
                 ├──► EwmaDetector    (exponential temporal drift)
                 └──► EnsembleDetector (0.65 * kNN-MAD + 0.35 * EWMA)
                 │
                 ▼
       [Table / JSON / SARIF 2.1.0]
```

## Feature Scaling & Robustness

Standard z-scores break down when historical baselines contain isolated spikes or constant features (e.g., 0% failure rate across calm days). Sentinel addresses both:

- **k-NN MAD**: Computes per-feature Median Absolute Deviation across the baseline window, clamped by domain floors `(1.0 event, 0.01 failure_rate, 1.0 source, 0.25 burst_ratio)`. Each sample hour is compared via L1 (Manhattan) distance to its `k=5` nearest historical hours so diurnal peaks and overnight troughs are naturally compared against matching traffic regimes.
- **EWMA**: Tracks exponentially smoothed mean and variance (`alpha=0.2`) across chronologically ordered baseline hours to detect sustained regime shifts.
- **Ensemble**: Combines feature contributions additively (`0.65 * knn + 0.35 * ewma`), preserving full additive feature attribution.

## Privacy Guarantees

- Malformed lines raise `ValueError("invalid event on line N")` without echoing raw log text.
- `--hash-sources` replaces source identifiers with truncated SHA-256 pseudonyms during streaming ingest.
- Reports emit only hourly aggregate statistics and never include raw usernames, tokens, or IP addresses.

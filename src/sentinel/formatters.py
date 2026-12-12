"""Output formatters: human-readable tables, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from collections.abc import Sequence

from sentinel.models import Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_RULE_METADATA = {
    "events": (
        "SENTINEL001",
        "Anomalous authentication volume",
        "Hourly authentication event volume diverged sharply from the baseline distribution.",
    ),
    "failure_rate": (
        "SENTINEL002",
        "Elevated authentication failure rate",
        "Hourly failure ratio spiked relative to historical baseline behavior (possible brute-force or credential stuffing).",
    ),
    "sources": (
        "SENTINEL003",
        "Unusual source cardinality spike",
        "Number of distinct authenticating sources jumped well above baseline (possible distributed password spray).",
    ),
    "burst_ratio": (
        "SENTINEL004",
        "Sub-hour traffic burst anomaly",
        "Authentication attempts concentrated sharply into short minute-level bursts compared to baseline pacing.",
    ),
}


def format_table(findings: Sequence[Finding]) -> str:
    """Format findings as an aligned monospace triage table."""
    lines = [
        "Hour (UTC)           Score   Severity   Events   Failed   Sources   Burst   Primary driver",
        "-" * 91,
    ]
    for f in findings:
        lines.append(
            f"{f.hour}   {f.score:6.2f}   {f.severity:<8}   {f.events:6d}   "
            f"{f.failure_rate:6.1%}   {f.sources:7d}   {f.burst_ratio:4.2f}x   {f.driver or '-'}"
        )
    return "\n".join(lines)


def format_json(findings: Sequence[Finding]) -> str:
    """Format findings as pretty-printed JSON."""
    return json.dumps([f.to_dict() for f in findings], indent=2)


def format_sarif(
    findings: Sequence[Finding],
    *,
    artifact_uri: str = "auth-sample.jsonl",
    min_score: float = 6.0,
    version: str = "1.0.0",
) -> str:
    """Export findings above *min_score* as SARIF 2.1.0 for SIEM / GitHub Code Scanning."""
    rules = [
        {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": desc},
        }
        for rule_id, name, desc in _RULE_METADATA.values()
    ]

    results = []
    for f in findings:
        if f.score < min_score:
            continue
        rule_id = _RULE_METADATA.get(f.driver or "events", _RULE_METADATA["events"])[0]
        top_contrib = sorted(f.contributions.items(), key=lambda kv: -kv[1])
        breakdown = ", ".join(f"{k}={v:.2f}" for k, v in top_contrib)
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": (
                        f"[{f.severity.upper()}] Unusual authentication hour {f.hour} "
                        f"(detector={f.detector}, score={f.score:.2f}, driver={f.driver or 'none'}; "
                        f"events={f.events}, failure_rate={f.failure_rate:.1%}, sources={f.sources}, "
                        f"burst={f.burst_ratio:.2f}x; attribution: {breakdown})."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": f.to_dict(),
            }
        )

    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sentinel",
                        "version": version,
                        "informationUri": "https://github.com/saon3r/sentinel",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)

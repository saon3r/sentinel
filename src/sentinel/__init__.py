"""Sentinel: local-first, interpretable anomaly detection for authentication logs."""

from sentinel.detectors import (
    Detector,
    EnsembleDetector,
    EwmaDetector,
    KnnMadDetector,
    create_detector,
)
from sentinel.formatters import format_json, format_sarif, format_table
from sentinel.models import AuthEvent, Finding, HourlyFeatures
from sentinel.parsers import aggregate_hours, parse_csv, parse_jsonl, parse_syslog, read_events
from sentinel.synthetic import generate_demo_dataset

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AuthEvent",
    "Detector",
    "EnsembleDetector",
    "EwmaDetector",
    "Finding",
    "HourlyFeatures",
    "KnnMadDetector",
    "aggregate_hours",
    "create_detector",
    "format_json",
    "format_sarif",
    "format_table",
    "generate_demo_dataset",
    "parse_csv",
    "parse_jsonl",
    "parse_syslog",
    "read_events",
]

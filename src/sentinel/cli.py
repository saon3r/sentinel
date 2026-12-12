"""Command-line interface for Sentinel."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from sentinel import __version__
from sentinel.benchmark import format_benchmark, run_benchmark
from sentinel.detectors import create_detector
from sentinel.formatters import format_json, format_sarif, format_table
from sentinel.parsers import aggregate_hours, read_events
from sentinel.synthetic import generate_demo_dataset


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Local-first, interpretable anomaly detection for authentication logs.",
    )
    parser.add_argument("--version", action="version", version=f"sentinel {__version__}")

    sub = parser.add_subparsers(dest="command")

    # scan subcommand
    scan = sub.add_parser("scan", help="Score a sample log against a baseline log")
    scan.add_argument("--baseline", type=Path, required=True, help="Historical baseline log file")
    scan.add_argument("--sample", type=Path, required=True, help="Newer sample log file to inspect")
    scan.add_argument("--format", dest="input_format", choices=("auto", "jsonl", "csv", "syslog"), default="auto")
    scan.add_argument("--detector", choices=("knn-mad", "ewma", "ensemble"), default="ensemble")
    scan.add_argument("--top", type=int, default=10, help="Maximum ranked hours to display")
    scan.add_argument("--output", choices=("table", "json", "sarif"), default="table")
    scan.add_argument("--fail-above", type=float, default=None, help="Exit with code 1 if max score exceeds threshold")
    scan.add_argument("--hash-sources", action="store_true", help="SHA-256 pseudonymize source IDs during ingest")

    # demo subcommand
    demo_cmd = sub.add_parser("demo", help="Run the seeded 7-day + 3-incident synthetic scenario")
    demo_cmd.add_argument("--detector", choices=("knn-mad", "ewma", "ensemble"), default="ensemble")
    demo_cmd.add_argument("--top", type=int, default=5)
    demo_cmd.add_argument("--output", choices=("table", "json", "sarif"), default="table")
    demo_cmd.add_argument("--seed", type=int, default=23)

    # bench subcommand
    bench = sub.add_parser("bench", help="Benchmark recall, attribution accuracy, and latency")
    bench.add_argument("--seeds", type=int, default=20, help="Number of randomized 8-day runs")

    return parser


def _render_output(findings, fmt: str, artifact_uri: str) -> str:
    if fmt == "json":
        return format_json(findings)
    if fmt == "sarif":
        return format_sarif(findings, artifact_uri=artifact_uri, version=__version__)
    return format_table(findings)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 2

    if args.command == "bench":
        if args.seeds < 1:
            parser.error("--seeds must be positive")
        rows = run_benchmark(seeds=args.seeds)
        print(format_benchmark(rows))
        return 0

    if args.top < 1:
        parser.error("--top must be positive")

    try:
        detector = create_detector(args.detector)
        if args.command == "demo":
            baseline, sample, _ = generate_demo_dataset(seed=args.seed)
            artifact_uri = "synthetic-demo.jsonl"
        else:
            baseline = aggregate_hours(
                read_events(args.baseline, args.input_format, hash_sources=args.hash_sources)
            )
            sample = aggregate_hours(
                read_events(args.sample, args.input_format, hash_sources=args.hash_sources)
            )
            artifact_uri = args.sample.name

        findings = detector.score(baseline, sample)[: args.top]
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    print(_render_output(findings, args.output, artifact_uri))

    if args.command == "scan" and args.fail_above is not None:
        if findings and findings[0].score > args.fail_above:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

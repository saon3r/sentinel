"""Regenerate docs/demo.svg directly from the live EnsembleDetector output."""

from __future__ import annotations

from pathlib import Path

from sentinel.detectors import EnsembleDetector
from sentinel.synthetic import generate_demo_dataset


def build_svg() -> str:
    baseline, sample, _ = generate_demo_dataset(seed=23)
    rows = sorted(EnsembleDetector().score(baseline, sample), key=lambda f: f.hour)
    max_score = max(r.score for r in rows)
    ceil_tick = max(30, int(((max_score + 9) // 10) * 10))
    scale = 185.0 / ceil_tick
    top_hours = {r.hour for r in sorted(rows, key=lambda f: f.score)[-3:]}

    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="320" viewBox="0 0 960 320">',
        "<title>Sentinel ensemble anomaly score over 24 UTC hours</title>",
        '<rect width="960" height="320" rx="10" fill="#111214"/>',
        '<g font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif" fill="#f0efec">',
        '<text x="36" y="42" font-size="22" font-weight="700">Sentinel — Hourly Anomaly Score</text>',
        '<text x="36" y="64" font-size="13" fill="#9a9da3">Ensemble detector (k-NN MAD + EWMA) across 24 UTC hours · 3 injected attack patterns</text>',
        '<text x="924" y="42" text-anchor="end" font-size="12" fill="#ff5a2c" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">SEED=23 / LOCAL</text>',
    ]

    step = 10 if ceil_tick <= 50 else 20
    for tick in range(0, ceil_tick + 1, step):
        y = 266.0 - tick * scale
        lines.append(f'<path d="M68 {y:.1f}H924" stroke="#24262b" stroke-width="1"/>')
        lines.append(f'<text x="56" y="{y + 4:.1f}" text-anchor="end" font-size="12" fill="#7c8088">{tick}</text>')

    bar_w = 24.0
    gap = (924.0 - 76.0) / 24.0
    label_map = {
        "failure_rate": "failure_rate",
        "sources": "sources",
        "burst_ratio": "burst_ratio",
        "events": "events",
    }

    for i, row in enumerate(rows):
        x = 76.0 + i * gap
        h = max(2.0, row.score * scale)
        y = 266.0 - h
        is_peak = row.hour in top_hours
        fill = "#ff5a2c" if is_peak else "#4b4f58"
        lines.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{h:.1f}" rx="2" fill="{fill}"/>')
        if i % 3 == 0:
            lines.append(f'<text x="{x + bar_w / 2:.1f}" y="290" text-anchor="middle" font-size="12" fill="#8b8f97">{i:02d}:00</text>')
        if is_peak:
            driver = label_map.get(row.driver or "events", row.driver or "")
            anchor = "end" if i >= 20 else "start"
            tx = x + bar_w if i >= 20 else x
            lines.append(
                f'<text x="{tx:.1f}" y="{max(84.0, y - 8):.1f}" text-anchor="{anchor}" '
                f'font-size="12" font-weight="600" fill="#f0efec">{driver} ({row.score:.1f})</text>'
            )

    lines.append("</g></svg>")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "docs" / "demo.svg"
    out.write_text(build_svg(), encoding="utf-8", newline="\n")
    print(f"Wrote {out}")

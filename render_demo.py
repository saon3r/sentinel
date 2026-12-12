"""Regenerate the README chart with python render_demo.py."""
from pathlib import Path
from sentinel import demo, rank


def chart():
    rows = sorted(rank(*demo()), key=lambda row: row["hour"])
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="340" viewBox="0 0 1000 340">',
        '<title>Sentinel demo | hourly distance from baseline on 8 January 2026 UTC</title>',
        '<rect width="1000" height="340" rx="14" fill="#090e16"/>',
        '<g font-family="Arial, Helvetica, sans-serif" fill="#eff5ff">',
        '<text x="42" y="52" font-size="32" font-weight="700">Sentinel</text>',
        '<text x="42" y="84" font-size="18" fill="#b3c2d6">Distance from baseline by hour</text>',
        '<text x="955" y="51" text-anchor="end" font-size="17" fill="#a2c6ff" '
        'font-family="monospace">SYNTHETIC LOG / UTC</text>',
    ]
    for tick in range(0, 41, 10):
        y = 282 - 4.3 * tick
        svg.append(f'<path d="M75 {y}h880" stroke="#243040"/>')
        svg.append(f'<text x="60" y="{y+5}" font-size="15" text-anchor="end" fill="#97a9c1">{tick}</text>')
    peaks = sorted(rows, key=lambda row: row["score"])[-2:]
    for i, row in enumerate(rows):
        x, h = 79 + i * 36.6, row["score"] * 4.3
        color = "#599aff" if row in peaks else "#869ab4"
        svg.append(f'<rect x="{x:.1f}" y="{282-h:.2f}" width="27" height="{h:.2f}" fill="{color}" rx="2"/>')
        if i % 3 == 0:
            svg.append(f'<text x="{x+13:.1f}" y="311" text-anchor="middle" fill="#a9b9cf" font-size="16">{i:02}:00</text>')
        if row in peaks:
            name = {"sources": "Distinct sources", "failure_rate": "Failure rate", "events": "Event volume"}[row["driver"]]
            svg.append(f'<text x="{x+40:.1f}" y="{297-h:.1f}" font-size="18">{name}  /  {row["score"]:.2f}</text>')
    return "\n".join(svg + ["</g></svg>", ""])


if __name__ == "__main__":
    Path(__file__).with_name("docs").joinpath("demo.svg").write_text(chart(), encoding="utf-8", newline="\n")

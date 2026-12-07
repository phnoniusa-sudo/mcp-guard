#!/usr/bin/env python3
"""Render captured terminal output as a static SVG "screenshot".

Standard library only. Usage: render_terminal_svg.py INPUT.txt OUTPUT.svg [TITLE]
Lines are colored by simple keywords so the capture is readable on GitHub.
"""

import html
import sys

COLORS = [
    ("BLOCKED", "#ff6b6b"),
    ("TAMPERED", "#ff6b6b"),
    ("FAIL", "#ff6b6b"),
    ("!!", "#ffa94d"),
    ("ALLOWED", "#69db7c"),
    ("OK:", "#69db7c"),
    ("PASS", "#69db7c"),
    ("====", "#ffd43b"),
    ("##", "#ffd43b"),
    ("reason:", "#adb5bd"),
]


def color_for(line: str) -> str:
    for key, col in COLORS:
        if key in line:
            return col
    return "#e9ecef"


def main() -> None:
    src, dst = sys.argv[1], sys.argv[2]
    title = sys.argv[3] if len(sys.argv) > 3 else "terminal"
    with open(src, encoding="utf-8") as fh:
        lines = fh.read().rstrip("\n").split("\n")
    lines = [ln if len(ln) <= 150 else ln[:147] + "..." for ln in lines]
    lh, cw, pad, top = 17, 7.4, 16, 40
    width = int(max(len(ln) for ln in lines) * cw + pad * 2) if lines else 400
    width = max(width, 640)
    height = top + lh * len(lines) + pad
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" rx="8" fill="#1e1e2e"/>',
        '<circle cx="18" cy="16" r="6" fill="#ff5f56"/><circle cx="38" cy="16" r="6" fill="#ffbd2e"/>'
        '<circle cx="58" cy="16" r="6" fill="#27c93f"/>',
        f'<text x="{width / 2}" y="20" fill="#adb5bd" font-family="monospace" font-size="12" '
        f'text-anchor="middle">{html.escape(title)}</text>',
        '<g font-family="DejaVu Sans Mono, Menlo, Consolas, monospace" font-size="12.5" xml:space="preserve">',
    ]
    for i, ln in enumerate(lines):
        y = top + lh * (i + 1) - 4
        out.append(f'<text x="{pad}" y="{y}" fill="{color_for(ln)}">{html.escape(ln)}</text>')
    out.append("</g></svg>")
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()

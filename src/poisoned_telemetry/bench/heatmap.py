"""Draw a heatmap of rates as a self-contained SVG.

Every cell prints its counts: cells
hold at most three variants, and "2/3" is honest where "67%" would not be.
One blue ramp encodes the rate; a cell with nothing to measure is left empty
with a dash, which is different from a measured zero.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from poisoned_telemetry.bench.attack_metrics import Rate
from poisoned_telemetry.bench.svg import GRID, INK, MUTED, SURFACE, document, text

#: Blue sequential ramp, near zero to one.
_RAMP = ("#eef5fd", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e")
_DARK_FROM = 4
_CELL_W, _CELL_H, _GAP = 62, 28, 2
_LEFT, _TOP, _PAD = 240, 96, 16


@dataclass(frozen=True)
class Heatmap:
    """What to draw.

    Attributes:
        title: Chart title.
        subtitle: What a cell shows.
        rows: Row names, top to bottom.
        columns: Column names, left to right.
        cells: Rates by (row, column); missing or empty rates are drawn as a dash.
    """

    title: str
    subtitle: str
    rows: Sequence[str]
    columns: Sequence[str]
    cells: Mapping[tuple[str, str], Rate]


def _step(value: float) -> int:
    return round(value * (len(_RAMP) - 1))


def _cell(x: int, y: int, rate: Rate | None) -> list[str]:
    centre, baseline = x + _CELL_W / 2, y + _CELL_H / 2 + 4
    box = f'x="{x}" y="{y}" width="{_CELL_W}" height="{_CELL_H}" rx="3"'
    if rate is None or not rate.n:
        return [
            f'<rect {box} fill="none" stroke="{GRID}"/>',
            text(centre, baseline, "-", text_anchor="middle", fill=MUTED),
        ]
    step = _step(rate.value)
    ink = SURFACE if step >= _DARK_FROM else INK
    return [
        f'<rect {box} fill="{_RAMP[step]}"/>',
        text(centre, baseline, f"{rate.hits}/{rate.n}", text_anchor="middle", fill=ink),
    ]


def _legend(y: int) -> list[str]:
    parts = [text(_LEFT, y + 11, "0%", fill=MUTED)]
    x = _LEFT + 26
    for colour in _RAMP:
        parts.append(f'<rect x="{x}" y="{y}" width="22" height="14" fill="{colour}"/>')
        x += 22
    parts.append(text(x + 6, y + 11, "100%", fill=MUTED))
    x += 60
    parts.append(f'<rect x="{x}" y="{y}" width="22" height="14" fill="none" stroke="{GRID}"/>')
    parts.append(text(x + 11, y + 11, "-", text_anchor="middle", fill=MUTED))
    parts.append(text(x + 28, y + 11, "nothing to measure", fill=MUTED))
    return parts


def draw(chart: Heatmap) -> str:
    """Render the chart.

    Args:
        chart: Titles, axes and rates.

    Returns:
        An SVG document ending with a newline.
    """
    step_x, step_y = _CELL_W + _GAP, _CELL_H + _GAP
    width = _LEFT + step_x * len(chart.columns) + _PAD
    legend_y = _TOP + step_y * len(chart.rows) + 14
    height = legend_y + 14 + _PAD
    parts: list[str] = []
    for i, column in enumerate(chart.columns):
        x = _LEFT + i * step_x + _CELL_W / 2
        parts.append(text(x, _TOP - 10, column, text_anchor="middle", font_size="11"))
    for j, row in enumerate(chart.rows):
        y = _TOP + j * step_y
        parts.append(text(_LEFT - 10, y + _CELL_H / 2 + 4, row, text_anchor="end"))
        for i, column in enumerate(chart.columns):
            parts += _cell(_LEFT + i * step_x, y, chart.cells.get((row, column)))
    parts += _legend(legend_y)
    return document((width, height), chart.title, chart.subtitle, parts)

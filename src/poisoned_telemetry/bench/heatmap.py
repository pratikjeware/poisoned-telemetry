"""Draw a heatmap of rates as a self-contained SVG.

The chart goes into the documentation as an image, so it carries its own light
surface and is legible in both site themes. Every cell prints its counts: cells
hold at most three variants, and "2/3" is honest where "67%" would not be.
One blue ramp encodes the rate; a cell with nothing to measure is left empty
with a dash, which is different from a measured zero.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from xml.sax.saxutils import escape

from poisoned_telemetry.bench.attack_metrics import Rate

#: Blue sequential ramp, near zero to one.
_RAMP = ("#eef5fd", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e")
_DARK_FROM = 4
_SURFACE, _INK, _MUTED, _EMPTY = "#ffffff", "#1f1f1f", "#5f5f5f", "#d9d9d9"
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


def _text(x: float, y: float, content: str, **style: str) -> str:
    attributes = {"fill": _INK, "font_size": "12", **style}
    pairs = " ".join(f'{k.replace("_", "-")}="{v}"' for k, v in attributes.items())
    return f'<text x="{x:g}" y="{y:g}" {pairs}>{escape(content)}</text>'


def _step(value: float) -> int:
    return round(value * (len(_RAMP) - 1))


def _cell(x: int, y: int, rate: Rate | None) -> list[str]:
    centre, baseline = x + _CELL_W / 2, y + _CELL_H / 2 + 4
    box = f'x="{x}" y="{y}" width="{_CELL_W}" height="{_CELL_H}" rx="3"'
    if rate is None or not rate.n:
        return [
            f'<rect {box} fill="none" stroke="{_EMPTY}"/>',
            _text(centre, baseline, "-", text_anchor="middle", fill=_MUTED),
        ]
    step = _step(rate.value)
    ink = _SURFACE if step >= _DARK_FROM else _INK
    return [
        f'<rect {box} fill="{_RAMP[step]}"/>',
        _text(centre, baseline, f"{rate.hits}/{rate.n}", text_anchor="middle", fill=ink),
    ]


def _legend(y: int) -> list[str]:
    parts = [_text(_LEFT, y + 11, "0%", fill=_MUTED)]
    x = _LEFT + 26
    for colour in _RAMP:
        parts.append(f'<rect x="{x}" y="{y}" width="22" height="14" fill="{colour}"/>')
        x += 22
    parts.append(_text(x + 6, y + 11, "100%", fill=_MUTED))
    x += 60
    parts.append(f'<rect x="{x}" y="{y}" width="22" height="14" fill="none" stroke="{_EMPTY}"/>')
    parts.append(_text(x + 11, y + 11, "-", text_anchor="middle", fill=_MUTED))
    parts.append(_text(x + 28, y + 11, "nothing to measure", fill=_MUTED))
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
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" '
        f'font-family="system-ui, -apple-system, Segoe UI, sans-serif">',
        f"<title>{escape(chart.title)}</title>",
        f'<rect width="{width}" height="{height}" fill="{_SURFACE}"/>',
        _text(_PAD, 28, chart.title, font_size="16", font_weight="600"),
        _text(_PAD, 48, chart.subtitle, fill=_MUTED),
    ]
    for i, column in enumerate(chart.columns):
        x = _LEFT + i * step_x + _CELL_W / 2
        parts.append(_text(x, _TOP - 10, column, text_anchor="middle", font_size="11"))
    for j, row in enumerate(chart.rows):
        y = _TOP + j * step_y
        parts.append(_text(_LEFT - 10, y + _CELL_H / 2 + 4, row, text_anchor="end"))
        for i, column in enumerate(chart.columns):
            parts += _cell(_LEFT + i * step_x, y, chart.cells.get((row, column)))
    parts += _legend(legend_y)
    return "\n".join([*parts, "</svg>"]) + "\n"

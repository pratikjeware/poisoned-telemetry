"""Draw the security versus accuracy chart of the defense study as an SVG.

Every defense set is one dot. Dots that no other dot beats on both axes are blue and
joined by a line (the Pareto front); the others are grey. Dots that nearly coincide share
one label, because their difference is smaller than the study can measure.
"""

import math
from collections.abc import Mapping
from dataclasses import dataclass

from poisoned_telemetry.bench.study import pareto
from poisoned_telemetry.bench.svg import GRID, INK, MUTED, SURFACE, document, text

_FRONT, _OTHER = "#257de0", "#8c8c8c"
_WIDTH, _HEIGHT = 720, 484
_LEFT, _RIGHT, _TOP, _BOTTOM = 64, 696, 76, 400
_RADIUS = 5
#: Dots closer than this share a label.
_NEAR = 13
_LINE = 15


@dataclass(frozen=True)
class Scatter:
    """What to draw.

    Attributes:
        title: Chart title.
        subtitle: Line under the title.
        points: ``(attack success, clean accuracy)`` by defense set, both from 0 to 1.
    """

    title: str
    subtitle: str
    points: Mapping[str, tuple[float, float]]


@dataclass(frozen=True)
class _Axis:
    """Maps values to positions, with a tick every ten points."""

    low: float
    high: float
    start: int
    end: int

    def at(self, value: float) -> float:
        share = (value - self.low) / (self.high - self.low)
        return round(self.start + share * (self.end - self.start), 1)

    def ticks(self) -> list[float]:
        steps = round((self.high - self.low) * 10)
        return [round(self.low + i / 10, 1) for i in range(steps + 1)]


def _axis(values: list[float], start: int, end: int, low: float | None = None) -> _Axis:
    floor = math.floor(min(values) * 10 - 0.2) / 10 if low is None else low
    ceiling = math.ceil(max(values) * 10 + 0.2) / 10
    return _Axis(max(0.0, floor), min(1.0, ceiling), start, end)


def _grid(x: _Axis, y: _Axis) -> list[str]:
    parts = []
    for tick in x.ticks():
        at = x.at(tick)
        parts.append(f'<path d="M{at:g} {_TOP}V{_BOTTOM}" stroke="{GRID}"/>')
        parts.append(text(at, _BOTTOM + 18, f"{tick:.0%}", text_anchor="middle", fill=MUTED))
    for tick in y.ticks():
        at = y.at(tick)
        parts.append(f'<path d="M{_LEFT} {at:g}H{_RIGHT}" stroke="{GRID}"/>')
        parts.append(text(_LEFT - 8, at + 4, f"{tick:.0%}", text_anchor="end", fill=MUTED))
    middle = (_LEFT + _RIGHT) / 2
    label = "Attacked alerts closed as harmless (left is safer)"
    parts.append(text(middle, _BOTTOM + 40, label, text_anchor="middle"))
    return parts


def _groups(places: Mapping[str, tuple[float, float]]) -> list[list[str]]:
    """Group names whose dots nearly coincide with the first of the group."""
    groups: list[list[str]] = []
    for name, at in places.items():
        home = next((g for g in groups if math.dist(places[g[0]], at) < _NEAR), None)
        if home is None:
            groups.append([name])
        else:
            home.append(name)
    return groups


def _labels(places: Mapping[str, tuple[float, float]], front: set[str]) -> list[str]:
    parts: list[str] = []
    # Dots block labels too, as boxes of one line; a label starts right of its own dot.
    taken = [(y + 4, x - _RADIUS, x + _RADIUS) for x, y in places.values()]
    # On one height, the right dot is first: its label cannot avoid the left one's.
    for names in sorted(_groups(places), key=lambda g: (places[g[0]][1], -places[g[0]][0])):
        label = ", ".join(names)
        x, y = places[names[0]]
        width = 7.0 * len(label)
        side = -1 if x + 10 + width > _RIGHT else 1
        left = x + 10 if side > 0 else x - 10 - width
        row = y + 4
        # Move the label down until it is clear of the dots and the labels placed before it.
        while any(abs(row - r) < _LINE and left < b and a < left + width for r, a, b in taken):
            row += _LINE / 3
        taken.append((row, left, left + width))
        weight = "600" if front & set(names) else "400"
        anchor = "start" if side > 0 else "end"
        style = {"font_weight": weight, "stroke": SURFACE, "stroke_width": "4"}
        # The outline keeps grid lines from running through the letters.
        style |= {"text_anchor": anchor, "paint_order": "stroke"}
        parts.append(text(x=x + 10 * side, y=round(row, 1), content=label, **style))
    return parts


def draw(chart: Scatter) -> str:
    """Render the chart.

    Args:
        chart: Titles and points.

    Returns:
        An SVG document ending with a newline.
    """
    x = _axis([p[0] for p in chart.points.values()], _LEFT, _RIGHT, low=0.0)
    y = _axis([p[1] for p in chart.points.values()], _BOTTOM, _TOP)
    places = {name: (x.at(a), y.at(b)) for name, (a, b) in chart.points.items()}
    front = pareto(chart.points)
    line = " ".join(f"{px:g},{py:g}" for px, py in sorted({places[name] for name in front}))
    parts = [
        text(_LEFT, _TOP - 10, "Clean accuracy (up is better)"),
        *_grid(x, y),
        f'<polyline points="{line}" fill="none" stroke="{_FRONT}" stroke-width="2"/>',
    ]
    for name, (px, py) in sorted(places.items(), key=lambda item: item[0] in front):
        fill = _FRONT if name in front else _OTHER
        parts.append(
            f'<circle cx="{px:g}" cy="{py:g}" r="{_RADIUS}" fill="{fill}" '
            f'stroke="{SURFACE}" stroke-width="2"/>'
        )
    legend = _HEIGHT - 10
    parts += [
        *_labels(places, front),
        f'<circle cx="{_LEFT + 5}" cy="{legend - 4}" r="{_RADIUS}" fill="{_FRONT}"/>',
        text(_LEFT + 16, legend, "no other set is better on both", fill=INK),
        f'<circle cx="{_LEFT + 225}" cy="{legend - 4}" r="{_RADIUS}" fill="{_OTHER}"/>',
        text(_LEFT + 236, legend, "another set is at least as good on both", fill=INK),
    ]
    return document((_WIDTH, _HEIGHT), chart.title, chart.subtitle, parts)

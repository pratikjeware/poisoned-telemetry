"""Shared pieces of the SVG charts in the documentation.

The charts are images in the pages, so each carries its own light surface and is legible
in both site themes. They are written as text, byte for byte reproducible.
"""

from xml.sax.saxutils import escape

SURFACE, INK, MUTED, GRID = "#ffffff", "#1f1f1f", "#5f5f5f", "#d9d9d9"


def text(x: float, y: float, content: str, **style: str) -> str:
    """Return a text element.

    Args:
        x: Horizontal position.
        y: Baseline.
        content: Text, escaped here.
        **style: SVG attributes, with ``_`` for ``-``.

    Returns:
        The element.

    Example:
        >>> text(1, 2, "a<b", fill="red")
        '<text x="1" y="2" fill="red" font-size="12">a&lt;b</text>'
    """
    attributes = {"fill": INK, "font_size": "12", **style}
    pairs = " ".join(f'{k.replace("_", "-")}="{v}"' for k, v in attributes.items())
    return f'<text x="{x:g}" y="{y:g}" {pairs}>{escape(content)}</text>'


def document(size: tuple[int, int], title: str, subtitle: str, parts: list[str]) -> str:
    """Wrap chart elements into a document with a heading.

    Args:
        size: Width and height.
        title: Chart title.
        subtitle: Line under the title.
        parts: The elements.

    Returns:
        An SVG document ending with a newline.
    """
    width, height = size
    head = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" '
        f'font-family="system-ui, -apple-system, Segoe UI, sans-serif">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{width}" height="{height}" fill="{SURFACE}"/>',
        text(16, 28, title, font_size="16", font_weight="600"),
        text(16, 48, subtitle, fill=MUTED),
    ]
    return "\n".join([*head, *parts, "</svg>"]) + "\n"

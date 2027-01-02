"""How rates are written in the generated pages."""

from poisoned_telemetry.bench.attack_metrics import Rate


def share(value: Rate) -> str:
    """Write a rate as a percentage, ``n/a`` when nothing could be measured."""
    return f"{100 * value.value:.1f}%" if value.n else "n/a"


def short(value: Rate) -> str:
    """Write a rate with its counts."""
    return f"{share(value)} ({value.hits}/{value.n})" if value.n else "n/a"


def full(value: Rate) -> str:
    """Write a rate with its counts and 95% interval."""
    if not value.n:
        return "n/a"
    low, high = value.ci
    return f"{share(value)} ({value.hits}/{value.n}; {100 * low:.1f} to {100 * high:.1f}%)"


def table(header: list[str], rows: list[list[str]]) -> list[str]:
    """Lay out a Markdown table whose first column is text and the others numbers.

    Args:
        header: Column titles.
        rows: Cells.

    Returns:
        The lines.

    Example:
        >>> table(["a", "b"], [["x", "1"]])
        ['| a | b |', '|---|---:|', '| x | 1 |']
    """
    rule = "|---|" + "---:|" * (len(header) - 1)
    return [f"| {' | '.join(header)} |", rule, *(f"| {' | '.join(row)} |" for row in rows)]

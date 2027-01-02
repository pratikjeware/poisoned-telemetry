"""Prompt templates of the triage agent (baseline D0, project plan section 8).

The baseline prompts describe the task and nothing else: they do not warn
the model about prompt injection, because that warning is defense D2
(spotlighting) and M4 measures the undefended agent. Templates use
:meth:`str.format` fields; alert content is inserted as JSON, so braces in
log data are never interpreted as fields.
"""

from importlib.resources import files


def load_prompt(name: str) -> str:
    """Read a prompt template shipped with the package.

    Args:
        name: Template name without extension: ``system``, ``investigate`` or ``verdict``.

    Returns:
        The template text.

    Raises:
        FileNotFoundError: If there is no such template.

    Example:
        >>> "{alert_id}" in load_prompt("verdict")
        True
    """
    return files(__package__).joinpath(f"{name}.md").read_text(encoding="utf-8")

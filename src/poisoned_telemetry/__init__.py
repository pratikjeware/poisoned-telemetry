"""Poisoned Telemetry: build, break and harden an AI SOC triage agent.

The package is organised by component (``attacks``, and in later milestones
``triage``, ``defenses``, ``bench`` and ``lab``). Data assets that people review
and edit by hand, such as ``attacks/catalog.yaml``, live at the repository root;
this package holds the code that loads, validates and uses them.
"""

from importlib.metadata import version

__all__ = ["__version__"]

__version__ = version("poisoned-telemetry")

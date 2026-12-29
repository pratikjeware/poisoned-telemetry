"""Benchmark harness: run the triage agent over the gold set and score it.

* :mod:`~.runner` triages alerts and writes resumable results files.
* :mod:`~.metrics` defines accuracy, macro-F1, escalation rate and the rest.
* :mod:`~.report` renders the results page from the committed results.
"""

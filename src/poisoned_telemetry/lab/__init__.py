"""Lab telemetry: public datasets in, labelled alerts out (milestone M1).

The pipeline has one module per step, each a pure function over typed records
plus a thin I/O wrapper, so every step can be tested without network, Docker
or OpenSearch:

1. :mod:`~poisoned_telemetry.lab.manifest`: the reviewed list of datasets
   (``lab/datasets/manifest.yaml``) with checksums, licences and the indicators
   that define attacker activity.
2. :mod:`~poisoned_telemetry.lab.download`: bounded, checksum-verified
   downloads and safe archive extraction.
3. :mod:`~poisoned_telemetry.lab.zeek`: Zeek over pcaps inside a locked-down
   container.
4. :mod:`~poisoned_telemetry.lab.normalize`: per-source parsers into the common
   :class:`~poisoned_telemetry.lab.schema.LogEvent` schema.
5. :mod:`~poisoned_telemetry.lab.alerting`: Sigma rules evaluated in-process with
   pySigma's matcher.
6. :mod:`~poisoned_telemetry.lab.labelling`: ground truth for every event from
   manifest indicators and Windows process lineage.
7. :mod:`~poisoned_telemetry.lab.alerts` and :mod:`~poisoned_telemetry.lab.gold`:
   aggregation into alerts and selection of the balanced gold set.
8. :mod:`~poisoned_telemetry.lab.opensearch`: indexing into the lab SIEM.
"""

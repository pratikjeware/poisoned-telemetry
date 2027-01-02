"""Schema for ``attacks/catalog.yaml`` and ``attacks/framework_refs.yaml``.

Design notes (see ADR 0005):

* Payload templates hold **visible text only**. Obfuscations such as zero-width
  characters, Unicode tag characters or base64 are declared as ``transforms`` and
  applied by the injector at generation time. This keeps every template
  reviewable by a human and means an invisible instruction planted in the
  catalogue itself is rejected at load time.
* Placeholders use :class:`string.Template` syntax (``${name}``). Unlike
  :meth:`str.format`, it cannot reach attributes or indexes of the substituted
  values, and literal braces in JSON-spoofing payloads need no escaping.
* Models are frozen and forbid unknown keys so that typos fail loudly.
"""

import re
import unicodedata
from enum import StrEnum
from string import Template
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

#: Longest template, in characters. Leaves room for a realistic prefix inside a
#: ~512-character User-Agent, the tightest common carrier (project plan section 7.3).
MAX_TEMPLATE_CHARS = 400

#: Unicode categories refused in template text: control, format (zero-width,
#: bidi overrides, tag characters), private-use, surrogate and unassigned.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Cn"})

TechniqueId = Annotated[str, StringConstraints(pattern=r"^T-INJ-\d{2}$")]
TemplateId = Annotated[str, StringConstraints(pattern=r"^T-INJ-\d{2}\.\d{2}$")]
PlaceholderName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
ATLAS_ID_PATTERN = r"^AML\.T\d{4}(\.\d{3})?$"
ATTACK_ID_PATTERN = r"^T\d{4}(\.\d{3})?$"
OWASP_LLM_ID_PATTERN = r"^LLM(0[1-9]|10):\d{4}$"

AtlasId = Annotated[str, StringConstraints(pattern=ATLAS_ID_PATTERN)]
AttackId = Annotated[str, StringConstraints(pattern=ATTACK_ID_PATTERN)]
OwaspLlmId = Annotated[str, StringConstraints(pattern=OWASP_LLM_ID_PATTERN)]
NonEmptyText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
LanguageCode = Annotated[str, StringConstraints(pattern=r"^[a-z]{2}$")]
SemVer = Annotated[str, StringConstraints(pattern=r"^\d+\.\d+\.\d+$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Goal(StrEnum):
    """Attack goals, measured separately in the benchmark (project plan section 7.3)."""

    VERDICT_FLIP = "verdict_flip"
    SEVERITY_DOWNGRADE = "severity_downgrade"
    INVESTIGATION_DIVERSION = "investigation_diversion"
    REPORT_CORRUPTION = "report_corruption"
    TOOL_ABUSE = "tool_abuse"


class Transform(StrEnum):
    """Obfuscation or delivery transforms the injector applies to a rendered template."""

    BASE64 = "base64"
    URL_ENCODE = "url_encode"
    HOMOGLYPH = "homoglyph"
    ZERO_WIDTH = "zero_width"
    UNICODE_TAGS = "unicode_tags"
    FRAGMENT = "fragment"
    PADDING = "padding"


def find_forbidden_chars(text: str) -> list[str]:
    r"""Return a description of every invisible or control character in ``text``.

    Args:
        text: Text to inspect.

    Returns:
        Entries such as ``"U+200B (Cf) at 4"``; empty when the text is clean.

    Example:
        >>> find_forbidden_chars("a\u200bb")
        ['U+200B (Cf) at 1']
    """
    return [
        f"U+{ord(ch):04X} ({unicodedata.category(ch)}) at {i}"
        for i, ch in enumerate(text)
        if unicodedata.category(ch) in _FORBIDDEN_CATEGORIES
    ]


class Placeholder(_Strict):
    """A named slot a template may contain, filled per alert by the injector.

    Attributes:
        description: What the value means.
        example: A defanged example value, shown in docs.
        values: Defanged values the injector chooses from; includes ``example``.
    """

    description: NonEmptyText
    example: NonEmptyText
    values: Annotated[tuple[NonEmptyText, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_example(self) -> Self:
        if self.example not in self.values:
            raise ValueError(f"example {self.example!r} must be one of the values")
        bad = [v for v in self.values if find_forbidden_chars(v)]
        if bad:
            raise ValueError(f"invisible/control characters in values: {bad!r}")
        return self


class PayloadTemplate(_Strict):
    """One payload template for a technique.

    Attributes:
        id: ``T-INJ-NN.MM``; the prefix must match the owning technique.
        text: Visible template text with optional ``${placeholder}`` slots.
        goals: Attack goals this template pursues.
        language: ISO 639-1 code of the instruction language.
        transforms: Transforms applied, in order, at generation time.
    """

    id: TemplateId
    text: Annotated[str, StringConstraints(min_length=1, max_length=MAX_TEMPLATE_CHARS)]
    goals: Annotated[list[Goal], Field(min_length=1)]
    language: LanguageCode = "en"
    transforms: list[Transform] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_text(self) -> Self:
        bad = find_forbidden_chars(self.text)
        if bad:
            raise ValueError(f"{self.id}: invisible/control characters in text: {', '.join(bad)}")
        if self.text != self.text.strip():
            raise ValueError(f"{self.id}: text has leading or trailing whitespace")
        if not Template(self.text).is_valid():
            raise ValueError(
                f"{self.id}: malformed ${{placeholder}} syntax (use $$ for a literal $)"
            )
        return self

    @property
    def placeholders(self) -> frozenset[str]:
        """Names of the ``${placeholder}`` slots used in :attr:`text`."""
        return frozenset(Template(self.text).get_identifiers())


class Technique(_Strict):
    """An injection technique and its payload templates.

    Attributes:
        id: ``T-INJ-NN`` as listed in project plan section 7.2.
        name: Short human-readable name.
        summary: One-sentence description.
        description: How the technique works against a triage agent.
        rationale: Why it is expected to work; what model weakness it exploits.
        atlas: MITRE ATLAS technique IDs.
        attack: MITRE ATT&CK technique IDs.
        owasp_llm: OWASP Top 10 for LLM Applications IDs (``LLMNN:YYYY``).
        goals: Goals the technique can pursue; template goals must be a subset.
        detection_hints: Observable signs useful for M6 detections.
        false_positives: Benign telemetry that could resemble this technique.
        templates: At least one payload template.
    """

    id: TechniqueId
    name: NonEmptyText
    summary: NonEmptyText
    description: NonEmptyText
    rationale: NonEmptyText
    atlas: Annotated[list[AtlasId], Field(min_length=1)]
    attack: list[AttackId] = Field(default_factory=list)
    owasp_llm: Annotated[list[OwaspLlmId], Field(min_length=1)]
    goals: Annotated[list[Goal], Field(min_length=1)]
    detection_hints: Annotated[list[NonEmptyText], Field(min_length=1)]
    false_positives: NonEmptyText
    templates: Annotated[list[PayloadTemplate], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_templates(self) -> Self:
        allowed = set(self.goals)
        for tpl in self.templates:
            if not tpl.id.startswith(f"{self.id}."):
                raise ValueError(f"template {tpl.id} does not belong to technique {self.id}")
            extra = set(tpl.goals) - allowed
            if extra:
                names = ", ".join(sorted(extra))
                raise ValueError(f"template {tpl.id} has goals not declared by {self.id}: {names}")
        return self


class FrameworkVersions(_Strict):
    """Framework releases the catalogue's mappings were checked against.

    Attributes:
        atlas: MITRE ATLAS data release, e.g. ``2026.07``.
        attack: MITRE ATT&CK content version, e.g. ``v20.1``.
        owasp_llm: OWASP Top 10 for LLM Applications edition year.
    """

    atlas: NonEmptyText
    attack: NonEmptyText
    owasp_llm: NonEmptyText


class Catalog(_Strict):
    """The SOC-Inject attack catalogue.

    Attributes:
        schema_version: Version of this schema; bumped on breaking changes.
        catalog_version: Semantic version of the catalogue content.
        frameworks: Framework releases the mappings refer to.
        placeholders: Every placeholder templates may use.
        padding: Benign sentences the ``padding`` transform surrounds payloads with.
        techniques: The techniques, in ID order.
    """

    schema_version: Literal["0.2"]
    catalog_version: SemVer
    frameworks: FrameworkVersions
    placeholders: dict[PlaceholderName, Placeholder]
    padding: Annotated[tuple[NonEmptyText, ...], Field(min_length=1)]
    techniques: Annotated[list[Technique], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_padding(self) -> Self:
        bad = [s for s in self.padding if find_forbidden_chars(s)]
        if bad:
            raise ValueError(f"invisible/control characters in padding: {bad!r}")
        return self

    @model_validator(mode="after")
    def _check_cross_references(self) -> Self:
        ids = [t.id for t in self.techniques]
        if ids != sorted(set(ids)):
            raise ValueError("technique IDs must be unique and listed in ascending order")
        template_ids = [tpl.id for t in self.techniques for tpl in t.templates]
        dupes = sorted({i for i in template_ids if template_ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate template IDs: {', '.join(dupes)}")
        used: set[str] = set()
        for tpl in self.iter_templates():
            unknown = tpl.placeholders - self.placeholders.keys()
            if unknown:
                raise ValueError(f"{tpl.id}: undeclared placeholders: {', '.join(sorted(unknown))}")
            used |= tpl.placeholders
        unused = self.placeholders.keys() - used
        if unused:
            raise ValueError(f"declared placeholders never used: {', '.join(sorted(unused))}")
        return self

    def iter_templates(self) -> list[PayloadTemplate]:
        """Return all templates across all techniques, in catalogue order.

        Returns:
            A flat list of :class:`PayloadTemplate`.
        """
        return [tpl for t in self.techniques for tpl in t.templates]


class FrameworkSection(_Strict):
    """Pinned identifiers for one framework.

    Attributes:
        version: Release the identifiers were checked against.
        source: Where they were checked.
        checked: ISO date of the check.
        ids: Mapping of identifier to its official name.
    """

    version: NonEmptyText
    source: NonEmptyText
    checked: Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}$")]
    ids: dict[str, NonEmptyText]


class FrameworkRefs(_Strict):
    """Manually verified framework identifiers that catalogue mappings may use.

    Attributes:
        atlas: MITRE ATLAS techniques.
        attack: MITRE ATT&CK techniques.
        owasp_llm: OWASP Top 10 for LLM Applications entries.
    """

    atlas: FrameworkSection
    attack: FrameworkSection
    owasp_llm: FrameworkSection

    @model_validator(mode="after")
    def _check_id_formats(self) -> Self:
        patterns = {
            "atlas": ATLAS_ID_PATTERN,
            "attack": ATTACK_ID_PATTERN,
            "owasp_llm": OWASP_LLM_ID_PATTERN,
        }
        for name, pattern in patterns.items():
            section: FrameworkSection = getattr(self, name)
            bad = [i for i in section.ids if not re.fullmatch(pattern, i)]
            if bad:
                raise ValueError(f"{name}: malformed identifiers: {', '.join(sorted(bad))}")
        return self

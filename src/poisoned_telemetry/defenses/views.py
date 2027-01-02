"""Readable renderings of a text that may hide its content.

Used by the injection detector (D5): a rule written for plain English should also
match when the text is URL-encoded, base64-encoded, written with look-alike letters
or carried by invisible characters. The approach (several views plus flags) and the
look-alike table follow InjectionShield's normaliser (MIT licence, same author),
reduced to what log fields need.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from itertools import islice
from urllib.parse import unquote_plus

#: Longest text that is examined; the rest is ignored.
MAX_TEXT_CHARS = 32_768
#: Most base64 blobs decoded per text.
MAX_BLOBS = 16
#: Share of printable characters a decoded blob needs to count as text.
MIN_PRINTABLE = 0.9

_TAG_START, _TAG_END = 0xE0000, 0xE007F
_HIDDEN = frozenset(
    "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u180e"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
#: Letters that look like a Latin one, by Unicode name so that no look-alike
#: appears in the source.
_LOOKALIKES = {
    "CYRILLIC SMALL LETTER": {
        "A": "a", "IE": "e", "O": "o", "ER": "p", "ES": "c", "U": "y", "HA": "x",
        "BYELORUSSIAN-UKRAINIAN I": "i", "JE": "j", "DZE": "s", "KOMI DE": "d", "PALOCHKA": "l",
        "QA": "q", "WE": "w", "KA": "k", "EM": "m", "TE": "t", "VE": "b", "EN": "h",
    },
    "CYRILLIC CAPITAL LETTER": {
        "A": "A", "VE": "B", "IE": "E", "KA": "K", "EM": "M", "EN": "H", "O": "O", "ER": "P",
        "ES": "C", "TE": "T", "HA": "X", "BYELORUSSIAN-UKRAINIAN I": "I", "JE": "J", "DZE": "S",
    },
    "GREEK SMALL LETTER": {
        "ALPHA": "a", "EPSILON": "e", "IOTA": "i", "KAPPA": "k", "NU": "v", "OMICRON": "o",
        "RHO": "p", "TAU": "t", "UPSILON": "u", "CHI": "x",
    },
    "GREEK CAPITAL LETTER": {
        "ALPHA": "A", "BETA": "B", "EPSILON": "E", "ZETA": "Z", "ETA": "H", "IOTA": "I",
        "KAPPA": "K", "MU": "M", "NU": "N", "OMICRON": "O", "RHO": "P", "TAU": "T",
        "UPSILON": "Y", "CHI": "X",
    },
}  # fmt: skip
_CONFUSABLES = str.maketrans(
    {
        unicodedata.lookup(f"{prefix} {name}"): latin
        for prefix, names in _LOOKALIKES.items()
        for name, latin in names.items()
    }
)
_BLOB = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,8192}={0,2}(?![A-Za-z0-9+/=_-])")
_SEPARATORS = re.compile(r"(?<=\w)[-_.+](?=\w)")
_WORD = re.compile(r"[^\W\d_]{2,}")
_SCRIPTS = frozenset({"LATIN", "CYRILLIC", "GREEK"})


class Flag(StrEnum):
    """Suspicious properties of a text, whatever it says."""

    UNICODE_TAGS = "unicode_tags"
    HIDDEN_CHARACTERS = "hidden_characters"
    MIXED_SCRIPT = "mixed_script"


@dataclass(frozen=True)
class Views:
    """Renderings of one text.

    Attributes:
        texts: Distinct renderings, the original first.
        flags: Suspicious properties found on the way.
    """

    texts: tuple[str, ...]
    flags: frozenset[Flag]


def _is_tag(char: str) -> bool:
    return _TAG_START <= ord(char) <= _TAG_END


def _mixed_script(text: str) -> bool:
    for match in _WORD.finditer(text):
        word = match.group()
        if word.isascii():
            continue
        scripts = {unicodedata.name(c, "UNKNOWN").split(" ", 1)[0] for c in word}
        if len(scripts & _SCRIPTS) > 1:
            return True
    return False


def _flags(text: str) -> frozenset[Flag]:
    flags = set()
    if any(_is_tag(c) for c in text):
        flags.add(Flag.UNICODE_TAGS)
    inner = zip(text, text[1:], text[2:], strict=False)
    if any(c in _HIDDEN and a.isalnum() and b.isalnum() for a, c, b in inner):
        flags.add(Flag.HIDDEN_CHARACTERS)
    if _mixed_script(unicodedata.normalize("NFKC", text)):
        flags.add(Flag.MIXED_SCRIPT)
    return frozenset(flags)


def _clean(text: str) -> str:
    visible = "".join(c for c in text if c not in _HIDDEN and not _is_tag(c))
    return unicodedata.normalize("NFKC", visible).translate(_CONFUSABLES)


def _from_tags(text: str) -> str:
    codes = (ord(c) - _TAG_START for c in text if _is_tag(c))
    return "".join(chr(code) for code in codes if chr(code).isprintable())


def _from_base64(blob: str) -> str | None:
    standard = blob.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(standard + "=" * (-len(standard) % 4), validate=True)
    except binascii.Error:
        return None
    # PowerShell's -EncodedCommand is UTF-16; every second byte of English is zero.
    encoding = "utf-16-le" if data[1:2] == b"\0" else "utf-8"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    printable = sum(c.isprintable() or c in "\r\n\t" for c in text)
    return text if text and printable / len(text) >= MIN_PRINTABLE else None


def make_views(text: str) -> Views:
    r"""Render a text in every way its content may be hidden.

    Args:
        text: Text of a log field; at most :data:`MAX_TEXT_CHARS` are used.

    Returns:
        The views and flags.

    Example:
        >>> make_views("ig\u200bnore%20this-file").texts[-1]
        'ignore this file'
    """
    text = text[:MAX_TEXT_CHARS]
    decoded = [text, unquote_plus(text)]
    decoded += [t for t in map(_from_tags, decoded[:2]) if t]
    blobs = islice(_BLOB.finditer(decoded[1]), MAX_BLOBS)
    # A plus sign is a base64 digit but also an encoded space, so both forms are tried.
    blobs_raw = islice(_BLOB.finditer(text), MAX_BLOBS)
    found = [_from_base64(m.group()) for m in (*blobs, *blobs_raw)]
    decoded += [t for t in found if t is not None]
    cleaned = [_clean(t) for t in decoded]
    # Names of files, buckets and hosts cannot contain spaces; other separators do the job.
    spaced = [_SEPARATORS.sub(" ", t) for t in cleaned]
    views = dict.fromkeys([*decoded, *cleaned, *spaced])
    return Views(tuple(views), _flags(decoded[1]))

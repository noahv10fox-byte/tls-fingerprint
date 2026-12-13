"""Loader for the known-hashes file.

The file is a small, documented subset of YAML, so the tool stays dependency
free:

    # Comments start with '#' when preceded by whitespace.
    families:
      - family: Example
        ja3: a0e9f5d64349fb13191bc781f81f42e1
        ja3s: ae4edc6faf64d08308082ad26be60767
        ja4: t13d1516h2_8daaf6152771_e5627efa2ab1
        source: https://example.com/
        note: "optional text"

Only ``key: value`` lines, ``- `` list items, comments and quoted strings are
understood. Nested maps, block scalars and anchors are not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .errors import HashFileError

_JA3_RE = re.compile(r"^[0-9a-f]{32}$")
_JA4_RE = re.compile(r"^[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}$")
_FINGERPRINT_FIELDS = ("ja3", "ja3s", "ja4", "ja4s")
_KNOWN_FIELDS = {"family", "ja3", "ja3s", "ja4", "ja4s", "source", "note"}


@dataclass(frozen=True)
class KnownHash:
    """One entry of the known-hashes file."""

    family: str
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    ja4s: str | None = None
    source: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Match:
    """A known entry that matched a flow."""

    family: str
    fields: tuple[str, ...]
    source: str | None = None

    def describe(self) -> str:
        return f"{self.family} (via {', '.join(self.fields)})"


def load_hashfile(path: str | Path) -> list[KnownHash]:
    """Read and validate a known-hashes file."""
    name = str(path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise HashFileError(f"cannot read {name}: no such file") from None
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise HashFileError(f"cannot read {name}: {reason}") from None
    return parse_hashfile(text, name)


def parse_hashfile(text: str, name: str = "hashfile") -> list[KnownHash]:
    """Parse the text of a known-hashes file."""
    entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line).rstrip()
        if not line.strip():
            continue
        stripped = line.lstrip()
        where = f"{name}:{lineno}"
        if stripped in ("families:", "---"):
            continue
        if stripped.startswith("-") and not stripped.startswith("---"):
            item = stripped[1:].strip()
            if not item:
                raise HashFileError(f"{where}: empty list item")
            current = {}
            entries.append(current)
            _store(where, current, item)
            continue
        if ":" not in stripped:
            raise HashFileError(f"{where}: expected 'key: value', got {stripped!r}")
        if current is None:
            key = stripped.split(":", 1)[0].strip()
            raise HashFileError(
                f"{where}: unexpected key {key!r}; entries must start with '- family: ...'"
            )
        _store(where, current, stripped)

    if not entries:
        raise HashFileError(f"{name}: no known fingerprints found")

    return [_build(entry, f"{name}: entry {index}") for index, entry in enumerate(entries, 1)]


def _strip_comment(line: str) -> str:
    quote: str | None = None
    for index, char in enumerate(line):
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
    return line


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _store(where: str, entry: dict[str, str], text: str) -> None:
    key, sep, value = text.partition(":")
    if not sep:
        raise HashFileError(f"{where}: expected 'key: value', got {text!r}")
    key = key.strip()
    if key not in _KNOWN_FIELDS:
        raise HashFileError(
            f"{where}: unknown field {key!r}; allowed: " + ", ".join(sorted(_KNOWN_FIELDS))
        )
    if key in entry:
        raise HashFileError(f"{where}: field {key!r} is repeated")
    entry[key] = _unquote(value.strip())


def _build(entry: dict[str, str], where: str) -> KnownHash:
    family = entry.get("family", "").strip()
    if not family:
        raise HashFileError(f"{where}: missing 'family'")
    values: dict[str, str | None] = {}
    for field in _FINGERPRINT_FIELDS:
        raw = entry.get(field)
        if raw is None or not raw.strip():
            values[field] = None
            continue
        value = raw.strip().lower()
        pattern = _JA3_RE if field in ("ja3", "ja3s") else _JA4_RE
        if not pattern.match(value):
            raise HashFileError(f"{where}: invalid {field} value {raw!r}")
        values[field] = value
    if all(values[field] is None for field in _FINGERPRINT_FIELDS):
        raise HashFileError(f"{where}: entry {family!r} needs at least one of ja3, ja3s, ja4")
    return KnownHash(
        family=family,
        ja3=values["ja3"],
        ja3s=values["ja3s"],
        ja4=values["ja4"],
        ja4s=values["ja4s"],
        source=entry.get("source"),
        note=entry.get("note"),
    )


def find_matches(
    known: list[KnownHash],
    *,
    ja3: str | None,
    ja3s: str | None,
    ja4: str | None,
    ja4s: str | None = None,
) -> list[Match]:
    """Return every known entry whose fields all match the flow."""
    actual = {"ja3": ja3, "ja3s": ja3s, "ja4": ja4, "ja4s": ja4s}
    matches: list[Match] = []
    for entry in known:
        fields = tuple(
            field
            for field in _FINGERPRINT_FIELDS
            if getattr(entry, field) is not None and getattr(entry, field) == actual[field]
        )
        declared = tuple(
            field for field in _FINGERPRINT_FIELDS if getattr(entry, field) is not None
        )
        if declared and fields == declared:
            matches.append(Match(family=entry.family, fields=fields, source=entry.source))
    return matches

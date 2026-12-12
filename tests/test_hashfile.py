"""Known-hashes file: parsing, validation and matching."""

from __future__ import annotations

from pathlib import Path

import pytest

from tls_fingerprint.errors import HashFileError
from tls_fingerprint.hashfile import find_matches, load_hashfile, parse_hashfile

REPO_ROOT = Path(__file__).resolve().parent.parent
KNOWN_YML = REPO_ROOT / "hashes" / "known.yml"

JA3 = "a0e9f5d64349fb13191bc781f81f42e1"
JA3S = "ae4edc6faf64d08308082ad26be60767"
JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_shipped_known_file_is_valid() -> None:
    known = load_hashfile(KNOWN_YML)
    assert len(known) >= 5
    assert all(entry.family for entry in known)
    assert any(entry.ja3 == JA3 for entry in known)
    assert any(entry.source for entry in known)


def test_parse_full_entry() -> None:
    text = f"""
# A comment
families:
  - family: Cobalt Strike Beacon
    ja3: {JA3}
    ja3s: {JA3S}
    ja4: {JA4}
    source: https://example.com/report   # trailing comment
    note: "deployed with '#' in the note"
  - family: Other
    ja3: {JA3.upper()}
"""
    known = parse_hashfile(text)
    assert len(known) == 2
    first = known[0]
    assert first.family == "Cobalt Strike Beacon"
    assert (first.ja3, first.ja3s, first.ja4) == (JA3, JA3S, JA4)
    assert first.source == "https://example.com/report"
    assert first.note == "deployed with '#' in the note"
    assert known[1].ja3 == JA3


def test_quoted_hash_and_unquoted_url_are_accepted() -> None:
    text = f'- family: "Quoted"\n  ja3: "{JA3}"\n  source: https://example.com/#anchor\n'
    known = parse_hashfile(text)
    assert known[0].ja3 == JA3
    assert known[0].source == "https://example.com/#anchor"


def test_missing_family_is_rejected() -> None:
    with pytest.raises(HashFileError, match="missing 'family'"):
        parse_hashfile(f"- ja3: {JA3}\n")


def test_unknown_field_is_rejected() -> None:
    with pytest.raises(HashFileError, match="unknown field"):
        parse_hashfile(f"- family: X\n  jaa3: {JA3}\n")


def test_repeated_field_is_rejected() -> None:
    with pytest.raises(HashFileError, match="repeated"):
        parse_hashfile(f"- family: X\n  family: Y\n  ja3: {JA3}\n")


def test_invalid_hash_is_rejected() -> None:
    with pytest.raises(HashFileError, match="invalid ja3"):
        parse_hashfile("- family: X\n  ja3: nothex\n")


def test_invalid_ja4_is_rejected() -> None:
    with pytest.raises(HashFileError, match="invalid ja4"):
        parse_hashfile("- family: X\n  ja4: t13d1516h2\n")


def test_entry_without_fingerprint_is_rejected() -> None:
    with pytest.raises(HashFileError, match="at least one of"):
        parse_hashfile("- family: X\n  source: https://example.com\n")


def test_empty_file_is_rejected() -> None:
    with pytest.raises(HashFileError, match="no known fingerprints"):
        parse_hashfile("# only a comment\n")


def test_key_before_list_is_rejected() -> None:
    with pytest.raises(HashFileError, match="unexpected key"):
        parse_hashfile("family: X\n")


def test_line_without_colon_is_rejected() -> None:
    with pytest.raises(HashFileError, match="expected 'key: value'"):
        parse_hashfile("- family: X\n  jabber\n")


def test_empty_list_item_is_rejected() -> None:
    with pytest.raises(HashFileError, match="empty list item"):
        parse_hashfile("- \n")


def test_missing_file_reports_a_clear_error() -> None:
    with pytest.raises(HashFileError, match="no such file"):
        load_hashfile(REPO_ROOT / "hashes" / "missing.yml")


def test_document_separator_is_ignored() -> None:
    known = parse_hashfile(f"---\nfamilies:\n  - family: X\n    ja3: {JA3}\n")
    assert len(known) == 1


def test_match_requires_every_declared_field() -> None:
    known = parse_hashfile(
        f"""
- family: Pair
  ja3: {JA3}
  ja3s: {JA3S}
- family: Only Ja3
  ja3: {JA3}
- family: Only Ja4
  ja4: {JA4}
"""
    )
    both = find_matches(known, ja3=JA3, ja3s=JA3S, ja4=JA4)
    assert [match.family for match in both] == ["Pair", "Only Ja3", "Only Ja4"]

    partial = find_matches(known, ja3=JA3, ja3s=None, ja4=None)
    assert [match.family for match in partial] == ["Only Ja3"]

    assert find_matches(known, ja3=None, ja3s=None, ja4=None) == []


def test_match_describes_its_fields() -> None:
    known = parse_hashfile(f"- family: Pair\n  ja3: {JA3}\n  ja4: {JA4}\n")
    matches = find_matches(known, ja3=JA3, ja3s=None, ja4=JA4)
    assert matches[0].fields == ("ja3", "ja4")
    assert matches[0].describe() == "Pair (via ja3, ja4)"

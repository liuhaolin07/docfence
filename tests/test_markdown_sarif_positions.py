"""Regression coverage for original Markdown reference locations in SARIF (#119)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from docfence.cli import main as cli_main
from docfence.engine import report_to_sarif, scan_file, scan_text

REF = "[//]: # (reviewed by team)"
WITH_COMMENT = "# Meeting\n\n<!-- note\nsecond line -->\nLine 4\n" + REF + "\n"
CONTROL = "# Meeting\n\nLine 3\nLine 4\n" + REF + "\n"
WITH_CODE = (
    "# Réunion 🐍\n"
    "Inline `[//]: # (sample)` remains.\n"
    "```markdown\n"
    "[//]: # (sample)\n"
    "```\n"
    "<!-- note\nsecond line -->\n"
    "Résumé\n" + REF + "\n"
)


def _reference_result(sarif: dict) -> dict:
    results = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "DF-MD-002"]
    assert len(results) == 1
    return results[0]


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [(WITH_COMMENT, 6), (CONTROL, 5), (WITH_CODE.replace("\n", "\r\n"), 9)],
)
@pytest.mark.parametrize("directory", [False, True])
def test_cli_reference_sarif_source_position(
    tmp_path: Path, source: str, expected_line: int, directory: bool
) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    source_file = docs / "notes.md"
    source_file.write_bytes(source.encode("utf-8"))
    output = tmp_path / "result.sarif"
    command = ["scan-dir", str(docs)] if directory else ["scan", str(source_file)]
    assert cli_main([*command, "--sarif", str(output)]) == 0

    result = _reference_result(json.loads(output.read_text(encoding="utf-8")))
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == expected_line
    location = result["properties"]["location"]
    start, end = map(int, location.removeprefix("char_offset:").split("-"))
    assert start == source.index(REF)
    assert source[start:end].strip() == REF
    report = scan_file(source_file)
    assert report.page_count == 1
    assert all(f.page is None for f in report.findings if f.rule_id == "DF-MD-002")
    assert "\r" not in report.sanitized_text  # File parser still normalizes newlines.
    if source.endswith("\r\n"):
        assert "```markdown\n[//]: # (sample)\n```" in report.sanitized_text


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_reference_sarif_after_code_spans_in_memory(newline: str) -> None:
    source = WITH_CODE.replace("\n", newline)
    report = scan_text(source, format_hint="markdown")
    result = _reference_result(report_to_sarif(report))
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 9
    assert result["properties"]["location"].startswith(f"char_offset:{source.index(REF)}-")
    assert "`[//]: # (sample)`" in report.sanitized_text
    assert newline.join(("```markdown", "[//]: # (sample)", "```")) in report.sanitized_text
    assert REF not in report.sanitized_text


def test_reference_span_does_not_include_adjacent_removed_comment() -> None:
    source = "<!-- note --><!-- second -->" + REF + "<!-- adjacent -->\nVisible text"
    report = scan_text(source, format_hint="markdown")
    result = _reference_result(report_to_sarif(report))
    start = source.index(REF)
    assert result["properties"]["location"] == f"char_offset:{start}-{start + len(REF)}"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert report.sanitized_text == "Visible text"



def test_reference_in_archive_keeps_archive_sarif_location(tmp_path: Path) -> None:
    archive = tmp_path / "notes.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("notes.md", WITH_COMMENT)
    result = _reference_result(report_to_sarif(scan_file(archive)))
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == archive.name
    assert physical["region"]["startLine"] == 1
    assert "notes.md" in result["properties"]["location"]



def test_references_with_comments_between_them() -> None:
    second_ref = "[comment]: <> (another note)"
    source = (
        "<!-- start -->\n" + REF + "\nVisible line\n"
        "<!-- another\ncomment -->\n" + second_ref
    )
    report = scan_text(source, format_hint="markdown")
    results = report_to_sarif(report)["runs"][0]["results"]
    assert len(results) == 2
    for result, reference, line in zip(results, (REF, second_ref), (2, 6), strict=True):
        start = source.index(reference)
        assert result["properties"]["location"] == f"char_offset:{start}-{start + len(reference)}"
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == line


def test_reference_anchor_after_indented_multiline_comment() -> None:
    source = "  <!-- note\ncomment -->  " + REF + "\nVisible text"
    report = scan_text(source, format_hint="markdown")
    result = _reference_result(report_to_sarif(report))
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert result["properties"]["location"] == f"char_offset:{source.index(REF)}-{source.index(REF) + len(REF)}"
    assert report.sanitized_text == "Visible text"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_reference_followed_by_fenced_code(newline: str) -> None:
    fence = newline.join(("```markdown", "[//]: # (sample)", "```"))
    source = REF + newline + fence + newline + "Visible text"
    report = scan_text(source, format_hint="markdown")
    result = _reference_result(report_to_sarif(report))
    start, end = map(int, result["properties"]["location"].removeprefix("char_offset:").split("-"))
    assert start == 0
    assert source[start:end].strip() == REF
    assert fence in report.sanitized_text
    assert report.sanitized_text.endswith("Visible text")

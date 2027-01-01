"""Contract tests for DocFence plugin registry (parsers and detectors)."""

from __future__ import annotations

from pathlib import Path

from docfence import __version__
from docfence.detectors.base import StealthDetector
from docfence.engine import report_to_sarif, scan_text
from docfence.models import ParsedDocument
from docfence.parsers.base import DocumentParser
from docfence.parsers.text_parser import TextParser
from docfence.registry import default_registry


def test_registered_parsers_follow_contract() -> None:
    reg = default_registry()
    parsers = reg.parsers
    assert parsers, "default_registry() must register at least one parser"

    names: set[str] = set()
    seen_extensions: dict[str, str] = {}

    for parser in parsers:
        assert isinstance(parser, DocumentParser)
        assert parser.name and parser.name != "base", f"Invalid parser name: {parser!r}"
        assert parser.name not in names, f"Duplicate parser name: {parser.name}"
        names.add(parser.name)

        assert parser.extensions, f"Parser {parser.name} must declare supported extensions"
        for ext in parser.extensions:
            assert ext.startswith("."), f"Extension must start with '.': {ext!r} ({parser.name})"
            assert ext == ext.lower(), f"Extension must be lowercase: {ext!r} ({parser.name})"
            assert ext not in seen_extensions, (
                f"Extension {ext!r} claimed by both {seen_extensions[ext]} and {parser.name}"
            )
            seen_extensions[ext] = parser.name
            assert parser.supports(Path(f"sample{ext}"))
            assert parser.supports(Path(f"SAMPLE{ext.upper()}"))


def test_default_registry_resolves_core_formats_and_fallback() -> None:
    reg = default_registry()
    expected = {
        "sample.pdf": "pdf",
        "page.html": "html",
        "resume.docx": "docx",
        "budget.xlsx": "xlsx",
        "deck.pptx": "pptx",
        "README.md": "markdown",
        "diagram.svg": "image_svg",
        "photo.png": "image_svg",
        "photo.jpg": "image_svg",
        "message.eml": "eml",
        "bundle.zip": "archive",
        "bundle.tar.gz": "archive",
        "notes.txt": "text",
        "unknown.bin": "text",
    }
    for filename, expected_name in expected.items():
        resolved = reg.resolve_parser(Path(filename))
        assert resolved.name == expected_name, f"{filename} resolved to {resolved.name}"
    assert isinstance(reg.resolve_parser(Path("unknown.bin")), TextParser)


def test_registered_detectors_follow_contract() -> None:
    reg = default_registry()
    detectors = reg.detectors
    assert detectors, "default_registry() must register at least one detector"

    names: set[str] = set()
    empty_doc = ParsedDocument(
        source_path="empty.txt",
        format_name="text",
        raw_text="",
        visible_text="",
        findings=[],
        page_count=1,
    )

    for detector in detectors:
        assert isinstance(detector, StealthDetector)
        assert detector.name and detector.name != "base", f"Invalid detector name: {detector!r}"
        assert detector.name not in names, f"Duplicate detector name: {detector.name}"
        names.add(detector.name)

        result = detector.detect(empty_doc)
        assert isinstance(result, list)
        assert result == [], f"Detector {detector.name} produced findings on an empty document"


def test_sarif_uses_package_version() -> None:
    report = scan_text("Clean plain text.", format_hint="text")
    sarif = report_to_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == __version__

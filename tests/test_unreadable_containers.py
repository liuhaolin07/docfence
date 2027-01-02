"""Regression tests for unreadable notebooks, EPUB, and OpenDocument files (#114)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from docfence.cli import main
from docfence.parsers import ipynb_parser
from docfence.parsers.epub_parser import EpubParser
from docfence.parsers.ipynb_parser import IpynbParser
from docfence.parsers.odt_parser import OdtParser
from docfence.scanner import scan_directory
from docfence.workbench import build_ui_payload


@pytest.mark.parametrize(
    ("filename", "content", "parser_cls"),
    [
        ("broken.ipynb", "{not valid json", IpynbParser),
        ("array.ipynb", "[]", IpynbParser),
        ("draft.epub", "plain text, not a zip archive", EpubParser),
        ("draft.odt", "plain text, not a zip archive", OdtParser),
        ("draft.ods", "plain text, not a zip archive", OdtParser),
    ],
)
def test_unreadable_containers_return_list_notes_and_parse_error(
    tmp_path: Path, filename: str, content: str, parser_cls: type
) -> None:
    target = tmp_path / filename
    target.write_text(content, encoding="utf-8")

    parsed = parser_cls().parse(target)
    assert isinstance(parsed.benign_notes, list)
    assert all(isinstance(note, str) for note in parsed.benign_notes)
    assert parsed.metadata.get("parse_error")

    result = scan_directory(tmp_path)
    assert result.fully_scanned_files == 0
    assert len(result.errors) == 1
    assert main(["scan-dir", str(tmp_path), "--strict"]) == 2

    payload = build_ui_payload(target, filename)
    assert payload["scan_status"] == "parse_error"
    assert isinstance(payload["benign_notes"], list)
    assert payload["benign_notes"]


def test_oversized_notebook_is_marked_skipped_not_fully_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ipynb_parser, "MAX_NOTEBOOK_BYTES", 10)
    target = tmp_path / "huge.ipynb"
    target.write_text(json.dumps({"cells": []}) + " " * 20, encoding="utf-8")

    parsed = IpynbParser().parse(target)
    assert isinstance(parsed.benign_notes, list)
    assert parsed.metadata.get("skipped") is True
    assert not parsed.metadata.get("parse_error")

    result = scan_directory(tmp_path)
    assert result.fully_scanned_files == 0
    assert result.skipped_files == 1
    assert result.errors == []

    payload = build_ui_payload(target, "huge.ipynb")
    assert payload["scan_status"] == "not_scanned"
    assert isinstance(payload["benign_notes"], list)


def test_valid_empty_notebook_scans_cleanly(tmp_path: Path) -> None:
    target = tmp_path / "empty.ipynb"
    target.write_text(json.dumps({"cells": [], "metadata": {}}), encoding="utf-8")

    parsed = IpynbParser().parse(target)
    assert isinstance(parsed.benign_notes, list)
    assert not parsed.metadata.get("parse_error")
    assert not parsed.metadata.get("skipped")

    result = scan_directory(tmp_path)
    assert result.fully_scanned_files == 1
    assert result.skipped_files == 0
    assert result.errors == []
    assert main(["scan-dir", str(tmp_path), "--strict"]) == 0

    payload = build_ui_payload(target, "empty.ipynb")
    assert payload["scan_status"] == "scanned"

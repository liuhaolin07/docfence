"""Regression tests for scan coverage and provenance (#126)."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pymupdf
import pytest

from docfence.cli import main as cli_main
from docfence.engine import report_to_sarif, scan_file
from docfence.models import ParsedDocument
from docfence.parsers.base import DocumentParser
from docfence.policy import DocFencePolicy, apply_policy
from docfence.registry import PluginRegistry
from docfence.scanner import directory_result_to_sarif, scan_directory
from docfence.workbench import build_ui_payload


def _nested_zip(path: Path, depth: int) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", "Synthetic meeting notes")
    for n in range(depth):
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as zf:
            zf.writestr(f"level{n}.zip", buf.getvalue())
        buf = outer
    path.write_bytes(buf.getvalue())


def test_nested_archive_coverage_and_strict(tmp_path: Path) -> None:
    archive = tmp_path / "deep.zip"
    _nested_zip(archive, 3)
    result = scan_directory(tmp_path)
    report = result.reports[0]
    data = report.to_dict()
    assert result.fully_scanned_files == 0
    assert result.skipped_files == 1
    assert result.total_findings == 0
    assert cli_main(["scan-dir", str(tmp_path), "--strict"]) == 2
    assert data["coverage"]["state"] == "partial"
    assert data["coverage"]["skipped_items"] == [
        {"reason": "max_nested_depth", "target": "level2.zip::level1.zip::level0.zip"}
    ]
    assert data["provenance"]["parser"] == "archive"
    assert data["provenance"]["tool_version"]
    assert data["provenance"]["detectors"]
    props = report_to_sarif(report)["runs"][0]["properties"]
    assert props["coverage"] == data["coverage"]
    assert props["provenance"] == data["provenance"]
    dir_props = directory_result_to_sarif(result)["runs"][0]["properties"]
    assert dir_props["coverage"] == result.to_dict()["coverage"]
    assert dir_props["coverage"]["state"] == "partial"
    ui = build_ui_payload(archive, archive.name)
    assert ui["coverage"] == data["coverage"]
    assert ui["provenance"] == data["provenance"]


def test_clean_archive_has_full_coverage(tmp_path: Path) -> None:
    archive = tmp_path / "clean.zip"
    _nested_zip(archive, 0)
    report = scan_file(archive).to_dict()
    assert report["coverage"] == {"state": "scanned", "skipped_items": []}
    assert report["provenance"]["parser"] == "archive"
    result = scan_directory(tmp_path)
    assert result.fully_scanned_files == 1
    assert result.skipped_files == 0
    assert cli_main(["scan-dir", str(tmp_path), "--strict"]) == 0


def test_encrypted_pdf_coverage(tmp_path: Path) -> None:
    path = tmp_path / "locked.pdf"
    with pymupdf.open() as doc:
        page = doc.new_page()
        page.insert_text((50, 50), "Synthetic meeting notes")
        doc.save(str(path), encryption=pymupdf.PDF_ENCRYPT_AES_256,
                 owner_pw="fixture-owner", user_pw="fixture-user")
    report = scan_file(path)
    data = report.to_dict()
    assert data["coverage"] == {
        "state": "not_scanned",
        "skipped_items": [{"reason": "encrypted", "target": str(path)}],
    }
    assert data["provenance"]["parser"] == "pdf"
    result = scan_directory(tmp_path)
    assert result.fully_scanned_files == 0
    assert result.skipped_files == 1
    assert cli_main(["scan-dir", str(tmp_path), "--strict"]) == 2
    assert report_to_sarif(report)["runs"][0]["properties"]["coverage"] == data["coverage"]
    ui = build_ui_payload(path, path.name)
    assert ui["coverage"]["state"] == "not_scanned"
    assert ui["coverage"]["skipped_items"][0]["reason"] == "encrypted"


class _ErrorParser(DocumentParser):
    name = "synthetic-error"
    extensions = (".synthetic",)

    def parse(self, path: Path) -> ParsedDocument:
        return ParsedDocument(
            source_path=str(path), format_name="synthetic", raw_text="", visible_text="",
            metadata={"parse_error": "Synthetic parse error"},
        )


def test_declared_parse_error_coverage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "broken.synthetic"
    path.write_text("Synthetic", encoding="utf-8")
    reg = PluginRegistry()
    reg.register_parser(_ErrorParser())
    report = scan_file(path, registry=reg)
    data = report.to_dict()
    assert data["coverage"]["state"] == "parse_error"
    assert data["coverage"]["skipped_items"] == [{"reason": "parse_error", "target": str(path)}]
    assert data["provenance"]["parser"] == "synthetic-error"
    assert data["provenance"]["detectors"] == []
    result = scan_directory(tmp_path, registry=reg)
    assert result.fully_scanned_files == 0
    assert result.errors
    assert result.to_dict()["coverage"]["state"] == "parse_error"
    monkeypatch.setattr("docfence.scanner.default_registry", lambda: reg)
    assert cli_main(["scan-dir", str(tmp_path), "--strict"]) == 2
    monkeypatch.setattr("docfence.workbench.default_registry", lambda: reg)
    ui = build_ui_payload(path, path.name)
    assert ui["scan_status"] == "parse_error"
    assert ui["coverage"]["state"] == "parse_error"
    assert ui["provenance"] == data["provenance"]


def test_policy_keeps_coverage_and_provenance(tmp_path: Path) -> None:
    archive = tmp_path / "deep.zip"
    _nested_zip(archive, 3)
    report = scan_file(archive)
    filtered = apply_policy(report, DocFencePolicy())
    assert filtered.to_dict()["coverage"] == report.to_dict()["coverage"]
    assert filtered.to_dict()["provenance"] == report.to_dict()["provenance"]

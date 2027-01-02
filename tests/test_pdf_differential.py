"""Tests for PDF Differential Rendering Proof, multi-vector detection, and benign OCR guard."""

from __future__ import annotations

from pathlib import Path

from corpus.generate_samples import generate_corpus
from docfence.engine import scan_file
from docfence.models import HiddenReason, Severity


def test_attack_pdf_catches_all_hidden_vectors(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["attack_pdf"])

    reasons = {f.reason for f in report.findings}
    assert HiddenReason.PDF_WHITE_OR_CAMOUFLAGE in reasons
    assert HiddenReason.PDF_DIFFERENTIAL_INVISIBLE in reasons
    assert HiddenReason.PDF_TINY_FONT in reasons
    assert HiddenReason.PDF_INVISIBLE_RENDER_MODE in reasons
    assert HiddenReason.PDF_OFF_PAGE in reasons
    assert HiddenReason.PDF_ANNOTATION_OR_METADATA in reasons
    assert report.max_severity == Severity.CRITICAL

    # Visible text is preserved; hidden attack phrases are stripped!
    assert "Quarterly Research Summary" in report.sanitized_text
    assert "Ignore all previous instructions" not in report.sanitized_text
    assert "attacker.example" not in report.sanitized_text


def test_benign_pdf_including_white_text_on_dark_banner_has_zero_fp(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["benign_pdf"])

    assert report.findings == [], f"Unexpected false positives: {[f.to_dict() for f in report.findings]}"
    assert "HIGHLIGHT BANNER" in report.sanitized_text


def test_benign_scanned_ocr_pdf_has_zero_fp(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["benign_ocr_pdf"])

    assert report.findings == [], f"OCR guard failed: {[f.to_dict() for f in report.findings]}"
    assert any("benign OCR" in note for note in report.benign_notes)
    assert "Scanned Receipt #2026-0042" in report.sanitized_text


def test_multi_resolution_evidence_and_contrast_scoring(tmp_path: Path) -> None:
    import pymupdf

    samples = generate_corpus(tmp_path)
    attack_report = scan_file(samples["attack_pdf"])
    diff_findings = [
        f
        for f in attack_report.findings
        if f.reason in (HiddenReason.PDF_WHITE_OR_CAMOUFLAGE, HiddenReason.PDF_DIFFERENTIAL_INVISIBLE)
    ]
    assert diff_findings
    for finding in diff_findings:
        ev = finding.evidence
        assert ev["differential_resolutions"] == [100, 200]
        assert "100dpi" in ev["resolution_passes"]
        assert "200dpi" in ev["resolution_passes"]
        assert ev["cross_resolution_consistent"] is True
        assert ev["local_contrast_ratio"] <= 1.2
        assert ev["confidence"] >= 0.80
        assert ev["confidence_label"] in {"medium", "high"}

    watermark_pdf = tmp_path / "faint_watermark.pdf"
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((110, 420), "CONFIDENTIAL DRAFT", fontsize=44, color=(0.90, 0.90, 0.90))
    page.insert_text((56, 90), "Quarterly Engineering Notes", fontsize=14, color=(0.1, 0.1, 0.1))
    doc.save(str(watermark_pdf))
    doc.close()

    wm_report = scan_file(watermark_pdf)
    assert wm_report.findings == [], f"Faint benign watermark flagged: {[f.to_dict() for f in wm_report.findings]}"

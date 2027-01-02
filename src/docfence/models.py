"""Core data models for DocFence findings, provenance, and scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from docfence._version import __version__


class Severity(str, Enum):
    """Normalized severity levels ordered from lowest to highest risk."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class HiddenReason(str, Enum):
    """Deterministic structural mechanism that hides text from human readers."""

    PDF_DIFFERENTIAL_INVISIBLE = "pdf_differential_invisible"
    PDF_INVISIBLE_RENDER_MODE = "pdf_invisible_render_mode"
    PDF_TINY_FONT = "pdf_tiny_font"
    PDF_OFF_PAGE = "pdf_off_page"
    PDF_LOW_OPACITY = "pdf_low_opacity"
    PDF_WHITE_OR_CAMOUFLAGE = "pdf_white_or_camouflage"
    PDF_ANNOTATION_OR_METADATA = "pdf_annotation_or_metadata"
    HTML_CSS_HIDDEN = "html_css_hidden"
    HTML_ARIA_OR_ALT_INJECTION = "html_aria_or_alt_injection"
    HTML_COMMENT_PAYLOAD = "html_comment_payload"
    DOCX_VANISH_OR_HIDDEN = "docx_vanish_or_hidden"
    DOCX_TINY_OR_WHITE_FONT = "docx_tiny_or_white_font"
    DOCX_COMMENT_OR_METADATA = "docx_comment_or_metadata"
    XLSX_HIDDEN_SHEET = "xlsx_hidden_sheet"
    XLSX_HIDDEN_ROW_OR_COL = "xlsx_hidden_row_or_col"
    XLSX_TINY_OR_WHITE_FONT = "xlsx_tiny_or_white_font"
    XLSX_COMMENT_OR_METADATA = "xlsx_comment_or_metadata"
    PPTX_SPEAKER_NOTES = "pptx_speaker_notes"
    PPTX_OFF_SLIDE_OR_HIDDEN = "pptx_off_slide_or_hidden"
    PPTX_TINY_OR_WHITE_FONT = "pptx_tiny_or_white_font"
    PPTX_COMMENT_OR_METADATA = "pptx_comment_or_metadata"
    MARKDOWN_HIDDEN_COMMENT = "markdown_hidden_comment"
    MARKDOWN_INVISIBLE_LINK_DEF = "markdown_invisible_link_def"
    MARKUP_HIDDEN_COMMENT = "markup_hidden_comment"
    IMAGE_METADATA_INJECTION = "image_metadata_injection"
    SVG_HIDDEN_TEXT_OR_META = "svg_hidden_text_or_meta"
    EML_HIDDEN_PART_OR_HEADER = "eml_hidden_part_or_header"
    ICS_HIDDEN_PROPERTY = "ics_hidden_property"
    CONFIG_HIDDEN_COMMENT = "config_hidden_comment"
    CSV_HIDDEN_FORMULA = "csv_hidden_formula"
    LATEX_HIDDEN_MACRO = "latex_hidden_macro"
    RTF_HIDDEN_TEXT = "rtf_hidden_text"
    XML_HIDDEN_METADATA = "xml_hidden_metadata"
    IPYNB_HIDDEN_METADATA = "ipynb_hidden_metadata"
    EPUB_HIDDEN_METADATA = "epub_hidden_metadata"
    ODT_HIDDEN_TEXT = "odt_hidden_text"
    UNICODE_VARIATION_CLUSTER = "unicode_variation_cluster"
    UNICODE_BIDI_OVERRIDE = "unicode_bidi_override"
    UNICODE_TAG_SMUGGLING = "unicode_tag_smuggling"
    UNICODE_ZERO_WIDTH_CLUSTER = "unicode_zero_width_cluster"
    UNICODE_HOMOGLYPH_CONFUSABLE = "unicode_homoglyph_confusable"
    OBFUSCATED_DIRECTIVE = "obfuscated_directive"
    ARCHIVE_UNSAFE_ENTRY = "archive_unsafe_entry"
    POLICY_CUSTOM_PATTERN = "policy_custom_pattern"


@dataclass(slots=True)
class BoundingBox:
    """Page-relative coordinates in PDF points (origin top-left)."""

    x0: float
    y0: float
    x1: float
    y1: float

    def to_tuple(self) -> tuple[float, float, float, float]:
        return (self.x0, self.y0, self.x1, self.y1)


@dataclass(slots=True)
class Finding:
    """A single deterministic hidden-content finding with objective evidence."""

    rule_id: str
    reason: HiddenReason
    severity: Severity
    title: str
    excerpt: str
    location: str
    evidence: dict[str, Any] = field(default_factory=dict)
    page: int | None = None  # 1-indexed page number when applicable
    bbox: BoundingBox | None = None
    directive_score: float = 0.0
    directive_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["reason"] = self.reason.value
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class ParsedDocument:
    """Output produced by a format parser before cross-format detectors run."""

    source_path: str
    format_name: str
    raw_text: str
    visible_text: str
    findings: list[Finding] = field(default_factory=list)
    benign_notes: list[str] = field(default_factory=list)
    page_count: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanReport:
    """Complete deterministic scan output including sanitized text and telemetry."""

    source_path: str
    format_name: str
    page_count: int
    findings: list[Finding]
    benign_notes: list[str]
    raw_text_length: int
    sanitized_text: str
    removed_chars: int
    metadata: dict[str, Any] = field(default_factory=dict)
    parser_name: str | None = None
    detector_names: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> dict[str, Any]:
        items = [dict(item) for item in self.metadata.get("skipped_items", [])]
        encrypted_entries = self.metadata.get("skipped_encrypted_entries", [])
        items.extend({"reason": "encrypted_entry", "target": name} for name in encrypted_entries)
        if self.metadata.get("parse_error"):
            state = "parse_error"
            items.append({"reason": "parse_error", "target": self.source_path})
        elif self.metadata.get("skipped"):
            state = "not_scanned"
            items.append({
                "reason": "size_limit" if self.format_name == "ipynb" else "skipped",
                "target": self.source_path,
            })
        elif self.metadata.get("encrypted") and not encrypted_entries:
            state = "not_scanned"
            items.append({"reason": "encrypted", "target": self.source_path})
        elif encrypted_entries and not self.metadata.get("scanned_files"):
            state = "not_scanned"
        else:
            state = "partial" if items else "scanned"
        return {"state": state, "skipped_items": items}

    @property
    def provenance(self) -> dict[str, Any]:
        return {
            "tool_version": __version__,
            "parser": self.parser_name or self.format_name,
            "detectors": list(self.detector_names),
        }

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def exceeds(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "format_name": self.format_name,
            "page_count": self.page_count,
            "max_severity": self.max_severity.value,
            "finding_count": len(self.findings),
            "raw_text_length": self.raw_text_length,
            "sanitized_text_length": len(self.sanitized_text),
            "removed_chars": self.removed_chars,
            "benign_notes": self.benign_notes,
            "metadata": self.metadata,
            "coverage": self.coverage,
            "provenance": self.provenance,
            "findings": [f.to_dict() for f in self.findings],
        }

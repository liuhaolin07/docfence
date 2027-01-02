"""EPUB (.epub) parser for hidden XHTML and OPF metadata."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path, PurePosixPath

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

MAX_MEMBER_BYTES = 2_000_000
MAX_TOTAL_BYTES = 20_000_000
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_META_RE = re.compile(r"<(?:dc:description|meta)\b[^>]*>(.*?)</(?:dc:description|meta)>", re.S | re.I)
_TAG_RE = re.compile(r"<[^>]+>")


def _safe_name(name: str) -> bool:
    parts = PurePosixPath(name).parts
    return bool(parts) and not name.startswith("/") and ".." not in parts


class EpubParser(DocumentParser):
    """Deterministic EPUB stealth prompt-injection parser."""

    name = "epub"
    extensions = (".epub",)

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        visible: list[str] = []
        raw_parts: list[str] = []
        total = 0
        html = HtmlParser()
        try:
            archive = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile):
            msg = "Unreadable or invalid EPUB archive."
            return ParsedDocument(
                source_path=str(path),
                format_name="epub",
                raw_text="",
                visible_text="",
                findings=findings,
                benign_notes=[msg],
                page_count=1,
                metadata={"parse_error": msg},
            )
        with archive:
            for info in archive.infolist():
                name = info.filename
                if info.is_dir():
                    continue
                if not _safe_name(name):
                    findings.append(self._finding("Unsafe EPUB archive member rejected", name, "zip-slip"))
                    continue
                lower = name.lower()
                if not lower.endswith((".xhtml", ".html", ".htm", ".opf")):
                    continue
                if info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                    continue
                total += info.file_size
                text = archive.read(info).decode("utf-8", errors="replace")
                raw_parts.append(text)
                if lower.endswith(".opf"):
                    for match in _COMMENT_RE.finditer(text):
                        self._score(findings, match.group(1).strip(), "opf-comment")
                    for match in _META_RE.finditer(text):
                        self._score(findings, _TAG_RE.sub(" ", match.group(1)).strip(), "opf-metadata")
                else:
                    parsed = html.parse_html_string(text, source_path=f"{path}!{name}")
                    findings.extend(parsed.findings)
                    if parsed.visible_text:
                        visible.append(parsed.visible_text)
        return ParsedDocument(
            source_path=str(path),
            format_name="epub",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _finding(title: str, excerpt: str, kind: str) -> Finding:
        return Finding(
            rule_id="DF-EPUB-001",
            reason=HiddenReason.EPUB_HIDDEN_METADATA,
            severity=Severity.HIGH,
            title=title,
            excerpt=excerpt[:300],
            location=f"epub:{kind}",
            evidence={"kind": kind},
        )

    def _score(self, findings: list[Finding], text: str, kind: str) -> None:
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        finding = self._finding(f"Adversarial directive hidden in EPUB {kind}", text, kind)
        finding.severity = Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH
        finding.directive_score = assess.score
        finding.directive_signals = assess.signals
        findings.append(finding)

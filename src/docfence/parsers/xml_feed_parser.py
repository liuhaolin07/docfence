"""XML / RSS / Atom parser catching directives in comments and hidden HTML."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_VISIBLE_TAGS = {"title", "link", "description", "summary", "content", "name", "published", "updated", "pubdate"}
_HTML_TAGS = {"description", "summary", "content"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


class XmlFeedParser(DocumentParser):
    """Deterministic XML / RSS / Atom stealth prompt-injection parser."""

    name = "xml-feed"
    extensions = (".xml", ".rss", ".atom")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        if _UNSAFE_RE.search(raw):
            findings.append(
                Finding(
                    rule_id="DF-XML-001",
                    reason=HiddenReason.XML_HIDDEN_METADATA,
                    severity=Severity.HIGH,
                    title="Unsafe XML DTD/entity declaration rejected",
                    excerpt="DOCTYPE/ENTITY declaration was not expanded",
                    location="xml:dtd",
                    evidence={"kind": "dtd"},
                )
            )
            return ParsedDocument(source_path=str(path), format_name="xml-feed", raw_text=raw, visible_text="", findings=findings, page_count=1)
        for match in _COMMENT_RE.finditer(raw):
            self._score(findings, match.group(1).strip(), "comment")
        visible: list[str] = []
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            root = None
        if root is not None:
            html = HtmlParser()
            for element in root.iter():
                tag = _local(element.tag)
                for attr_name, attr_val in element.attrib.items():
                    attr_local = _local(attr_name)
                    if attr_local in {"href", "src", "url", "id", "version", "type", "rel"}:
                        continue
                    val = (attr_val or "").strip()
                    if val:
                        self._score(findings, val, f"attr:{tag}@{attr_local}")
                text = (element.text or "").strip()
                if not text:
                    continue
                if tag in _HTML_TAGS and "<" in text:
                    parsed = html.parse_html_string(text, source_path=f"{path}#{tag}")
                    findings.extend(parsed.findings)
                    if parsed.visible_text:
                        visible.append(parsed.visible_text)
                elif tag in _VISIBLE_TAGS:
                    visible.append(text)
                else:
                    self._score(findings, text, f"element:{tag}")
        return ParsedDocument(
            source_path=str(path),
            format_name="xml-feed",
            raw_text=raw,
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _score(findings: list[Finding], text: str, kind: str) -> None:
        if not text:
            return
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-XML-001",
                reason=HiddenReason.XML_HIDDEN_METADATA,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in XML {kind}",
                excerpt=text[:300],
                location=f"xml:{kind}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )

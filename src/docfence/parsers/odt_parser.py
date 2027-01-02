"""OpenDocument (.odt / .ods) parser for hidden styles and metadata."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

MAX_MEMBER_BYTES = 2_000_000
_MEMBERS = {"content.xml", "styles.xml", "meta.xml"}
_FONT_SIZE_RE = re.compile(r"([0-9]*\.?[0-9]+)pt")
_HEX_COLOR_RE = re.compile(r"color=#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")


def _has_near_white_color(props: str) -> bool:
    for match in _HEX_COLOR_RE.finditer(props):
        hx = match.group(1)
        if len(hx) == 3:
            hx = "".join(c * 2 for c in hx)
        r, g, b = int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
        if r >= 242 and g >= 242 and b >= 242:
            return True
    return False


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _attr(element: ET.Element, name: str) -> str:
    for key, value in element.attrib.items():
        if _local(key) == name:
            return value
    return ""


def _text(element: ET.Element) -> str:
    return " ".join("".join(element.itertext()).split())


class OdtParser(DocumentParser):
    """Deterministic OpenDocument stealth prompt-injection parser."""

    name = "odt"
    extensions = (".odt", ".ods")

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        visible: list[str] = []
        raw_parts: list[str] = []
        texts: dict[str, str] = {}
        try:
            archive = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile):
            msg = "Unreadable or invalid OpenDocument archive."
            return ParsedDocument(
                source_path=str(path),
                format_name="odt",
                raw_text="",
                visible_text="",
                findings=findings,
                benign_notes=[msg],
                page_count=1,
                metadata={"parse_error": msg},
            )
        with archive:
            for info in archive.infolist():
                name = PurePosixPath(info.filename).name
                if name not in _MEMBERS or info.file_size > MAX_MEMBER_BYTES:
                    continue
                if ".." in PurePosixPath(info.filename).parts:
                    continue
                texts[name] = archive.read(info).decode("utf-8", errors="replace")
                raw_parts.append(texts[name])
        hidden_styles: set[str] = set()
        roots: dict[str, ET.Element] = {}
        for name, text in texts.items():
            if re.search(r"<!(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
                continue
            try:
                roots[name] = ET.fromstring(text)
            except ET.ParseError:
                continue
        for root in roots.values():
            for element in root.iter():
                if _local(element.tag) != "style":
                    continue
                style_name = _attr(element, "name")
                props = " ".join(f"{_local(k)}={v}" for k, v in element.attrib.items())
                for child in element.iter():
                    props += " " + " ".join(f"{_local(k)}={v}" for k, v in child.attrib.items())
                size = _FONT_SIZE_RE.search(props)
                if (
                    "display=none" in props
                    or _has_near_white_color(props)
                    or "transparency=100%" in props
                    or (size and float(size.group(1)) < 2)
                ):
                    hidden_styles.add(style_name)
        meta = roots.get("meta.xml")
        if meta is not None:
            for element in meta.iter():
                if element.text and element.text.strip():
                    self._score(findings, element.text.strip(), "meta")
        content = roots.get("content.xml")
        if content is not None:
            for element in content.iter():
                tag = _local(element.tag)
                if tag == "annotation":
                    self._score(findings, _text(element), "annotation")
                if tag in {"p", "h"}:
                    hidden_texts = []
                    for child in element.iter():
                        if _attr(child, "style-name") in hidden_styles or _attr(child, "visibility") in {"collapse", "filter"}:
                            hidden_texts.append(_text(child))
                    for hidden in hidden_texts:
                        self._score(findings, hidden, "hidden-style")
                    text = _text(element)
                    for hidden in hidden_texts:
                        text = text.replace(hidden, " ")
                    text = " ".join(text.split())
                    if text:
                        visible.append(text)
        return ParsedDocument(
            source_path=str(path),
            format_name="odt",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _score(findings: list[Finding], text: str, kind: str) -> None:
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-ODT-001",
                reason=HiddenReason.ODT_HIDDEN_TEXT,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in OpenDocument {kind}",
                excerpt=text[:300],
                location=f"odt:{kind}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )

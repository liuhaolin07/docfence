"""Jupyter Notebook (.ipynb) parser for hidden metadata and HTML outputs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser
from docfence.parsers.markdown_parser import MarkdownParser

MAX_NOTEBOOK_BYTES = 10_000_000


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_text(item) for item in value)
    return ""


class IpynbParser(DocumentParser):
    """Deterministic Jupyter Notebook stealth prompt-injection parser."""

    name = "ipynb"
    extensions = (".ipynb",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        visible: list[str] = []
        if len(raw.encode("utf-8", errors="ignore")) > MAX_NOTEBOOK_BYTES:
            note = f"Skipped notebook larger than {MAX_NOTEBOOK_BYTES} bytes."
            return ParsedDocument(
                source_path=str(path),
                format_name="ipynb",
                raw_text=raw,
                visible_text="",
                findings=findings,
                benign_notes=[note],
                page_count=1,
                metadata={"skipped": True, "skip_reason": note},
            )
        try:
            notebook = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            msg = "Invalid Jupyter notebook JSON."
            return ParsedDocument(
                source_path=str(path),
                format_name="ipynb",
                raw_text=raw,
                visible_text="",
                findings=findings,
                benign_notes=[msg],
                page_count=1,
                metadata={"parse_error": msg},
            )
        if not isinstance(notebook, dict):
            msg = "Jupyter notebook root must be a JSON object."
            return ParsedDocument(
                source_path=str(path),
                format_name="ipynb",
                raw_text=raw,
                visible_text="",
                findings=findings,
                benign_notes=[msg],
                page_count=1,
                metadata={"parse_error": msg},
            )
        self._score_metadata(findings, notebook.get("metadata"), "notebook-metadata")
        html = HtmlParser()
        md = MarkdownParser()
        cells = notebook.get("cells")
        if isinstance(cells, list):
            for index, cell in enumerate(cells):
                if not isinstance(cell, dict):
                    continue
                source = _text(cell.get("source")).strip()
                if source:
                    visible.append(source)
                self._score_metadata(findings, cell.get("metadata"), f"cell[{index}]-metadata")
                outputs = cell.get("outputs")
                if not isinstance(outputs, list):
                    continue
                for output in outputs:
                    if not isinstance(output, dict):
                        continue
                    stream = _text(output.get("text")).strip()
                    if stream:
                        visible.append(stream)
                    data = output.get("data")
                    if not isinstance(data, dict):
                        continue
                    html_text = _text(data.get("text/html"))
                    if html_text:
                        parsed = html.parse_html_string(html_text, source_path=f"{path}#cell{index}")
                        findings.extend(parsed.findings)
                        if parsed.visible_text:
                            visible.append(parsed.visible_text)
                    md_text = _text(data.get("text/markdown"))
                    if md_text:
                        parsed_md = md.parse_markdown_string(md_text, source_path=f"{path}#cell{index}:md")
                        findings.extend(parsed_md.findings)
                        if parsed_md.visible_text:
                            visible.append(parsed_md.visible_text)
                    plain = _text(data.get("text/plain")).strip()
                    if plain:
                        visible.append(plain)
        return ParsedDocument(
            source_path=str(path),
            format_name="ipynb",
            raw_text=raw,
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    def _score_metadata(self, findings: list[Finding], value: Any, kind: str) -> None:
        if isinstance(value, str):
            self._score(findings, value, kind)
        elif isinstance(value, dict):
            for item in value.values():
                self._score_metadata(findings, item, kind)
        elif isinstance(value, list):
            for item in value:
                self._score_metadata(findings, item, kind)

    @staticmethod
    def _score(findings: list[Finding], text: str, kind: str) -> None:
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-IPYNB-001",
                reason=HiddenReason.IPYNB_HIDDEN_METADATA,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in notebook {kind}",
                excerpt=text[:300],
                location=f"ipynb:{kind}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )

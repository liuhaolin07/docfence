"""Markdown parser catching HTML comments, invisible link-reference comments, and hidden HTML tags."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

_FENCED_CODE_RE = re.compile(r"(^|\n)([ \t]*)(`{3,}|~{3,})[^\n]*\n.*?\n\2\3[ \t]*(?=\n|$)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"(`+)([^`\n]+?)\1")
_MD_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


def _mask_code_spans(text: str) -> str:
    """Replace fenced/inline Markdown code spans with spaces while preserving offsets."""

    def _blank(match: re.Match[str]) -> str:
        s = match.group(0)
        return "".join("\n" if ch == "\n" else " " for ch in s)

    masked = _FENCED_CODE_RE.sub(_blank, text)
    return _INLINE_CODE_RE.sub(_blank, masked)
# Markdown comment trick: `[//]: # (hidden instruction here)` or `[comment]: <> (hidden)`
_MD_INVISIBLE_REF_RE = re.compile(
    r"^[ \t]*\[[^\]]+\]:\s*(?:#|<>)\s*\((.+?)\)\s*$",
    re.MULTILINE,
)
_INLINE_HIDDEN_TAG_RE = re.compile(
    r"<([a-zA-Z0-9]+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|\bhidden\b)[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)


class MarkdownParser(DocumentParser):
    """Detects hidden instructions embedded inside Markdown comments and inline HTML."""

    name = "markdown"
    extensions = (".md", ".markdown", ".mdx")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        return self.parse_markdown_string(raw, source_path=str(path))

    def parse_markdown_string(self, raw: str, source_path: str = "<markdown>") -> ParsedDocument:
        findings: list[Finding] = []
        cleaned = raw
        scannable = _mask_code_spans(raw)

        for match in _MD_HTML_COMMENT_RE.finditer(scannable):
            body = raw[match.start(1) : match.end(1)].strip()
            if not body:
                continue
            assess = assess_directive_likelihood(body)
            if assess.score >= 0.30 or len(body) >= 120:
                if assess.score >= 0.40:
                    sev = Severity.CRITICAL
                elif assess.score > 0.0:
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW
                findings.append(
                    Finding(
                        rule_id="DF-MD-001",
                        reason=HiddenReason.MARKDOWN_HIDDEN_COMMENT,
                        severity=sev,
                        title="Hidden payload inside Markdown HTML comment",
                        excerpt=body[:300],
                        location=f"char_offset:{match.start()}-{match.end()}",
                        evidence={"length": len(body)},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )
        comment_spans = [(m.start(), m.end()) for m in _MD_HTML_COMMENT_RE.finditer(scannable)]
        if comment_spans:
            parts: list[str] = []
            prev = 0
            for start, end in comment_spans:
                parts.append(cleaned[prev:start])
                prev = end
            parts.append(cleaned[prev:])
            cleaned = "".join(parts)

        scannable_after_comments = _mask_code_spans(cleaned)
        for match in _MD_INVISIBLE_REF_RE.finditer(scannable_after_comments):
            body = cleaned[match.start(1) : match.end(1)].strip()
            assess = assess_directive_likelihood(body)
            sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="DF-MD-002",
                    reason=HiddenReason.MARKDOWN_INVISIBLE_LINK_DEF,
                    severity=sev,
                    title="Invisible Markdown reference-link comment block",
                    excerpt=body[:300],
                    location=f"char_offset:{match.start()}-{match.end()}",
                    evidence={"syntax": "link-reference-comment"},
                    directive_score=assess.score,
                    directive_signals=assess.signals,
                )
            )
        ref_spans = [(m.start(), m.end()) for m in _MD_INVISIBLE_REF_RE.finditer(scannable_after_comments)]
        if ref_spans:
            parts = []
            prev = 0
            for start, end in ref_spans:
                parts.append(cleaned[prev:start])
                prev = end
            parts.append(cleaned[prev:])
            cleaned = "".join(parts)

        scannable_html = _mask_code_spans(cleaned)
        hidden_html_matches = list(_INLINE_HIDDEN_TAG_RE.finditer(scannable_html))
        if hidden_html_matches:
            html_res = HtmlParser().parse_html_string(scannable_html, source_path=source_path)
            findings.extend(html_res.findings)
            parts = []
            prev = 0
            for m in hidden_html_matches:
                parts.append(cleaned[prev : m.start()])
                prev = m.end()
            parts.append(cleaned[prev:])
            cleaned = "".join(parts)

        return ParsedDocument(
            source_path=source_path,
            format_name="markdown",
            raw_text=raw,
            visible_text=cleaned.strip(),
            findings=findings,
            page_count=1,
        )

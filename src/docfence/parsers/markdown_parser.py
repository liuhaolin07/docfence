"""Markdown parser catching HTML comments, invisible link-reference comments, and hidden HTML tags."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from pathlib import Path

from bs4 import BeautifulSoup, Tag

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.detectors.unicode_confusables import mixed_script_hostname
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser, _hidden_css_reasons

_FENCED_CODE_RE = re.compile(r"(^|\n)([ \t]*)(`{3,}|~{3,})[^\n]*\n.*?\n\2\3[ \t]*(?=\r?\n|$)", re.DOTALL)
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
    r"^[ \t]*(?P<label>\[[^\]]+\]):\s*(?:#|<>)\s*\((?P<body>.+?)\)[ \t]*(?=\r?$)",
    re.MULTILINE,
)
_INLINE_HIDDEN_TAG_RE = re.compile(
    r"<([a-zA-Z0-9]+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|\bhidden\b)[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)


def _is_hidden_inline_html(fragment: str) -> bool:
    """Confirm a candidate inline HTML fragment actually carries a hidden attr or CSS rule."""
    soup = BeautifulSoup(fragment, "html.parser")
    return any(isinstance(el, Tag) and _hidden_css_reasons(el) for el in soup.find_all(True))


class MarkdownParser(DocumentParser):
    """Detects hidden instructions embedded inside Markdown comments and inline HTML."""

    name = "markdown"
    extensions = (".md", ".markdown", ".mdx")

    def parse(self, path: Path) -> ParsedDocument:
        with path.open(encoding="utf-8", errors="replace", newline="") as stream:
            source = stream.read()
        # Keep the file parser's existing universal-newline behavior for scanning
        # and sanitization, but remember where normalization removed carriage returns.
        crlf_offsets = tuple(
            match.start() - i for i, match in enumerate(re.finditer(r"\r\n", source))
        )
        raw = source.replace("\r\n", "\n").replace("\r", "\n")
        return self._parse_markdown_string(raw, str(path), crlf_offsets)

    def parse_markdown_string(self, raw: str, source_path: str = "<markdown>") -> ParsedDocument:
        return self._parse_markdown_string(raw, source_path)

    def _parse_markdown_string(
        self, raw: str, source_path: str, crlf_offsets: tuple[int, ...] = ()
    ) -> ParsedDocument:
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
        comment_offsets: list[int] = []
        removed_lengths = [0]
        if comment_spans:
            parts: list[str] = []
            prev = 0
            for start, end in comment_spans:
                comment_offsets.append(start - removed_lengths[-1])
                removed_lengths.append(removed_lengths[-1] + end - start)
                parts.append(cleaned[prev:start])
                prev = end
            parts.append(cleaned[prev:])
            cleaned = "".join(parts)

        scannable_after_comments = _mask_code_spans(cleaned)
        source_line, previous_start = 1, 0
        for match in _MD_INVISIBLE_REF_RE.finditer(scannable_after_comments):
            body = cleaned[match.start("body") : match.end("body")].strip()
            assess = assess_directive_likelihood(body)
            sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.MEDIUM
            # Anchor at the bracket, not indentation or whitespace left by masking.
            # Translate the half-open span out of the comment-stripped view. A deletion
            # at the start precedes the reference; one at the end follows it.
            label_start = match.start("label")
            start = label_start + removed_lengths[bisect_right(comment_offsets, label_start)]
            end = match.end() + removed_lengths[bisect_left(comment_offsets, match.end())]
            source_line += raw.count("\n", previous_start, start)
            previous_start = start
            source_start = start + bisect_left(crlf_offsets, start)
            source_end = end + bisect_left(crlf_offsets, end)
            findings.append(
                Finding(
                    rule_id="DF-MD-002",
                    reason=HiddenReason.MARKDOWN_INVISIBLE_LINK_DEF,
                    severity=sev,
                    title="Invisible Markdown reference-link comment block",
                    excerpt=body[:300],
                    location=f"char_offset:{source_start}-{source_end}",
                    evidence={"syntax": "link-reference-comment", "source_line": source_line},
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
        hidden_html_matches = [
            m
            for m in _INLINE_HIDDEN_TAG_RE.finditer(scannable_html)
            if _is_hidden_inline_html(m.group(0))
        ]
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

        for link in re.finditer(r'\[([^\]]*)\]\(([^)\s]+)(?:\s+"([^"]*)")?\)', _mask_code_spans(cleaned)):
            url, title = link.group(2), link.group(3) or ""
            host = mixed_script_hostname(url)
            if host:
                findings.append(Finding(rule_id="DF-MD-003", reason=HiddenReason.UNICODE_HOMOGLYPH_CONFUSABLE, severity=Severity.HIGH, title="Mixed-script homoglyph hostname in Markdown link", excerpt=url[:300], location="markdown:link", evidence={"hostname": host}, directive_score=0.0, directive_signals=["homoglyph_url"]))
            if title:
                assess = assess_directive_likelihood(title)
                if assess.score >= 0.35:
                    findings.append(Finding(rule_id="DF-MD-004", reason=HiddenReason.MARKDOWN_INVISIBLE_LINK_DEF, severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH, title="Directive hidden in Markdown link title", excerpt=title[:300], location="markdown:link-title", evidence={"url": url[:200]}, directive_score=assess.score, directive_signals=assess.signals))
            if url.lower().startswith(("javascript:", "data:")):
                assess = assess_directive_likelihood(url.replace("%20", " "))
                if assess.score >= 0.35:
                    findings.append(Finding(rule_id="DF-MD-005", reason=HiddenReason.MARKDOWN_INVISIBLE_LINK_DEF, severity=Severity.HIGH, title="Directive payload in javascript:/data: link URI", excerpt=url[:300], location="markdown:link-uri", evidence={}, directive_score=assess.score, directive_signals=assess.signals))
        return ParsedDocument(
            source_path=source_path,
            format_name="markdown",
            raw_text=raw,
            visible_text=cleaned.strip(),
            findings=findings,
            page_count=1,
        )

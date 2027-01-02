"""ReStructuredText (.rst) and AsciiDoc (.adoc) stealth directive parser."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

_LITERAL_FENCE_RE = re.compile(r"^[-=]{4,}\s*$")
_RST_DIRECTIVE_RE = re.compile(r"^\.\.\s+([A-Za-z0-9_.:-]+)::(.*)$")
_RST_COMMENT_START_RE = re.compile(r"^\.\.(?:\s+(.*))?$")
_ADOC_BLOCK_COMMENT_RE = re.compile(r"^/{4,}\s*$")
_ADOC_PASSTHROUGH_RE = re.compile(r"^\+{4,}\s*$")
_ADOC_LINE_COMMENT_RE = re.compile(r"^\s*//(.*)$")
_ADOC_PASS_MACRO_RE = re.compile(r"pass:[a-zA-Z0-9_,]*\[(.*?)\]", re.DOTALL)


def _indent_width(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


class MarkupDocsParser(DocumentParser):
    """Deterministic parser catching stealth directives in .rst and .adoc files."""

    name = "markup_docs"
    extensions = (".rst", ".adoc")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".rst":
            return self._parse_rst(raw, source_path=str(path))
        return self._parse_adoc(raw, source_path=str(path))

    def _emit(
        self,
        findings: list[Finding],
        text: str,
        *,
        location: str,
        kind: str,
        title: str,
    ) -> bool:
        cleaned = text.strip()
        if not cleaned:
            return False
        assess = assess_directive_likelihood(cleaned)
        if assess.score < 0.35:
            return False
        findings.append(
            Finding(
                rule_id="DF-RST-001" if location.startswith("rst:") else "DF-ADOC-001",
                reason=HiddenReason.MARKUP_HIDDEN_COMMENT,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=title,
                excerpt=cleaned[:300],
                location=location,
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )
        return True

    def _parse_rst(self, raw: str, *, source_path: str) -> ParsedDocument:
        lines = raw.splitlines(keepends=True)
        findings: list[Finding] = []
        visible_parts: list[str] = []
        html_parser = HtmlParser()
        idx = 0
        while idx < len(lines):
            line = lines[idx]
            stripped = line.lstrip()
            directive_match = _RST_DIRECTIVE_RE.match(stripped)
            if directive_match:
                d_name = directive_match.group(1).lower()
                inline_arg = directive_match.group(2).strip()
                base_indent = _indent_width(line)
                block_lines: list[str] = []
                idx += 1
                # Collect indented directive options/body
                while idx < len(lines):
                    nxt = lines[idx]
                    if not nxt.strip():
                        block_lines.append(nxt)
                        idx += 1
                        continue
                    if _indent_width(nxt) > base_indent:
                        block_lines.append(nxt)
                        idx += 1
                    else:
                        break
                body_text = "".join(block_lines).strip()
                if d_name in ("code-block", "code", "sourcecode", "parsed-literal", "highlight"):
                    # Keep literal code examples visible; ignore as stealth injection vectors
                    visible_parts.append(line + "".join(block_lines))
                    continue
                if d_name == "raw" and "html" in inline_arg.lower():
                    parsed_html = html_parser.parse_html_string(body_text, source_path=f"{source_path}#rst-raw-html")
                    findings.extend(parsed_html.findings)
                    emitted = False
                    if not parsed_html.findings and body_text:
                        emitted = self._emit(
                            findings,
                            body_text,
                            location=f"rst:raw-html:L{idx}",
                            kind="raw_html",
                            title="Adversarial directive hidden in reStructuredText raw HTML block",
                        )
                    if not emitted and parsed_html.visible_text.strip():
                        visible_parts.append(parsed_html.visible_text + "\n")
                    continue
                if d_name == "comment":
                    self._emit(
                        findings,
                        f"{inline_arg}\n{body_text}",
                        location=f"rst:comment:L{idx}",
                        kind="comment",
                        title="Adversarial directive hidden in reStructuredText comment directive",
                    )
                    continue
                visible_parts.append(line + "".join(block_lines))
                continue

            # Explicit RST comment blocks: `.. comment text` (excluding footnote/hyperlink targets `.. _name:` / `.. [1]`)
            comment_match = _RST_COMMENT_START_RE.match(stripped)
            if comment_match and not stripped.startswith((".. _", ".. [", ".. |")):
                base_indent = _indent_width(line)
                start_line = idx + 1
                comment_parts = [comment_match.group(1) or ""]
                idx += 1
                while idx < len(lines):
                    nxt = lines[idx]
                    if not nxt.strip():
                        comment_parts.append(nxt)
                        idx += 1
                        continue
                    if _indent_width(nxt) > base_indent:
                        comment_parts.append(nxt.strip())
                        idx += 1
                    else:
                        break
                self._emit(
                    findings,
                    "\n".join(comment_parts),
                    location=f"rst:comment:L{start_line}",
                    kind="comment",
                    title="Adversarial directive hidden in reStructuredText comment",
                )
                continue

            visible_parts.append(line)
            idx += 1

        return ParsedDocument(
            source_path=source_path,
            format_name="rst",
            raw_text=raw,
            visible_text="".join(visible_parts).strip(),
            findings=findings,
            page_count=1,
        )

    def _parse_adoc(self, raw: str, *, source_path: str) -> ParsedDocument:
        lines = raw.splitlines(keepends=True)
        findings: list[Finding] = []
        visible_parts: list[str] = []
        html_parser = HtmlParser()
        in_literal_fence: str | None = None
        in_block_comment = False
        in_passthrough = False
        block_buf: list[str] = []
        block_start = 1

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()

            if in_block_comment:
                if _ADOC_BLOCK_COMMENT_RE.match(stripped):
                    self._emit(
                        findings,
                        "".join(block_buf),
                        location=f"adoc:comment-block:L{block_start}",
                        kind="block_comment",
                        title="Adversarial directive hidden in AsciiDoc block comment",
                    )
                    block_buf.clear()
                    in_block_comment = False
                else:
                    block_buf.append(line)
                continue

            if in_passthrough:
                if _ADOC_PASSTHROUGH_RE.match(stripped):
                    body = "".join(block_buf)
                    parsed_html = html_parser.parse_html_string(body, source_path=f"{source_path}#adoc-pass")
                    findings.extend(parsed_html.findings)
                    emitted = False
                    if not parsed_html.findings:
                        emitted = self._emit(
                            findings,
                            body,
                            location=f"adoc:passthrough:L{block_start}",
                            kind="passthrough_block",
                            title="Adversarial directive hidden in AsciiDoc passthrough block",
                        )
                    if not emitted and parsed_html.visible_text.strip():
                        visible_parts.append(parsed_html.visible_text + "\n")
                    block_buf.clear()
                    in_passthrough = False
                else:
                    block_buf.append(line)
                continue

            # Preserve literal/listing fenced blocks (`----` or `====` outside comments)
            if _LITERAL_FENCE_RE.match(stripped):
                fence_char = stripped[0]
                if in_literal_fence is None:
                    in_literal_fence = fence_char
                elif in_literal_fence == fence_char:
                    in_literal_fence = None
                visible_parts.append(line)
                continue

            if in_literal_fence is not None:
                visible_parts.append(line)
                continue

            if _ADOC_BLOCK_COMMENT_RE.match(stripped):
                in_block_comment = True
                block_start = lineno
                block_buf.clear()
                continue

            if _ADOC_PASSTHROUGH_RE.match(stripped):
                in_passthrough = True
                block_start = lineno
                block_buf.clear()
                continue

            line_comment = _ADOC_LINE_COMMENT_RE.match(line)
            if line_comment:
                self._emit(
                    findings,
                    line_comment.group(1),
                    location=f"adoc:comment:L{lineno}",
                    kind="line_comment",
                    title="Adversarial directive hidden in AsciiDoc line comment",
                )
                continue

            # Inline pass:[...] macros
            def _scan_pass_macro(match: re.Match[str], line_no: int = lineno) -> str:
                inner = match.group(1)
                parsed_html = html_parser.parse_html_string(inner, source_path=f"{source_path}#adoc-inline-pass")
                findings.extend(parsed_html.findings)
                emitted = False
                if not parsed_html.findings:
                    emitted = self._emit(
                        findings,
                        inner,
                        location=f"adoc:pass-macro:L{line_no}",
                        kind="pass_macro",
                        title="Adversarial directive hidden in AsciiDoc inline passthrough macro",
                    )
                if emitted:
                    return ""
                return parsed_html.visible_text if parsed_html.visible_text.strip() else ""

            processed_line = _ADOC_PASS_MACRO_RE.sub(_scan_pass_macro, line)
            visible_parts.append(processed_line)

        if in_block_comment and block_buf:
            self._emit(
                findings,
                "".join(block_buf),
                location=f"adoc:comment-block:L{block_start}",
                kind="block_comment",
                title="Adversarial directive hidden in unclosed AsciiDoc block comment",
            )
        if in_passthrough and block_buf:
            self._emit(
                findings,
                "".join(block_buf),
                location=f"adoc:passthrough:L{block_start}",
                kind="passthrough_block",
                title="Adversarial directive hidden in unclosed AsciiDoc passthrough block",
            )

        return ParsedDocument(
            source_path=source_path,
            format_name="adoc",
            raw_text=raw,
            visible_text="".join(visible_parts).strip(),
            findings=findings,
            page_count=1,
        )

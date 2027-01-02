"""LaTeX (.tex) parser catching directives hidden in comments and invisible macros."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

# Macros whose argument never reaches the rendered page.
_HIDDEN_MACROS = ("phantom", "hphantom", "vphantom", "pdfcomment")
_MACRO_HEAD_RE = re.compile(r"\\(phantom|hphantom|vphantom|pdfcomment)\s*\{")
_TEXTCOLOR_HEAD_RE = re.compile(
    r"\\textcolor\s*(?:\{\s*white\s*\}|\[\s*gray\s*\]\s*\{\s*1(?:\.0+)?\s*\}|\[\s*rgb\s*\]\s*\{\s*1(?:\.0+)?\s*,\s*1(?:\.0+)?\s*,\s*1(?:\.0+)?\s*\}|\[\s*RGB\s*\]\s*\{\s*255\s*,\s*255\s*,\s*255\s*\})\s*\{",
    re.I,
)
# Declarations that hide the text that follows them on the line.
_DECLARATION_RE = re.compile(
    r"\\(?:color\s*(?:\{\s*white\s*\}|\[\s*gray\s*\]\s*\{\s*1(?:\.0+)?\s*\}|\[\s*rgb\s*\]\s*\{\s*1(?:\.0+)?\s*,\s*1(?:\.0+)?\s*,\s*1(?:\.0+)?\s*\})|fontsize\s*\{0[^}]*\}\s*\{[^}]*\}|tiny\b)",
    re.I,
)
_IFFALSE_RE = re.compile(r"\\iffalse\b(.*?)\\fi\b", re.I | re.S)
_COMMENT_RE = re.compile(r"(?<!\\)%(?!%)(.*)$")


def _extract_balanced_spans(line: str, head_re: re.Pattern[str]) -> tuple[list[tuple[str, str]], str]:
    """Extract balanced `{...}` arguments after each header match and strip them from `line`."""
    extracted: list[tuple[str, str]] = []
    out_parts: list[str] = []
    pos = 0
    while True:
        match = head_re.search(line, pos)
        if not match:
            out_parts.append(line[pos:])
            break
        out_parts.append(line[pos : match.start()])
        depth = 1
        i = match.end()
        while i < len(line) and depth > 0:
            ch = line[i]
            if ch == "\\" and i + 1 < len(line):
                i += 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        arg = line[match.end() : i - 1] if depth == 0 else line[match.end() :]
        label = match.group(1) if match.lastindex else "textcolor"
        extracted.append((label, arg))
        pos = i
    return extracted, "".join(out_parts)


class LatexParser(DocumentParser):
    """Deterministic LaTeX (.tex) stealth prompt-injection parser."""

    name = "latex"
    extensions = (".tex",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        visible: list[str] = []
        for number, line in enumerate(raw.splitlines(), start=1):
            comment = _COMMENT_RE.search(line)
            if comment:
                self._score(findings, comment.group(1), number, "comment")
                line = line[: comment.start()]
            tc_spans, line = _extract_balanced_spans(line, _TEXTCOLOR_HEAD_RE)
            for _label, arg in tc_spans:
                self._score(findings, arg, number, "textcolor")
            macro_spans, line = _extract_balanced_spans(line, _MACRO_HEAD_RE)
            for label, arg in macro_spans:
                self._score(findings, arg, number, label)
            declaration = _DECLARATION_RE.search(line)
            if declaration:
                self._score(findings, line[declaration.end() :], number, "declaration")
                line = line[: declaration.start()]
            if line.strip():
                visible.append(line.strip())
        for match in _IFFALSE_RE.finditer(raw):
            number = raw.count("\n", 0, match.start()) + 1
            self._score(findings, match.group(1), number, "iffalse")
        return ParsedDocument(
            source_path=str(path),
            format_name="latex",
            raw_text=raw,
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _score(findings: list[Finding], text: str, line: int, macro: str) -> None:
        text = text.strip()
        if not text:
            return
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-TEX-001",
                reason=HiddenReason.LATEX_HIDDEN_MACRO,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in LaTeX {macro}",
                excerpt=text[:300],
                location=f"latex:line:{line}",
                evidence={"macro": macro},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )

"""RTF (.rtf) parser catching directives in hidden, tiny, white, or metadata text."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

_CONTROL_RE = re.compile(r"\\[a-zA-Z]+-?\d* ?|\\[^a-zA-Z]")
_COLORTBL_RE = re.compile(r"\\colortbl\s*;?([^}]*)")
_RGB_RE = re.compile(r"\\red(\d+)\\green(\d+)\\blue(\d+)")
_INFO_RE = re.compile(r"\\info\b(.*?)(?=\n?\\par|\}\s*\}|$)", re.S)


def _plain(segment: str) -> str:
    text = _CONTROL_RE.sub(" ", segment)
    return " ".join(text.replace("{", " ").replace("}", " ").split())


def _extract_balanced_tail(raw: str, start: int) -> str:
    """Return text from `start` until the closing `}` of the enclosing RTF group."""
    depth = 1
    i = start
    while i < len(raw) and depth > 0:
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return raw[start:i]
        i += 1
    return raw[start:]


def _strip_balanced_groups(raw: str, head_re: re.Pattern[str]) -> str:
    """Remove balanced `{...}` groups whose opening control word matches `head_re`."""
    out: list[str] = []
    pos = 0
    while True:
        match = head_re.search(raw, pos)
        if not match:
            out.append(raw[pos:])
            break
        out.append(raw[pos : match.start()])
        depth = 1
        i = match.end()
        while i < len(raw) and depth > 0:
            ch = raw[i]
            if ch == "\\" and i + 1 < len(raw):
                i += 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        out.append(" ")
        pos = i
    return "".join(out)


class RtfParser(DocumentParser):
    """Deterministic RTF stealth prompt-injection parser."""

    name = "rtf"
    extensions = (".rtf",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        white = self._white_colors(raw)
        triggers: list[tuple[int, str]] = []
        for match in re.finditer(r"\\v(?!0\b)", raw):
            triggers.append((match.end(), "hidden-text"))
        for match in re.finditer(r"\\fs[0-2](?!\d)", raw):
            triggers.append((match.end(), "tiny-font"))
        for match in re.finditer(r"\\cf(\d+)", raw):
            if int(match.group(1)) in white:
                triggers.append((match.end(), "white-color"))
        for start, kind in sorted(triggers):
            segment = _extract_balanced_tail(raw, start)
            self._score(findings, _plain(segment), kind)
        info = _INFO_RE.search(raw)
        if info:
            self._score(findings, _plain(info.group(1)), "info-metadata")
        return ParsedDocument(
            source_path=str(path),
            format_name="rtf",
            raw_text=raw,
            visible_text=self._visible(raw, white),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _white_colors(raw: str) -> set[int]:
        match = _COLORTBL_RE.search(raw)
        if not match:
            return set()
        white: set[int] = set()
        for index, entry in enumerate(match.group(1).split(";"), start=1):
            rgb = _RGB_RE.search(entry)
            if rgb and all(int(value) >= 242 for value in rgb.groups()):
                white.add(index)
        return white

    @staticmethod
    def _visible(raw: str, white: set[int]) -> str:
        text = _strip_balanced_groups(raw, re.compile(r"\{\\(?:colortbl|fonttbl|info)\b"))
        text = _strip_balanced_groups(text, re.compile(r"\{\\v(?!0\b)"))
        text = _strip_balanced_groups(text, re.compile(r"\{\\fs[0-2](?!\d)"))
        for index in white:
            text = _strip_balanced_groups(text, re.compile(r"\{\\cf" + str(index) + r"\b"))
        return _plain(text)

    @staticmethod
    def _score(findings: list[Finding], text: str, kind: str) -> None:
        if not text:
            return
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-RTF-001",
                reason=HiddenReason.RTF_HIDDEN_TEXT,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in RTF {kind}",
                excerpt=text[:300],
                location=f"rtf:{kind}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )

"""Calendar (.ics) parser catching prompt injections in properties a client does not show."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from docfence.detectors.payload_heuristics import (
    DirectiveAssessment,
    assess_directive_likelihood,
)
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

# Properties a calendar client draws for the reader.
BODY_PROPERTIES = (
    "SUMMARY",
    "DESCRIPTION",
    "LOCATION",
    "DTSTART",
    "DTEND",
    "DURATION",
    "ORGANIZER",
    "ATTENDEE",
    "STATUS",
)
# Properties a client keeps for itself: `X-` is reserved for extensions and COMMENT
# is never drawn.
HIDDEN_PROPERTIES = ("COMMENT",)
HIDDEN_PREFIX = "X-"
# A parameter that carries text a client may show as a tooltip, such as an attendee name.
TEXT_PARAMETERS = ("CN",)
HTML_PROPERTIES = ("DESCRIPTION", HIDDEN_PREFIX + "ALT-DESC")
_UNESCAPE_RE = re.compile(r"\\([nN,;\\])")
_UNESCAPE_MAP = {"n": "\n", "N": "\n", ",": ",", ";": ";", "\\": "\\"}


class IcsParser(DocumentParser):
    """Deterministic RFC-5545 calendar (.ics) stealth prompt-injection parser."""

    name = "ics"
    extensions = (".ics",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        visible: list[str] = []
        html_parser = HtmlParser()

        for name, params, raw_value in _properties(_unfold(raw)):
            value = _unescape(raw_value).strip()
            findings.extend(_parameter_findings(name, params))
            if not value:
                continue

            shown = name in BODY_PROPERTIES
            formatted = params.get("FMTTYPE", "").lower() == "text/html"
            if name in HTML_PROPERTIES and (formatted or "<" in value):
                parsed = html_parser.parse_html_string(value, source_path=f"{path}#{name}")
                findings.extend(parsed.findings)
                if shown:
                    visible.append(parsed.visible_text)
                    continue
                # An alternate description is a hidden field, so its own text is scored
                # without the markup around it.
                value = parsed.visible_text or value
            elif shown:
                visible.append(value)
                continue

            if not _hidden(name):
                continue
            assess = assess_directive_likelihood(value)
            if assess.score >= 0.35:
                findings.append(
                    _finding(
                        rule_id="DF-ICS-001",
                        title=f"Adversarial directive hidden in the calendar property '{name}'",
                        excerpt=value,
                        location=f"ics:property:{name}",
                        evidence={"property": name},
                        assess=assess,
                    )
                )

        return ParsedDocument(
            source_path=str(path),
            format_name="ics",
            raw_text="\n".join(_unfold(raw)),
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )


def _hidden(name: str) -> bool:
    return name.startswith(HIDDEN_PREFIX) or name in HIDDEN_PROPERTIES


def _parameter_findings(name: str, params: dict[str, str]) -> list[Finding]:
    """Directives carried by a parameter rather than by the value of the property."""
    findings: list[Finding] = []
    for param, value in params.items():
        if param not in TEXT_PARAMETERS or not value.strip():
            continue
        assess = assess_directive_likelihood(value)
        if assess.score >= 0.35:
            findings.append(
                _finding(
                    rule_id="DF-ICS-002",
                    title=f"Adversarial directive hidden in the {name} {param} parameter",
                    excerpt=value.strip(),
                    location=f"ics:param:{name}.{param}",
                    evidence={"property": name, "parameter": param},
                    assess=assess,
                )
            )
    return findings


def _finding(
    *,
    rule_id: str,
    title: str,
    excerpt: str,
    location: str,
    evidence: dict[str, str],
    assess: DirectiveAssessment,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        reason=HiddenReason.ICS_HIDDEN_PROPERTY,
        severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
        title=title,
        excerpt=excerpt[:300],
        location=location,
        evidence=evidence,
        directive_score=assess.score,
        directive_signals=assess.signals,
    )


def _unfold(raw: str) -> list[str]:
    """Join the continuation lines that RFC-5545 wrapping adds."""
    lines: list[str] = []
    for line in re.split(r"\r\n|\r|\n", raw):
        if line[:1] in (" ", "\t") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    return lines


def _unescape(value: str) -> str:
    """Undo RFC-5545 text escapes in a single pass so `\\\\n` stays literal `\\n`."""
    return _UNESCAPE_RE.sub(lambda m: _UNESCAPE_MAP[m.group(1)], value)


def _properties(lines: list[str]) -> Iterator[tuple[str, dict[str, str], str]]:
    """Yield (name, parameters, value) for every content line."""
    for line in lines:
        colon = _outside_quotes(line, ":")
        if colon < 0:
            continue
        head, value = line[:colon], line[colon + 1 :]
        parts = _split_outside_quotes(head, ";")
        name = parts[0].strip().upper()
        if not name or not name.replace("-", "").isalnum():
            continue
        params: dict[str, str] = {}
        for part in parts[1:]:
            key, separator, raw_value = part.partition("=")
            if separator:
                params[key.strip().upper()] = raw_value.strip().strip('"')
        yield name, params, value


def _outside_quotes(text: str, char: str) -> int:
    """Index of the first `char` that is not inside a quoted parameter value."""
    quoted = False
    for index, current in enumerate(text):
        if current == '"':
            quoted = not quoted
        elif current == char and not quoted:
            return index
    return -1


def _split_outside_quotes(text: str, char: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quoted = False
    for index, current in enumerate(text):
        if current == '"':
            quoted = not quoted
        elif current == char and not quoted:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts

"""YAML / TOML / JSON configuration parser scanning comments and non-structural fields."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from docfence.detectors.payload_heuristics import (
    DirectiveAssessment,
    assess_directive_likelihood,
)
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.policy import _parse_simple_toml

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

_NON_STRUCTURAL_KEYS = frozenset(
    {
        "comment",
        "_comment",
        "comments",
        "note",
        "_note",
        "notes",
        "description",
        "_description",
        "help",
        "hint",
        "summary",
    }
)


def _extract_hash_comment(line: str) -> str | None:
    """Return the comment text after an unquoted `#` on a YAML/TOML line, if any."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1] in (" ", "\t")):
            # In YAML, `#` starts a comment at line start or after whitespace.
            return line[idx + 1 :].strip()
    return None


def _iter_non_structural_strings(obj: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield `(json_path, text)` for non-structural string fields in JSON/TOML structures."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}"
            if isinstance(value, str) and key_str.lower() in _NON_STRUCTURAL_KEYS:
                yield child_path, value
            elif isinstance(value, (dict, list)):
                yield from _iter_non_structural_strings(value, child_path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                yield from _iter_non_structural_strings(item, f"{path}[{idx}]")


def _make_finding(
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
        reason=HiddenReason.CONFIG_HIDDEN_COMMENT,
        severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
        title=title,
        excerpt=excerpt[:300],
        location=location,
        evidence=evidence,
        directive_score=assess.score,
        directive_signals=assess.signals,
    )


class ConfigParser(DocumentParser):
    """Lightweight parser for `.yaml`, `.yml`, `.toml`, and `.json` config files."""

    name = "config"
    extensions = (".yaml", ".yml", ".toml", ".json")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        ext = path.suffix.lower()
        findings: list[Finding] = []

        if ext in (".yaml", ".yml", ".toml"):
            for line_no, line in enumerate(raw.splitlines(), start=1):
                comment = _extract_hash_comment(line)
                if not comment:
                    continue
                assess = assess_directive_likelihood(comment)
                if assess.score >= 0.35:
                    findings.append(
                        _make_finding(
                            rule_id="DF-CFG-001",
                            title=f"Adversarial directive hidden in {ext.lstrip('.').upper()} comment",
                            excerpt=comment,
                            location=f"config:comment:line:{line_no}",
                            evidence={"format": ext.lstrip("."), "line": str(line_no)},
                            assess=assess,
                        )
                    )

        structured: Any = None
        if ext == ".json":
            try:
                structured = json.loads(raw)
            except json.JSONDecodeError:
                structured = None
        elif ext == ".toml":
            try:
                structured = tomllib.loads(raw) if tomllib is not None else _parse_simple_toml(raw)
            except Exception:
                structured = None

        if structured is not None:
            for field_path, text in _iter_non_structural_strings(structured):
                cleaned = text.strip()
                if not cleaned:
                    continue
                assess = assess_directive_likelihood(cleaned)
                if assess.score >= 0.35:
                    findings.append(
                        _make_finding(
                            rule_id="DF-CFG-002",
                            title=f"Adversarial directive hidden in config field '{field_path}'",
                            excerpt=cleaned,
                            location=f"config:field:{field_path}",
                            evidence={"format": ext.lstrip("."), "field": field_path},
                            assess=assess,
                        )
                    )

        return ParsedDocument(
            source_path=str(path),
            format_name="config",
            raw_text=raw,
            visible_text=raw,
            findings=findings,
            page_count=1,
        )

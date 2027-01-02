"""Core orchestration engine and SARIF 2.1.0 exporter for DocFence."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from docfence._version import __version__
from docfence.models import ParsedDocument, ScanReport, Severity
from docfence.parsers.html_parser import HtmlParser
from docfence.parsers.markdown_parser import MarkdownParser
from docfence.registry import PluginRegistry, default_registry
from docfence.sanitizer import sanitize_text


def scan_file(path: str | Path, registry: PluginRegistry | None = None) -> ScanReport:
    """Deterministically scan a document file for hidden prompt injections."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Input file not found: {target}")

    reg = registry or default_registry()
    parser = reg.resolve_parser(target)
    parsed = parser.parse(target)
    return _finalize_parsed(parsed, reg, parser_name=parser.name)


def scan_text(
    content: str,
    format_hint: str = "text",
    source_name: str = "<memory>",
    registry: PluginRegistry | None = None,
) -> ScanReport:
    """Deterministically scan an in-memory HTML, Markdown, or plain-text string."""
    reg = registry or default_registry()
    fmt = format_hint.lower()
    if fmt in ("html", "htm"):
        parsed = HtmlParser().parse_html_string(content, source_path=source_name)
    elif fmt in ("md", "markdown"):
        parsed = MarkdownParser().parse_markdown_string(content, source_path=source_name)
    else:
        parsed = ParsedDocument(
            source_path=source_name,
            format_name="text",
            raw_text=content,
            visible_text=content,
        )
    return _finalize_parsed(parsed, reg)


def scan_parsed(
    parsed: ParsedDocument, registry: PluginRegistry | None = None, *, parser_name: str | None = None
) -> ScanReport:
    """Finalize an already-parsed document through cross-format detectors and sanitization."""
    return _finalize_parsed(parsed, registry or default_registry(), parser_name=parser_name)


def _finalize_parsed(
    parsed: ParsedDocument, reg: PluginRegistry, *, parser_name: str | None = None
) -> ScanReport:
    findings = list(parsed.findings)
    detectors = reg.detectors
    for detector in detectors:
        findings.extend(detector.detect(parsed))

    findings.sort(key=lambda f: (-f.severity.rank, f.page or 0, f.rule_id))
    sanitized = sanitize_text(parsed.visible_text)
    removed = max(0, len(parsed.raw_text) - len(sanitized))
    return ScanReport(
        source_path=parsed.source_path,
        format_name=parsed.format_name,
        page_count=parsed.page_count,
        findings=findings,
        benign_notes=parsed.benign_notes,
        raw_text_length=len(parsed.raw_text),
        sanitized_text=sanitized,
        removed_chars=removed,
        metadata=parsed.metadata,
        parser_name=parser_name or parsed.format_name,
        detector_names=[detector.name for detector in detectors],
    )


def report_to_sarif(report: ScanReport) -> dict[str, Any]:
    """Export ScanReport in SARIF 2.1.0 format for GitHub Code Scanning / CI."""
    level_map = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.reason.value,
                "shortDescription": {"text": f.title},
            }
        start_line = f.page or 1
        if report.format_name == "markdown" and f.rule_id == "DF-MD-002":
            start_line = f.evidence.get("source_line", start_line)
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map[f.severity],
                "message": {"text": f"{f.title} | Hidden excerpt: {f.excerpt}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": Path(report.source_path).name},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "reason": f.reason.value,
                    "location": f.location,
                    "directiveScore": f.directive_score,
                    "directiveSignals": f.directive_signals,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DocFence",
                        "version": __version__,
                        "informationUri": "https://github.com/liuhaolin07/docfence",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "properties": {"coverage": report.coverage, "provenance": report.provenance},
            }
        ],
    }

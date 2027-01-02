"""Recursive directory scanner, combined SARIF/JSON exporter, and HTML dashboard for DocFence."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from docfence._version import __version__
from docfence.engine import report_to_sarif, scan_file
from docfence.models import ScanReport, Severity
from docfence.policy import (
    DEFAULT_IGNORE_DIRS,
    DocFencePolicy,
    apply_policy,
    filter_by_baseline,
)
from docfence.registry import PluginRegistry, default_registry

_COMPOUND_EXTS = (".tar.gz", ".tar.bz2", ".tar.xz")


def is_supported_path(path: Path, registry: PluginRegistry | None = None) -> bool:
    """Return True if `path` matches any compound archive suffix or registered parser extension."""
    reg = registry or default_registry()
    return _supported_file(path, reg)


@dataclass(slots=True)
class DirectoryScanResult:
    """Aggregated deterministic result from scanning a directory tree."""

    root_dir: str
    scanned_files: int
    flagged_files: int
    total_findings: int
    max_severity: Severity
    fully_scanned_files: int = 0
    skipped_files: int = 0
    errors: list[dict[str, str]] = field(default_factory=list)
    reports: list[ScanReport] = field(default_factory=list)

    @property
    def coverage(self) -> dict[str, Any]:
        items = [
            {**item, "file": rep.source_path}
            for rep in self.reports
            for item in rep.coverage["skipped_items"]
        ]
        reported_errors = {rep.source_path for rep in self.reports if rep.coverage["state"] == "parse_error"}
        items.extend(
            {"reason": "parse_error", "target": err["file"]}
            for err in self.errors if err["file"] not in reported_errors
        )
        states = [rep.coverage["state"] for rep in self.reports]
        if (self.errors and not self.reports) or (states and all(value == "parse_error" for value in states)):
            state = "parse_error"
        elif states and all(value == "not_scanned" for value in states) and not self.errors:
            state = "not_scanned"
        elif items or self.errors:
            state = "partial"
        else:
            state = "scanned"
        return {"state": state, "skipped_items": items}

    @property
    def provenance(self) -> dict[str, Any]:
        return {
            "tool_version": __version__,
            "parsers": sorted({rep.provenance["parser"] for rep in self.reports}),
            "detectors": sorted({name for rep in self.reports for name in rep.detector_names}),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "docfence",
            "version": __version__,
            "root_dir": self.root_dir,
            "scanned_files": self.scanned_files,
            "fully_scanned_files": self.fully_scanned_files,
            "skipped_files": self.skipped_files,
            "flagged_files": self.flagged_files,
            "total_findings": self.total_findings,
            "max_severity": self.max_severity.value,
            "errors": self.errors,
            "coverage": self.coverage,
            "provenance": self.provenance,
            "reports": [r.to_dict() for r in self.reports],
        }

    def exceeds(self, threshold: Severity) -> bool:
        return self.max_severity.rank >= threshold.rank and self.total_findings > 0


def _supported_file(path: Path, registry: PluginRegistry) -> bool:
    low = path.name.lower()
    if low.endswith(_COMPOUND_EXTS):
        return True
    ext = path.suffix.lower()
    if not ext:
        return False
    return any(ext in parser.extensions for parser in registry.parsers)


def scan_directory(
    root: str | Path,
    *,
    policy: DocFencePolicy | None = None,
    baseline_fps: set[str] | None = None,
    include_text_files: bool = False,
    registry: PluginRegistry | None = None,
) -> DirectoryScanResult:
    """Recursively scan supported documents under `root` in deterministic sorted order."""
    target = Path(root)
    if not target.exists() or not target.is_dir():
        raise NotADirectoryError(f"Directory not found: {target}")

    reg = registry or default_registry()
    ignore_dirs = policy.ignore_dirs if policy else DEFAULT_IGNORE_DIRS

    files: list[Path] = []
    for p in sorted(target.rglob("*"), key=lambda x: str(x).replace("\\", "/")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(target).parts[:-1]
        if any(part in ignore_dirs for part in rel_parts):
            continue
        if not include_text_files and p.suffix.lower() in (".txt", ".log"):
            continue
        if _supported_file(p, reg):
            files.append(p)

    reports: list[ScanReport] = []
    errors: list[dict[str, str]] = []
    max_sev = Severity.INFO
    total_findings = 0
    flagged_files = 0
    skipped_files = 0

    for fp in files:
        try:
            rep = scan_file(fp, registry=reg)
            if policy is not None:
                raw_text = fp.read_text(encoding="utf-8", errors="ignore") if policy.custom_patterns else None
                rep = apply_policy(rep, policy, raw_text=raw_text, base_dir=target)
            if baseline_fps:
                rep = filter_by_baseline(rep, baseline_fps, base_dir=target)
            reports.append(rep)
            state = rep.coverage["state"]
            if state == "parse_error":
                errors.append({"file": str(fp), "error": str(rep.metadata["parse_error"])})
            elif state != "scanned":
                skipped_files += 1
            if rep.findings:
                flagged_files += 1
                total_findings += len(rep.findings)
                if rep.max_severity.rank > max_sev.rank:
                    max_sev = rep.max_severity
        except Exception as exc:
            errors.append({"file": str(fp), "error": f"{type(exc).__name__}: {exc}"})

    return DirectoryScanResult(
        root_dir=str(target),
        scanned_files=len(reports),
        flagged_files=flagged_files,
        total_findings=total_findings,
        max_severity=max_sev,
        fully_scanned_files=sum(rep.coverage["state"] == "scanned" for rep in reports),
        skipped_files=skipped_files,
        errors=errors,
        reports=reports,
    )


def directory_result_to_sarif(result: DirectoryScanResult) -> dict[str, Any]:
    """Combine per-file ScanReports into one deduplicated SARIF 2.1.0 envelope."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    root = Path(result.root_dir)

    for rep in result.reports:
        sarif = report_to_sarif(rep)
        run = sarif["runs"][0]
        for rule in run["tool"]["driver"]["rules"]:
            rules.setdefault(rule["id"], rule)
        try:
            rel_uri = str(Path(rep.source_path).relative_to(root)).replace("\\", "/")
        except ValueError:
            rel_uri = Path(rep.source_path).name
        for item in run["results"]:
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = rel_uri
            results.append(item)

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
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {"coverage": result.coverage, "provenance": result.provenance},
            }
        ],
    }


def render_directory_html(result: DirectoryScanResult, output_path: str | Path) -> Path:
    """Write a standalone HTML summary dashboard for a directory scan."""
    rows: list[str] = []
    for rep in result.reports:
        encrypted_entries = rep.metadata.get("skipped_encrypted_entries")
        state = rep.coverage["state"]
        if not rep.findings and state == "scanned":
            continue
        sev = html.escape(rep.max_severity.value.upper())
        src = html.escape(rep.source_path)
        rules_str = html.escape(", ".join(sorted({f.rule_id for f in rep.findings})))
        excerpt = html.escape((rep.findings[0].excerpt or "")[:140]) if rep.findings else ""
        if encrypted_entries:
            status = "PARTIALLY SCANNED" if rep.metadata.get("scanned_files") else "NOT SCANNED"
            names = html.escape(", ".join(encrypted_entries))
            excerpt = f"<strong>{status}: encrypted ZIP entries not inspected: {names}</strong><br>{excerpt}"
        elif state != "scanned":
            status = {"partial": "PARTIALLY SCANNED", "not_scanned": "NOT SCANNED", "parse_error": "PARSE ERROR"}[state]
            names = html.escape(", ".join(f"{item['reason']}: {item['target']}" for item in rep.coverage["skipped_items"]))
            excerpt = f"<strong>{status}: {names}</strong><br>{excerpt}"
        rows.append(
            f"<tr><td><strong>{sev}</strong></td><td><code>{src}</code></td>"
            f"<td>{len(rep.findings)}</td><td><code>{rules_str}</code></td><td>{excerpt}</td></tr>"
        )
    table_body = "\n".join(rows) if rows else '<tr><td colspan="5">No findings detected.</td></tr>'
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>DocFence Directory Scan Summary</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#111}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:.5rem;text-align:left}"
        "th{background:#f5f5f5}code{font-size:.9em}</style></head><body>"
        f"<h1>DocFence v{html.escape(__version__)} — Directory Scan</h1>"
        f"<p>Root: <code>{html.escape(result.root_dir)}</code> | "
        f"Scanned: <strong>{result.scanned_files}</strong> | "
        f"Fully scanned: <strong>{result.fully_scanned_files}</strong> | "
        f"Skipped/incomplete: <strong>{result.skipped_files}</strong> | "
        f"Flagged: <strong>{result.flagged_files}</strong> | "
        f"Findings: <strong>{result.total_findings}</strong> | "
        f"Errors: <strong>{len(result.errors)}</strong></p>"
        "<table><thead><tr><th>Max Severity</th><th>File</th><th>Count</th><th>Rules</th><th>Top Excerpt</th></tr></thead>"
        f"<tbody>{table_body}</tbody></table></body></html>"
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    return out


def dump_directory_sarif(result: DirectoryScanResult, output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(directory_result_to_sarif(result), indent=2) + "\n", encoding="utf-8")
    return out

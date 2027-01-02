"""Declarative policy (.docfence.toml / .docfence.json) and baseline suppression support."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from os.path import commonpath, relpath
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from docfence.models import Finding, HiddenReason, ScanReport, Severity

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", "dist", "build"}
)
STRUCTURAL_SECURITY_REASONS: frozenset[HiddenReason] = frozenset(
    {HiddenReason.ARCHIVE_UNSAFE_ENTRY, HiddenReason.UNICODE_BIDI_OVERRIDE}
)


@dataclass(slots=True)
class CustomPatternRule:
    """Organization-specific regex directive rule declared in policy."""

    id: str
    pattern: str
    severity: Severity = Severity.HIGH
    title: str = "Custom policy directive pattern matched"


@dataclass(slots=True)
class DocFencePolicy:
    """Configurable filtering and threshold policy for DocFence CLI and SDK."""

    fail_on: Severity | None = None
    disabled_rules: set[str] = field(default_factory=set)
    min_directive_score: float = 0.0
    allow_paths: list[str] = field(default_factory=list)
    ignore_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    custom_patterns: list[CustomPatternRule] = field(default_factory=list)


def _strip_toml_comment(raw: str) -> str:
    """Strip a trailing `# comment` outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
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
        elif ch == "#" and not in_single and not in_double:
            return raw[:idx].strip()
    return raw.strip()


def _split_top_level_commas(raw: str) -> list[str]:
    parts: list[str] = []
    start = 0
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(raw):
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
        elif not in_single and not in_double:
            if ch in "{[":
                depth += 1
            elif ch in "}]" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                part = raw[start:idx].strip()
                if part:
                    parts.append(part)
                start = idx + 1
    tail = raw[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_toml_value(val_raw: str) -> Any:
    val_raw = _strip_toml_comment(val_raw)
    if val_raw.startswith("{") and val_raw.endswith("}"):
        table: dict[str, Any] = {}
        inner = val_raw[1:-1].strip()
        for item in _split_top_level_commas(inner):
            if "=" in item:
                k, v = item.split("=", 1)
                table[k.strip().strip('"').strip("'")] = _parse_toml_value(v.strip())
        return table
    if val_raw.startswith("[") and val_raw.endswith("]"):
        inner = val_raw[1:-1].strip()
        return [_parse_toml_value(p) for p in _split_top_level_commas(inner)] if inner else []
    if (val_raw.startswith('"') and val_raw.endswith('"')) or (
        val_raw.startswith("'") and val_raw.endswith("'")
    ):
        return val_raw[1:-1]
    if val_raw.lower() in ("true", "false"):
        return val_raw.lower() == "true"
    try:
        return float(val_raw) if "." in val_raw else int(val_raw)
    except ValueError:
        return val_raw


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal zero-dependency fallback TOML parser for Python 3.10 policy files."""
    data: dict[str, Any] = {}
    current_table: dict[str, Any] = data
    array_table_key: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            array_table_key = line[2:-2].strip()
            lst = data.setdefault(array_table_key, [])
            item: dict[str, Any] = {}
            if isinstance(lst, list):
                lst.append(item)
            current_table = item
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            array_table_key = None
            nxt = data.setdefault(sec, {})
            if isinstance(nxt, dict):
                current_table = nxt
            continue
        if "=" not in line:
            continue
        key, val_raw = line.split("=", 1)
        current_table[key.strip()] = _parse_toml_value(val_raw.strip())

    return data


def _load_raw_mapping(path: Path) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else {}
    try:
        import tomllib  # type: ignore[import-not-found]

        return tomllib.loads(raw_text)
    except ModuleNotFoundError:
        return _parse_simple_toml(raw_text)


def load_policy(path: str | Path) -> DocFencePolicy:
    """Load a DocFencePolicy from a `.toml` or `.json` file."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Policy file not found: {target}")
    raw = _load_raw_mapping(target)
    fail_raw = raw.get("fail_on")
    fail_on = Severity(str(fail_raw).lower()) if fail_raw else None
    disabled = {str(r).strip() for r in raw.get("disabled_rules", []) if str(r).strip()}
    min_ds = float(raw.get("min_directive_score", 0.0) or 0.0)
    allow_paths = [str(p).replace("\\", "/") for p in raw.get("allow_paths", []) if str(p).strip()]
    ignore_dirs = set(DEFAULT_IGNORE_DIRS)
    for d in raw.get("ignore_dirs", []):
        if str(d).strip():
            ignore_dirs.add(str(d).strip())

    custom_rules: list[CustomPatternRule] = []
    for idx, entry in enumerate(raw.get("custom_patterns", []) or [], start=1):
        if not isinstance(entry, dict) or not entry.get("pattern"):
            continue
        sev_raw = str(entry.get("severity", "high")).lower()
        sev = Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.HIGH
        custom_rules.append(
            CustomPatternRule(
                id=str(entry.get("id") or f"DF-POL-{idx:03d}"),
                pattern=str(entry["pattern"]),
                severity=sev,
                title=str(entry.get("title") or "Custom policy pattern matched"),
            )
        )

    return DocFencePolicy(
        fail_on=fail_on,
        disabled_rules=disabled,
        min_directive_score=min_ds,
        allow_paths=allow_paths,
        ignore_dirs=ignore_dirs,
        custom_patterns=custom_rules,
    )


def discover_policy(start_dir: str | Path = ".") -> DocFencePolicy | None:
    """Auto-discover `.docfence.toml` or `.docfence.json` in `start_dir`."""
    base = Path(start_dir)
    for candidate in (".docfence.toml", ".docfence.json"):
        p = base / candidate
        if p.is_file():
            return load_policy(p)
    return None


def is_path_allowed(
    source_path: str,
    allow_paths: list[str],
    base_dir: str | Path | None = None,
) -> bool:
    """Return True if `source_path` strictly matches any configured allowlist glob."""
    if not allow_paths:
        return False
    norm = source_path.replace("\\", "/")
    if base_dir is not None:
        with contextlib.suppress(ValueError):
            norm = Path(source_path).resolve().relative_to(Path(base_dir).resolve()).as_posix()
    norm_no_dot = norm.removeprefix("./")
    is_abs = Path(norm).is_absolute() or (len(norm) >= 3 and norm[1] == ":" and norm[2] == "/")
    name = Path(norm_no_dot).name
    for pat in allow_paths:
        pnorm = pat.replace("\\", "/").removeprefix("./")
        if fnmatch.fnmatch(norm_no_dot, pnorm):
            return True
        if "/" not in pnorm and fnmatch.fnmatch(name, pnorm):
            return True
        if is_abs and "/" in pnorm and fnmatch.fnmatch(norm_no_dot, f"*/{pnorm.lstrip('/')}"):
            return True
    return False


def apply_policy(
    report: ScanReport,
    policy: DocFencePolicy,
    raw_text: str | None = None,
    base_dir: str | Path | None = None,
) -> ScanReport:
    """Apply allowlist, disabled rules, directive-score threshold, and custom patterns to a report."""
    if is_path_allowed(report.source_path, policy.allow_paths, base_dir=base_dir):
        return ScanReport(
            source_path=report.source_path,
            format_name=report.format_name,
            page_count=report.page_count,
            findings=[],
            benign_notes=[*report.benign_notes, "Suppressed by policy allow_paths."],
            raw_text_length=report.raw_text_length,
            sanitized_text=report.sanitized_text,
            removed_chars=report.removed_chars,
            metadata=dict(report.metadata),
            parser_name=report.parser_name,
            detector_names=list(report.detector_names),
        )

    kept: list[Finding] = []
    for f in report.findings:
        if f.rule_id in policy.disabled_rules:
            continue
        if (
            policy.min_directive_score > 0.0
            and f.directive_score < policy.min_directive_score
            and f.reason not in STRUCTURAL_SECURITY_REASONS
        ):
            continue
        kept.append(f)

    if policy.custom_patterns:
        haystack = raw_text if raw_text is not None else report.sanitized_text
        for rule in policy.custom_patterns:
            if rule.id in policy.disabled_rules:
                continue
            m = re.search(rule.pattern, haystack, re.IGNORECASE)
            if m:
                kept.append(
                    Finding(
                        rule_id=rule.id,
                        reason=HiddenReason.POLICY_CUSTOM_PATTERN,
                        severity=rule.severity,
                        title=rule.title,
                        excerpt=m.group(0)[:200],
                        location=f"policy:{rule.id}",
                        evidence={"pattern": rule.pattern},
                        directive_score=1.0 if rule.severity.rank >= Severity.HIGH.rank else 0.5,
                        directive_signals=["custom_policy_pattern"],
                    )
                )

    kept.sort(key=lambda f: (-f.severity.rank, f.page or 0, f.rule_id))
    return ScanReport(
        source_path=report.source_path,
        format_name=report.format_name,
        page_count=report.page_count,
        findings=kept,
        benign_notes=list(report.benign_notes),
        raw_text_length=report.raw_text_length,
        sanitized_text=report.sanitized_text,
        removed_chars=report.removed_chars,
        metadata=dict(report.metadata),
        parser_name=report.parser_name,
        detector_names=list(report.detector_names),
    )


class _BaselineFingerprints(set[str]):
    """Set-compatible loaded fingerprints with their original path root."""

    def __init__(self, fingerprints: set[str], base_dir: Path) -> None:
        super().__init__(fingerprints)
        self.base_dir = base_dir


def _relative_path(path: str | Path, base_dir: str | Path) -> str:
    """Return a portable relative path without collapsing sibling filenames."""
    return Path(relpath(Path(path).resolve(), start=Path(base_dir).resolve())).as_posix()


def _path_key(source_path: str, base_dir: str | Path | None) -> str:
    if base_dir is None:
        return _relative_path(source_path, Path.cwd())
    return Path(source_path).resolve().relative_to(Path(base_dir).resolve()).as_posix()


def _root_from_baseline(path: Path, root: Any) -> Path:
    if not isinstance(root, str) or not root:
        raise ValueError("Baseline version 2 requires a relative path root.")
    if PurePosixPath(root).is_absolute() or PureWindowsPath(root).drive or "\\" in root:
        raise ValueError("Baseline path root must be a portable relative path.")
    return (path.resolve().parent / root).resolve()


def finding_fingerprint(
    source_path: str,
    finding: Finding,
    *,
    base_dir: str | Path | None = None,
) -> str:
    """Compute a stable SHA-256 fingerprint using a complete root-relative path."""
    return _fingerprint(_path_key(source_path, base_dir), finding)


def _fingerprint(path_key: str, finding: Finding) -> str:
    raw = f"{path_key}|{finding.rule_id}|{finding.location}|{finding.excerpt[:120]}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


def write_baseline(
    reports: list[ScanReport],
    output_path: str | Path,
    *,
    base_dir: str | Path | None = None,
) -> Path:
    """Write a deterministic baseline with a root relative to the baseline file."""
    out = Path(output_path)
    parent = out.resolve().parent
    if base_dir is None:
        # Normally the baseline parent is the root. If documents live beside
        # that directory, choose their common ancestor and persist it instead.
        base = Path(commonpath([parent, *(Path(r.source_path).resolve() for r in reports)]))
    else:
        base = Path(base_dir).resolve()
    root = _relative_path(base, parent)
    # Reject non-portable roots before writing a baseline that cannot be loaded.
    _root_from_baseline(out, root)
    fps = sorted(
        {
            finding_fingerprint(r.source_path, f, base_dir=base)
            for r in reports
            for f in r.findings
        }
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"version": 2, "root": root, "fingerprints": fps}, indent=2) + "\n", encoding="utf-8")
    return out


def load_baseline(path: str | Path) -> set[str]:
    """Load fingerprints and their path root from a version 2 baseline file."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Baseline file not found: {target}")
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Baseline must be a JSON object.")
    version = data.get("version", 1)
    if version == 1:
        raise ValueError(
            "Baseline version 1 has no path root; regenerate it with --write-baseline after reviewing findings."
        )
    if version != 2:
        raise ValueError(f"Unsupported baseline version: {version!r}")
    root = _root_from_baseline(target, data.get("root"))
    fingerprints = data.get("fingerprints")
    if not isinstance(fingerprints, list) or not all(isinstance(fp, str) for fp in fingerprints):
        raise ValueError("Baseline fingerprints must be a list of strings.")
    return _BaselineFingerprints(set(fingerprints), root)


def filter_by_baseline(
    report: ScanReport,
    baseline_fps: set[str],
    *,
    base_dir: str | Path | None = None,
) -> ScanReport:
    """Suppress accepted findings using the stored root, when available."""
    if not baseline_fps:
        return report
    if isinstance(baseline_fps, _BaselineFingerprints):
        base_dir = baseline_fps.base_dir
    try:
        path_key = _path_key(report.source_path, base_dir)
    except (ValueError, OSError, RuntimeError):
        # Never suppress a path outside the stored root (including symlinks and
        # different volumes), or turn an incompatible path into a scan error.
        return report
    kept = [f for f in report.findings if _fingerprint(path_key, f) not in baseline_fps]
    suppressed = len(report.findings) - len(kept)
    notes = list(report.benign_notes)
    if suppressed > 0:
        notes.append(f"Suppressed {suppressed} baseline finding(s).")
    return ScanReport(
        source_path=report.source_path,
        format_name=report.format_name,
        page_count=report.page_count,
        findings=kept,
        benign_notes=notes,
        raw_text_length=report.raw_text_length,
        sanitized_text=report.sanitized_text,
        removed_chars=report.removed_chars,
        metadata=dict(report.metadata),
        parser_name=report.parser_name,
        detector_names=list(report.detector_names),
    )

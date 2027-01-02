"""Regression tests for shared baselines across CLI commands and SDK scans (#118)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from docfence.cli import main as cli_main
from docfence.engine import scan_file
from docfence.policy import filter_by_baseline, load_baseline, write_baseline
from docfence.scanner import scan_directory

DOCUMENT = "# Meeting\n\nLine 3\nLine 4\n[//]: # (reviewed by team)\n"


def _create_files(root: Path) -> tuple[Path, Path]:
    docs = root / "docs" / "notes.md"
    examples = root / "examples" / "notes.md"
    for path in (docs, examples):
        path.parent.mkdir(parents=True)
        path.write_text(DOCUMENT, encoding="utf-8")
    return docs, examples


@pytest.mark.parametrize("writer", ["scan", "scan-dir"])
def test_shared_cli_baseline_root(tmp_path: Path, monkeypatch, writer: str) -> None:
    docs, examples = _create_files(tmp_path)
    monkeypatch.chdir(tmp_path)
    target = "docs/notes.md" if writer == "scan" else "docs"
    assert cli_main([writer, target, "--write-baseline", "baseline.json"]) == 0
    baseline = tmp_path / "baseline.json"

    # Both commands must agree about the accepted file and leave siblings reportable.
    for command, accepted, distinct in (
        ("scan", docs, examples),
        ("scan-dir", docs.parent, examples.parent),
    ):
        assert cli_main(
            [command, str(accepted.relative_to(tmp_path)), "--baseline", "baseline.json", "--fail-on", "medium"]
        ) == 0
        assert cli_main([command, str(distinct), "--baseline", str(baseline), "--fail-on", "medium"]) == 1

    # The absolute/relative spellings are also stable from a different working directory.
    monkeypatch.chdir(docs.parent)
    assert cli_main(["scan", docs.name, "--baseline", "../baseline.json", "--fail-on", "medium"]) == 0
    assert cli_main(["scan-dir", ".", "--baseline", str(baseline), "--fail-on", "medium"]) == 0
    assert cli_main(["scan", str(examples), "--baseline", str(baseline), "--fail-on", "medium"]) == 1


def test_nested_baseline_is_portable_when_project_moves(tmp_path: Path) -> None:
    original = tmp_path / "original"
    docs, _ = _create_files(original)
    baseline = original / "config" / "baseline.json"
    assert cli_main(["scan-dir", str(docs.parent), "--write-baseline", str(baseline)]) == 0
    assert json.loads(baseline.read_text(encoding="utf-8"))["root"] == ".."

    relocated = tmp_path / "relocated"
    original.rename(relocated)
    baseline = relocated / "config" / "baseline.json"
    docs, examples = relocated / "docs" / "notes.md", relocated / "examples" / "notes.md"
    for command, accepted, distinct in (("scan", docs, examples), ("scan-dir", docs.parent, examples.parent)):
        assert cli_main([command, str(accepted), "--baseline", str(baseline), "--fail-on", "medium"]) == 0
        assert cli_main([command, str(distinct), "--baseline", str(baseline), "--fail-on", "medium"]) == 1


def test_sdk_loaded_baseline_retains_explicit_root(tmp_path: Path) -> None:
    docs, examples = _create_files(tmp_path)
    baseline = tmp_path / "config" / "baseline.json"
    write_baseline([scan_file(docs)], baseline, base_dir=tmp_path)
    data = json.loads(baseline.read_text(encoding="utf-8"))
    assert data["version"] == 2
    assert data["root"] == ".."
    fps = load_baseline(baseline)
    assert not filter_by_baseline(scan_file(docs), fps).findings
    assert not filter_by_baseline(scan_file(docs), fps, base_dir=docs.parent).findings
    assert filter_by_baseline(scan_file(examples), fps, base_dir=examples.parent).findings
    assert scan_directory(docs.parent, baseline_fps=fps).total_findings == 0
    assert scan_directory(examples.parent, baseline_fps=fps).total_findings == 1


def test_v1_baseline_requires_regeneration(tmp_path: Path, capsys) -> None:
    docs, _ = _create_files(tmp_path)
    baseline = tmp_path / "v1.json"
    baseline.write_text(json.dumps({"version": 1, "fingerprints": ["0" * 24]}), encoding="utf-8")
    with pytest.raises(ValueError, match="version 1.*regenerate"):
        load_baseline(baseline)
    for command, target in (("scan", docs), ("scan-dir", docs.parent)):
        assert cli_main([command, str(target), "--baseline", str(baseline), "--fail-on", "medium"]) == 2
        assert "regenerate" in capsys.readouterr().err


def test_case_distinct_files_are_not_baselined_together(tmp_path: Path) -> None:
    first = tmp_path / "Notes.md"
    second = tmp_path / "notes.md"
    first.write_text(DOCUMENT, encoding="utf-8")
    if second.exists():
        pytest.skip("case-insensitive filesystem")
    second.write_text(DOCUMENT, encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    write_baseline([scan_file(first)], baseline, base_dir=tmp_path)
    fps = load_baseline(baseline)
    assert not filter_by_baseline(scan_file(first), fps, base_dir=tmp_path).findings
    assert filter_by_baseline(scan_file(second), fps, base_dir=tmp_path).findings


def test_outside_root_and_symlink_stay_reportable(tmp_path: Path) -> None:
    project = tmp_path / "project"
    docs, _ = _create_files(project)
    baseline = project / "baseline.json"
    write_baseline([scan_file(docs)], baseline)
    fps = load_baseline(baseline)
    outside = tmp_path / "docs" / "notes.md"
    outside.parent.mkdir()
    outside.write_text(DOCUMENT, encoding="utf-8")
    assert filter_by_baseline(scan_file(outside), fps).findings
    result = scan_directory(outside.parent, baseline_fps=fps)
    assert result.total_findings == 1
    assert result.errors == []
    assert cli_main(["scan-dir", str(outside.parent), "--baseline", str(baseline), "--fail-on", "medium"]) == 1

    alias = project / "notes.md"
    try:
        alias.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink unavailable")
    assert filter_by_baseline(scan_file(alias), fps).findings

    with pytest.raises(ValueError):
        write_baseline([scan_file(alias)], project / "rejected.json", base_dir=project)
    assert not (project / "rejected.json").exists()


@pytest.mark.parametrize("root", [None, "/absolute", "C:/absolute", "C:drive-relative", "a\\b"])
def test_nonportable_v2_root_is_rejected(tmp_path: Path, root) -> None:
    baseline = tmp_path / "bad.json"
    baseline.write_text(json.dumps({"version": 2, "root": root, "fingerprints": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="relative path"):
        load_baseline(baseline)

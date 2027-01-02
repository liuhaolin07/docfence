"""Run the single-document scan command for GitHub Actions and pre-commit."""

from __future__ import annotations

import argparse
import json
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

from docfence import __version__
from docfence.registry import default_registry
from docfence.scanner import is_supported_path

from .cli import main as cli

_REGISTRY = default_registry()
DOCUMENTS: frozenset[str] = frozenset(
    ext for parser in _REGISTRY.parsers for ext in parser.extensions
)


def _is_safe_path(path: Path, root: Path) -> bool:
    # A relative path's final parent is ``.``. On Windows, ``.`` reports the
    # checkout symlink itself, which is a valid root after it is resolved.
    if any(p.is_symlink() for p in (path, *path.parents) if p != Path(".")):
        return False
    return root.joinpath(*path.parts) == path.resolve()


def _optional_path(value: str) -> Path | None:
    return Path(value) if value else None


def _targets(patterns: str) -> list[Path]:
    root = Path.cwd().resolve()
    files = set()
    for line in patterns.splitlines():
        pattern = line.strip()
        if not pattern:
            continue
        target = Path(pattern)
        if target.anchor or ".." in target.parts:
            raise ValueError(f"Expected a repository-relative path: {pattern!r}")
        if any(char in pattern for char in "*?["):
            matches = Path().glob(pattern)
        elif target.is_dir() and not target.is_symlink():
            matches = target.rglob("*")
        else:
            matches = [target]
        for path in matches:
            if not is_supported_path(path, _REGISTRY) or {".git", ".venv"}.intersection(path.parts):
                continue
            # A PR can contain symlinks to files outside the checkout.
            if path.is_file() and _is_safe_path(path, root):
                files.add(path)
    return sorted(files)


def _read_run(part: Path, path: Path) -> dict:
    run = json.loads(part.read_text(encoding="utf-8"))["runs"][0]
    # The CLI emits basenames. Code Scanning needs repository-relative URIs.
    uri = quote(path.as_posix())
    for result in run["results"]:
        for location in result["locations"]:
            location["physicalLocation"]["artifactLocation"]["uri"] = uri
    return run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", help="Newline-separated Action targets")
    parser.add_argument("--fail-on", default="")
    parser.add_argument("--sarif", type=_optional_path)
    parser.add_argument("--html-dir", type=Path)
    parser.add_argument("files", nargs="*", type=Path, help="Literal pre-commit filenames")
    args = parser.parse_args(argv)
    root = Path.cwd().resolve()
    if args.sarif and any(p.is_symlink() for p in (args.sarif, *args.sarif.parents)):
        parser.error("Refusing to write SARIF through a symlink")
    files = (
        _targets(args.paths)
        if args.paths is not None
        else [path for path in args.files if path.is_file() and _is_safe_path(path, root)]
    )
    if not files:
        print("DocFence: no matching documents found. Nothing to scan.")

    status = 0
    driver = {
        "name": "DocFence",
        "version": __version__,
        "informationUri": "https://github.com/liuhaolin07/docfence",
    }
    rules = {}
    results = []
    with TemporaryDirectory() as tmp:
        part = Path(tmp) / "scan.sarif"
        for path in files:
            command = ["scan"]
            if args.fail_on:
                command.extend(["--fail-on", args.fail_on])
            if args.html_dir:
                html = args.html_dir / path.parent / (path.name + ".html")
                html.parent.mkdir(parents=True, exist_ok=True)
                command.extend(["--html", str(html)])
            if not args.sarif:
                status = max(status, cli([*command, "--", str(path)]))
                continue

            # Keep untrusted document excerpts out of the Actions log.
            with redirect_stdout(None):
                status = max(status, cli([*command, "--sarif", str(part), "--", str(path)]))
            run = _read_run(part, path)
            print(f"DocFence: {str(path)!r} — {len(run['results'])} finding(s)")
            driver = run["tool"]["driver"]
            rules.update((rule["id"], rule) for rule in driver["rules"])
            results.extend(run["results"])

    if args.sarif:
        driver["version"] = __version__
        driver["informationUri"] = "https://github.com/liuhaolin07/docfence"
        driver["rules"] = list(rules.values())
        run = {"tool": {"driver": driver}, "results": results}
        report = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        }
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return status


if __name__ == "__main__":
    raise SystemExit(main())

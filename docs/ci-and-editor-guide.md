# DocFence in CI and Your Editor

Step-by-step setup for DocFence SARIF output in three places: GitHub Code
Scanning, VS Code, and a pre-commit hook. DocFence emits SARIF 2.1.0, so
the same report file works in all three.

## 1. GitHub Code Scanning

Add a workflow such as `.github/workflows/docfence.yml`. The job needs
`security-events: write` so the SARIF upload can create Code Scanning
alerts, and the upload step runs even when the scan fails on a finding:

```yaml
name: DocFence
on:
  push:
    branches: [main]
  pull_request:

jobs:
  docfence:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: liuhaolin07/docfence@v0.8.2
        with:
          paths: docs
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && hashFiles('docfence.sarif') != '' }}
        with:
          sarif_file: docfence.sarif
```

Then open your repository's **Security** tab → **Code scanning** to see
each finding as an alert with its rule and location.

Options (from the Action's inputs):

- `paths` — one file, directory, or glob per line; defaults to the
  repository root. Use a block scalar for several targets:

  ```yaml
  with:
    paths: |
      docs
      README.md
  ```

- `fail-on` — fail the job at or above `info`, `low`, `medium`, `high`,
  or `critical`. Omit it to report only without failing.
- `sarif-output` — change the report path (default `docfence.sarif`);
  update `sarif_file` in the upload step to match.
- `html-artifact` — set an artifact name to also upload a per-document
  HTML report.

No matches produce an empty SARIF report and a successful exit, so the
upload step is safe to keep on every run.

## 2. VS Code SARIF Viewer

Generate a SARIF file locally, then open it in VS Code:

```bash
pip install docfence
docfence scan-dir ./docs --sarif results.sarif --fail-on high
```

(A non-zero exit here just means findings at or above `high` were found;
`results.sarif` is still written. Drop `--fail-on` for a report-only
run. For a single file use `docfence scan paper.pdf --sarif
results.sarif`.)

1. Install the **SARIF Viewer** extension by Microsoft
   (`MS-SarifVSCode.sarif-viewer`) from the VS Code Marketplace.
2. Open `results.sarif` in VS Code. The **SARIF Results Panel** opens
   automatically, listing each finding with its severity and message.
3. Click a result to jump to the flagged location in the document, and
   use the Problems panel to work through findings like compiler
   diagnostics.

Re-run the scan after fixing a document and reopen the SARIF file to
confirm the finding is gone.

## 3. Pre-commit hook

Add DocFence to `.pre-commit-config.yaml` and install the hook:

```yaml
repos:
  - repo: https://github.com/liuhaolin07/docfence
    rev: v0.8.2
    hooks:
      - id: docfence
```

```bash
pre-commit install
```

The hook scans staged documents (PDF, DOCX, HTML, Markdown, SVG, images,
EML, text) and blocks the commit on findings at or above `high` — that
threshold is the hook's shipped default. Pin `v0.8.2` (or a commit SHA)
for reproducible installs. To change the threshold, override the hook
arguments, keeping the trailing `--` so filenames are passed through:

```yaml
repos:
  - repo: https://github.com/liuhaolin07/docfence
    rev: v0.8.2
    hooks:
      - id: docfence
        args: [--fail-on, medium, --]
```

## 4. Policy file: `.docfence.toml`

For thresholds and suppressions that should apply everywhere, add a
`.docfence.toml` at the repository root. The CLI auto-discovers
`.docfence.toml` (or `.docfence.json`) in the current directory for
`docfence scan`, and in the scanned directory for `docfence scan-dir`;
you can also pass `--policy <file>` explicitly.

```toml
# Fail at or above this severity when --fail-on is not given.
fail_on = "high"

# Paths matching these globs are suppressed entirely.
allow_paths = ["docs/fixtures/**"]

# Extra directory names to skip while scanning (added to the defaults
# such as .git, node_modules, and __pycache__).
ignore_dirs = ["vendor"]

# Rule ids to turn off, and a minimum directive score (0.0-1.0).
disabled_rules = []
min_directive_score = 0.0

# Organization-specific directive patterns.
[[custom_patterns]]
id = "DF-POL-001"
pattern = "ignore (all )?(previous|prior) instructions"
severity = "high"
title = "Custom policy directive pattern matched"
```

Precedence to know:

- An explicit CLI `--fail-on` wins over the policy `fail_on`; the policy
  value applies when `--fail-on` is omitted.
- The pre-commit hook ships with `--fail-on high` in its default args,
  so for hook runs that argument wins over the policy `fail_on` —
  change the hook `args` (section 3) if you want a different hook
  threshold. The rest of the policy (allowlists, disabled rules, custom
  patterns) still applies.
- `allow_paths` suppresses a document's findings entirely, so keep it
  narrow — fixtures and test corpora, not real content.

## 5. Shared baselines for existing findings

Write a baseline after reviewing the existing findings. A single baseline
can be shared by a directory scan and a scan of an individual changed file:

```bash
docfence scan-dir docs --write-baseline baseline.json
docfence scan docs/notes.md --baseline baseline.json --fail-on medium
docfence scan-dir docs --baseline baseline.json --fail-on medium
```

Version 2 baselines store the fingerprint root as a portable path relative to
the baseline file. By default the root is the common ancestor of the baseline's
parent directory and the scanned documents (usually the project root).
The stored root is reused on every read, regardless of the current directory
or scan target. Keep the baseline and documents in the same relative layout
when moving a project. Distinct paths, including same-named files in sibling
directories, remain distinct. Documents outside the stored root are not
suppressed.

For the Python SDK, `write_baseline(..., base_dir=...)` allows an explicit
root. Pass the result of `load_baseline(...)` directly to
`scan_directory(..., baseline_fps=...)` or `filter_by_baseline(...)`
to retain the stored root.

Version 1 baselines contain only fingerprints, so their original root cannot
be recovered reliably. DocFence refuses to apply them (CLI exit code 2).
Review the current findings, then regenerate the baseline with
`--write-baseline` using the intended documents and location.

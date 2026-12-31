# Changelog

All notable changes to DocFence are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.2.0] - 2026-12-31

### Added
- **Authorized defensive canary testbed** (`docfence canary list|embed|verify` and SDK helpers `embed_canary`, `verify_canary`, `SUPPORTED_CANARY_VECTORS`) covering 10 format keys and 33 vectors across PDF, HTML, DOCX, Markdown, Text, SVG, PNG, JPEG, WebP, and EML (`#17`).
- **Reproducible 100-paper arXiv ablation benchmark** (`bench/`): compares naive static PDF heuristics against DocFence Full across 2,574 real public arXiv pages (`cs.CR`, `cs.CL`, `cs.LG`, `math.CO`), reducing alert noise by 97.9% (912 → 19) with 0/100 `CRITICAL` false positives, 0/4 dark-banner FP, 0/4 scanned OCR FP, and 6/6 synthetic PDF vector recall (`#18`).
- **Plugin registry contract tests** (`tests/test_registry_contract.py`) enforcing unique names, normalized non-overlapping extensions, `TextParser` fallback, and empty-document detector safety in CI (`#6`).
- **Windows CI smoke test** for `docfence demo` alongside Linux in `.github/workflows/ci.yml` (`#6`).
- **PyPI Trusted Publishing (OIDC) release workflow** (`.github/workflows/publish.yml`) triggered on published GitHub releases (`#18`).
- **Composite GitHub Action (`action.yml`) & `.pre-commit-hooks.yaml`** with batch/glob scanning, symlink-safety guards, `--`-safe filename handling, and combined SARIF 2.1.0 output (`src/docfence/_batch.py`, `tests/test_batch.py`), contributed by `@SuNeK9` (`#19`, closes `#14`).

### Fixed
- Fixed an off-page bounding-box clamping bug in `src/docfence/xray/renderer.py` where `bbox.x0 > page.rect.x1` caused `bx1 < bx0` and raised Pillow `ValueError: x1 must be greater than or equal to x0` (`#17`).
- Synced `README.md`, `CONTRIBUTING.md`, and `pyproject.toml` metadata with v0.1 SVG, image metadata, and EML support (`#6`).
- Centralized `__version__` in `src/docfence/_version.py` so SARIF 2.1.0 output always matches the package version.

## [0.1.0] - 2026-12-30

### Added
- Core deterministic scanning & sanitization engine, CLI (`scan`, `demo`), Python SDK, HTML report, side-by-side X-Ray PNG renderer, and SARIF 2.1.0 export.
- PDF parser with Differential Rendering Visibility Proof, benign scanned OCR `3 Tr` guard, and layout-artifact severity calibration.
- HTML/DOM/ARIA, DOCX, Markdown, SVG, PNG/JPEG/WebP metadata (tEXt/iTXt/EXIF/XMP), and RFC-5322 `.eml` multipart-divergence parsers.
- Cross-format Unicode stealth detector (Unicode Tag smuggling, GlassWorm variation-selector clusters, Bidi overrides, zero-width clusters).
- Reproducible synthetic corpus generator (`corpus/generate_samples.py`) and CI workflow across Ubuntu/Windows × Python 3.10/3.12.

# Contributing to DocFence

Thank you for helping make document ingestion safer for AI systems! DocFence is designed around small, self-contained plugins so new contributors can land a high-impact PR cleanly.

## Easy Ways to Contribute

Check open [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) tasks, or pick a plugin slot below:

1. **Add a Format Parser** (`src/docfence/parsers/<format>_parser.py`):
   - Subclass `DocumentParser` in `src/docfence/parsers/base.py`.
   - Register it in `src/docfence/registry.py`.
   - Add unit tests in `tests/` covering both hidden payloads and a benign zero-FP control.
   - Great starter formats: `.xlsx`, `.pptx`, `.odt`/`.ods`, `.epub`, `.tex`, `.rtf`, safe `.zip`/`.tar.gz` archives. (Already implemented in v0.1: `.pdf`, `.html`, `.docx`, `.md`, `.svg`, `.png`/`.jpg`/`.jpeg`/`.webp` metadata, `.eml`, plain text.)
2. **Add a Cross-Format Stealth Detector** (`src/docfence/detectors/<name>.py`):
   - Subclass `StealthDetector` in `src/docfence/detectors/base.py`.
   - Register it in `src/docfence/registry.py`.
   - Great starter detectors: UTS #39 homoglyphs/confusables, obfuscated Base64/Hex/ROT13 directives, Chinese prompt-injection heuristics.
3. **Expand the Benchmark & Zero-FP Corpus** (`corpus/`):
   - Add synthetic hidden-injection generators or benign complex-layout controls (multi-column academic PDFs, scanned OCR PDFs, dark-banner brochures, `.sr-only` accessibility HTML) so false positives stay at zero.

## Development Workflow

```bash
uv sync --extra dev
uv run ruff check src tests corpus
uv run pytest
```

The plugin registry contract suite (`tests/test_registry_contract.py`) runs automatically in CI to check unique plugin names, extension normalization/conflicts, and empty-document detector safety. Please keep commits atomic and include tests for every new rule or parser.

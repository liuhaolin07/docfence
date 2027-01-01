# DocFence Roadmap & `good first issue` Backlog

DocFence follows a plug-and-play architecture where each document format parser, stealth detector, and benign regression fixture lives in an isolated module.

## Milestones

- **v0.1.0 (Shipped — 2026-12-30)** — Core engine, PDF Differential Rendering Visibility Proof + OCR benign guard + layout-artifact severity calibration, HTML/DOM/ARIA, DOCX, Markdown, SVG/PNG/JPEG/WebP metadata, RFC-5322 `.eml` multipart divergence, Unicode Tag / GlassWorm / Bidi detectors, X-Ray PNG & HTML reports, SARIF 2.1.0, CLI & Python SDK.
- **v0.2.0 (Shipped to PyPI — 2026-12-31)** — Authorized defensive canary embed/verify tool (33 vectors across 10 format keys), reproducible 100-paper / 2,574-page arXiv ablation benchmark, plugin registry contract tests, composite GitHub Action & `.pre-commit-hooks.yaml` (`#19`, thanks `@SuNeK9`), Windows+Linux demo CI, and PyPI OIDC Trusted Publishing workflow.
- **v0.3.0 (Shipped to PyPI — 2027-01-01)** — Zero-dependency `.xlsx` (`#22`) & `.pptx` (`#23`) stealth parsers, cross-format Base64/Hex/URL/ROT13 obfuscated directive detector (`#24`), expanded HTML/CSS stealth heuristics (`#25`), and Unicode homoglyph / mixed-script confusable detector (`#26`).
- **v0.4.0 (Prepared — 2027-01-01)** — Zero-dependency stdio MCP server (`docfence mcp`, `#28`) and safe recursive archive scanner (`.zip`/`.tar*`, `#29`).
- **v0.5.0 (Target: Q1 2027)** — Remaining community parsers (`.odt`/`.ods`, `.epub`, `.tex`, `.rtf`), optional LangChain/LlamaIndex safe loaders, Chinese prompt-injection heuristics & `README_ZH.md`.

## Open `good first issue` Tasks

Browse the live backlog on [GitHub Issues](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) (`#5`, `#7`–`#10`, `#15`, `#16`):

- **Parsers**: `.odt`/`.ods` (`#7`), `.epub` (`#8`), `.tex` (`#9`), `.rtf` (`#10`)
- **Docs & Heuristics**: Chinese prompt-injection heuristics + `README_ZH.md` (`#16`)
- **Integrations**: LangChain/LlamaIndex loaders (`#15`)
- **Corpus**: complex multi-column & dark-theme zero-FP regression fixtures (`#5`)

# DocFence Roadmap & `good first issue` Backlog

DocFence follows a plug-and-play architecture where each document format parser, stealth detector, and benign regression fixture lives in an isolated module.

## Milestones

- **v0.1.0 (Shipped — 2026-12-30)** — Core engine, PDF Differential Rendering Visibility Proof + OCR benign guard + layout-artifact severity calibration, HTML/DOM/ARIA, DOCX, Markdown, SVG/PNG/JPEG/WebP metadata, RFC-5322 `.eml` multipart divergence, Unicode Tag / GlassWorm / Bidi detectors, X-Ray PNG & HTML reports, SARIF 2.1.0, CLI & Python SDK.
- **v0.2.0 (Prepared — 2026-12-31)** — Authorized defensive canary embed/verify tool (33 vectors across 10 format keys), reproducible 100-paper / 2,574-page arXiv ablation benchmark, plugin registry contract tests, Windows+Linux demo CI, and PyPI OIDC Trusted Publishing workflow.
- **v0.3.0 (Target: Jan–Feb 2027)** — Community format parsers (`.xlsx`, `.pptx`, `.odt`/`.ods`, `.epub`, `.tex`, `.rtf`, safe archives), UTS #39 homoglyphs & obfuscated payload detectors, composite GitHub Action & `.pre-commit-hooks.yaml`, optional MCP server & LangChain/LlamaIndex loaders, Chinese heuristics & `README_ZH.md`.

## Open `good first issue` Tasks

Browse the live backlog on [GitHub Issues](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) (`#1`–`#5` and `#7`–`#16`):

- **Parsers**: `.xlsx` (`#1`), `.pptx` (`#2`), `.odt`/`.ods` (`#7`), `.epub` (`#8`), `.tex` (`#9`), `.rtf` (`#10`), safe `.zip`/`.tar.gz` archives (`#11`), expanded HTML/CSS hiding rules (`#13`)
- **Detectors**: UTS #39 homoglyphs (`#3`), Base64/Hex/URL/ROT13 obfuscated directives (`#12`), Chinese prompt-injection heuristics + `README_ZH.md` (`#16`)
- **Integrations & CI**: MCP server (`#4`), composite GitHub Action + `.pre-commit-hooks.yaml` (`#14`), LangChain/LlamaIndex loaders (`#15`)
- **Corpus**: complex multi-column & dark-theme zero-FP regression fixtures (`#5`)

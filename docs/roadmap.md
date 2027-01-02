# DocFence Roadmap & Contributor Backlog

DocFence follows a plug-and-play architecture where each document format parser, stealth detector, and benign regression fixture lives in an isolated module.

> **Have feedback on `v0.7.0 → v1.0.0` priorities?** Share your thoughts in our pinned RFC **[#56 — Roadmap & Design Feedback](https://github.com/liuhaolin07/docfence/issues/56)** or [GitHub Discussions](https://github.com/liuhaolin07/docfence/discussions)!

## Shipped Milestones

- **v0.1.0 (2026-12-30)** — Core engine, PDF Differential Rendering Visibility Proof + OCR benign guard + layout-artifact severity calibration, HTML/DOM/ARIA, DOCX, Markdown, SVG/PNG/JPEG/WebP metadata, RFC-5322 `.eml` multipart divergence, Unicode Tag / GlassWorm / Bidi detectors, X-Ray PNG & HTML reports, SARIF 2.1.0, CLI & Python SDK.
- **v0.2.0 (2026-12-31, PyPI)** — Authorized defensive canary embed/verify tool (33 vectors across 10 format keys), reproducible 100-paper / 2,574-page arXiv ablation benchmark, plugin registry contract tests, composite GitHub Action & `.pre-commit-hooks.yaml` (`#19`, thanks `@SuNeK9`), Windows+Linux demo CI, and PyPI OIDC Trusted Publishing.
- **v0.3.0 (2027-01-01, PyPI)** — Zero-dependency `.xlsx` (`#22`) & `.pptx` (`#23`) stealth parsers, cross-format Base64/Hex/URL/ROT13 obfuscated directive detector (`#24`), expanded HTML/CSS stealth heuristics (`#25`), and Unicode homoglyph / mixed-script confusable detector (`#26`).
- **v0.4.0 – v0.4.1 (2027-01-01, PyPI)** — Zero-dependency stdio MCP server (`docfence mcp`, `#28`), safe recursive archive scanner (`.zip`/`.tar*`, `#29`), and real-world GitHub repo accuracy fixes (Markdown code-span masking, non-directive comment calibration, encrypted PDF skip, JPEG sub-IFD `UserComment`, math confusable guard, `#31`).
- **v0.5.0 (2027-01-01, PyPI)** — Declarative `.docfence.toml`/`.json` policy engine, SHA-256 baseline suppression, recursive `docfence scan-dir` (`#43`), cross-format ablation benchmark (`#33`), bounded 2-pass obfuscation decoding, and expanded Chinese paraphrase heuristics (`#34`).
- **v0.6.0 (2027-01-01, PyPI)** — Calendar invite (`.ics`) stealth parser (`#44`, thanks `@SaltGardenia`), CI & editor setup cookbook (`#45`, thanks `@hamim7xa-eng`), expanded **28-vector / 12-control ablation with LOO & 6/6 policy/baseline/`scan-dir` checks**, single-pass RFC-5545 unescaping, anchored `allow_paths` matching, structural alert preservation (`DF-ARCH-001`, `DF-UNI-003`), and `.pre-commit-hooks.yaml` format expansion (`#47`).
- **v0.7.0 (2027-01-02, PyPI)** — Massive community wave (`#58`, `#59` `@rajatkolhapure`, `#66` `@Sinchu-xD`, `#67`–`#89` `@hcyinnn`): 9 new parsers (YAML/TOML/JSON config, CSV/TSV, LaTeX, RTF, XML/RSS/Atom, `.mbox`, `.ipynb`, `.epub`, `.odt`/`.ods`), embedded Office media recursion, EN/ZH/JA/KO heuristics, NFKC & CSS `content:`, homoglyph URL spoofing, spaced/leet/Morse obfuscation, `docfence init`, MCP `docfence_scan_dir`, 14-format / 40-vector canary, optional LangChain/LlamaIndex & FastAPI sidecar, `docs/README_ZH.md`, DOCX dark-shading FP guard, and PDF off-page/math calibration (**205 passed, 3 skipped**).

## Planned Focus (`v0.8.0 → v1.0.0`)

- **Open Feedback Thread**: [#56](https://github.com/liuhaolin07/docfence/issues/56) (`question`, `help wanted`)
- **Bench & Eval**: `ConfigParser` ablation cases (`#64`, claimed by `@Gon270`), adding the 8 new v0.7 parsers to cross-format ablation, and real-world LaTeX / Jupyter zero-FP regression suite
- **Parsers & Hardening**: AsciiDoc / reStructuredText, email attachment recursion (`.eml`/`.mbox`), PDF XMP XML & incremental-update inspection
- **Detectors & CLI/Integrations**: FR/DE/ES directive heuristics, `docfence explain <RULE_ID>`, and `Dockerfile` / `docker-compose` sidecar recipe

Browse all open [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) and [`help wanted`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) tasks on GitHub!

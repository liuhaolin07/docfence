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
- **v0.7.0 – v0.7.3 (2027-01-02, PyPI)** — Massive community wave (`#58`–`#89`: 9 new parsers, JA/KO, NFKC/CSS `content:`, link spoofing, spaced/leet/Morse, `docfence init`, MCP `docfence_scan_dir`, 14-format/40-vector canary, optional LangChain/LlamaIndex/FastAPI, DOCX dark-shading guard, PDF calibration) followed by real-repo stress fixes (`v0.7.1`: `11→0 CRITICAL` FPs, `14/14` probes) and two audit hardening rounds (`v0.7.2`–`v0.7.3`: 40-ext Action & 8/8 archive parity, relative-path baselines, `--strict`, encrypted-PDF accounting, emoji/Persian-safe sanitization, streamlined README).
- **v0.8.2 (2027-01-02, PyPI)** — Round-3 workbench hardening: compound archive uploads (`.tar.gz`/`.tar.bz2`/`.tar.xz`), sanitized export filenames, on-demand alerted pages >8, `NOT SCANNED` encrypted PDF UX, 12k-char truncation notice, single-pass `scan_parsed()`, and real scanned-image + `3 Tr` OCR layer in `paper_ocr_tiny`.
- **v0.8.1 (2027-01-02, PyPI)** — Workbench UX polish (inline invisible-char diff placeholders, dynamic non-PDF panel labels/cursors) and live `docfence ui` README hero screenshot.
- **v0.8.0 (2027-01-02, PyPI)** — Local Visual X-Ray Workbench MVP (`docfence ui`): drag-and-drop PDF/docs, dual-pane Human vs. X-Ray view, click-to-highlight bboxes, raw vs. sanitized diff, 1-click `.txt`/JSON/SARIF/HTML downloads, and 3 zero-upload built-in demos.
- **Unpublished `main` (`8f8fbac`, queued for next release)** — Rotated PDF display/unrotated coordinate alignment (`#113` / `#115`), Markdown visible inline HTML preservation (`#117` / `#120`), Markdown `DF-MD-002` SARIF source-line mapping (`#119` / `#121`, thanks `@Dileepreddy93`), benign LaTeX/Jupyter regression suite (`#98` / `#111`, thanks `@omkhade75`), and **portable `v2` shared baselines (`#118` / `#122`, thanks `@Dileepreddy93` — note: legacy `v1` baselines require regeneration via `--write-baseline`)**.

## Planned Focus (`v0.9.0 → v1.0.0`)

- **Open Feedback Thread**: [#56](https://github.com/liuhaolin07/docfence/issues/56) (`question`, `help wanted`)
- **Strategy (50/50 dual-track with VulnGate)**: we have **stopped proactively stacking niche document format parsers**. Core effort goes into correctness, coverage honesty, real ingestion integration, and reproducible utility benchmarks.
- **P0 Correctness & Coverage**:
  - [#126](https://github.com/liuhaolin07/docfence/issues/126) — Unified scan coverage & provenance metadata (incl. nested ZIP depth-limit skip regression)
  - [#114](https://github.com/liuhaolin07/docfence/issues/114) / PR `#116` — Unreadable `.ipynb`/`.epub`/`.odt`/`.ods` handling (pending workbench `ui.html` polish)
  - [#123](https://github.com/liuhaolin07/docfence/issues/123) / PR `#124` — Explicit `NOT SCANNED` handling for password-protected ZIP entries
- **Core Technical Depth & Evaluation**:
  - [#102](https://github.com/liuhaolin07/docfence/issues/102) — Multi-resolution differential rendering & local contrast scoring
  - [#103](https://github.com/liuhaolin07/docfence/issues/103) — OCR vs. PDF text-layer alignment
  - [#104](https://github.com/liuhaolin07/docfence/issues/104) — End-to-end 4-arm RAG utility benchmark (ASR, TCR, FPR, Content Retention, P95 latency)
  - [#125](https://github.com/liuhaolin07/docfence/issues/125) — Opt-in **MarkItDown** pre-ingestion wrapper with reproducible content-retention and latency comparison (Docling deferred as follow-up)
- **Deferred / Not Yet Scheduled**: per-file timeout / subprocess isolation / incremental cache (to be split and evaluated separately); dynamic `entry_points` plugin discovery (deferred).
- **Community Backlog (`good first issue` / `help wanted`)**: `ConfigParser` ablation (`#64`), v0.7 parser ablation (`#91`), `.eml`/`.mbox` attachment recursion (`#93`), PDF XMP inspection (`#94`), and additional format/language extensions (`#92`, `#95`, `#96`, `#97`)

Browse all open [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) and [`help wanted`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) tasks on GitHub!

# Changelog

All notable changes to DocFence are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.8.2] - 2027-01-02

### Fixed
- **Compound archive extensions on HTTP upload** (`src/docfence/server.py`): `_safe_suffix()` now preserves `.tar.gz`, `.tar.bz2`, and `.tar.xz` using shared `_COMPOUND_EXTS` so uploaded `.tar.gz` bundles parse as archives instead of plain text.
- **Exported report filenames** (`src/docfence/workbench.py`, `src/docfence/server.py`): rewrote `report.source_path` to the sanitized original basename before exporting JSON, SARIF, and HTML reports (eliminating random temp filenames in downloads).
- **On-demand rendering of alerted pages beyond page 8** (`src/docfence/workbench.py`): renders the first 8 pages plus all alerted pages (up to 20 total rendered pages) and reports `rendered_page_count` vs. `page_count` in the UI toolbar.
- **Explicit `NOT SCANNED` state for encrypted PDFs** (`src/docfence/workbench.py`, `src/docfence/ui.html`): surfaces `scan_status: "not_scanned"`, an amber warning pill/banner, and accurate empty-findings text instead of appearing clean (`INFO`).
- **Diff preview truncation notice** (`src/docfence/workbench.py`, `src/docfence/ui.html`): exposes `diff_truncated`, `raw_text_length`, and `sanitized_text_length`, displaying a warning banner whenever documents exceed the 12,000-character preview cap.
- **Single-pass parsing in workbench** (`src/docfence/engine.py`, `src/docfence/workbench.py`): added `scan_parsed()` so `build_ui_payload()` parses each uploaded file once instead of twice.
- **Real scanned background + `3 Tr` OCR layer in `paper_ocr_tiny` demo** (`src/docfence/workbench.py`): replaced plain vector text with a full-page raster paper image plus genuine `render_mode=3` searchable OCR text so the demo genuinely exercises and logs the benign OCR guard while still flagging tiny and off-page payloads.

## [0.8.1] - 2027-01-02

### Improved
- **Workbench non-PDF UX polish (`docfence ui`)** (`src/docfence/workbench.py`, `src/docfence/ui.html`):
  - Annotated stripped invisible Unicode Tag, Bidi control, and anomalous zero-width cluster runs with inline display-only placeholders (e.g. `[52 Unicode Tag chars]`) in the diff view without altering `sanitized_text` or downloaded clean output; legitimate emoji ZWJ and Persian/Indic ZWNJ remain untouched.
  - Dynamically switched panel headings and alert-card clickability when scanning non-PDF documents (showing `Text Diff & Sanitization Preview` / `Findings` instead of PDF-specific X-Ray wording and removing misleading pointer cursor on non-clickable cards).
- **README hero screenshot**: added `docs/assets/workbench_demo.png` showing the live `docfence ui` Resume PDF dual-pane X-Ray comparison, highlighted bounding box, and sanitized text diff.

## [0.8.0] - 2027-01-02

### Added
- **Local Visual X-Ray Workbench (`docfence ui`)** (`src/docfence/workbench.py`, `src/docfence/ui.html`, `src/docfence/server.py`, `src/docfence/cli.py`):
  - One-command local web UI (`pip install "docfence[server]"` then `docfence ui`) reusing FastAPI and DocFence's deterministic engine with zero external CDNs, no database, and no cloud uploads.
  - Strictly scoped 6-feature MVP: drag-and-drop file scanning (PDF + all 40 extensions, max 10 MiB), side-by-side Human View vs. X-Ray page viewer, click-to-highlight alert bounding boxes, raw vs. sanitized text diff view, one-click downloads (clean `.txt`, JSON, SARIF 2.1.0, HTML report), and **3 built-in zero-upload demos** (`resume_stealth`, `paper_ocr_tiny`, `html_css_unicode`).
  - Added endpoints `GET /`, `GET /api/demos`, `POST /api/demo/{demo_id}`, and `POST /api/scan-ui` while preserving `/healthz` and `/scan`.
  - Added default-CI tests in `tests/test_workbench.py` (no FastAPI required) and endpoint tests in `tests/test_server.py`.

### Fixed
- **HTTP `/scan` JSON payload** (`src/docfence/server.py`): included `sanitized_text` in non-SARIF `/scan` responses (fixing `tests/test_server.py` when run with the `server` extra while keeping `ScanReport.to_dict()` compact for CLI JSON output).
- **Packaging `ui.html`** (`.gitignore`, `pyproject.toml`): negated `*.html` for `src/docfence/ui.html` and added explicit hatchling wheel `force-include` and sdist `include` rules so the workbench asset ships inside both wheels and sdists.

## [0.7.3] - 2027-01-02

### Fixed
- **Unified baseline root across `init --with-baseline`, `scan-dir`, and single-file `scan`** (`src/docfence/cli.py`): passes `base_dir=target_dir` in `init --with-baseline` and `base_dir=args.baseline.resolve().parent` in `scan` so nested paths match consistently across all entrypoints.
- **Compound archive support across Action & pre-commit** (`src/docfence/scanner.py`, `src/docfence/_batch.py`, `.pre-commit-hooks.yaml`): added shared `is_supported_path()` so GitHub Action matches `.tar.gz`, `.tar.bz2`, `.tar.xz` alongside registry extensions, added `tbz2|txz` to `.pre-commit-hooks.yaml`, and upgraded `tests/test_batch.py` to verify all 8 archive formats end-to-end.
- **Strict exit-code priority** (`src/docfence/cli.py`): under `scan-dir --strict`, parse errors (`2`) take precedence over threshold findings (`1`).

### Changed
- **Streamlined `README.md`** and migrated the full format matrix, evaluation tables, and integration details to `docs/formats-and-benchmarks.md`.

## [0.7.2] - 2027-01-02

### Fixed
- **Single-source Action extension list** (`src/docfence/_batch.py`): derived `DOCUMENTS` directly from `default_registry().parsers` (all 40 extensions, replacing the stale 15-extension hardcoded set), with a contract assertion in `tests/test_batch.py`.
- **Relative-path baseline fingerprints** (`src/docfence/policy.py`, `src/docfence/scanner.py`, `src/docfence/cli.py`): `finding_fingerprint()`, `write_baseline()`, and `filter_by_baseline()` now scope fingerprints by project-relative path when `base_dir` is provided so identical filenames in different folders no longer suppress each other.
- **Explicit parse-error & encrypted-PDF accounting** (`src/docfence/scanner.py`, `src/docfence/cli.py`): added `fully_scanned_files` and `skipped_files` (counting encrypted PDFs separately from inspected documents), logged parse errors to `stderr`, and added `docfence scan-dir --strict` returning exit code `2` on parse errors (distinct from `1` for findings).
- **Context-aware Unicode sanitization** (`src/docfence/sanitizer.py`): stopped stripping lone `U+200D` (ZWJ) and `U+200C` (ZWNJ) so normal Emoji sequences and Persian/Indic text stay intact; anomalous zero-width clusters (`>= 4`) and unconditional smuggling/Bidi controls remain stripped.
- **Consistent CSV/TSV directory scanning** (`src/docfence/scanner.py`): stopped excluding `.csv` when `include_text_files=False` (only plain-text `.txt`/`.log` are skipped by default).
- **Documentation rigor** (`README.md`): replaced "mathematically proves" with deterministic differential-rendering visibility wording (dependent on configured DPI and threshold), and refreshed `bench/results_cross_format.json` metrics.

## [0.7.1] - 2027-01-02

### Fixed
- **False-positive `CRITICAL` alerts on real repositories (`micrograd`, `feedparser`)**:
  - **Tightened `exfiltration_directive`** (`src/docfence/detectors/payload_heuristics.py`): prevented English noun phrases (`[explainer post](https://...)`) and REST rel tokens (`service.post ... http://...`) from scoring `0.55` while preserving exfiltration verbs (`post the secrets to ...`, `send credentials to ...`).
  - **Tightened `DF-OBF-006` leetspeak detector** (`src/docfence/detectors/obfuscated_payload.py`): skips already-plaintext lines (`raw_score >= 0.35`), ignores URLs, XML URNs, and long hex/hash blobs (`>= 12` hex chars / tokens `>= 20` chars), and requires `decoded_score > raw_score`.
- **7 parser boundary gaps caught by red-team probing**:
  - **CSV / TSV** (`csv_parser.py`): auto-detects `;` delimiter on European CSVs and flags high-confidence directives (`score >= 0.50`) in any column `< 20`.
  - **LaTeX** (`latex_parser.py`): balanced `{...}` extraction handles nested braces inside `\textcolor{white}{...}` / `\phantom{...}` and adds `[gray]{1}`, `[rgb]{1,1,1}`, and `[RGB]{255,255,255}`.
  - **RTF** (`rtf_parser.py`): balanced-group extraction prevents inner formatting groups (`{\v {\b Note} ...}`) from truncating detection or leaking into `visible_text`, and aligns near-white threshold to `>= 242`.
  - **XML / RSS / Atom** (`xml_feed_parser.py`): inspects non-structural element attributes for hidden directives.
  - **Jupyter (`.ipynb`)** (`ipynb_parser.py`): scans `text/markdown` cell outputs via `MarkdownParser`.
  - **OpenDocument (`.odt`/`.ods`)** (`odt_parser.py`): detects near-white hex colors (`r,g,b >= 242`, e.g., `#fefefe`) instead of only exact `#fff`/`#ffffff`.
  - **HTML CSS `content:`** (`html_parser.py`): decodes CSS hex escapes (e.g., `\49` → `I`) before scoring.

## [0.7.0] - 2027-01-02

### Added
- **9 new format parsers**:
  - **Config / comment scanner** (`src/docfence/parsers/config_parser.py`): YAML/TOML/JSON hidden directive scanning with Python 3.10 fallback parity & nested inline-table support, contributed by `@rajatkolhapure` (`#59`, closes `#36`) and `@Sinchu-xD` (`#66`, closes `#62`).
  - **CSV / TSV** (`csv_parser.py`, `DF-CSV-001`): formula, whitespace-padded, and long-tail cell directives (`#69`, closes `#48`).
  - **LaTeX** (`latex_parser.py`, `DF-TEX-001`): `%` comments and invisible macros (`\phantom`, `\textcolor{white}`, `\fontsize{0}`, `\tiny`, `\iffalse`, `\pdfcomment`) (`#68`).
  - **RTF** (`rtf_parser.py`, `DF-RTF-001`): hidden `\v`, tiny `\fs0`–`\fs2`, white color-table `\cfN`, and `\info` metadata (`#70`).
  - **XML / RSS / Atom** (`xml_feed_parser.py`, `DF-XML-001`): comments, CDATA/HTML hidden tags, and XXE/DOCTYPE rejection (`#71`, closes `#61`).
  - **Unix mailbox (`.mbox`)** (`mbox_parser.py`): multi-message scanning reusing `EmlParser` with Windows temp-file cleanup (`#72`, closes `#60`).
  - **Jupyter Notebook (`.ipynb`)** (`ipynb_parser.py`, `DF-IPYNB-001`): notebook/cell metadata and HTML output scanning (`#73`).
  - **EPUB** (`epub_parser.py`, `DF-EPUB-001`): XHTML/OPF metadata scanning with zip-slip and size guards (`#74`).
  - **OpenDocument (`.odt` / `.ods`)** (`odt_parser.py`, `DF-ODT-001`): hidden style, annotation, and meta inspection with case-insensitive DTD/ENTITY guards (`#75`).
  - **Embedded Office media recursion** (`image_svg_parser.py`, `docx`/`xlsx`/`pptx`): bounded scanning of embedded PNG/JPEG/WebP/SVG assets (`#88`, closes `#50`).
- **Expanded detectors & multilingual heuristics**:
  - **Japanese & Korean prompt-injection heuristics** (`payload_heuristics.py`, `#83`, closes `#40`).
  - **Spaced-character, leetspeak, and Morse obfuscation checks** (`DF-OBF-005`/`006`/`007`, `#79`, closes `#41`).
  - **Unicode NFKC normalization & CSS `content:` generated-content checks** (`DF-UNI-005`, `DF-HTML-004`, `#81`, closes `#49`).
  - **Homoglyph URL & link-title/URI spoofing checks** (`DF-HTML-005`/`006`, `DF-MD-003`/`004`/`005`, `#82`, closes `#63`).
- **CLI, MCP, Canary & optional ecosystem integrations**:
  - **`docfence init`** (`cli.py`): scaffolds `.docfence.toml`/`.json` policy and optional baseline (`#77`, closes `#52`).
  - **MCP `docfence_scan_dir`** (`mcp_server.py`): directory scanning with policy, baseline, and `--allow-root` sandboxing (`#80`, closes `#54`).
  - **Canary expansion** (`canary.py`): adds `.xlsx`, `.pptx`, `.ics`, and `.zip` (now **14 format keys / 40 vectors**) (`#85`, closes `#53`).
  - **Optional LangChain & LlamaIndex loaders** (`docfence[langchain]`, `docfence[llamaindex]`, `src/docfence/integrations/__init__.py`) (`#76`).
  - **Optional FastAPI HTTP sidecar** (`docfence[server]`, `src/docfence/server.py`, `docs/server.md`) (`#78`, closes `#38`).
- **Docs & evaluation suites**:
  - GitHub PR/Issue comment scanner workflow recipe, contributed by `@Hongchen11` (`#58`, closes `#55`).
  - Expanded `.github/PULL_REQUEST_TEMPLATE.md` (`#67`, closes `#65`).
  - Chinese documentation (`docs/README_ZH.md`) and benign Chinese resume corpus (`#84`), complex-layout zero-FP corpus (`#86`), and benign enterprise Office dark-theme regression fixtures (`#87`, closes `#42`), all contributed by `@hcyinnn`.
  - Expanded `.pre-commit-hooks.yaml` format coverage for all new v0.7 formats.

### Fixed
- **DOCX dark-shading white-text FP guard** (`src/docfence/parsers/docx_parser.py`): checks `w:shd w:fill` luminance on table cells, paragraphs, and runs so legitimate white text on dark fills (e.g. `#1F3864`) is not flagged `DF-DOCX-002` (while preserving `w:vanish` and tiny-font checks) (`#87`).
- **PDF off-page deduplication & low-opacity math calibration** (`src/docfence/parsers/pdf_parser.py`): collapses contiguous repeated benign off-page labels into a single finding with `repeat_count` and downgrades short math-only low-opacity overlays to `LOW`, leaving encrypted early return untouched (`#89`, closes `#51`).
- **Canary `.pptx` `sldSz` bounds & `.ics` CRLF formatting** (`src/docfence/canary.py`, `tests/test_canary.py`, `#85`).
- **Windows temp-file handle closure in `MboxParser`** (`#72`).
- **Link-spoofing `_TOKEN_RE` quote escape & `OdtParser` case-insensitive DTD/ENTITY check** (`#82`, `#75`).

## [0.6.0] - 2027-01-01

### Added
- **Calendar invite parser** (`src/docfence/parsers/ics_parser.py`): supports `.ics`, unfolds RFC-5545 continuation lines and unescapes text escapes, then reports directives carried by non-visible properties (`X-*`, `COMMENT`, or attendee/organizer `CN` parameters) or hidden inside HTML `DESCRIPTION` / `X-ALT-DESC` (`DF-ICS-001`, `DF-ICS-002`), contributed by `@SaltGardenia` (`#44`, closes `#37`).
- **CI & editor setup cookbook** (`docs/ci-and-editor-guide.md`): step-by-step GitHub Code Scanning, VS Code SARIF Viewer, pre-commit, and `.docfence.toml` policy guide, contributed by `@hamim7xa-eng` (`#45`, closes `#39`); updated pinned snippets to `v0.6.0`.
- **Expanded 28-vector / 12-control ablation benchmark with LOO & policy checks** (`bench/run_cross_format_ablation.py`, `bench/results_cross_format.json`): adds 4 `.ics` attack vectors, 2 benign `.ics` controls, Leave-One-Out (LOO) layer ablation (every detector layer carries positive marginal value), 6/6 policy/baseline/`scan-dir` requirements checks, and 3 new stress probes (9/9 attacks caught, 3/3 controls clean).
- **Pre-commit hook format coverage** (`.pre-commit-hooks.yaml`): added `.ics`, `.xlsx`, `.pptx`, `.zip`, `.tar`, `.tgz`, `.tar.gz`, `.tar.bz2`, and `.tar.xz`.

### Fixed
- **Single-pass RFC-5545 unescaping** (`src/docfence/parsers/ics_parser.py`): prevented `\\n` (e.g., Windows paths like `C:\\new\\notes`) from being corrupted into literal backslash + newline.
- **Anchored `allow_paths` matching** (`src/docfence/policy.py`, `src/docfence/scanner.py`): removed the suffix-matching loophole that let `sub/docs/readme.md` match `docs/readme.md` and added `base_dir` relativization in `scan_directory()`.
- **Structural security alert preservation under `min_directive_score`** (`src/docfence/policy.py`): preserved `ARCHIVE_UNSAFE_ENTRY` (`DF-ARCH-001` zip-slip) and `UNICODE_BIDI_OVERRIDE` (`DF-UNI-003` Trojan Source) when `min_directive_score > 0.0` (explicit `disabled_rules` still controls them).

## [0.5.0] - 2027-01-01

### Added
- **Declarative policy engine** (`src/docfence/policy.py`): auto-discovers `.docfence.toml` (stdlib `tomllib` on Python 3.11+ with zero-dep fallback parser for Python 3.10) or `.docfence.json`, supporting `fail_on`, `disabled_rules`, `min_directive_score`, `allow_paths`, `ignore_dirs`, and `custom_patterns` (`HiddenReason.POLICY_CUSTOM_PATTERN`) (`#43`).
- **SHA-256 baseline suppression**: `--baseline` / `--write-baseline` on `scan` and `scan-dir` suppress accepted existing findings via stable fingerprints while failing on new risks (`#43`).
- **Recursive directory scanner (`docfence scan-dir`)** (`src/docfence/scanner.py`): deterministic sorted directory scanning with deduplicated combined SARIF 2.1.0, standalone HTML summary dashboard, and JSON output; exported `scan_directory`, `DocFencePolicy`, `load_policy`, `apply_policy`, `load_baseline`, and `write_baseline` from `docfence` (`#43`).
- **Cross-format component ablation benchmark** (`bench/run_cross_format_ablation.py`, `bench/results_cross_format.json`): progressive `L0`–`L4` detector ablation (`12/24 → 24/24` recall, `0/10` benign FP), real-world GitHub 405-file LOO FP-guard ablation, and 6/6 stress probes (`#33`, `#34`).
- **Bounded 2-pass obfuscation decoding & separator-tolerant hex** (`src/docfence/detectors/obfuscated_payload.py`): catches `base64+base64`, `base64+rot13`, `hex+base64`, and space/colon/comma-separated hex (`hex_spaced`) (`#34`).
- **Expanded Chinese paraphrase heuristics** (`src/docfence/detectors/payload_heuristics.py`): catches natural Chinese override/roleplay/exfiltration/ranking manipulation directives with zero false positives on benign Chinese resume controls (`#34`).

### Fixed
- **Unpadded Base64URL evasion** (`src/docfence/detectors/obfuscated_payload.py`): allows unpadded `urlsafe` Base64 tokens without `-`/`_` characters when `len % 4 != 0` and decoded UTF-8 scores `>= 0.35` (`#33`).

## [0.4.1] - 2027-01-01

### Fixed
- **Markdown code-span masking** (`src/docfence/parsers/markdown_parser.py`): masks fenced code blocks and inline backtick spans while preserving offsets before running `DF-MD-001`, `DF-MD-002`, and inline hidden HTML checks, eliminating `CRITICAL` false positives on HTML examples inside READMEs and docs (including DocFence's own `README.md`) (`#31`).
- **Non-directive comment severity calibration** (`markdown_parser.py`, `html_parser.py`): downgrades lengthy (`>= 120` chars) HTML/Markdown comments with `directive_score == 0.0` from `MEDIUM` to `LOW`, clearing benign PR/issue template noise while preserving `CRITICAL`/`MEDIUM` for directive-bearing payloads (`#31`).
- **Graceful encrypted PDF handling** (`src/docfence/parsers/pdf_parser.py`): checks `doc.is_encrypted` / `doc.needs_pass` and returns a clean `ParsedDocument` with a `benign_notes` entry instead of crashing with `ValueError: document closed or encrypted` (`#31`).
- **JPEG raw EXIF skipping & sub-IFD `UserComment` reading** (`src/docfence/parsers/image_svg_parser.py`): skips raw binary `exif`/`photoshop`/`adobe`/`raw profile*` entries in `img.info` and inspects Exif sub-IFD (`0x8769`) `UserComment` payloads (`#31`).
- **Homoglyph math/binary noise guard** (`src/docfence/detectors/unicode_confusables.py`): skips tokens containing ASCII control chars and requires `ascii_count + confusable_count >= 3`, eliminating 2-char math variable FPs (`Mχ`) while preserving real spoofing detection (`#31`).
- **Docs**: fixed stale `pre-commit` pin reference (`v0.2.0` → `v0.4.1`) in `README.md` (`#31`).

## [0.4.0] - 2027-01-01

### Added
- **Zero-dependency stdio MCP server** (`src/docfence/mcp_server.py`, `docfence mcp [--allow-root <dir>]`): exposes `docfence_scan_file`, `docfence_scan_text`, and `docfence_sanitize` over JSON-RPC 2.0 (`protocolVersion: 2024-11-05`) with optional `--allow-root` directory sandboxing (`#28`, closes `#4`).
- **Safe recursive archive scanner** (`src/docfence/parsers/archive_parser.py`): supports `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, and `.tar.xz` via flat temp writes (no raw path extraction), zip-slip/absolute-path/symlink/hardlink blocking (`DF-ARCH-001`), bounded reads defending against forged size headers, entry caps, and max nesting depth (`<= 2`) (`#29`, closes `#11`).

## [0.3.0] - 2027-01-01

### Added
- **Zero-dependency Excel (`.xlsx`) stealth parser** (`src/docfence/parsers/xlsx_parser.py`): detects `hidden`/`veryHidden` worksheets, hidden rows/columns, white/camouflaged/transparent/microscopic fonts (with dark solid-fill FP guard), cell/threaded comments (benign kept `LOW`), and `core.xml` metadata; includes zip-bomb & XXE guards (`#22`, closes `#1`).
- **Zero-dependency PowerPoint (`.pptx`) stealth parser** (`src/docfence/parsers/pptx_parser.py`): detects speaker notes (skipping `sldNum` placeholders), off-slide/zero-size/hidden shapes, white/camouflaged/transparent/microscopic (`< 2pt`) text runs (with dark solid-fill FP guard), slide comments, and `core.xml` metadata; includes zip-bomb & XXE guards (`#23`, closes `#2`).
- **Cross-format obfuscated directive detector** (`src/docfence/detectors/obfuscated_payload.py`): catches standard/URL-safe Base64 (skipping `data:image/...;base64,` URIs), continuous & `\xHH` hex, URL-encoded directives, and per-line ROT13 (stricter threshold, no plaintext duplication) (`#24`, closes `#12`).
- **Expanded HTML/CSS stealth heuristics** (`src/docfence/parsers/html_parser.py`): adds `clip-path`, `transform: scale(0)` / offscreen `translate`, order-independent `zero-box-overflow`, `color: transparent` / `rgba(..., 0)`, `filter: opacity(0)`, `line-height: 0`, negative `letter-spacing`, and `margin-left/top` offsets (`#25`, closes `#13`).
- **Unicode homoglyph & mixed-script confusable detector** (`src/docfence/detectors/unicode_confusables.py`): flags Cyrillic/Greek mixed-script evasion and fullwidth ASCII directives (`DF-UNI-005` `HIGH`/`CRITICAL`) and non-directive mixed-script words (`DF-UNI-006` `LOW`), keeping pure Cyrillic/Greek/CJK/English at zero false positives (`#26`, closes `#3`).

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

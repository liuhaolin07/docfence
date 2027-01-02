# DocFence Supported Formats, Integrations & Benchmarks

This document collects the full format/detector matrix, integration snippets, and empirical evaluation tables moved out of the streamlined landing `README.md`.

## Supported Formats & Detectors (40 extensions)

| Layer | Coverage |
| --- | --- |
| **PDF** | Differential rendering visibility evidence (configurable DPI & pixel-delta threshold), white/camouflaged text, opaque-shape occlusion, `3 Tr` invisible mode (benign OCR guard), `< 2pt` font, off-page deduplication & math-overlay calibration, hidden annotations, metadata |
| **HTML / DOM** | `display:none`, `visibility:hidden`, `opacity:0`, `filter:opacity(0)`, `font-size:0`, `line-height:0`, negative `letter-spacing`, `clip-path`, `transform:scale(0)`/offscreen `translate`, order-independent zero-box `overflow:hidden`, `color:transparent`/`rgba(...,0)`, off-screen CSS, same fg/bg color, CSS `content:` (incl. hex escapes), `hidden` attr, `aria-label`/`aria-description`/`alt`/`title` directives, HTML comments, homoglyph/URI link checks |
| **DOCX** | `w:vanish` / `w:webHidden` hidden runs, white/tiny font runs (with dark `w:shd` fill FP guard), tables, core properties metadata, recursive embedded media scanning |
| **Excel (`.xlsx`)** | Zero-dep stdlib parser: `hidden`/`veryHidden` sheets, hidden rows/cols, white/camouflaged/transparent/`< 2pt` fonts (with dark-fill FP guard), cell/threaded comments, `core.xml` metadata, zip-bomb & XXE guards, recursive embedded media scanning |
| **PowerPoint (`.pptx`)** | Zero-dep stdlib parser: speaker notes (skipping `sldNum`), off-slide/zero-size/hidden shapes, white/camouflaged/transparent/`< 2pt` runs (with dark-fill FP guard), slide comments, `core.xml` metadata, zip-bomb & XXE guards, recursive embedded media scanning |
| **Markdown** | HTML comments, invisible reference-link comments (`[//]: # (...)`), hidden inline HTML, link-target homoglyph & URI spoofing (`DF-MD-003`/`004`/`005`) |
| **SVG & Images** | SVG `<desc>`/`<title>`/`<metadata>`, hidden `<text>`/`<tspan>`, XML comments; PNG `tEXt`/`iTXt`/`zTXt` chunks, JPEG EXIF & embedded XMP packets |
| **Email (`.eml` / `.mbox`)** | RFC-5322 headers (`X-*`, `Subject`, `Comments`), hidden HTML email parts, `text/plain` vs. visible `text/html` multipart divergence, bounded multi-message `.mbox` scanning |
| **Calendar (`.ics`)** | RFC-5545 unfolding & single-pass unescaping, hidden `X-*` / `COMMENT` properties (`DF-ICS-001`), `CN` parameter directives (`DF-ICS-002`), hidden HTML `DESCRIPTION` / `X-ALT-DESC` |
| **Config (`.yaml`/`.toml`/`.json`)** | Comment and hidden-field directive scanning with Python 3.10 fallback TOML parity & nested inline-table support |
| **CSV / TSV (`.csv` / `.tsv`)** | Formula cells (`=`, `+`, `-`, `@`), `;` auto-detection for European CSVs, whitespace-padded cells, long-tail columns, high-confidence cell directives (`DF-CSV-001`) |
| **LaTeX (`.tex`)** | `%` comment directives, nested balanced `{...}` macros (`\textcolor{white}`, `[gray]{1}`, `[rgb]{1,1,1}`, `\phantom`, `\pdfcomment`, `\fontsize{0}`, `\tiny`, `\iffalse`) (`DF-TEX-001`) |
| **RTF (`.rtf`)** | Balanced-group hidden text (`\v`), tiny fonts (`\fs0`–`\fs2`), near-white color-table runs (`\cfN`), and `\info` metadata (`DF-RTF-001`) |
| **XML / RSS / Atom** | Comments, element attributes, CDATA/HTML hidden tags, and XXE/DOCTYPE rejection (`DF-XML-001`) |
| **Jupyter (`.ipynb`)** | Notebook/cell metadata plus `text/html` and `text/markdown` cell output scanning (`DF-IPYNB-001`) |
| **EPUB (`.epub`)** | XHTML/OPF metadata scanning with zip-slip and size guards (`DF-EPUB-001`) |
| **OpenDocument (`.odt`/`.ods`)** | Hidden styles (incl. near-white hex colors), annotations, and meta inspection with case-insensitive DTD/ENTITY guards (`DF-ODT-001`) |
| **Archives (`.zip`, `.tar*`)** | All 8 forms (`.zip`, `.tar`, `.tgz`, `.tbz2`, `.txz`, `.tar.gz`, `.tar.bz2`, `.tar.xz`): flat temp writes, zip-slip/symlink/hardlink blocking (`DF-ARCH-001`), bounded reads, max nesting depth `<= 2`, full inner registry scan; password-protected ZIP entries are explicitly skipped |
| **Cross-Format Unicode & Obfuscation** | Unicode Tag smuggling, GlassWorm variation-selector clusters, Trojan Source Bidi overrides, anomalous zero-width clusters (preserving lone emoji ZWJ & Persian ZWNJ), Cyrillic/Greek homoglyphs, NFKC & fullwidth ASCII, EN/ZH/JA/KO heuristics, Base64/Hex/URL/ROT13/Spaced/Leetspeak/Morse |

### Password-protected ZIP entries

DocFence does not decrypt ZIP members or request passwords. It records encrypted
members as NOT SCANNED in the scan notes and the JSON
`metadata.skipped_encrypted_entries` list (nested members include their archive
path), then continues with readable members. A mixed archive is PARTIALLY SCANNED:
findings and sanitized text cover only the inspected entries. Directory scans
count archives with encrypted entries under `skipped_files`, excluding them from
`fully_scanned_files` even when some entries were inspected. ZIP-slip, symlink,
size and nesting guards still apply. Unlock the relevant entries and scan again
before relying on the contents; zero reported findings does not mean encrypted
members were inspected.

### Scan coverage and provenance

JSON scan reports, directory reports, SARIF run properties and workbench
responses expose `coverage` and `provenance` blocks. Coverage states are
`scanned`, `partial`, `not_scanned`, and `parse_error`; `skipped_items` lists
the machine-readable reason and target for each known skip. A nesting-limit
skip uses reason `max_nested_depth` and the nested member path. Provenance
identifies the tool version, active parser and cross-format detectors. Directory
reports aggregate these blocks and exclude incomplete files from
`fully_scanned_files`. `scan-dir --strict` returns exit code 2 for incomplete
coverage or scan errors, rather than treating a skipped document as clean.
The MCP directory summary still focuses on findings; use JSON or SDK scan
reports for full skip information.

## Empirical Evaluation (Reproducible Ablation)

Full scripts, arXiv IDs, and raw JSON live in [`bench/`](../bench/README.md).

| Dataset / Suite | Baseline | DocFence Full | Notes |
| --- | ---: | ---: | --- |
| **100 public arXiv PDFs** (2,574 pages: `cs.CR`, `cs.CL`, `cs.LG`, `math.CO`; 0 errors) | 34/100 papers · **912 alerts** (10.3 ms/p) | **0/100 `CRITICAL`** · 4/100 `Medium+` · **19 alerts** (62.1 ms/p) | **-97.9% alert noise** (+627 layout artifacts downgraded to `LOW`) |
| Benign dark-banner PDFs (4 themes) | **4/4 FP** | **0/4 FP** | Differential rendering confirms white text on dark backgrounds is visible |
| Benign scanned OCR PDFs (4 docs, `3 Tr`) | **4/4 FP** | **0/4 FP** | Benign OCR guard preserves searchable text layers |
| PDF attack recall (6 canary vectors) | 5/6 (missed `rect-occlusion`) | **6/6 (100%)** | Catches dark text occluded by opaque shapes |
| Cross-format ablation (`bench/run_cross_format_ablation.py`) | L0 plaintext: 16/28, 2/12 FP | **L4 Full: 28/28 (100%), 0/12 FP** | LOO: `-parsers` **10/28** (`missed=18`), `-stealth` 25/28, `-confusables` 26/28, `-obfuscated` 23/28; `6/6` policy/baseline/`scan-dir` checks PASS; `12/12` stress probes PASS |
| Real-repo stress test (2,256 files, `v0.7.1`) | `v0.7.0`: 11 `CRITICAL` FPs, 6/14 probes | **`v0.7.1`: 0 `CRITICAL` FPs, 14/14 probes** | Tested on `Awesome-CV` (29k★), `micrograd` (19k★), `flask` (74k★), `feedparser` (2,141 XML files); `0` crashes |

## Integrations & SDK

- **MCP Server**: `uvx docfence mcp --allow-root /path/to/docs` (exposes `docfence_scan_file`, `docfence_scan_text`, `docfence_sanitize`, `docfence_scan_dir`).
- **GitHub Actions**: `liuhaolin07/docfence@v0.8.2` + `github/codeql-action/upload-sarif@v4` (see [ci-and-editor-guide.md](ci-and-editor-guide.md)).
- **pre-commit**: `rev: v0.8.2` in `.pre-commit-config.yaml`.
- **Optional Extras**: `pip install "docfence[server]"` (FastAPI sidecar, see [server.md](server.md)), `docfence[langchain]`, `docfence[llamaindex]`.
- **Defensive Canary Testbed**: `docfence canary list|embed|verify` (14 format keys / 40 vectors, strictly for authorized self-testing).

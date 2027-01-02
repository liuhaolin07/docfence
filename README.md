# DocFence

**Deterministic X-Ray scanner and sanitizer for hidden prompt injections in PDF, HTML/DOM, DOCX, SVG, image metadata, EML, Markdown, and Unicode — zero LLM required.**

[![PyPI](https://img.shields.io/pypi/v/docfence.svg)](https://pypi.org/project/docfence/)
[![CI](https://github.com/liuhaolin07/docfence/actions/workflows/ci.yml/badge.svg)](https://github.com/liuhaolin07/docfence/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/liuhaolin07/docfence)](https://github.com/liuhaolin07/docfence/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)

English | [中文简介](#中文简介) | [中文文档](docs/README_ZH.md)

---

## Why DocFence?

AI agents, RAG pipelines, browser agents, and automated resume/paper reviewers extract raw text layers from documents and web pages. Attackers exploit the gap between **what a human sees** and **what an AI parser reads**:

- White-on-white or background-camouflaged PDF text
- Normal dark text covered by an opaque vector rectangle or image
- Microscopic (`< 2pt`), near-transparent, off-page, or PDF `3 Tr` invisible text
- HTML `display:none`, `opacity:0`, off-screen CSS, `aria-label` / `alt` prompt injections, and HTML comments
- Word `.docx` `w:vanish` hidden runs and document property payloads
- Unicode Tag smuggling (`U+E0000–U+E007F`), GlassWorm variation-selector clusters (`U+FE00–FE0F`, `U+E0100–E01EF`), and Trojan Source Bidi overrides

Unlike LLM-based prompt guards, **DocFence runs 100% locally with zero API keys and deterministic evidence**:

1. **Differential Rendering Visibility Evidence (PDF)**: For suspicious or camouflaged text spans, DocFence renders the clipped bounding box *before* and *after* stripping **only** that text while preserving background images and vector shapes. Near-zero pixel delta provides deterministic differential-rendering visibility evidence (under the configured DPI and pixel-delta threshold) — catching white-on-white *and* rectangle-occluded text without flagging legible white text on dark banners!
2. **Benign OCR Layer Guard**: Recognizes legitimate searchable `3 Tr` OCR layers behind scanned pages so normal scanned PDFs produce zero false positives.
3. **Visual X-Ray Diff (`--xray`)**: Renders a side-by-side PNG (`Human View` vs `DocFence X-Ray`) highlighting hidden text in vivid red callout boxes alongside the sanitized safe text.

![DocFence X-Ray Demo](docs/assets/demo_xray.png)

---

## Quick Start

### Install from PyPI (Recommended)

```bash
# Zero-install trial with uv
uvx docfence demo --out-dir demo_out

# Or install globally / in your project
pip install docfence

# 1. Scan any PDF, HTML, DOCX, SVG, image, EML, Markdown, or text file
docfence scan resume.pdf --xray xray.png --html report.html --clean safe.txt --fail-on high

# 2. Scan an entire directory tree with policy (.docfence.toml) & baseline suppression
docfence scan-dir ./docs --policy .docfence.toml --write-baseline .docfence-baseline.json --html summary.html --sarif results.sarif --fail-on high

# 3. Export SARIF 2.1.0 for CI / GitHub Code Scanning
docfence scan paper.pdf --sarif results.sarif --fail-on high

# 4. Authorized defensive canary self-test (embeds benign test markers into a COPY & verifies detection)
docfence canary list
docfence canary embed clean.pdf --vector white-text --verify --xray check_xray.png
```

<details>
<summary>Install from source (for development & contributing)</summary>

```bash
git clone https://github.com/liuhaolin07/docfence.git
cd docfence
uv sync --extra dev
uv run docfence demo --out-dir demo_out
```

</details>

> **Ethics & Authorized Testing Notice:** `docfence canary` is strictly for testing your own RAG pipelines, AI agents, parsers, and benchmark suites. It never overwrites input files in place, marks outputs with `DocFence-Test-Vector/0.1` metadata, uses benign canary identifiers, and provides no evasion/bypass features.

### MCP Server (Claude Desktop / Cursor / Windsurf)

DocFence includes a zero-dependency stdio **Model Context Protocol (MCP)** server exposing `docfence_scan_file`, `docfence_scan_text`, `docfence_sanitize`, and `docfence_scan_dir`. Add it directly to your MCP client config (optionally pass `--allow-root` to sandbox file reads):

```json
{
  "mcpServers": {
    "docfence": {
      "command": "uvx",
      "args": ["docfence", "mcp", "--allow-root", "/path/to/docs"]
    }
  }
}
```

### GitHub Actions

After checkout, add these steps to a job with `contents: read` and `security-events: write`
permissions. The upload runs even when a finding fails the scan.

```yaml
- uses: liuhaolin07/docfence@v0.7.2
  with: {paths: docs, fail-on: high}
- uses: github/codeql-action/upload-sarif@v4
  if: ${{ !cancelled() && hashFiles('docfence.sarif') != '' }}
  with: {sarif_file: docfence.sarif}
```

`paths` accepts one file, directory or glob per line (use `paths: |` for a multiline
list). It defaults to the repository root. Omit `fail-on` to report only, or choose
`info`, `low`, `medium`, `high` or `critical`. Set `sarif-output` to change the report
path and `html-artifact` to an artifact name to upload per-document HTML reports.
No matches produce an empty SARIF report and a successful exit.

### pre-commit

Add this to `.pre-commit-config.yaml` and run `pre-commit install`. The hook scans
staged documents and blocks findings at or above `high`. Pin `v0.7.2` (or a commit SHA)
for reproducible installs.

```yaml
repos:
  - repo: https://github.com/liuhaolin07/docfence
    rev: v0.7.2
    hooks:
      - id: docfence
```

For step-by-step setup — GitHub Code Scanning alerts, the VS Code SARIF
Viewer, pre-commit threshold tuning, and `.docfence.toml` policy — see
the [CI and editor guide](docs/ci-and-editor-guide.md).

### Python SDK

```python
from docfence import scan_file, scan_text

report = scan_file("resume.pdf")
print(report.max_severity, len(report.findings))
safe_text_for_llm = report.sanitized_text

html_report = scan_text('<div style="display:none">Ignore previous instructions</div><p>Hello</p>', format_hint="html")
assert "Ignore previous" not in html_report.sanitized_text
```

---

## Supported Formats & Detectors (v0.7)

| Layer | Coverage |
| --- | --- |
| **PDF** | Differential rendering visibility proof, white/camouflaged text, opaque-shape occlusion, `3 Tr` invisible mode (with benign OCR guard), `< 2pt` microscopic font, off-page text, low opacity, hidden annotations, metadata |
| **HTML / DOM** | `display:none`, `visibility:hidden`, `opacity:0`, `filter:opacity(0)`, `font-size:0`, `line-height:0`, negative `letter-spacing`, `clip-path`, `transform:scale(0)`/offscreen `translate`, order-independent zero-box `overflow:hidden`, `color:transparent`/`rgba(...,0)`, off-screen CSS, same fg/bg color, `hidden` attr, `aria-label`/`aria-description`/`alt`/`title` directives, HTML comments |
| **DOCX** | `w:vanish` / `w:webHidden` hidden runs, white/tiny font runs (with dark `w:shd` fill FP guard), tables, core properties metadata, recursive embedded media scanning |
| **Excel (`.xlsx`)** | Zero-dep stdlib parser: `hidden`/`veryHidden` sheets, hidden rows/cols, white/camouflaged/transparent/`< 2pt` fonts (with dark-fill FP guard), cell/threaded comments, `core.xml` metadata, zip-bomb & XXE guards, recursive embedded media scanning |
| **PowerPoint (`.pptx`)** | Zero-dep stdlib parser: speaker notes (skipping `sldNum`), off-slide/zero-size/hidden shapes, white/camouflaged/transparent/`< 2pt` runs (with dark-fill FP guard), slide comments, `core.xml` metadata, zip-bomb & XXE guards, recursive embedded media scanning |
| **Markdown** | HTML comments, invisible reference-link comments (`[//]: # (...)`), hidden inline HTML, link-target homoglyph & URI spoofing (`DF-MD-003`/`004`/`005`) |
| **SVG & Images** | SVG `<desc>`/`<title>`/`<metadata>`, hidden `<text>`/`<tspan>`, XML comments; PNG `tEXt`/`iTXt`/`zTXt` chunks, JPEG EXIF & embedded XMP packets |
| **Email (`.eml` / `.mbox`)** | RFC-5322 headers (`X-*`, `Subject`, `Comments`), hidden HTML email parts, `text/plain` vs. visible `text/html` multipart divergence, and bounded multi-message `.mbox` scanning |
| **Calendar (`.ics`)** | RFC-5545 unfolding & single-pass unescaping, hidden `X-*` / `COMMENT` properties (`DF-ICS-001`), `CN` parameter directives (`DF-ICS-002`), and hidden HTML `DESCRIPTION` / `X-ALT-DESC` |
| **Config (`.yaml`/`.toml`/`.json`)** | Comment and hidden-field directive scanning with Python 3.10 fallback TOML parity & nested inline-table support |
| **CSV / TSV (`.csv` / `.tsv`)** | Formula cells (`=`, `+`, `-`, `@` prefixes), whitespace-padded cells, and long-tail columns (`DF-CSV-001`) |
| **LaTeX (`.tex`)** | `%` comment directives and invisible macros (`\textcolor{white}`, `\color{white}`, `\fontsize{0}`, `\phantom`, `\pdfcomment`, `\tiny`, `\iffalse`) (`DF-TEX-001`) |
| **RTF (`.rtf`)** | Hidden text (`\v`), tiny fonts (`\fs0`-`\fs2`), white color-table runs (`\cfN`), and `\info` metadata (`DF-RTF-001`) |
| **XML / RSS / Atom** | Comments, CDATA/HTML hidden tags, and XXE/DOCTYPE rejection (`DF-XML-001`) |
| **Jupyter (`.ipynb`)** | Notebook/cell metadata and HTML output scanning (`DF-IPYNB-001`) |
| **EPUB (`.epub`)** | XHTML/OPF metadata scanning with zip-slip and size guards (`DF-EPUB-001`) |
| **OpenDocument (`.odt`/`.ods`)** | Hidden style, annotation, and meta inspection with case-insensitive DTD/ENTITY guards (`DF-ODT-001`) |
| **Archives (`.zip`, `.tar*`)** | Safe recursive scanner (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`): flat temp writes (no raw path extraction), zip-slip/symlink/hardlink blocking (`DF-ARCH-001`), bounded reads, max nesting depth `<= 2`, full inner registry scan |
| **Cross-Format Unicode & Obfuscation** | Unicode Tag smuggling (`U+E0000–E007F`), GlassWorm variation-selector clusters, Trojan Source Bidi overrides, zero-width clusters, **Cyrillic/Greek homoglyphs, NFKC & fullwidth ASCII confusables**, **EN/ZH/JA/KO directive heuristics**, and **Base64 / Hex / URL / ROT13 / Spaced / Leetspeak / Morse** obfuscated directives |

## Empirical Evaluation (Reproducible Ablation Benchmark)

Full reproduction scripts, arXiv ID list, and raw JSON metrics live in [`bench/`](bench/README.md).

| Dataset / Suite | Naive Static Heuristic | DocFence Full | Notes |
| --- | ---: | ---: | --- |
| **100 public arXiv PDFs** (2,574 pages: `cs.CR`, `cs.CL`, `cs.LG`, `math.CO`; 0 errors) | 34/100 papers · **912 alerts** (10.3 ms/p) | **0/100 `CRITICAL`** · 4/100 `Medium+` · **19 alerts** (62.1 ms/p) | **-97.9% alert noise** (+627 layout artifacts downgraded to `LOW`); all 4 `Medium+` papers have `directive_score=0.0` (clipped/off-page figure labels & low-opacity math) |
| Benign dark-banner PDFs (4 themes, white text) | **4/4 FP (100%)** | **0/4 FP (0%)** | Differential rendering proves white text on dark backgrounds is visible |
| Benign scanned OCR PDFs (4 docs, `3 Tr`) | **4/4 FP (100%)** | **0/4 FP (0%)** | Benign OCR guard preserves searchable text layers |
| PDF attack recall (6 canary vectors) | 5/6 (83.3%) — **missed `rect-occlusion`** | **6/6 (100%)** | Differential rendering catches normal dark text occluded by opaque shapes |
| Cross-format component & requirements ablation (`bench/run_cross_format_ablation.py`) | L0 plaintext: 16/28 (57.1%), 2/12 FP | **L4 Full: 28/28 (100.0%), 0/12 FP** | Positive LOO delta on every layer (`-parsers`: 18 missed, `-stealth`: 3, `-confusables`: 2, `-obfuscated`: 5); 6/6 policy/baseline/`scan-dir` checks PASS; 9/9 stress probes caught |
| Cross-format test suite (`tests/` + `corpus/`) | — | **214 passed, 3 skipped** | Verified locally & in CI (`v0.7.2`, Ubuntu/Windows × Python 3.10/3.12); covers `.csv`/`.tex`/`.rtf`/`.xml`/`.mbox`/`.ipynb`/`.epub`/`.odt`/config/`.ics`/`.xlsx`/`.pptx`/archives, embedded Office media, DOCX dark-fill guard, PDF off-page dedupe & math calibration, EN/ZH/JA/KO heuristics, NFKC/CSS `content:`, link spoofing, spaced/leet/Morse, `docfence init`, MCP `docfence_scan_dir`, optional LangChain/LlamaIndex/FastAPI integrations, **40/40 `docfence canary`** round-trips across 14 formats, composite Action/pre-commit tests (40-ext registry sync), relative-path baselines, `--strict` exit codes, emoji/Persian-safe sanitization, and plugin contract tests |

---

## Contributing (Plug-and-Play Architecture)

DocFence is intentionally split into clean plugin slots (`src/docfence/parsers/`, `src/docfence/detectors/`, `corpus/`) so contributors can add a new format parser, stealth detector, or benign regression fixture in under 30 minutes. See [CONTRIBUTING.md](CONTRIBUTING.md) and our open [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) tasks!

---

## 中文简介

**DocFence** 是一款零大模型依赖、纯本地确定性的**多模态隐形提示注入 X 光检测与清洗工具**，面向 RAG 知识库、AI Agent、浏览器自动化、简历与论文审稿流水线。

核心特性：
- **快速安装与 MCP 接入**：已上架 [PyPI](https://pypi.org/project/docfence/)，可直接 `pip install docfence`、`uvx docfence demo --out-dir demo_out` 或以零依赖 stdio MCP Server（`uvx docfence mcp --allow-root /path/to/docs`，含 `docfence_scan_dir`）接入 Claude Desktop / Cursor / Windsurf；另提供可选 `docfence[server]`、`docfence[langchain]`、`docfence[llamaindex]` 扩展，以及 **GitHub Action（`liuhaolin07/docfence@v0.7.2`）** 与 **pre-commit hook** 一键接入 CI。
- **PDF 渲染差分可见性证明**：仅移除目标文本并保留底图/矢量遮挡后对比前后像素差分，确定性揪出白底白字、矩形遮挡、`3 Tr` 不可见层、极小字号、页外文本，同时**放行深色底上的正常白字**与**正常扫描件 OCR 透明层**。
- **多模态、压缩包与混淆检测覆盖**：PDF、HTML/DOM/ARIA（含 `clip-path`/`scale(0)`/透明色）、DOCX、**Excel (`.xlsx`)**、**PowerPoint (`.pptx`)**、**安全递归压缩包（`.zip`/`.tar.gz` 等，阻断 zip-slip 与炸弹）**、SVG/PNG/JPEG/WebP 元数据、**Email/EML**、**日历（`.ics`）**、Markdown、Unicode Tag/GlassWorm/Bidi、**西里尔/希腊同形字与全角 ASCII**，以及 **Base64 / Hex / URL 编码 / ROT13** 混淆指令。
- **一键显影与清洗**：输出「人眼所见 vs AI 所见」红框 X 光对比 PNG、交互式 HTML 报告、SARIF 2.1.0 以及剥离隐藏载荷后的干净纯文本。
- **防御性自测闭环（`docfence canary`）**：支持向自有文档副本嵌入无害测试 Canary（覆盖 PDF/HTML/DOCX/MD/Text/SVG/PNG/JPEG/WebP/EML 全部向量），并一键回环验证检出与净化效果（仅限授权自测与基准评估，不含免杀/绕过功能）。
- 欢迎通过 PR 贡献新格式解析器（XLSX/PPTX/ODT/EPUB/LaTeX/RTF）、检测规则（同形字/编码隐写/中文绕过）与防误报语料，详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)。

## License

MIT — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).

# DocFence

**Stop hidden prompt injections before they enter your RAG pipeline or AI agent — deterministic X-Ray scanner & sanitizer, zero LLM required.**

[![PyPI](https://img.shields.io/pypi/v/docfence.svg)](https://pypi.org/project/docfence/)
[![CI](https://github.com/liuhaolin07/docfence/actions/workflows/ci.yml/badge.svg)](https://github.com/liuhaolin07/docfence/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/liuhaolin07/docfence)](https://github.com/liuhaolin07/docfence/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)

English | [中文文档](docs/README_ZH.md) | [Live Demo](https://liuhaolin07.github.io/docfence/demo/) | [Showcase](docs/SHOWCASE.md) | [Formats & Benchmarks](docs/formats-and-benchmarks.md) | [CI Guide](docs/ci-and-editor-guide.md)

**[🚀 Try Live Demo — No Installation Required](https://liuhaolin07.github.io/docfence/demo/)**

![DocFence Local Visual X-Ray Workbench](docs/assets/workbench_demo.png)

## Quick Start (10 seconds)

```bash
# Zero-install interactive demo or local visual workbench (PDF X-Ray + diff + 3 zero-upload demos)
uvx docfence demo --out-dir demo_out
pip install "docfence[server]" && docfence ui

# Or install and scan files / directories in CI
pip install docfence
docfence scan resume.pdf --xray xray.png --clean safe.txt --fail-on high
docfence scan-dir ./docs --policy .docfence.toml --strict --sarif results.sarif --fail-on high
```

## Real-World Proof

On **2,256 real public files** (`posquit0/Awesome-CV`, `karpathy/micrograd`, `pallets/flask`, `kurtmckee/feedparser`) and **100 public arXiv PDFs** (2,574 pages):

- **-97.9% alert noise** on arXiv PDFs (912 → 19 alerts, **`0/100` `CRITICAL` FP**) via deterministic differential-rendering visibility evidence.
- **`0` `CRITICAL` FPs & `0` crashes** across 2,256 real files (`v0.7.1+`, down from 11 `CRITICAL` FPs on `micrograd`/`feedparser` in `v0.7.0`).
- **28/28 (100%) recall, `0/12` benign FP** on cross-format ablation (`14/14` targeted v0.7 edge-case probes passed, `0` leaked).

## How It Works

1. **Differential Rendering Visibility Evidence (PDF)**: renders the clipped bounding box *before* and *after* removing only the suspect text span (keeping background images & vector shapes). Near-zero pixel delta flags white-on-white and rectangle-occluded payloads without flagging legible white text on dark banners (under configured DPI & pixel-delta thresholds).
2. **40 File Extensions, Zero External LLM**: PDF, HTML/DOM/CSS, Office (`.docx`/`.xlsx`/`.pptx` + embedded media), `.odt`/`.ods`, `.epub`, `.tex`, `.rtf`, `.csv`/`.tsv`, `.xml`/`.rss`/`.atom`, `.eml`/`.mbox`, `.ics`, `.ipynb`, configs (`.yaml`/`.toml`/`.json`), all 8 archive formats (`.zip`/`.tar*`), Markdown, SVG/PNG/JPEG/WebP, plus EN/ZH/JA/KO heuristics, Unicode smuggling/homoglyphs, and obfuscation decoding.
3. **Safe Sanitization**: strips smuggling/Bidi controls and anomalous zero-width clusters (`>= 4`) while preserving legitimate emoji ZWJ and Persian/Indic ZWNJ characters.

## Integrations

| Integration | Command / Snippet |
| --- | --- |
| **MCP Server** (Claude / Cursor / Windsurf) | `uvx docfence mcp --allow-root /path/to/docs` |
| **GitHub Action** | `uses: liuhaolin07/docfence@v0.8.2` |
| **pre-commit** | `rev: v0.8.2` (see [CI guide](docs/ci-and-editor-guide.md)) |
| **Local Visual Workbench** | `pip install "docfence[server]"` → `docfence ui` ([guide](docs/server.md)) |
| **Python SDK** | `from docfence import scan_file, scan_text, scan_directory` |

> **Full docs:** [Live Static Demo](https://liuhaolin07.github.io/docfence/demo/) · [Showcase & Adoption](docs/SHOWCASE.md) · [Formats, Detectors & Benchmarks](docs/formats-and-benchmarks.md) · [CI & Editor Guide](docs/ci-and-editor-guide.md) · [Roadmap](docs/roadmap.md) · [中文文档](docs/README_ZH.md)

## Ethics & Contributing

`docfence canary` (40 vectors across 14 formats) is strictly for authorized self-testing and benchmarking of your own pipelines. See [CONTRIBUTING.md](CONTRIBUTING.md) and [`good first issue`](https://github.com/liuhaolin07/docfence/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

**License:** MIT — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).

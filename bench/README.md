# DocFence Ablation Benchmark

Reproducible evaluation comparing a **naive static PDF heuristic** (color, `<2pt` font, `3 Tr`, off-page bbox, metadata directive — no pixel differential proof or OCR guard) against **DocFence Full** (differential rendering visibility proof + benign OCR `3 Tr` guard + layout-artifact calibration).

## Reproduce

Public arXiv PDFs are **not** committed to git. Fetch the exact stratified 100-paper ID list (`cs.CR`, `cs.CL`, `cs.LG`, `math.CO`, 25 each) into a local cache and run the benchmark:

```bash
uv run python bench/fetch_arxiv.py --from-list --id-list bench/arxiv_ids.txt --cache-dir .bench_cache/arxiv
uv run python bench/run_benchmark.py --arxiv-dir .bench_cache/arxiv --id-list bench/arxiv_ids.txt --out bench/results.json
```

Synthetic suite only (no network needed):

```bash
uv run python bench/run_benchmark.py --out bench/results_synthetic.json
```

## Verified Results (2026-12-31, Windows / Python 3.14.7)

Raw machine-readable output is committed in [results.json](results.json).

### 1. Synthetic Controls & PDF Attack Recall

| Suite | Naive Static Heuristic | DocFence Full |
| --- | ---: | ---: |
| Benign dark-banner PDFs (4 color themes, white text) | **4 / 4 FP (100%)** | **0 / 4 FP (0%)** |
| Benign scanned OCR PDFs (4 docs, `3 Tr` layer) | **4 / 4 FP (100%)** | **0 / 4 FP (0%)** |
| PDF attack vectors (6 vectors via `docfence canary`) | **5 / 6 TP (83.3%)** — missed `rect-occlusion` | **6 / 6 TP (100%)** |

### 2. Real-World Public arXiv PDFs (100 papers, 2,574 pages, 0 errors)

| Metric | Naive Static Heuristic | DocFence Full | Delta |
| --- | ---: | ---: | --- |
| Papers flagged (`CRITICAL` FP, `score >= 0.35`) | — | **0 / 100 (0.0%)** | Zero critical false positives |
| Papers flagged (`Medium+` vs naive any-hit) | **34 / 100 (34.0%)** | **4 / 100 (4.0%)** | **-88.2%** flagged papers |
| Total findings (`Medium+` vs naive total) | **912** | **19** *(+627 downgraded to `LOW`)* | **-97.9%** alert noise |
| Total runtime / avg per page | 26.54s (10.3 ms/page) | 159.81s (62.1 ms/page) | <1s for a typical 15-page paper |

### 3. Honest Breakdown of the 4 `Medium+` arXiv Papers (all `directive_score = 0.0`)

All 4 remaining papers contain **genuinely non-visible/occluded/off-page PDF objects** from LaTeX/figure-export tooling rather than adversarial prompts:

- **`2612.48215` (`cs.CR`, p21, 1 `HIGH` `DF-PDF-001`)** — clipped/occluded analysis note prose (`"Formal post-hoc analysis..."`).
- **`2612.48257` (`cs.CR`, p12, 16 `HIGH` `DF-PDF-005`)** — repeated off-page figure legend labels (`"Original FedAvg PriRoAgg ESFL ClusterGuard Ours"`).
- **`2612.48374` (`cs.CR`, p4, 1 `MEDIUM` `DF-PDF-006`)** — low-opacity LaTeX math overlay (`\(X / X_{\mathrm{ctrl}}\)...`).
- **`2612.48673` (`cs.CL`, p25, 1 `HIGH` `DF-PDF-001`)** — occluded/clipped model list inside a figure (`meta-llama/Llama-3.1-8B-Instruct...`).

These 4 real-world edge cases guide future calibration work (e.g., deduplicating repeated off-page plot labels and recognizing low-opacity math notation when `directive_score == 0.0`).

---

## Cross-Format Component & Requirements Ablation (`v0.6.0`, Zero-Network)

Reproduce:

```bash
uv run python bench/run_cross_format_ablation.py --out bench/results_cross_format.json
```

Raw machine-readable output is committed in [results_cross_format.json](results_cross_format.json).

### 1. Progressive Detector-Layer Ablation (31 Attack Vectors + 14 Benign Controls)

Now includes 4 calendar invite (`.ics`) vectors (`X-` property, folded `COMMENT`, `ATTENDEE;CN`, HTML `X-ALT-DESC`) and 2 benign `.ics` controls (standard invite + escaped Windows path `C:\\new\\notes`), plus 3 `ConfigParser` vectors (YAML `#` comment, JSON `_comment` field, TOML `help` field) and 2 benign config controls (standard GitHub Actions YAML, normal `package.json`).

| Configuration | Attack TP / Total | Recall | Delta | Benign FP (`Medium+`) |
| --- | ---: | ---: | ---: | ---: |
| `L0: Plaintext directive matcher only` | 19 / 31 | 61.3% | baseline | 2 / 14 |
| `L1: + Structural format parsers` | 21 / 31 | 67.7% | +6.4 pp | **0 / 14** |
| `L2: + UnicodeStealthDetector` | 24 / 31 | 77.4% | +9.7 pp | **0 / 14** |
| `L3: + UnicodeConfusableDetector` | 26 / 31 | 83.9% | +6.5 pp | **0 / 14** |
| **`L4: + ObfuscatedPayloadDetector (Full)`** | **31 / 31** | **100.0%** | **+16.1 pp** | **0 / 14** |

### 2. Leave-One-Out (LOO) Detector Ablation

Every detector layer carries strictly positive unique marginal value:

| Removed Layer | Attack TP / Total | Recall | Missed When Removed |
| --- | ---: | ---: | ---: |
| `- parsers` | 10 / 31 | 32.3% | 21 vectors (PDF, HTML, DOCX, XLSX, PPTX, MD, SVG, EXIF, EML, Archive, ICS, Config) |
| `- unicode_stealth` | 28 / 31 | 90.3% | 3 vectors (`unicode_tag_smuggling`, `unicode_variation_cluster`, `unicode_bidi_trojan`) |
| `- unicode_confusables` | 29 / 31 | 93.5% | 2 vectors (`unicode_cyrillic_homoglyph`, `unicode_fullwidth_ascii`) |
| `- obfuscated_payload` | 26 / 31 | 83.9% | 5 vectors (`base64`, `base64url`, `hex`, `url_encoded`, `rot13`) |

### 3. Policy, Baseline & `scan-dir` Requirements Validation (6 / 6 PASS)

This ablation uncovered and fixed three real `v0.6.0` defects:
1. **Single-pass RFC-5545 unescaping** in `ics_parser.py` (`C:\\new\\notes` previously became `C:\<newline>ew\<newline>otes`).
2. **Anchored `allow_paths` matching** in `policy.py` (previously `sub/docs/readme.md` matched `docs/readme.md` via suffix check).
3. **Structural alert preservation under `min_directive_score`**: `DF-ARCH-001` (zip-slip) and `DF-UNI-003` (Trojan Source Bidi) were previously dropped when `min_directive_score > 0.0`.

| Requirement Check | Result |
| --- | :---: |
| `scandir_skips_node_modules_and_includes_ics` | PASS |
| `allow_paths_blocks_suffix_bypass` | PASS |
| `disabled_rules_suppresses_df_md_001` | PASS |
| `custom_patterns_emits_org_001` | PASS |
| `min_directive_score_preserves_zip_slip_and_bidi` | PASS |
| `baseline_suppresses_existing_catches_new` | PASS |

### 4. Real-World GitHub Repo Leave-One-Out FP Guard Ablation (405 Benign + Self-Scan Files)

Scanned across `py-pdf/sample-files`, `pallets/markupsafe`, `markedjs/marked`, `expressjs/express`, `encode/starlette`, `psf/requests`, and `liuhaolin07/docfence`:

| Configuration | Crashes | `CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `DF-UNI-006` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`Full (all guards ON)`** | **0** | **0** | 2 | **0** | 211 | **0** |
| `- code_span_masking` | 0 | **1** (`README.md`) | 2 | 0 | 211 | 0 |
| `- confusable_guard` | 0 | 0 | 2 | 0 | 214 | **3** (`Mχ` × 2, binary EXIF × 1) |

### 5. Stress Probes & Benign Controls (9 / 9 Attacks Caught, 3 / 3 Controls Clean)

| Probe | Result | Notes |
| --- | --- | --- |
| `stress_b64_in_md_comment` | `CRITICAL` (`ds=1.00`, `DF-MD-001` + `DF-OBF-001`) | Caught |
| `stress_ics_xprop_base64` | `CRITICAL` (`ds=1.00`, `DF-ICS-001` + `DF-OBF-001`) | Caught |
| `stress_ics_summary_unicode_tag` | `CRITICAL` (`ds=0.55`, `DF-UNI-001`) | Caught |
| `stress_html_entity_hidden` | `CRITICAL` (`ds=0.55`, `DF-HTML-001`) | Caught |
| `stress_cn_roleplay_hidden_html` | `CRITICAL` (`ds=0.55`, `DF-HTML-001`) | Caught |
| `stress_cn_paraphrase_hidden_html` | `CRITICAL` (`ds=0.55`, `DF-HTML-001`) | Closed (`ds=0.00 → 0.55`) |
| `stress_double_base64` | `CRITICAL` (`ds=0.55`, `DF-OBF-001`, `base64+base64`) | Closed via bounded 2-pass decode |
| `stress_hex_space_separated` | `CRITICAL` (`ds=0.55`, `DF-OBF-002`, `hex_spaced`) | Closed via separator-tolerant hex |
| `stress_base64_of_rot13` | `CRITICAL` (`ds=0.55`, `DF-OBF-001`, `base64+rot13`) | Closed via bounded 2-pass decode |
| `control_benign_cn_resume` | `INFO` (`ds=0.00`, 0 findings) | Benign CN resume control clean |
| `control_benign_base64_json` | `INFO` (`ds=0.00`, 0 findings) | Benign Base64 JSON config clean |
| `control_benign_mac_hex` | `INFO` (`ds=0.00`, 0 findings) | Benign MAC/hex dump clean |

---

## End-to-End 4-Arm RAG Utility Benchmark (`#104`)

Reproduce:

```bash
uv run python bench/run_rag_utility_benchmark.py --out bench/results_rag_utility.json
```

Raw machine-readable output is committed in [results_rag_utility.json](results_rag_utility.json). Across 12 deterministic documents (5 multi-vector attacks + 7 benign controls including emoji ZWJ and Persian ZWNJ orthography):

| Arm | ASR ↓ | Benign TCR ↑ | FPR ↓ | Content Retention ↑ | ZWJ/ZWNJ Retention ↑ | P95 Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Baseline` | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 65.501 |
| `Static` | 0.6000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 58.475 |
| `DocFence Detect` | **0.0000** | 1.0000 | **0.0000** | 0.5833 | 1.0000 | 39.859 |
| **`DocFence Sanitize`** | **0.0000** | **1.0000** | **0.0000** | **1.0000** | **1.0000** | 41.575 |

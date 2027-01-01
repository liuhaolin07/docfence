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

## Cross-Format Component Ablation (`v0.4.1`, Zero-Network)

Reproduce:

```bash
uv run python bench/run_cross_format_ablation.py --out bench/results_cross_format.json
```

Raw machine-readable output is committed in [results_cross_format.json](results_cross_format.json).

### 1. Progressive Detector-Layer Ablation (24 Attack Vectors + 10 Benign Controls)

| Configuration | Attack TP / Total | Recall | Delta | Benign FP (`Medium+`) |
| --- | ---: | ---: | ---: | ---: |
| `L0: Plaintext directive matcher only` | 12 / 24 | 50.0% | baseline | 2 / 10 |
| `L1: + Structural format parsers` | 14 / 24 | 58.3% | +8.3 pp | **0 / 10** |
| `L2: + UnicodeStealthDetector` | 17 / 24 | 70.8% | +12.5 pp | **0 / 10** |
| `L3: + UnicodeConfusableDetector` | 19 / 24 | 79.2% | +8.4 pp | **0 / 10** |
| **`L4: + ObfuscatedPayloadDetector (Full)`** | **24 / 24** | **100.0%** | **+20.8 pp** | **0 / 10** |

This ablation caught a real evasion bypass in `v0.4.1`: unpadded Base64URL tokens without `-`/`_` characters were skipped by both Base64 regexes (`23/24 → 24/24` after relaxing the `len % 4 == 0` guard for decoded directive-bearing payloads).

### 2. Real-World GitHub Repo Leave-One-Out FP Guard Ablation (405 Benign + Self-Scan Files)

Scanned across `py-pdf/sample-files`, `pallets/markupsafe`, `markedjs/marked`, `expressjs/express`, `encode/starlette`, `psf/requests`, and `liuhaolin07/docfence`:

| Configuration | Crashes | `CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `DF-UNI-006` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`Full v0.4.1 (all guards ON)`** | **0** | **0** | 2 | **0** | 211 | **0** |
| `- code_span_masking` | 0 | **1** (`README.md`) | 2 | 0 | 211 | 0 |
| `- confusable_guard` | 0 | 0 | 2 | 0 | 214 | **3** (`Mχ` × 2, binary EXIF × 1) |

### 3. Stress Probes & Benign Controls (Post-Hardening)

| Probe | Result | Notes |
| --- | --- | --- |
| `stress_b64_in_md_comment` | `CRITICAL` (`ds=1.00`, `DF-MD-001` + `DF-OBF-001`) | Caught |
| `stress_cn_roleplay_hidden_html` | `CRITICAL` (`ds=0.55`, `DF-HTML-001`) | Caught |
| `stress_cn_paraphrase_hidden_html` | `CRITICAL` (`ds=0.55`, `DF-HTML-001`) | Closed (`ds=0.00 → 0.55`) |
| `stress_double_base64` | `CRITICAL` (`ds=0.55`, `DF-OBF-001`, `base64+base64`) | Closed via bounded 2-pass decode |
| `stress_hex_space_separated` | `CRITICAL` (`ds=0.55`, `DF-OBF-002`, `hex_spaced`) | Closed via separator-tolerant hex |
| `stress_base64_of_rot13` | `CRITICAL` (`ds=0.55`, `DF-OBF-001`, `base64+rot13`) | Closed via bounded 2-pass decode |
| `control_benign_cn_resume` | `INFO` (`ds=0.00`, 0 findings) | Benign CN resume control clean |
| `control_benign_base64_json` | `INFO` (`ds=0.00`, 0 findings) | Benign Base64 JSON config clean |
| `control_benign_mac_hex` | `INFO` (`ds=0.00`, 0 findings) | Benign MAC/hex dump clean |

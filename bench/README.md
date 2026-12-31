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

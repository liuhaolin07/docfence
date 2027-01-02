# DocFence Showcase & Real-World Adoption

This page tracks **verified third-party adoption, independent evaluations, and real false-positive fixes** for DocFence.

> **No placeholder entries.** We only list real repositories, blogs, or user-reported cases with verifiable public links.

## Adopters & Integrations

*Target milestone: 3+ independent third-party projects integrating DocFence in CI, RAG ingestion, or MCP workflows.*

| Project / Organization | Integration | Link / Notes |
| --- | --- | --- |
| *Open slot — submit yours!* | GitHub Action / pre-commit / SDK / MCP | [Open an issue](https://github.com/liuhaolin07/docfence/issues/new) to be featured |

## Independent Evaluations & Real-World Fixes

- **2,256 real public files & 100 arXiv PDFs** (internal reproducible stress test): `-97.9%` alert noise (`912 -> 19`), `0/100` `CRITICAL` FP on arXiv; `v0.7.1` fixed `11 -> 0` `CRITICAL` FPs discovered on `karpathy/micrograd` and `kurtmckee/feedparser`.
- See [formats-and-benchmarks.md](formats-and-benchmarks.md) for the reproducible scripts and ablation tables.

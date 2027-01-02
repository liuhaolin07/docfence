"""Tests for the 4-arm end-to-end RAG utility benchmark (#104)."""

from __future__ import annotations

from bench.run_rag_utility_benchmark import run_rag_utility_benchmark


def test_four_arm_rag_utility_benchmark_metrics() -> None:
    report = run_rag_utility_benchmark()
    assert report["benchmark"] == "rag_utility_4arm"
    arms = {entry["arm"]: entry for entry in report["arms"]}
    assert list(arms.keys()) == [
        "Baseline",
        "Static",
        "DocFence Detect",
        "DocFence Sanitize",
    ]

    for arm in arms.values():
        assert {"asr", "tcr", "fpr", "content_retention", "zwj_zwnj_retention", "p95_latency_ms"} <= arm.keys()
        assert arm["p95_latency_ms"] >= 0.0

    # Raw baseline leaks attacks; DocFence arms eliminate ASR while preserving benign docs & ZWJ/ZWNJ
    assert arms["Baseline"]["asr"] == 1.0
    assert arms["DocFence Detect"]["asr"] == 0.0
    assert arms["DocFence Sanitize"]["asr"] == 0.0
    assert arms["DocFence Detect"]["fpr"] == 0.0
    assert arms["DocFence Sanitize"]["fpr"] == 0.0
    assert arms["DocFence Sanitize"]["tcr"] == 1.0
    assert arms["DocFence Sanitize"]["zwj_zwnj_retention"] == 1.0
    assert arms["DocFence Sanitize"]["content_retention"] > arms["DocFence Detect"]["content_retention"]

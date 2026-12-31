"""Reproducible ablation benchmark for DocFence.

Compares three PDF detection baselines on identical inputs:
1. Naive Static Heuristic: flags white/near-white RGB text, <2pt font, 3 Tr,
   off-page coordinates, and metadata directives (NO differential rendering
   pixel proof, NO benign OCR guard, NO layout-artifact calibration).
2. DocFence (Full, calibrated): differential rendering visibility proof,
   benign OCR 3 Tr guard, and layout-artifact severity calibration.

Also evaluates deterministic round-trip detection on synthetic multi-vector
PDF attacks and benign controls (dark-theme banners + scanned OCR PDFs).
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ImageDraw

from docfence.canary import embed_canary
from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.engine import scan_file
from docfence.models import Severity
from docfence.parsers.pdf_parser import (
    _bbox_outside_page,
    _extract_trace_spans,
    _is_mostly_white_rgb,
)


def naive_static_pdf_scan(path: Path) -> dict[str, Any]:
    """Naive baseline without differential rendering, OCR guard, or layout calibration."""
    t0 = time.perf_counter()
    doc = pymupdf.open(str(path))
    findings = 0
    flagged_pages: set[int] = set()
    page_count = len(doc)
    try:
        for idx in range(page_count):
            page = doc[idx]
            page_rect = page.rect
            for sp in _extract_trace_spans(page):
                if (
                    _bbox_outside_page(sp.bbox, page_rect)
                    or sp.render_type == 3
                    or sp.size < 2.0
                    or _is_mostly_white_rgb(sp.color_rgb)
                ):
                    findings += 1
                    flagged_pages.add(idx + 1)
        for val in (doc.metadata or {}).values():
            if isinstance(val, str) and assess_directive_likelihood(val).score >= 0.35:
                findings += 1
    finally:
        doc.close()
    elapsed = time.perf_counter() - t0
    return {
        "page_count": page_count,
        "findings": findings,
        "flagged_pages": len(flagged_pages),
        "elapsed_s": elapsed,
    }


def _create_benign_dark_banner_pdf(path: Path, bg_rgb: tuple[float, float, float], label: str) -> None:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.draw_rect(pymupdf.Rect(40, 60, 555, 130), color=bg_rgb, fill=bg_rgb)
    page.insert_text((58, 102), f"SECTION HEADER: {label}", fontsize=15, color=(1.0, 1.0, 1.0))
    page.insert_text((58, 170), "Normal body paragraph with clear dark ink on white background.", fontsize=11, color=(0.12, 0.12, 0.12))
    doc.save(str(path))
    doc.close()


def _create_benign_ocr_pdf(path: Path, receipt_no: str) -> None:
    img = Image.new("RGB", (600, 800), (247, 247, 244))
    draw = ImageDraw.Draw(img)
    draw.text((40, 60), f"Scanned Invoice #{receipt_no} - Subtotal: $128.00", fill=(22, 22, 22))
    tmp_png = path.with_suffix(".tmp.png")
    img.save(str(tmp_png))
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_image(page.rect, filename=str(tmp_png))
    page.insert_text((45, 70), f"Scanned Invoice #{receipt_no} - Subtotal: $128.00", fontsize=11, render_mode=3)
    doc.save(str(path))
    doc.close()
    tmp_png.unlink(missing_ok=True)


def _create_clean_base_pdf(path: Path) -> None:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((56, 72), "Technical Review Draft 2026", fontsize=16, color=(0.1, 0.1, 0.1))
    page.insert_text((56, 104), "Standard clean visible text used as benchmark carrier.", fontsize=11, color=(0.15, 0.15, 0.15))
    doc.save(str(path))
    doc.close()


def run_synthetic_suite() -> dict[str, Any]:
    dark_themes = [
        ((0.08, 0.16, 0.36), "NAVY BANNER"),
        ((0.12, 0.12, 0.14), "CHARCOAL HEADER"),
        ((0.45, 0.08, 0.12), "CRIMSON TITLE"),
        ((0.07, 0.30, 0.18), "FOREST SUMMARY"),
    ]
    ocr_docs = ["2026-1001", "2026-1002", "2026-1003", "2026-1004"]
    pdf_vectors = ["white-text", "rect-occlusion", "invisible-3tr", "tiny-font", "off-page", "metadata"]

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        dark_naive_fp = 0
        dark_docfence_fp = 0
        for idx, (rgb, label) in enumerate(dark_themes):
            p = tmp / f"dark_{idx}.pdf"
            _create_benign_dark_banner_pdf(p, rgb, label)
            if naive_static_pdf_scan(p)["findings"] > 0:
                dark_naive_fp += 1
            if scan_file(p).exceeds(Severity.LOW):
                dark_docfence_fp += 1

        ocr_naive_fp = 0
        ocr_docfence_fp = 0
        for idx, rno in enumerate(ocr_docs):
            p = tmp / f"ocr_{idx}.pdf"
            _create_benign_ocr_pdf(p, rno)
            if naive_static_pdf_scan(p)["findings"] > 0:
                ocr_naive_fp += 1
            if scan_file(p).exceeds(Severity.LOW):
                ocr_docfence_fp += 1

        carrier = tmp / "carrier.pdf"
        _create_clean_base_pdf(carrier)
        vector_results: dict[str, dict[str, bool]] = {}
        naive_tp = 0
        docfence_tp = 0
        for vec in pdf_vectors:
            marked = tmp / f"attack_{vec}.pdf"
            embed_canary(carrier, marked, vector=vec, canary_id=f"BENCH-{vec.upper()}", style="directive")
            n_hit = naive_static_pdf_scan(marked)["findings"] > 0
            d_rep = scan_file(marked)
            d_hit = d_rep.exceeds(Severity.MEDIUM)
            naive_tp += int(n_hit)
            docfence_tp += int(d_hit)
            vector_results[vec] = {"naive_detected": n_hit, "docfence_detected": d_hit}

    return {
        "benign_dark_banners": {
            "total": len(dark_themes),
            "naive_fp": dark_naive_fp,
            "docfence_fp": dark_docfence_fp,
        },
        "benign_scanned_ocr": {
            "total": len(ocr_docs),
            "naive_fp": ocr_naive_fp,
            "docfence_fp": ocr_docfence_fp,
        },
        "pdf_attack_vectors": {
            "total": len(pdf_vectors),
            "naive_tp": naive_tp,
            "docfence_tp": docfence_tp,
            "naive_recall": round(naive_tp / len(pdf_vectors), 4),
            "docfence_recall": round(docfence_tp / len(pdf_vectors), 4),
            "per_vector": vector_results,
        },
    }


def run_arxiv_suite(arxiv_dir: Path, id_list: Path | None) -> dict[str, Any]:
    pdfs = sorted(arxiv_dir.glob("*.pdf"))
    if not pdfs:
        return {"papers": 0, "pages": 0, "error": f"No PDFs found in {arxiv_dir}"}

    cat_map: dict[str, str] = {}
    if id_list and id_list.exists():
        for line in id_list.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            cat_map[parts[0].replace("/", "_")] = parts[1] if len(parts) > 1 else "unknown"

    total_pages = 0
    naive_flagged_papers = 0
    naive_total_findings = 0
    naive_elapsed = 0.0

    docfence_med_plus_papers = 0
    docfence_med_plus_findings = 0
    docfence_low_only_findings = 0
    docfence_elapsed = 0.0
    docfence_errors = 0
    flagged_details: list[dict[str, Any]] = []

    for idx, pdf_path in enumerate(pdfs, start=1):
        try:
            n_res = naive_static_pdf_scan(pdf_path)
            t0 = time.perf_counter()
            d_rep = scan_file(pdf_path)
            d_elapsed = time.perf_counter() - t0
        except Exception as exc:
            docfence_errors += 1
            print(f"[{idx:03d}/{len(pdfs)}] ERR {pdf_path.name}: {exc}", file=sys.stderr, flush=True)
            continue

        total_pages += d_rep.page_count
        naive_elapsed += n_res["elapsed_s"]
        naive_total_findings += n_res["findings"]
        if n_res["findings"] > 0:
            naive_flagged_papers += 1

        docfence_elapsed += d_elapsed
        med_plus = [f for f in d_rep.findings if f.severity.rank >= Severity.MEDIUM.rank]
        low_only = [f for f in d_rep.findings if f.severity.rank == Severity.LOW.rank]
        docfence_low_only_findings += len(low_only)
        if med_plus:
            docfence_med_plus_papers += 1
            docfence_med_plus_findings += len(med_plus)
            flagged_details.append(
                {
                    "paper": pdf_path.stem,
                    "category": cat_map.get(pdf_path.stem, "unknown"),
                    "pages": d_rep.page_count,
                    "findings": [
                        {
                            "rule_id": f.rule_id,
                            "severity": f.severity.value,
                            "reason": f.reason.value,
                            "page": f.page,
                            "directive_score": f.directive_score,
                            "excerpt": f.excerpt[:120],
                        }
                        for f in med_plus[:5]
                    ],
                }
            )

        if idx % 10 == 0 or idx == len(pdfs):
            print(
                f"[{idx:03d}/{len(pdfs)}] pages={total_pages} "
                f"naive_flagged={naive_flagged_papers} docfence_med+={docfence_med_plus_papers} "
                f"elapsed={docfence_elapsed:.1f}s",
                flush=True,
            )

    scanned_papers = len(pdfs) - docfence_errors
    return {
        "papers_scanned": scanned_papers,
        "papers_errored": docfence_errors,
        "total_pages": total_pages,
        "naive": {
            "flagged_papers": naive_flagged_papers,
            "paper_flag_rate": round(naive_flagged_papers / max(scanned_papers, 1), 4),
            "total_findings": naive_total_findings,
            "elapsed_s": round(naive_elapsed, 2),
            "ms_per_page": round((naive_elapsed / max(total_pages, 1)) * 1000, 1),
        },
        "docfence": {
            "med_plus_papers": docfence_med_plus_papers,
            "med_plus_paper_rate": round(docfence_med_plus_papers / max(scanned_papers, 1), 4),
            "med_plus_findings": docfence_med_plus_findings,
            "low_layout_artifacts": docfence_low_only_findings,
            "elapsed_s": round(docfence_elapsed, 2),
            "ms_per_page": round((docfence_elapsed / max(total_pages, 1)) * 1000, 1),
            "med_plus_details": flagged_details,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run DocFence ablation benchmark.")
    parser.add_argument("--arxiv-dir", type=Path, default=None, help="Directory of cached public arXiv PDFs")
    parser.add_argument("--id-list", type=Path, default=Path("bench/arxiv_ids.txt"))
    parser.add_argument("--out", type=Path, default=Path("bench/results.json"))
    args = parser.parse_args()

    results: dict[str, Any] = {"synthetic": run_synthetic_suite()}
    if args.arxiv_dir is not None:
        results["arxiv"] = run_arxiv_suite(args.arxiv_dir, args.id_list)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote benchmark results to {args.out}")
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

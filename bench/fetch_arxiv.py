"""Fetch a stratified, reproducible sample of compact public arXiv PDFs into a local cache."""

from __future__ import annotations

import argparse
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ATOM_NS = {"a": "http://www.w3.org/2005/Atom"}
USER_AGENT = "DocFence-Benchmark/0.1 (https://github.com/liuhaolin07/docfence)"


def query_arxiv_ids(category: str, max_results: int = 40) -> list[tuple[str, str]]:
    params = urllib.parse.urlencode(
        {
            "search_query": f"cat:{category}",
            "sortBy": "submittedDate",
            "sortOrder": "descending",
            "start": 0,
            "max_results": max_results,
        }
    )
    url = f"https://export.arxiv.org/api/query?{params}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        xml_data = resp.read()
    root = ET.fromstring(xml_data)
    items: list[tuple[str, str]] = []
    for entry in root.findall("a:entry", ATOM_NS):
        id_url = (entry.findtext("a:id", "", ATOM_NS) or "").strip()
        title = " ".join((entry.findtext("a:title", "", ATOM_NS) or "").split())
        if "/abs/" not in id_url:
            continue
        raw_id = id_url.split("/abs/", 1)[1].split("v", 1)[0]
        if raw_id:
            items.append((raw_id, title))
    return items


def download_pdf(arxiv_id: str, out_dir: Path, max_bytes: int = 3_500_000) -> Path | None:
    target = out_dir / f"{arxiv_id.replace('/', '_')}.pdf"
    if target.exists() and target.stat().st_size > 10_000:
        return target
    url = f"https://arxiv.org/pdf/{arxiv_id}.pdf"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and int(cl) > max_bytes:
                return None
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes or not data.startswith(b"%PDF"):
                return None
            target.write_bytes(data)
            return target
    except Exception:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch stratified arXiv PDFs into a local cache.")
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--id-list", type=Path, default=Path("bench/arxiv_ids.txt"))
    parser.add_argument("--per-cat", type=int, default=25)
    parser.add_argument("--delay", type=float, default=0.35)
    parser.add_argument("--from-list", action="store_true", help="Download IDs already recorded in --id-list")
    args = parser.parse_args()

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    args.id_list.parent.mkdir(parents=True, exist_ok=True)

    selected: list[tuple[str, str]] = []
    if args.from_list and args.id_list.exists():
        for line in args.id_list.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            selected.append((parts[0], parts[1] if len(parts) > 1 else "unknown"))
        for aid, cat in selected:
            p = download_pdf(aid, args.cache_dir)
            print(f"{'OK' if p else 'SKIP'} {aid} ({cat})", flush=True)
            time.sleep(args.delay)
        return 0

    categories = ["cs.CR", "cs.CL", "cs.LG", "math.CO"]
    for cat in categories:
        candidates = query_arxiv_ids(cat, max_results=args.per_cat * 2)
        got = 0
        for aid, _title in candidates:
            if any(existing_id == aid for existing_id, _ in selected):
                continue
            p = download_pdf(aid, args.cache_dir)
            if p is not None:
                selected.append((aid, cat))
                got += 1
                print(f"[{len(selected):03d}] OK {aid} ({cat}) {p.stat().st_size // 1024}KB", flush=True)
            else:
                print(f"[---] SKIP {aid} ({cat})", flush=True)
            time.sleep(args.delay)
            if got >= args.per_cat:
                break

    lines = [
        "# Stratified public arXiv PDF benchmark IDs (arXiv ID <TAB> category)",
        "# PDFs are NOT committed to git; fetch them via:",
        "#   uv run python bench/fetch_arxiv.py --from-list --cache-dir .bench_cache/arxiv",
    ]
    lines.extend(f"{aid}\t{cat}" for aid, cat in selected)
    args.id_list.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Saved {len(selected)} arXiv IDs to {args.id_list}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

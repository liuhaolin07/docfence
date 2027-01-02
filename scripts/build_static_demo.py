"""Generate the pre-computed zero-install static demo bundle for GitHub Pages."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from docfence._version import __version__
from docfence.workbench import build_ui_payload, generate_demo_bytes, list_demos

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs" / "demo"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    demos = list_demos()
    payloads: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="docfence-static-demo-") as tmp_dir:
        tmp = Path(tmp_dir)
        for d in demos:
            demo_id = d["id"]
            filename, raw_bytes = generate_demo_bytes(demo_id)
            target = tmp / filename
            target.write_bytes(raw_bytes)
            payloads[demo_id] = build_ui_payload(target, display_name=filename, dpi=105)

    bundle = {
        "version": __version__,
        "precomputed": True,
        "demos": demos,
        "payloads": payloads,
    }
    js_path = OUT_DIR / "demos.js"
    js_path.write_text(
        "window.DOCFENCE_PRECOMPUTED_DEMOS = "
        + json.dumps(bundle, ensure_ascii=False, separators=(",", ":"))
        + ";\n",
        encoding="utf-8",
    )
    print(f"Wrote {js_path} ({js_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

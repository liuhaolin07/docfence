"""Optional FastAPI HTTP wrapper (install the ``server`` extra).

This module is only imported by users who opt in, so the core package
keeps zero server dependencies:

    pip install "docfence[server]"
    uvicorn docfence.server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse

from docfence import __version__
from docfence.engine import report_to_sarif, scan_file
from docfence.scanner import _COMPOUND_EXTS
from docfence.workbench import build_ui_payload, generate_demo_bytes, list_demos

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
_SUFFIX_RE = re.compile(r"^\.[a-z0-9]{1,10}$")
_UI_HTML_PATH = Path(__file__).with_name("ui.html")


def _safe_suffix(filename: str | None) -> str:
    """Return a sanitized extension (preserving compound archive suffixes); never trust paths."""
    low_name = Path(filename or "").name.lower()
    for compound in _COMPOUND_EXTS:
        if low_name.endswith(compound):
            return compound
    suffix = Path(low_name).suffix.lower()
    return suffix if _SUFFIX_RE.match(suffix) else ".bin"


def _safe_display_name(filename: str | None, fallback: str = "upload") -> str:
    """Return a basename stripped of control characters for reports and downloads."""
    base = Path(filename or fallback).name.replace("\\", "_").replace("/", "_")
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", base).strip()
    return cleaned[:180] or fallback


def create_app(max_bytes: int = DEFAULT_MAX_BYTES) -> FastAPI:
    app = FastAPI(title="DocFence", version=__version__)

    @app.get("/", response_class=HTMLResponse)
    def workbench_index() -> HTMLResponse:
        return HTMLResponse(_UI_HTML_PATH.read_text(encoding="utf-8"))

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/demos")
    def api_demos() -> dict[str, Any]:
        return {"version": __version__, "demos": list_demos()}

    @app.post("/api/demo/{demo_id}")
    def api_run_demo(demo_id: str) -> dict[str, Any]:
        try:
            filename, data = generate_demo_bytes(demo_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=_safe_suffix(filename), prefix="docfence-demo-"
            ) as handle:
                handle.write(data)
                tmp_path = Path(handle.name)
            return build_ui_payload(tmp_path, display_name=filename)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    @app.post("/api/scan-ui")
    async def api_scan_ui(file: Annotated[UploadFile, File()]) -> dict[str, Any]:
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(status_code=413, detail=f"file exceeds {max_bytes} bytes")
        if not data:
            raise HTTPException(status_code=400, detail="empty file")
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=_safe_suffix(file.filename), prefix="docfence-ui-"
            ) as handle:
                handle.write(data)
                tmp_path = Path(handle.name)
            return build_ui_payload(tmp_path, display_name=_safe_display_name(file.filename))
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"scan failed: {exc}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    @app.post("/scan")
    async def scan(
        file: Annotated[UploadFile, File()],
        output: str = Query("json", pattern="^(json|sarif)$"),
    ) -> dict[str, Any]:
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(status_code=413, detail=f"file exceeds {max_bytes} bytes")
        if not data:
            raise HTTPException(status_code=400, detail="empty file")
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=_safe_suffix(file.filename), prefix="docfence-"
            ) as handle:
                handle.write(data)
                tmp_path = Path(handle.name)
            report = scan_file(tmp_path)
            safe_name = _safe_display_name(file.filename)
            report.source_path = safe_name
        except HTTPException:
            raise
        except Exception as exc:  # structured error, no stack trace leak
            raise HTTPException(status_code=400, detail=f"scan failed: {exc}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        if output == "sarif":
            return report_to_sarif(report)
        payload = report.to_dict()
        payload["sanitized_text"] = report.sanitized_text
        return payload

    return app


app = create_app()

__all__ = ["DEFAULT_MAX_BYTES", "app", "create_app"]

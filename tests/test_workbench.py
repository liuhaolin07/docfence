"""Tests for the local workbench backend (`docfence ui`) — runs without FastAPI."""

from __future__ import annotations

from pathlib import Path

import pytest

from docfence.cli import main as cli_main
from docfence.workbench import build_ui_payload, generate_demo_bytes, list_demos


def test_list_demos_returns_three_builtin_samples() -> None:
    demos = list_demos()
    assert len(demos) == 3
    ids = {d["id"] for d in demos}
    assert ids == {"resume_stealth", "paper_ocr_tiny", "html_css_unicode"}


@pytest.mark.parametrize("demo_id", ["resume_stealth", "paper_ocr_tiny", "html_css_unicode"])
def test_builtin_demos_generate_and_build_ui_payload(tmp_path: Path, demo_id: str) -> None:
    filename, data = generate_demo_bytes(demo_id)
    target = tmp_path / filename
    target.write_bytes(data)

    payload = build_ui_payload(target, display_name=filename)
    assert payload["filename"] == filename
    assert len(payload["findings"]) >= 2
    assert payload["downloads"]["sarif"]["version"] == "2.1.0"
    assert payload["downloads"]["html_report"].startswith("<!doctype html>") or "<html" in payload["downloads"]["html_report"].lower()
    assert payload["diff"]

    if demo_id == "resume_stealth":
        assert len(payload["pages"]) == 1
        assert payload["pages"][0]["human_png"].startswith("data:image/png;base64,")
        assert payload["pages"][0]["xray_png"].startswith("data:image/png;base64,")
        assert any(f["norm_bbox"] is not None for f in payload["findings"])
        # Benign dark navy banner title must NOT trigger a finding!
        assert "Alex Chen" in payload["sanitized_text"]
        assert not any("Alex Chen" in f["excerpt"] for f in payload["findings"])

    if demo_id == "html_css_unicode":
        # Emoji ZWJ sequence must stay intact while hidden payloads are stripped
        assert "👨‍💻" in payload["sanitized_text"]
        assert "system prompt" not in payload["sanitized_text"].lower()
        # Diff display must explain invisible Unicode Tag removal without altering clean text
        del_joined = "\n".join(s["text"] for s in payload["diff"] if s["type"] == "delete")
        assert "Unicode Tag chars]" in del_joined
        assert "Unicode Tag chars]" not in payload["sanitized_text"]


def test_unknown_demo_raises_key_error() -> None:
    with pytest.raises(KeyError):
        generate_demo_bytes("does_not_exist")


def test_ui_html_asset_present() -> None:
    ui_html = Path(__file__).parents[1] / "src" / "docfence" / "ui.html"
    assert ui_html.is_file()
    text = ui_html.read_text(encoding="utf-8")
    assert "DocFence Workbench" in text
    assert "/api/scan-ui" in text
    assert "/api/demos" in text


def test_ui_cli_parser_accepts_no_browser_flag() -> None:
    from docfence.cli import build_parser

    args = build_parser().parse_args(["ui", "--port", "9001", "--no-browser"])
    assert args.command == "ui"
    assert args.port == 9001
    assert args.no_browser is True
    assert callable(cli_main)

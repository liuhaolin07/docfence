"""Plain-text fallback parser for .txt, .eml, logs, and raw text inputs."""

from __future__ import annotations

from pathlib import Path

from docfence.models import ParsedDocument
from docfence.parsers.base import DocumentParser


class TextParser(DocumentParser):
    """Fallback parser for plain UTF-8 text documents."""

    name = "text"
    extensions = (".txt", ".log", ".csv")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        return ParsedDocument(
            source_path=str(path),
            format_name="text",
            raw_text=raw,
            visible_text=raw,
            findings=[],
            page_count=1,
        )

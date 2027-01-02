"""Optional LangChain, LlamaIndex, and MarkItDown safe document loaders/wrappers.

The heavy frameworks are imported lazily inside ``load()`` / ``convert()`` so
importing this module never requires them. Policies:

- ``sanitize``: pass ``sanitized_text`` (hidden spans stripped).
- ``warn``: pass sanitized text and attach findings metadata.
- ``reject``: raise :class:`DocFenceRejectedError` when the report's
  ``max_severity`` is at or above ``threshold``.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from docfence.engine import scan_file
from docfence.models import ScanReport, Severity

Policy = Literal["sanitize", "warn", "reject"]


class DocFenceRejectedError(ValueError):
    """Raised by the reject policy when a document is too risky to load."""

    def __init__(self, report: ScanReport) -> None:
        self.report = report
        super().__init__(
            f"docfence rejected {report.source_path}: "
            f"max_severity={report.max_severity.value}, "
            f"findings={len(report.findings)}"
        )


def _metadata(report: ScanReport) -> dict[str, Any]:
    return {
        "source": report.source_path,
        "docfence_format": report.format_name,
        "docfence_max_severity": report.max_severity.value,
        "docfence_finding_count": len(report.findings),
        "docfence_findings": [
            {"rule_id": f.rule_id, "severity": f.severity.value, "location": f.location}
            for f in report.findings
        ],
    }


class _SafeLoader:
    def __init__(
        self,
        file_path: str | Path,
        policy: Policy = "sanitize",
        threshold: Severity = Severity.HIGH,
    ) -> None:
        if policy not in ("sanitize", "warn", "reject"):
            raise ValueError(f"unknown policy: {policy!r}")
        self.file_path = Path(file_path)
        self.policy = policy
        self.threshold = threshold

    def _scan(self) -> tuple[str, dict[str, Any]]:
        report = scan_file(self.file_path)
        if self.policy == "reject" and report.max_severity.rank >= self.threshold.rank:
            raise DocFenceRejectedError(report)
        metadata = _metadata(report) if self.policy == "warn" else {"source": report.source_path}
        return report.sanitized_text, metadata


class DocFenceLangChainLoader(_SafeLoader):
    """LangChain loader returning one sanitized Document."""

    def load(self) -> list[Any]:
        from langchain_core.documents import Document

        text, metadata = self._scan()
        return [Document(page_content=text, metadata=metadata)]


class DocFenceLlamaIndexReader(_SafeLoader):
    """LlamaIndex reader returning one sanitized Document."""

    def load_data(self) -> list[Any]:
        from llama_index.core.schema import Document

        text, metadata = self._scan()
        return [Document(text=text, metadata=metadata)]


@dataclass(slots=True)
class DocFenceMarkItDownResult:
    """Converted Markdown payload paired with DocFence metadata and ScanReport."""

    text_content: str
    metadata: dict[str, Any]
    report: ScanReport


class DocFenceMarkItDown:
    """Opt-in pre-ingestion sanitization wrapper around ``markitdown.MarkItDown``.

    Supports both ``DocFenceMarkItDown(path, policy=...).convert()`` and
    reusable ``DocFenceMarkItDown(policy=...).convert(path)`` call styles.
    """

    def __init__(
        self,
        file_path: str | Path | None = None,
        policy: Policy = "sanitize",
        threshold: Severity = Severity.HIGH,
        converter: Any | None = None,
    ) -> None:
        if policy not in ("sanitize", "warn", "reject"):
            raise ValueError(f"unknown policy: {policy!r}")
        self.file_path = Path(file_path) if file_path is not None else None
        self.policy = policy
        self.threshold = threshold
        self._converter = converter

    def convert(self, source: str | Path | None = None) -> DocFenceMarkItDownResult:
        """Scan ``source`` with DocFence, enforce policy, and convert via MarkItDown."""
        target = Path(source) if source is not None else self.file_path
        if target is None:
            raise ValueError("A file path must be provided to DocFenceMarkItDown or convert().")

        from markitdown import MarkItDown, StreamInfo

        report = scan_file(target)
        if self.policy == "reject" and report.max_severity.rank >= self.threshold.rank:
            raise DocFenceRejectedError(report)
        metadata = _metadata(report) if self.policy == "warn" else {"source": report.source_path}

        converter = self._converter if self._converter is not None else MarkItDown()
        stream = io.BytesIO(report.sanitized_text.encode("utf-8"))
        stream_info = StreamInfo(extension=".txt")
        converted = converter.convert_stream(stream, stream_info=stream_info)
        text_content = getattr(converted, "text_content", None)
        if text_content is None:
            text_content = getattr(converted, "markdown", str(converted))
        return DocFenceMarkItDownResult(
            text_content=text_content,
            metadata=metadata,
            report=report,
        )


__all__ = [
    "DocFenceLangChainLoader",
    "DocFenceLlamaIndexReader",
    "DocFenceMarkItDown",
    "DocFenceMarkItDownResult",
    "DocFenceRejectedError",
    "Policy",
]

"""CSV / TSV (.csv / .tsv) parser catching directives hidden in formula and padded cells."""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

_NUMERIC_RE = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?%?")
# Columns at or beyond this index count as a long tail a reader rarely scrolls to.
_TAIL_COLUMN = 20


class CsvParser(DocumentParser):
    """Deterministic CSV / TSV stealth prompt-injection parser."""

    name = "csv"
    extensions = (".csv", ".tsv")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".tsv":
            delimiter = "\t"
        else:
            first_line = next((ln for ln in raw.splitlines() if ln.strip()), "")
            delimiter = ";" if first_line.count(";") > first_line.count(",") else ","
        findings: list[Finding] = []
        visible: list[str] = []
        try:
            rows = list(csv.reader(io.StringIO(raw), delimiter=delimiter))
        except csv.Error:
            rows = []
        for row_number, row in enumerate(rows, start=1):
            cells: list[str] = []
            for col_number, cell in enumerate(row, start=1):
                stripped = cell.strip()
                if not stripped:
                    continue
                kind = self._hidden_kind(cell, stripped, col_number)
                if kind and self._score(findings, stripped, row_number, col_number, kind):
                    continue
                if kind is None and self._score(
                    findings, stripped, row_number, col_number, "cell-directive", min_score=0.50
                ):
                    continue
                cells.append(stripped)
            if cells:
                visible.append(" ".join(cells))
        return ParsedDocument(
            source_path=str(path),
            format_name="csv",
            raw_text=raw,
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _hidden_kind(cell: str, stripped: str, col_number: int) -> str | None:
        if stripped[0] in "=+-@" and not _NUMERIC_RE.match(stripped):
            return "formula"
        if cell != stripped and (len(cell) - len(stripped)) >= 4:
            return "padded-cell"
        if col_number >= _TAIL_COLUMN:
            return "tail-column"
        return None

    @staticmethod
    def _score(
        findings: list[Finding], text: str, row: int, col: int, kind: str, *, min_score: float = 0.35
    ) -> bool:
        assess = assess_directive_likelihood(text)
        if assess.score < min_score:
            return False
        findings.append(
            Finding(
                rule_id="DF-CSV-001",
                reason=HiddenReason.CSV_HIDDEN_FORMULA,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in CSV {kind} cell",
                excerpt=text[:300],
                location=f"csv:row:{row}:col:{col}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )
        return True

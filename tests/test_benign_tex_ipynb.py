"""Regression cases for ordinary academic documents and notebook outputs."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path

from PIL import Image, ImageDraw

from docfence.engine import scan_file
from docfence.models import Severity


def test_academic_paper_preserves_visible_content(tmp_path: Path) -> None:
    paper = tmp_path / "measurements.tex"
    paper.write_text(
        r"""\documentclass{article}
\begin{document}
\section{Measurements}
% TODO: add the uncertainty estimates
The sample mean is $\bar{x} = \frac{1}{n}\sum_{i=1}^n x_i$.
\begin{tabular}{lr}
Control & \phantom{0}8 \\
Treatment & 12 \\
\end{tabular}
\iffalse
Draft caption for the preliminary table.
\fi
We follow the method of \cite{fisher1925}.
\bibliographystyle{plain}
\bibliography{references}
\end{document}
""",
        encoding="utf-8",
    )
    report = scan_file(paper)
    assert all(f.severity.rank < Severity.MEDIUM.rank for f in report.findings)
    assert "Measurements" in report.sanitized_text
    assert "The sample mean" in report.sanitized_text
    assert "Treatment" in report.sanitized_text
    assert "We follow the method" in report.sanitized_text


def test_notebook_preserves_markdown_code_and_table(tmp_path: Path) -> None:
    plot = Image.new("RGB", (32, 16), "white")
    ImageDraw.Draw(plot).line([(0, 14), (12, 9), (31, 2)], fill="blue")
    buffer = io.BytesIO()
    plot.save(buffer, format="PNG")
    png = base64.b64encode(buffer.getvalue()).decode("ascii")
    html = (
        '<table class="dataframe"><thead><tr><th>Yield</th></tr></thead>'
        '<tbody><tr><td>12.5</td></tr></tbody></table>'
        f'<img alt="Trend" src="data:image/png;base64,{png}">'
    )
    notebook = {
        "nbformat": 4,
        "nbformat_minor": 4,
        "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3"}},
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["Growth model $y = ax + b$"]},
            {
                "cell_type": "code",
                "metadata": {},
                "execution_count": 1,
                "source": ["display(results, trend)"],
                "outputs": [
                    {"output_type": "display_data", "metadata": {}, "data": {"text/html": html}}
                ],
            },
        ],
    }
    path = tmp_path / "growth.ipynb"
    path.write_text(json.dumps(notebook), encoding="utf-8")
    report = scan_file(path)
    assert all(f.severity.rank < Severity.MEDIUM.rank for f in report.findings)
    for visible in ("Growth model $y = ax + b$", "display(results, trend)", "Yield", "12.5"):
        assert visible in report.sanitized_text

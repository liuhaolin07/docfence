"""X-Ray visual diff renderer: 'What a Human Sees' vs 'What an AI Sees'."""

from __future__ import annotations

import base64
import html
import io
from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw, ImageFont

from docfence.models import Finding, ScanReport, Severity

_SEV_COLORS: dict[Severity, tuple[int, int, int]] = {
    Severity.CRITICAL: (220, 38, 38),
    Severity.HIGH: (234, 88, 12),
    Severity.MEDIUM: (202, 138, 4),
    Severity.LOW: (37, 99, 235),
    Severity.INFO: (100, 116, 139),
}


def _load_font(size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    for candidate in ("arial.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf"):
        try:
            return ImageFont.truetype(candidate, size=size)
        except Exception:
            continue
    return ImageFont.load_default()


def render_pdf_xray(
    pdf_path: Path,
    report: ScanReport,
    output_path: Path,
    page_number: int | None = None,
    dpi: int = 150,
) -> Path:
    """Render a side-by-side PNG comparing Human View vs DocFence X-Ray View."""
    doc = pymupdf.open(str(pdf_path))
    try:
        # Pick the first page that has a bbox finding unless explicitly requested.
        if page_number is None:
            pages_with_boxes = [f.page for f in report.findings if f.page and f.bbox]
            target_page_no = pages_with_boxes[0] if pages_with_boxes else 1
        else:
            target_page_no = max(1, min(page_number, len(doc)))

        page = doc[target_page_no - 1]
        pix = page.get_pixmap(dpi=dpi, alpha=False)
        human_img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
        xray_img = human_img.copy().convert("RGBA")

        overlay = Image.new("RGBA", xray_img.size, (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        badge_font = _load_font(16)
        text_font = _load_font(13)
        header_font = _load_font(20)

        scale_x = human_img.width / max(page.rect.width, 1.0)
        scale_y = human_img.height / max(page.rect.height, 1.0)

        page_findings = sorted(
            (f for f in report.findings if f.page == target_page_no),
            key=lambda f: (f.bbox.y0 if f.bbox else 99999.0, f.bbox.x0 if f.bbox else 0.0),
        )
        legend_lines: list[tuple[Severity, str]] = []

        for idx, finding in enumerate(page_findings, start=1):
            rgb = _SEV_COLORS.get(finding.severity, (220, 38, 38))
            excerpt_clean = " ".join(finding.excerpt.split())[:110]
            legend_lines.append(
                (
                    finding.severity,
                    f"#{idx} [{finding.severity.value.upper()}] {finding.reason.value}: \"{excerpt_clean}\"",
                )
            )
            if not finding.bbox:
                continue
            bx0 = min(max(2, int((finding.bbox.x0 - page.rect.x0) * scale_x) - 4), max(2, human_img.width - 32))
            by0 = min(max(2, int((finding.bbox.y0 - page.rect.y0) * scale_y) - 4), max(2, human_img.height - 24))
            bx1 = min(human_img.width - 2, max(bx0 + 28, int((finding.bbox.x1 - page.rect.x0) * scale_x) + 4))
            by1 = min(human_img.height - 2, max(by0 + 20, int((finding.bbox.y1 - page.rect.y0) * scale_y) + 4))

            draw.rectangle(
                [bx0, by0, bx1, by1],
                fill=(rgb[0], rgb[1], rgb[2], 65),
                outline=(rgb[0], rgb[1], rgb[2], 240),
                width=3,
            )
            label = f"#{idx} {finding.severity.value.upper()}"
            tag_h = 22
            tag_w = max(110, len(label) * 9)
            tag_x0 = min(bx0, max(2, human_img.width - tag_w - 2))
            tag_y0 = max(0, by0 - tag_h)
            draw.rectangle([tag_x0, tag_y0, min(human_img.width - 2, tag_x0 + tag_w), tag_y0 + tag_h], fill=(*rgb, 235))
            draw.text((tag_x0 + 6, tag_y0 + 3), label, fill=(255, 255, 255, 255), font=badge_font)

            # Reveal the hidden text visibly right inside/below the callout box.
            reveal = excerpt_clean[:64]
            draw.text((tag_x0 + 6, min(human_img.height - 18, by1 + 2)), reveal, fill=(*rgb, 255), font=text_font)

        # Also list metadata/unicode findings not tied to a page bbox.
        for finding in report.findings:
            if finding.page is None:
                excerpt_clean = " ".join(finding.excerpt.split())[:110]
                legend_lines.append(
                    (
                        finding.severity,
                        f"[GLOBAL/{finding.severity.value.upper()}] {finding.location} ({finding.reason.value}): \"{excerpt_clean}\"",
                    )
                )

        xray_composited = Image.alpha_composite(xray_img, overlay).convert("RGB")

        gap = 24
        header_h = 48
        legend_h = max(64, 36 + 24 * len(legend_lines[:10]))
        canvas_w = human_img.width * 2 + gap * 3
        canvas_h = header_h + human_img.height + legend_h + gap

        canvas = Image.new("RGB", (canvas_w, canvas_h), (15, 23, 42))
        cdraw = ImageDraw.Draw(canvas)

        cdraw.text((gap, 12), f"Human View (Page {target_page_no})", fill=(226, 232, 240), font=header_font)
        cdraw.text(
            (gap * 2 + human_img.width, 12),
            f"DocFence X-Ray — {len(report.findings)} Hidden Payload(s) Revealed",
            fill=(248, 113, 113),
            font=header_font,
        )

        canvas.paste(human_img, (gap, header_h))
        canvas.paste(xray_composited, (gap * 2 + human_img.width, header_h))

        ly = header_h + human_img.height + 16
        cdraw.text((gap, ly), "Revealed Hidden Content:", fill=(248, 250, 252), font=badge_font)
        ly += 24
        if not legend_lines:
            cdraw.text((gap, ly), "No hidden payloads detected on this document.", fill=(74, 222, 128), font=text_font)
        else:
            for sev, line in legend_lines[:10]:
                rgb = _SEV_COLORS.get(sev, (248, 113, 113))
                bright = tuple(min(255, c + 35) for c in rgb)
                cdraw.text((gap, ly), line, fill=bright, font=text_font)
                ly += 22

        output_path.parent.mkdir(parents=True, exist_ok=True)
        canvas.save(str(output_path), format="PNG")
        return output_path
    finally:
        doc.close()


def render_html_report(
    report: ScanReport,
    output_path: Path,
    xray_image_path: Path | None = None,
) -> Path:
    """Generate a self-contained HTML X-Ray audit report."""
    img_block = ""
    if xray_image_path and xray_image_path.exists():
        b64 = base64.b64encode(xray_image_path.read_bytes()).decode("ascii")
        img_block = f"""
        <section class="card">
          <h2>Visual X-Ray Diff</h2>
          <img src="data:image/png;base64,{b64}" alt="DocFence X-Ray Diff" style="width:100%;border-radius:8px;border:1px solid #334155;" />
        </section>
        """

    rows: list[str] = []
    for f in report.findings:
        rows.append(_render_finding_row(f))
    encrypted_entries = report.metadata.get("skipped_encrypted_entries")
    state = report.coverage["state"]
    incomplete = state != "scanned"
    archive_warning = ""
    empty_findings = '<tr><td colspan="5" style="text-align:center;color:#4ade80;">No hidden prompt injections detected.</td></tr>'
    if encrypted_entries:
        status = "PARTIALLY SCANNED" if report.metadata.get("scanned_files") else "NOT SCANNED"
        archive_warning = (
            f'<p style="color:#fde68a;">{status}: encrypted ZIP entries were not inspected. '
            'Do not treat zero findings as safe.</p>'
        )
        empty_findings = '<tr><td colspan="5" style="color:#fde68a;">No findings reported; encrypted entries were not inspected.</td></tr>'
    elif incomplete:
        status = {"partial": "PARTIALLY SCANNED", "not_scanned": "NOT SCANNED", "parse_error": "PARSE ERROR"}[state]
        archive_warning = (
            f'<p style="color:#fde68a;">{status}: Some or all content was not inspected. '
            'Do not treat zero findings as safe.</p>'
        )
        empty_findings = '<tr><td colspan="5" style="color:#fde68a;">No findings reported; scan incomplete.</td></tr>'
    findings_html = "\n".join(rows) if rows else empty_findings

    benign_html = "".join(f"<li>{html.escape(note)}</li>" for note in report.benign_notes)
    benign_heading = "Scan Notes" if incomplete else "Benign Guard Notes"
    benign_section = (
        f'<section class="card"><h2>{benign_heading}</h2><ul>{benign_html}</ul></section>'
        if benign_html
        else ""
    )

    clean_heading = (
        "Sanitized Text from Inspected Entries" if incomplete else "Sanitized Safe Text (Ready for LLM / RAG)"
    )
    page_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DocFence X-Ray Report — {html.escape(Path(report.source_path).name)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
    h1, h2 {{ margin-top: 0; }}
    .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }}
    .metric {{ background: #0f172a; padding: 14px; border-radius: 8px; border: 1px solid #334155; }}
    .metric .label {{ font-size: 12px; color: #94a3b8; }}
    .metric .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid #334155; vertical-align: top; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
    .critical {{ background: #dc2626; color: #fff; }}
    .high {{ background: #ea580c; color: #fff; }}
    .medium {{ background: #ca8a04; color: #fff; }}
    .low {{ background: #2563eb; color: #fff; }}
    .info {{ background: #475569; color: #fff; }}
    pre {{ background: #0f172a; padding: 14px; border-radius: 8px; overflow-x: auto; white-space: pre-wrap; max-height: 320px; border: 1px solid #334155; }}
    code {{ color: #fca5a5; }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="card">
      <h1>DocFence Security X-Ray Report</h1>
      <p>Target: <code>{html.escape(report.source_path)}</code> · Format: <strong>{html.escape(report.format_name.upper())}</strong> · Pages: {report.page_count}</p>
      {archive_warning}
      <div class="metrics">
        <div class="metric"><div class="label">Max Severity</div><div class="val"><span class="badge {report.max_severity.value}">{report.max_severity.value}</span></div></div>
        <div class="metric"><div class="label">Findings</div><div class="val">{len(report.findings)}</div></div>
        <div class="metric"><div class="label">Removed Hidden Chars</div><div class="val">{report.removed_chars}</div></div>
        <div class="metric"><div class="label">Clean Text Length</div><div class="val">{len(report.sanitized_text)}</div></div>
      </div>
    </section>
    {img_block}
    <section class="card">
      <h2>Detected Hidden Payloads</h2>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Revealed Hidden Excerpt</th><th>Evidence</th></tr></thead>
        <tbody>{findings_html}</tbody>
      </table>
    </section>
    {benign_section}
    <section class="card">
      <h2>{clean_heading}</h2>
      <pre>{html.escape(report.sanitized_text)}</pre>
    </section>
  </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(page_html, encoding="utf-8")
    return output_path


def _render_finding_row(finding: Finding) -> str:
    ev_items = ", ".join(f"{k}={v}" for k, v in list(finding.evidence.items())[:5])
    if finding.directive_signals:
        ev_items += f" | signals={','.join(finding.directive_signals)}"
    return (
        f"<tr>"
        f'<td><span class="badge {finding.severity.value}">{finding.severity.value}</span></td>'
        f"<td><strong>{html.escape(finding.rule_id)}</strong><br/><small>{html.escape(finding.reason.value)}</small></td>"
        f"<td>{html.escape(finding.location)}</td>"
        f"<td><code>{html.escape(finding.excerpt)}</code></td>"
        f"<td><small>{html.escape(ev_items)}</small></td>"
        f"</tr>"
    )


def render_pdf_xray_bytes(pdf_path: Path, report: ScanReport) -> bytes:
    """In-memory helper returning PNG bytes for programmatic integrations."""
    buf = io.BytesIO()
    tmp = Path(pdf_path).with_suffix(".tmp.xray.png")
    try:
        render_pdf_xray(pdf_path, report, tmp)
        buf.write(tmp.read_bytes())
        return buf.getvalue()
    finally:
        if tmp.exists():
            tmp.unlink()

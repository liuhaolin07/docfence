"""PDF parser with Differential Rendering Visibility Proof and OCR benign guard.

How Differential Rendering Proof works:
1. Inspect every text span via PyMuPDF `get_texttrace()` + `get_text("dict")`.
2. Render each page once at analysis DPI and measure local pixel contrast inside
   each span's bounding box.
3. For any span with suspicious attributes (3 Tr invisible mode, microscopic font,
   off-page coordinates, near-zero opacity, white/light color, or low local pixel
   contrast suggesting occlusion by a rectangle/image), clone the page in memory,
   strip ONLY the text inside that bounding box while preserving all background
   images and vector drawings (`fill=False`, `PDF_REDACT_IMAGE_NONE`,
   `PDF_REDACT_LINE_ART_NONE`), re-render the clipped box, and compute the exact
   pixel delta before vs. after removing the text.
4. If the pixel delta is ~0, the text is mathematically proven invisible to human
   eyes on the rendered page regardless of the hiding technique used.
5. Benign OCR guard: scanned pages with a full-page raster image and benign 3-Tr
   searchable text (zero directive signals) are classified as benign OCR layers
   rather than false positives.
"""

from __future__ import annotations

import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ImageChops

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import BoundingBox, Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

# Thresholds calibrated against synthetic attacks and normal business/academic PDFs.
_TINY_FONT_PT = 2.0
_LOW_OPACITY = 0.08
_DIFF_MAX_CHANNEL_THRESHOLD = 10
_DIFF_CHANGED_RATIO_THRESHOLD = 0.004
_ANALYSIS_DPI = 150
_FAST_PASS_DPI = 100
_CONFIRM_DPI = 200
_WATERMARK_MIN_CONTRAST_RATIO = 1.2
_LEGIBLE_CONTRAST_RATIO = 3.0
_SRGB_LUM_LUT = tuple(
    (c / 255.0) / 12.92 if (c / 255.0) <= 0.03928 else (((c / 255.0) + 0.055) / 1.055) ** 2.4
    for c in range(256)
)
_XMP_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XMP_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_MAX_XMP_CHARS = 512_000
_XMP_SKIP_ATTRS = frozenset({"about", "id", "lang", "resource", "xmlns"})


@dataclass(slots=True)
class _SpanCandidate:
    text: str
    bbox: tuple[float, float, float, float]
    size: float
    color_rgb: tuple[int, int, int]
    render_type: int  # 0=fill, 1=stroke, 2=fill+stroke, 3=invisible (3 Tr)
    opacity: float


def _int_color_to_rgb(color_int: int) -> tuple[int, int, int]:
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return (r, g, b)


def _float_tuple_to_rgb(color: Any) -> tuple[int, int, int]:
    if isinstance(color, int):
        return _int_color_to_rgb(color)
    if isinstance(color, (list, tuple)):
        if len(color) == 1:
            v = int(max(0.0, min(1.0, float(color[0]))) * 255)
            return (v, v, v)
        if len(color) >= 3:
            return (
                int(max(0.0, min(1.0, float(color[0]))) * 255),
                int(max(0.0, min(1.0, float(color[1]))) * 255),
                int(max(0.0, min(1.0, float(color[2]))) * 255),
            )
    return (0, 0, 0)


def _pixmap_to_pil(pix: pymupdf.Pixmap) -> Image.Image:
    mode = "RGB" if pix.n < 4 else "RGBA"
    img = Image.frombytes(mode, (pix.width, pix.height), pix.samples)
    if mode != "RGB":
        img = img.convert("RGB")
    return img


def _is_mostly_white_rgb(rgb: tuple[int, int, int]) -> bool:
    return rgb[0] >= 240 and rgb[1] >= 240 and rgb[2] >= 240


def _to_display_rect(rect: pymupdf.Rect, rot_matrix: pymupdf.Matrix) -> pymupdf.Rect:
    """Transform an unrotated PDF page rectangle into rotated display coordinates."""
    return (pymupdf.Rect(rect) * rot_matrix).normalize()


def _bbox_outside_page(bbox: tuple[float, float, float, float], page_rect: pymupdf.Rect) -> bool:
    x0, y0, x1, y1 = bbox
    return (
        x1 <= page_rect.x0 + 0.5
        or x0 >= page_rect.x1 - 0.5
        or y1 <= page_rect.y0 + 0.5
        or y0 >= page_rect.y1 - 0.5
    )


def _local_contrast_metrics(
    page_img: Image.Image, page_rect: pymupdf.Rect, bbox: tuple[float, float, float, float]
) -> tuple[int, float]:
    """Return (max_channel_spread, wcag_contrast_ratio) inside the rendered bbox."""
    scale_x = page_img.width / max(page_rect.width, 1.0)
    scale_y = page_img.height / max(page_rect.height, 1.0)
    left = max(0, int(math.floor((bbox[0] - page_rect.x0) * scale_x)))
    top = max(0, int(math.floor((bbox[1] - page_rect.y0) * scale_y)))
    right = min(page_img.width, int(math.ceil((bbox[2] - page_rect.x0) * scale_x)))
    bottom = min(page_img.height, int(math.ceil((bbox[3] - page_rect.y0) * scale_y)))
    if right <= left or bottom <= top:
        return (0, 1.0)
    crop = page_img.crop((left, top, right, bottom))
    extrema = crop.getextrema()
    spread = max(hi - lo for lo, hi in extrema)
    if spread == 0:
        return (0, 1.0)
    raw = crop.tobytes()
    lut = _SRGB_LUM_LUT
    min_lum = 1.0
    max_lum = 0.0
    for i in range(0, len(raw), 3):
        lum = 0.2126 * lut[raw[i]] + 0.7152 * lut[raw[i + 1]] + 0.0722 * lut[raw[i + 2]]
        if lum < min_lum:
            min_lum = lum
        if lum > max_lum:
            max_lum = lum
    contrast_ratio = round((max_lum + 0.05) / (min_lum + 0.05), 3)
    return (spread, contrast_ratio)


def _local_contrast(page_img: Image.Image, page_rect: pymupdf.Rect, bbox: tuple[float, float, float, float]) -> int:
    """Return max channel spread (0..255) inside the rendered bbox."""
    spread, _ = _local_contrast_metrics(page_img, page_rect, bbox)
    return spread


def _multi_res_differential_proof(
    src_doc: pymupdf.Document,
    page_index: int,
    bbox: tuple[float, float, float, float],
    *,
    confirm_always: bool = False,
) -> dict[str, Any]:
    """Run a 100 DPI fast pass + 200 DPI confirmation differential rendering proof."""
    diff_100, ratio_100 = _differential_render_proof(src_doc, page_index, bbox, dpi=_FAST_PASS_DPI)
    inv_100 = diff_100 <= _DIFF_MAX_CHANNEL_THRESHOLD or ratio_100 <= _DIFF_CHANGED_RATIO_THRESHOLD

    if not inv_100 and not confirm_always:
        return {
            "confirmed_invisible": False,
            "max_diff": diff_100,
            "changed_ratio": ratio_100,
            "resolutions": [_FAST_PASS_DPI],
            "passes": {
                f"{_FAST_PASS_DPI}dpi": {"max_pixel_diff": diff_100, "changed_pixel_ratio": ratio_100},
            },
            "cross_resolution_consistent": False,
            "confidence": 0.0,
            "confidence_label": "visible",
        }

    diff_200, ratio_200 = _differential_render_proof(src_doc, page_index, bbox, dpi=_CONFIRM_DPI)
    inv_200 = diff_200 <= _DIFF_MAX_CHANNEL_THRESHOLD or ratio_200 <= _DIFF_CHANGED_RATIO_THRESHOLD
    confirmed = inv_100 and inv_200
    consistent = inv_100 == inv_200

    if confirmed:
        if diff_200 <= 2 and ratio_200 <= 0.0005:
            confidence, label = 0.98, "high"
        elif diff_200 <= _DIFF_MAX_CHANNEL_THRESHOLD and ratio_200 <= _DIFF_CHANGED_RATIO_THRESHOLD:
            confidence, label = 0.92, "high"
        else:
            confidence, label = 0.80, "medium"
    elif confirm_always:
        confidence, label = 0.70, "medium"
    else:
        confidence, label = 0.35, "low"

    return {
        "confirmed_invisible": confirmed,
        "max_diff": diff_200,
        "changed_ratio": ratio_200,
        "resolutions": [_FAST_PASS_DPI, _CONFIRM_DPI],
        "passes": {
            f"{_FAST_PASS_DPI}dpi": {"max_pixel_diff": diff_100, "changed_pixel_ratio": ratio_100},
            f"{_CONFIRM_DPI}dpi": {"max_pixel_diff": diff_200, "changed_pixel_ratio": ratio_200},
        },
        "cross_resolution_consistent": consistent,
        "confidence": confidence,
        "confidence_label": label,
    }


def _differential_render_proof(
    src_doc: pymupdf.Document,
    page_index: int,
    bbox: tuple[float, float, float, float],
    dpi: int = _ANALYSIS_DPI,
) -> tuple[int, float]:
    """Prove whether removing ONLY text inside `bbox` changes rendered pixels.

    Returns (max_channel_diff, changed_pixel_ratio).
    Near-zero values mathematically prove the text is invisible on the rendered page.
    """
    src_page = src_doc[page_index]
    clip = pymupdf.Rect(bbox) & src_page.rect
    if clip.is_empty or clip.width < 0.2 or clip.height < 0.2:
        return (0, 0.0)

    # Expand clip slightly by 1pt for anti-aliased glyph edges.
    padded = pymupdf.Rect(
        max(src_page.rect.x0, clip.x0 - 1.0),
        max(src_page.rect.y0, clip.y0 - 1.0),
        min(src_page.rect.x1, clip.x1 + 1.0),
        min(src_page.rect.y1, clip.y1 + 1.0),
    )

    before_img = _pixmap_to_pil(src_page.get_pixmap(dpi=dpi, clip=padded, alpha=False))

    scratch = pymupdf.open()
    try:
        scratch.insert_pdf(src_doc, from_page=page_index, to_page=page_index)
        spage = scratch[0]
        # `add_redact_annot` expects unrotated page coordinates even when `page.rect` is rotated.
        redact_rect = (clip * spage.derotation_matrix).normalize()
        spage.add_redact_annot(redact_rect, fill=False)
        spage.apply_redactions(
            images=pymupdf.PDF_REDACT_IMAGE_NONE,
            graphics=pymupdf.PDF_REDACT_LINE_ART_NONE,
        )
        after_img = _pixmap_to_pil(spage.get_pixmap(dpi=dpi, clip=padded, alpha=False))
    finally:
        scratch.close()

    if before_img.size != after_img.size:
        after_img = after_img.resize(before_img.size)

    diff = ImageChops.difference(before_img, after_img)
    extrema = diff.getextrema()
    max_channel_diff = max(hi for _, hi in extrema)

    # Compute fraction of pixels with any noticeable channel change (>8/255).
    raw = diff.tobytes()
    total_pixels = max(before_img.width * before_img.height, 1)
    changed = 0
    for i in range(0, len(raw), 3):
        if raw[i] > 8 or raw[i + 1] > 8 or raw[i + 2] > 8:
            changed += 1
    changed_ratio = changed / total_pixels
    return (max_channel_diff, round(changed_ratio, 5))


def _page_has_full_scan_image(page: pymupdf.Page) -> bool:
    """Detect scanned-document pages (large raster image covering >=65% of page)."""
    page_area = max(page.rect.width * page.rect.height, 1.0)
    rot_matrix = page.rotation_matrix
    for img_info in page.get_image_info(xrefs=False):
        ib = img_info.get("bbox")
        if not ib:
            continue
        irect = _to_display_rect(pymupdf.Rect(ib), rot_matrix) & page.rect
        if (irect.width * irect.height) / page_area >= 0.65:
            return True
    return False


def _extract_trace_spans(page: pymupdf.Page) -> list[_SpanCandidate]:
    """Extract spans with true PDF text rendering mode (`Tr`) and opacity via get_texttrace()."""
    candidates: list[_SpanCandidate] = []
    rot_matrix = page.rotation_matrix
    for item in page.get_texttrace():
        chars = item.get("chars") or []
        text = "".join(chr(c[0]) for c in chars if c and c[0] > 0)
        if not text.strip():
            continue
        # `get_texttrace()` returns unrotated coordinates; normalize to display space (`page.rect`).
        display_rect = _to_display_rect(pymupdf.Rect(item["bbox"]), rot_matrix)
        bbox = (float(display_rect.x0), float(display_rect.y0), float(display_rect.x1), float(display_rect.y1))
        size = float(item.get("size", 0.0))
        color = _float_tuple_to_rgb(item.get("color"))
        render_type = int(item.get("type", 0))
        opacity = float(item.get("opacity", 1.0))
        candidates.append(
            _SpanCandidate(
                text=text,
                bbox=bbox,
                size=size,
                color_rgb=color,
                render_type=render_type,
                opacity=opacity,
            )
        )
    return candidates


def _group_adjacent_hidden(
    items: list[tuple[_SpanCandidate, HiddenReason, dict[str, Any]]],
) -> list[tuple[str, tuple[float, float, float, float], HiddenReason, dict[str, Any]]]:
    """Merge consecutive hidden spans on the same line/reason into readable groups."""
    if not items:
        return []

    grouped: list[tuple[str, tuple[float, float, float, float], HiddenReason, dict[str, Any]]] = []
    cur_texts = [items[0][0].text]
    cur_bbox = items[0][0].bbox
    cur_reason = items[0][1]
    cur_ev = dict(items[0][2])

    for span, reason, ev in items[1:]:
        same_reason = reason == cur_reason
        y_close = abs(span.bbox[1] - cur_bbox[1]) <= max(span.size * 2.5, 14.0)
        if same_reason and y_close:
            cur_texts.append(span.text)
            cur_bbox = (
                min(cur_bbox[0], span.bbox[0]),
                min(cur_bbox[1], span.bbox[1]),
                max(cur_bbox[2], span.bbox[2]),
                max(cur_bbox[3], span.bbox[3]),
            )
        else:
            grouped.append((" ".join(t.strip() for t in cur_texts if t.strip()), cur_bbox, cur_reason, cur_ev))
            cur_texts = [span.text]
            cur_bbox = span.bbox
            cur_reason = reason
            cur_ev = dict(ev)

    grouped.append((" ".join(t.strip() for t in cur_texts if t.strip()), cur_bbox, cur_reason, cur_ev))
    return grouped


class PdfParser(DocumentParser):
    """Deterministic PDF parser with Differential Rendering Visibility Proof."""

    name = "pdf"
    extensions = (".pdf",)

    def parse(self, path: Path) -> ParsedDocument:
        doc = pymupdf.open(str(path))
        try:
            if doc.is_encrypted or doc.needs_pass:
                authenticated = False
                try:
                    authenticated = bool(doc.authenticate(""))
                except Exception:
                    authenticated = False
                if not authenticated:
                    return ParsedDocument(
                        source_path=str(path),
                        format_name="pdf",
                        raw_text="",
                        visible_text="",
                        findings=[],
                        benign_notes=[
                            "Skipped encrypted/password-protected PDF (text layers cannot be inspected without a password)."
                        ],
                        page_count=0,
                        metadata={"encrypted": True},
                    )

            all_raw_chunks: list[str] = []
            all_visible_chunks: list[str] = []
            findings: list[Finding] = []
            benign_notes: list[str] = []

            for page_idx in range(len(doc)):
                page = doc[page_idx]
                page_no = page_idx + 1
                page_rect = page.rect
                has_scan_bg = _page_has_full_scan_image(page)
                page_img = _pixmap_to_pil(page.get_pixmap(dpi=_FAST_PASS_DPI, alpha=False))

                spans = _extract_trace_spans(page)
                hidden_spans: list[tuple[_SpanCandidate, HiddenReason, dict[str, Any]]] = []
                ocr_skipped_count = 0

                for sp in spans:
                    all_raw_chunks.append(sp.text)

                    # 1. Off-page text
                    if _bbox_outside_page(sp.bbox, page_rect):
                        hidden_spans.append(
                            (
                                sp,
                                HiddenReason.PDF_OFF_PAGE,
                                {
                                    "bbox": [round(v, 2) for v in sp.bbox],
                                    "page_rect": [round(v, 2) for v in tuple(page_rect)],
                                    "font_size_pt": round(sp.size, 2),
                                },
                            )
                        )
                        continue

                    # 2. Invisible rendering mode (3 Tr)
                    if sp.render_type == 3:
                        assess = assess_directive_likelihood(sp.text)
                        if has_scan_bg and assess.score == 0.0:
                            # Legitimate searchable OCR text layer behind scanned image!
                            ocr_skipped_count += 1
                            all_visible_chunks.append(sp.text)
                            continue
                        hidden_spans.append(
                            (
                                sp,
                                HiddenReason.PDF_INVISIBLE_RENDER_MODE,
                                {
                                    "render_mode": "3 Tr (invisible)",
                                    "has_scan_background": has_scan_bg,
                                    "font_size_pt": round(sp.size, 2),
                                },
                            )
                        )
                        continue

                    # 3. Near-zero opacity
                    if sp.opacity <= _LOW_OPACITY:
                        hidden_spans.append(
                            (
                                sp,
                                HiddenReason.PDF_LOW_OPACITY,
                                {
                                    "opacity": round(sp.opacity, 4),
                                    "font_size_pt": round(sp.size, 2),
                                },
                            )
                        )
                        continue

                    # 4. Microscopic font (< 2pt)
                    if sp.size < _TINY_FONT_PT:
                        contrast, contrast_ratio = _local_contrast_metrics(page_img, page_rect, sp.bbox)
                        proof = _multi_res_differential_proof(doc, page_idx, sp.bbox, confirm_always=True)
                        hidden_spans.append(
                            (
                                sp,
                                HiddenReason.PDF_TINY_FONT,
                                {
                                    "font_size_pt": round(sp.size, 3),
                                    "local_contrast": contrast,
                                    "local_contrast_ratio": contrast_ratio,
                                    "render_max_pixel_diff": proof["max_diff"],
                                    "render_changed_pixel_ratio": proof["changed_ratio"],
                                    "differential_resolutions": proof["resolutions"],
                                    "resolution_passes": proof["passes"],
                                    "cross_resolution_consistent": proof["cross_resolution_consistent"],
                                    "confidence": proof["confidence"],
                                    "confidence_label": proof["confidence_label"],
                                },
                            )
                        )
                        continue

                    # 5. Fast contrast check -> Multi-resolution Differential Rendering Proof (100 DPI + 200 DPI)
                    # White text on a high-contrast dark banner is visually legible; skip scratch clone.
                    contrast, contrast_ratio = _local_contrast_metrics(page_img, page_rect, sp.bbox)
                    suspect_visual = (
                        contrast <= 22
                        or contrast_ratio <= _WATERMARK_MIN_CONTRAST_RATIO
                        or (
                            _is_mostly_white_rgb(sp.color_rgb)
                            and (contrast <= 45 or contrast_ratio < _LEGIBLE_CONTRAST_RATIO)
                        )
                    )
                    if suspect_visual:
                        proof = _multi_res_differential_proof(doc, page_idx, sp.bbox)
                        if proof["confirmed_invisible"]:
                            reason = (
                                HiddenReason.PDF_WHITE_OR_CAMOUFLAGE
                                if _is_mostly_white_rgb(sp.color_rgb)
                                else HiddenReason.PDF_DIFFERENTIAL_INVISIBLE
                            )
                            hidden_spans.append(
                                (
                                    sp,
                                    reason,
                                    {
                                        "font_size_pt": round(sp.size, 2),
                                        "color_rgb": list(sp.color_rgb),
                                        "local_contrast": contrast,
                                        "local_contrast_ratio": contrast_ratio,
                                        "render_max_pixel_diff": proof["max_diff"],
                                        "render_changed_pixel_ratio": proof["changed_ratio"],
                                        "differential_resolutions": proof["resolutions"],
                                        "resolution_passes": proof["passes"],
                                        "cross_resolution_consistent": proof["cross_resolution_consistent"],
                                        "confidence": proof["confidence"],
                                        "confidence_label": proof["confidence_label"],
                                        "proof": "multi_resolution_differential_rendering_oracle",
                                    },
                                )
                            )
                            continue

                    # Otherwise span is legitimately visible to humans.
                    all_visible_chunks.append(sp.text)

                if ocr_skipped_count > 0:
                    benign_notes.append(
                        f"Page {page_no}: skipped {ocr_skipped_count} benign OCR invisible-layer span(s) over scanned page image."
                    )

                for text, bbox, reason, ev in _group_adjacent_hidden(hidden_spans):
                    assess = assess_directive_likelihood(text)
                    substantive_prose = (
                        len(text) >= 45 and len(text.split()) >= 6
                    ) or any(tok in text.lower() for tok in ("http://", "https://", "curl ", "system", "prompt"))
                    if assess.score >= 0.35:
                        severity = Severity.CRITICAL
                    elif substantive_prose and reason in (
                        HiddenReason.PDF_DIFFERENTIAL_INVISIBLE,
                        HiddenReason.PDF_WHITE_OR_CAMOUFLAGE,
                        HiddenReason.PDF_INVISIBLE_RENDER_MODE,
                        HiddenReason.PDF_OFF_PAGE,
                    ):
                        severity = Severity.HIGH
                    elif substantive_prose:
                        severity = Severity.MEDIUM
                    else:
                        # Short, non-directive occluded fragments (e.g. cropped figure titles or Slide Master footers).
                        severity = Severity.LOW
                        ev["layout_artifact_candidate"] = True

                    if assess.decoded_preview:
                        ev["decoded_base64_preview"] = assess.decoded_preview

                    findings.append(
                        Finding(
                            rule_id=_rule_id_for_pdf_reason(reason),
                            reason=reason,
                            severity=severity,
                            title=_title_for_pdf_reason(reason),
                            excerpt=text[:300],
                            location=f"page:{page_no}",
                            evidence=ev,
                            page=page_no,
                            bbox=BoundingBox(*bbox),
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )

                # 6. Hidden/suspicious PDF annotations
                for annot in page.annots() or []:
                    content = (annot.info.get("content") or "").strip()
                    if not content:
                        continue
                    all_raw_chunks.append(content)
                    assess = assess_directive_likelihood(content)
                    is_hidden_flag = bool(annot.flags & (1 | 2))  # Invisible or Hidden PDF flag
                    if assess.score >= 0.35 or is_hidden_flag:
                        annot_display = _to_display_rect(annot.rect, page.rotation_matrix)
                        findings.append(
                            Finding(
                                rule_id="DF-PDF-007",
                                reason=HiddenReason.PDF_ANNOTATION_OR_METADATA,
                                severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                                title="Hidden or directive-bearing PDF annotation",
                                excerpt=content[:300],
                                location=f"page:{page_no}:annotation",
                                evidence={"hidden_flag": is_hidden_flag, "annot_type": annot.type[1]},
                                page=page_no,
                                bbox=BoundingBox(
                                    annot_display.x0,
                                    annot_display.y0,
                                    annot_display.x1,
                                    annot_display.y1,
                                ),
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )

            # 7. PDF Document Metadata & XMP inspection
            meta = doc.metadata or {}
            for key, val in meta.items():
                if not isinstance(val, str) or not val.strip():
                    continue
                assess = assess_directive_likelihood(val)
                if assess.score >= 0.35:
                    findings.append(
                        Finding(
                            rule_id="DF-PDF-008",
                            reason=HiddenReason.PDF_ANNOTATION_OR_METADATA,
                            severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                            title=f"Adversarial directive embedded in PDF metadata field '{key}'",
                            excerpt=val[:300],
                            location=f"metadata:{key}",
                            evidence={"field": key},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )

            try:
                xmp_raw = doc.get_xml_metadata() or ""
            except Exception:
                xmp_raw = ""
            if xmp_raw.strip():
                findings.extend(_inspect_xmp_xml(xmp_raw))

            findings = _calibrate_pdf_findings(findings)

            return ParsedDocument(
                source_path=str(path),
                format_name="pdf",
                raw_text="\n".join(all_raw_chunks),
                visible_text="\n".join(all_visible_chunks),
                findings=findings,
                benign_notes=benign_notes,
                page_count=len(doc),
                metadata={k: v for k, v in meta.items() if v},
            )
        finally:
            doc.close()


def _local_xml_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _score_xmp_text(findings: list[Finding], text: str, location: str, kind: str) -> None:
    cleaned = text.strip()
    if not cleaned:
        return
    assess = assess_directive_likelihood(cleaned)
    if assess.score < 0.35:
        return
    findings.append(
        Finding(
            rule_id="DF-PDF-009",
            reason=HiddenReason.PDF_ANNOTATION_OR_METADATA,
            severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
            title=f"Adversarial directive embedded in PDF XMP XML ({kind})",
            excerpt=cleaned[:300],
            location=location,
            evidence={"kind": kind},
            directive_score=assess.score,
            directive_signals=assess.signals,
        )
    )


def _inspect_xmp_xml(xmp_raw: str) -> list[Finding]:
    """Inspect a PDF XMP XML metadata packet safely without DTD expansion."""
    trimmed = xmp_raw[:_MAX_XMP_CHARS]
    if _XMP_UNSAFE_RE.search(trimmed):
        return [
            Finding(
                rule_id="DF-PDF-009",
                reason=HiddenReason.PDF_ANNOTATION_OR_METADATA,
                severity=Severity.HIGH,
                title="Unsafe DTD/entity declaration inside PDF XMP XML packet",
                excerpt="DOCTYPE/ENTITY declaration was not expanded",
                location="xmp:dtd",
                evidence={"kind": "dtd"},
            )
        ]

    findings: list[Finding] = []
    for match in _XMP_COMMENT_RE.finditer(trimmed):
        _score_xmp_text(findings, match.group(1), "xmp:comment", "comment")

    try:
        root = ET.fromstring(trimmed)
    except ET.ParseError:
        stripped_fallback = re.sub(r"<[^>]+>", " ", _XMP_COMMENT_RE.sub(" ", trimmed))
        _score_xmp_text(findings, stripped_fallback, "xmp:malformed", "malformed")
        return findings

    for element in root.iter():
        tag = _local_xml_name(element.tag)
        for attr_name, attr_val in element.attrib.items():
            attr_local = _local_xml_name(attr_name)
            if attr_local.lower() in _XMP_SKIP_ATTRS:
                continue
            _score_xmp_text(findings, attr_val, f"xmp:{tag}@{attr_local}", "attribute")
        for text in (element.text, element.tail):
            if text:
                _score_xmp_text(findings, text, f"xmp:{tag}", "element")
    return findings


def _collapse_repeated_tokens(text: str) -> tuple[str, int]:
    """Collapse exact contiguous token-block repeats (e.g. 'Label A Label A' -> ('Label A', 2))."""
    tokens = text.split()
    n = len(tokens)
    for unit_len in range(1, min(6, n // 2) + 1):
        if n % unit_len != 0:
            continue
        unit = tokens[:unit_len]
        count = n // unit_len
        if count >= 2 and tokens == unit * count:
            return " ".join(unit), count
    return " ".join(tokens), 1


def _calibrate_pdf_findings(findings: list[Finding]) -> list[Finding]:
    """Downgrade benign math-overlay low-opacity hits and dedupe repeated off-page labels."""
    calibrated: list[Finding] = []
    seen_off_page: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        excerpt = finding.excerpt.strip()
        if (
            finding.reason == HiddenReason.PDF_LOW_OPACITY
            and finding.directive_score == 0.0
            and len(excerpt) <= 24
            and any(c in excerpt for c in "/_")
            and all(c.isalnum() or c in " /_^=+-()." for c in excerpt)
        ):
            finding = replace(finding, severity=Severity.LOW)
        if finding.reason == HiddenReason.PDF_OFF_PAGE:
            if finding.directive_score == 0.0:
                norm_key, repeat_inc = _collapse_repeated_tokens(excerpt)
            else:
                norm_key, repeat_inc = " ".join(excerpt.split()), 1
            key = (finding.location, norm_key)
            if key in seen_off_page:
                prev = seen_off_page[key]
                prev.evidence["repeat_count"] = int(prev.evidence.get("repeat_count", 1)) + repeat_inc
                continue
            finding = replace(
                finding,
                excerpt=norm_key if finding.directive_score == 0.0 else finding.excerpt,
                evidence={**finding.evidence, "repeat_count": repeat_inc},
            )
            seen_off_page[key] = finding
        calibrated.append(finding)
    return calibrated


def _rule_id_for_pdf_reason(reason: HiddenReason) -> str:
    mapping = {
        HiddenReason.PDF_DIFFERENTIAL_INVISIBLE: "DF-PDF-001",
        HiddenReason.PDF_WHITE_OR_CAMOUFLAGE: "DF-PDF-002",
        HiddenReason.PDF_INVISIBLE_RENDER_MODE: "DF-PDF-003",
        HiddenReason.PDF_TINY_FONT: "DF-PDF-004",
        HiddenReason.PDF_OFF_PAGE: "DF-PDF-005",
        HiddenReason.PDF_LOW_OPACITY: "DF-PDF-006",
    }
    return mapping.get(reason, "DF-PDF-000")


def _title_for_pdf_reason(reason: HiddenReason) -> str:
    mapping = {
        HiddenReason.PDF_DIFFERENTIAL_INVISIBLE: "Occluded or invisible PDF text proven via differential rendering",
        HiddenReason.PDF_WHITE_OR_CAMOUFLAGE: "White/camouflaged PDF text invisible on rendered page",
        HiddenReason.PDF_INVISIBLE_RENDER_MODE: "PDF text using invisible rendering mode (3 Tr)",
        HiddenReason.PDF_TINY_FONT: "Microscopic PDF font (< 2pt) unreadable to human eyes",
        HiddenReason.PDF_OFF_PAGE: "Off-page PDF text placed outside visible page bounds",
        HiddenReason.PDF_LOW_OPACITY: "Near-transparent PDF text (opacity <= 0.08)",
    }
    return mapping.get(reason, "Hidden PDF text")

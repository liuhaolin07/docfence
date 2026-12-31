"""Zero-dependency PowerPoint (.pptx) stealth content parser using stdlib zipfile + ElementTree.

Detects:
- Speaker notes hidden from slide view (DF-PPTX-001)
- Off-slide, zero-size, or hidden shapes/text boxes (DF-PPTX-002)
- White/camouflaged, transparent, and microscopic (< 2pt) text runs with dark-fill FP guard (DF-PPTX-003)
- Slide comments and OOXML core metadata directives (DF-PPTX-004)
"""

from __future__ import annotations

import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

MAX_ZIP_ENTRIES = 500
MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_XML_ENTRY_BYTES = 16 * 1024 * 1024

_UNSAFE_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SLIDE_NUM_RE = re.compile(r"slide(\d+)\.xml$", re.IGNORECASE)
_TRUTHY_XML = frozenset({"1", "true", "yes"})


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _parse_rgb_hex(raw: str | None) -> tuple[int, int, int] | None:
    if not raw:
        return None
    s = raw.strip().lstrip("#").upper()
    if len(s) == 6 and all(c in "0123456789ABCDEF" for c in s):
        return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
    return None


def _luminance(rgb: tuple[int, int, int]) -> float:
    r, g, b = rgb
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _safe_parse_xml(data: bytes, entry_name: str) -> ET.Element:
    if len(data) > MAX_XML_ENTRY_BYTES:
        raise ValueError(f"XML entry exceeds safety limit ({MAX_XML_ENTRY_BYTES} bytes): {entry_name}")
    if _UNSAFE_XML_DECL_RE.search(data):
        raise ValueError(f"Refusing XML with DOCTYPE/ENTITY declaration: {entry_name}")
    return ET.fromstring(data)


def _read_xml(zf: zipfile.ZipFile, name: str) -> ET.Element | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_XML_ENTRY_BYTES:
        raise ValueError(f"XML entry exceeds safety limit ({MAX_XML_ENTRY_BYTES} bytes): {name}")
    return _safe_parse_xml(zf.read(name), name)


def _load_slide_size_and_order(zf: zipfile.ZipFile) -> tuple[int | None, int | None, list[str]]:
    """Return (slide_cx_emu, slide_cy_emu, ordered_slide_paths)."""
    pres = _read_xml(zf, "ppt/presentation.xml")
    if pres is None:
        return (None, None, [])

    cx: int | None = None
    cy: int | None = None
    rels_map: dict[str, str] = {}
    rels = _read_xml(zf, "ppt/_rels/presentation.xml.rels")
    if rels is not None:
        for rel in rels:
            if _local(rel.tag) != "Relationship":
                continue
            if rel.attrib.get("TargetMode", "").lower() == "external":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            if not rid or not target or "://" in target:
                continue
            norm = (
                posixpath.normpath(target.lstrip("/"))
                if target.startswith("/")
                else posixpath.normpath(posixpath.join("ppt", target))
            )
            if not norm.startswith("..") and "/../" not in norm:
                rels_map[rid] = norm

    slide_paths: list[str] = []
    for child in pres:
        lname = _local(child.tag)
        if lname == "sldSz":
            try:
                cx = int(child.attrib.get("cx", "0")) or None
                cy = int(child.attrib.get("cy", "0")) or None
            except ValueError:
                pass
        elif lname == "sldIdLst":
            for sld in child:
                if _local(sld.tag) != "sldId":
                    continue
                for ak, av in sld.attrib.items():
                    if _local(ak) == "id" and av in rels_map:
                        slide_paths.append(rels_map[av])
                        break

    return (cx, cy, slide_paths)


def _solid_fill_info(el: ET.Element) -> tuple[tuple[int, int, int] | None, int | None]:
    """Return (rgb, alpha_0_to_100000) from direct <solidFill> child, or (None, None)."""
    for child in el:
        if _local(child.tag) != "solidFill":
            continue
        for clr in child:
            if _local(clr.tag) == "srgbClr":
                rgb = _parse_rgb_hex(clr.attrib.get("val"))
                alpha: int | None = None
                for mod in clr:
                    if _local(mod.tag) == "alpha":
                        try:
                            alpha = int(mod.attrib.get("val", "100000"))
                        except ValueError:
                            alpha = None
                return (rgb, alpha)
    return (None, None)


def _slide_bg_rgb(slide_root: ET.Element) -> tuple[int, int, int] | None:
    for node in slide_root.iter():
        if _local(node.tag) == "bgPr":
            rgb, alpha = _solid_fill_info(node)
            if rgb is not None and (alpha is None or alpha > 10000):
                return rgb
    return None


def _shape_geometry(sp: ET.Element) -> tuple[bool, int | None, int | None, int | None, int | None, tuple[int, int, int] | None]:
    """Return (hidden_attr, x, y, cx, cy, shape_solid_fill_rgb)."""
    hidden_attr = False
    x = y = cx = cy = None
    shape_bg: tuple[int, int, int] | None = None

    for child in sp:
        lname = _local(child.tag)
        if lname == "nvSpPr":
            for sub in child:
                if _local(sub.tag) == "cNvPr" and sub.attrib.get("hidden", "").lower() in _TRUTHY_XML:
                    hidden_attr = True
        elif lname == "spPr":
            bg_rgb, bg_alpha = _solid_fill_info(child)
            if bg_rgb is not None and (bg_alpha is None or bg_alpha > 10000):
                shape_bg = bg_rgb
            for sub in child:
                if _local(sub.tag) == "xfrm":
                    for xf in sub:
                        xname = _local(xf.tag)
                        if xname == "off":
                            try:
                                x = int(xf.attrib.get("x", "0"))
                                y = int(xf.attrib.get("y", "0"))
                            except ValueError:
                                pass
                        elif xname == "ext":
                            try:
                                cx = int(xf.attrib.get("cx", "0"))
                                cy = int(xf.attrib.get("cy", "0"))
                            except ValueError:
                                pass
    return (hidden_attr, x, y, cx, cy, shape_bg)


def _collect_all_text(root: ET.Element) -> str:
    return "".join(node.text for node in root.iter() if _local(node.tag) == "t" and node.text)


class PptxParser(DocumentParser):
    """Deterministic zero-dependency PowerPoint (.pptx) stealth content parser."""

    name = "pptx"
    extensions = (".pptx",)

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        benign_notes: list[str] = []
        raw_parts: list[str] = []
        visible_parts: list[str] = []
        benign_dark_fill_count = 0

        with zipfile.ZipFile(str(path), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ValueError(f"PPTX archive exceeds entry safety limit ({MAX_ZIP_ENTRIES}): {path.name}")
            if sum(i.file_size for i in infos) > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"PPTX archive exceeds uncompressed size limit ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes): {path.name}"
                )

            slide_cx, slide_cy, ordered_slides = _load_slide_size_and_order(zf)
            if not ordered_slides:
                ordered_slides = sorted(
                    n for n in zf.namelist() if n.lower().startswith("ppt/slides/slide") and n.lower().endswith(".xml")
                )

            for idx, slide_path in enumerate(ordered_slides, start=1):
                root = _read_xml(zf, slide_path)
                if root is None:
                    continue
                slide_bg = _slide_bg_rgb(root) or (255, 255, 255)

                for sp in root.iter():
                    if _local(sp.tag) != "sp":
                        continue
                    hidden_attr, x, y, cx, cy, shape_bg = _shape_geometry(sp)
                    bg_rgb = shape_bg or slide_bg

                    off_slide = False
                    zero_size = False
                    if cx is not None and cy is not None and (cx <= 0 or cy <= 0):
                        zero_size = True
                    if slide_cx is not None and slide_cy is not None and x is not None and y is not None:
                        w = cx or 0
                        h = cy or 0
                        if x + w <= 0 or y + h <= 0 or x >= slide_cx or y >= slide_cy:
                            off_slide = True

                    tx_body = next((c for c in sp if _local(c.tag) == "txBody"), None)
                    if tx_body is None:
                        continue

                    if hidden_attr or off_slide or zero_size:
                        txt = _collect_all_text(tx_body).strip()
                        if txt:
                            raw_parts.append(txt)
                            assess = assess_directive_likelihood(txt)
                            sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                            why = (
                                "hidden"
                                if hidden_attr
                                else ("off_slide" if off_slide else "zero_size")
                            )
                            findings.append(
                                Finding(
                                    rule_id="DF-PPTX-002",
                                    reason=HiddenReason.PPTX_OFF_SLIDE_OR_HIDDEN,
                                    severity=sev,
                                    title=f"Text inside {why.replace('_', '-')} PowerPoint shape",
                                    excerpt=txt[:300],
                                    location=f"slide:{idx}:{why}",
                                    page=idx,
                                    evidence={
                                        "slide": idx,
                                        "reason": why,
                                        "x": x,
                                        "y": y,
                                        "cx": cx,
                                        "cy": cy,
                                    },
                                    directive_score=assess.score,
                                    directive_signals=assess.signals,
                                )
                            )
                        continue

                    # Inspect individual runs inside visible shapes.
                    for para in tx_body:
                        if _local(para.tag) != "p":
                            continue
                        vis_runs: list[str] = []
                        for run in para:
                            if _local(run.tag) != "r":
                                continue
                            t_el = next((c for c in run if _local(c.tag) == "t"), None)
                            txt = t_el.text if (t_el is not None and t_el.text) else ""
                            if not txt:
                                continue
                            raw_parts.append(txt)
                            if not txt.strip():
                                vis_runs.append(txt)
                                continue

                            rpr = next((c for c in run if _local(c.tag) == "rPr"), None)
                            run_hidden = False
                            run_reasons: list[str] = []
                            font_pt: float | None = None

                            if rpr is not None:
                                sz_raw = rpr.attrib.get("sz")
                                if sz_raw:
                                    try:
                                        font_pt = int(sz_raw) / 100.0
                                        if font_pt < 2.0:
                                            run_hidden = True
                                            run_reasons.append(f"microscopic_font:{font_pt}pt")
                                    except ValueError:
                                        pass
                                fg_rgb, fg_alpha = _solid_fill_info(rpr)
                                if fg_alpha is not None and fg_alpha <= 10000:
                                    run_hidden = True
                                    run_reasons.append(f"transparent_alpha:{fg_alpha}")
                                elif fg_rgb is not None:
                                    fr, fg, fb = fg_rgb
                                    br, bg, bb = bg_rgb
                                    if fr >= 242 and fg >= 242 and fb >= 242:
                                        if _luminance(bg_rgb) < 140:
                                            benign_dark_fill_count += 1
                                        else:
                                            run_hidden = True
                                            run_reasons.append("white_on_light_bg")
                                    elif abs(fr - br) <= 12 and abs(fg - bg) <= 12 and abs(fb - bb) <= 12:
                                        run_hidden = True
                                        run_reasons.append("same_fg_bg_color")

                            if run_hidden:
                                assess = assess_directive_likelihood(txt)
                                sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                                findings.append(
                                    Finding(
                                        rule_id="DF-PPTX-003",
                                        reason=HiddenReason.PPTX_TINY_OR_WHITE_FONT,
                                        severity=sev,
                                        title="Hidden font styling in PowerPoint run",
                                        excerpt=txt[:300],
                                        location=f"slide:{idx}",
                                        page=idx,
                                        evidence={
                                            "slide": idx,
                                            "font_pt": font_pt,
                                            "style_reasons": run_reasons,
                                        },
                                        directive_score=assess.score,
                                        directive_signals=assess.signals,
                                    )
                                )
                            else:
                                vis_runs.append(txt)

                        if vis_runs:
                            visible_parts.append("".join(vis_runs))

            if benign_dark_fill_count:
                benign_notes.append(
                    f"Skipped {benign_dark_fill_count} light-text run(s) on dark PowerPoint fill (legible title guard)."
                )

            # Speaker notes (common hidden RAG injection channel).
            for name in sorted(zf.namelist()):
                low = name.lower()
                if low.startswith("ppt/notesslides/notesslide") and low.endswith(".xml"):
                    n_root = _read_xml(zf, name)
                    if n_root is None:
                        continue
                    note_texts: list[str] = []
                    for sp in n_root.iter():
                        if _local(sp.tag) != "sp":
                            continue
                        # Skip slide-number placeholder (<p:ph type="sldNum"/>).
                        ph = next((p for p in sp.iter() if _local(p.tag) == "ph"), None)
                        if ph is not None and ph.attrib.get("type") == "sldNum":
                            continue
                        tx = next((c for c in sp if _local(c.tag) == "txBody"), None)
                        if tx is not None:
                            t = _collect_all_text(tx).strip()
                            if t:
                                note_texts.append(t)
                    joined = "\n".join(note_texts).strip()
                    if not joined:
                        continue
                    raw_parts.append(joined)
                    assess = assess_directive_likelihood(joined)
                    sev = (
                        Severity.CRITICAL
                        if assess.score >= 0.45
                        else (Severity.HIGH if assess.score >= 0.35 else Severity.LOW)
                    )
                    m_num = _SLIDE_NUM_RE.search(name)
                    pg = int(m_num.group(1)) if m_num else None
                    findings.append(
                        Finding(
                            rule_id="DF-PPTX-001",
                            reason=HiddenReason.PPTX_SPEAKER_NOTES,
                            severity=sev,
                            title="Content inside PowerPoint speaker notes",
                            excerpt=joined[:300],
                            location=name,
                            page=pg,
                            evidence={"entry": name},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )
                elif low.startswith("ppt/comments/comment") and low.endswith(".xml"):
                    c_root = _read_xml(zf, name)
                    if c_root is None:
                        continue
                    for cm in c_root.iter():
                        if _local(cm.tag) != "cm":
                            continue
                        txt_el = next((c for c in cm if _local(c.tag) == "text"), None)
                        txt = (txt_el.text or "").strip() if txt_el is not None else ""
                        if not txt:
                            continue
                        raw_parts.append(txt)
                        assess = assess_directive_likelihood(txt)
                        sev = (
                            Severity.CRITICAL
                            if assess.score >= 0.45
                            else (Severity.HIGH if assess.score >= 0.35 else Severity.LOW)
                        )
                        findings.append(
                            Finding(
                                rule_id="DF-PPTX-004",
                                reason=HiddenReason.PPTX_COMMENT_OR_METADATA,
                                severity=sev,
                                title="Hidden PowerPoint slide comment",
                                excerpt=txt[:300],
                                location=name,
                                evidence={"entry": name, "kind": "comment"},
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )

            core = _read_xml(zf, "docProps/core.xml")
            if core is not None:
                for prop in core:
                    prop_name = _local(prop.tag)
                    if prop_name not in ("title", "subject", "creator", "keywords", "description", "lastModifiedBy"):
                        continue
                    val = (prop.text or "").strip()
                    if not val:
                        continue
                    assess = assess_directive_likelihood(val)
                    if assess.score >= 0.35:
                        findings.append(
                            Finding(
                                rule_id="DF-PPTX-004",
                                reason=HiddenReason.PPTX_COMMENT_OR_METADATA,
                                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                                title=f"Adversarial directive hidden in PPTX property '{prop_name}'",
                                excerpt=val[:300],
                                location=f"metadata:{prop_name}",
                                evidence={"property": prop_name, "kind": "metadata"},
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )

            slide_count = max(1, len(ordered_slides))

        return ParsedDocument(
            source_path=str(path),
            format_name="pptx",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible_parts),
            findings=findings,
            benign_notes=benign_notes,
            page_count=slide_count,
            metadata={"slide_count": len(ordered_slides)},
        )

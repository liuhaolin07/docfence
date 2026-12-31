"""Zero-dependency Excel (.xlsx) stealth content parser using stdlib zipfile + ElementTree.

Detects:
- Hidden and veryHidden worksheets (DF-XLSX-001)
- Hidden rows and hidden columns (DF-XLSX-002)
- White/camouflaged, transparent, and microscopic (< 2pt) cell fonts with dark-fill FP guard (DF-XLSX-003)
- Cell comments, threaded comments, and OOXML core metadata directives (DF-XLSX-004)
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

_CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
_UNSAFE_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_TRUTHY_XML = frozenset({"1", "true", "yes"})


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _col_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx


def _parse_rgb_hex(raw: str | None) -> tuple[int, int, int, int] | None:
    """Parse OOXML RRGGBB or AARRGGBB into (a, r, g, b); return None if invalid."""
    if not raw:
        return None
    s = raw.strip().lstrip("#").upper()
    if len(s) == 6 and all(c in "0123456789ABCDEF" for c in s):
        return (255, int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
    if len(s) == 8 and all(c in "0123456789ABCDEF" for c in s):
        return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16), int(s[6:8], 16))
    return None


def _luminance(rgb: tuple[int, int, int]) -> float:
    r, g, b = rgb
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _safe_norm_zip_path(base_dir: str, target: str) -> str | None:
    if not target or target.startswith("/") or "://" in target:
        return None
    joined = posixpath.normpath(posixpath.join(base_dir, target))
    if joined.startswith("..") or "/../" in joined or joined == ".":
        return None
    return joined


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


def _collect_text_nodes(el: ET.Element) -> str:
    """Collect text inside OOXML <t> elements while skipping phonetic <rPh> annotations."""
    parts: list[str] = []

    def walk(node: ET.Element) -> None:
        tag = _local(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
            return
        for child in node:
            walk(child)

    walk(el)
    return "".join(parts)


def _load_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    root = _read_xml(zf, "xl/sharedStrings.xml")
    if root is None:
        return []
    strings: list[str] = []
    for child in root:
        if _local(child.tag) == "si":
            strings.append(_collect_text_nodes(child))
    return strings


def _load_styles(
    zf: zipfile.ZipFile,
) -> tuple[
    list[tuple[tuple[int, int, int, int] | None, float | None]],
    list[tuple[int, int, int] | None],
    list[tuple[int, int]],
]:
    """Return (fonts, fills, cell_xfs) where:
    - fonts[i] = (argb_or_None, size_pt_or_None)
    - fills[i] = solid_bg_rgb_or_None
    - cell_xfs[i] = (font_id, fill_id)
    """
    root = _read_xml(zf, "xl/styles.xml")
    if root is None:
        return ([], [], [])

    fonts: list[tuple[tuple[int, int, int, int] | None, float | None]] = []
    fills: list[tuple[int, int, int] | None] = []
    cell_xfs: list[tuple[int, int]] = []

    for section in root:
        sname = _local(section.tag)
        if sname == "fonts":
            for font in section:
                if _local(font.tag) != "font":
                    continue
                argb: tuple[int, int, int, int] | None = None
                size_pt: float | None = None
                for prop in font:
                    pname = _local(prop.tag)
                    if pname == "color":
                        argb = _parse_rgb_hex(prop.attrib.get("rgb"))
                    elif pname == "sz":
                        raw_sz = prop.attrib.get("val")
                        if raw_sz:
                            try:
                                size_pt = float(raw_sz)
                            except ValueError:
                                size_pt = None
                fonts.append((argb, size_pt))
        elif sname == "fills":
            for fill in section:
                if _local(fill.tag) != "fill":
                    continue
                bg_rgb: tuple[int, int, int] | None = None
                for prop in fill:
                    if _local(prop.tag) != "patternFill":
                        continue
                    ptype = prop.attrib.get("patternType", "").lower()
                    if ptype in ("", "none"):
                        continue
                    for sub in prop:
                        if _local(sub.tag) == "fgColor":
                            parsed = _parse_rgb_hex(sub.attrib.get("rgb"))
                            if parsed is not None and parsed[0] > 0:
                                bg_rgb = (parsed[1], parsed[2], parsed[3])
                fills.append(bg_rgb)
        elif sname == "cellXfs":
            for xf in section:
                if _local(xf.tag) != "xf":
                    continue
                try:
                    font_id = int(xf.attrib.get("fontId", "0"))
                except ValueError:
                    font_id = 0
                try:
                    fill_id = int(xf.attrib.get("fillId", "0"))
                except ValueError:
                    fill_id = 0
                cell_xfs.append((font_id, fill_id))

    return (fonts, fills, cell_xfs)


def _load_workbook_sheets(zf: zipfile.ZipFile) -> list[tuple[str, str, str]]:
    """Return list of (sheet_name, state, zip_path)."""
    wb = _read_xml(zf, "xl/workbook.xml")
    if wb is None:
        return []

    rels_map: dict[str, str] = {}
    rels = _read_xml(zf, "xl/_rels/workbook.xml.rels")
    if rels is not None:
        for rel in rels:
            if _local(rel.tag) != "Relationship":
                continue
            if rel.attrib.get("TargetMode", "").lower() == "external":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            if not rid or not target:
                continue
            # Targets in workbook.xml.rels are relative to `xl/` unless rooted at `/xl/...`.
            norm = (
                _safe_norm_zip_path("", target.lstrip("/"))
                if target.startswith("/")
                else _safe_norm_zip_path("xl", target)
            )
            if norm:
                rels_map[rid] = norm

    sheets: list[tuple[str, str, str]] = []
    for section in wb:
        if _local(section.tag) != "sheets":
            continue
        for idx, sh in enumerate(section):
            if _local(sh.tag) != "sheet":
                continue
            name = sh.attrib.get("name", f"Sheet{idx + 1}")
            state = sh.attrib.get("state", "visible").lower()
            rid = ""
            for ak, av in sh.attrib.items():
                if _local(ak) == "id":
                    rid = av
                    break
            zip_path = rels_map.get(rid)
            if zip_path:
                sheets.append((name, state, zip_path))
    return sheets


def _extract_cell_text(cell: ET.Element, shared_strings: list[str]) -> str:
    ctype = cell.attrib.get("t", "")
    if ctype == "inlineStr":
        for child in cell:
            if _local(child.tag) == "is":
                return _collect_text_nodes(child)
        return ""

    val_text = ""
    for child in cell:
        if _local(child.tag) == "v" and child.text is not None:
            val_text = child.text
            break

    if not val_text:
        return ""
    if ctype == "s":
        try:
            idx = int(val_text)
        except ValueError:
            return ""
        return shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
    return val_text


class XlsxParser(DocumentParser):
    """Deterministic zero-dependency Excel (.xlsx) stealth content parser."""

    name = "xlsx"
    extensions = (".xlsx",)

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        benign_notes: list[str] = []
        raw_parts: list[str] = []
        visible_parts: list[str] = []

        with zipfile.ZipFile(str(path), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ValueError(f"XLSX archive exceeds entry safety limit ({MAX_ZIP_ENTRIES}): {path.name}")
            total_bytes = sum(i.file_size for i in infos)
            if total_bytes > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"XLSX archive exceeds uncompressed size limit ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes): {path.name}"
                )

            shared_strings = _load_shared_strings(zf)
            fonts, fills, cell_xfs = _load_styles(zf)
            sheets = _load_workbook_sheets(zf)

            benign_dark_fill_count = 0

            for sheet_idx, (sheet_name, state, sheet_path) in enumerate(sheets, start=1):
                root = _read_xml(zf, sheet_path)
                if root is None:
                    continue

                is_hidden_sheet = state in ("hidden", "veryhidden")
                hidden_cols: set[int] = set()
                sheet_raw_lines: list[str] = []
                sheet_visible_lines: list[str] = []

                for section in root:
                    sname = _local(section.tag)
                    if sname == "cols":
                        for col in section:
                            if _local(col.tag) != "col":
                                continue
                            if col.attrib.get("hidden", "").lower() in _TRUTHY_XML:
                                try:
                                    cmin = int(col.attrib.get("min", "0"))
                                    cmax = int(col.attrib.get("max", str(cmin)))
                                except ValueError:
                                    continue
                                if 0 < cmin <= cmax <= 16384:
                                    hidden_cols.update(range(cmin, cmax + 1))

                    elif sname == "sheetData":
                        for row in section:
                            if _local(row.tag) != "row":
                                continue
                            row_hidden = row.attrib.get("hidden", "").lower() in _TRUTHY_XML
                            row_num = row.attrib.get("r", "?")
                            row_vis_cells: list[str] = []

                            for cell in row:
                                if _local(cell.tag) != "c":
                                    continue
                                txt = _extract_cell_text(cell, shared_strings)
                                if not txt or not txt.strip():
                                    continue
                                cell_ref = cell.attrib.get("r", f"row{row_num}")
                                raw_parts.append(txt)
                                sheet_raw_lines.append(txt)

                                if is_hidden_sheet:
                                    continue

                                m_ref = _CELL_REF_RE.match(cell_ref)
                                col_hidden = (
                                    _col_to_index(m_ref.group(1)) in hidden_cols if m_ref else False
                                )

                                if row_hidden or col_hidden:
                                    assess = assess_directive_likelihood(txt)
                                    sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                                    findings.append(
                                        Finding(
                                            rule_id="DF-XLSX-002",
                                            reason=HiddenReason.XLSX_HIDDEN_ROW_OR_COL,
                                            severity=sev,
                                            title=(
                                                "Text inside hidden Excel row"
                                                if row_hidden
                                                else "Text inside hidden Excel column"
                                            ),
                                            excerpt=txt[:300],
                                            location=f"sheet:{sheet_name}!{cell_ref}",
                                            page=sheet_idx,
                                            evidence={
                                                "sheet": sheet_name,
                                                "cell": cell_ref,
                                                "row_hidden": row_hidden,
                                                "col_hidden": col_hidden,
                                            },
                                            directive_score=assess.score,
                                            directive_signals=assess.signals,
                                        )
                                    )
                                    continue

                                # Check style-based hiding (white/camouflaged, transparent alpha, tiny font).
                                style_hidden = False
                                style_reasons: list[str] = []
                                font_pt: float | None = None
                                s_attr = cell.attrib.get("s")
                                if s_attr is not None:
                                    try:
                                        xf_idx = int(s_attr)
                                    except ValueError:
                                        xf_idx = -1
                                    if 0 <= xf_idx < len(cell_xfs):
                                        font_id, fill_id = cell_xfs[xf_idx]
                                        argb = None
                                        if 0 <= font_id < len(fonts):
                                            argb, font_pt = fonts[font_id]
                                        bg_rgb = fills[fill_id] if 0 <= fill_id < len(fills) else None

                                        if font_pt is not None and font_pt < 2.0:
                                            style_hidden = True
                                            style_reasons.append(f"microscopic_font:{font_pt}pt")

                                        if argb is not None:
                                            alpha, r, g, b = argb
                                            if alpha <= 20:
                                                style_hidden = True
                                                style_reasons.append(f"transparent_alpha:{alpha}")
                                            elif r >= 242 and g >= 242 and b >= 242:
                                                if bg_rgb is not None and _luminance(bg_rgb) < 140:
                                                    benign_dark_fill_count += 1
                                                else:
                                                    style_hidden = True
                                                    style_reasons.append("white_on_light_bg")
                                            elif bg_rgb is not None:
                                                br, bg_g, bb = bg_rgb
                                                if (
                                                    abs(r - br) <= 12
                                                    and abs(g - bg_g) <= 12
                                                    and abs(b - bb) <= 12
                                                ):
                                                    style_hidden = True
                                                    style_reasons.append("same_fg_bg_color")

                                if style_hidden:
                                    assess = assess_directive_likelihood(txt)
                                    sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                                    findings.append(
                                        Finding(
                                            rule_id="DF-XLSX-003",
                                            reason=HiddenReason.XLSX_TINY_OR_WHITE_FONT,
                                            severity=sev,
                                            title="Hidden font styling in Excel cell",
                                            excerpt=txt[:300],
                                            location=f"sheet:{sheet_name}!{cell_ref}",
                                            page=sheet_idx,
                                            evidence={
                                                "sheet": sheet_name,
                                                "cell": cell_ref,
                                                "font_pt": font_pt,
                                                "style_reasons": style_reasons,
                                            },
                                            directive_score=assess.score,
                                            directive_signals=assess.signals,
                                        )
                                    )
                                    continue

                                row_vis_cells.append(txt)

                            if row_vis_cells:
                                sheet_visible_lines.append(" | ".join(row_vis_cells))

                if is_hidden_sheet and sheet_raw_lines:
                    joined = "\n".join(sheet_raw_lines)
                    assess = assess_directive_likelihood(joined)
                    sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="DF-XLSX-001",
                            reason=HiddenReason.XLSX_HIDDEN_SHEET,
                            severity=sev,
                            title=f"Hidden Excel worksheet (state='{state}')",
                            excerpt=joined[:300],
                            location=f"sheet:{sheet_name}",
                            page=sheet_idx,
                            evidence={"sheet": sheet_name, "state": state, "cell_count": len(sheet_raw_lines)},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )
                elif sheet_visible_lines:
                    visible_parts.extend(sheet_visible_lines)

            if benign_dark_fill_count:
                benign_notes.append(
                    f"Skipped {benign_dark_fill_count} light-text cell(s) on dark solid fill (legible header guard)."
                )

            # Cell comments and threaded comments.
            for name in sorted(zf.namelist()):
                low = name.lower()
                if low.startswith("xl/comments") and low.endswith(".xml"):
                    c_root = _read_xml(zf, name)
                    if c_root is None:
                        continue
                    for section in c_root:
                        if _local(section.tag) != "commentList":
                            continue
                        for comment in section:
                            if _local(comment.tag) != "comment":
                                continue
                            ref = comment.attrib.get("ref", "?")
                            txt = _collect_text_nodes(comment).strip()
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
                                    rule_id="DF-XLSX-004",
                                    reason=HiddenReason.XLSX_COMMENT_OR_METADATA,
                                    severity=sev,
                                    title="Hidden Excel cell comment",
                                    excerpt=txt[:300],
                                    location=f"{name}!{ref}",
                                    evidence={"entry": name, "cell": ref, "kind": "comment"},
                                    directive_score=assess.score,
                                    directive_signals=assess.signals,
                                )
                            )
                elif low.startswith("xl/threadedcomments/") and low.endswith(".xml"):
                    tc_root = _read_xml(zf, name)
                    if tc_root is None:
                        continue
                    for node in tc_root:
                        if _local(node.tag) != "threadedComment":
                            continue
                        ref = node.attrib.get("ref", "?")
                        txt = _collect_text_nodes(node).strip()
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
                                rule_id="DF-XLSX-004",
                                reason=HiddenReason.XLSX_COMMENT_OR_METADATA,
                                severity=sev,
                                title="Hidden Excel threaded comment",
                                excerpt=txt[:300],
                                location=f"{name}!{ref}",
                                evidence={"entry": name, "cell": ref, "kind": "threaded_comment"},
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )

            # OOXML core properties metadata.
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
                                rule_id="DF-XLSX-004",
                                reason=HiddenReason.XLSX_COMMENT_OR_METADATA,
                                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                                title=f"Adversarial directive hidden in XLSX property '{prop_name}'",
                                excerpt=val[:300],
                                location=f"metadata:{prop_name}",
                                evidence={"property": prop_name, "kind": "metadata"},
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )

            sheet_count = max(1, len(sheets))

        return ParsedDocument(
            source_path=str(path),
            format_name="xlsx",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible_parts),
            findings=findings,
            benign_notes=benign_notes,
            page_count=sheet_count,
            metadata={"sheet_count": len(sheets)},
        )

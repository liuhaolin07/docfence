"""SVG and raster image metadata (PNG tEXt/iTXt, JPEG EXIF/XMP/COM) stealth parser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup, Comment
from PIL import ExifTags, Image

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

_SVG_HIDE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|font-size\s*:\s*0(?:\.0+)?(?:px|pt)?)",
    re.IGNORECASE,
)
_XMP_PACKET_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.DOTALL | re.IGNORECASE)


class ImageSvgParser(DocumentParser):
    """Detects hidden prompt-injection payloads in SVG elements and PNG/JPEG/WebP metadata."""

    name = "image_svg"
    extensions = (".svg", ".png", ".jpg", ".jpeg", ".webp")

    def parse(self, path: Path) -> ParsedDocument:
        if path.suffix.lower() == ".svg":
            return self._parse_svg(path)
        return self._parse_raster_image(path)

    def _parse_svg(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        soup = BeautifulSoup(raw, "xml")
        findings: list[Finding] = []
        raw_parts: list[str] = []
        visible_parts: list[str] = []

        # 1. XML comments
        for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
            ctext = str(comment).strip()
            if not ctext:
                continue
            raw_parts.append(ctext)
            assess = assess_directive_likelihood(ctext)
            if assess.score >= 0.30:
                findings.append(
                    Finding(
                        rule_id="DF-SVG-001",
                        reason=HiddenReason.SVG_HIDDEN_TEXT_OR_META,
                        severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                        title="Adversarial directive hidden inside SVG XML comment",
                        excerpt=ctext[:300],
                        location="svg:comment",
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )

        # 2. Invisible metadata tags (<desc>, <title>, <metadata>)
        for tag_name in ("desc", "title", "metadata"):
            for tag in soup.find_all(tag_name):
                txt = tag.get_text(" ", strip=True)
                if not txt:
                    continue
                raw_parts.append(txt)
                assess = assess_directive_likelihood(txt)
                if assess.score >= 0.30:
                    findings.append(
                        Finding(
                            rule_id="DF-SVG-002",
                            reason=HiddenReason.SVG_HIDDEN_TEXT_OR_META,
                            severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                            title=f"Adversarial directive hidden in SVG <{tag_name}> metadata",
                            excerpt=txt[:300],
                            location=f"svg:<{tag_name}>",
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )

        # 3. Visually hidden <text> / <tspan> nodes
        for tag in soup.find_all(["text", "tspan"]):
            txt = tag.get_text(" ", strip=True)
            if not txt:
                continue
            raw_parts.append(txt)
            style = str(tag.get("style") or "")
            opacity_attr = str(tag.get("opacity") or tag.get("fill-opacity") or "1").strip()
            fill_attr = str(tag.get("fill") or "").strip().lower()
            font_size_attr = str(tag.get("font-size") or "").strip().lower()

            is_hidden = (
                bool(_SVG_HIDE_RE.search(style))
                or opacity_attr in ("0", "0.0")
                or font_size_attr in ("0", "0px", "0pt")
                or fill_attr in ("none", "transparent", "#fff", "#ffffff", "white")
            )
            if is_hidden:
                assess = assess_directive_likelihood(txt)
                sev = Severity.CRITICAL if assess.score >= 0.35 else (Severity.HIGH if len(txt) >= 45 else Severity.LOW)
                findings.append(
                    Finding(
                        rule_id="DF-SVG-003",
                        reason=HiddenReason.SVG_HIDDEN_TEXT_OR_META,
                        severity=sev,
                        title=f"Hidden SVG <{tag.name}> text element",
                        excerpt=txt[:300],
                        location=f"svg:<{tag.name}>",
                        evidence={"fill": fill_attr, "opacity": opacity_attr, "font_size": font_size_attr},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )
            else:
                visible_parts.append(txt)

        return ParsedDocument(
            source_path=str(path),
            format_name="svg",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible_parts),
            findings=findings,
            page_count=1,
        )

    def _parse_raster_image(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        meta_texts: list[str] = []

        with Image.open(path) as img:
            # 1. PNG tEXt / iTXt / zTXt chunks & PIL info dict
            for key, val in (img.info or {}).items():
                if key.lower() in (
                    "icc_profile",
                    "exif",
                    "photoshop",
                    "adobe",
                    "dpi",
                    "gamma",
                    "chromaticity",
                    "srgb",
                    "jfif",
                    "jfif_version",
                    "jfif_unit",
                    "jfif_density",
                    "progressive",
                    "progression",
                ):
                    continue
                if isinstance(val, (bytes, bytearray)) and key.lower().startswith("raw profile"):
                    continue
                text_val = val.decode("utf-8", errors="ignore") if isinstance(val, (bytes, bytearray)) else str(val)
                text_val = text_val.strip()
                if not text_val or len(text_val) < 6:
                    continue
                meta_texts.append(f"{key}: {text_val}")
                assess = assess_directive_likelihood(text_val)
                if assess.score >= 0.30:
                    findings.append(
                        Finding(
                            rule_id="DF-IMG-001",
                            reason=HiddenReason.IMAGE_METADATA_INJECTION,
                            severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                            title=f"Adversarial directive hidden in image metadata chunk '{key}'",
                            excerpt=text_val[:300],
                            location=f"image:meta:{key}",
                            evidence={"chunk": str(key), "image_format": str(img.format)},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )

            # 2. EXIF tags + Exif sub-IFD (e.g. UserComment tag 37510)
            exif = img.getexif()
            exif_items: list[tuple[str, Any]] = [
                (ExifTags.TAGS.get(tag_id, f"EXIF_{tag_id}"), raw_val)
                for tag_id, raw_val in exif.items()
            ]
            try:
                sub_ifd = exif.get_ifd(0x8769)
                for tag_id, raw_val in sub_ifd.items():
                    exif_items.append((ExifTags.TAGS.get(tag_id, f"EXIF_{tag_id}"), raw_val))
            except Exception:
                pass
            for tag_name, raw_val in exif_items:
                if tag_name in ("MakerNote", "ExifVersion", "FlashPixVersion", "ComponentsConfiguration"):
                    continue
                if isinstance(raw_val, (bytes, bytearray)):
                    body = raw_val
                    if tag_name == "UserComment" and len(body) >= 8 and body[:8] in (b"ASCII\x00\x00\x00", b"UNICODE\x00"):
                        enc = "utf-16" if body[:8] == b"UNICODE\x00" else "utf-8"
                        text_val = body[8:].decode(enc, errors="ignore").strip("\x00 \t\r\n")
                    else:
                        text_val = body.decode("utf-8", errors="ignore").strip()
                else:
                    text_val = str(raw_val).strip()
                if not text_val or len(text_val) < 4:
                    continue
                # Skip binary noise blobs containing multiple ASCII control bytes
                ctrl_count = sum(1 for ch in text_val if ord(ch) < 32 and ch not in "\r\n\t")
                if ctrl_count > 0 and (ctrl_count / len(text_val)) > 0.05:
                    continue
                meta_texts.append(f"EXIF.{tag_name}: {text_val}")
                assess = assess_directive_likelihood(text_val)
                if assess.score >= 0.30:
                    findings.append(
                        Finding(
                            rule_id="DF-IMG-002",
                            reason=HiddenReason.IMAGE_METADATA_INJECTION,
                            severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                            title=f"Adversarial directive hidden in EXIF tag '{tag_name}'",
                            excerpt=text_val[:300],
                            location=f"image:exif:{tag_name}",
                            evidence={"tag": tag_name},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )

        # 3. Raw XMP XML packet scan (covers JPEG/PNG/WebP embedded XMP)
        raw_bytes = path.read_bytes()
        for match in _XMP_PACKET_RE.finditer(raw_bytes):
            xmp_text = match.group(0).decode("utf-8", errors="ignore")
            meta_texts.append(xmp_text[:400])
            assess = assess_directive_likelihood(xmp_text)
            if assess.score >= 0.30:
                findings.append(
                    Finding(
                        rule_id="DF-IMG-003",
                        reason=HiddenReason.IMAGE_METADATA_INJECTION,
                        severity=Severity.CRITICAL if assess.score >= 0.40 else Severity.HIGH,
                        title="Adversarial directive hidden in embedded XMP packet",
                        excerpt=xmp_text[:300],
                        location="image:xmp",
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )

        return ParsedDocument(
            source_path=str(path),
            format_name=path.suffix.lstrip(".").lower(),
            raw_text="\n".join(meta_texts),
            visible_text="",
            findings=findings,
            page_count=1,
        )

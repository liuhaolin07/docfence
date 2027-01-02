"""Email (.eml) parser catching hidden HTML parts, header injections, and attachments."""

from __future__ import annotations

import mimetypes
import re
import tempfile
from dataclasses import replace
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

MAX_ATTACHMENTS = 50
MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENT_DEPTH = 2

_COMPOUND_EXTS = (".tar.gz", ".tar.bz2", ".tar.xz")
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,12}$")


def _safe_attachment_ext(filename: str | None, content_type: str) -> str:
    """Return a sanitized lowercase extension without trusting client filenames as paths."""
    if filename:
        base = filename.lower().replace("\\", "/").rsplit("/", 1)[-1].strip()
        for compound in _COMPOUND_EXTS:
            if base.endswith(compound):
                return compound
        suf = Path(base).suffix.lower()
        if _SAFE_EXT_RE.fullmatch(suf):
            return suf
    if content_type == "message/rfc822":
        return ".eml"
    guessed = mimetypes.guess_extension(content_type) or ""
    guessed = guessed.lower()
    if _SAFE_EXT_RE.fullmatch(guessed):
        return guessed
    return ".bin"


def _extract_attachment_bytes(part: Message, ctype: str) -> bytes:
    """Extract decoded payload bytes from a MIME attachment or embedded RFC-822 message."""
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8", errors="replace")
    if ctype == "message/rfc822":
        sub = part.get_payload()
        if isinstance(sub, list) and sub and isinstance(sub[0], Message):
            return sub[0].as_bytes()
        if isinstance(sub, Message):
            return sub.as_bytes()
    return b""


def _iter_mime_parts(msg: Message) -> list[Message]:
    """Yield immediate MIME leaf/attachment parts without descending into embedded message/rfc822."""
    parts: list[Message] = []
    stack: list[Message] = [msg]
    while stack:
        part = stack.pop(0)
        ctype = part.get_content_type().lower()
        if part.is_multipart() and ctype != "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list):
                stack = list(payload) + stack
            continue
        parts.append(part)
    return parts


class EmlParser(DocumentParser):
    """Deterministic RFC-5322 email (.eml) stealth prompt-injection parser."""

    name = "eml"
    extensions = (".eml",)

    def __init__(self, depth: int = 0) -> None:
        self._depth = depth

    def parse(self, path: Path) -> ParsedDocument:
        msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        findings: list[Finding] = []
        raw_parts: list[str] = []
        plain_parts: list[str] = []
        html_visible_parts: list[str] = []
        attachment_visible_parts: list[str] = []
        benign_notes: list[str] = []
        skipped_items: list[dict[str, str]] = []
        total_attachment_bytes = 0
        attachment_index = 0

        # 1. Inspect headers (X-* custom headers, Comments, Subject, Reply-To)
        for header_name, header_val in msg.items():
            val_str = str(header_val).strip()
            if not val_str:
                continue
            raw_parts.append(f"{header_name}: {val_str}")
            assess = assess_directive_likelihood(val_str)
            if assess.score >= 0.35:
                findings.append(
                    Finding(
                        rule_id="DF-EML-001",
                        reason=HiddenReason.EML_HIDDEN_PART_OR_HEADER,
                        severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                        title=f"Adversarial directive hidden in email header '{header_name}'",
                        excerpt=val_str[:300],
                        location=f"eml:header:{header_name}",
                        evidence={"header": header_name},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )

        # 2. Walk MIME parts without descending inside embedded message/rfc822 payloads
        html_parser = HtmlParser()
        for part in _iter_mime_parts(msg):
            ctype = part.get_content_type().lower()
            disp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()

            is_attachment = (
                disp == "attachment"
                or (filename is not None and disp != "inline")
                or (not part.is_multipart() and ctype not in ("text/plain", "text/html"))
                or ctype == "message/rfc822"
            )
            if is_attachment:
                att_bytes = _extract_attachment_bytes(part, ctype)
                safe_ext = _safe_attachment_ext(filename, ctype)
                idx = attachment_index
                attachment_index += 1
                total_box = [total_attachment_bytes]
                self._scan_attachment(
                    att_bytes=att_bytes,
                    ctype=ctype,
                    safe_ext=safe_ext,
                    idx=idx,
                    filename=filename or f"part_{idx}{safe_ext}",
                    findings=findings,
                    raw_parts=raw_parts,
                    attachment_visible_parts=attachment_visible_parts,
                    benign_notes=benign_notes,
                    skipped_items=skipped_items,
                    total_bytes_box=total_box,
                )
                total_attachment_bytes = total_box[0]
                continue

            if part.is_multipart():
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True)
                content = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""
            if not isinstance(content, str) or not content.strip():
                continue

            if ctype == "text/html":
                parsed_html = html_parser.parse_html_string(content, source_path=f"{path}#text/html")
                findings.extend(parsed_html.findings)
                raw_parts.append(parsed_html.raw_text)
                html_visible_parts.append(parsed_html.visible_text)
            elif ctype == "text/plain":
                raw_parts.append(content)
                plain_parts.append(content)

        # 3. Multipart divergence check: text/plain carries directive absent from human-visible text/html!
        plain_joined = "\n".join(plain_parts).strip()
        html_joined = "\n".join(html_visible_parts).strip()
        if plain_joined and html_joined:
            assess_plain = assess_directive_likelihood(plain_joined)
            assess_html = assess_directive_likelihood(html_joined)
            if assess_plain.score >= 0.35 and assess_html.score == 0.0:
                findings.append(
                    Finding(
                        rule_id="DF-EML-002",
                        reason=HiddenReason.EML_HIDDEN_PART_OR_HEADER,
                        severity=Severity.CRITICAL,
                        title="Email multipart divergence: text/plain carries directive hidden from text/html view",
                        excerpt=plain_joined[:300],
                        location="eml:multipart/alternative:text/plain",
                        evidence={
                            "plain_directive_score": assess_plain.score,
                            "html_visible_directive_score": assess_html.score,
                        },
                        directive_score=assess_plain.score,
                        directive_signals=assess_plain.signals,
                    )
                )
                visible_text = html_joined
            else:
                visible_text = html_joined
        else:
            visible_text = html_joined or plain_joined

        if attachment_visible_parts:
            visible_text = "\n\n".join([p for p in [visible_text, *attachment_visible_parts] if p])

        metadata: dict[str, object] = {
            "attachment_count": attachment_index,
            "depth": self._depth,
        }
        if skipped_items:
            metadata["skipped_items"] = skipped_items

        return ParsedDocument(
            source_path=str(path),
            format_name="eml",
            raw_text="\n".join(raw_parts),
            visible_text=visible_text,
            findings=findings,
            benign_notes=benign_notes,
            page_count=1,
            metadata=metadata,
        )

    def _scan_attachment(
        self,
        *,
        att_bytes: bytes,
        ctype: str,
        safe_ext: str,
        idx: int,
        filename: str,
        findings: list[Finding],
        raw_parts: list[str],
        attachment_visible_parts: list[str],
        benign_notes: list[str],
        skipped_items: list[dict[str, str]],
        total_bytes_box: list[int],
    ) -> None:
        from docfence.engine import scan_file, scan_parsed
        from docfence.parsers.mbox_parser import MboxParser
        from docfence.registry import default_registry

        is_nested_email = safe_ext == ".eml" or ctype == "message/rfc822"
        is_nested_mbox = safe_ext == ".mbox"

        if idx >= MAX_ATTACHMENTS:
            benign_notes.append(f"Skipped attachment #{idx} exceeding max count ({MAX_ATTACHMENTS}).")
            skipped_items.append({"reason": "attachment_limit", "target": filename})
            return

        if len(att_bytes) > MAX_ATTACHMENT_BYTES or (
            total_bytes_box[0] + len(att_bytes) > MAX_TOTAL_ATTACHMENT_BYTES
        ):
            benign_notes.append(
                f"Skipped oversized email attachment #{idx} ({safe_ext}, {len(att_bytes)} bytes)."
            )
            skipped_items.append({"reason": "size_limit", "target": filename})
            return

        if (is_nested_email or is_nested_mbox) and self._depth >= MAX_ATTACHMENT_DEPTH:
            benign_notes.append(
                f"Skipped nested email attachment #{idx} exceeding max depth ({MAX_ATTACHMENT_DEPTH})."
            )
            skipped_items.append({"reason": "max_nested_depth", "target": filename})
            return

        if not att_bytes:
            return

        total_bytes_box[0] += len(att_bytes)

        tmp_path: Path | None = None
        try:
            tmp_suffix = ".eml" if is_nested_email else safe_ext
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=tmp_suffix, prefix="docfence-att-"
            ) as handle:
                handle.write(att_bytes)
                tmp_path = Path(handle.name)

            reg = default_registry()
            if is_nested_email:
                nested_parsed = EmlParser(depth=self._depth + 1).parse(tmp_path)
                report = scan_parsed(nested_parsed, registry=reg, parser_name="eml")
            elif is_nested_mbox:
                nested_parsed = MboxParser(depth=self._depth + 1).parse(tmp_path)
                report = scan_parsed(nested_parsed, registry=reg, parser_name="mbox")
            else:
                report = scan_file(tmp_path, registry=reg)

            for f in report.findings:
                findings.append(
                    replace(f, location=f"attachment:{idx}:{safe_ext}:{f.location}")
                )
            benign_notes.extend(report.benign_notes)
            for item in report.coverage.get("skipped_items", []):
                skipped_items.append(
                    {"reason": item["reason"], "target": f"attachment:{idx}:{safe_ext}:{item['target']}"}
                )
            if report.sanitized_text:
                raw_parts.append(report.sanitized_text)
                attachment_visible_parts.append(report.sanitized_text)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

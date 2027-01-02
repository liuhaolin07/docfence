"""Safe recursive archive scanner (.zip, .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz).

Defends against zip-slip, symlinks/hardlinks, forged headers, and archive bombs:
- Never extracts member paths to disk; writes validated streams to flat temp files.
- Enforces entry count, per-member bytes, total uncompressed bytes, and max nesting depth.
- Dispatches each inner document through DocFence's full plugin registry.
"""

from __future__ import annotations

import re
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path

from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

MAX_ARCHIVE_ENTRIES = 200
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_NESTED_DEPTH = 2

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_COMPOUND_ARCHIVE_EXTS = (".tar.gz", ".tar.bz2", ".tar.xz")
_SIMPLE_ARCHIVE_EXTS = (".zip", ".tar", ".tgz", ".tbz2", ".txz")


def _safe_suffix(member_name: str) -> str:
    low = member_name.lower().replace("\\", "/")
    base = low.rsplit("/", 1)[-1]
    for ext in _COMPOUND_ARCHIVE_EXTS:
        if base.endswith(ext):
            return ext
    return Path(base).suffix.lower()


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _is_unsafe_member_path(name: str) -> str | None:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or _DRIVE_PREFIX_RE.match(normalized):
        return "absolute_path"
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        return "path_traversal"
    return None


def _read_bounded(stream, limit: int) -> tuple[bytes, bool]:
    """Read up to `limit + 1` bytes so forged zip/tar size headers cannot exhaust RAM/disk."""
    data = stream.read(limit + 1)
    if len(data) > limit:
        return (b"", True)
    return (data, False)


def _is_nested_archive_name(member_name: str) -> bool:
    suf = _safe_suffix(member_name)
    return suf in _COMPOUND_ARCHIVE_EXTS or suf in _SIMPLE_ARCHIVE_EXTS


class ArchiveParser(DocumentParser):
    """Safely scans documents inside .zip and .tar* archives without raw path extraction."""

    name = "archive"
    extensions = _SIMPLE_ARCHIVE_EXTS

    def __init__(self, depth: int = 0) -> None:
        self._depth = depth

    def supports(self, path: Path) -> bool:
        low = path.name.lower()
        return low.endswith(_COMPOUND_ARCHIVE_EXTS) or low.endswith(_SIMPLE_ARCHIVE_EXTS)

    def _unsafe_finding(self, member_name: str, reason: str, archive_name: str) -> Finding:
        return Finding(
            rule_id="DF-ARCH-001",
            reason=HiddenReason.ARCHIVE_UNSAFE_ENTRY,
            severity=Severity.HIGH,
            title=f"Unsafe archive entry blocked ({reason})",
            excerpt=member_name[:300],
            location=f"{archive_name}::{member_name}",
            evidence={"member": member_name, "guard": reason, "depth": self._depth},
            directive_score=0.0,
            directive_signals=[f"archive_guard:{reason}"],
        )

    def _scan_member_bytes(
        self,
        member_name: str,
        data: bytes,
        tmp_dir: Path,
        entry_idx: int,
        findings: list[Finding],
        visible_parts: list[str],
        benign_notes: list[str],
        skipped_encrypted_entries: list[str],
        skipped_items: list[dict[str, str]],
    ) -> int:
        from docfence.engine import scan_file
        from docfence.registry import default_registry

        if _is_nested_archive_name(member_name) and self._depth >= MAX_NESTED_DEPTH:
            benign_notes.append(
                f"Skipped nested archive '{member_name}' exceeding max recursion depth ({MAX_NESTED_DEPTH})."
            )
            skipped_items.append({"reason": "max_nested_depth", "target": member_name})
            return 0

        suf = _safe_suffix(member_name) or ".txt"
        safe_dest = tmp_dir / f"entry_{entry_idx}{suf}"
        safe_dest.write_bytes(data)

        if _is_nested_archive_name(member_name):
            nested_report = ArchiveParser(depth=self._depth + 1).parse(safe_dest)
            for f in nested_report.findings:
                f.location = f"{member_name}::{f.location}"
                findings.append(f)
            benign_notes.extend(nested_report.benign_notes)
            nested_skips = nested_report.metadata.get("skipped_encrypted_entries", [])
            skipped_encrypted_entries.extend(f"{member_name}::{entry}" for entry in nested_skips)
            skipped_items.extend(
                {"reason": item["reason"], "target": f"{member_name}::{item['target']}"}
                for item in nested_report.metadata.get("skipped_items", [])
            )
            if nested_report.visible_text:
                visible_parts.append(f"=== {member_name} ===\n{nested_report.visible_text}")
            if nested_skips and not nested_report.metadata.get("scanned_files"):
                return 0
            return max(1, nested_report.page_count)

        report = scan_file(safe_dest, registry=default_registry())
        for f in report.findings:
            f.location = f"{member_name}::{f.location}"
            findings.append(f)
        benign_notes.extend(report.benign_notes)
        skipped_items.extend(
            {"reason": item["reason"], "target": member_name}
            for item in report.coverage["skipped_items"]
        )
        if report.sanitized_text:
            visible_parts.append(f"=== {member_name} ===\n{report.sanitized_text}")
        return max(1, report.page_count)

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        visible_parts: list[str] = []
        benign_notes: list[str] = []
        skipped_encrypted_entries: list[str] = []
        skipped_items: list[dict[str, str]] = []
        total_bytes = 0
        scanned_files = 0
        page_total = 0

        low = path.name.lower()
        with tempfile.TemporaryDirectory(prefix="docfence-arch-") as tmp_str:
            tmp_dir = Path(tmp_str)

            if low.endswith(".zip"):
                with zipfile.ZipFile(str(path), "r") as zf:
                    infos = zf.infolist()
                    if len(infos) > MAX_ARCHIVE_ENTRIES:
                        findings.append(self._unsafe_finding(path.name, "too_many_entries", path.name))
                        skipped_items.append({"reason": "entry_limit", "target": f"* ({len(infos) - MAX_ARCHIVE_ENTRIES} remaining archive entries)"})
                        infos = infos[:MAX_ARCHIVE_ENTRIES]

                    for idx, info in enumerate(infos):
                        if info.is_dir():
                            continue
                        member_name = info.filename
                        unsafe = _is_unsafe_member_path(member_name)
                        if unsafe is not None:
                            findings.append(self._unsafe_finding(member_name, unsafe, path.name))
                            skipped_items.append({"reason": unsafe, "target": member_name})
                            continue
                        if _is_zip_symlink(info):
                            findings.append(self._unsafe_finding(member_name, "symlink_entry", path.name))
                            skipped_items.append({"reason": "symlink_entry", "target": member_name})
                            continue
                        remaining = MAX_TOTAL_UNCOMPRESSED_BYTES - total_bytes
                        if remaining <= 0:
                            findings.append(self._unsafe_finding(member_name, "archive_size_limit", path.name))
                            skipped_items.append({"reason": "size_limit", "target": f"* ({len(infos) - idx} remaining archive entries)"})
                            break
                        if info.flag_bits & 0x1:
                            skipped_encrypted_entries.append(member_name)
                            benign_notes.append(
                                f"NOT SCANNED: encrypted ZIP member {member_name!r} requires a password; contents were not inspected."
                            )
                            continue
                        cap = min(MAX_MEMBER_BYTES, remaining)
                        with zf.open(info, "r") as member_fp:
                            data, exceeded = _read_bounded(member_fp, cap)
                        if exceeded:
                            findings.append(self._unsafe_finding(member_name, "member_size_limit", path.name))
                            skipped_items.append({"reason": "size_limit", "target": member_name})
                            continue
                        total_bytes += len(data)
                        skipped_before = len(skipped_encrypted_entries)
                        member_pages = self._scan_member_bytes(
                            member_name, data, tmp_dir, idx, findings, visible_parts,
                            benign_notes, skipped_encrypted_entries, skipped_items,
                        )
                        # Preserve existing opened-member accounting unless this
                        # nested archive was skipped because of encryption.
                        if member_pages or len(skipped_encrypted_entries) == skipped_before:
                            scanned_files += 1
                        page_total += member_pages
            else:
                with tarfile.open(str(path), mode="r:*") as tf:
                    members = tf.getmembers()
                    if len(members) > MAX_ARCHIVE_ENTRIES:
                        findings.append(self._unsafe_finding(path.name, "too_many_entries", path.name))
                        skipped_items.append({"reason": "entry_limit", "target": f"* ({len(members) - MAX_ARCHIVE_ENTRIES} remaining archive entries)"})
                        members = members[:MAX_ARCHIVE_ENTRIES]

                    for idx, member in enumerate(members):
                        if member.isdir():
                            continue
                        member_name = member.name
                        unsafe = _is_unsafe_member_path(member_name)
                        if unsafe is not None:
                            findings.append(self._unsafe_finding(member_name, unsafe, path.name))
                            skipped_items.append({"reason": unsafe, "target": member_name})
                            continue
                        if member.issym() or member.islnk():
                            findings.append(self._unsafe_finding(member_name, "link_entry", path.name))
                            skipped_items.append({"reason": "link_entry", "target": member_name})
                            continue
                        if not member.isfile():
                            findings.append(self._unsafe_finding(member_name, "special_file", path.name))
                            skipped_items.append({"reason": "special_file", "target": member_name})
                            continue
                        remaining = MAX_TOTAL_UNCOMPRESSED_BYTES - total_bytes
                        if remaining <= 0:
                            findings.append(self._unsafe_finding(member_name, "archive_size_limit", path.name))
                            skipped_items.append({"reason": "size_limit", "target": f"* ({len(members) - idx} remaining archive entries)"})
                            break
                        cap = min(MAX_MEMBER_BYTES, remaining)
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            skipped_items.append({"reason": "unreadable_entry", "target": member_name})
                            continue
                        with extracted:
                            data, exceeded = _read_bounded(extracted, cap)
                        if exceeded:
                            findings.append(self._unsafe_finding(member_name, "member_size_limit", path.name))
                            skipped_items.append({"reason": "size_limit", "target": member_name})
                            continue
                        total_bytes += len(data)
                        skipped_before = len(skipped_encrypted_entries)
                        member_pages = self._scan_member_bytes(
                            member_name, data, tmp_dir, idx, findings, visible_parts,
                            benign_notes, skipped_encrypted_entries, skipped_items,
                        )
                        # Preserve existing opened-member accounting unless this
                        # nested archive was skipped because of encryption.
                        if member_pages or len(skipped_encrypted_entries) == skipped_before:
                            scanned_files += 1
                        page_total += member_pages

        joined_visible = "\n\n".join(visible_parts)
        metadata: dict[str, object] = {
            "scanned_files": scanned_files, "total_bytes": total_bytes, "depth": self._depth,
        }
        if skipped_items:
            metadata["skipped_items"] = skipped_items
        if skipped_encrypted_entries:
            # Reuse the encrypted skip marker so directory scans do not count
            # partially inspected archives as fully scanned.
            metadata.update({"encrypted": True, "skipped_encrypted_entries": skipped_encrypted_entries})
        return ParsedDocument(
            source_path=str(path),
            format_name="archive",
            raw_text=joined_visible,
            visible_text=joined_visible,
            findings=findings,
            benign_notes=benign_notes,
            page_count=max(1, page_total),
            metadata=metadata,
        )

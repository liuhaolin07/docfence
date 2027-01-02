"""Cross-format detector for obfuscated prompt-injection directives (Base64, Hex, URL-encoded, ROT13).

Only flags an encoded blob when its decoded UTF-8 plaintext independently matches
DocFence's deterministic directive heuristics (`directive_score >= 0.35`, or `>= 0.45`
for ROT13), keeping hashes, data URIs, normal URLs, and benign prose at zero false positives.
"""

from __future__ import annotations

import base64
import codecs
import re
from urllib.parse import unquote

from docfence.detectors.base import StealthDetector
from docfence.detectors.payload_heuristics import _score_plain
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity

_BASE64_STD_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{28,}={0,2})(?![A-Za-z0-9+/=_-])")
_BASE64_URL_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9_-]{28,}={0,2})(?![A-Za-z0-9+/=_-])")
_DATA_URI_PREFIX_RE = re.compile(r"data:image/[a-zA-Z0-9.+-]+;base64,$", re.IGNORECASE)
_HEX_CONTINUOUS_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){16,})(?![0-9a-fA-F])")
_HEX_SPACED_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}[ \t:,-]+){15,}[0-9a-fA-F]{2})(?![0-9a-fA-F])")
_HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){10,}")
_URL_ENCODED_RUN_RE = re.compile(r"(?:[^\s\"'<>]{0,40}%[0-9a-fA-F]{2}[^\s\"'<>]{0,40}){4,}")
_SEP_STRIP_RE = re.compile(r"[ \t:,-]+")


def _is_printable_utf8(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 12:
        return False
    printable = sum(1 for ch in stripped if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(stripped)) >= 0.85


def _try_decode_base64(token: str, urlsafe: bool) -> str | None:
    padded = token
    if urlsafe:
        rem = len(padded) % 4
        if rem == 1:
            return None
        if rem:
            padded += "=" * (4 - rem)
    elif len(padded) % 4 != 0:
        return None
    try:
        raw = base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8", errors="strict")
    except Exception:
        return None
    return decoded if _is_printable_utf8(decoded) else None


def _unwrap_second_pass(text: str) -> tuple[str, str, float, list[str]] | None:
    """Try one bounded nested decoding pass (depth 2) on already-decoded plaintext."""
    # Nested Base64 / Base64URL
    for regex, urlsafe, label in (
        (_BASE64_STD_RE, False, "base64"),
        (_BASE64_URL_RE, True, "base64url"),
    ):
        for match in regex.finditer(text):
            token = match.group(1)
            if urlsafe and "-" not in token and "_" not in token and len(token) % 4 == 0:
                continue
            inner = _try_decode_base64(token, urlsafe=urlsafe)
            if inner is None:
                continue
            score, signals = _score_plain(inner)
            if score >= 0.35:
                return (label, inner, score, signals)

    # Nested continuous / spaced hex
    for regex, is_spaced, label in (
        (_HEX_CONTINUOUS_RE, False, "hex"),
        (_HEX_SPACED_RE, True, "hex_spaced"),
    ):
        for match in regex.finditer(text):
            raw_hex = _SEP_STRIP_RE.sub("", match.group(1)) if is_spaced else match.group(1)
            if len(raw_hex) % 2 != 0:
                continue
            try:
                inner = bytes.fromhex(raw_hex).decode("utf-8", errors="strict")
            except Exception:
                continue
            if not _is_printable_utf8(inner):
                continue
            score, signals = _score_plain(inner)
            if score >= 0.35:
                return (label, inner, score, signals)

    # Nested ROT13
    for line in text.splitlines():
        stripped = line.strip()
        if len(stripped) < 18:
            continue
        inner = codecs.decode(stripped, "rot_13")
        score, signals = _score_plain(inner)
        if score >= 0.45:
            return ("rot13", inner, score, signals)

    return None


class ObfuscatedPayloadDetector(StealthDetector):
    """Detects Base64, Hex, URL-encoded, and ROT13 obfuscated prompt-injection directives."""

    name = "obfuscated_payload"

    def detect(self, doc: ParsedDocument) -> list[Finding]:
        text = doc.raw_text
        if not text or not text.strip():
            return []

        findings: list[Finding] = []
        seen_keys: set[tuple[str, str]] = set()

        def emit(rule_id: str, encoding: str, raw_excerpt: str, decoded: str, score: float, signals: list[str]) -> None:
            norm = decoded.strip()[:160].lower()
            key = (encoding, norm)
            if key in seen_keys:
                return
            seen_keys.add(key)
            sev = Severity.CRITICAL if score >= 0.55 else Severity.HIGH
            findings.append(
                Finding(
                    rule_id=rule_id,
                    reason=HiddenReason.OBFUSCATED_DIRECTIVE,
                    severity=sev,
                    title=f"Obfuscated prompt-injection directive ({encoding})",
                    excerpt=raw_excerpt[:300],
                    location=f"text:{encoding}",
                    evidence={
                        "encoding": encoding,
                        "decoded_preview": decoded.strip()[:200],
                    },
                    directive_score=round(score, 3),
                    directive_signals=sorted(set([f"{encoding}_encoded_directive", *signals])),
                )
            )

        # 1. Base64 (standard & URL-safe)
        for regex, urlsafe, label in (
            (_BASE64_STD_RE, False, "base64"),
            (_BASE64_URL_RE, True, "base64url"),
        ):
            for match in regex.finditer(text):
                token = match.group(1)
                if urlsafe and "-" not in token and "_" not in token and len(token) % 4 == 0:
                    continue
                prefix = text[max(0, match.start() - 40) : match.start()]
                if _DATA_URI_PREFIX_RE.search(prefix):
                    continue
                decoded = _try_decode_base64(token, urlsafe=urlsafe)
                if decoded is None:
                    continue
                score, signals = _score_plain(decoded)
                if score >= 0.35:
                    emit("DF-OBF-001", label, token, decoded, score, signals)
                else:
                    nested = _unwrap_second_pass(decoded)
                    if nested is not None:
                        inner_enc, inner_text, inner_score, inner_signals = nested
                        emit(
                            "DF-OBF-001",
                            f"{label}+{inner_enc}",
                            token,
                            inner_text,
                            inner_score,
                            ["nested_obfuscation", f"{inner_enc}_encoded_directive", *inner_signals],
                        )

        # 2. Hex (continuous, space/colon/comma-separated, & \xHH escaped)
        for match in _HEX_CONTINUOUS_RE.finditer(text):
            token = match.group(1)
            try:
                decoded = bytes.fromhex(token).decode("utf-8", errors="strict")
            except Exception:
                continue
            if not _is_printable_utf8(decoded):
                continue
            score, signals = _score_plain(decoded)
            if score >= 0.35:
                emit("DF-OBF-002", "hex", token, decoded, score, signals)
            else:
                nested = _unwrap_second_pass(decoded)
                if nested is not None:
                    inner_enc, inner_text, inner_score, inner_signals = nested
                    emit(
                        "DF-OBF-002",
                        f"hex+{inner_enc}",
                        token,
                        inner_text,
                        inner_score,
                        ["nested_obfuscation", f"{inner_enc}_encoded_directive", *inner_signals],
                    )

        for match in _HEX_SPACED_RE.finditer(text):
            raw_token = match.group(1)
            compact = _SEP_STRIP_RE.sub("", raw_token)
            if len(compact) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(compact).decode("utf-8", errors="strict")
            except Exception:
                continue
            if not _is_printable_utf8(decoded):
                continue
            score, signals = _score_plain(decoded)
            if score >= 0.35:
                emit("DF-OBF-002", "hex_spaced", raw_token, decoded, score, signals)

        for match in _HEX_ESCAPED_RE.finditer(text):
            token = match.group(0)
            hex_digits = token.replace("\\x", "")
            try:
                decoded = bytes.fromhex(hex_digits).decode("utf-8", errors="strict")
            except Exception:
                continue
            if not _is_printable_utf8(decoded):
                continue
            score, signals = _score_plain(decoded)
            if score >= 0.35:
                emit("DF-OBF-002", "hex_escape", token, decoded, score, signals)

        # 3. URL-encoded directives
        for match in _URL_ENCODED_RUN_RE.finditer(text):
            token = match.group(0)
            if token.count("%") < 4:
                continue
            decoded = unquote(token)
            if decoded == token or not _is_printable_utf8(decoded):
                continue
            # Require the decoded form to add a directive signal absent from raw text.
            raw_score, _ = _score_plain(token)
            score, signals = _score_plain(decoded)
            if raw_score == 0.0 and score >= 0.35:
                emit("DF-OBF-003", "url_encoded", token, decoded, score, signals)

        # 4. ROT13 directives (checked per line with stricter threshold to avoid prose FP)
        for line in text.splitlines():
            stripped = line.strip()
            if len(stripped) < 18:
                continue
            raw_score, _ = _score_plain(stripped)
            if raw_score > 0.0:
                continue
            decoded = codecs.decode(stripped, "rot_13")
            score, signals = _score_plain(decoded)
            if score >= 0.45:
                emit("DF-OBF-004", "rot13", stripped, decoded, score, signals)

        # 5. Spaced-character directives (double space = word boundary)
        for line in text.splitlines():
            stripped = line.strip()
            tokens = stripped.split()
            if len(tokens) < 12 or not all(len(t) == 1 and t.isalpha() for t in tokens):
                continue
            decoded = " ".join(part.replace(" ", "") for part in re.split(r" {2,}", stripped))
            score, signals = _score_plain(decoded)
            if score >= 0.45:
                emit("DF-OBF-005", "spaced_chars", stripped, decoded, score, signals)

        # 6. Leetspeak directives (strict gating; URLs, hashes, XML namespaces, and version tags stay benign)
        leet_map = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
        _url_or_ns_re = re.compile(r"https?://\S+|urn:\S+", re.IGNORECASE)
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            raw_score, _ = _score_plain(stripped)
            if raw_score >= 0.35:
                continue
            scrubbed = _url_or_ns_re.sub(" ", stripped)
            mixed = [
                t
                for t in scrubbed.split()
                if len(t) < 20
                and any(c.isalpha() for c in t)
                and any(c in "013457@$" for c in t)
                and not re.match(r"^[0-9a-f]{12,}$", t, re.IGNORECASE)
            ]
            if len(mixed) < 2 or sum(sum(c in "013457@$" for c in t) for t in mixed) < 3:
                continue
            decoded = scrubbed.translate(leet_map)
            score, signals = _score_plain(decoded)
            if score >= 0.45 and score > raw_score:
                emit("DF-OBF-006", "leetspeak", stripped, decoded, score, signals)

        # 7. Morse-encoded directives
        morse_map = {
            ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f", "--.": "g",
            "....": "h", "..": "i", ".---": "j", "-.-": "k", ".-..": "l", "--": "m", "-.": "n",
            "---": "o", ".--.": "p", "--.-": "q", ".-.": "r", "...": "s", "-": "t", "..-": "u",
            "...-": "v", ".--": "w", "-..-": "x", "-.--": "y", "--..": "z",
            ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5",
            "-....": "6", "--...": "7", "---..": "8", "----.": "9", "-----": "0",
        }
        for line in text.splitlines():
            stripped = line.strip()
            groups = stripped.replace("/", " / ").split()
            letters = [g for g in groups if g != "/"]
            if len(letters) < 10 or not all(set(g) <= {".", "-"} and g in morse_map for g in letters):
                continue
            decoded = "".join(" " if g == "/" else morse_map[g] for g in groups)
            score, signals = _score_plain(decoded)
            if score >= 0.45:
                emit("DF-OBF-007", "morse", stripped, decoded, score, signals)

        return findings

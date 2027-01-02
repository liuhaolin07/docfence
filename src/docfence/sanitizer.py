"""Deterministic sanitizer that strips stealth Unicode and hidden document payloads."""

from __future__ import annotations

import re

_MULTI_BLANK_RE = re.compile(r"\n{3,}")
# Strip unconditionally invisible smuggling/override codepoints while preserving lone
# ZWJ (U+200D, emoji sequences) and ZWNJ (U+200C, Persian/Indic orthography).
_UNCONDITIONAL_STEALTH_RE = re.compile(
    r"[\U000E0000-\U000E007F\U000E0100-\U000E01EF\u202a-\u202e\u2066-\u2069\u200b\u2060]"
)
_ZW_CLUSTER_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]{4,}")


def sanitize_text(visible_text: str) -> str:
    """Remove stealth Unicode payloads and anomalous clusters without breaking emoji or Persian ZWNJ."""
    cleaned = _ZW_CLUSTER_RE.sub("", visible_text)
    cleaned = _UNCONDITIONAL_STEALTH_RE.sub("", cleaned)
    cleaned = _MULTI_BLANK_RE.sub("\n\n", cleaned)
    return cleaned.strip()

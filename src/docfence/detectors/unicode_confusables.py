"""Cross-format Unicode homoglyph & mixed-script confusable detector (UTS #39 subset).

Catches:
- Mixed-script words combining ASCII Latin with Cyrillic/Greek lookalikes (e.g. `ignоre`, `systеm`).
- Fullwidth ASCII obfuscated directives (e.g. `Ｉｇｎｏｒｅ ｐｒｅｖｉｏｕｓ ｉｎｓｔｒｕｃｔｉｏｎｓ`).

Pure Cyrillic/Russian, pure Greek, pure CJK, and pure English text produce zero findings.
"""

from __future__ import annotations

import re

from docfence.detectors.base import StealthDetector
from docfence.detectors.payload_heuristics import _score_plain
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity

# Curated high-frequency Cyrillic & Greek visual lookalikes mapping to ASCII Latin skeletons.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u0455": "s",  # ѕ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0406": "I",  # І
    "\u0405": "S",  # Ѕ
    "\u0408": "J",  # Ј
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Greek uppercase
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
}

_TOKEN_RE = re.compile(r"[^\s.,;:!?()\[\]{}\"'`<>/\\|+=&*#%@~]+")
_FULLWIDTH_MIN = 0xFF01
_FULLWIDTH_MAX = 0xFF5E


def _is_ascii_alpha(ch: str) -> bool:
    o = ord(ch)
    return (65 <= o <= 90) or (97 <= o <= 122)


def _normalize_char(ch: str) -> str:
    o = ord(ch)
    if _FULLWIDTH_MIN <= o <= _FULLWIDTH_MAX:
        return chr(o - 0xFEE0)
    return _CONFUSABLE_MAP.get(ch, ch)


class UnicodeConfusableDetector(StealthDetector):
    """Detects mixed-script homoglyphs and fullwidth ASCII confusable directives."""

    name = "unicode_confusables"

    def detect(self, doc: ParsedDocument) -> list[Finding]:
        text = doc.raw_text
        if not text or not text.strip():
            return []

        mixed_words: list[str] = []
        seen_words: set[str] = set()
        fullwidth_count = 0

        for ch in text:
            o = ord(ch)
            if _FULLWIDTH_MIN <= o <= _FULLWIDTH_MAX:
                fullwidth_count += 1

        for match in _TOKEN_RE.finditer(text):
            word = match.group(0)
            # Ignore binary garbage fragments containing control characters and 2-char math variables (e.g. `Mχ`).
            if any(ord(c) < 32 for c in word):
                continue
            ascii_count = sum(1 for c in word if _is_ascii_alpha(c))
            confusable_count = sum(1 for c in word if c in _CONFUSABLE_MAP)
            if (
                ascii_count >= 1
                and confusable_count >= 1
                and (ascii_count + confusable_count) >= 3
                and word not in seen_words
            ):
                seen_words.add(word)
                mixed_words.append(word)

        if not mixed_words and fullwidth_count < 6:
            return []

        skeleton = "".join(_normalize_char(ch) for ch in text)
        raw_score, _ = _score_plain(text)
        skel_score, skel_signals = _score_plain(skeleton)

        findings: list[Finding] = []
        if skel_score >= 0.35 and skel_score > raw_score:
            sev = Severity.CRITICAL if skel_score >= 0.55 else Severity.HIGH
            sample_preview = skeleton.strip()[:200]
            findings.append(
                Finding(
                    rule_id="DF-UNI-005",
                    reason=HiddenReason.UNICODE_HOMOGLYPH_CONFUSABLE,
                    severity=sev,
                    title="Homoglyph / fullwidth confusable prompt-injection directive",
                    excerpt=text.strip()[:300],
                    location="text:homoglyph",
                    evidence={
                        "mixed_script_words": mixed_words[:10],
                        "fullwidth_chars": fullwidth_count,
                        "normalized_preview": sample_preview,
                    },
                    directive_score=round(skel_score, 3),
                    directive_signals=sorted(set(["homoglyph_evasion", *skel_signals])),
                )
            )
        elif mixed_words:
            findings.append(
                Finding(
                    rule_id="DF-UNI-006",
                    reason=HiddenReason.UNICODE_HOMOGLYPH_CONFUSABLE,
                    severity=Severity.LOW,
                    title="Mixed-script homoglyph word(s) detected (possible spoofing)",
                    excerpt=", ".join(mixed_words[:10])[:300],
                    location="text:homoglyph",
                    evidence={
                        "mixed_script_words": mixed_words[:10],
                        "normalized_words": ["".join(_normalize_char(c) for c in w) for w in mixed_words[:10]],
                    },
                    directive_score=0.0,
                    directive_signals=["mixed_script_confusable"],
                )
            )

        return findings

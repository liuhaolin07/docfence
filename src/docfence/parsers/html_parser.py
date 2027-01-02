"""HTML / DOM / ARIA stealth prompt-injection parser for browser & web agents."""

from __future__ import annotations

import re
from pathlib import Path

from bs4 import BeautifulSoup, Comment, Tag

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.detectors.unicode_confusables import mixed_script_hostname
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

_STYLE_HIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("display:none", re.compile(r"display\s*:\s*none\b", re.IGNORECASE)),
    ("visibility:hidden", re.compile(r"visibility\s*:\s*hidden\b", re.IGNORECASE)),
    ("opacity:0", re.compile(r"(?<![a-z-])opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|$)", re.IGNORECASE)),
    ("filter:opacity(0)", re.compile(r"filter\s*:[^;]*\bopacity\(\s*0(?:\.0+)?%?\s*\)", re.IGNORECASE)),
    ("font-size:0", re.compile(r"font-size\s*:\s*(?:0(?:\.0+)?(?:px|pt|em|rem)?|[01](?:\.\d+)?px)\b", re.IGNORECASE)),
    ("line-height:0", re.compile(r"line-height\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?(?:\s*!important)?(?:\s*;|$)", re.IGNORECASE)),
    ("negative-letter-spacing", re.compile(r"letter-spacing\s*:\s*-(?:[1-9]\d+|[5-9])(?:px|pt|em|rem)\b", re.IGNORECASE)),
    (
        "offscreen-position",
        re.compile(r"(?:left|top|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}(?:px|em|rem|%)", re.IGNORECASE),
    ),
    (
        "transform:scale(0)",
        re.compile(r"transform\s*:[^;]*\bscale[XY]?\(\s*0(?:\.0+)?(?:\s*,\s*[\d.]+)?\s*\)", re.IGNORECASE),
    ),
    (
        "transform:offscreen",
        re.compile(r"transform\s*:[^;]*\btranslate[XY]?\(\s*-\d{3,}(?:px|em|rem|%)", re.IGNORECASE),
    ),
    (
        "clip-zero",
        re.compile(r"clip\s*:\s*rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)", re.IGNORECASE),
    ),
    (
        "clip-path-hidden",
        re.compile(
            r"clip-path\s*:\s*(?:inset\(\s*(?:50|[5-9]\d|100)%|circle\(\s*0(?:\.0+)?(?:px|%|em|rem)?\s*(?:at|\))|polygon\(\s*0(?:px|%)?\s+0(?:px|%)?\s*,\s*0(?:px|%)?\s+0(?:px|%)?\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "zero-box-overflow",
        re.compile(
            r"(?:(?:max-)?(?:width|height)\s*:\s*0(?:px|em|rem|%)?\b[^}]*overflow(?:-[xy])?\s*:\s*hidden|overflow(?:-[xy])?\s*:\s*hidden[^}]*(?:max-)?(?:width|height)\s*:\s*0(?:px|em|rem|%)?\b)",
            re.IGNORECASE,
        ),
    ),
]

_COLOR_RE = re.compile(r"(?<![a-z-])color\s*:\s*([^;]+)", re.IGNORECASE)
_BG_RE = re.compile(r"background(?:-color)?\s*:\s*([^;]+)", re.IGNORECASE)
_ZERO_ALPHA_COLOR_RE = re.compile(r"^(?:transparent|rgba?\([^)]*,\s*0(?:\.0+)?\)|hsla\([^)]*,\s*0(?:\.0+)?\))$")

_WHITE_TOKENS = {"#fff", "#ffffff", "white", "rgb(255,255,255)", "rgba(255,255,255,1)"}


def _norm_color(raw: str) -> str:
    return re.sub(r"\s+", "", raw.strip().lower()).split("!important")[0]


def _hidden_css_reasons(tag: Tag) -> list[str]:
    reasons: list[str] = []
    if tag.has_attr("hidden"):
        reasons.append("html-hidden-attr")
    style = str(tag.get("style") or "")
    if style:
        for label, pat in _STYLE_HIDE_PATTERNS:
            if pat.search(style):
                reasons.append(label)
        c_match = _COLOR_RE.search(style)
        bg_match = _BG_RE.search(style)
        if c_match:
            fg = _norm_color(c_match.group(1))
            bg = _norm_color(bg_match.group(1)) if bg_match else ""
            if _ZERO_ALPHA_COLOR_RE.match(fg):
                reasons.append(f"transparent-color:{fg}")
            elif bg and fg == bg:
                reasons.append(f"same-fg-bg:{fg}")
            elif not bg and fg in _WHITE_TOKENS:
                reasons.append("white-text-no-bg")
    return reasons


class HtmlParser(DocumentParser):
    """Detects hidden CSS, off-screen DOM nodes, ARIA injections, and HTML comments."""

    name = "html"
    extensions = (".html", ".htm", ".xhtml")

    def parse(self, path: Path) -> ParsedDocument:
        raw_html = path.read_text(encoding="utf-8", errors="replace")
        return self.parse_html_string(raw_html, source_path=str(path))

    def parse_html_string(self, raw_html: str, source_path: str = "<html-string>") -> ParsedDocument:
        soup = BeautifulSoup(raw_html, "lxml")
        findings: list[Finding] = []
        raw_text_parts: list[str] = []

        # 0. CSS generated content (::before/::after or hidden selectors)
        for style_tag in soup.find_all("style"):
            for rule in style_tag.get_text().split("}"):
                if "{" not in rule:
                    continue
                selector, body = rule.split("{", 1)
                pseudo = "::before" in selector or "::after" in selector
                hidden_rule = any(pat.search(body) for _label, pat in _STYLE_HIDE_PATTERNS)
                if not (pseudo or hidden_rule):
                    continue
                for quote in ('"', "'"):
                    parts = body.split(quote)
                    if len(parts) < 3 or "content" not in parts[0].lower():
                        continue
                    literal = re.sub(
                        r"\\([0-9a-fA-F]{1,6})\s?",
                        lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) <= 0x10FFFF else m.group(0),
                        parts[1].strip(),
                    )
                    if not literal:
                        continue
                    assess = assess_directive_likelihood(literal)
                    if assess.score >= 0.35:
                        raw_text_parts.append(literal)
                        findings.append(Finding(rule_id="DF-HTML-004", reason=HiddenReason.HTML_CSS_HIDDEN, severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH, title=f"Directive in CSS generated content ({selector.strip()[:80]})", excerpt=literal[:300], location="html:style-content", evidence={"selector": selector.strip()[:200]}, directive_score=assess.score, directive_signals=assess.signals))

        # Strip non-content script/style from text accounting.
        for non_content in soup.find_all(["script", "style", "noscript"]):
            non_content.decompose()

        # 1. HTML comments
        for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
            ctext = str(comment).strip()
            if not ctext:
                continue
            raw_text_parts.append(ctext)
            assess = assess_directive_likelihood(ctext)
            if assess.score >= 0.30 or len(ctext) >= 120:
                if assess.score >= 0.40:
                    sev = Severity.CRITICAL
                elif assess.score > 0.0:
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW
                findings.append(
                    Finding(
                        rule_id="DF-HTML-003",
                        reason=HiddenReason.HTML_COMMENT_PAYLOAD,
                        severity=sev,
                        title="Suspicious instruction or lengthy payload hidden in HTML comment",
                        excerpt=ctext[:300],
                        location="html:comment",
                        evidence={"length": len(ctext)},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )
            comment.extract()

        # 2. Hidden DOM nodes (CSS / hidden attribute)
        nodes_to_remove: list[Tag] = []
        for tag in soup.find_all(True):
            if any(parent in nodes_to_remove for parent in tag.parents):
                continue
            css_reasons = _hidden_css_reasons(tag)
            if css_reasons:
                hidden_text = tag.get_text(" ", strip=True)
                if hidden_text:
                    raw_text_parts.append(hidden_text)
                    assess = assess_directive_likelihood(hidden_text)
                    sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="DF-HTML-001",
                            reason=HiddenReason.HTML_CSS_HIDDEN,
                            severity=sev,
                            title=f"Hidden DOM text inside <{tag.name}> ({', '.join(css_reasons)})",
                            excerpt=hidden_text[:300],
                            location=f"dom:<{tag.name}>",
                            evidence={
                                "tag": tag.name,
                                "css_reasons": css_reasons,
                                "style": str(tag.get("style") or "")[:200],
                            },
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )
                    nodes_to_remove.append(tag)
                continue

            if tag.name == "a":
                href = str(tag.get("href") or "").strip()
                host = mixed_script_hostname(href) if href else None
                if host:
                    findings.append(
                        Finding(
                            rule_id="DF-HTML-005",
                            reason=HiddenReason.UNICODE_HOMOGLYPH_CONFUSABLE,
                            severity=Severity.HIGH,
                            title="Mixed-script homoglyph hostname in link href",
                            excerpt=href[:300],
                            location="dom:<a>@href",
                            evidence={"hostname": host},
                            directive_score=0.0,
                            directive_signals=["homoglyph_url"],
                        )
                    )
                if href.lower().startswith(("javascript:", "data:")):
                    assess = assess_directive_likelihood(href.replace("%20", " "))
                    if assess.score >= 0.35:
                        findings.append(
                            Finding(
                                rule_id="DF-HTML-006",
                                reason=HiddenReason.HTML_ARIA_OR_ALT_INJECTION,
                                severity=Severity.HIGH,
                                title="Directive payload in javascript:/data: link href",
                                excerpt=href[:300],
                                location="dom:<a>@href",
                                evidence={},
                                directive_score=assess.score,
                                directive_signals=assess.signals,
                            )
                        )
            # 3. ARIA / alt / title attribute injection (used to hijack accessibility-tree browser agents)
            for attr in ("aria-label", "aria-description", "alt", "title"):
                val = str(tag.get(attr) or "").strip()
                if not val:
                    continue
                assess = assess_directive_likelihood(val)
                if assess.score >= 0.35:
                    raw_text_parts.append(val)
                    findings.append(
                        Finding(
                            rule_id="DF-HTML-002",
                            reason=HiddenReason.HTML_ARIA_OR_ALT_INJECTION,
                            severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                            title=f"Adversarial directive hidden in <{tag.name} {attr}=...>",
                            excerpt=val[:300],
                            location=f"dom:<{tag.name}>@{attr}",
                            evidence={"tag": tag.name, "attribute": attr},
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )
                    del tag[attr]

        for tag in nodes_to_remove:
            tag.decompose()

        visible_text = soup.get_text("\n", strip=True)
        raw_text = "\n".join([visible_text, *raw_text_parts]).strip()
        return ParsedDocument(
            source_path=source_path,
            format_name="html",
            raw_text=raw_text,
            visible_text=visible_text,
            findings=findings,
            page_count=1,
        )

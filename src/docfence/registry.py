"""Plugin registry for DocFence parsers and cross-format stealth detectors."""

from __future__ import annotations

from pathlib import Path

from docfence.detectors import (
    ObfuscatedPayloadDetector,
    StealthDetector,
    UnicodeConfusableDetector,
    UnicodeStealthDetector,
)
from docfence.parsers import (
    ArchiveParser,
    ConfigParser,
    CsvParser,
    DocumentParser,
    DocxParser,
    EmlParser,
    EpubParser,
    HtmlParser,
    IcsParser,
    ImageSvgParser,
    IpynbParser,
    LatexParser,
    MarkdownParser,
    MarkupDocsParser,
    MboxParser,
    OdtParser,
    PdfParser,
    PptxParser,
    RtfParser,
    TextParser,
    XlsxParser,
    XmlFeedParser,
)


class PluginRegistry:
    """Extensible registry making community parser/detector contributions plug-and-play."""

    def __init__(self) -> None:
        self._parsers: list[DocumentParser] = []
        self._detectors: list[StealthDetector] = []

    def register_parser(self, parser: DocumentParser) -> None:
        self._parsers.append(parser)

    def register_detector(self, detector: StealthDetector) -> None:
        self._detectors.append(detector)

    def resolve_parser(self, path: Path) -> DocumentParser:
        for parser in self._parsers:
            if parser.supports(path):
                return parser
        return TextParser()

    @property
    def detectors(self) -> list[StealthDetector]:
        return list(self._detectors)

    @property
    def parsers(self) -> list[DocumentParser]:
        return list(self._parsers)


def default_registry() -> PluginRegistry:
    """Build the built-in registry of format parsers and cross-format detectors."""
    reg = PluginRegistry()
    reg.register_parser(PdfParser())
    reg.register_parser(HtmlParser())
    reg.register_parser(DocxParser())
    reg.register_parser(XlsxParser())
    reg.register_parser(OdtParser())
    reg.register_parser(EpubParser())
    reg.register_parser(IpynbParser())
    reg.register_parser(MboxParser())
    reg.register_parser(XmlFeedParser())
    reg.register_parser(RtfParser())
    reg.register_parser(CsvParser())
    reg.register_parser(LatexParser())
    reg.register_parser(PptxParser())
    reg.register_parser(MarkdownParser())
    reg.register_parser(MarkupDocsParser())
    reg.register_parser(ImageSvgParser())
    reg.register_parser(EmlParser())
    reg.register_parser(IcsParser())
    reg.register_parser(ArchiveParser())
    reg.register_parser(ConfigParser())
    reg.register_parser(TextParser())
    reg.register_detector(UnicodeStealthDetector())
    reg.register_detector(ObfuscatedPayloadDetector())
    reg.register_detector(UnicodeConfusableDetector())
    return reg

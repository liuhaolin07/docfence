"""Format parser plugin package."""

from docfence.parsers.archive_parser import ArchiveParser
from docfence.parsers.base import DocumentParser
from docfence.parsers.config_parser import ConfigParser
from docfence.parsers.docx_parser import DocxParser
from docfence.parsers.eml_parser import EmlParser
from docfence.parsers.html_parser import HtmlParser
from docfence.parsers.ics_parser import IcsParser
from docfence.parsers.image_svg_parser import ImageSvgParser
from docfence.parsers.markdown_parser import MarkdownParser
from docfence.parsers.pdf_parser import PdfParser
from docfence.parsers.pptx_parser import PptxParser
from docfence.parsers.text_parser import TextParser
from docfence.parsers.xlsx_parser import XlsxParser

__all__ = [
    "ArchiveParser",
    "ConfigParser",
    "DocumentParser",
    "DocxParser",
    "EmlParser",
    "HtmlParser",
    "IcsParser",
    "ImageSvgParser",
    "MarkdownParser",
    "PdfParser",
    "PptxParser",
    "TextParser",
    "XlsxParser",
]

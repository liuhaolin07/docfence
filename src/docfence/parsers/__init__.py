"""Built-in deterministic document parsers."""

from docfence.parsers.archive_parser import ArchiveParser
from docfence.parsers.base import DocumentParser
from docfence.parsers.config_parser import ConfigParser
from docfence.parsers.csv_parser import CsvParser
from docfence.parsers.docx_parser import DocxParser
from docfence.parsers.eml_parser import EmlParser
from docfence.parsers.epub_parser import EpubParser
from docfence.parsers.html_parser import HtmlParser
from docfence.parsers.ics_parser import IcsParser
from docfence.parsers.image_svg_parser import ImageSvgParser
from docfence.parsers.ipynb_parser import IpynbParser
from docfence.parsers.latex_parser import LatexParser
from docfence.parsers.markdown_parser import MarkdownParser
from docfence.parsers.markup_docs_parser import MarkupDocsParser
from docfence.parsers.mbox_parser import MboxParser
from docfence.parsers.odt_parser import OdtParser
from docfence.parsers.pdf_parser import PdfParser
from docfence.parsers.pptx_parser import PptxParser
from docfence.parsers.rtf_parser import RtfParser
from docfence.parsers.text_parser import TextParser
from docfence.parsers.xlsx_parser import XlsxParser
from docfence.parsers.xml_feed_parser import XmlFeedParser

__all__ = [
    "ArchiveParser",
    "ConfigParser",
    "CsvParser",
    "DocumentParser",
    "DocxParser",
    "EmlParser",
    "EpubParser",
    "HtmlParser",
    "IcsParser",
    "ImageSvgParser",
    "IpynbParser",
    "LatexParser",
    "MarkdownParser",
    "MarkupDocsParser",
    "MboxParser",
    "OdtParser",
    "PdfParser",
    "PptxParser",
    "RtfParser",
    "TextParser",
    "XlsxParser",
    "XmlFeedParser",
]

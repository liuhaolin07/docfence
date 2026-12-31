"""DocFence — Deterministic X-Ray scanner and sanitizer for hidden prompt injections."""

from docfence.canary import (
    SUPPORTED_CANARY_VECTORS,
    CanaryEmbedResult,
    CanaryVerifyResult,
    embed_canary,
    verify_canary,
)
from docfence.engine import scan_file, scan_text
from docfence.models import Finding, HiddenReason, ScanReport, Severity

__all__ = [
    "SUPPORTED_CANARY_VECTORS",
    "CanaryEmbedResult",
    "CanaryVerifyResult",
    "Finding",
    "HiddenReason",
    "ScanReport",
    "Severity",
    "embed_canary",
    "scan_file",
    "scan_text",
    "verify_canary",
]
__version__ = "0.1.0"

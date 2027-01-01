"""DocFence — Deterministic X-Ray scanner and sanitizer for hidden prompt injections."""

from docfence._version import __version__
from docfence.canary import (
    SUPPORTED_CANARY_VECTORS,
    CanaryEmbedResult,
    CanaryVerifyResult,
    embed_canary,
    verify_canary,
)
from docfence.engine import scan_file, scan_text
from docfence.models import Finding, HiddenReason, ScanReport, Severity
from docfence.policy import DocFencePolicy, apply_policy, load_baseline, load_policy, write_baseline
from docfence.scanner import DirectoryScanResult, scan_directory

__all__ = [
    "SUPPORTED_CANARY_VECTORS",
    "CanaryEmbedResult",
    "CanaryVerifyResult",
    "DirectoryScanResult",
    "DocFencePolicy",
    "Finding",
    "HiddenReason",
    "ScanReport",
    "Severity",
    "__version__",
    "apply_policy",
    "embed_canary",
    "load_baseline",
    "load_policy",
    "scan_directory",
    "scan_file",
    "scan_text",
    "verify_canary",
    "write_baseline",
]

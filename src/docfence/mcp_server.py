"""Zero-dependency stdio MCP (Model Context Protocol) server for DocFence.

Exposes deterministic hidden prompt-injection scanning and sanitization tools
over newline-delimited JSON-RPC 2.0 stdio transport (`docfence mcp`).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from docfence._version import __version__
from docfence.engine import scan_file, scan_text

PROTOCOL_VERSION = "2024-11-05"

TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "docfence_scan_file",
        "description": (
            "Deterministically scan a local document (PDF, HTML, DOCX, XLSX, PPTX, "
            "Markdown, SVG, PNG/JPEG/WebP metadata, EML, or text) for hidden prompt "
            "injections, homoglyphs, and obfuscated directives. Zero LLM calls."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the document file to scan."},
                "include_sanitized_text": {
                    "type": "boolean",
                    "description": "Include sanitized visible text in the JSON response (default: false).",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "docfence_scan_text",
        "description": (
            "Deterministically scan an in-memory HTML, Markdown, or plain-text string "
            "for hidden CSS/DOM/ARIA injections, stealth Unicode, homoglyphs, and "
            "Base64/Hex/URL/ROT13 obfuscated directives."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw text, HTML, or Markdown content."},
                "format_hint": {
                    "type": "string",
                    "enum": ["text", "html", "markdown"],
                    "description": "Parser mode (default: text).",
                },
                "source_name": {"type": "string", "description": "Optional logical source label."},
            },
            "required": ["content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "docfence_sanitize",
        "description": (
            "Return clean, human-visible text stripped of detected hidden prompt-injection "
            "vectors from either a local file (`path`) or an in-memory string (`content`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Optional path to a document file."},
                "content": {"type": "string", "description": "Optional raw string content."},
                "format_hint": {
                    "type": "string",
                    "enum": ["text", "html", "markdown"],
                    "description": "Format hint when using `content` (default: text).",
                },
            },
            "additionalProperties": False,
        },
    },
]


def _resolve_allowed_path(raw_path: str, allow_root: Path | None) -> Path:
    resolved = Path(raw_path).expanduser().resolve()
    if allow_root is not None:
        root_resolved = allow_root.expanduser().resolve()
        if not resolved.is_relative_to(root_resolved):
            raise PermissionError(f"Access denied outside allowed root: {root_resolved}")
    return resolved


def _tool_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        **({"isError": True} if is_error else {}),
    }


def _call_tool(name: str, arguments: dict[str, Any], allow_root: Path | None) -> dict[str, Any]:
    try:
        if name == "docfence_scan_file":
            raw_path = arguments.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                return _tool_result({"error": "'path' must be a non-empty string"}, is_error=True)
            target = _resolve_allowed_path(raw_path, allow_root)
            report = scan_file(target)
            data = report.to_dict()
            if arguments.get("include_sanitized_text"):
                data["sanitized_text"] = report.sanitized_text
            return _tool_result(data)

        if name == "docfence_scan_text":
            content = arguments.get("content")
            if not isinstance(content, str):
                return _tool_result({"error": "'content' must be a string"}, is_error=True)
            fmt = str(arguments.get("format_hint") or "text")
            source_name = str(arguments.get("source_name") or "<mcp-text>")
            report = scan_text(content, format_hint=fmt, source_name=source_name)
            return _tool_result(report.to_dict())

        if name == "docfence_sanitize":
            raw_path = arguments.get("path")
            content = arguments.get("content")
            if isinstance(raw_path, str) and raw_path.strip():
                target = _resolve_allowed_path(raw_path, allow_root)
                report = scan_file(target)
            elif isinstance(content, str):
                fmt = str(arguments.get("format_hint") or "text")
                report = scan_text(content, format_hint=fmt, source_name="<mcp-sanitize>")
            else:
                return _tool_result(
                    {"error": "Provide either non-empty 'path' or string 'content'."},
                    is_error=True,
                )
            return _tool_result(
                {
                    "source_path": report.source_path,
                    "format_name": report.format_name,
                    "max_severity": report.max_severity.value,
                    "finding_count": len(report.findings),
                    "removed_chars": report.removed_chars,
                    "sanitized_text": report.sanitized_text,
                }
            )

        return _tool_result({"error": f"Unknown tool: {name}"}, is_error=True)
    except Exception as exc:
        return _tool_result({"error": str(exc), "error_type": type(exc).__name__}, is_error=True)


def handle_rpc_message(msg: dict[str, Any], allow_root: Path | None = None) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request/notification; return None for notifications."""
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Notifications have no id and expect no response.
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "docfence", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": _call_tool(tool_name, arguments, allow_root=allow_root),
        }

    if req_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    allow_root: Path | None = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 loop over newline-delimited stdio."""
    reader = in_stream if in_stream is not None else sys.stdin
    writer = out_stream if out_stream is not None else sys.stdout

    for line in reader:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
            }
            writer.write(json.dumps(err) + "\n")
            writer.flush()
            continue

        if not isinstance(payload, dict):
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
            writer.write(json.dumps(err) + "\n")
            writer.flush()
            continue

        response = handle_rpc_message(payload, allow_root=allow_root)
        if response is not None:
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()
    return 0

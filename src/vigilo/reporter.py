"""Reporters for formatting finding results into text or JSON output in Vigilo."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from vigilo._version import __version__
from vigilo.models import Finding, ScanError, Severity
from vigilo.redaction import redact_text

# ANSI Color Codes
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
GREEN = "\033[32m"

# Pattern matching ANSI escape sequences and non-printable control characters
_ANSI_OR_CONTROL_RE = re.compile(
    r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)

_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

MAX_SNIPPET_LENGTH = 200


def sanitize_terminal_text(text: str) -> str:
    """Sanitize text to prevent ANSI escape sequence injection and terminal manipulation."""
    text = _OSC_RE.sub("", text)
    text = text.replace("\r", r"\r").replace("\n", r"\n")
    return _ANSI_OR_CONTROL_RE.sub("", text)


def truncate_snippet(text: str, max_length: int = MAX_SNIPPET_LENGTH) -> str:
    """Truncate code snippet to max_length and append truncation indicator if exceeded."""
    stripped = text.strip()
    if len(stripped) > max_length:
        return f"{stripped[:max_length]}... [truncated, {len(stripped)} chars total]"
    return stripped


def _severity_color(sev: Severity, use_color: bool) -> str:
    if not use_color:
        return ""
    if sev == Severity.HIGH:
        return f"{BOLD}{RED}"
    if sev == Severity.MEDIUM:
        return f"{BOLD}{YELLOW}"
    return f"{BOLD}{CYAN}"


def _format_text_errors(errors: Sequence[ScanError], use_color: bool) -> list[str]:
    dim = DIM if use_color else ""
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    err_color = f"{BOLD}{YELLOW}" if use_color else ""

    error_label = "error" if len(errors) == 1 else "errors"
    lines = [f"  {err_color}⚠ Scan incomplete: {len(errors)} {error_label} encountered{reset}"]
    for err in errors:
        det = (
            f" ({sanitize_terminal_text(redact_text(err.detector_id))})" if err.detector_id else ""
        )
        loc = sanitize_terminal_text(redact_text(str(err.file)))
        msg = sanitize_terminal_text(redact_text(err.message))
        stage = sanitize_terminal_text(redact_text(err.stage))
        lines.append(f"  {dim}│{reset} {bold}{loc}{reset} [{stage}]{det}: {msg}")
    lines.append("")
    return lines


def format_text_report(
    findings: Sequence[Finding],
    use_color: bool = True,
    errors: Sequence[ScanError] = (),
) -> str:
    """Format findings as human-readable CLI text output."""
    if not findings and not errors:
        prefix = f"{BOLD}{GREEN}✓{RESET} " if use_color else "✓ "
        return f"\n{prefix}No findings recorded for this scan.\n"

    lines: list[str] = [""]
    counts = {"high": 0, "medium": 0, "low": 0}
    cat_counts = {"security": 0, "correctness": 0}

    dim = DIM if use_color else ""
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""

    for finding in findings:
        sev = finding.severity
        counts[sev.value] += 1
        cat_counts[finding.category] = cat_counts.get(finding.category, 0) + 1

        sev_colored = f"{_severity_color(sev, use_color)}{sev.value.upper()}{reset}"
        loc_str = f"{bold}{sanitize_terminal_text(redact_text(str(finding.location)))}{reset}"
        confidence = sanitize_terminal_text(redact_text(finding.confidence))
        conf_str = f"{dim}[confidence: {confidence}]{reset}"
        meta = finding.detector
        rule_id = sanitize_terminal_text(redact_text(meta.id))
        rule_name = sanitize_terminal_text(redact_text(meta.name))
        category = sanitize_terminal_text(redact_text(meta.category.upper()))

        cwe_tag = f" (CWE-{meta.cwe})" if meta.cwe is not None else ""
        cat_badge = f"{dim}[{category}]{reset} " if meta.category != "security" else ""

        header = (
            f"  {loc_str}  {sev_colored}  "
            f"{cat_badge}{bold}{rule_id} {rule_name}{reset}{cwe_tag} {conf_str}"
        )
        lines.append(header)

        # Message
        sanitized_msg = sanitize_terminal_text(redact_text(finding.message))
        lines.append(f"  {dim}│{reset} {sanitized_msg}")

        # Code snippet if present
        if finding.source_line:
            clean_source = sanitize_terminal_text(
                truncate_snippet(redact_text(finding.source_line))
            )
            lines.append(f"  {dim}│{reset}   {clean_source}")

        # Fix guidance
        sanitized_hint = sanitize_terminal_text(redact_text(finding.fix_hint))
        lines.append(f"  {dim}│{reset} {bold}Fix:{reset} {sanitized_hint}")
        lines.append("")

    if findings:
        total = len(findings)
        sum_color = f"{BOLD}{RED}" if use_color else ""
        sec = cat_counts.get("security", 0)
        corr = cat_counts.get("correctness", 0)

        if corr > 0 and sec > 0:
            counts_str = f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low"
            breakdown = f"({sec} security, {corr} correctness | {counts_str})"
        else:
            breakdown = f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)"

        if corr > 0:
            label = "issue" if total == 1 else "issues"
        else:
            label = "vulnerability" if total == 1 else "vulnerabilities"
        summary = f"  {sum_color}✖ {total} {label} found{reset} {breakdown}\n"
        lines.append(summary)

    if errors:
        lines.extend(_format_text_errors(errors, use_color))

    return "\n".join(lines)


def format_json_report(
    findings: Sequence[Finding],
    errors: Sequence[ScanError] = (),
) -> str:
    """Format findings as structured JSON string."""
    data = {
        "version": __version__,
        "complete": not errors,
        "findings": [
            {
                "id": redact_text(f.detector.id),
                "name": redact_text(f.detector.name),
                "cwe": f.detector.cwe,
                "category": redact_text(f.category),
                "language": redact_text(f.language),
                "severity": f.severity.value,
                "confidence": redact_text(f.confidence),
                "message": redact_text(f.message),
                "fix_hint": redact_text(f.fix_hint),
                "location": {
                    "file": redact_text(str(f.location.file)),
                    "line": f.location.line,
                    "col": f.location.col,
                    "end_line": f.location.end_line,
                    "end_col": f.location.end_col,
                },
                "source_line": truncate_snippet(sanitize_terminal_text(redact_text(f.source_line))),
            }
            for f in findings
        ],
        "errors": [
            {
                "file": redact_text(str(e.file)),
                "stage": redact_text(e.stage),
                "detector_id": redact_text(e.detector_id) if e.detector_id else None,
                "message": sanitize_terminal_text(redact_text(e.message)),
            }
            for e in errors
        ],
        "summary": {
            "total": len(findings),
            "security": sum(1 for f in findings if f.category == "security"),
            "correctness": sum(1 for f in findings if f.category == "correctness"),
            "high": sum(1 for f in findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in findings if f.severity == Severity.LOW),
            "errors": len(errors),
        },
    }
    return json.dumps(data, indent=2)


def format_report(
    findings: Sequence[Finding],
    output_format: str = "text",
    use_color: bool = True,
    errors: Sequence[ScanError] = (),
) -> str:
    """Format findings as text or JSON, rejecting unsupported formats."""
    normalized = output_format.lower()
    if normalized == "json":
        return format_json_report(findings, errors=errors)
    if normalized == "text":
        return format_text_report(findings, use_color=use_color, errors=errors)
    raise ValueError("Unsupported report format; expected text or json.")

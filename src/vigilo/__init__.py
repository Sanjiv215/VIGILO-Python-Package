"""Vigilo — Fast static security scanner for Python, JavaScript, and TypeScript."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from vigilo._version import __version__
from vigilo.detectors import ALL_DETECTORS, CORRECTNESS_DETECTORS, SECURITY_DETECTORS
from vigilo.models import DetectorMeta, Finding, Location, ScanError, ScanResult, Severity
from vigilo.scanner import ScanConfig, Scanner


def scan(
    path: Path | str = ".",
    min_severity: Severity | str = Severity.LOW,
    exclude_patterns: Sequence[str] | None = None,
    include_correctness: bool = True,
    categories: Sequence[str] | None = None,
) -> list[Finding]:
    """Scan a target path for security vulnerabilities (and optionally correctness diagnostics).

    Args:
        path: Directory or file path to scan (defaults to current directory).
        min_severity: Minimum severity threshold ("low", "medium", "high").
        exclude_patterns: Glob patterns to exclude during file discovery.
        include_correctness: Whether to include code correctness diagnostics.
        categories: Specific finding categories to include (e.g., ["security"]).

    Returns:
        List of Finding objects discovered during scan.
    """
    return scan_with_result(
        path,
        min_severity,
        exclude_patterns,
        include_correctness,
        categories,
    ).findings


def scan_with_result(
    path: Path | str = ".",
    min_severity: Severity | str = Severity.LOW,
    exclude_patterns: Sequence[str] | None = None,
    include_correctness: bool = True,
    categories: Sequence[str] | None = None,
) -> ScanResult:
    """Scan a target and return findings with explicit coverage and error status."""
    if not isinstance(min_severity, Severity) and isinstance(min_severity, str):
        min_severity = Severity(min_severity.lower())

    config = ScanConfig(
        paths=[path],
        min_severity=min_severity,
        exclude_patterns=exclude_patterns,
        include_correctness=include_correctness,
        categories=categories,
    )
    scanner = Scanner(config)
    findings = scanner.scan()
    return ScanResult(findings=findings, errors=list(scanner.errors))


__all__ = [
    "ALL_DETECTORS",
    "CORRECTNESS_DETECTORS",
    "SECURITY_DETECTORS",
    "DetectorMeta",
    "Finding",
    "Location",
    "ScanConfig",
    "ScanError",
    "ScanResult",
    "Scanner",
    "Severity",
    "__version__",
    "scan",
    "scan_with_result",
]

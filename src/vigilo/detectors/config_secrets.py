"""Scanner for secrets in configuration and environment files (.env, .json, .yaml, .yml, .toml)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vigilo.detectors.hardcoded_secrets import (
    PLACEHOLDER_REGEX,
    SENSITIVE_VARIABLE_NAMES,
)
from vigilo.models import DetectorMeta, Finding, Location, Severity
from vigilo.redaction import COMMON_SECRET_PATTERNS, redact_value_in_line

CONFIG_META = DetectorMeta(
    id="VIGILO-006",
    name="Hardcoded Secrets & Credentials",
    cwe=798,
    description="Hardcoded API keys, tokens, or credentials in config files.",
    severity=Severity.HIGH,
    category="security",
    language="config",
)

# Regex to match key-value pairs across .env, YAML, TOML, and JSON (multiple pairs per line)
KEY_VALUE_REGEX = re.compile(
    r"""(?:^|[{,\s])["']?(?P<key>[a-zA-Z0-9_\-\.]+)["']?\s*(?::|=)\s*"""
    r"""(?:(?P<q>["'`])(?P<qval>(?:\\.|[^\\])*?)(?P=q)|(?P<uval>[^#\r\n,;}\]\s]*))"""
)

_SAFE_VALUE_PREFIXES = ("http://", "https://", "/", "./", "../", "${", "$", "%")


def _is_sensitive_value(raw_val: str) -> bool:
    return (
        len(raw_val) >= 8
        and not PLACEHOLDER_REGEX.match(raw_val)
        and not raw_val.startswith(_SAFE_VALUE_PREFIXES)
        and not (raw_val.startswith("{{") and raw_val.endswith("}}"))
    )


def _locate_in_content(
    content: str,
    lines: list[str],
    needle: str,
    search_from: int,
) -> tuple[int, int, int, str]:
    idx = content.find(needle, search_from)
    if idx == -1:
        idx = content.find(needle)
    if idx == -1:
        line = lines[0] if lines else ""
        return 1, 1, search_from, line
    line_no = content.count("\n", 0, idx) + 1
    last_nl = content.rfind("\n", 0, idx)
    col = (idx - last_nl) if last_nl != -1 else (idx + 1)
    line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
    return line_no, col, idx + len(needle), line


def _scan_json_content(file_path: Path, content: str) -> list[Finding] | None:
    try:
        parsed = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return None

    lines = content.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[int, int]] = set()
    cursor = 0

    def _emit(
        needle: str,
        secret_val: str,
        message: str,
        fix_hint: str,
    ) -> None:
        nonlocal cursor
        line_no, col, next_cursor, line = _locate_in_content(content, lines, needle, cursor)
        key = (line_no, col)
        if key in seen:
            return
        seen.add(key)
        cursor = next_cursor
        findings.append(
            Finding(
                detector=CONFIG_META,
                location=Location(file=file_path, line=line_no, col=col),
                message=message,
                fix_hint=fix_hint,
                severity=Severity.HIGH,
                confidence="high",
                source_line=redact_value_in_line(line, secret_val),
                category="security",
                language="config",
            )
        )

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_name = str(k)
                if isinstance(v, str):
                    matched_pattern = False
                    for pattern_name, regex in COMMON_SECRET_PATTERNS:
                        for match in regex.finditer(v):
                            matched_pattern = True
                            _emit(
                                match.group(0),
                                match.group(0),
                                f"Hardcoded {pattern_name} detected in configuration file.",
                                "Store secrets in secure vault managers or injection mechanisms.",
                            )
                    if (
                        not matched_pattern
                        and SENSITIVE_VARIABLE_NAMES.match(key_name)
                        and _is_sensitive_value(v.strip())
                    ):
                        _emit(
                            f'"{key_name}"',
                            v.strip(),
                            f"Hardcoded secret assigned to sensitive key '{key_name}'.",
                            (
                                "Load sensitive credentials dynamically from environment "
                                "variables or secret vaults."
                            ),
                        )
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, str):
                    for pattern_name, regex in COMMON_SECRET_PATTERNS:
                        for match in regex.finditer(item):
                            _emit(
                                match.group(0),
                                match.group(0),
                                f"Hardcoded {pattern_name} detected in configuration file.",
                                "Store secrets in secure vault managers or injection mechanisms.",
                            )
                else:
                    _walk(item)

    _walk(parsed)
    return findings


def scan_config_content(file_path: Path, content: str) -> list[Finding]:
    """Scan config or env file text for hardcoded credentials and high-entropy secrets."""
    if file_path.suffix.lower() == ".json":
        json_findings = _scan_json_content(file_path, content)
        if json_findings is not None:
            return json_findings

    findings: list[Finding] = []
    seen_locations: set[tuple[int, int]] = set()
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*")):
            continue

        pattern_spans: list[tuple[int, int]] = []

        # 1. Check all explicit pattern matches across the line (do not stop at first)
        for pattern_name, regex in COMMON_SECRET_PATTERNS:
            for match in regex.finditer(line):
                col = match.start() + 1
                loc_key = (idx, col)
                pattern_spans.append((match.start(), match.end()))
                if loc_key in seen_locations:
                    continue
                seen_locations.add(loc_key)
                findings.append(
                    Finding(
                        detector=CONFIG_META,
                        location=Location(file=file_path, line=idx, col=col),
                        message=f"Hardcoded {pattern_name} detected in configuration file.",
                        fix_hint="Store secrets in secure vault managers or injection mechanisms.",
                        severity=Severity.HIGH,
                        confidence="high",
                        source_line=redact_value_in_line(line, match.group(0)),
                        category="security",
                        language="config",
                    )
                )

        # 2. Key-value parsing: inspect ALL key/value pairs on the line
        for kv_match in KEY_VALUE_REGEX.finditer(line):
            key = kv_match.group("key").strip()
            qval = kv_match.group("qval")
            uval = kv_match.group("uval")
            raw_val = (qval if qval is not None else (uval or "")).strip()

            val_start = kv_match.start("qval") if qval is not None else kv_match.start("uval")
            val_end = kv_match.end("qval") if qval is not None else kv_match.end("uval")
            if any(not (val_end <= ps or val_start >= pe) for ps, pe in pattern_spans):
                continue

            if SENSITIVE_VARIABLE_NAMES.match(key) and _is_sensitive_value(raw_val):
                key_col = kv_match.start("key") + 1
                loc_key = (idx, key_col)
                if loc_key in seen_locations:
                    continue
                seen_locations.add(loc_key)
                findings.append(
                    Finding(
                        detector=CONFIG_META,
                        location=Location(file=file_path, line=idx, col=key_col),
                        message=f"Hardcoded secret assigned to sensitive key '{key}'.",
                        fix_hint=(
                            "Load sensitive credentials dynamically from environment "
                            "variables or secret vaults."
                        ),
                        severity=Severity.HIGH,
                        confidence="high",
                        source_line=redact_value_in_line(line, raw_val),
                        category="security",
                        language="config",
                    )
                )

    return findings


def scan_config_file(file_path: Path) -> list[Finding]:
    """Scan a config or env file for hardcoded credentials and high-entropy secrets."""
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return scan_config_content(file_path, content)

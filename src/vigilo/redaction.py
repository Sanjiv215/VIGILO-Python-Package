"""Secret redaction utilities for Vigilo findings and reports."""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import unquote_plus

from vigilo.models import Finding

REDACTED = "[REDACTED]"

PLACEHOLDER_REGEX = re.compile(
    r"^(?:placeholder|dummy|changeme|change[-_]me|replace[-_]me|example|test|demo|mock|"
    r"fake|sample|none|undefined|null|x{3,}|\*{3,}|\.{3,}|production|development|"
    r"staging|localhost|standard|default|authorized|unauthorized|true|false|Bearer\s?|"
    r"<[a-zA-Z0-9_\-\s]{1,40}>|"
    r"your[-_](?:[a-z]+[-_])*(?:key|token|secret|password|passwd|cred|credential|api[-_]?key|"
    r"value|here)(?:[-_]here)?|"
    r"replace[-_]with[-_][a-z_-]+|"
    r"(?:test|demo|mock|fake|sample|dummy|example)[-_](?:key|token|secret|password|passwd|"
    r"value|placeholder|api[-_]?key)(?:[-_]here)?)$",
    re.IGNORECASE,
)

COMMON_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "GitHub Personal Access Token",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82}"),
    ),
    ("Stripe API Key", re.compile(r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z]{10,48}")),
    (
        "JWT Authentication Token",
        re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
    ),
    (
        "Private Cryptographic Key",
        re.compile(r"-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----"),
    ),
    (
        "Database Connection String with Credentials",
        re.compile(
            r"""(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@<>\'"]+:[^@\s/<>\'"]+@[^/?#\s<>\'"]+"""
        ),
    ),
    ("OpenAI API Key", re.compile(r"sk-[a-zA-Z0-9]{32,}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z-_]{35}")),
    ("SendGrid API Key", re.compile(r"SG\.[a-zA-Z0-9_\-\.]{66}")),
]

_DB_URL_CREDS_RE = re.compile(
    r"""((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://)[^:\s/@<>\'"]+:[^@\s/<>\'"]+(@[^/?#\s<>\'"]+)"""
)
_HTTP_URL_AUTH_RE = re.compile(r"(https?://)[^/@?#\s<>'\"]+@", re.IGNORECASE)
_URL_PARAM_RE = re.compile(r"""([?&#]([A-Za-z0-9_%+.-]+)=)([^&\s'"#]+)""")
_SECRET_PARAM_KEYS = frozenset(
    {
        "token",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "idtoken",
        "apikey",
        "xapikey",
        "accesskey",
        "secretkey",
        "privatekey",
        "clientsecret",
        "password",
        "passwd",
        "pwd",
        "secret",
        "signature",
        "sig",
        "credential",
        "credentials",
        "authorization",
        "proxyauthorization",
        "sessionid",
        "sessiontoken",
        "sessionkey",
        "sid",
        "jwt",
        "cookie",
    }
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----"
    r".*?(?:-----END (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----|$)",
    re.DOTALL,
)
_INLINE_SENSITIVE_ASSIGN_RE = re.compile(
    r"""(?P<prefix>(?:["']?(?:(?:api|secret|auth|jwt|private|client|db|database|admin|service|access|master|encryption|token|session)[-_]?(?:key|secret|token|password|pass|cred|credential)s?|(?:password|passwd|secret|token|api_?key)|[a-zA-Z0-9_]*_(?:key|secret|token|password|credential|apikey))["']?\s*(?::|=)\s*)(?P<quote>["'`]))(?P<val>[^"'`\r\n]{8,})(?P=quote)""",
    re.IGNORECASE,
)


def _redact_db_url(match: re.Match[str]) -> str:
    return f"{match.group(1)}{REDACTED}{match.group(2)}"


def _redact_inline_assignment(match: re.Match[str]) -> str:
    val = match.group("val")
    if val == REDACTED or val.startswith(("http://", "https://", "/", "./", "../", "${", "$")):
        return match.group(0)
    return f"{match.group('prefix')}{REDACTED}{match.group('quote')}"


def redact_text(text: str) -> str:
    """Redact matched credentials and sensitive literals from text."""
    if not text:
        return text

    result = _PRIVATE_KEY_BLOCK_RE.sub(f"-----BEGIN {REDACTED} PRIVATE KEY-----", text)
    result = _DB_URL_CREDS_RE.sub(_redact_db_url, result)
    result = _HTTP_URL_AUTH_RE.sub(lambda m: f"{m.group(1)}{REDACTED}@", result)
    result = _URL_PARAM_RE.sub(
        lambda m: (
            f"{m.group(1)}{REDACTED}"
            if (
                unquote_plus(m.group(2)).lower().replace("_", "").replace("-", "")
                in _SECRET_PARAM_KEYS
            )
            else m.group(0)
        ),
        result,
    )
    for pattern_name, regex in COMMON_SECRET_PATTERNS:
        if pattern_name in (
            "Private Cryptographic Key",
            "Database Connection String with Credentials",
        ):
            continue
        result = regex.sub(REDACTED, result)
    result = _INLINE_SENSITIVE_ASSIGN_RE.sub(_redact_inline_assignment, result)
    return result


def redact_value_in_line(
    line: str,
    value: str,
    span: tuple[int, int] | None = None,
) -> str:
    """Redact a specific secret value or character span in a source line."""
    if not line:
        return line

    if span is not None:
        start, end = span
        if 0 <= start < end <= len(line):
            return redact_text(f"{line[:start]}{REDACTED}{line[end:]}")

    stripped = value.strip()
    if stripped and stripped in line:
        return redact_text(line.replace(stripped, REDACTED))

    return redact_text(line)


def redact_finding(finding: Finding) -> Finding:
    """Return a finding with sensitive evidence redacted from text fields."""
    new_source = redact_text(finding.source_line)
    new_message = redact_text(finding.message)
    new_hint = redact_text(finding.fix_hint)
    if (
        new_source == finding.source_line
        and new_message == finding.message
        and new_hint == finding.fix_hint
    ):
        return finding
    return replace(
        finding,
        source_line=new_source,
        message=new_message,
        fix_hint=new_hint,
    )

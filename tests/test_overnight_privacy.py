"""Synthetic evidence-privacy regressions."""

from vigilo.redaction import redact_text


def test_http_userinfo_redaction_does_not_consume_non_authority_text() -> None:
    for url in (
        "https://fixture.test?contact=fixture@example.test",
        "https://fixture.test#mail=fixture@example.test",
        "https://fixture.test/path/fixture@example.test",
    ):
        assert redact_text(url) == url
    assert redact_text("https://fixture-user:fixture-value@example.test?label=ok") == (
        "https://[REDACTED]@example.test?label=ok"
    )
    assert redact_text("https://fixture-user@example.test#section") == (
        "https://[REDACTED]@example.test#section"
    )

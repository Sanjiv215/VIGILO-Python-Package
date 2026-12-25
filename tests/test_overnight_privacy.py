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


def test_url_credentials_aliases_are_redacted_in_query_and_fragment() -> None:
    raw = (
        "https://fixture.test/?sessionToken=fixture-one&x-api-key=fixture-two&label=demo"
        "#s%69d=fixture-three&proxyAuthorization=fixture-four&sig=fixture-five"
    )
    result = redact_text(raw)
    assert result == (
        "https://fixture.test/?sessionToken=[REDACTED]&x-api-key=[REDACTED]&label=demo"
        "#s%69d=[REDACTED]&proxyAuthorization=[REDACTED]&sig=[REDACTED]"
    )
    assert redact_text(result) == result

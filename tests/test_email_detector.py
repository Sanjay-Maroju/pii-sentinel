"""Unit tests for the email-address PII candidate detector."""

import pytest

from pii_sentinel.detectors.email_detector import detect_email_candidates


class TestEmailDetection:
    """Tests for email-address candidate extraction."""

    @pytest.mark.parametrize(
        ("text", "expected_email"),
        [
            ("Contact alice@example.com for info.", "alice@example.com"),
            ("Subdomain: bob@mail.corp.example.co.uk", "bob@mail.corp.example.co.uk"),
            ("Plus tag: Alice+security@example.org!", "Alice+security@example.org"),
            ("Underscore: first_last@example.net,", "first_last@example.net"),
            ("Hyphen: first-last@my-domain.io;", "first-last@my-domain.io"),
            ("Parentheses: (user.name%1@sub.domain.com).", "user.name%1@sub.domain.com"),
        ],
    )
    def test_valid_email_patterns_and_positions(
        self, text: str, expected_email: str
    ) -> None:
        results = detect_email_candidates(text)
        assert len(results) == 1
        candidate = results[0]
        assert candidate.pii_type == "email"
        assert candidate.raw_value == expected_email
        assert candidate.normalized_value == expected_email
        assert text[candidate.start : candidate.end] == candidate.raw_value

    def test_multiple_emails_in_sentence(self) -> None:
        text = "Send to Alice.One@example.com, bob_2@sub.example.org."
        results = detect_email_candidates(text)
        assert len(results) == 2
        assert [c.raw_value for c in results] == [
            "Alice.One@example.com",
            "bob_2@sub.example.org",
        ]
        for c in results:
            assert text[c.start : c.end] == c.raw_value


class TestEmailRejections:
    """Tests ensuring malformed email patterns are not matched."""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "plain text without emails",
            "missing at example.com",
            "@example.com",
            "user@",
            "user@localhost",
            "user@.example.com",
            "user@example.",
            "user@example.c",
            "user..name@example.com",
        ],
    )
    def test_invalid_email_patterns_rejected(self, text: str) -> None:
        assert detect_email_candidates(text) == []

    def test_non_string_input_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            detect_email_candidates(None)  # type: ignore[arg-type]

"""Tests for sensitive data detection and redaction."""

from agentguard.scanners.sensitive import detect_sensitive, luhn_valid, redact_structure, redact_text


def test_detect_email_and_indian_phone() -> None:
    text = "Contact priya.sharma@example.in or call +91 98765 43210 / 9811122233."
    counts = detect_sensitive(text)
    assert counts["email"] == 1
    assert counts["phone"] == 2
    redacted = redact_text(text)
    assert "priya.sharma@example.in" not in redacted
    assert "98765" not in redacted
    assert "9811122233" not in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert "[REDACTED:PHONE]" in redacted


def test_detect_api_keys_aws_bearer_and_private_key() -> None:
    aws = "AKIAIOSFODNN7EXAMPLE"
    ghp = "ghp_1234567890abcdefghijklmnopqr"
    bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBALe\n-----END RSA PRIVATE KEY-----"
    text = f"aws={aws} token={ghp} auth={bearer}\n{pem}"
    counts = detect_sensitive(text)
    assert counts["aws_key"] == 1
    assert counts["bearer_token"] == 1
    assert counts["private_key"] == 1
    assert counts["api_key"] >= 1
    redacted = redact_text(text)
    assert aws not in redacted
    assert ghp not in redacted
    assert "eyJhbGciOi" not in redacted
    assert "MIIBOgIBAAJBALe" not in redacted


def test_detect_high_entropy_token_without_prefix() -> None:
    secret_tok = "aZ9kLmN2pQ8rStU5vWxY7zB4cD6eF1gH"
    counts = detect_sensitive(f"key is {secret_tok}")
    assert counts.get("api_key") == 1
    assert secret_tok not in redact_text(f"key is {secret_tok}")


def test_luhn_credit_card_aadhaar_and_pan() -> None:
    # Synthetic Luhn-valid test number (not a real card): 4111-1111-1111-1111
    valid_cc = "4111 1111 1111 1111"
    invalid_cc = "4111 1111 1111 1112"
    aadhaar = "2345 6789 0123"
    pan = "ABCDE1234F"

    assert luhn_valid("4111111111111111") is True
    assert luhn_valid("4111111111111112") is False

    counts = detect_sensitive(f"card={valid_cc} bad={invalid_cc} uid={aadhaar} pan={pan}")
    assert counts.get("credit_card") == 1
    assert counts.get("aadhaar") == 1
    assert counts.get("pan") == 1

    redacted = redact_text(f"{valid_cc} {aadhaar} {pan}")
    assert "4111 1111" not in redacted
    assert "2345 6789" not in redacted
    assert pan not in redacted


def test_password_kv_and_nested_structure_redaction() -> None:
    payload = {
        "user": "alice",
        "password": "SuperSecretValue1",
        "notes": "db_uri=postgres://u:pass@h/db passwd=my_db_pass_99",
        "recipients": ["bob@corp.com"],
    }
    counts = detect_sensitive(payload)
    assert counts["password"] == 2
    assert counts["email"] == 1
    # Never returns raw secret strings inside keys/values of detect_sensitive
    assert "SuperSecretValue1" not in str(counts)
    assert "my_db_pass_99" not in str(counts)

    redacted = redact_structure(payload)
    assert redacted["password"] == "[REDACTED:PASSWORD]"
    assert "my_db_pass_99" not in redacted["notes"]
    assert redacted["recipients"] == ["[REDACTED:EMAIL]"]

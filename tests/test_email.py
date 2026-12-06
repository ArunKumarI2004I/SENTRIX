
from analyzer.email_analyzer import analyze_email


def test_reply_to_mismatch():
    findings = analyze_email(
        "security@example.test",
        "support@other.test",
        "Hello",
        "Normal message"
    )

    codes = [finding.code for finding in findings]

    assert "REPLY_TO_MISMATCH" in codes


def test_urgency_language():
    findings = analyze_email(
        "security@example.test",
        "security@example.test",
        "Urgent action required",
        "Please verify immediately"
    )

    codes = [finding.code for finding in findings]

    assert codes.count("URGENCY_LANGUAGE") == 2


def test_clean_email():
    findings = analyze_email(
        "hello@example.test",
        "hello@example.test",
        "Meeting tomorrow",
        "See you at 10 AM."
    )

    assert findings == []

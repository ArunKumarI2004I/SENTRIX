
from email.utils import parseaddr

from analyzer.models import Finding


URGENT_TERMS = [
    "account suspended",
    "verify immediately",
    "urgent action",
    "password expires",
    "unusual activity",
    "account restricted",
]

ACTION_REQUEST_TERMS = [
    "confirm your account",
    "confirm your details",
    "verify your reservation",
    "update payment details",
    "payment details are updated",
    "delivery fee",
    "keep it active",
]


def analyze_email(sender, reply_to, subject, body):
    findings = []

    # 1. Check sender address
    sender_address = parseaddr(sender)[1].lower()

    if not sender_address or "@" not in sender_address:
        findings.append(
            Finding(
                code="INVALID_SENDER",
                category="email_identity",
                severity="high",
                description="Sender address is missing or invalid.",
                evidence=f"Observed sender: {sender or 'Missing'}",
            )
        )

    # 2. Check Reply-To mismatch
    reply_address = parseaddr(reply_to)[1].lower()

    if (
        sender_address
        and reply_address
        and "@" in sender_address
        and "@" in reply_address
    ):
        sender_domain = sender_address.rsplit("@", 1)[1]
        reply_domain = reply_address.rsplit("@", 1)[1]

        if sender_domain != reply_domain:
            findings.append(
                Finding(
                    code="REPLY_TO_MISMATCH",
                    category="email_identity",
                    severity="medium",
                    description="Sender and Reply-To domains differ.",
                    evidence=f"Sender: {sender_domain} | Reply-To: {reply_domain}",
                )
            )

    # 3. Check urgency language
    content = f"{subject} {body}".lower()

    for term in URGENT_TERMS:
        if term in content:
            findings.append(
                Finding(
                    code="URGENCY_LANGUAGE",
                    category="email_content",
                    severity="low",
                    description="Urgency-related language detected.",
                    evidence=f"Phrase detected: {term}",
                )
            )

    # 4. Check sensitive action requests
    if any(term in content for term in ACTION_REQUEST_TERMS):
        findings.append(
            Finding(
                code="SENSITIVE_ACTION_REQUEST",
                category="social_engineering",
                severity="low",
                description="Email requests an account, payment, or reservation-related action.",
                evidence="Sensitive action request detected in email content.",
            )
        )

    return findings


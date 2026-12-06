
import pandas as pd
from email.utils import parseaddr
from urllib.parse import urlparse
import ipaddress


URGENT_TERMS = [
    "account suspended",
    "verify immediately",
    "urgent action",
    "password expires",
    "unusual activity",
    "account restricted",
]


def extract_features(row):
    sender = parseaddr(row["sender"])[1].lower()
    reply_to = parseaddr(row["reply_to"])[1].lower()

    sender_domain = sender.rsplit("@", 1)[-1] if "@" in sender else ""
    reply_domain = reply_to.rsplit("@", 1)[-1] if "@" in reply_to else ""

    content = f'{row["subject"]} {row["body"]}'.lower()

    url = str(row["urls"]).strip() if pd.notna(row["urls"]) else ""
    hostname = urlparse(
        url if "://" in url else f"https://{url}"
    ).hostname if url else None

    ip_based_url = False

    if hostname:
        try:
            ipaddress.ip_address(hostname)
            ip_based_url = True
        except ValueError:
            pass

    return pd.Series({
        "urgency_detected": int(
            any(term in content for term in URGENT_TERMS)
        ),
        "reply_to_mismatch": int(
            bool(sender_domain and reply_domain)
            and sender_domain != reply_domain
        ),
        "ip_based_url": int(ip_based_url),
        "url_present": int(bool(url)),
        "subject_length": len(row["subject"]),
        "body_length": len(row["body"]),
    })

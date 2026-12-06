
import ipaddress
from urllib.parse import urlparse

from analyzer.models import Finding


def analyze_url(url):
    findings = []

    parsed = urlparse(url if "://" in url else f"https://{url}")
    hostname = parsed.hostname

    if not hostname:
        return findings

    # 1. Check for IP-address-based URLs
    try:
        ipaddress.ip_address(hostname)

        findings.append(
            Finding(
                code="IP_BASED_URL",
                category="url_structure",
                severity="medium",
                description="URL uses an IP address instead of a domain name.",
                evidence=f"Observed host: {hostname}",
            )
        )

    except ValueError:
        pass

    # 2. Check for misleading URL structure
    if "@" in parsed.netloc:
        findings.append(
            Finding(
                code="URL_AT_SYMBOL",
                category="url_structure",
                severity="high",
                description="URL contains an @ symbol in its authority section.",
                evidence=f"Observed authority: {parsed.netloc}",
            )
        )

    # 3. Check for unusually long hostnames
    if len(hostname) > 50:
        findings.append(
            Finding(
                code="LONG_HOSTNAME",
                category="url_structure",
                severity="low",
                description="URL hostname is unusually long.",
                evidence=f"Hostname length: {len(hostname)} characters",
            )
        )

    return findings

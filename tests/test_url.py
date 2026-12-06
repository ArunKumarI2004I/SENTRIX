
from analyzer.url_analyzer import analyze_url


def test_ip_based_url():
    findings = analyze_url("http://192.0.2.10/login")

    codes = [finding.code for finding in findings]

    assert "IP_BASED_URL" in codes


def test_normal_domain():
    findings = analyze_url("https://example.test/about")

    assert findings == []


def test_long_hostname():
    hostname = "a" * 51 + ".test"

    findings = analyze_url(f"https://{hostname}")

    codes = [finding.code for finding in findings]

    assert "LONG_HOSTNAME" in codes

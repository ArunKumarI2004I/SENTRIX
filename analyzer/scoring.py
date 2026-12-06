
SEVERITY_WEIGHTS = {
    "low": 10,
    "medium": 20,
    "high": 35,
    "critical": 50,
}


def calculate_risk(findings):
    """Calculate a bounded heuristic risk score, not a probability."""
    total_score = sum(
        SEVERITY_WEIGHTS.get(finding.severity, 0)
        for finding in findings
    )
    return min(total_score, 100)


def calculate_evidence_coverage(findings):
    """Measure the number of distinct finding categories represented."""
    if not findings:
        return 0

    categories = {
        finding.category for finding in findings
    }

    return min(len(categories) * 25, 100)


def classify_risk(risk_score):
    if risk_score >= 75:
        return "high"
    if risk_score >= 40:
        return "moderate"
    if risk_score > 0:
        return "low"
    return "no_indicators"


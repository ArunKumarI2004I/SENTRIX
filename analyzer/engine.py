
from analyzer.email_analyzer import analyze_email
from analyzer.url_analyzer import analyze_url
from analyzer.recommendations import generate_recommendation
from analyzer.scoring import (
    calculate_risk,
    calculate_evidence_coverage,
    classify_risk,
)
from analyzer.models import AnalysisResult


def analyze_message(sender, reply_to, subject, body, urls=None):
    findings = []

    email_findings = analyze_email(
        sender,
        reply_to,
        subject,
        body
    )
    findings.extend(email_findings)

    if urls:
        for url in urls:
            url_findings = analyze_url(url)
            findings.extend(url_findings)

    risk_score = calculate_risk(findings)
    evidence_coverage = calculate_evidence_coverage(findings)
    risk_level = classify_risk(risk_score)
    recommendation = generate_recommendation(risk_level)

    return AnalysisResult(
        findings=findings,
        risk_score=risk_score,
        evidence_coverage=evidence_coverage,
        risk_level=risk_level,
        recommendation=recommendation,
    )

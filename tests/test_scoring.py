
from analyzer.models import Finding
from analyzer.scoring import (
    calculate_risk,
    calculate_evidence_coverage,
    classify_risk,
)


def test_risk_calculation():
    findings = [
        Finding("A", "email", "medium", "Test", "Evidence"),
        Finding("B", "url", "low", "Test", "Evidence"),
    ]

    assert calculate_risk(findings) == 30


def test_confidence_coverage():
    findings = [
        Finding("A", "email_identity", "medium", "Test", "Evidence"),
        Finding("B", "email_content", "low", "Test", "Evidence"),
        Finding("C", "url_structure", "medium", "Test", "Evidence"),
    ]

    assert calculate_evidence_coverage(findings) == 75


def test_empty_findings():
    assert calculate_risk([]) == 0
    assert calculate_evidence_coverage([]) == 0


def test_risk_classification():
    assert classify_risk(20) == "low"
    assert classify_risk(60) == "moderate"
    assert classify_risk(80) == "high"
    assert classify_risk(0) == "no_indicators"


from analyzer.engine import analyze_message
from analyzer.models import AnalysisResult


def test_engine_returns_complete_assessment():
    result = analyze_message(
        sender="security@example.test",
        reply_to="support@other.test",
        subject="Urgent action required",
        body="Please verify immediately.",
        urls=["http://192.0.2.10/login"],
    )

    assert isinstance(result, AnalysisResult)
    assert len(result.findings) > 0
    assert result.risk_score > 0
    assert 0 <= result.evidence_coverage <= 100
    assert result.risk_level == "moderate"

from analyzer.recommendations import generate_recommendation


def test_recommendation_generation():
    assert "No suspicious indicators" in generate_recommendation("no_indicators")
    assert "Review" in generate_recommendation("low")
    assert "caution" in generate_recommendation("moderate")
    assert "High-risk" in generate_recommendation("high")
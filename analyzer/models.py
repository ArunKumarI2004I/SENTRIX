
from dataclasses import dataclass
from typing import Literal

Severity = Literal["low", "medium", "high", "critical"]


@dataclass
class Finding:
    code: str
    category: str
    severity: Severity
    description: str
    evidence: str


@dataclass
class AnalysisResult:
    findings: list[Finding]
    risk_score: int
    evidence_coverage: int
    risk_level: str
    recommendation: str

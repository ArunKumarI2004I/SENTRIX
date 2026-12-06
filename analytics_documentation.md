# SENTRIX — Analytics & Evaluation Documentation

**Project:** SENTRIX  
**Module:** Email Security Analytics  
**Status:** Prototype — Analytics Phase  
**Evaluation dataset:** 40 synthetic emails

---

## 1. Project Overview

SENTRIX is an explainable, rules-based email security analysis prototype designed to assist Security Operations Center (SOC) analysts.

The system examines email characteristics, identifies suspicious indicators, assigns severity levels, calculates risk scores, and generates recommendations.

SENTRIX is designed as an analyst-assistance tool. It does not automatically block emails or independently determine whether an email is malicious.

## 2. Analytics Pipeline

The analytics workflow consists of the following stages:

1. **Dataset preparation:** Creation of a synthetic email dataset containing phishing and legitimate examples.
2. **Data inspection:** Examination of dataset dimensions, missing values, duplicates, and label distribution.
3. **Data cleaning:** Handling missing values, normalizing text fields, and validating records.
4. **Feature engineering:** Extraction of email characteristics for analytical inspection.
5. **Email analysis:** Detection of suspicious email content and sender characteristics.
6. **URL analysis:** Examination of URL characteristics for potentially suspicious patterns.
7. **Risk scoring:** Calculation of a heuristic risk score based on detected findings.
8. **Evaluation:** Comparison of system predictions against the dataset's existing labels.

## 3. Dataset Description

The evaluation dataset contains 40 synthetic email records.

| Attribute | Value |
|---|---:|
| Total emails | 40 |
| Phishing emails | 20 |
| Legitimate emails | 20 |
| Dataset balance | 50:50 |

The dataset includes examples involving urgency language, account-related requests, payment-related messages, sender mismatches, and suspicious URL characteristics.

The dataset is intended for controlled prototype evaluation, not real-world threat intelligence.

## 4. Detection Features

The current analysis engine includes the following detection capabilities:

### Email analysis
- Invalid sender address detection.
- Sender and Reply-To domain mismatch detection.
- Urgency-related language detection.
- Account, payment, and reservation-related action request detection.

### URL analysis
- IP-based URL detection.
- URLs containing an `@` symbol in the authority component.
- Unusually long hostnames.

These rules identify indicators rather than proving malicious intent.

## 5. Risk Scoring

SENTRIX uses a heuristic severity-weighting system.

| Severity | Weight |
|---|---:|
| Low | 10 |
| Medium | 20 |
| High | 35 |
| Critical | 50 |

The total score is capped at 100.

### Risk classification

| Risk score | Classification |
|---|---|
| 0 | No indicators |
| 1–39 | Low |
| 40–74 | Moderate |
| 75–100 | High |

The scoring model is provisional and has not been calibrated against a large real-world dataset.

Evidence coverage is calculated separately using the number of distinct finding categories. It should not be interpreted as statistical confidence or probability of phishing.

## 6. Evaluation Results

The corrected evaluation produced the following results:

| Metric | Result |
|---|---:|
| Accuracy | 70% |
| Phishing precision | 100% |
| Phishing recall | 40% |
| Phishing F1-score | 0.57 |

### Confusion matrix

| Actual / Predicted | Legitimate | Phishing |
|---|---:|---:|
| Legitimate | 20 | 0 |
| Phishing | 12 | 8 |

### Evaluation interpretation

- **True Positives:** 8 phishing emails correctly identified.
- **False Positives:** 0 legitimate emails incorrectly classified as phishing.
- **True Negatives:** 20 legitimate emails correctly classified.
- **False Negatives:** 12 phishing emails classified as legitimate.

The system achieved perfect phishing precision on this dataset, but its 40% recall indicates that many phishing examples were not classified as phishing.

This demonstrates that the current detection and scoring rules require further validation and improvement.

## 7. False-Negative Investigation

An initial investigation examined seven phishing examples:

- S004 — Password expiry
- S006 — Account restriction
- S011 — Mailbox storage warning
- S012 — Refund confirmation
- S015 — Confidential payment request
- S016 — Shared document access
- S020 — Storage account suspension

The investigation revealed that the engine detected different indicators across these examples, including urgency language, IP-based URLs, and Reply-To mismatches.

However, the findings did not always produce sufficient risk scores to reach the phishing classification threshold.

A subsequent code correction addressed duplicated action-request findings caused by an indentation error. The corrected evaluation produced a different baseline, with 12 false negatives.

The initial seven-email investigation should therefore be understood as an examination of specific examples, not the complete final false-negative set.

## 8. Technical Validation

The project uses pytest for automated testing.

The latest recorded test execution:

- Total tests: 12
- Passed: 12
- Failed: 0

The tests cover email analysis, URL analysis, risk calculations, evidence coverage, risk classification, engine output, and recommendation generation.

## 9. Limitations

The current prototype has several limitations:

1. The evaluation dataset contains only 40 synthetic emails.
2. Detection is based on predefined rules rather than contextual machine learning.
3. Suspicious language can also occur in legitimate communications.
4. URL characteristics alone cannot establish whether a destination is malicious.
5. Risk weights and classification thresholds are provisional.
6. Evaluation results do not establish real-world detection performance.
7. The system does not currently replace human investigation or incident-response procedures.

## 10. Intended Operational Workflow

SENTRIX follows a human-in-the-loop security monitoring approach.

1. Email data enters the analysis pipeline.
2. SENTRIX examines the email and generates findings.
3. Risk scores and analytical results are presented through a SOC dashboard.
4. SOC analysts review the available evidence.
5. Analysts determine whether further investigation, escalation, or clearance is appropriate.

The system provides visibility and analytical assistance while leaving security decisions to human analysts.

## 11. Conclusion

The analytics phase establishes a working foundation for SENTRIX.

The prototype currently supports synthetic dataset preparation, feature engineering, explainable rule-based detection, URL inspection, heuristic risk scoring, and performance evaluation.

The evaluation also identifies important limitations in detection coverage, particularly phishing emails that generate insufficient risk scores.

The next development phase will focus on integrating the analysis pipeline into a SOC-oriented dashboard, presenting findings and analytical metrics in a clear and actionable format.

**SENTRIX's guiding principle: Identify suspicious indicators, explain the evidence, and empower SOC analysts to make informed decisions.**
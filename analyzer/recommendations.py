
def generate_recommendation(risk_level):
    recommendations = {
        "no_indicators": (
            "No suspicious indicators detected. "
            "Continue exercising normal caution."
        ),
        "low": (
            "Review the highlighted indicators. "
            "Verify unexpected requests before responding."
        ),
        "moderate": (
            "Exercise caution. Independently verify "
            "the sender before clicking links or sharing information."
        ),
        "high": (
            "High-risk indicators detected. Avoid interacting "
            "with the message until it has been independently verified."
        ),
    }

    return recommendations.get(
        risk_level,
        "Risk level unknown. Manual review is recommended."
    )

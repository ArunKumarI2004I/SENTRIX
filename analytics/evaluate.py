
import pandas as pd
from analyzer.engine import analyze_message

DATASET_PATH = "datasets/cleaned_emails.csv"

def evaluate():
    df = pd.read_csv(DATASET_PATH).fillna("")

    results = []
    risk_scores = []
    risk_levels = []

    for _, row in df.iterrows():
        urls = [row["urls"]] if row["urls"].strip() else []

        assessment = analyze_message(
            sender=row["sender"],
            reply_to=row["reply_to"],
            subject=row["subject"],
            body=row["body"],
            urls=urls
        )

        if row["email_id"] in ["S004", "S006", "S011", "S012", "S015", "S016", "S020"]:
            print(f"\n{row['email_id']} - {row['subject']}")
            for finding in assessment.findings:
             print(f"  {finding.code} | {finding.severity} | {finding.description}")

        risk_scores.append(assessment.risk_score)
        risk_levels.append(assessment.risk_level)

        predicted_label = (
    "phishing"
    if assessment.risk_level in ("moderate", "high")
    else "legitimate"
)
        results.append(predicted_label)

    df["predicted_label"] = results
    df["risk_score"] = risk_scores
    df["risk_level"] = risk_levels

    print("\nRisk Level Distribution:")
    print(pd.crosstab(df["label"], df["risk_level"]))

    print("\nAverage Risk Score:")
    print(df.groupby("label")["risk_score"].mean())

    print("\n========== SENTRIX EVALUATION ==========")
    print("\nConfusion Matrix:")
    print(pd.crosstab(
        df["label"],
        df["predicted_label"],
        rownames=["Actual"],
        colnames=["Predicted"],
        dropna=False
    ))

    print("\nClassification Report:")
    from sklearn.metrics import classification_report
    print(classification_report(
        df["label"],
        df["predicted_label"],
        zero_division=0
    ))

    df.to_csv("datasets/evaluation_results.csv", index=False)
    print("\nResults saved to datasets/evaluation_results.csv")


if __name__ == "__main__":
    evaluate()

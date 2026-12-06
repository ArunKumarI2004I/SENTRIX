
import pandas as pd

DATASET_PATH = "datasets/emails.csv"
OUTPUT_PATH = "datasets/cleaned_emails.csv"


def clean_dataset():
    df = pd.read_csv(DATASET_PATH)

    # Preserve emails without URLs
    df["urls"] = df["urls"].fillna("")

    # Remove accidental whitespace
    for column in df.select_dtypes(include="str").columns:
        df[column] = df[column].str.strip()

    # Validate records
    assert df["email_id"].is_unique
    assert set(df["label"].unique()) == {
        "phishing", "legitimate"
    }

    df.to_csv(OUTPUT_PATH, index=False)

    print("========== SENTRIX DATA CLEANING ==========")
    print(f"Records retained: {len(df)}")
    print(f"Missing values:\n{df.isnull().sum()}")
    print(f"Cleaned dataset saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    clean_dataset()

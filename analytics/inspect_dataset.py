
import pandas as pd

DATASET_PATH = "datasets/emails.csv"


def inspect_dataset():
    df = pd.read_csv(DATASET_PATH)

    print("\n========== SENTRIX DATASET INSPECTION ==========")

    print("\n1. Dataset dimensions")
    print(f"Rows: {df.shape[0]}")
    print(f"Columns: {df.shape[1]}")

    print("\n2. Column information")
    print(df.info())

    print("\n3. Missing values")
    print(df.isnull().sum())

    print("\n4. Label distribution")
    print(df["label"].value_counts())

    print("\n5. Duplicate records")
    print(df.duplicated().sum())

    print("\n6. Dataset preview")
    print(df.head())


if __name__ == "__main__":
    inspect_dataset()

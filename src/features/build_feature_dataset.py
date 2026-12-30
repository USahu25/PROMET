import os
import pandas as pd

from security_features import extract_all_features

TRAIN_PATH = "data/processed/final/train.parquet"
TEST_PATH = "data/processed/final/test.parquet"

TRAIN_OUTPUT = "data/processed/final/train_features.parquet"
TEST_OUTPUT = "data/processed/final/test_features.parquet"


def build_features(input_path: str, output_path: str):
    print(f"\nReading: {input_path}")

    df = pd.read_parquet(input_path)

    print(f"Records: {len(df):,}")

    prompts = df["prompt"].fillna("").astype(str)

    print("Extracting features...")

    feature_rows = [
        extract_all_features(prompt)
        for prompt in prompts
    ]

    feature_df = pd.DataFrame(feature_rows)

    # Preserve only the information needed for model training
    result = pd.DataFrame({
        "id": df["id"].values,
        "prompt": df["prompt"].values,
        "security_label": df["security_label"].values
    })

    result = pd.concat(
        [result, feature_df],
        axis=1
    )

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    result.to_parquet(
        output_path,
        index=False
    )

    print(f"Saved: {output_path}")
    print(f"Output shape: {result.shape}")
    print(f"Feature count: {len(feature_df.columns)}")


def main():

    print("=" * 60)
    print("PROMET FEATURE DATASET BUILDER")
    print("=" * 60)

    build_features(
        TRAIN_PATH,
        TRAIN_OUTPUT
    )

    build_features(
        TEST_PATH,
        TEST_OUTPUT
    )

    print("\nFeature extraction completed.")


if __name__ == "__main__":
    main()
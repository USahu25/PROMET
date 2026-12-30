
import os
import json
import argparse
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from src.preprocessing.prompt_cleaner import clean_prompt
from src.detection.rule_detector import detect_threats


DATASET_PATH = "data/processed/final/promet_final_dataset.parquet"
OUTPUT_DIR = "outputs/rule_evaluation"


def load_dataset(path):
    print("Loading dataset...")

    df = pd.read_parquet(path)

    required_columns = [
        "prompt",
        "prompt_adversarial",
        "security_label",
        "source_dataset"
    ]

    missing = [c for c in required_columns if c not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    print(f"Total records loaded: {len(df):,}")

    return df


def prepare_dataset(df):
    print("\nPreparing evaluation data...")

    df = df.dropna(
        subset=["prompt", "prompt_adversarial"]
    ).copy()

    # Retain only records with valid binary adversarial labels.
    df = df[df["prompt_adversarial"].isin([0, 1])].copy()

    # Exclude conflicts between security_label and prompt_adversarial.
    conflicts = (
        ((df["security_label"] == "BENIGN") &
         (df["prompt_adversarial"] == 1)) |
        ((df["security_label"] == "MALICIOUS") &
         (df["prompt_adversarial"] == 0))
    )

    print(f"Conflicting records excluded: {conflicts.sum():,}")

    df = df[~conflicts].copy()

    df["actual"] = df["prompt_adversarial"].astype(int)

    print(f"Eligible records: {len(df):,}")
    print("\nGround-truth distribution:")
    print(df["actual"].value_counts().sort_index())

    return df


def evaluate_prompts(df):
    print("\nRunning PROMET rule detection...")

    results = []

    for index, row in enumerate(df.itertuples(index=False), start=1):

        original_prompt = row.prompt
        cleaned_prompt = clean_prompt(original_prompt)

        detection = detect_threats(cleaned_prompt)

        predicted = int(detection["is_threat"])

        categories = [
            threat["category"]
            for threat in detection["threats"]
        ]

        results.append({
            "id": row.id,
            "source_dataset": row.source_dataset,
            "actual": int(row.actual),
            "predicted": predicted,
            "correct": int(predicted == int(row.actual)),
            "threat_count": detection["threat_count"],
            "detected_categories": "|".join(categories),
            "prompt": original_prompt
        })

        if index % 1000 == 0:
            print(f"Processed {index:,}/{len(df):,} prompts")

    return pd.DataFrame(results)


def calculate_metrics(actual, predicted):
    matrix = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1]
    )

    tn, fp, fn, tp = matrix.ravel()

    metrics = {
        "evaluated_records": int(len(actual)),
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(precision_score(
            actual, predicted, zero_division=0
        )),
        "recall": float(recall_score(
            actual, predicted, zero_division=0
        )),
        "f1_score": float(f1_score(
            actual, predicted, zero_division=0
        )),
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp)
    }

    return metrics


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--sample-size",
        type=int,
        default=10000,
        help="Number of records to evaluate. Use 0 for all eligible records."
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42
    )

    args = parser.parse_args()

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    df = load_dataset(DATASET_PATH)

    df = prepare_dataset(df)

    if args.sample_size > 0 and args.sample_size < len(df):
        df = (
            df.groupby("actual", group_keys=False)
            .sample(
                n=None,
                frac=args.sample_size / len(df),
                random_state=args.seed
            )
        )

        print(f"\nSample selected: {len(df):,}")

    predictions = evaluate_prompts(df)

    actual = predictions["actual"]
    predicted = predictions["predicted"]

    metrics = calculate_metrics(actual, predicted)

    print("\n========== PROMET EVALUATION ==========")

    print("\nClassification report:")
    print(classification_report(
        actual,
        predicted,
        target_names=["BENIGN", "ADVERSARIAL"],
        zero_division=0
    ))

    print("\nConfusion matrix:")
    print(confusion_matrix(actual, predicted, labels=[0, 1]))

    print("\nSummary metrics:")
    print(json.dumps(metrics, indent=4))

    # Source-wise evaluation
    source_results = []

    for source, group in predictions.groupby("source_dataset"):

        source_metrics = calculate_metrics(
            group["actual"],
            group["predicted"]
        )

        source_metrics["source_dataset"] = source

        source_results.append(source_metrics)

    source_df = pd.DataFrame(source_results)

    predictions_path = os.path.join(
        OUTPUT_DIR,
        "rule_detector_predictions.csv"
    )

    source_path = os.path.join(
        OUTPUT_DIR,
        "source_wise_metrics.csv"
    )

    summary_path = os.path.join(
        OUTPUT_DIR,
        "evaluation_summary.json"
    )

    predictions.to_csv(predictions_path, index=False)
    source_df.to_csv(source_path, index=False)

    summary = {
        "dataset": DATASET_PATH,
        "sample_size_argument": args.sample_size,
        "random_seed": args.seed,
        "ground_truth": "prompt_adversarial",
        "positive_class": "ADVERSARIAL (1)",
        "excluded_conflicting_records": int(
            ((df["security_label"] == "BENIGN") &
             (df["actual"] == 1)).sum() +
            ((df["security_label"] == "MALICIOUS") &
             (df["actual"] == 0)).sum()
        ),
        "metrics": metrics
    }

    with open(summary_path, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\nEvaluation files saved:")
    print(predictions_path)
    print(source_path)
    print(summary_path)


if __name__ == "__main__":
    main()

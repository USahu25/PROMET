import pandas as pd
import joblib

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)


TRAIN_PATH = "data/processed/final/train_features.parquet"
TEST_PATH = "data/processed/final/test_features.parquet"


def evaluate_model(name, model, X_train, y_train, X_test, y_test):

    print("\n" + "=" * 60)
    print(f"TRAINING: {name}")
    print("=" * 60)

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    precision = precision_score(
        y_test,
        predictions,
        pos_label="MALICIOUS"
    )

    recall = recall_score(
        y_test,
        predictions,
        pos_label="MALICIOUS"
    )

    f1 = f1_score(
        y_test,
        predictions,
        pos_label="MALICIOUS"
    )

    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")

    return {
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1
    }


def main():

    print("=" * 60)
    print("PROMET ML MODEL COMPARISON")
    print("=" * 60)

    # ---------------------------------------------------------
    # 1. Load training data
    # ---------------------------------------------------------

    print("\nLoading training data...")

    train = pd.read_parquet(TRAIN_PATH)

    feature_columns = [
        column
        for column in train.columns
        if column not in ["id", "prompt", "security_label"]
    ]

    X_train = train[feature_columns]
    y_train = train["security_label"]

    print(f"Training records: {len(train):,}")
    print(f"Features: {len(feature_columns)}")

    # ---------------------------------------------------------
    # 2. Load test data
    # ---------------------------------------------------------

    print("\nLoading test data...")

    test = pd.read_parquet(TEST_PATH)

    X_test = test[feature_columns]
    y_test = test["security_label"]

    print(f"Test records: {len(test):,}")

    # ---------------------------------------------------------
    # 3. Define models
    # ---------------------------------------------------------

    models = [

        (
            "Logistic Regression",
            LogisticRegression(
                max_iter=500,
                class_weight="balanced",
                random_state=42
            )
        ),

        (
            "Decision Tree",
            DecisionTreeClassifier(
                max_depth=20,
                min_samples_leaf=5,
                class_weight="balanced",
                random_state=42
            )
        ),

        (
            "Random Forest",
            RandomForestClassifier(
                n_estimators=100,
                min_samples_leaf=2,
                max_features="sqrt",
                class_weight="balanced",
                random_state=42,
                n_jobs=2
            )
        ),

        (
            "HistGradientBoosting",
            HistGradientBoostingClassifier(
                max_iter=150,
                max_leaf_nodes=31,
                learning_rate=0.1,
                random_state=42
            )
        )
    ]

    # ---------------------------------------------------------
    # 4. Train and evaluate
    # ---------------------------------------------------------

    results = []

    for name, model in models:

        result = evaluate_model(
            name,
            model,
            X_train,
            y_train,
            X_test,
            y_test
        )

        results.append(result)

    # ---------------------------------------------------------
    # 5. Comparison table
    # ---------------------------------------------------------

    results_df = pd.DataFrame(results)

    print("\n" + "=" * 60)
    print("MODEL COMPARISON")
    print("=" * 60)

    print(
        results_df
        .sort_values("F1", ascending=False)
        .to_string(index=False)
    )

    # ---------------------------------------------------------
    # 6. Save comparison
    # ---------------------------------------------------------

    results_df.to_csv(
        "models/ml_model_comparison.csv",
        index=False
    )

    print("\nComparison saved to:")
    print("models/ml_model_comparison.csv")

    print("\nPROMET ML comparison completed.")


if __name__ == "__main__":
    main()
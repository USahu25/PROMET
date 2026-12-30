import os
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)


TRAIN_PATH = "data/processed/final/train_features.parquet"
TEST_PATH = "data/processed/final/test_features.parquet"

MODEL_DIR = "models"
MODEL_PATH = os.path.join(
    MODEL_DIR,
    "random_forest_security.pkl"
)


def main():

    print("=" * 60)
    print("PROMET ML BASELINE")
    print("=" * 60)

    # ---------------------------------------------------------
    # 1. Load TRAINING data only
    # ---------------------------------------------------------

    print("\nLoading training data...")

    train = pd.read_parquet(TRAIN_PATH)

    print(f"Training records: {len(train):,}")

    # ---------------------------------------------------------
    # 2. Select ONLY the 34 engineered features
    # ---------------------------------------------------------

    feature_columns = [
        column
        for column in train.columns
        if column not in ["id", "prompt", "security_label"]
    ]

    print(f"Feature count: {len(feature_columns)}")

    X_train = train[feature_columns]
    y_train = train["security_label"]

    print(f"Training feature matrix: {X_train.shape}")

    # ---------------------------------------------------------
    # 3. Train memory-safe Random Forest
    # ---------------------------------------------------------

    print("\nTraining Random Forest...")
    print("Trees: 100")
    print("CPU workers: 2")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=None,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=2
    )

    model.fit(X_train, y_train)

    print("Training completed.")

    # ---------------------------------------------------------
    # 4. Free training dataframe before loading test data
    # ---------------------------------------------------------

    del X_train
    del y_train
    del train

    # ---------------------------------------------------------
    # 5. Load TEST data
    # ---------------------------------------------------------

    print("\nLoading test data...")

    test = pd.read_parquet(TEST_PATH)

    print(f"Test records: {len(test):,}")

    X_test = test[feature_columns]
    y_test = test["security_label"]

    print(f"Test feature matrix: {X_test.shape}")

    # ---------------------------------------------------------
    # 6. Generate predictions
    # ---------------------------------------------------------

    print("\nGenerating predictions...")

    predictions = model.predict(X_test)

    # ---------------------------------------------------------
    # 7. Calculate metrics
    # ---------------------------------------------------------

    accuracy = accuracy_score(
        y_test,
        predictions
    )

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

    # ---------------------------------------------------------
    # 8. Display performance
    # ---------------------------------------------------------

    print("\n" + "=" * 60)
    print("MODEL PERFORMANCE")
    print("=" * 60)

    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            digits=4
        )
    )

    print("Confusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )

    # ---------------------------------------------------------
    # 9. Feature importance
    # ---------------------------------------------------------

    importance = pd.DataFrame({
        "feature": feature_columns,
        "importance": model.feature_importances_
    })

    importance = importance.sort_values(
        "importance",
        ascending=False
    )

    print("\nTop 15 Features:")

    print(
        importance
        .head(15)
        .to_string(index=False)
    )

    # ---------------------------------------------------------
    # 10. Save model
    # ---------------------------------------------------------

    os.makedirs(
        MODEL_DIR,
        exist_ok=True
    )

    joblib.dump(
        model,
        MODEL_PATH
    )

    print(f"\nModel saved to: {MODEL_PATH}")

    print("\nPROMET ML baseline completed.")


if __name__ == "__main__":
    main()
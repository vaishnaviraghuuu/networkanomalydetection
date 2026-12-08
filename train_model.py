
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

TRAINING_FILE = DATA_DIR / "training_features.csv"
MODEL_FILE = DATA_DIR / "anomaly_model.pkl"


def main():
    if not TRAINING_FILE.exists():
        raise FileNotFoundError(
            f"{TRAINING_FILE} was not found.\n"
            "Run 'python sensor.py --learn' first."
        )

    features = pd.read_csv(TRAINING_FILE)

    if features.empty or len(features) < 100:
        raise ValueError(
            "Not enough training packets. "
            "Capture a longer baseline and try again."
        )

    features = features.replace(
        [float("inf"), float("-inf")], float("nan")
    ).fillna(0)

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("isolation_forest", IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )),
    ])

    model.fit(features)

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_FILE)

    print(f"Training packets: {len(features)}")
    print(f"Model saved to: {MODEL_FILE}")
    print("Training complete.")


if __name__ == "__main__":
    main()

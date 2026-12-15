"""Run with scikit-learn in SageMaker Processing. No customer data."""
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import train_test_split

FEATURES = ["mfa_percent", "unencrypted_percent", "key_age_days"]
LIMITS = [100, 100, 365]


def train():
    # Synthetic next-review findings. Additional unobserved variation represents
    # differences between teams. The label is sampled, never a fixed threshold.
    rng = np.random.default_rng(2041)
    raw = rng.integers(0, np.array(LIMITS) + 1, size=(5000, 3))
    x = raw / LIMITS
    mfa, unencrypted, age = x.T
    log_odds = -4 + 3.6 * (1 - mfa) + 3 * unencrypted + 1.7 * age + rng.normal(0, .55, len(x))
    y = rng.binomial(1, 1 / (1 + np.exp(-log_odds)))
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=.2, random_state=42, stratify=y
    )
    model = LogisticRegression().fit(x_train, y_train)
    prob = model.predict_proba(x_test)[:, 1]
    metrics = {
        "train": len(y_train), "test": len(y_test),
        "accuracy": round(accuracy_score(y_test, prob >= .5), 4),
        "majority_accuracy": round(max(y_test.mean(), 1 - y_test.mean()), 4),
        "roc_auc": round(roc_auc_score(y_test, prob), 4),
        "brier": round(brier_score_loss(y_test, prob), 4),
    }
    if metrics["roc_auc"] < .7 or metrics["accuracy"] <= metrics["majority_accuracy"]:
        raise ValueError("Failed holdout evaluation")
    print(json.dumps(metrics))
    return dict(features=FEATURES, limits=LIMITS, intercept=float(model.intercept_[0]),
                weights=model.coef_[0].tolist(), metrics=metrics, synthetic=True,
                sample=dict(inputs=(x_test[0] * LIMITS).round().astype(int).tolist(),
                            probability=float(prob[0])))


if __name__ == "__main__":
    output = Path("/opt/ml/processing/output")
    output.mkdir(exist_ok=True, parents=True)
    (output / "review_model.json").write_text(json.dumps(train(), indent=2))

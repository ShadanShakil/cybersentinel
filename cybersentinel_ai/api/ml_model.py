"""
CyberSentinel AI — Explainable Machine Learning Risk Classifier
===============================================================
Trains a scikit-learn DecisionTreeClassifier on a clean, reproducible synthetic
cybersecurity dataset to predict:
  1. Risk Tier:             "Low", "Medium", or "High"
  2. Security Health Score: 0 - 100
  3. Model Confidence:      Probability of the predicted class
  4. Feature Importances:   Global importance of each security signal
  5. Decision Path Trace:   Exact tree rules fired for this specific audit
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

FEATURE_COLUMNS: List[str] = [
    "missing_headers",
    "is_https",
    "secrets_found",
    "pii_found",
    "owasp_issues_count",
]

FEATURE_LABELS: Dict[str, str] = {
    "missing_headers": "Missing Headers",
    "is_https": "HTTPS Enabled",
    "secrets_found": "Exposed Secrets",
    "pii_found": "Exposed PII",
    "owasp_issues_count": "OWASP Findings",
}


@dataclass
class RiskPrediction:
    """Structured output returned by the ML Risk Classifier."""

    risk_tier: str
    health_score: int
    confidence: float
    class_probabilities: Dict[str, float]
    feature_vector: Dict[str, int]
    feature_importances: List[Dict[str, Any]]
    decision_rules: List[str]
    model_accuracy: float
    dataset_size: int


def generate_synthetic_security_dataset(
    n_samples: int = 750, random_state: int = 42
) -> pd.DataFrame:
    """Generate a balanced synthetic cybersecurity audit dataset."""
    rng = np.random.default_rng(random_state)
    rows: List[Dict[str, Any]] = []
    per_class = n_samples // 3

    # Class 0: Low Risk
    for _ in range(per_class):
        if rng.random() < 0.35:
            missing_headers = 0
            is_https = 1
            secrets_found = 0
            pii_found = int(rng.choice([0, 0, 0, 1]))
            owasp_issues_count = pii_found
        else:
            missing_headers = int(rng.choice([0, 0, 1, 2], p=[0.4, 0.25, 0.25, 0.1]))
            is_https = 1
            secrets_found = 0
            pii_found = 0
            owasp_issues_count = int(missing_headers + rng.choice([0, 0, 1]))
        rows.append(
            {
                "missing_headers": missing_headers,
                "is_https": is_https,
                "secrets_found": secrets_found,
                "pii_found": pii_found,
                "owasp_issues_count": owasp_issues_count,
                "risk_tier": "Low",
            }
        )

    # Class 1: Medium Risk
    for _ in range(per_class):
        archetype = rng.choice(["web_misconfig", "pii_leak", "mixed_moderate"])
        if archetype == "web_misconfig":
            missing_headers = int(rng.integers(2, 6))
            is_https = 1
            secrets_found = 0
            pii_found = 0
            owasp_issues_count = int(missing_headers + rng.integers(1, 3))
        elif archetype == "pii_leak":
            missing_headers = 0
            is_https = 1
            secrets_found = 0
            pii_found = int(rng.integers(1, 4))
            owasp_issues_count = int(pii_found + rng.integers(0, 2))
        else:
            missing_headers = int(rng.integers(2, 5))
            is_https = 1
            secrets_found = 0
            pii_found = int(rng.integers(0, 3))
            owasp_issues_count = int(max(3, missing_headers + pii_found))
        rows.append(
            {
                "missing_headers": missing_headers,
                "is_https": is_https,
                "secrets_found": secrets_found,
                "pii_found": pii_found,
                "owasp_issues_count": owasp_issues_count,
                "risk_tier": "Medium",
            }
        )

    # Class 2: High Risk
    for _ in range(n_samples - 2 * per_class):
        archetype = rng.choice(
            ["leaked_secrets", "no_https_web", "severe_pii_log", "critical_web"]
        )
        if archetype == "leaked_secrets":
            missing_headers = int(rng.choice([0, 0, 1, 2]))
            is_https = 1
            secrets_found = int(rng.integers(1, 9))
            pii_found = int(rng.integers(0, 4))
            owasp_issues_count = int(secrets_found + pii_found + rng.integers(0, 3))
        elif archetype == "no_https_web":
            missing_headers = int(rng.integers(3, 7))
            is_https = 0
            secrets_found = 0
            pii_found = 0
            owasp_issues_count = int(missing_headers + rng.integers(2, 6))
        elif archetype == "severe_pii_log":
            missing_headers = 0
            is_https = 1
            secrets_found = int(rng.integers(0, 3))
            pii_found = int(rng.integers(4, 12))
            owasp_issues_count = int(secrets_found + pii_found + rng.integers(0, 2))
        else:
            missing_headers = int(rng.integers(5, 8))
            is_https = int(rng.choice([0, 1], p=[0.6, 0.4]))
            secrets_found = int(rng.choice([0, 1, 2], p=[0.5, 0.3, 0.2]))
            pii_found = int(rng.integers(0, 3))
            owasp_issues_count = int(
                missing_headers + secrets_found + pii_found + rng.integers(2, 5)
            )
        rows.append(
            {
                "missing_headers": missing_headers,
                "is_https": is_https,
                "secrets_found": secrets_found,
                "pii_found": pii_found,
                "owasp_issues_count": owasp_issues_count,
                "risk_tier": "High",
            }
        )

    df = pd.DataFrame(rows)
    return df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)


class SecurityRiskModel:
    """Trained scikit-learn DecisionTreeClassifier with explainability metadata."""

    def __init__(self, random_state: int = 42) -> None:
        self.random_state = random_state
        self.dataset = generate_synthetic_security_dataset(
            n_samples=750, random_state=random_state
        )
        self.model = DecisionTreeClassifier(
            max_depth=5,
            min_samples_leaf=4,
            criterion="gini",
            random_state=random_state,
        )
        self.test_accuracy: float = 0.0
        self._train()

    def _train(self) -> None:
        X = self.dataset[FEATURE_COLUMNS]
        y = self.dataset["risk_tier"]
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, stratify=y, random_state=self.random_state
        )
        self.model.fit(X_train, y_train)
        preds = self.model.predict(X_test)
        self.test_accuracy = float(accuracy_score(y_test, preds))

    def _extract_decision_rules(self, sample_df: pd.DataFrame) -> List[str]:
        tree = self.model.tree_
        node_indicator = self.model.decision_path(sample_df)
        node_indices = node_indicator.indices[
            node_indicator.indptr[0] : node_indicator.indptr[1]
        ]
        sample_vals = sample_df.iloc[0]

        rules: List[str] = []
        for node_id in node_indices:
            if tree.children_left[node_id] == tree.children_right[node_id]:
                continue
            feat_idx = tree.feature[node_id]
            feat_name = FEATURE_COLUMNS[feat_idx]
            threshold = tree.threshold[node_id]
            actual = float(sample_vals[feat_name])
            op = "<=" if actual <= threshold else ">"
            rules.append(f"{FEATURE_LABELS[feat_name]} = {int(actual)} ({op} {threshold:.1f})")
        return rules

    @staticmethod
    def _compute_health_score(
        risk_tier: str,
        class_probs: Dict[str, float],
        feature_vector: Dict[str, int],
    ) -> int:
        prob_score = (
            class_probs.get("Low", 0.0) * 96.0
            + class_probs.get("Medium", 0.0) * 64.0
            + class_probs.get("High", 0.0) * 26.0
        )
        penalty = (
            feature_vector["missing_headers"] * 3.5
            + (0 if feature_vector["is_https"] == 1 else 18.0)
            + feature_vector["secrets_found"] * 7.5
            + feature_vector["pii_found"] * 4.0
            + feature_vector["owasp_issues_count"] * 1.5
        )
        blended = int(round(0.65 * prob_score + 0.35 * max(0.0, 100.0 - penalty)))

        if risk_tier == "Low":
            return max(78, min(100, blended))
        if risk_tier == "Medium":
            return max(44, min(77, blended))
        return max(6, min(43, blended))

    def predict(self, feature_vector: Dict[str, int]) -> RiskPrediction:
        ordered_row = {col: int(feature_vector.get(col, 0)) for col in FEATURE_COLUMNS}
        sample_df = pd.DataFrame([ordered_row], columns=FEATURE_COLUMNS)

        predicted_tier = str(self.model.predict(sample_df)[0])
        probs_raw = self.model.predict_proba(sample_df)[0]
        class_probabilities = {
            str(cls): round(float(prob), 4)
            for cls, prob in zip(self.model.classes_, probs_raw)
        }
        confidence = class_probabilities.get(predicted_tier, 0.0)

        feature_importances = sorted(
            [
                {
                    "feature": col,
                    "label": FEATURE_LABELS[col],
                    "importance_pct": round(float(imp) * 100.0, 1),
                    "observed": ordered_row[col],
                }
                for col, imp in zip(FEATURE_COLUMNS, self.model.feature_importances_)
            ],
            key=lambda item: item["importance_pct"],
            reverse=True,
        )

        decision_rules = self._extract_decision_rules(sample_df)
        health_score = self._compute_health_score(
            predicted_tier, class_probabilities, ordered_row
        )

        return RiskPrediction(
            risk_tier=predicted_tier,
            health_score=health_score,
            confidence=confidence,
            class_probabilities=class_probabilities,
            feature_vector=ordered_row,
            feature_importances=feature_importances,
            decision_rules=decision_rules,
            model_accuracy=round(self.test_accuracy, 4),
            dataset_size=len(self.dataset),
        )


_CACHED_MODEL: SecurityRiskModel | None = None


def get_risk_model() -> SecurityRiskModel:
    """Return a cached, pre-trained SecurityRiskModel instance."""
    global _CACHED_MODEL
    if _CACHED_MODEL is None:
        _CACHED_MODEL = SecurityRiskModel(random_state=42)
    return _CACHED_MODEL

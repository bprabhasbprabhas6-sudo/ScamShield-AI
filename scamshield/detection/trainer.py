"""Model training, evaluation and artefact persistence."""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from ..config import settings
from .features import FEATURE_ORDER, extract_url_features
from .text_features import normalize_message_text

RANDOM_STATE = 42


@dataclass(slots=True)
class EvalResult:
    name: str
    threshold: float
    metrics: dict

    def summary(self) -> str:
        m = self.metrics
        return (
            f"{self.name:<22} thr={self.threshold:.2f} P={m['precision']:.3f} R={m['recall']:.3f} "
            f"F1={m['f1']:.3f} F2={m['f2']:.3f} AUC={m['roc_auc']:.3f} FNR={m['false_negative_rate']:.3f}"
        )


def _url_frame(rows: list[tuple[str, int]]) -> tuple[np.ndarray, np.ndarray, list[str]]:
    names = FEATURE_ORDER
    matrix: list[list[float]] = []
    labels: list[int] = []
    skipped: list[str] = []
    for url, label in rows:
        try:
            feats = extract_url_features(url)
        except Exception:
            skipped.append(url)
            continue
        matrix.append(feats.as_vector(names))
        labels.append(int(label))
    if skipped:
        print(f"  skipped {len(skipped)} unparsable URLs")
    return np.asarray(matrix, dtype=float), np.asarray(labels, dtype=int), names


def _threshold_sweep(y_true: np.ndarray, probs: np.ndarray, beta: float = 2.0) -> tuple[float, float]:
    """Pick the centre of the plateau of F-beta-optimal thresholds.

    Using the plateau midpoint avoids reporting an arbitrary edge threshold
    (e.g. 0.10) when the model separates classes cleanly, while keeping the
    same decisions on the evaluation set.
    """
    grid = np.round(np.arange(0.10, 0.91, 0.02), 2)
    scores = [fbeta_score(y_true, (probs >= t).astype(int), beta=beta, zero_division=0) for t in grid]
    best = max(scores) if scores else 0.0
    plateau = [float(t) for t, s in zip(grid, scores, strict=False) if s >= best - 0.001]
    return (float(np.median(plateau)) if plateau else 0.5), float(best)


def _evaluate(name: str, y_true: np.ndarray, probs: np.ndarray, threshold: float) -> EvalResult:
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    metrics = {
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "f2": round(float(fbeta_score(y_true, preds, beta=2, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "false_negative_rate": round(float(fn / (fn + tp)) if (fn + tp) else 0.0, 4),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "threshold": round(threshold, 3),
        "test_samples": int(len(y_true)),
    }
    return EvalResult(name=name, threshold=threshold, metrics=metrics)


def _global_importance(pipeline, names: list[str]) -> list[dict]:
    estimator = pipeline
    if hasattr(pipeline, "steps"):
        estimator = pipeline.steps[-1][1]
        if isinstance(estimator, CalibratedClassifierCV) and getattr(estimator, "calibrated_classifiers_", None):
            estimator = estimator.calibrated_classifiers_[0].estimator
    if hasattr(estimator, "feature_importances_"):
        scores = np.asarray(estimator.feature_importances_, dtype=float)
    elif hasattr(estimator, "coef_"):
        scores = np.abs(np.ravel(estimator.coef_))
    else:
        return []
    if len(scores) != len(names):
        return []
    order = np.argsort(scores)[::-1][:15]
    return [{"feature": names[i], "importance": round(float(scores[i]), 5)} for i in order]


def train_url_model(data_path: Path, out_dir: Path) -> dict:
    rows: list[tuple[str, int]] = []
    with data_path.open(encoding="utf-8") as fh:
        for record in csv.DictReader(fh):
            rows.append((record["url"], int(record["label"])))
    print(f"Loaded {len(rows)} URL samples from {data_path}")

    X, y, names = _url_frame(rows)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=RANDOM_STATE, stratify=y)

    candidates: dict[str, object] = {
        "logistic_regression": Pipeline(
            [
                ("scale", StandardScaler()),
                ("clf", LogisticRegression(max_iter=3000, C=1.0, class_weight="balanced", random_state=RANDOM_STATE)),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=350,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=350, learning_rate=0.08, random_state=RANDOM_STATE
        ),
    }
    try:  # optional
        from xgboost import XGBClassifier

        candidates["xgboost"] = XGBClassifier(
            n_estimators=350,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=4,
        )
    except Exception:
        pass

    results: list[EvalResult] = []
    best: tuple[float, str, object, EvalResult] | None = None
    for name, model in candidates.items():
        try:
            model.fit(X_train, y_train)
            probs = model.predict_proba(X_test)[:, 1]
        except Exception as exc:  # pragma: no cover - optional backend failures
            print(f"  {name}: failed ({exc})")
            continue
        threshold, _ = _threshold_sweep(y_test, probs, beta=2.0)
        result = _evaluate(name, y_test, probs, threshold)
        results.append(result)
        print("  " + result.summary())
        selection = result.metrics["f2"]
        if best is None or selection > best[0]:
            best = (selection, name, model, result)

    if best is None:  # pragma: no cover
        raise RuntimeError("no URL model could be trained")

    _, best_name, best_model, best_result = best
    estimator = best_model
    if hasattr(best_model, "steps"):
        estimator = best_model.steps[-1][1]
    estimator.feature_means_ = X_train.mean(axis=0)
    estimator.feature_stds_ = X_train.std(axis=0) + 1e-9

    version = f"url-{best_name}-{date.today().isoformat()}"
    payload = {
        "pipeline": best_model,
        "feature_names": names,
        "threshold": best_result.threshold,
        "version": version,
        "model_name": best_name,
        "metrics": best_result.metrics,
        "candidates": [r.metrics | {"model": r.name} for r in results],
        "global_importance": _global_importance(best_model, names),
        "trained_on": len(rows),
        "dataset": str(data_path.name),
        "note": "Synthetic demonstration dataset. Replace with independently labelled production data.",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(payload, out_dir / "url_model.joblib")
    print(f"  saved {out_dir / 'url_model.joblib'} ({version})")
    return {k: v for k, v in payload.items() if k != "pipeline"}


def _message_frame(path: Path) -> tuple[list[str], np.ndarray]:
    texts: list[str] = []
    labels: list[int] = []
    with path.open(encoding="utf-8") as fh:
        for record in csv.DictReader(fh):
            texts.append(normalize_message_text(record["text"]))
            labels.append(int(record["label"]))
    return texts, np.asarray(labels, dtype=int)


def _text_vectorizer() -> FeatureUnion:
    return FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(ngram_range=(1, 2), min_df=1, max_df=0.95, sublinear_tf=True, lowercase=True),
            ),
            (
                "char",
                TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True, lowercase=True),
            ),
        ]
    )


def train_text_model(data_path: Path, out_dir: Path) -> dict:
    texts, y = _message_frame(data_path)
    print(f"Loaded {len(texts)} message samples from {data_path}")
    X_train, X_test, y_train, y_test = train_test_split(texts, y, test_size=0.25, random_state=RANDOM_STATE, stratify=y)

    candidates: dict[str, object] = {
        "tfidf_logreg": Pipeline(
            [
                ("features", _text_vectorizer()),
                ("clf", LogisticRegression(max_iter=3000, C=4.0, class_weight="balanced", random_state=RANDOM_STATE)),
            ]
        ),
        "tfidf_complement_nb": Pipeline(
            [
                ("features", _text_vectorizer()),
                ("clf", ComplementNB(alpha=0.5)),
            ]
        ),
    }

    results: list[EvalResult] = []
    best: tuple[float, str, object, EvalResult] | None = None
    for name, model in candidates.items():
        try:
            model.fit(X_train, y_train)
            probs = model.predict_proba(X_test)[:, 1]
        except Exception as exc:  # pragma: no cover
            print(f"  {name}: failed ({exc})")
            continue
        threshold, _ = _threshold_sweep(y_test, probs, beta=2.0)
        result = _evaluate(name, y_test, probs, threshold)
        results.append(result)
        print("  " + result.summary())
        if best is None or result.metrics["f2"] > best[0]:
            best = (result.metrics["f2"], name, model, result)

    if best is None:  # pragma: no cover
        raise RuntimeError("no text model could be trained")

    _, best_name, best_model, best_result = best
    version = f"text-{best_name}-{date.today().isoformat()}"
    payload = {
        "pipeline": best_model,
        "threshold": best_result.threshold,
        "version": version,
        "model_name": best_name,
        "metrics": best_result.metrics,
        "candidates": [r.metrics | {"model": r.name} for r in results],
        "trained_on": len(texts),
        "dataset": str(data_path.name),
        "note": "Synthetic demonstration dataset. Replace with independently labelled production data.",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(payload, out_dir / "text_model.joblib")
    print(f"  saved {out_dir / 'text_model.joblib'} ({version})")
    return {k: v for k, v in payload.items() if k != "pipeline"}


def train_all(data_dir: Path | None = None, model_dir: Path | None = None) -> dict:
    from .datasets import write_datasets

    data_dir = data_dir or settings.data_dir
    model_dir = model_dir or settings.model_dir
    url_csv = data_dir / "urls.csv"
    msg_csv = data_dir / "messages.csv"
    if not url_csv.exists() or not msg_csv.exists():
        print("Dataset files missing - generating them first")
        write_datasets(data_dir)

    url_report = train_url_model(url_csv, model_dir)
    text_report = train_text_model(msg_csv, model_dir)
    report = {
        "url_model": url_report,
        "text_model": text_report,
        "generated_at": date.today().isoformat(),
    }
    (model_dir / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"  wrote {model_dir / 'metrics.json'}")
    return report


def main() -> None:  # pragma: no cover
    parser = argparse.ArgumentParser(description="Train ScamShield AI detection models")
    parser.add_argument("--data-dir", type=Path, default=settings.data_dir)
    parser.add_argument("--model-dir", type=Path, default=settings.model_dir)
    args = parser.parse_args()
    train_all(args.data_dir, args.model_dir)


if __name__ == "__main__":  # pragma: no cover
    main()

"""Explainability helpers.

Two complementary mechanisms are exposed:

1. ``feature_contributions`` - signed per-feature contribution for the URL model.
   Exact for linear models, an importance-weighted deviation approximation for
   tree ensembles (documented and clearly labelled in the UI).
2. ``text_contributions`` - exact signed token/ngram contributions for the
   linear text model, which doubles as suspicious-phrase wording evidence.

Both are deterministic and dependency-free at runtime (no SHAP server needed),
although the trainer records global SHAP-style importances where available.
"""

from __future__ import annotations

import numpy as np

FEATURE_LABELS: dict[str, str] = {
    "url_length": "URL length",
    "host_length": "Hostname length",
    "path_length": "Path length",
    "query_length": "Query string length",
    "num_dots_host": "Dots in hostname",
    "num_hyphens_host": "Hyphens in hostname",
    "num_underscores_host": "Underscores in hostname",
    "num_digits_host": "Digits in hostname",
    "subdomain_count": "Subdomain depth",
    "tld_length": "TLD length",
    "path_depth": "Path depth",
    "num_query_params": "Query parameters",
    "num_special_chars": "Special characters",
    "num_digits_url": "Digits in URL",
    "digit_ratio_host": "Digit ratio in hostname",
    "hyphen_ratio_host": "Hyphen ratio in hostname",
    "host_entropy": "Hostname randomness",
    "longest_label_length": "Longest domain label",
    "label_count": "Domain label count",
    "num_slashes": "Slash count",
    "num_equals": "Equals signs",
    "num_at": "@ symbols",
    "num_percent": "Percent-encoding",
    "num_ampersand": "Ampersands",
    "has_ip_address": "Raw IP address",
    "has_port": "Non-standard port",
    "uses_https": "Uses HTTPS",
    "has_userinfo": "Credentials in URL",
    "has_punycode": "Punycode domain",
    "has_double_slash_path": "Double slash in path",
    "is_shortener": "URL shortener",
    "is_free_hosting": "Free hosting platform",
    "suspicious_tld": "Low-reputation TLD",
    "common_tld": "Common TLD",
    "suspicious_keyword_count": "Suspicious keywords",
    "has_login_keyword": "Login wording",
    "has_payment_keyword": "Payment wording",
    "has_verify_keyword": "Verification wording",
    "brand_impersonation": "Brand impersonation",
    "brand_hit_count": "Brands referenced",
    "has_hex_encoding": "Percent-encoded payload",
    "dangerous_extension": "Dangerous file extension",
    "query_contains_url": "Redirect parameter",
    "excess_subdomains": "Excessive subdomains",
    "many_hyphens": "Multiple hyphens",
    "long_url": "Very long URL",
    "long_host": "Very long hostname",
    "suspicious_tld_or_free_host": "Low-reputation domain",
    "nonstandard_port": "Unusual port",
}

# Direction the feature pushes when it is *present*, used for wording only.
_POSITIVE_FEATURES = {
    "has_ip_address",
    "has_port",
    "has_userinfo",
    "has_punycode",
    "is_shortener",
    "is_free_hosting",
    "suspicious_tld",
    "brand_impersonation",
    "dangerous_extension",
    "query_contains_url",
    "excess_subdomains",
    "many_hyphens",
    "long_url",
    "long_host",
    "nonstandard_port",
    "has_hex_encoding",
    "suspicious_tld_or_free_host",
    "suspicious_keyword_count",
    "subdomain_count",
    "num_hyphens_host",
    "host_entropy",
    "digit_ratio_host",
    "has_double_slash_path",
    "num_at",
}


def _final_estimator(pipeline):
    if hasattr(pipeline, "steps"):
        return pipeline.steps[-1][1]
    return pipeline


def _transform(pipeline, row: np.ndarray) -> np.ndarray:
    data = row.reshape(1, -1)
    if hasattr(pipeline, "steps"):
        for _, step in pipeline.steps[:-1]:
            if hasattr(step, "transform"):
                data = step.transform(data)
    return np.asarray(data)


def feature_contributions(
    pipeline,
    values: dict[str, float],
    feature_names: list[str],
    top_k: int = 6,
) -> list[dict]:
    row = np.array([values.get(name, 0.0) for name in feature_names], dtype=float)
    estimator = _final_estimator(pipeline)
    try:
        if hasattr(estimator, "coef_"):
            transformed = _transform(pipeline, row)[0]
            coefs = np.ravel(estimator.coef_)
            contributions = coefs * transformed
            contributions = _collapse(contributions, feature_names)
        elif hasattr(estimator, "feature_importances_"):
            base = getattr(pipeline, "n_features_in_", len(feature_names))
            contributions = _tree_contributions(estimator, row, feature_names, base)
        else:  # pragma: no cover - defensive
            return []
    except Exception:  # pragma: no cover - never break a scan for an explanation
        return []

    order = np.argsort(np.abs(contributions))[::-1][:top_k]
    result: list[dict] = []
    for idx in order:
        name = feature_names[idx]
        value = values.get(name, 0.0)
        contribution = float(contributions[idx])
        if abs(contribution) < 1e-6 and value == 0:
            continue
        result.append(
            {
                "feature": name,
                "label": FEATURE_LABELS.get(name, name.replace("_", " ").title()),
                "value": round(float(value), 4),
                "contribution": round(contribution, 4),
                "direction": "increases risk" if contribution > 0 else "reduces risk",
            }
        )
    return result


def _collapse(contributions: np.ndarray, feature_names: list[str]) -> np.ndarray:
    if len(contributions) == len(feature_names):
        return contributions
    collapsed = np.zeros(len(feature_names))
    for i, value in enumerate(contributions[: len(feature_names)]):
        collapsed[i] = value
    return collapsed


def _tree_contributions(estimator, row: np.ndarray, feature_names: list[str], n_features: int) -> np.ndarray:
    """Approximate signed contributions for tree ensembles.

    importance_i * ((x_i - mean_i) / sd_i) using training statistics stored on
    the estimator when available, falling back to the raw deviation.
    """
    importances = np.asarray(estimator.feature_importances_, dtype=float)
    n = min(n_features, len(importances), len(feature_names))
    x = row[:n]
    means = getattr(estimator, "feature_means_", None)
    stds = getattr(estimator, "feature_stds_", None)
    if means is not None and stds is not None:
        deviation = (x - np.asarray(means)[:n]) / np.where(np.asarray(stds)[:n] == 0, 1, np.asarray(stds)[:n])
    else:
        deviation = x
    # presence-style binary features are compared against a neutral 0.5 prior
    result = np.zeros(len(feature_names))
    for i in range(n):
        name = feature_names[i]
        if name in _POSITIVE_FEATURES or x[i] in (0.0, 1.0):
            dev = x[i] if x[i] in (0.0, 1.0) else deviation[i]
        else:
            dev = deviation[i]
        result[i] = importances[i] * dev
    return result


def text_contributions(pipeline, text: str, top_k: int = 8) -> list[dict]:
    """Exact signed token contributions for a linear text classifier."""
    try:
        estimator = _final_estimator(pipeline)
        if not hasattr(estimator, "coef_"):
            return []
        vectorizer = None
        if hasattr(pipeline, "named_steps"):
            vectorizer = pipeline.named_steps.get("features") or pipeline.named_steps.get("tfidf")
        if vectorizer is None and hasattr(pipeline, "steps") and len(pipeline.steps) >= 2:
            vectorizer = pipeline.steps[0][1]
        if vectorizer is None:
            return []

        matrix = vectorizer.transform([text])
        if hasattr(matrix, "tocsr"):
            matrix = matrix.tocsr()
        coefs = np.ravel(estimator.coef_)
        feature_names = vectorizer.get_feature_names_out()
        row = matrix.getrow(0)
        contributions: dict[str, float] = {}
        for idx, value in zip(row.indices, row.data, strict=False):
            score = float(coefs[idx] * value)
            if abs(score) < 1e-9:
                continue
            name = feature_names[idx]
            contributions[name] = contributions.get(name, 0.0) + score
        ranked = sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)[:top_k]
        return [
            {
                "token": token,
                "contribution": round(score, 4),
                "direction": "increases risk" if score > 0 else "reduces risk",
            }
            for token, score in ranked
        ]
    except Exception:  # pragma: no cover
        return []

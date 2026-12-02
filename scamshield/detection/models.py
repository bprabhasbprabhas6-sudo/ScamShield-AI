"""Lazy model registry with graceful degradation."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

import joblib

from ..config import settings


@dataclass(slots=True)
class LoadedModel:
    kind: str
    pipeline: object
    version: str
    threshold: float
    metrics: dict = field(default_factory=dict)
    feature_names: list[str] = field(default_factory=list)
    model_name: str = ""
    global_importance: list[dict] = field(default_factory=list)

    def probability(self, X) -> float:  # noqa: N803
        try:
            proba = self.pipeline.predict_proba(X)
            return float(proba[0][1])
        except Exception:  # pragma: no cover - defensive
            return 0.0


class ModelRegistry:
    def __init__(self, model_dir: Path | None = None) -> None:
        self.model_dir = model_dir or settings.model_dir
        self._lock = threading.Lock()
        self._loaded = False
        self.url: LoadedModel | None = None
        self.text: LoadedModel | None = None
        self.metrics: dict = {}
        self.error: str = ""

    def load(self, force: bool = False) -> None:
        with self._lock:
            if self._loaded and not force:
                return
            self._loaded = True
            self.url = self._load_one("url_model.joblib", "url")
            self.text = self._load_one("text_model.joblib", "text")
            metrics_path = self.model_dir / "metrics.json"
            if metrics_path.exists():
                try:
                    self.metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
                except Exception:
                    self.metrics = {}
            if not self.url or not self.text:
                self.error = (
                    "Detection models are not trained yet. Run `python -m scamshield.detection.trainer` to build them."
                )

    def _load_one(self, filename: str, kind: str) -> LoadedModel | None:
        path = self.model_dir / filename
        if not path.exists():
            return None
        try:
            payload = joblib.load(path)
        except Exception as exc:  # pragma: no cover - corrupt artefact
            self.error = f"Could not load {filename}: {exc}"
            return None
        return LoadedModel(
            kind=kind,
            pipeline=payload["pipeline"],
            version=payload.get("version", "unknown"),
            threshold=float(payload.get("threshold", 0.5)),
            metrics=payload.get("metrics", {}),
            feature_names=payload.get("feature_names", []),
            model_name=payload.get("model_name", ""),
            global_importance=payload.get("global_importance", []),
        )

    def status(self) -> dict:
        self.load()
        return {
            "url_model": {
                "loaded": self.url is not None,
                "version": self.url.version if self.url else None,
                "threshold": self.url.threshold if self.url else None,
                "metrics": self.url.metrics if self.url else {},
            },
            "text_model": {
                "loaded": self.text is not None,
                "version": self.text.version if self.text else None,
                "threshold": self.text.threshold if self.text else None,
                "metrics": self.text.metrics if self.text else {},
            },
            "error": self.error,
        }


registry = ModelRegistry()

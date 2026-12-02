"""PhishGuard ML — Python URL Feature Extractor & Classifier Engine."""

from __future__ import annotations

from .features import FeatureSignal, extract_url_features, levenshtein_distance, url_shannon_entropy
from .phishguard import PhishingReport, analyze_phishing_url, score_batch

__all__ = [
    "FeatureSignal",
    "PhishingReport",
    "analyze_phishing_url",
    "extract_url_features",
    "levenshtein_distance",
    "score_batch",
    "url_shannon_entropy",
]

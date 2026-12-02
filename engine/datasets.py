"""Built-in defensive benchmark URL corpus and evaluation metrics for PhishGuard ML."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

from .phishguard import analyze_phishing_url

# (url, is_phishing)
BENCHMARK_CORPUS: Tuple[Tuple[str, bool], ...] = (
    ("https://github.com/ChampOP008", False),
    ("https://docs.aws.amazon.com/wellarchitected/", False),
    ("https://react.dev/reference/react", False),
    ("https://www.paypal.com/us/home", False),
    ("https://owasp.org/www-project-top-ten/", False),
    ("http://paypa1-secure-verify.xyz/login?id=8842", True),
    ("http://192.168.10.45/update-account/hdfc-kyc", True),
    ("http://amaz0n-billing-verify.tk/signin", True),
    ("http://login.verify-kyc.secure.portal.example.click/auth", True),
    ("https://accounts.google.com@evil-login.gq/oauth2", True),
)


@dataclass(frozen=True)
class EvaluationMetrics:
    total: int
    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int
    accuracy: float


def evaluate_corpus() -> EvaluationMetrics:
    """Evaluate current classifier weights against labeled benchmark URLs."""
    tp = tn = fp = fn = 0
    for url, actual_phishing in BENCHMARK_CORPUS:
        report = analyze_phishing_url(url)
        predicted_phishing = report.verdict in ("High-Risk Phishing", "Suspicious")
        if predicted_phishing and actual_phishing:
            tp += 1
        elif not predicted_phishing and not actual_phishing:
            tn += 1
        elif predicted_phishing and not actual_phishing:
            fp += 1
        else:
            fn += 1

    total = len(BENCHMARK_CORPUS)
    accuracy = round((tp + tn) / total, 4) if total else 0.0
    return EvaluationMetrics(
        total=total,
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        accuracy=accuracy,
    )


def format_metrics_summary(metrics: EvaluationMetrics) -> Dict[str, object]:
    """Serialize metrics into JSON-friendly dictionary."""
    return {
        "total_samples": metrics.total,
        "true_positives": metrics.true_positives,
        "true_negatives": metrics.true_negatives,
        "false_positives": metrics.false_positives,
        "false_negatives": metrics.false_negatives,
        "accuracy": metrics.accuracy,
    }

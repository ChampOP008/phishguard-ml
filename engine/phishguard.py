#!/usr/bin/env python3
"""PhishGuard ML CLI — Logistic Weight Model for Real-Time Phishing URL Classification."""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List
from urllib.parse import urlparse

from .features import FeatureSignal, extract_url_features


@dataclass(frozen=True)
class PhishingReport:
    valid: bool
    url: str
    host: str
    probability: int
    logistic_confidence: float
    verdict: str
    features: List[FeatureSignal]
    error: str | None = None


def _normalize_url(raw_url: str) -> str:
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")
    if not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = f"http://{candidate}"
    parsed = urlparse(candidate)
    if not parsed.netloc or ("." not in parsed.netloc and "localhost" not in parsed.netloc):
        raise ValueError(f"Invalid URL hostname: {raw_url!r}")
    return candidate


def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-z))


def analyze_phishing_url(raw_url: str) -> PhishingReport:
    """Score a single URL against lexical, structural, and brand-spoof signals."""
    try:
        normalized = _normalize_url(raw_url)
    except ValueError as exc:
        return PhishingReport(
            valid=False,
            url=raw_url,
            host="",
            probability=0,
            logistic_confidence=0.0,
            verdict="Invalid",
            features=[],
            error=str(exc),
        )

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    signals = extract_url_features(normalized)

    raw_weight = sum(sig.weight for sig in signals if sig.triggered)
    probability = min(99, max(2, round(raw_weight)))
    # Calibrated logistic probability centered around 32 weighted points
    logistic_conf = round(_sigmoid((raw_weight - 32.0) / 14.0), 4)

    if probability >= 55:
        verdict = "High-Risk Phishing"
    elif probability >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Legitimate"

    return PhishingReport(
        valid=True,
        url=normalized,
        host=host,
        probability=probability,
        logistic_confidence=logistic_conf,
        verdict=verdict,
        features=signals,
    )


def score_batch(urls: Iterable[str]) -> List[PhishingReport]:
    """Evaluate a stream of newline-separated URLs."""
    return [analyze_phishing_url(line) for line in urls if line.strip()]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PhishGuard ML — URL Phishing Detector CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Evaluate a single URL")
    scan_cmd.add_argument("url", help="Target URL to classify")
    scan_cmd.add_argument("--json", action="store_true", help="Emit JSON output")

    batch_cmd = sub.add_parser("batch", help="Evaluate URLs from a text file")
    batch_cmd.add_argument("file", type=Path, help="Newline-delimited URL list")
    batch_cmd.add_argument("--csv-out", type=Path, help="Optional CSV output path")

    args = parser.parse_args(argv)

    if args.command == "scan":
        report = analyze_phishing_url(args.url)
        if args.json:
            print(json.dumps(asdict(report), indent=2))
            return 0 if report.valid else 1
        if not report.valid:
            print(f"[ERROR] {report.error}", file=sys.stderr)
            return 1
        print(f"URL        : {report.url}")
        print(f"Verdict    : {report.verdict} ({report.probability}% | p={report.logistic_confidence:.2f})")
        for feat in report.features:
            if feat.triggered:
                print(f"  [+{int(feat.weight):02d}] {feat.name}: {feat.detail}")
        return 0

    if args.command == "batch":
        reports = score_batch(args.file.read_text(encoding="utf-8").splitlines())
        if args.csv_out:
            with args.csv_out.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(["url", "host", "probability", "logistic_confidence", "verdict"])
                for item in reports:
                    writer.writerow([item.url, item.host, item.probability, item.logistic_confidence, item.verdict])
        print(json.dumps([asdict(r) for r in reports], indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

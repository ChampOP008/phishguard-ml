"""Lexical, structural, and typosquatting URL feature extraction for PhishGuard ML."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import List
from urllib.parse import urlparse

RISKY_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip", ".click", ".work")
PROTECTED_BRANDS = (
    "paypal",
    "microsoft",
    "amazon",
    "google",
    "apple",
    "hdfc",
    "sbi",
    "icici",
    "netflix",
)
LOOKALIKE_RE = re.compile(
    r"(paypa1|micros0ft|amaz0n|g00gle|app1e|verify-kyc|login-secure|update-account)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FeatureSignal:
    name: str
    triggered: bool
    weight: float
    detail: str


def url_shannon_entropy(text: str) -> float:
    """Compute character entropy across hostname/query string."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def levenshtein_distance(a: str, b: str) -> int:
    """Compute edit distance for detecting close brand-name typosquats."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _is_ipv4_host(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _detect_brand_spoof(host: str, full_url: str) -> bool:
    if LOOKALIKE_RE.search(full_url):
        return True

    labels = [part for part in host.split(".") if part]
    for brand in PROTECTED_BRANDS:
        if brand in full_url and not (host == f"{brand}.com" or host.endswith(f".{brand}.com")):
            return True
        for label in labels[:-1]:
            if 0 < levenshtein_distance(label, brand) <= 1 and len(label) >= 5:
                return True
    return False


def extract_url_features(normalized_url: str) -> List[FeatureSignal]:
    """Extract 9 security-engineered features from a normalized URL."""
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()
    full = normalized_url.lower()

    is_ip = _is_ipv4_host(host)
    no_https = parsed.scheme != "https"
    has_at = "@" in full
    sub_count = max(0, len(host.split(".")) - 2) if host else 0
    risky_tld = any(host.endswith(tld) for tld in RISKY_TLDS)
    has_punycode = "xn--" in host
    long_url = len(full) > 75
    brand_spoof = _detect_brand_spoof(host, full)
    high_entropy_host = url_shannon_entropy(host) >= 3.85 and len(host) >= 22

    return [
        FeatureSignal(
            name="IP Address Host",
            triggered=is_ip,
            weight=28.0,
            detail="Host uses raw IPv4 instead of domain name" if is_ip else "Standard hostname",
        ),
        FeatureSignal(
            name="Unencrypted HTTP",
            triggered=no_https,
            weight=16.0,
            detail="Missing TLS/HTTPS transport" if no_https else "HTTPS transport verified",
        ),
        FeatureSignal(
            name="@ Credential Trick",
            triggered=has_at,
            weight=22.0,
            detail='Contains "@" URL authority obfuscation' if has_at else 'No "@" redirect trick',
        ),
        FeatureSignal(
            name="Excessive Subdomains",
            triggered=sub_count >= 3,
            weight=14.0,
            detail=f"{sub_count} subdomain level(s) detected",
        ),
        FeatureSignal(
            name="High-Risk TLD",
            triggered=risky_tld,
            weight=18.0,
            detail="Abused free/low-reputation TLD suffix" if risky_tld else "Standard TLD",
        ),
        FeatureSignal(
            name="Punycode / Homoglyph",
            triggered=has_punycode,
            weight=22.0,
            detail='IDN punycode prefix "xn--" detected' if has_punycode else "Pure ASCII domain",
        ),
        FeatureSignal(
            name="Abnormal URL Length",
            triggered=long_url,
            weight=10.0,
            detail=f"{len(full)} characters (threshold > 75)",
        ),
        FeatureSignal(
            name="Brand Spoof / Typosquat",
            triggered=brand_spoof,
            weight=26.0,
            detail="Suspicious brand/typosquat outside official domain" if brand_spoof else "No brand impersonation",
        ),
        FeatureSignal(
            name="High Hostname Entropy",
            triggered=high_entropy_host,
            weight=12.0,
            detail=f"Hostname entropy {url_shannon_entropy(host):.2f} bits/char",
        ),
    ]

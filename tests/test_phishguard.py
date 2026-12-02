"""Unit tests for PhishGuard ML Python classifier and lexical extractors."""

import unittest

from engine.features import levenshtein_distance
from engine.phishguard import analyze_phishing_url, score_batch


class PhishGuardTests(unittest.TestCase):
    def test_high_risk_brand_spoof_detected(self) -> None:
        report = analyze_phishing_url("http://paypa1-secure-verify.xyz/login?id=8842")
        self.assertTrue(report.valid)
        self.assertEqual(report.verdict, "High-Risk Phishing")
        self.assertGreaterEqual(report.probability, 55)
        self.assertGreater(report.logistic_confidence, 0.7)

    def test_legitimate_https_domain(self) -> None:
        report = analyze_phishing_url("https://github.com/ChampOP008")
        self.assertTrue(report.valid)
        self.assertEqual(report.verdict, "Legitimate")
        self.assertLess(report.probability, 25)

    def test_ip_host_and_levenshtein_typosquat(self) -> None:
        ip_report = analyze_phishing_url("http://192.168.10.45/update-account/hdfc-kyc")
        self.assertGreaterEqual(ip_report.probability, 55)
        self.assertEqual(levenshtein_distance("paypa1", "paypal"), 1)

    def test_batch_scoring(self) -> None:
        results = score_batch(["https://docs.aws.amazon.com/wellarchitected/", "http://amaz0n-login.tk"])
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].verdict, "Legitimate")
        self.assertEqual(results[1].verdict, "High-Risk Phishing")


if __name__ == "__main__":
    unittest.main()

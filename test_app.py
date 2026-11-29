import unittest

import app
import content
import network
from scoring import combine_scores, verdict_for_score


class NormalizeUrlTests(unittest.TestCase):
    def test_defaults_to_https(self):
        self.assertEqual(app.normalize_url("example.com"), "https://example.com")

    def test_rejects_empty_url(self):
        self.assertIsNone(app.normalize_url(""))

    def test_rejects_unsupported_scheme(self):
        self.assertIsNone(app.normalize_url("javascript:alert(1)"))


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app.app.test_client()

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_missing_url(self):
        response = self.client.post("/api/analyze", json={})
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())


class ScoringTests(unittest.TestCase):
    def test_strong_single_category_is_not_diluted_to_safe(self):
        score = combine_scores(0.25, 0.0, 0.0)
        self.assertEqual(verdict_for_score(score), "SUSPICIOUS")

    def test_multiple_high_risk_categories_are_phishing(self):
        score = combine_scores(0.5, 0.35, 0.4)
        self.assertEqual(verdict_for_score(score), "PHISHING")

    def test_missing_network_data_is_neutral(self):
        whois = {"whois_success": False}
        dns = {"success": False}
        self.assertEqual(network.net_score(whois, dns), 0.0)

    def test_missing_copyright_is_not_risk_evidence(self):
        features = {
            "has_password_field": False,
            "form_action_offsite": False,
            "favicon_offsite": False,
            "low_link_ratio": False,
            "redirect_count": 0,
            "disabled_right_click": False,
            "has_copyright": False,
        }
        self.assertEqual(content.content_score(features), 0.0)


if __name__ == "__main__":
    unittest.main()

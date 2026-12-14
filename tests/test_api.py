import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class TestPhishLensAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_health_check(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_root_serves_index_html(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers.get("content-type", ""))

    def test_analyze_safe_url(self):
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://accounts.google.com"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["url"], "https://accounts.google.com")
        self.assertEqual(data["normalized_url"], "https://accounts.google.com")
        self.assertEqual(data["risk_score"], 0)
        self.assertEqual(data["risk_level"], "Low")
        self.assertEqual(data["warnings"], [])

    def test_analyze_official_regional_amazon_url(self):
        url = "https://www.amazon.in/gp/css/account/update"
        response = self.client.post("/api/analyze", json={"url": url})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["risk_score"], 0)
        self.assertEqual(data["risk_level"], "Low")
        self.assertEqual(data["warnings"], [])

    def test_analyze_normalizes_schemeless_url(self):
        response = self.client.post(
            "/api/analyze",
            json={"url": "example.com/login"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["normalized_url"], "http://example.com/login")
        self.assertEqual(data["risk_score"], 25)
        self.assertEqual(data["risk_level"], "Medium")
        self.assertEqual(len(data["warnings"]), 2)

    def test_analyze_high_risk_url_caps_at_100(self):
        worst = "http://user@xn--login.verify.account.bit.ly/" + ("x" * 80)
        response = self.client.post("/api/analyze", json={"url": worst})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["risk_score"], 100)
        self.assertEqual(data["risk_level"], "High")

    def test_analyze_invalid_urls_return_400(self):
        invalid_urls = [
            "",
            "   ",
            "javascript:alert(1)",
            "ftp://example.com",
            "not-a-url",
            "http://example.com:abc",
        ]
        for bad_url in invalid_urls:
            with self.subTest(url=bad_url):
                response = self.client.post("/api/analyze", json={"url": bad_url})
                self.assertEqual(response.status_code, 400)
                self.assertIn("detail", response.json())

    def test_analyze_invalid_request_bodies_return_422(self):
        invalid_payloads = [
            {},
            {"url": 123},
            {"url": None},
            {"url": "https://example.com/" + ("a" * 2048)},
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                response = self.client.post("/api/analyze", json=payload)
                self.assertEqual(response.status_code, 422)

    def test_analyze_malformed_json_returns_422(self):
        response = self.client.post(
            "/api/analyze",
            content="{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 422)

    def test_unexpected_internal_error_returns_500_without_details(self):
        with patch("app.main.analyze_url", side_effect=RuntimeError("secret db crash")):
            response = self.client.post(
                "/api/analyze",
                json={"url": "https://example.com"},
            )
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "Internal server error"})
        self.assertNotIn("secret db crash", response.text)


if __name__ == "__main__":
    unittest.main()

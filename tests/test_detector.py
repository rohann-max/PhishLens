import unittest

from app.checks import OFFICIAL_BRAND_DOMAINS, PROTECTED_BRANDS, WEIGHTS, _extract
from app.detector import analyze_url, get_risk_level, normalize_url
from app.checks import (
    check_at_symbol,
    check_brand_impersonation,
    check_https,
    check_ip_address,
    check_keywords,
    check_long_url,
    check_punycode,
    check_shortener,
    check_subdomains,
)

class TestUrlNormalization(unittest.TestCase):
    def test_adds_http_when_scheme_missing(self):
        normalized, _ = normalize_url("example.com/path")
        self.assertEqual(normalized, "http://example.com/path")

    def test_lowercases_scheme_and_hostname(self):
        normalized, _ = normalize_url("  HTTPS://Example.COM/Login  ")
        self.assertEqual(normalized, "https://example.com/Login")

    def test_rejects_empty_and_whitespace_urls(self):
        for bad in ["", "   ", "https://exa mple.com", "https://example.com/\npath"]:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    normalize_url(bad)

    def test_rejects_unsupported_schemes(self):
        for bad in ["javascript:alert(1)", "data:text/html,hi", "ftp://example.com"]:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    normalize_url(bad)

    def test_rejects_malformed_hosts_and_ports(self):
        for bad in ["not-a-url", "http://", "https://.example.com", "http://example.com:abc"]:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    normalize_url(bad)


class TestDetectionChecks(unittest.TestCase):
    def test_clean_https_url_is_low_risk(self):
        res = analyze_url("https://example.com")
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["risk_level"], "Low")
        self.assertEqual(res["warnings"], [])

    def test_at_symbol_url_is_at_least_medium_risk(self):
        res = analyze_url("https://paypal.com@evil.com")
        self.assertEqual(res["risk_score"], 25)
        self.assertEqual(res["risk_level"], "Medium")

    def test_trusted_domains_skip_keyword_false_positives(self):
        for url in [
            "https://accounts.google.com",
            "https://github.com/login",
            "https://microsoft.com/account",
            "https://login.microsoft.com/oauth2",
            "https://github.com/settings/account",
            "https://paypal.com/login",
            "https://www.amazon.com/account",
            "https://facebook.com/login/verify",
            "https://apple.com/secure/account",
        ]:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], 0)
                self.assertEqual(res["warnings"], [])

    def test_impersonating_domain_with_brand_name_still_flagged(self):
        res = analyze_url("https://paypal-login.example.com/secure")
        self.assertEqual(
            res["risk_score"],
            WEIGHTS["keywords"] + WEIGHTS["brand_impersonation"],
        )
        self.assertIn("Suspicious keywords in URL: login, secure", res["warnings"])
        self.assertTrue(
            any("Paypal brand impersonation" in w for w in res["warnings"])
        )

    def test_suspicious_registered_domain_patterns_are_flagged(self):
        cases = [
            (
                "https://paypal-secure-login.com/",
                WEIGHTS["keywords"] + WEIGHTS["brand_impersonation"],
                "Suspicious keywords in URL: login, secure",
                "Paypal",
            ),
            (
                "https://secure-account-verify.com/",
                WEIGHTS["keywords"],
                "Suspicious keywords in URL: verify, account, secure",
                None,
            ),
            (
                "https://login-microsoft-security.com/",
                WEIGHTS["keywords"] + WEIGHTS["brand_impersonation"],
                "Suspicious keywords in URL: login",
                "Microsoft",
            ),
        ]
        for url, expected_score, expected_kw_warning, expected_brand in cases:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], expected_score)
                self.assertIn(expected_kw_warning, res["warnings"])
                if expected_brand:
                    self.assertTrue(
                        any(expected_brand in w and "impersonation" in w for w in res["warnings"])
                    )

    def test_brand_impersonation_examples_are_flagged(self):
        suspicious_cases = [
            ("https://paypal-secure-login.com", "Paypal"),
            ("https://google-account-verify.net", "Google"),
            ("https://microsoft-login-security.com", "Microsoft"),
            ("https://paypa1.com", "Paypal"),
            ("https://g00gle.com", "Google"),
            ("https://amazon-support-login.net", "Amazon"),
            ("https://paypal.com.evil.com/home", "Paypal"),
            ("https://rnicrosoft.com", "Microsoft"),
        ]
        for url, brand in suspicious_cases:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertGreaterEqual(res["risk_score"], WEIGHTS["brand_impersonation"])
                self.assertTrue(
                    any(brand in w and "impersonation" in w for w in res["warnings"]),
                    msg=f"Expected {brand} impersonation warning in {res['warnings']}",
                )

    def test_legitimate_brands_and_path_references_not_flagged(self):
        clean_urls = [
            "https://google.com",
            "https://accounts.google.com",
            "https://login.microsoft.com",
            "https://www.paypal.com",
            "https://apple.com",
            "https://amazon.com",
            "https://facebook.com",
            "https://pineapple.com",
            "https://example.com/paypal-guide?ref=google",
        ]
        for url in clean_urls:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], 0)
                self.assertEqual(res["warnings"], [])

    def test_official_regional_domains_are_low_risk(self):
        regional_urls = [
            "https://www.amazon.in/gp/css/account/update",
            "https://amazon.de",
            "https://amazon.co.uk",
            "https://amazon.com.au",
            "https://google.co.in",
            "https://accounts.google.co.in",
            "https://google.com.br",
        ]
        for url in regional_urls:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], 0)
                self.assertEqual(res["risk_level"], "Low")
                self.assertEqual(res["warnings"], [])

    def test_regional_lookalike_and_impersonating_domains_flagged(self):
        suspicious_urls = [
            ("https://amazon-in.com", "Amazon"),
            ("https://evil-amazon.in", "Amazon"),
            ("https://amazon.in.evil.io", "Amazon"),
            ("https://google.co.in.evil.com/login", "Google"),
            ("https://amazon.xyz/login", "Amazon"),
        ]
        for url, brand in suspicious_urls:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_level"], "Medium")
                self.assertGreaterEqual(res["risk_score"], WEIGHTS["brand_impersonation"])
                self.assertTrue(
                    any(brand in w and "impersonation" in w for w in res["warnings"]),
                    msg=f"Expected {brand} impersonation warning in {res['warnings']}",
                )

    def test_official_brand_domain_set_integrity(self):
        self.assertTrue(OFFICIAL_BRAND_DOMAINS)
        for brand, domains in PROTECTED_BRANDS.items():
            self.assertTrue(domains, msg=f"No domains configured for {brand}")
            for domain in domains:
                with self.subTest(brand=brand, domain=domain):
                    self.assertEqual(domain, domain.lower())
                    self.assertNotIn("*", domain)
                    self.assertEqual(domain, domain.strip())
                    self.assertIn(domain, OFFICIAL_BRAND_DOMAINS)
                    self.assertEqual(
                        domain,
                        _extract(domain).top_domain_under_public_suffix,
                    )

    def test_legitimate_substring_paths_and_queries_not_flagged(self):
        for url in [
            "https://example.com/accounting",
            "https://example.com/secureshell",
            "https://example.com/updates",
            "https://example.com/?q=accountant",
        ]:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], 0)
                self.assertEqual(res["warnings"], [])

    def test_keyword_token_boundaries_case_and_empty_path(self):
        res_underscore = analyze_url("https://example.com/user_login_verify")
        self.assertEqual(res_underscore["risk_score"], WEIGHTS["keywords"])
        self.assertEqual(
            res_underscore["warnings"],
            ["Suspicious keywords in URL: login, verify"],
        )

        res_case = analyze_url("https://EXAMPLE.COM/LOGIN?Verify=1")
        self.assertEqual(res_case["risk_score"], WEIGHTS["keywords"])
        self.assertEqual(
            res_case["warnings"],
            ["Suspicious keywords in URL: login, verify"],
        )

        res_empty = analyze_url("https://example.com")
        self.assertEqual(res_empty["risk_score"], 0)
        self.assertEqual(res_empty["warnings"], [])

    def test_https_check(self):
        res = analyze_url("http://example.com")
        self.assertEqual(res["risk_score"], WEIGHTS["no_https"])
        self.assertIn("Website does not use HTTPS", res["warnings"])

    def test_ip_address_check_ipv4_and_ipv6(self):
        res_v4 = analyze_url("https://192.168.1.1/home")
        self.assertEqual(res_v4["risk_score"], WEIGHTS["ip_address"])
        self.assertIn("URL uses an IP address instead of a domain", res_v4["warnings"])

        res_v6 = analyze_url("https://[2001:db8::1]/home")
        self.assertEqual(res_v6["risk_score"], WEIGHTS["ip_address"])

    def test_many_subdomains_check(self):
        res = analyze_url("https://a.b.c.example.com")
        self.assertEqual(res["risk_score"], WEIGHTS["many_subdomains"])
        self.assertIn("URL contains multiple subdomains", res["warnings"])

    def test_keywords_check_on_untrusted_domain(self):
        res = analyze_url("https://example.com/login?verify=1")
        self.assertEqual(res["risk_score"], WEIGHTS["keywords"])
        self.assertTrue(any("Suspicious keywords in URL:" in w for w in res["warnings"]))

    def test_at_symbol_check(self):
        res = analyze_url("https://user@evil.com/login")
        self.assertEqual(
            res["risk_score"],
            WEIGHTS["at_symbol"] + WEIGHTS["keywords"],
        )
        self.assertIn("URL contains an @ symbol", res["warnings"])

    def test_at_symbol_ignored_in_path_and_query(self):
        for url in [
            "https://medium.com/@author/article",
            "https://example.com/reset?email=user@domain.com",
        ]:
            with self.subTest(url=url):
                res = analyze_url(url)
                self.assertEqual(res["risk_score"], 0)
                self.assertEqual(res["warnings"], [])

    def test_encoded_at_in_authority_is_flagged(self):
        res = analyze_url("https://user%40evil.com/login")
        self.assertEqual(
            res["risk_score"],
            WEIGHTS["at_symbol"] + WEIGHTS["keywords"],
        )
        self.assertIn(
            "URL contains an encoded @ (%40) in the authority",
            res["warnings"],
        )

    def test_backslash_in_authority_is_rejected(self):
        for bad in [
            "https://google.com\\@evil.com",
            "https://google.com\\evil.com/login",
        ]:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    analyze_url(bad)

    def test_long_url_check(self):
        long_path = "a" * 90
        res = analyze_url(f"https://example.com/{long_path}")
        self.assertEqual(res["risk_score"], WEIGHTS["long_url"])
        self.assertIn("URL is unusually long", res["warnings"])

    def test_punycode_and_unicode_check(self):
        res_puny = analyze_url("https://xn--pple-43d.com")
        self.assertEqual(res_puny["risk_score"], WEIGHTS["punycode"])
        self.assertIn("URL uses punycode or non-ASCII domain characters", res_puny["warnings"])

        res_idn = analyze_url("https://аpple.com")
        self.assertEqual(res_idn["risk_score"], WEIGHTS["punycode"])

    def test_shortener_check(self):
        res = analyze_url("https://bit.ly/3xyz")
        self.assertEqual(res["risk_score"], WEIGHTS["shortener"])
        self.assertTrue(any("URL uses a known URL shortener (bit.ly)" in w for w in res["warnings"]))


    def test_score_capped_at_100_and_risk_levels(self):
        self.assertEqual(get_risk_level(0), "Low")
        self.assertEqual(get_risk_level(24), "Low")
        self.assertEqual(get_risk_level(25), "Medium")
        self.assertEqual(get_risk_level(59), "Medium")
        self.assertEqual(get_risk_level(60), "High")
        self.assertEqual(get_risk_level(100), "High")

        worst = (
            "http://user@paypal.xn--login.verify.account.bit.ly/"
            + ("x" * 80)
        )

        normalized_url, parsed = normalize_url(worst)

        checks = [
            check_https(parsed),
            check_ip_address(parsed),
            check_subdomains(parsed),
            check_keywords(parsed),
            check_at_symbol(parsed),
            check_long_url(normalized_url),
            check_punycode(parsed),
            check_shortener(parsed),
            check_brand_impersonation(parsed),
        ]

        raw_score = sum(
            weight for result in checks if result is not None
            for weight, _ in [result]
        )

        self.assertEqual(raw_score, 130)

        res = analyze_url(worst)
        self.assertEqual(res["risk_score"], 100)
        self.assertEqual(res["risk_level"], "High")



if __name__ == "__main__":
    unittest.main()

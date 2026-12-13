import tldextract
from urllib.parse import urlparse
import ipaddress


def analyze_url(url):

    # Step 1: Parse the URL
    parsed_url = urlparse(url)

    # Step 2: Initialise results
    risk_score = 0
    warnings = []

    # Step 3: Check HTTPS
    if parsed_url.scheme != "https":
        risk_score += 15
        warnings.append("Website does not use HTTPS")

    # Step 4: Check IP address
    hostname = parsed_url.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        risk_score += 30
        warnings.append("URL uses an IP address instead of a domain")

    except ValueError:
        pass

    # Step 5: Analyse domain structure
    extracted = tldextract.extract(url)

    if extracted.subdomain.count(".") >= 2:
        risk_score += 10
        warnings.append("URL contains multiple subdomains")

    # Step 6: Check suspicious keywords
    suspicious_words = [
        "login", "verify", "account",
        "update", "secure", "password"
    ]

    url_lower = url.lower()

    found_words = [
        word for word in suspicious_words
        if word in url_lower
    ]

    if found_words:
        risk_score += 10

        for word in found_words:
            warnings.append(f"Suspicious keyword found: {word}")

    # Step 7: Check @ symbol
    if "@" in url:
        risk_score += 20
        warnings.append("URL contains an @ symbol")

    # Step 8: Check URL length
    if len(url) > 100:
        risk_score += 10
        warnings.append("URL is unusually long")

    # Step 9: Return results
    return {
        "url": url,
        "risk_score": risk_score,
        "warnings": warnings
    }


# Testing
if __name__ == "__main__":

    test_urls = [
        "https://accounts.google.com",
        "https://login.verify.account.example.com",
        "http://192.168.1.1/login"
    ]

    for test_url in test_urls:
        result = analyze_url(test_url)
        print(result)
import tldextract
_extract = tldextract.TLDExtract(suffix_list_urls=())

def check_subdomains(parsed):

    ext = _extract(parsed.hostname or "")

    if ext.subdomain.count(".") >= 2:

        return (
            WEIGHTS["many_subdomains"],
            "URL contains multiple subdomains"
        )
    def check_keywords(parsed):

    # Extract domain information
    ext = _extract(parsed.hostname or "")

    # Skip keyword detection for trusted domains
    if ext.registered_domain in TRUSTED_DOMAINS:
        return None

    # Combine subdomain, path and query
    haystack = f"{ext.subdomain} {parsed.path} {parsed.query}".lower()

    # Find suspicious keywords
    found = [
        word for word in SUSPICIOUS_WORDS
        if word in haystack
    ]

    # Return warning if keywords are found
    if found:
        return (
            WEIGHTS["keywords"],
            "Suspicious keywords in URL: " + ", ".join(found)
        )

    return None


# Risk score assigned to each detection check
WEIGHTS = {
    "no_https": 15,
    "ip_address": 30,
    "many_subdomains": 10,
    "keywords": 10,
    "at_symbol": 20,
    "long_url": 10,
    "punycode": 20,
    "shortener": 15
}


# Words commonly found in suspicious URLs
SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "password"
]


# Domains excluded from keyword detection
TRUSTED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "apple.com",
    "github.com"
}

from urllib.parse import urlparse

test_urls = [
    "https://google.com",
    "https://login.google.com",
    "https://login.verify.shop.example.co.in"
]

for url in test_urls:
    parsed = urlparse(url)
    result = check_subdomains(parsed)

    print(url, "->", result)
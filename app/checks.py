import ipaddress
import re
import tldextract

# Offline-safe TLD extractor (avoids network requests for suffix list updates)
_extract = tldextract.TLDExtract(suffix_list_urls=())

# Risk score assigned to each detection check
WEIGHTS = {
    "no_https": 15,
    "ip_address": 30,
    "many_subdomains": 10,
    "keywords": 10,
    "at_symbol": 25,
    "long_url": 10,
    "punycode": 20,
    "shortener": 15,
    "brand_impersonation": 25,
}

# Words commonly found in phishing URLs
SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "password",
]

# Well-known brands and their official registered domains
PROTECTED_BRANDS = {
    "google": {
        "google.com",
        "google.ca",
        "google.co.in",
        "google.co.jp",
        "google.co.uk",
        "google.com.au",
        "google.com.br",
        "google.com.hk",
        "google.com.mx",
        "google.com.sg",
        "google.de",
        "google.es",
        "google.fr",
        "google.it",
        "google.nl",
    },
    "microsoft": {"microsoft.com"},
    "paypal": {"paypal.com"},
    "apple": {"apple.com"},
    "amazon": {
        "amazon.com",
        "amazon.ca",
        "amazon.co.jp",
        "amazon.co.uk",
        "amazon.com.au",
        "amazon.com.br",
        "amazon.com.mx",
        "amazon.de",
        "amazon.es",
        "amazon.fr",
        "amazon.in",
        "amazon.it",
        "amazon.nl",
    },
    "facebook": {"facebook.com"},
}

OFFICIAL_BRAND_DOMAINS = {
    domain for domains in PROTECTED_BRANDS.values() for domain in domains
}

# Domains excluded from keyword detection to reduce false positives
TRUSTED_DOMAINS = {"github.com"} | OFFICIAL_BRAND_DOMAINS

LOOKALIKE_CHAR_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
})

# Known URL shortener domains
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "tiny.cc",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
}


def check_https(parsed):
    """Flag URLs that do not use HTTPS."""
    if parsed.scheme != "https":
        return (WEIGHTS["no_https"], "Website does not use HTTPS")
    return None


def check_ip_address(parsed):
    """Flag URLs using a raw IPv4 or IPv6 address instead of a domain name."""
    hostname = parsed.hostname or ""
    if not hostname:
        return None
    try:
        ipaddress.ip_address(hostname)
        return (WEIGHTS["ip_address"], "URL uses an IP address instead of a domain")
    except ValueError:
        return None


def check_subdomains(parsed):
    """Flag URLs with excessive subdomain nesting (3+ subdomain labels)."""
    ext = _extract(parsed.hostname or "")
    if ext.subdomain and ext.subdomain.count(".") >= 2:
        return (WEIGHTS["many_subdomains"], "URL contains multiple subdomains")
    return None


def check_keywords(parsed):
    """Flag suspicious keyword tokens in domain, subdomain, path, or query."""
    ext = _extract(parsed.hostname or "")
    registered_domain = ext.top_domain_under_public_suffix.lower()
    if registered_domain in TRUSTED_DOMAINS:
        return None

    haystack = (
        f"{ext.subdomain} {registered_domain} {parsed.path} {parsed.query}".lower()
    )
    tokens = set(re.findall(r"[a-z0-9]+", haystack))
    found = [word for word in SUSPICIOUS_WORDS if word in tokens]
    if found:
        return (
            WEIGHTS["keywords"],
            "Suspicious keywords in URL: " + ", ".join(found),
        )
    return None


def check_at_symbol(parsed):
    """Flag literal '@' or percent-encoded '%40' in the URL authority/netloc."""
    netloc = parsed.netloc or ""
    if parsed.username is not None or "@" in netloc:
        return (WEIGHTS["at_symbol"], "URL contains an @ symbol")
    if "%40" in netloc.lower():
        return (
            WEIGHTS["at_symbol"],
            "URL contains an encoded @ (%40) in the authority",
        )
    return None


def check_long_url(raw_url):
    """Flag unusually long URLs (> 100 characters)."""
    if len(raw_url) > 100:
        return (WEIGHTS["long_url"], "URL is unusually long")
    return None


def check_punycode(parsed):
    """Flag punycode (xn--) or non-ASCII hostnames that may indicate homograph attacks."""
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None

    labels = hostname.split(".")
    if any(label.startswith("xn--") for label in labels) or any(
        ord(ch) > 127 for ch in hostname
    ):
        return (
            WEIGHTS["punycode"],
            "URL uses punycode or non-ASCII domain characters",
        )
    return None


def check_shortener(parsed):
    """Flag known URL shortener domains that hide the final destination."""
    ext = _extract(parsed.hostname or "")
    registered_domain = ext.top_domain_under_public_suffix.lower()
    if registered_domain in URL_SHORTENERS:
        return (
            WEIGHTS["shortener"],
            f"URL uses a known URL shortener ({registered_domain})",
        )
    return None


def _normalize_lookalike(token):
    """Normalize common digit/character substitutions for brand lookalike comparison."""
    return token.translate(LOOKALIKE_CHAR_MAP).replace("rn", "m")


def check_brand_impersonation(parsed):
    """Flag domains or subdomains that imitate protected brands."""
    ext = _extract(parsed.hostname or "")
    registered_domain = ext.top_domain_under_public_suffix.lower()
    if not registered_domain:
        return None

    if registered_domain in OFFICIAL_BRAND_DOMAINS:
        return None

    domain_tokens = re.findall(r"[a-z0-9]+", ext.domain.lower())
    subdomain_tokens = re.findall(r"[a-z0-9]+", ext.subdomain.lower())

    for brand in PROTECTED_BRANDS:
        if brand in domain_tokens:
            return (
                WEIGHTS["brand_impersonation"],
                f"Possible {brand.capitalize()} brand impersonation in registered domain ({registered_domain})",
            )

        for token in domain_tokens:
            if token != brand and _normalize_lookalike(token) == brand:
                return (
                    WEIGHTS["brand_impersonation"],
                    f"Possible {brand.capitalize()} brand impersonation using lookalike token '{token}' ({registered_domain})",
                )

        if brand in subdomain_tokens:
            return (
                WEIGHTS["brand_impersonation"],
                f"Possible {brand.capitalize()} brand impersonation in subdomain for unrelated domain ({registered_domain})",
            )

    return None

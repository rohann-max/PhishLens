import ipaddress
from urllib.parse import urlparse, urlunparse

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

ALLOWED_SCHEMES = {"http", "https"}
UNSUPPORTED_SCHEME_PREFIXES = (
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "mailto:",
    "ftp:",
)

RISK_THRESHOLDS = {
    "low_max": 24,
    "medium_max": 59,
}


def _is_valid_hostname(hostname: str) -> bool:
    """Validate that hostname is an IP address, localhost, or multi-label domain."""
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    if hostname == "localhost":
        return True

    if "." not in hostname or hostname.startswith(".") or hostname.endswith("."):
        return False

    labels = hostname.split(".")
    return all(bool(label) for label in labels)


def _rebuild_netloc(parsed) -> str:
    """Rebuild netloc with lowercased hostname while preserving userinfo and port."""
    hostname = (parsed.hostname or "").lower()
    if ":" in hostname and not hostname.startswith("["):
        host_part = f"[{hostname}]"
    else:
        host_part = hostname

    netloc = host_part
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"

    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo = f"{userinfo}:{parsed.password}"
        netloc = f"{userinfo}@{netloc}"

    return netloc


def normalize_url(url: str) -> tuple[str, object]:
    """Validate and normalize a URL string, defaulting missing schemes to http://."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL cannot contain whitespace")

    if "://" not in cleaned:
        if cleaned.lower().startswith(UNSUPPORTED_SCHEME_PREFIXES):
            raise ValueError("Unsupported URL scheme")
        candidate = f"http://{cleaned}"
    else:
        candidate = cleaned

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")

    if "\\" in parsed.netloc:
        raise ValueError("URL authority cannot contain backslashes")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc

    hostname = (parsed.hostname or "").lower()
    if not _is_valid_hostname(hostname):
        raise ValueError("URL must include a valid hostname")

    normalized_parsed = parsed._replace(
        scheme=scheme,
        netloc=_rebuild_netloc(parsed),
    )
    normalized_url = urlunparse(normalized_parsed)
    return normalized_url, normalized_parsed


def get_risk_level(score: int) -> str:
    """Map a 0-100 risk score to Low, Medium, or High."""
    if score <= RISK_THRESHOLDS["low_max"]:
        return "Low"
    if score <= RISK_THRESHOLDS["medium_max"]:
        return "Medium"
    return "High"


def analyze_url(url: str) -> dict:
    """Analyze a URL using heuristic checks and return risk score, level, and warnings."""
    normalized_url, parsed = normalize_url(url)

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

    risk_score = 0
    warnings = []
    for result in checks:
        if result is not None:
            weight, message = result
            risk_score += weight
            warnings.append(message)

    risk_score = min(100, risk_score)
    return {
        "url": url,
        "normalized_url": normalized_url,
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "warnings": warnings,
    }


if __name__ == "__main__":
    test_urls = [
        "https://accounts.google.com",
        "https://login.verify.account.example.com",
        "http://192.168.1.1/login",
    ]
    for test_url in test_urls:
        print(analyze_url(test_url))
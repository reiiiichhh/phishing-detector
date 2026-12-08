import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "account", "secure", "update", "password", "bank", "confirm"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"]


def normalize_url(url):
    """Add https:// if the user typed only a domain."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    return url


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url(url):
    """Check a URL and return a dictionary with score, level and warnings."""
    url = normalize_url(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    score = 0
    warnings = []

    if parsed.scheme != "https":
        score += 1
        warnings.append("The site does not use HTTPS.")

    if is_ip(host):
        score += 2
        warnings.append("An IP address is used instead of a domain name.")

    if host in SHORTENERS:
        score += 1
        warnings.append("This is a shortened link, so the real destination is hidden.")

    if len(url) > 75:
        score += 1
        warnings.append("The URL is unusually long.")

    if "@" in url:
        score += 2
        warnings.append("The URL contains '@', which can hide the real address.")

    if host.count("-") >= 2:
        score += 1
        warnings.append("The domain has many hyphens.")

    if not is_ip(host) and host.count(".") >= 3:
        score += 1
        warnings.append("The domain has many subdomains.")

    if "xn--" in host:
        score += 2
        warnings.append("The domain uses lookalike (punycode) characters.")

    found = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if found:
        score += min(len(found), 2)
        warnings.append("Suspicious words found: " + ", ".join(found) + ".")

    if score >= 4:
        level, label = "high", "High risk"
    elif score >= 2:
        level, label = "medium", "Suspicious"
    else:
        level, label = "low", "Low risk"

    return {"url": url, "score": score, "level": level, "label": label, "warnings": warnings}


if __name__ == "__main__":
    # Terminal mode: python3 main.py
    result = analyze_url(input("Enter a URL to analyze: "))
    print(result["label"], "- score", result["score"])
    for w in result["warnings"]:
        print("[!]", w)

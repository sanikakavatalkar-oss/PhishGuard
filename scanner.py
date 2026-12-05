
import re
import ipaddress
from urllib.parse import urlparse, unquote

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update", "secure",
    "banking", "password", "signin", "confirm",
    "wallet", "credential", "authenticate", "payment"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "shorturl.at", "rebrand.ly"
]



def analyze_url(url):
    """
    Analyze a URL using heuristic-based phishing indicators.
    No website is visited and no external API is used.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please enter a valid URL.")

    url = url.strip()

    if len(url) > 2048:
        raise ValueError("URL is too long. Maximum length is 2048 characters.")

    # Add scheme if user enters a domain without one
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    try:
        parsed = urlparse(url)
    except ValueError:
        raise ValueError("Invalid URL format.")

    if parsed.scheme.lower() not in ["http", "https"]:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    # Extract and validate hostname
    try:
        hostname = parsed.hostname
    except ValueError:
        raise ValueError("Invalid hostname format.")

    if not hostname:
        raise ValueError("Invalid URL: hostname not found.")

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Invalid hostname.")

    # Validate IP addresses and domain names
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:
        try:
            hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid international domain name.")

        labels = hostname.split(".")

        if len(hostname) > 253 or any(
            not label or
            len(label) > 63 or
            not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label
            )
            for label in labels
        ):
            raise ValueError("Invalid hostname structure.")

    score = 0
    findings = []

    # Helper function to record security indicators
    def add_finding(name, description, points, severity):
        nonlocal score
        score += points

        findings.append({
            "indicator": name,
            "description": description,
            "points": points,
            "severity": severity
        })

    # 1. URL length
    if len(url) > 100:
        add_finding(
            "Unusually long URL",
            "Long URLs can hide suspicious destinations.",
            10, "Medium"
        )

    # 2. IP address instead of domain
    if is_ip:
        add_finding(
            "IP-based hostname",
            "The URL uses an IP address instead of a domain name.",
            25, "High"
        )

    # 3. HTTPS check
    if parsed.scheme.lower() != "https":
        add_finding(
            "HTTPS not enabled",
            "The URL uses HTTP rather than encrypted HTTPS.",
            10, "Medium"
        )

    # 4. Suspicious keywords
    decoded_url = unquote(url).lower()

    found_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if re.search(
            r"(?<![a-z0-9])" + re.escape(word) +
            r"(?![a-z0-9])",
            decoded_url
        )
    ]

    if found_keywords:
        add_finding(
            "Suspicious keywords",
            "Found: " + ", ".join(found_keywords),
            min(20, len(found_keywords) * 5),
            "Medium"
        )

    # 5. Excessive subdomains
    domain_parts = hostname.split(".")

    if not is_ip and len(domain_parts) >= 5:
        add_finding(
            "Excessive subdomains",
            "The hostname contains multiple subdomain levels.",
            15, "High"
        )

    # 6. URL shortening service
    if any(
        hostname == shortener or
        hostname.endswith("." + shortener)
        for shortener in SHORTENERS
    ):
        add_finding(
            "URL shortener detected",
            "Shortened URLs can conceal the final destination.",
            20, "Medium"
        )

    # 7. @ symbol
    if "@" in parsed.netloc:
        add_finding(
            "At-symbol detected",
            "The URL contains an @ symbol, which can obscure the actual host.",
            20, "High"
        )

    # 8. Suspicious hyphen usage
    if hostname.count("-") >= 3:
        add_finding(
            "Multiple hyphens",
            "The hostname contains several hyphens.",
            10, "Medium"
        )

    # 9. Punycode
    if "xn--" in hostname:
        add_finding(
            "Punycode hostname",
            "The hostname uses encoded international characters.",
            15, "High"
        )

    # 10. Encoded characters
    if re.search(r"%[0-9a-fA-F]{2}", url):
        add_finding(
            "Encoded URL characters",
            "The URL contains percent-encoded characters.",
            5, "Low"
        )

    # 11. Unusual port
    try:
        port = parsed.port

        if port is not None and port not in [80, 443]:
            add_finding(
                "Unusual port number",
                f"The URL uses port {port}.",
                10, "Medium"
            )

    except ValueError:
        raise ValueError("Invalid port number in URL.")

    # Calculate final risk score
    score = min(score, 100)

    if score >= 50:
        risk = "High"
    elif score >= 25:
        risk = "Medium"
    else:
        risk = "Low"

    # Default finding if no suspicious indicators are found
    if not findings:
        findings.append({
            "indicator": "No obvious suspicious indicators",
            "description": "The heuristic scanner did not identify any configured warning signs.",
            "points": 0,
            "severity": "Info"
        })

    return {
        "url": url,
        "hostname": hostname,
        "risk_score": score,
        "risk_level": risk,
        "findings": findings,
        "total_indicators": sum(
            1 for finding in findings
            if finding["points"] > 0
        )
    }


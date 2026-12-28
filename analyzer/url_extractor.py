"""URL extraction and static URL parsing (never opens or visits links)."""
import ipaddress
import re
from urllib.parse import urlparse

# Based on warning_signs.md regex guidance
URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

TRAILING_PUNCTUATION = ".,);:!?]}'\""


def is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a literal IPv4 or IPv6 address."""
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def extract_urls(text: str) -> list[dict]:
    """Extract and statically parse all HTTP/HTTPS URLs from text."""
    if not text:
        return []

    raw_matches = URL_REGEX.findall(text)
    seen = set()
    results = []

    for match in raw_matches:
        url = match.rstrip(TRAILING_PUNCTUATION)
        if not url or url in seen:
            continue
        seen.add(url)

        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        scheme = (parsed.scheme or "").lower()
        port = None
        port_error = False
        try:
            port = parsed.port
        except ValueError:
            port_error = True

        path_lower = (parsed.path or "").lower()
        has_userinfo = "@" in (parsed.netloc or "")
        ip_based = is_ip_address(hostname)
        non_standard_port = bool(port and port not in (80, 443))

        results.append({
            "url": url,
            "scheme": scheme,
            "hostname": hostname,
            "port": port,
            "port_error": port_error,
            "path": parsed.path or "",
            "query": parsed.query or "",
            "is_ip": ip_based,
            "non_standard_port": non_standard_port,
            "has_userinfo": has_userinfo,
            "is_http_login": (
                scheme == "http"
                and any(k in path_lower for k in ("login", "signin", "verify", "secure", "account", "password", "refund", "pay", "unlock"))
            ),
        })

    return results

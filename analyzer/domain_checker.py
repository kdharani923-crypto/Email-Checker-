"""Domain analysis, official brand lookup, shortener and lookalike detection."""
from difflib import SequenceMatcher
from pathlib import Path
import re

from config import BRANDS_FILE

# Simplified common multi-part suffixes noted in warning_signs.md
MULTI_PART_SUFFIXES = {
    "co.in", "ac.in", "edu.in", "gov.in", "net.in", "org.in",
    "co.uk", "ac.uk", "org.uk", "gov.uk",
    "com.au", "net.au", "org.au",
}


def load_brands_and_shorteners(file_path: Path = BRANDS_FILE) -> dict:
    """Load fictional brands (name -> official domain) and link shorteners from file."""
    brands: dict[str, str] = {}
    shorteners: set[str] = set()

    if not Path(file_path).exists():
        return {"brands": brands, "shorteners": shorteners}

    with open(file_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "|" in line:
                name, domain = line.split("|", 1)
                brands[name.strip().lower()] = domain.strip().lower()
            else:
                shorteners.add(line.lower())

    return {"brands": brands, "shorteners": shorteners}


def get_registered_domain(hostname: str) -> str:
    """Extract the registered domain from a hostname.

    Uses the last two labels for standard TLDs (e.g. .example, .com) and the last
    three labels for common multi-part suffixes (e.g. .co.in, .ac.in).
    """
    if not hostname:
        return ""
    host = hostname.strip(".").lower()
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_official_domain(hostname: str, official_domain: str) -> bool:
    """Return True if hostname is the official domain or a valid subdomain of it."""
    if not hostname or not official_domain:
        return False
    host = hostname.strip(".").lower()
    official = official_domain.strip(".").lower()
    return host == official or host.endswith("." + official)


def is_shortener(hostname: str, shorteners: set[str]) -> bool:
    """Return True if hostname matches a known link shortener."""
    if not hostname:
        return False
    reg = get_registered_domain(hostname)
    return hostname in shorteners or reg in shorteners


def normalize_homoglyphs(text: str) -> str:
    """Normalize common visual lookalike substitutions."""
    t = text.lower()
    t = t.replace("rn", "m")
    t = t.replace("vv", "w")
    t = t.replace("0", "o")
    t = t.replace("1", "l")
    t = t.replace("3", "e")
    t = t.replace("5", "s")
    t = t.replace("@", "a")
    t = t.replace("$", "s")
    return t


def analyze_domain_against_brands(hostname: str, brands: dict[str, str]) -> dict:
    """Inspect a hostname for official ownership, brand-in-subdomain, lookalike, or impersonation."""
    host = (hostname or "").strip(".").lower()
    registered = get_registered_domain(host)

    result = {
        "hostname": host,
        "registered_domain": registered,
        "matched_official_brand": None,
        "is_official": False,
        "brand_in_subdomain": None,
        "lookalike_of": None,
        "lookalike_reason": None,
        "impersonated_brand": None,
        "impersonation_reason": None,
    }

    if not host:
        return result

    # 1. Check if hostname legitimately belongs to an official brand domain
    for brand, official in brands.items():
        if is_official_domain(host, official):
            result["matched_official_brand"] = brand
            result["is_official"] = True
            return result

    # Separate subdomain labels from the registered domain label
    reg_labels = registered.split(".")
    reg_main = reg_labels[0] if reg_labels else ""
    reg_main_norm = normalize_homoglyphs(reg_main)
    subdomain_part = host[: -(len(registered) + 1)] if host.endswith("." + registered) else ""

    for brand, official in brands.items():
        official_main = official.split(".")[0]

        # 2. Brand (or full official domain) embedded inside a subdomain of another domain
        if subdomain_part and (brand in subdomain_part or official in subdomain_part):
            result["brand_in_subdomain"] = brand
            result["impersonation_reason"] = (
                f"Brand '{brand}' appears in the subdomain '{subdomain_part}', "
                f"but the real registered domain is '{registered}' (official: '{official}')."
            )
            return result

        # 3. Homoglyph lookalike check on the main registered label (e.g. examp1ebank, cloudb0x, greenfie1d)
        if reg_main != official_main and reg_main_norm == official_main:
            result["lookalike_of"] = brand
            result["lookalike_reason"] = (
                f"Domain '{registered}' visually mimics '{official}' using character substitution."
            )
            return result

        # Check hyphen-split tokens for homoglyph lookalikes (e.g. cloudb0x-support.example)
        tokens = [tok for tok in re.split(r"[-_]", reg_main) if tok]
        for tok in tokens:
            tok_norm = normalize_homoglyphs(tok)
            if tok != official_main and tok_norm == official_main:
                result["lookalike_of"] = brand
                result["lookalike_reason"] = (
                    f"Domain '{registered}' contains lookalike label '{tok}' mimicking '{brand}' (official: '{official}')."
                )
                return result

        # 4. SequenceMatcher similarity lookalike (warning_signs.md: ratio > 0.8 and not equal)
        ratio = SequenceMatcher(None, reg_main, official_main).ratio()
        if reg_main != official_main and ratio > 0.8:
            result["lookalike_of"] = brand
            result["lookalike_reason"] = (
                f"Domain '{registered}' is highly similar ({ratio:.0%}) to official domain '{official}'."
            )
            return result

        # 5. Brand name inside an unofficial registered domain (e.g. quickpay-verify.example, examplebank-kyc.example)
        if brand in reg_main and reg_main != official_main:
            result["impersonated_brand"] = brand
            result["impersonation_reason"] = (
                f"Domain '{registered}' includes brand '{brand}' with extra words, "
                f"not the official domain '{official}'."
            )
            return result

    return result

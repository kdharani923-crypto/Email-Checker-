"""Rule-based email threat and warning-sign detector guided by warning_signs.md."""
from pathlib import Path
import re

from .domain_checker import (
    analyze_domain_against_brands,
    get_registered_domain,
    is_official_domain,
    is_shortener,
)
from .url_extractor import extract_urls

# Risky attachment extensions from warning_signs.md
RISKY_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm",
    ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
    ".js", ".jse", ".scr", ".hta", ".iso", ".img", ".html", ".htm",
}

# Benign / common safe extensions (still warned if accompanied by other threats)
BENIGN_EXTENSIONS = {".pdf", ".ics", ".txt", ".png", ".jpg", ".jpeg", ".csv", ".docx", ".xlsx"}

# Patterns indicating a defensive warning (e.g., "We will never ask for your OTP or password")
NEGATION_PATTERNS = re.compile(
    r"\b(never ask|will not ask|won't ask|do not share|don't share|never share|"
    r"no action (is )?needed|if this was you|was changed today)\b",
    re.IGNORECASE,
)

# Check patterns
URGENT_PATTERNS = [
    r"\bimmediately\b",
    r"\burgent\b",
    r"\bwithin 24 hours?\b",
    r"\bfinal notice\b",
    r"\baction required\b",
    r"\bright now\b",
    r"\breply now\b",
    r"\blogin now\b",
    r"\bupdate .+ now\b",
    r"\bavoid a penalty\b",
    r"\blimited seats\b",
    r"\bwill be blocked today\b",
    r"\bwill be deleted\b",
    r"\bwill be closed\b",
    r"\bpermanent lockout\b",
]

THREAT_PATTERNS = [
    r"\baccount (is |has been |will be )?(suspended|locked|blocked|closed|terminated)\b",
    r"\bdebit card (is |has been )?(suspended|locked|blocked)\b",
    r"\bfiles will be deleted\b",
    r"\boverdue\b",
    r"\bpenalty\b",
    r"\bpermanent lockout\b",
    r"\bdisabled\b",
    r"\baccount suspended\b",
]

SECRET_REQUEST_PATTERNS = [
    r"\b(enter|submit|confirm|verify|send|reply with|provide|share|give)\b.{0,35}\b(password|otp|pin|upi pin|cvv|card details|card number|bank account number|ifsc|username)\b",
    r"\b(password|otp|upi pin|cvv)\b.{0,20}\b(required|here|below|to claim|to verify)\b",
    r"\bcard details\b",
    r"\bbank account number\b",
    r"\bifsc\b",
    r"\bupi pin\b",
]

KYC_PATTERNS = [
    r"\bkyc\b.{0,40}\b(pending|update|expired|blocked|required|verify)\b",
    r"\bupdate your kyc\b",
]

FINANCIAL_PATTERNS = [
    r"\bpay (the |a )?(rs\.?|inr|\$|usd|eur)?\s*\d+",
    r"\bredelivery fee\b",
    r"\binvoice (is )?overdue\b",
    r"\brefund approved\b",
    r"\bsmall deposit\b",
    r"\bwire transfer\b",
    r"\bprocessing fee\b",
]

GIFT_CARD_PATTERNS = [
    r"\bgift cards?\b.{0,80}\b(codes?|buy|purchase|send|redemption)\b",
    r"\bbuy\b.{0,30}\bgift cards?\b",
    r"\b(redemption|voucher) codes?\b",
    r"\b(stuck in a|in a) (board )?meeting\b.{0,60}\bcannot (talk|take calls)\b",
]

TOO_GOOD_PATTERNS = [
    r"\bcongratulations\b",
    r"\bcashback\b",
    r"\byou (have )?won\b",
    r"\bfestival reward\b",
    r"\bearn (rs\.?|inr|\$|usd)?\s*[\d,]+\s*(a day|per day|daily)\b",
    r"\binstant (rs\.?|inr|\$)?\s*[\d,]+\s*bonus\b",
    r"\bclaim your prize\b",
]

TASK_SCAM_PATTERNS = [
    r"\bwork from home\b.{0,60}\bearn\b",
    r"\bliking videos\b",
    r"\bsmall deposit to start\b",
    r"\beasy money\b",
]

VERIFICATION_PATTERNS = [
    r"\bverify (your )?account\b",
    r"\baccount verification (is )?required\b",
    r"\bverify immediately\b",
    r"\bunusual (activity|sign-?in)\b",
    r"\bconfirm your (password|identity|account|card)\b",
    r"\blogin now to keep\b",
]

MACRO_PATTERNS = [
    r"\benable macros?\b",
    r"\benable editing\b",
    r"\benable content\b",
]

RISKY_ATTACHMENT_MENTION = re.compile(
    r"\b[\w\-]+\.(zip|rar|7z|docm|xlsm|pptm|exe|msi|bat|cmd|ps1|vbs|js|scr|hta|iso|html)\b",
    re.IGNORECASE,
)


def _match_any(patterns: list[str], text: str) -> list[str]:
    hits = []
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            snippet = m.group(0).strip()
            if snippet not in hits:
                hits.append(snippet)
    return hits


def _filter_defensive_sentences(text: str) -> str:
    """Remove sentences that explicitly warn users NOT to share secrets."""
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    kept = []
    for s in sentences:
        if NEGATION_PATTERNS.search(s):
            continue
        kept.append(s)
    return " ".join(kept)


def detect_risks(parsed: dict, brands_data: dict) -> dict:
    """Execute all 12 security checks and return structured findings."""
    brands = brands_data.get("brands", {})
    shorteners = brands_data.get("shorteners", set())

    sender_domain = parsed.get("sender_domain", "")
    sender_name = parsed.get("sender_name", "")
    subject = parsed.get("subject", "")
    body = parsed.get("body", "")
    attachment = parsed.get("attachment", "")
    combined_text = parsed.get("combined_text", "")
    filtered_text = _filter_defensive_sentences(combined_text)

    findings = []

    def add_finding(rule_key: str, title: str, category: str, severity: str, detail: str, evidence: str = ""):
        findings.append({
            "rule_key": rule_key,
            "title": title,
            "category": category,
            "severity": severity,
            "detail": detail,
            "evidence": evidence,
        })

    # --- Sender domain analysis ---
    sender_info = analyze_domain_against_brands(sender_domain, brands)
    sender_registered = sender_info["registered_domain"]
    sender_is_official = sender_info["is_official"]

    if sender_info["lookalike_of"]:
        add_finding(
            "lookalike_domain",
            "Lookalike Sender Domain",
            "Domain Analysis",
            "high",
            sender_info["lookalike_reason"],
            sender_domain,
        )
    elif sender_info["brand_in_subdomain"]:
        add_finding(
            "brand_in_subdomain",
            "Brand Placed in Subdomain (Sender)",
            "Domain Analysis",
            "high",
            sender_info["impersonation_reason"],
            sender_domain,
        )
    elif sender_info["impersonated_brand"]:
        add_finding(
            "brand_impersonation_domain",
            "Brand Impersonation in Sender Domain",
            "Domain Analysis",
            "high",
            sender_info["impersonation_reason"],
            sender_domain,
        )

    # Display name brand mismatch
    if sender_name and sender_domain:
        name_lower = sender_name.lower()
        for brand, official in brands.items():
            if brand in name_lower and not is_official_domain(sender_domain, official):
                add_finding(
                    "display_name_brand_mismatch",
                    "Sender Display Name Mismatch",
                    "Domain Analysis",
                    "medium",
                    f"Display name mentions '{brand}', but sender domain '{sender_domain}' is not the official domain '{official}'.",
                    f"{sender_name} <{parsed.get('sender_email', '')}>",
                )
                break

    # --- URL extraction & inspection ---
    urls = extract_urls(combined_text)
    url_reports = []
    suspicious_url_count = 0
    link_domains_mismatch = []
    shortener_hits = []
    ip_hits = []
    lookalike_urls = []

    for u in urls:
        host = u["hostname"]
        dom_info = analyze_domain_against_brands(host, brands)
        shortened = is_shortener(host, shorteners)
        flags = []

        if shortened:
            flags.append("Link Shortener")
            shortener_hits.append(u["url"])
            suspicious_url_count += 1
            add_finding(
                "url_shortener",
                "Shortened URL Detected",
                "Link Analysis",
                "medium",
                f"Uses link shortener '{host}', which hides the true destination URL.",
                u["url"],
            )

        if u["is_ip"]:
            flags.append("Raw IP URL")
            ip_hits.append(u["url"])
            suspicious_url_count += 1
            add_finding(
                "raw_ip_url",
                "Raw IP Address URL",
                "Link Analysis",
                "high",
                f"Link points directly to raw IP address '{host}' instead of a trusted domain name.",
                u["url"],
            )
            if u["non_standard_port"]:
                flags.append(f"Non-standard port ({u['port']})")
                add_finding(
                    "raw_ip_port_bonus",
                    "Unusual Port on IP URL",
                    "Link Analysis",
                    "medium",
                    f"URL connects over non-standard port {u['port']}.",
                    u["url"],
                )

        if u["has_userinfo"] or u["port_error"]:
            flags.append("Misleading URL Structure")
            suspicious_url_count += 1
            add_finding(
                "misleading_url_pattern",
                "Misleading URL Structure",
                "Link Analysis",
                "high",
                "URL uses confusing userinfo ('@') or malformed authority components to disguise the true host.",
                u["url"],
            )

        if dom_info["lookalike_of"]:
            flags.append(f"Lookalike of {dom_info['lookalike_of']}")
            lookalike_urls.append(dom_info["lookalike_reason"])
            suspicious_url_count += 1
            if not any(f["rule_key"] == "lookalike_domain" and f["evidence"] == host for f in findings):
                add_finding(
                    "lookalike_domain",
                    "Lookalike URL Domain",
                    "Domain Analysis",
                    "high",
                    dom_info["lookalike_reason"],
                    u["url"],
                )
        elif dom_info["brand_in_subdomain"]:
            flags.append(f"Brand in subdomain ({dom_info['brand_in_subdomain']})")
            suspicious_url_count += 1
            if not any(f["rule_key"] == "brand_in_subdomain" and dom_info["brand_in_subdomain"] in f["detail"] for f in findings):
                add_finding(
                    "brand_in_subdomain",
                    "Brand Placed in Subdomain (URL)",
                    "Domain Analysis",
                    "high",
                    dom_info["impersonation_reason"],
                    u["url"],
                )
        elif dom_info["impersonated_brand"]:
            flags.append(f"Impersonates {dom_info['impersonated_brand']}")
            suspicious_url_count += 1
            if not any(f["rule_key"] == "brand_impersonation_domain" and dom_info["impersonated_brand"] in f["detail"] for f in findings):
                add_finding(
                    "brand_impersonation_domain",
                    "Brand Impersonation in URL",
                    "Domain Analysis",
                    "high",
                    dom_info["impersonation_reason"],
                    u["url"],
                )

        if u["is_http_login"] and not dom_info["is_official"]:
            flags.append("Insecure HTTP Login/Payment Link")
            add_finding(
                "http_insecure_login",
                "Insecure HTTP Link",
                "Link Analysis",
                "medium",
                "Sensitive-looking URL uses unencrypted HTTP instead of HTTPS.",
                u["url"],
            )

        # Sender vs link domain mismatch (ignore shorteners/IPs already flagged separately)
        if (
            sender_registered
            and dom_info["registered_domain"]
            and not shortened
            and not u["is_ip"]
            and sender_registered != dom_info["registered_domain"]
        ):
            link_domains_mismatch.append((sender_registered, dom_info["registered_domain"], u["url"]))

        url_reports.append({
            **u,
            "registered_domain": dom_info["registered_domain"],
            "is_official": dom_info["is_official"],
            "matched_brand": dom_info["matched_official_brand"],
            "is_shortener": shortened,
            "flags": flags,
            "is_suspicious": len(flags) > 0,
        })

    if link_domains_mismatch:
        s_reg, l_reg, example_url = link_domains_mismatch[0]
        add_finding(
            "sender_domain_mismatch",
            "Sender and Link Domain Mismatch",
            "Domain Analysis",
            "medium",
            f"Sender domain is '{s_reg}', but embedded link points to '{l_reg}'.",
            example_url,
        )

    if suspicious_url_count >= 2:
        add_finding(
            "multiple_suspicious_links",
            "Multiple Suspicious Links",
            "Link Analysis",
            "medium",
            f"Detected {suspicious_url_count} suspicious URLs inside this email.",
            f"{suspicious_url_count} flagged links",
        )

    # --- Content-based checks ---
    # 1. Urgent / threatening language
    urgent_hits = _match_any(URGENT_PATTERNS, filtered_text)
    if urgent_hits:
        add_finding(
            "urgent_language",
            "Urgent or Pressuring Language",
            "Content Analysis",
            "medium",
            "Uses urgency or pressure tactics designed to stop careful verification.",
            ", ".join(urgent_hits[:3]),
        )

    threat_hits = _match_any(THREAT_PATTERNS, filtered_text)
    if threat_hits:
        add_finding(
            "account_threat",
            "Account Threat or Penalty Warning",
            "Content Analysis",
            "high",
            "Threatens account suspension, lockout, deletion, or penalties.",
            ", ".join(threat_hits[:3]),
        )

    # 2. Requests for passwords or sensitive information (negation-aware)
    secret_hits = _match_any(SECRET_REQUEST_PATTERNS, filtered_text)
    if secret_hits:
        add_finding(
            "secret_request",
            "Request for Password or Sensitive Data",
            "Credential Harvesting",
            "high",
            "Requests confidential credentials or financial secrets. Legitimate organizations never ask for these by email.",
            ", ".join(secret_hits[:3]),
        )

    kyc_hits = _match_any(KYC_PATTERNS, filtered_text)
    if kyc_hits:
        add_finding(
            "kyc_scam",
            "Suspicious KYC Update Request",
            "Credential Harvesting",
            "high",
            "Claims KYC is pending or expired and pressures the recipient to update it.",
            ", ".join(kyc_hits[:2]),
        )

    # 3. Suspicious attachments or references
    attachment_risk = False
    if attachment:
        ext = Path(attachment).suffix.lower()
        if ext in RISKY_EXTENSIONS:
            attachment_risk = True
            add_finding(
                "risky_attachment",
                "Risky Attachment File Type",
                "Attachment Analysis",
                "high",
                f"Attachment '{attachment}' uses potentially dangerous extension '{ext}' that can carry malware or macros.",
                attachment,
            )
    else:
        mentioned = RISKY_ATTACHMENT_MENTION.findall(combined_text)
        if mentioned:
            attachment_risk = True
            add_finding(
                "risky_attachment",
                "Risky Attachment Mentioned",
                "Attachment Analysis",
                "high",
                f"Email references a potentially risky file type (.{mentioned[0].lower()}).",
                mentioned[0],
            )

    macro_hits = _match_any(MACRO_PATTERNS, combined_text)
    if macro_hits:
        add_finding(
            "macro_instruction",
            "Instruction to Enable Macros",
            "Attachment Analysis",
            "high",
            "Asks the reader to enable macros or editing—a classic malware delivery technique.",
            ", ".join(macro_hits[:2]),
        )

    # 4. Unexpected financial or account-related requests
    financial_hits = _match_any(FINANCIAL_PATTERNS, filtered_text)
    if financial_hits and not sender_is_official:
        add_finding(
            "financial_request",
            "Unexpected Financial Request",
            "Social Engineering",
            "medium",
            "Requests payment, fee, deposit, or refund-related banking action from an unverified sender.",
            ", ".join(financial_hits[:3]),
        )

    # Gift card scam (catches subtle scams like #23 and #S10 without links!)
    gift_hits = _match_any(GIFT_CARD_PATTERNS, combined_text)
    if gift_hits:
        add_finding(
            "gift_card_scam",
            "Potential Gift Card Scam",
            "Social Engineering",
            "high",
            "Asks the recipient to purchase gift cards or send redemption codes—a common impersonation scam even without links.",
            ", ".join(gift_hits[:3]),
        )

    # Too good to be true / prize bait
    prize_hits = _match_any(TOO_GOOD_PATTERNS, combined_text)
    if prize_hits:
        add_finding(
            "too_good_to_be_true",
            "Too-Good-To-Be-True Offer or Prize",
            "Social Engineering",
            "medium",
            "Promises unrealistic cashback, prizes, bonuses, or daily earnings used as bait.",
            ", ".join(prize_hits[:3]),
        )

    task_hits = _match_any(TASK_SCAM_PATTERNS, combined_text)
    if task_hits:
        add_finding(
            "task_scam",
            "Potential Work-From-Home / Task Scam",
            "Social Engineering",
            "high",
            "Combines easy-money job promises with upfront deposits or simple repetitive tasks.",
            ", ".join(task_hits[:3]),
        )

    # 12. Unexpected account verification requests
    verify_hits = _match_any(VERIFICATION_PATTERNS, filtered_text)
    if verify_hits and not sender_is_official:
        add_finding(
            "unexpected_verification",
            "Unexpected Account Verification Request",
            "Credential Harvesting",
            "medium",
            "Asks to verify account details or respond to unusual sign-in activity from a non-official domain.",
            ", ".join(verify_hits[:3]),
        )

    return {
        "findings": findings,
        "urls": url_reports,
        "sender_info": sender_info,
        "shortener_hits": shortener_hits,
        "ip_hits": ip_hits,
        "lookalike_warnings": (
            ([sender_info["lookalike_reason"]] if sender_info.get("lookalike_reason") else [])
            + lookalike_urls
        ),
        "attachment_risk": attachment_risk,
    }

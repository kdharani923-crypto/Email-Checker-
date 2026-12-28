"""Modular rule-based Email Risk Analyzer package."""
from .email_parser import parse_email_input
from .domain_checker import load_brands_and_shorteners
from .risk_detector import detect_risks
from .risk_scoring import score_findings


def analyze_email(
    sender_email: str = "",
    sender_name: str = "",
    subject: str = "",
    body: str = "",
    attachment: str = "",
    raw_email: str = "",
) -> dict:
    """Run the full rule-based security analysis pipeline on an email."""
    parsed = parse_email_input(
        sender_email=sender_email,
        sender_name=sender_name,
        subject=subject,
        body=body,
        attachment=attachment,
        raw_email=raw_email,
    )
    brands_data = load_brands_and_shorteners()
    detection = detect_risks(parsed, brands_data)
    result = score_findings(parsed, detection)
    return result


__all__ = [
    "analyze_email",
    "parse_email_input",
    "load_brands_and_shorteners",
    "detect_risks",
    "score_findings",
]

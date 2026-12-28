"""Transparent configurable risk scoring and classification."""
from config import MAX_RISK_SCORE, RISK_THRESHOLDS, RULE_WEIGHTS


def classify_score(score: int) -> tuple[str, str]:
    """Return (display_label, evaluate_py_label) for a 0-100 risk score."""
    if score <= RISK_THRESHOLDS["safe_max"]:
        return "SAFE", "Low"
    if score <= RISK_THRESHOLDS["suspicious_max"]:
        return "SUSPICIOUS", "Medium"
    return "HIGH RISK", "High"


def recommended_action_for(label: str, findings: list[dict]) -> str:
    """Provide a practical, cautious recommendation based on classification."""
    if label == "HIGH RISK":
        return (
            "Do NOT click any links, open attachments, reply, or share personal/financial details. "
            "Report this email to your IT/security team and verify any claim only by typing the official website address directly into your browser."
        )
    if label == "SUSPICIOUS":
        return (
            "Treat this email with caution. Do not click embedded links or provide credentials. "
            "Verify the sender independently using an official phone number, app, or website you already trust."
        )
    # Important requirement: do not claim an email is guaranteed safe merely because no warning signs were found
    return (
        "No major rule-based warning signs were triggered, which indicates lower risk—not a guarantee of safety. "
        "Always remain cautious with unexpected attachments, payment requests, or unfamiliar senders."
    )


def score_findings(parsed: dict, detection: dict) -> dict:
    """Compute weighted risk score (0-100), deduplicating identical rule keys per email."""
    findings = detection.get("findings", [])
    total_score = 0
    scored_findings = []
    seen_rules = set()

    for item in findings:
        key = item["rule_key"]
        weight = RULE_WEIGHTS.get(key, 10)
        # Avoid runaway duplicate stacking of the exact same rule
        applied_points = weight if key not in seen_rules else max(5, weight // 3)
        seen_rules.add(key)
        total_score += applied_points
        scored_findings.append({**item, "points": applied_points})

    final_score = min(MAX_RISK_SCORE, total_score)
    classification, eval_label = classify_score(final_score)

    if not scored_findings:
        summary_explanation = (
            "No known rule-based phishing warning signs were detected in this message. "
            "Remember: a low risk score is an indication, not proof that an email is completely safe."
        )
    else:
        top_titles = ", ".join(dict.fromkeys(f["title"] for f in scored_findings[:4]))
        summary_explanation = (
            f"Classified as {classification} (score {final_score}/100) based on "
            f"{len(scored_findings)} triggered security rule(s): {top_titles}."
        )

    return {
        "is_empty": parsed.get("is_empty", False),
        "score": final_score,
        "raw_score": total_score,
        "classification": classification,
        "eval_label": eval_label,
        "summary_explanation": summary_explanation,
        "recommended_action": recommended_action_for(classification, scored_findings),
        "findings": scored_findings,
        "urls": detection.get("urls", []),
        "sender_info": detection.get("sender_info", {}),
        "shortener_hits": detection.get("shortener_hits", []),
        "ip_hits": detection.get("ip_hits", []),
        "lookalike_warnings": detection.get("lookalike_warnings", []),
        "thresholds": RISK_THRESHOLDS,
        "email_meta": {
            "sender_name": parsed.get("sender_name", ""),
            "sender_email": parsed.get("sender_email", ""),
            "sender_domain": parsed.get("sender_domain", ""),
            "subject": parsed.get("subject", ""),
            "attachment": parsed.get("attachment", ""),
        },
    }

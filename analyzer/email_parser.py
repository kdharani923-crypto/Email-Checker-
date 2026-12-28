"""Email parsing utilities using Python's standard email library.

Treats all input as untrusted plain text. Never executes HTML, scripts, or attachments.
"""
from email import policy
from email.parser import Parser
from email.utils import parseaddr
import re

from config import MAX_INPUT_LENGTH


def _sanitize_text(value: str, max_len: int = MAX_INPUT_LENGTH) -> str:
    """Safely coerce to string, strip null bytes, and enforce max length."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    return text[:max_len].strip()


def extract_domain_from_sender(sender: str) -> str:
    """Extract lowercase hostname/domain from an email address or bare domain."""
    sender = _sanitize_text(sender, 512).lower()
    if not sender:
        return ""
    _, addr = parseaddr(sender)
    candidate = addr.strip().lower() if addr else sender
    if "@" in candidate:
        return candidate.rsplit("@", 1)[-1].strip(" <>.,;:\"'")
    # Handle bare domains like 'greenfield.example' or 'alerts.examplebank.example'
    cleaned = candidate.strip(" <>.,;:\"'")
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", cleaned):
        return cleaned
    return ""


def parse_raw_email(raw_text: str) -> dict:
    """Parse a full pasted email (RFC 822 headers + body) into structured fields."""
    raw_text = _sanitize_text(raw_text)
    if not raw_text:
        return {"sender_name": "", "sender_email": "", "subject": "", "body": "", "attachment": ""}

    # Try standard RFC 822 parser if headers appear present
    has_headers = bool(re.match(r"^(From|To|Subject|Date|Reply-To|Return-Path)\s*:", raw_text, re.IGNORECASE | re.MULTILINE))
    if has_headers:
        msg = Parser(policy=policy.default).parsestr(raw_text)
        from_header = msg.get("From", "")
        disp_name, addr = parseaddr(from_header)
        subject = msg.get("Subject", "")
        attachment = msg.get("Attachment", "") or msg.get("X-Attachment", "")

        body_parts = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                cdisp = str(part.get("Content-Disposition", ""))
                fname = part.get_filename()
                if fname and not attachment:
                    attachment = fname
                elif ctype == "text/plain" and "attachment" not in cdisp:
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_parts.append(payload.decode("utf-8", errors="replace"))
        else:
            try:
                content = msg.get_content()
                body_parts.append(content if isinstance(content, str) else str(content))
            except Exception:
                body_parts.append(raw_text)

        return {
            "sender_name": _sanitize_text(disp_name, 256),
            "sender_email": _sanitize_text(addr or from_header, 320),
            "subject": _sanitize_text(subject, 512),
            "body": _sanitize_text("\n".join(body_parts)),
            "attachment": _sanitize_text(attachment, 256),
        }

    # No recognizable headers: treat entire pasted text as body
    return {
        "sender_name": "",
        "sender_email": "",
        "subject": "",
        "body": raw_text,
        "attachment": "",
    }


def parse_email_input(
    sender_email: str = "",
    sender_name: str = "",
    subject: str = "",
    body: str = "",
    attachment: str = "",
    raw_email: str = "",
) -> dict:
    """Combine explicit form fields and optional pasted raw email safely."""
    raw_parsed = parse_raw_email(raw_email) if raw_email and raw_email.strip() else {}

    final_sender_raw = _sanitize_text(sender_email, 320) or raw_parsed.get("sender_email", "")
    parsed_name_from_email, parsed_addr_from_email = parseaddr(final_sender_raw)

    final_name = _sanitize_text(sender_name, 256) or raw_parsed.get("sender_name", "") or _sanitize_text(parsed_name_from_email, 256)
    final_email = _sanitize_text(parsed_addr_from_email, 320) if parsed_addr_from_email else final_sender_raw
    final_subject = _sanitize_text(subject, 512) or raw_parsed.get("subject", "")
    final_body = _sanitize_text(body) or raw_parsed.get("body", "")
    final_attachment = _sanitize_text(attachment, 256) or raw_parsed.get("attachment", "")

    # If user didn't put raw email into body, also keep combined text for content scanning
    if not final_body and raw_email and raw_email.strip():
        final_body = _sanitize_text(raw_email)

    sender_domain = extract_domain_from_sender(final_email)
    combined_text = "\n".join(p for p in [final_subject, final_body] if p)

    is_empty = not any([final_sender_raw, final_name, final_subject, final_body, final_attachment])

    return {
        "sender_name": final_name,
        "sender_email": final_email,
        "sender_domain": sender_domain,
        "subject": final_subject,
        "body": final_body,
        "attachment": final_attachment,
        "combined_text": combined_text,
        "is_empty": is_empty,
    }

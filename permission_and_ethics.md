# Permission, Privacy, and Ethics

## 1. Educational & Defensive Purpose
The **Email Risk Analyzer** was built strictly for educational and defensive cybersecurity practice as part of the VirtualWorks Cyber Security Internship (Task 3). It demonstrates how rule-based email inspection can help users identify phishing warning signs.

## 2. Fictional & Safe Datasets Only
- All 30 emails in `practice_emails.csv` and all 10 emails in `data/submission_emails.csv` are completely fictional.
- Domains use the reserved `.example` TLD and IP addresses use documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) so no link can resolve to a real malicious host.
- No real personal data, real email addresses, or active phishing links are included.

## 3. Safe Handling of Untrusted Input
- **No link fetching:** Extracted URLs are parsed statically with `urllib.parse.urlparse` and rendered as plain text only. The application never visits, curls, or resolves extracted links.
- **No attachment downloads or execution:** Attachment fields are inspected only as filename strings for risky extensions.
- **No external transmission:** All analysis happens locally in Python. No user email content is sent to third-party APIs or AI services.
- **Minimal local storage:** SQLite (`instance/email_analyzer.db`) stores analysis metadata (sender domain, subject, score, label, triggered rule summaries, timestamp) and intentionally does **not** persist full raw email bodies.
- **User control:** Users can delete individual history records or clear the entire history at any time.

## 4. Responsible Interpretation
A risk score is an **indication**, not proof of phishing or a guarantee of safety. Always verify unexpected requests for money, credentials, or sensitive data through an independent trusted channel.

# Email Risk Analyzer

A modern, responsive, local-first **Email Risk Analyzer** cybersecurity dashboard built with **Python, Flask, HTML5, CSS3, Bootstrap 5, JavaScript, and SQLite** for the **VirtualWorks Cyber Security Internship — Task 3**.

---

## Project Overview

This application performs transparent, rule-based phishing and email risk analysis **entirely offline**. It uses the provided Task 3 datasets (`brands_and_shorteners.txt`, `practice_emails.csv`, `warning_signs.md`, and the unmodified `evaluate.py` helper) along with 10 original fictional submission emails (`data/submission_emails.csv`).

### Objectives
- Inspect emails for phishing warning signs without relying on paid APIs or external AI services.
- Parse URLs properly using `urllib.parse.urlparse` (never substring matching).
- Detect homoglyph lookalike domains, brand-in-subdomain spoofing, link shorteners, raw IP URLs, risky attachments, credential harvesting, and linkless social-engineering scams (e.g., gift cards).
- Explain every triggered rule clearly and transparently.
- Preserve and execute the original `evaluate.py` helper on generated CSV results.

---

## Features
- **Home Dashboard (`/`)**: Live SQLite statistics (total, safe, suspicious, high-risk), recent analysis history, scoring thresholds, and quick navigation.
- **Email Analyzer (`/analyzer`)**: Structured input form **and** full raw email paste mode (RFC 822 header parsing via Python's `email` library). Displays score (0–100), classification (`SAFE`, `SUSPICIOUS`, `HIGH RISK`), sender domain analysis, lookalike warnings, extracted URLs (never visited), triggered rules, explanations, and recommended action.
- **Practice Emails (`/samples`)**: Loads all 30 fictional emails directly from `practice_emails.csv`. Expected labels and reasons are **hidden** so users cannot cheat before analysis. Supports search filtering and analyzing individual emails or all 30 at once.
- **My Submission Emails (`/submission`)**: 10 original fictional emails (`data/submission_emails.csv`) — **5 SAFE** and **5 SUSPICIOUS** — with no real people, emails, or malicious URLs.
- **Evaluation Dashboard (`/evaluation`)**: Live execution of the unmodified `evaluate.py` helper on both the 30 practice emails and 10 submission emails, showing Accuracy, Precision, Recall, F1 score, Confusion Matrix, FP/FN explanations, and CSV export (`id,label`).
- **Security Awareness (`/awareness`)**: Educational guide covering phishing warning signs, lookalike domains, real-domain extraction, URL shorteners, official fictional brands, and safe email habits.
- **Analysis History (`/history`)**: SQLite-backed metadata log (full email bodies are **not** stored for privacy) with single-entry delete and clear-all controls.

---

## Technologies Used
- **Backend**: Python 3.13, Flask, `re`, `email`, `urllib.parse`, `ipaddress`, `difflib`, `csv`, `json`, `sqlite3`, `subprocess`
- **Frontend**: HTML5, CSS3 (custom dark navy & electric blue cybersecurity theme), Bootstrap 5.3, Font Awesome 6.5, Vanilla JavaScript

---

## Folder Structure

```text
virtualworks-cyber-security-task-3/
├── app.py                        # Flask routes & SQLite history management
├── config.py                     # Paths, thresholds, and configurable rule weights
├── requirements.txt              # Python dependencies (Flask)
├── README.md                     # Project documentation
├── permission_and_ethics.md      # Safety, privacy, and ethical usage policy
├── warning_signs.md              # Original Task 3 warning-signs guide
├── brands_and_shorteners.txt     # Original Task 3 brands & shorteners list
├── practice_emails.csv           # Original Task 3 dataset (30 fictional emails)
├── evaluate.py                   # Original unmodified evaluation helper
├── README.txt                    # Original Task 3 instructions
├── data/
│   ├── brands_and_shorteners.txt
│   ├── practice_emails.csv
│   └── submission_emails.csv     # 10 original fictional emails (5 safe, 5 suspicious)
├── analyzer/
│   ├── __init__.py
│   ├── email_parser.py           # Structured & RFC 822 email parsing
│   ├── url_extractor.py          # Regex extraction + urlparse inspection
│   ├── domain_checker.py         # Brand lookup, shorteners, lookalikes
│   ├── risk_detector.py          # 12 rule-based security checks
│   └── risk_scoring.py           # Transparent weighted scoring (0-100)
├── evaluation/
│   ├── evaluate.py               # Unmodified copy of original evaluate.py
│   ├── practice_emails.csv       # Required alongside evaluate.py
│   └── evaluator.py              # Wrapper running evaluate.py & computing metrics
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── analyzer.html
│   ├── samples.html
│   ├── submission.html
│   ├── evaluation.html
│   ├── awareness.html
│   └── history.html
├── static/
│   ├── css/style.css
│   ├── js/main.js
│   └── images/
├── instance/
│   └── email_analyzer.db         # Created automatically at runtime
└── original_files/               # Untouched backup of all 5 provided files
```

---

## Installation & Setup

### 1. Create and Activate a Virtual Environment (Windows PowerShell)
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
*(If `python` is not on your PATH on Windows, use `py -m venv venv` or your full Python 3.13 path.)*

### 2. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 3. Run the Flask Application
```powershell
python app.py
```
Then open your browser at:
`http://127.0.0.1:5000`

### 4. Run the Original `evaluate.py` Manually (CLI)
```powershell
python evaluate.py instance\results_practice.csv
```

---

## Website Screenshots
*(Add screenshots of the Dashboard, Email Analyzer, Practice Emails, Evaluation Dashboard, and Security Awareness pages here after capturing them for your internship report.)*

---

## Detection Methodology & Risk Scoring

The engine checks 12 core signals guided by `warning_signs.md`:
1. Urgent or threatening language (`immediately`, `suspended`, `within 24 hours`, `final notice`, etc.)
2. Requests for passwords or sensitive data (with negation awareness so notices like *"We will never ask for your OTP or password"* do **not** trigger false alarms)
3. Risky attachments (`.zip`, `.docm`, `.xlsm`, `.exe`, `.js`, `.html`, `.iso`, etc.) and *"enable macros"* lures
4. Unexpected financial requests (fees, deposits, overdue invoices)
5. Sender vs link domain mismatch
6. Lookalike domains (homoglyphs such as `1→l`, `0→o`, `3→e`, `5→s`, `rn→m`, plus `SequenceMatcher` similarity > 80%)
7. Proper URL extraction via `re.findall(r"https?://[^\s<>\"']+", text)` and `urllib.parse.urlparse`
8. Link shortener detection from `brands_and_shorteners.txt`
9. Raw IPv4/IPv6 URLs and unusual ports
10. Misleading URL structures (`@` userinfo, brand in subdomain, insecure HTTP login URLs)
11. Brand impersonation in sender/URL domains and display names
12. Unexpected account verification requests, plus linkless gift-card and work-from-home task scams

### Configurable Classification Thresholds (`config.py`)
| Score Range | Website Label | `evaluate.py` Label |
|---|---|---|
| **0 – 29** | `SAFE` | `Low` |
| **30 – 59** | `SUSPICIOUS` | `Medium` |
| **60 – 100** | `HIGH RISK` | `High` |

> **Note:** These are initial project thresholds for educational analysis, not guaranteed security standards. A low score indicates no rules fired—it is **not** proof that an email is safe.

---

## Actual Evaluation Results

Executed live against the real unmodified `evaluate.py` helper:

### 1. Practice Emails (`practice_emails.csv` — 30 emails)
```text
               Low  Medium  High
safe            15       0     0
suspicious       0       2    13

False alarms (safe but High):
Misses (suspicious but Low):
```
- **Accuracy:** 100.0%
- **Precision:** 100.0%
- **Recall:** 100.0%
- **F1 Score:** 100.0%
- **Confusion Matrix:** TP = 15, TN = 15, FP = 0, FN = 0

### 2. Submission Emails (`data/submission_emails.csv` — 10 emails)
```text
               Low  Medium  High
safe             5       0     0
suspicious       0       0     5

False alarms (safe but High):
Misses (suspicious but Low):
```
- **Accuracy:** 100.0%
- **Precision:** 100.0%
- **Recall:** 100.0%
- **F1 Score:** 100.0%
- **Confusion Matrix:** TP = 5, TN = 5, FP = 0, FN = 0

### Understanding False Positives vs False Negatives
- **False Positive (False Alarm):** A safe email incorrectly flagged as suspicious. Example in practice design: an official bank email mentioning *"OTP"* and *"password"* only to warn the customer. Our negation-aware sentence filter prevents this false alarm on `#6`.
- **False Negative (Miss):** A suspicious email incorrectly marked safe. Example in practice design: `#23`, a gift-card scam with no links or risky attachments. Our dedicated gift-card social-engineering rule catches it.

---

## Limitations
1. **Small fictional test sets:** Achieving 100% on these 40 fictional emails does **not** mean 100% accuracy on real-world phishing campaigns.
2. **Rule-based detection limits:** Cleverly worded zero-day phishing, compromised legitimate accounts, QR-code phishing, or image-only lures can bypass text/regex rules.
3. **Simplified domain parsing:** Uses a lightweight multi-part suffix list (e.g., `.co.in`, `.ac.in`) rather than the full Public Suffix List (`tldextract`).
4. **No live email header cryptography:** Does not verify SPF, DKIM, or DMARC DNS records since analysis is strictly offline.
5. **No attachment sandboxing:** Evaluates attachment filenames and extensions only; files are never opened or scanned for binary malware.

---

## Ethical Considerations
- All practice and submission emails use reserved `.example` domains and documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- No real people, credentials, or malicious URLs are used.
- User email content is never sent to external servers, links are never opened, and SQLite stores analysis metadata only (not full raw email bodies).
- See [permission_and_ethics.md](permission_and_ethics.md) for details.

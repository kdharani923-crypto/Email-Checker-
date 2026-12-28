"""Configuration for Email Risk Analyzer."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
EVAL_DIR = BASE_DIR / "evaluation"
INSTANCE_DIR = BASE_DIR / "instance"

BRANDS_FILE = DATA_DIR / "brands_and_shorteners.txt"
PRACTICE_CSV = DATA_DIR / "practice_emails.csv"
SUBMISSION_CSV = DATA_DIR / "submission_emails.csv"
EVALUATE_SCRIPT = EVAL_DIR / "evaluate.py"
DB_PATH = INSTANCE_DIR / "email_analyzer.db"

# Ensure instance folder exists
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

# Classification thresholds (0-100 scale)
# These are initial project thresholds for educational analysis, not guaranteed security standards.
RISK_THRESHOLDS = {
    "safe_max": 29,        # 0-29   -> SAFE      (evaluate.py: Low)
    "suspicious_max": 59,  # 30-59  -> SUSPICIOUS (evaluate.py: Medium)
                           # 60-100 -> HIGH RISK  (evaluate.py: High)
}

# Transparent, configurable rule weights
RULE_WEIGHTS = {
    "lookalike_domain": 38,
    "brand_in_subdomain": 38,
    "brand_impersonation_domain": 28,
    "sender_domain_mismatch": 22,
    "display_name_brand_mismatch": 22,
    "raw_ip_url": 35,
    "raw_ip_port_bonus": 10,
    "url_shortener": 25,
    "misleading_url_pattern": 20,
    "secret_request": 38,
    "kyc_scam": 24,
    "urgent_language": 18,
    "account_threat": 20,
    "risky_attachment": 38,
    "macro_instruction": 28,
    "financial_request": 22,
    "gift_card_scam": 45,
    "too_good_to_be_true": 24,
    "task_scam": 32,
    "unexpected_verification": 22,
    "http_insecure_login": 12,
    "multiple_suspicious_links": 10,
}

# Max score cap
MAX_RISK_SCORE = 100

# Flask settings
SECRET_KEY = "dev-email-risk-analyzer-local-only"
MAX_INPUT_LENGTH = 50000

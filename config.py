import os
from dotenv import load_dotenv

load_dotenv()


def load_config() -> dict:
    """Read all env vars, validate required ones are set, return config dict."""
    required = ["EMAIL_ADDRESS", "EMAIL_PASSWORD", "VT_API_KEY"]
    missing = [k for k in required if not os.getenv(k)]
    if missing:
        raise EnvironmentError(f"Missing required environment variables: {', '.join(missing)}")

    imap_server = os.getenv("IMAP_SERVER", "imap.gmail.com")
    # Gmail stamps its Authentication-Results headers with this ID
    default_authserv_id = "mx.google.com" if imap_server == "imap.gmail.com" else ""

    return {
        "IMAP_SERVER": imap_server,
        "IMAP_PORT": int(os.getenv("IMAP_PORT", "993")),
        "EMAIL_ADDRESS": os.getenv("EMAIL_ADDRESS"),
        "EMAIL_PASSWORD": os.getenv("EMAIL_PASSWORD"),
        "SMTP_SERVER": os.getenv("SMTP_SERVER", "smtp.gmail.com"),
        "SMTP_PORT": int(os.getenv("SMTP_PORT", "587")),
        "ALERT_FROM": os.getenv("ALERT_FROM", os.getenv("EMAIL_ADDRESS")),
        "ALERT_TO": os.getenv("ALERT_TO", os.getenv("EMAIL_ADDRESS")),
        "ALERT_PASSWORD": os.getenv("ALERT_PASSWORD", os.getenv("EMAIL_PASSWORD")),
        "VT_API_KEY": os.getenv("VT_API_KEY"),
        "MAX_WORKERS": int(os.getenv("MAX_WORKERS", "4")),
        "VT_REQUESTS_PER_MINUTE": int(os.getenv("VT_REQUESTS_PER_MINUTE", "4")),
        "VT_SUBMIT_UNKNOWN_URLS": os.getenv("VT_SUBMIT_UNKNOWN_URLS", "false").lower() == "true",
        "TRUSTED_AUTHSERV_ID": os.getenv("TRUSTED_AUTHSERV_ID", default_authserv_id),
        "SEVERITY_THRESHOLDS": {
            "critical": int(os.getenv("SEVERITY_CRITICAL", "10")),
            "high": int(os.getenv("SEVERITY_HIGH", "5")),
            "medium": int(os.getenv("SEVERITY_MEDIUM", "1")),
        },
        "QUARANTINE_FOLDER": os.getenv("QUARANTINE_FOLDER", "Quarantine"),
        "DB_PATH": os.getenv("DB_PATH", "phishing_alerts.db"),
        "REPORTS_DIR": os.getenv("REPORTS_DIR", "reports"),
        "MAX_EMAILS_PER_RUN": int(os.getenv("MAX_EMAILS_PER_RUN", "50")),
    }

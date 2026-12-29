import email
import imaplib
from pathlib import Path

import pytest

import alert
import email_handler
import phishing_detection
from fakes import FakeIMAPServer, FakeSMTP, FakeVirusTotal

FIXTURES = Path(__file__).parent / "fixtures"


def raw(name):
    return (FIXTURES / f"{name}.eml").read_bytes()


def load(name):
    return email.message_from_bytes(raw(name))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No test can reach a real service: VirusTotal and SMTP are always replaced."""
    def use_vt(vt):
        monkeypatch.setattr(phishing_detection.requests, "get", vt.get)
        monkeypatch.setattr(phishing_detection.requests, "post", vt.post)
        return vt

    use_vt(FakeVirusTotal())
    FakeSMTP.sent = []
    FakeSMTP.refuse = False
    monkeypatch.setattr(alert.smtplib, "SMTP", FakeSMTP)

    def connect(host, port, ssl_context=None, timeout=None):
        assert host == "127.0.0.1"
        assert ssl_context is not None and ssl_context.check_hostname
        return imaplib.IMAP4(host, port, timeout=5)

    monkeypatch.setattr(email_handler.imaplib, "IMAP4_SSL", connect)
    return use_vt


@pytest.fixture
def imap():
    servers = []

    def start(names, **kwargs):
        servers.append(FakeIMAPServer([raw(n) for n in names], **kwargs))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


@pytest.fixture
def config(tmp_path):
    return {
        "IMAP_SERVER": "127.0.0.1", "IMAP_PORT": 0,
        "EMAIL_ADDRESS": "user@receiver.example", "EMAIL_PASSWORD": "not-a-real-password",
        "SMTP_SERVER": "127.0.0.1", "SMTP_PORT": 0,
        "ALERT_FROM": "user@receiver.example", "ALERT_TO": "soc@receiver.example",
        "ALERT_PASSWORD": "not-a-real-password",
        "VT_API_KEY": "not-a-real-key", "VT_REQUESTS_PER_MINUTE": 1_000_000,
        "VT_SUBMIT_UNKNOWN_URLS": False, "TRUSTED_AUTHSERV_ID": "mx.receiver.example",
        "MAX_WORKERS": 4, "MAX_EMAILS_PER_RUN": 50,
        "SEVERITY_THRESHOLDS": {"critical": 10, "high": 5, "medium": 1},
        "QUARANTINE_FOLDER": "Phish Quarantine",
        "DB_PATH": str(tmp_path / "alerts.db"), "REPORTS_DIR": str(tmp_path / "reports"),
    }

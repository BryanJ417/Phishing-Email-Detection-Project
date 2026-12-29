import email
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone

import yaml
import yara
from dotenv import dotenv_values
from sigma.collection import SigmaCollection
from sigma.types import SpecialChars

import alert
import config as config_module
import logger
from conftest import FIXTURES, load
from fakes import FakeSMTP
from ioc_extractor import extract_iocs
from phishing_detection import EnrichedReport, VTResult
from report_generator import generate_detection_rules, generate_ioc_report


def hostile_report():
    bundle = extract_iocs(load("hostile_fields"), "1")
    url = next(u for u in bundle.urls if "delete" in u)
    results = [VTResult("url", url, 5, total_engines=70, threat_labels=["<b>phish</b>"],
                        vt_link="https://www.virustotal.com/gui/url/x"),
               VTResult("domain", "hostile.example", 5, total_engines=70,
                        vt_link="https://www.virustotal.com/gui/domain/x")]
    return EnrichedReport(bundle, results, "critical", 20, True)


def test_sigma_rule_is_valid_and_literal():
    text = generate_detection_rules(hostile_report())["sigma"]
    rule = yaml.safe_load(text)
    assert len(rule["detection"]["keywords"]) == 2
    parsed = SigmaCollection.from_yaml(text)
    assert not parsed.errors
    for item in parsed.rules[0].detection.detections["keywords"].detection_items:
        for value in item.value:
            assert not any(isinstance(part, SpecialChars) for part in value.s)   # no wildcards


def test_spl_values_cannot_leave_their_quotes():
    spl = generate_detection_rules(hostile_report())["splunk_spl"]
    outside_quotes = re.sub(r'"[^"]*"', '""', spl)
    assert outside_quotes.count("|") == 2 and "delete" not in outside_quotes
    assert "`" not in spl and "\\" not in spl and "*" not in spl
    assert len(spl.splitlines()) == 3


def test_yara_rule_compiles_and_matches():
    bundle = extract_iocs(load("malicious_attachment"), "1")
    report = EnrichedReport(bundle, [VTResult("hash", bundle.attachments[0].sha256, 5)], "critical", 10, True)
    rules = yara.compile(source=generate_detection_rules(report)["yara_hashes"])
    assert rules.match(data=b"harmless test content standing in for malware\n")
    assert not rules.match(data=b"something else")


def test_no_rules_without_malicious_iocs():
    report = EnrichedReport(extract_iocs(load("legitimate"), "1"))
    assert set(generate_detection_rules(report).values()) == {None}


def test_report_says_rev2_is_withdrawn():
    metadata = generate_ioc_report(hostile_report())["report_metadata"]
    assert "withdrawn" in metadata["nist_framework"] and "Rev. 3" in metadata["nist_framework"]


def test_alert_escapes_and_defangs_sender_controlled_text(config):
    assert alert.send_alert_email(hostile_report(), config)
    message = email.message_from_string(FakeSMTP.sent[0])
    assert message["Bcc"] is None
    plain, page = [p.get_payload(decode=True).decode() for p in message.get_payload()]
    assert "<img" not in page and "<script" not in page and "<b>phish" not in page
    assert re.findall(r"href='([^']*)'", page) == [
        "https://www.virustotal.com/gui/url/x", "https://www.virustotal.com/gui/domain/x"]
    assert "http://hostile" not in plain + page and "hxxp://hostile[.]example" in plain


def test_old_database_rows_are_kept(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE flagged_emails (a, b, c)")
    old.execute("INSERT INTO flagged_emails VALUES (1, 2, 3)")
    old.commit()
    old.close()
    conn = logger._get_connection(path)
    assert conn.execute("SELECT * FROM flagged_emails_v1").fetchall() == [(1, 2, 3)]
    conn.close()


def test_stats_window_is_exact(tmp_path):
    path = str(tmp_path / "x.db")
    conn = logger._get_connection(path)
    for hours, severity in ((23, "high"), (24.1, "critical")):
        stamp = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        conn.execute("INSERT INTO flagged_emails (timestamp, severity) VALUES (?, ?)", (stamp, severity))
    conn.commit()
    conn.close()
    assert logger.get_severity_stats(path, 24)["severity_counts"] == {"high": 1}


def test_env_example_and_readme_match_config(monkeypatch):
    root = FIXTURES.parent.parent
    example = dotenv_values(root / ".env.example")
    for key in ("EMAIL_ADDRESS", "EMAIL_PASSWORD", "VT_API_KEY"):
        assert example[key].startswith("your_")
    source = (root / "config.py").read_text()
    used = set(re.findall(r'getenv\("(\w+)"', source)) | set(re.findall(r'"([A-Z_]+)"[,\]]', source))
    readme = (root / "README.md").read_text(encoding="utf-8")
    env_text = (root / ".env.example").read_text()
    for name in used:
        assert name in env_text and f"`{name}`" in readme, name
    for name, value in example.items():
        monkeypatch.setenv(name, value)
    loaded = config_module.load_config()
    assert loaded["SEVERITY_THRESHOLDS"] == {"critical": 10, "high": 5, "medium": 1}
    assert loaded["VT_SUBMIT_UNKNOWN_URLS"] is False

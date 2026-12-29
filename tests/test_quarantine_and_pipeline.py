import json
import sqlite3
from pathlib import Path

import pytest

import main
from conftest import raw
from email_handler import connect_to_email, fetch_emails, open_inbox_for_quarantine
from fakes import FakeSMTP, FakeVirusTotal
from quarantine import quarantine_email

PHISH = "http://login.phish.example/verify"


def writable(server, config):
    config["IMAP_PORT"] = server.port
    return open_inbox_for_quarantine(config, str(server.uidvalidity))


def folder(server):
    return [m["raw"] for m in server.folders.get("Phish Quarantine", {}).values()]


# --- quarantine safety -------------------------------------------------------

def test_moves_only_the_requested_emails(imap, config):
    """Removing one email renumbers the rest, and the user has already marked another."""
    names = ["credential_phish", "legitimate", "malicious_attachment", "header_failures_only"]
    server = imap(names)
    server.inbox[104]["flags"].add("\\Deleted")     # marked by the user, not expunged yet
    mail = writable(server, config)
    assert quarantine_email(mail, b"101", "Phish Quarantine") == "quarantined"
    assert quarantine_email(mail, b"103", "Phish Quarantine") == "quarantined"
    assert folder(server) == [raw("credential_phish"), raw("malicious_attachment")]
    assert list(server.inbox) == [102, 104]
    assert "EXPUNGE" not in server.commands


@pytest.mark.parametrize("copy_mode", ["no", "unconfirmed"])
def test_original_is_kept_when_the_copy_is_not_confirmed(imap, config, copy_mode):
    server = imap(["credential_phish"], copy_mode=copy_mode)
    assert quarantine_email(writable(server, config), b"101", "Phish Quarantine") == "quarantine_failed"
    assert server.inbox[101]["flags"] == set()


@pytest.mark.parametrize("uidplus", [True, False])
def test_email_that_no_longer_exists(imap, config, uidplus):
    server = imap(["legitimate"], uidplus=uidplus)
    assert quarantine_email(writable(server, config), b"999", "Phish Quarantine") == "quarantine_failed"
    assert list(server.inbox) == [101] and folder(server) == []


def test_without_uidplus_nothing_is_expunged(imap, config):
    server = imap(["credential_phish", "legitimate"], uidplus=False)
    result = quarantine_email(writable(server, config), b"101", "Phish Quarantine")
    assert result == "copied_not_removed"
    assert folder(server) == [raw("credential_phish")]
    assert list(server.inbox) == [101, 102] and server.inbox[101]["flags"] == {"\\Deleted"}
    assert not any("EXPUNGE" in c for c in server.commands)


def test_reconnects_after_idle_timeout_but_not_if_uids_changed(imap, config):
    server = imap(["credential_phish"])
    mail = writable(server, config)
    server.drop_next_noop = True
    mail = open_inbox_for_quarantine(config, "7", mail)
    assert quarantine_email(mail, b"101", "Phish Quarantine") == "quarantined"
    server.uidvalidity = 8
    server.drop_next_noop = True
    with pytest.raises(Exception, match="UIDVALIDITY"):
        open_inbox_for_quarantine(config, "7", mail)


def test_fetch_takes_newest_and_leaves_email_unread(imap, config):
    server = imap(["credential_phish", "legitimate", "malicious_attachment"])
    config["IMAP_PORT"] = server.port
    emails, uidvalidity = fetch_emails(connect_to_email(config), max_count=2)
    assert [e["id"] for e in emails] == [b"102", b"103"] and uidvalidity == "7"
    assert all(m["flags"] == set() for m in server.inbox.values())


# --- whole pipeline ----------------------------------------------------------

ALL = ["credential_phish", "legitimate", "malicious_attachment", "header_failures_only", "hostile_fields"]


def run(server, config, **kwargs):
    config["IMAP_PORT"] = server.port
    main.run_batch(config, **kwargs)
    reports = {}
    for path in Path(config["REPORTS_DIR"]).glob("*/*.json"):
        if not path.name.startswith("campaign_summary"):
            report = json.loads(path.read_text(encoding="utf-8"))
            reports[report["incident_summary"]["email_id"]] = report
    return reports


def rows(config):
    conn = sqlite3.connect(config["DB_PATH"])
    result = dict(conn.execute("SELECT email_id, action_taken FROM flagged_emails"))
    conn.close()
    return result


def malicious_vt():
    from conftest import load
    from ioc_extractor import extract_iocs
    digest = extract_iocs(load("malicious_attachment"), "1").attachments[0].sha256
    return FakeVirusTotal(malicious={PHISH: 8, digest: 20})


def test_end_to_end(imap, config, offline):
    offline(malicious_vt())
    server = imap(ALL)
    reports = run(server, config)

    severities = {uid: r["incident_summary"]["severity"] for uid, r in reports.items()}
    assert severities == {"101": "critical", "102": "clean", "103": "critical", "104": "high", "105": "clean"}
    assert sorted(folder(server)) == sorted(
        [raw("credential_phish"), raw("malicious_attachment"), raw("header_failures_only")])
    assert sorted(server.inbox) == [102, 105]
    assert len(FakeSMTP.sent) == 3

    expected = {uid: "quarantined_and_alerted" if uid in ("101", "103", "104") else "logged_only"
                for uid in severities}
    assert rows(config) == expected
    assert {u: r["containment"]["action_taken"] for u, r in reports.items()} == expected
    audit = next(Path(config["REPORTS_DIR"]).glob("audit_*.jsonl")).read_text().splitlines()
    assert {json.loads(line)["email_id"] for line in audit} == set(severities)
    summary = json.loads(next(Path(config["REPORTS_DIR"]).glob("*/campaign_summary_*.json")).read_text())
    assert (summary["phishing_detected"], summary["clean_emails"], summary["failed_emails"]) == (3, 2, 0)


def test_large_concurrent_batch_moves_the_right_emails(imap, config, offline):
    offline(malicious_vt())
    config["MAX_WORKERS"] = 8
    server = imap(["credential_phish", "legitimate"] * 20)
    run(server, config)
    assert folder(server) == [raw("credential_phish")] * 20
    assert [m["raw"] for m in server.inbox.values()] == [raw("legitimate")] * 20
    assert len(rows(config)) == 40
    assert server.connections == 2      # one to fetch, one to quarantine


def test_dry_run_changes_nothing(imap, config, offline):
    offline(malicious_vt())
    server = imap(ALL)
    reports = run(server, config, dry_run=True)
    assert len(server.inbox) == 5 and list(server.folders) == ["INBOX"] and FakeSMTP.sent == []
    assert not any(c.split()[0] in ("CREATE", "SELECT") for c in server.commands)
    assert reports["101"]["containment"]["action_taken"] == "dry_run"


def test_action_is_logged_when_the_alert_fails(imap, config, offline):
    offline(malicious_vt())
    FakeSMTP.refuse = True
    server = imap(["credential_phish"])
    run(server, config)
    assert rows(config) == {"101": "quarantined_alert_failed"}


def test_own_alert_in_the_monitored_inbox_is_skipped(imap, config, offline):
    offline(malicious_vt())
    run(imap(["credential_phish"]), config)
    alert_server = imap([])
    alert_server.inbox[201] = {"raw": FakeSMTP.sent[0].encode(), "flags": set()}
    FakeSMTP.sent.clear()
    run(alert_server, config)
    assert list(alert_server.inbox) == [201] and FakeSMTP.sent == []


def test_one_failing_email_does_not_stop_the_batch(imap, config, offline, monkeypatch):
    offline(malicious_vt())
    real = main.extract_iocs

    def extract(msg, uid, trusted):
        if uid == "102":
            raise RuntimeError("boom")
        return real(msg, uid, trusted)

    monkeypatch.setattr(main, "extract_iocs", extract)
    server = imap(ALL)
    assert set(run(server, config)) == {"101", "103", "104", "105"}
    summary = json.loads(next(Path(config["REPORTS_DIR"]).glob("*/campaign_summary_*.json")).read_text())
    assert summary["failed_emails"] == 1


def test_command_line_dry_run_flag(monkeypatch, config):
    calls = []
    monkeypatch.setattr(main, "load_config", lambda: config)
    monkeypatch.setattr(main, "run_batch", lambda c, dry_run: calls.append(dry_run))
    monkeypatch.setattr("sys.argv", ["main.py", "--dry-run"])
    main.run()
    assert calls == [True]

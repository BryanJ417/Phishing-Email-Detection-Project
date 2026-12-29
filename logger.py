import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

from phishing_detection import EnrichedReport

_SCHEMA_VERSION = 2

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS flagged_emails (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_version      INTEGER DEFAULT 2,
    timestamp           TEXT NOT NULL,
    email_id            TEXT,
    sender              TEXT,
    subject             TEXT,
    reply_to            TEXT,
    reply_to_mismatch   INTEGER,
    severity            TEXT,
    severity_score      INTEGER,
    url_count           INTEGER,
    domain_count        INTEGER,
    ip_count            INTEGER,
    hash_count          INTEGER,
    attachment_count    INTEGER,
    vt_malicious_max    INTEGER,
    dkim_result         TEXT,
    spf_result          TEXT,
    dmarc_result        TEXT,
    ioc_json            TEXT,
    vt_results_json     TEXT,
    action_taken        TEXT,
    audit_json          TEXT
)
"""


def _get_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Check if old 3-column schema exists and needs migration
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='flagged_emails'")
    if cursor.fetchone():
        cursor.execute("PRAGMA table_info(flagged_emails)")
        columns = {row[1] for row in cursor.fetchall()}
        if "schema_version" not in columns:
            # Old schema — keep the records under another name and start a new table
            cursor.execute("ALTER TABLE flagged_emails RENAME TO flagged_emails_v1")

    cursor.execute(_CREATE_TABLE_SQL)
    cursor.execute("CREATE TABLE IF NOT EXISTS sent_alerts (message_id TEXT PRIMARY KEY)")
    conn.commit()
    return conn


def record_sent_alert(message_id: str, db_path: str) -> None:
    """Remember an alert this tool sent, so it is not analysed as a suspicious email."""
    conn = _get_connection(db_path)
    try:
        conn.execute("INSERT OR IGNORE INTO sent_alerts VALUES (?)", (message_id,))
        conn.commit()
    finally:
        conn.close()


def is_own_alert(message_id: str, db_path: str) -> bool:
    conn = _get_connection(db_path)
    try:
        return conn.execute(
            "SELECT 1 FROM sent_alerts WHERE message_id = ?", (message_id,)
        ).fetchone() is not None
    finally:
        conn.close()


def log_event(enriched_report: EnrichedReport, action_taken: str, config: dict) -> None:
    """Write one row to SQLite and append one record to the daily JSONL audit log."""
    bundle = enriched_report.ioc_bundle
    now = datetime.now(timezone.utc).isoformat()

    vt_malicious_max = max(
        (r.malicious_count for r in enriched_report.vt_results), default=0
    )

    ioc_dict = {
        "urls": bundle.urls,
        "domains": bundle.domains,
        "ip_addresses": bundle.ip_addresses,
        "body_hashes": bundle.body_hashes,
        "attachments": [
            {"filename": a.filename, "sha256": a.sha256} for a in bundle.attachments
        ],
    }

    vt_list = [
        {
            "ioc_type": r.ioc_type,
            "ioc_value": r.ioc_value,
            "status": r.status,
            "malicious_count": r.malicious_count,
            "suspicious_count": r.suspicious_count,
            "total_engines": r.total_engines,
            "threat_labels": r.threat_labels,
            "vt_link": r.vt_link,
        }
        for r in enriched_report.vt_results
    ]

    audit_record = {
        "timestamp": now,
        "nist_phase": "Containment",
        "email_id": bundle.email_id,
        "sender": bundle.sender,
        "subject": bundle.subject,
        "severity": enriched_report.severity,
        "severity_score": enriched_report.severity_score,
        "action_taken": action_taken,
        "iocs_detected": {
            "urls": len(bundle.urls),
            "domains": len(bundle.domains),
            "ips": len(bundle.ip_addresses),
            "hashes": len(bundle.body_hashes),
            "attachments": len(bundle.attachments),
        },
        "vt_malicious_max": vt_malicious_max,
        "vt_failed_lookups": sum(r.status == "error" for r in enriched_report.vt_results),
        "auth_results": {
            "dkim": bundle.dkim_result,
            "spf": bundle.spf_result,
            "dmarc": bundle.dmarc_result,
            "reply_to_mismatch": bundle.reply_to_mismatch,
        },
    }

    # Write to SQLite
    db_path = config.get("DB_PATH", "phishing_alerts.db")
    conn = _get_connection(db_path)
    try:
        conn.execute(
            """INSERT INTO flagged_emails (
                schema_version, timestamp, email_id, sender, subject, reply_to,
                reply_to_mismatch, severity, severity_score, url_count, domain_count,
                ip_count, hash_count, attachment_count, vt_malicious_max,
                dkim_result, spf_result, dmarc_result, ioc_json, vt_results_json,
                action_taken, audit_json
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                _SCHEMA_VERSION, now, bundle.email_id, bundle.sender, bundle.subject,
                bundle.reply_to, int(bundle.reply_to_mismatch), enriched_report.severity,
                enriched_report.severity_score, len(bundle.urls), len(bundle.domains),
                len(bundle.ip_addresses), len(bundle.body_hashes), len(bundle.attachments),
                vt_malicious_max, bundle.dkim_result, bundle.spf_result, bundle.dmarc_result,
                json.dumps(ioc_dict), json.dumps(vt_list), action_taken,
                json.dumps(audit_record),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # Write to daily JSONL audit log
    reports_dir = config.get("REPORTS_DIR", "reports")
    os.makedirs(reports_dir, exist_ok=True)
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    audit_log_path = os.path.join(reports_dir, f"audit_{date_str}.jsonl")
    with open(audit_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(audit_record) + "\n")


def get_severity_stats(db_path: str = "phishing_alerts.db", since_hours: int = 24) -> dict:
    """Return triage summary stats for the past N hours."""
    # Same ISO format as the stored timestamps, so the text comparison is correct
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).isoformat()
    try:
        conn = _get_connection(db_path)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT severity, COUNT(*) FROM flagged_emails "
            "WHERE timestamp >= ? "
            "GROUP BY severity",
            (cutoff,),
        )
        severity_counts = dict(cursor.fetchall())

        cursor.execute(
            "SELECT sender, COUNT(*) as cnt FROM flagged_emails "
            "WHERE timestamp >= ? "
            "GROUP BY sender ORDER BY cnt DESC LIMIT 10",
            (cutoff,),
        )
        top_senders = dict(cursor.fetchall())

        conn.close()
        return {
            "since_hours": since_hours,
            "severity_counts": severity_counts,
            "top_senders": top_senders,
        }
    except Exception as e:
        return {"error": str(e)}

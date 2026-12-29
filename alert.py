import html
import smtplib
import sqlite3
import ssl
from email.errors import MessageError
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid

from phishing_detection import EnrichedReport
from logger import record_sent_alert
from report_generator import defang, generate_alert_summary


def send_alert_email(enriched_report: EnrichedReport, config: dict) -> bool:
    """
    Send severity-tiered alert email to the configured security team address.
    Returns True on success, False on failure.
    """
    smtp_server = config["SMTP_SERVER"]
    smtp_port = config["SMTP_PORT"]
    alert_from = config["ALERT_FROM"]
    alert_to = config["ALERT_TO"]
    alert_password = config["ALERT_PASSWORD"]

    severity = enriched_report.severity.upper()
    subject_line = enriched_report.ioc_bundle.subject or "(no subject)"
    msg_subject = f"[{severity}] Phishing Detected: {subject_line}"

    plain_text = generate_alert_summary(enriched_report)
    html_body = _build_html_body(enriched_report)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = msg_subject
    msg["From"] = alert_from
    msg["To"] = alert_to
    msg["Date"] = formatdate()
    msg["Message-ID"] = make_msgid(domain=alert_from.rsplit("@", 1)[-1])
    msg.attach(MIMEText(plain_text, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        # Alerts can land in the monitored inbox. The ID lets later runs skip them.
        record_sent_alert(msg["Message-ID"], config["DB_PATH"])
        with smtplib.SMTP(smtp_server, smtp_port, timeout=30) as server:
            server.ehlo()
            # Without a context, smtplib does not verify the server certificate
            server.starttls(context=ssl.create_default_context())
            server.login(alert_from, alert_password)
            server.sendmail(alert_from, alert_to, msg.as_string())
        print(f"[alert] Alert sent: {msg_subject}")
        return True
    except (smtplib.SMTPException, OSError, sqlite3.Error, MessageError) as e:
        print(f"[alert] Failed to send alert: {e}")
        return False


def _build_html_body(enriched_report: EnrichedReport) -> str:
    """
    Build HTML email body with IOC table and VirusTotal links.
    Everything taken from the analysed email is defanged and HTML-escaped.
    """
    def safe(text: str) -> str:
        return html.escape(defang(text), quote=True)

    bundle = enriched_report.ioc_bundle
    severity_colors = {
        "critical": "#cc0000",
        "high": "#e65c00",
        "medium": "#cc9900",
        "low": "#666600",
        "clean": "#006600",
    }
    color = severity_colors.get(enriched_report.severity, "#333333")

    malicious_rows = ""
    for r in enriched_report.vt_results:
        if r.malicious_count > 0:
            malicious_rows += (
                f"<tr>"
                f"<td>{r.ioc_type.upper()}</td>"
                f"<td style='font-family:monospace;font-size:12px'>{safe(r.ioc_value[:80])}</td>"
                f"<td>{r.malicious_count}/{r.total_engines}</td>"
                f"<td>{safe(', '.join(r.threat_labels[:2]))}</td>"
                f"<td><a href='{html.escape(r.vt_link, quote=True)}'>View on VT</a></td>"
                f"</tr>"
            )

    if not malicious_rows:
        malicious_rows = "<tr><td colspan='5'>No confirmed malicious IOCs</td></tr>"

    auth_color = "#cc0000" if any([
        bundle.dkim_result == "fail",
        bundle.spf_result == "fail",
        bundle.dmarc_result == "fail",
        bundle.reply_to_mismatch,
    ]) else "#006600"

    return f"""<html><body style="font-family:Arial,sans-serif;max-width:800px">
<h2 style="color:{color}">&#x26A0; Phishing Email Detected — {enriched_report.severity.upper()}</h2>
<table style="border-collapse:collapse;width:100%;margin-bottom:16px">
<tr><td style="padding:6px;font-weight:bold;width:150px">Subject</td><td>{safe(bundle.subject)}</td></tr>
<tr style="background:#f5f5f5"><td style="padding:6px;font-weight:bold">Sender</td><td>{safe(bundle.sender)}</td></tr>
<tr><td style="padding:6px;font-weight:bold">Reply-To</td><td>{safe(bundle.reply_to) or 'N/A'}
{'<span style="color:#cc0000;font-weight:bold"> [MISMATCH]</span>' if bundle.reply_to_mismatch else ''}</td></tr>
<tr style="background:#f5f5f5"><td style="padding:6px;font-weight:bold">Auth</td>
<td style="color:{auth_color}">DKIM={safe(bundle.dkim_result)} | SPF={safe(bundle.spf_result)} | DMARC={safe(bundle.dmarc_result)}</td></tr>
<tr><td style="padding:6px;font-weight:bold">Severity Score</td><td>{enriched_report.severity_score}</td></tr>
</table>
<h3>Malicious IOCs</h3>
<table style="border-collapse:collapse;width:100%;font-size:13px">
<tr style="background:#333;color:white">
<th style="padding:8px;text-align:left">Type</th>
<th style="padding:8px;text-align:left">IOC</th>
<th style="padding:8px;text-align:left">Detections</th>
<th style="padding:8px;text-align:left">Threat Labels</th>
<th style="padding:8px;text-align:left">Report</th>
</tr>
{malicious_rows}
</table>
<br><p style="color:#666;font-size:11px">Generated by Phishing Email Analysis Tool</p>
</body></html>"""

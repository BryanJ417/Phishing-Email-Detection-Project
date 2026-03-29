# Phishing Email Analysis Tool

A Python-based email analysis tool that extracts and enriches malicious indicators — URLs, domains, IP addresses, file hashes, and attachment IOCs — via IMAP protocol and VirusTotal API. Outputs are aligned to the NIST SP 800-61 Rev. 2 incident response framework, producing structured IOC reports, audit logs, and detection rules that feed directly into SIEM playbooks.

---

## Features

- **Multi-type IOC Extraction** — URLs, domains, IPs, MD5/SHA1/SHA256 hashes, and attachment hashes pulled from every email automatically
- **VirusTotal Enrichment** — Each IOC checked against VT's `/urls`, `/domains`, `/ip_addresses`, and `/files` endpoints
- **Email Header Analysis** — SPF, DKIM, DMARC results parsed; Reply-To mismatch detection
- **Concurrent Batch Processing** — `ThreadPoolExecutor` processes multiple emails simultaneously with a shared token-bucket rate limiter (respects free-tier 4 req/min and paid-tier limits)
- **NIST-Aligned Reporting** — JSON reports tagged by IR phase (Detection → Analysis → Containment → Eradication → Post-Incident)
- **Detection Rule Generation** — Splunk SPL, SIGMA YAML, and YARA hash rules auto-generated from confirmed malicious IOCs
- **Severity-Tiered Alerts** — HTML alert emails with `[CRITICAL]`/`[HIGH]`/`[MEDIUM]` subject lines and IOC tables with direct VT links
- **Audit Logging** — SQLite database + append-only `audit_YYYY-MM-DD.jsonl` files for chain-of-custody records
- **Standard IMAP Quarantine** — Works on any IMAP server (not Gmail-only)

---

## Requirements

- Python 3.8+
- VirusTotal API key (free tier available at [virustotal.com](https://www.virustotal.com/gui/join-us))
- IMAP-enabled email account

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Setup

**1. Copy the example environment file:**

```bash
cp .env.example .env
```

**2. Fill in your credentials in `.env`:**

```env
EMAIL_ADDRESS=your_email@gmail.com
EMAIL_PASSWORD=your_app_password
VT_API_KEY=your_virustotal_api_key
ALERT_TO=security_team@yourcompany.com
```

> For Gmail, use an [App Password](https://support.google.com/accounts/answer/185833) rather than your account password.

**3. Run:**

```bash
python main.py
```

---

## Configuration

All settings are controlled via `.env`. No credentials or settings are hardcoded.

| Variable | Default | Description |
|---|---|---|
| `EMAIL_ADDRESS` | required | Email account to monitor |
| `EMAIL_PASSWORD` | required | Account password or app password |
| `VT_API_KEY` | required | VirusTotal API key |
| `IMAP_SERVER` | `imap.gmail.com` | IMAP server address |
| `IMAP_PORT` | `993` | IMAP SSL port |
| `SMTP_SERVER` | `smtp.gmail.com` | SMTP server for alert emails |
| `ALERT_TO` | `EMAIL_ADDRESS` | Security team alert recipient |
| `MAX_WORKERS` | `4` | Concurrent email processing threads |
| `VT_REQUESTS_PER_MINUTE` | `4` | VT API rate limit (free tier = 4, paid = up to 500) |
| `MAX_EMAILS_PER_RUN` | `50` | Max unread emails to process per run |
| `QUARANTINE_FOLDER` | `Quarantine` | IMAP folder for quarantined emails |
| `REPORTS_DIR` | `reports` | Output directory for JSON reports |
| `DB_PATH` | `phishing_alerts.db` | SQLite database path |

---

## Output

### Per-email JSON report (`reports/YYYY-MM-DD/{uuid}.json`)

Structured report aligned to NIST SP 800-61 Rev. 2 phases:

```
report_metadata        — report ID, timestamp, NIST framework version
incident_summary       — severity, score, sender, subject  [Detection & Analysis]
authentication_analysis — DKIM/SPF/DMARC results, Reply-To mismatch  [Detection]
iocs                   — all extracted URLs, domains, IPs, hashes, attachments  [Detection]
virustotal_results     — per-IOC VT engine counts, threat labels, VT links  [Analysis]
containment            — recommended actions by severity  [Containment]
detection_rules        — Splunk SPL, SIGMA YAML, YARA hashes  [Eradication]
```

### Campaign summary (`reports/YYYY-MM-DD/campaign_summary.json`)

Post-incident rollup across the full batch: severity distribution, top malicious domains, top threat labels, sender domain grouping.

### Audit log (`reports/audit_YYYY-MM-DD.jsonl`)

Append-only newline-delimited JSON. One record per email processed, with timestamp, action taken, and all IOC counts. Suitable for chain-of-custody documentation and SIEM ingestion.

### SQLite database (`phishing_alerts.db`)

Queryable record of all flagged emails with full IOC metadata, VT results, and severity scores.

---

## Processing Pipeline

```
IMAP inbox
    │
    ▼
email_handler.fetch_emails()        ← fetches unread emails (BODY.PEEK, non-destructive)
    │
    ▼
[ThreadPoolExecutor — N workers]
    │
    ├─ ioc_extractor.extract_iocs()       ← URLs, domains, IPs, hashes, attachments, auth headers
    │
    ├─ phishing_detection.enrich_ioc_bundle()  ← VT API calls through shared RateLimiter
    │
    ├─ report_generator.generate_ioc_report()  ← NIST-tagged JSON report
    │
    ├─ logger.log_event()                 ← SQLite + JSONL audit log
    │
    └─ [if phishing detected]
         ├─ quarantine.quarantine_email() ← IMAP COPY + DELETE + EXPUNGE
         └─ alert.send_alert_email()      ← severity-tiered HTML email (high/critical only)
    │
    ▼
report_generator.generate_campaign_summary()   ← post-incident batch rollup
```

---

## Project Files

| File | Description |
|---|---|
| `main.py` | Orchestration — ThreadPoolExecutor batch processing |
| `config.py` | Environment variable loader, all settings |
| `ioc_extractor.py` | IOC extraction — URLs, domains, IPs, hashes, attachments, auth headers |
| `phishing_detection.py` | VirusTotal enrichment, RateLimiter, severity scoring |
| `report_generator.py` | NIST reports, detection rules, campaign summary |
| `email_handler.py` | IMAP connection and email fetching |
| `quarantine.py` | Standard IMAP quarantine (any server) |
| `alert.py` | Severity-tiered HTML alert emails |
| `logger.py` | SQLite + JSONL audit logging |
| `.env.example` | Environment variable template |

---

## Severity Scoring

Severity is calculated from VirusTotal malicious engine counts plus email authentication signal:

| Signal | Score Weight |
|---|---|
| Each malicious VT engine hit | +2 per IOC |
| Each suspicious VT engine hit | +1 per IOC |
| Reply-To domain mismatch | +3 |
| DKIM fail | +2 |
| SPF fail | +2 |
| DMARC fail | +2 |

| Score | Severity | Default Action |
|---|---|---|
| ≥ 10 | Critical | Quarantine + alert + block recommendation |
| 5–9 | High | Quarantine + alert |
| 1–4 | Medium | Quarantine only |
| > 0 suspicious | Low | Log only |
| 0 | Clean | No action |

---

## Disclaimer

This tool is intended for authorized security operations, incident response, and educational use only. Ensure you have appropriate authorization before scanning any email account. Unauthorized usage may violate legal or ethical guidelines.

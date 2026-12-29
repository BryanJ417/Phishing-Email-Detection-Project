# Phishing Email Analysis Tool

A Python tool that reads unread email over IMAP, extracts indicators (URLs, domains, IP addresses, file hashes, attachments), checks them against VirusTotal, scores each email, and quarantines the ones that look like phishing. It writes a JSON report per email, an audit log, and draft Splunk, Sigma and YARA rules.

---

## Features

- **IOC extraction**: URLs (plain text, HTML links, and defanged forms such as `hxxp://evil[.]example`), domains, IPv4 addresses, MD5/SHA1/SHA256 hashes in the body, and attachment hashes
- **VirusTotal enrichment**: each IOC is looked up in `/urls`, `/domains`, `/ip_addresses` or `/files`. Repeats within a run are looked up once. Failed lookups and IOCs VirusTotal does not know are recorded as such, not as clean.
- **Header analysis**: SPF, DKIM and DMARC results from the receiving server's `Authentication-Results` header, and Reply-To mismatch
- **Batch processing**: worker threads analyze emails and share one rate limiter. One thread does all mailbox and database work.
- **Quarantine on any IMAP server**: the original is removed only after the server confirms the copy
- **Reports**: JSON sections labeled with NIST SP 800-61 Rev. 2 incident response phases
- **Draft detection rules**: Splunk SPL, Sigma YAML and YARA hash rules built from IOCs that VirusTotal flags as malicious
- **Alerts**: HTML email for High and Critical, with IOCs defanged and links to VirusTotal
- **Audit log**: SQLite database and a daily JSONL file
- **Dry run**: analyze and report without moving or sending anything

---

## Requirements

- Python 3.11 or newer (tested on 3.11, 3.12 and 3.13)
- VirusTotal API key (free tier available at [virustotal.com](https://www.virustotal.com/gui/join-us)). The free API allows 4 requests per minute and 500 per day, and [its terms](https://docs.virustotal.com/reference/public-vs-premium-api) restrict commercial and business use.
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
EMAIL_ADDRESS=your_email@example.com
EMAIL_PASSWORD=your_app_password
VT_API_KEY=your_virustotal_api_key
ALERT_TO=security_team@example.com
```

> For Gmail, use an [App Password](https://support.google.com/accounts/answer/185833) rather than your account password.

**3. Do a dry run first, then a real one:**

```bash
python main.py --dry-run    # analyze and write reports; nothing is moved or sent
python main.py
```

A dry run still looks IOCs up on VirusTotal.

---

## Configuration

All settings are controlled via `.env`. `.env` is in `.gitignore`.

| Variable | Default | Description |
|---|---|---|
| `EMAIL_ADDRESS` | required | Email account to monitor |
| `EMAIL_PASSWORD` | required | Account password or app password |
| `VT_API_KEY` | required | VirusTotal API key |
| `IMAP_SERVER` | `imap.gmail.com` | IMAP server address |
| `IMAP_PORT` | `993` | IMAP SSL port |
| `SMTP_SERVER` | `smtp.gmail.com` | SMTP server for alert emails |
| `SMTP_PORT` | `587` | SMTP port (STARTTLS) |
| `ALERT_FROM` | `EMAIL_ADDRESS` | Alert sender and SMTP login |
| `ALERT_PASSWORD` | `EMAIL_PASSWORD` | SMTP password |
| `ALERT_TO` | `EMAIL_ADDRESS` | Security team alert recipient |
| `TRUSTED_AUTHSERV_ID` | `mx.google.com` for Gmail, otherwise empty | ID of your receiving mail server. `Authentication-Results` headers with another ID are ignored, because a sender can forge them. If empty, the topmost header's ID is trusted. |
| `MAX_WORKERS` | `4` | Concurrent email processing threads |
| `VT_REQUESTS_PER_MINUTE` | `4` | VT API rate limit (free tier = 4) |
| `VT_SUBMIT_UNKNOWN_URLS` | `false` | Upload URLs VirusTotal has not seen. This shares them with VirusTotal, and links in email can contain private tokens. |
| `MAX_EMAILS_PER_RUN` | `50` | Unread emails to process per run, newest first |
| `QUARANTINE_FOLDER` | `Quarantine` | IMAP folder for quarantined emails |
| `REPORTS_DIR` | `reports` | Output directory for JSON reports |
| `DB_PATH` | `phishing_alerts.db` | SQLite database path |
| `SEVERITY_CRITICAL`, `SEVERITY_HIGH`, `SEVERITY_MEDIUM` | `10`, `5`, `1` | Minimum score for each severity |

---

## Output

### Per-email JSON report (`reports/YYYY-MM-DD/{uuid}.json`)

Sections are labeled with incident response phases from NIST SP 800-61 Rev. 2. NIST [withdrew Rev. 2 in April 2025](https://csrc.nist.gov/pubs/sp/800/61/r2/final) and replaced it with [Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), which is organized around the Cybersecurity Framework (CSF) 2.0 instead. This tool keeps the Rev. 2 phases as labels and is not mapped to CSF 2.0; each report says so in its metadata.

```
report_metadata        — report ID, timestamp, NIST framework version
incident_summary       — severity, score, sender, subject  [Detection & Analysis]
authentication_analysis — DKIM/SPF/DMARC results, Reply-To mismatch  [Detection]
iocs                   — all extracted URLs, domains, IPs, hashes, attachments  [Detection]
virustotal_results     — per-IOC status, engine counts, threat labels, VT links  [Analysis]
containment            — recommended actions and the action taken  [Containment]
detection_rules        — Splunk SPL, SIGMA YAML, YARA hashes  [Eradication]
```

The rules are drafts to review before use. The Splunk index and field names (`email_logs`, `url`, `domain`, `src_ip`) and the Sigma `category: email` log source are placeholders for your own data.

### Campaign summary (`reports/YYYY-MM-DD/campaign_summary_HHMMSS.json`)

Rollup of one run: severity distribution, top malicious domains, top threat labels, sender domains, and how many emails failed to process.

### Audit log (`reports/audit_YYYY-MM-DD.jsonl`)

One JSON record per processed email, appended: timestamp, severity, IOC counts, authentication results and action taken. It is an ordinary file with no tamper protection.

### SQLite database (`phishing_alerts.db`)

One row per processed email, clean ones included, with IOCs, VirusTotal results, severity score and action taken.

---

## Processing Pipeline

```
IMAP inbox
    │
    ▼
email_handler.fetch_emails()        ← newest unread emails by UID (BODY.PEEK, stays unread)
    │
    ▼
[ThreadPoolExecutor: N workers]
    ├─ ioc_extractor.extract_iocs()            ← URLs, domains, IPs, hashes, attachments, auth headers
    └─ phishing_detection.enrich_ioc_bundle()  ← VT lookups through shared RateLimiter and VTCache
    │
    ▼
[main thread, one result at a time]
    ├─ report_generator.generate_ioc_report()
    ├─ [Medium and above] quarantine.quarantine_email()
    ├─ [High and Critical] alert.send_alert_email()
    └─ logger.log_event()                      ← SQLite + JSONL
    │
    ▼
report_generator.generate_campaign_summary()
```

---

### How quarantine avoids losing mail

- Emails are addressed by UID. Sequence numbers shift every time a message is removed, so using them can move or delete the wrong email.
- The original is marked deleted only after the server confirms the copy (`COPYUID`).
- Only that one UID is expunged. A plain `EXPUNGE` would also permanently remove anything else the user had marked for deletion.
- If the server does not support UIDPLUS, there is no `COPYUID`, so the tool checks that the email exists and that the copy succeeded. The original is then marked deleted but not expunged, and the action is recorded as `copied_not_removed`.

---

## Project Files

| File | Description |
|---|---|
| `main.py` | Orchestration: batch processing, actions, command line |
| `config.py` | Environment variable loader, all settings |
| `ioc_extractor.py` | IOC extraction: URLs, domains, IPs, hashes, attachments, auth headers |
| `phishing_detection.py` | VirusTotal lookups, RateLimiter, VTCache, severity scoring |
| `report_generator.py` | JSON reports, detection rules, campaign summary |
| `email_handler.py` | IMAP connection and email fetching |
| `quarantine.py` | Standard IMAP quarantine (any server) |
| `alert.py` | Severity-tiered HTML alert emails |
| `logger.py` | SQLite + JSONL audit logging |
| `.env.example` | Environment variable template |
| `tests/` | Offline tests with fictional emails |

---

## Severity Scoring

| Signal | Score |
|---|---|
| Each engine that calls an IOC malicious | +2 |
| Each engine that calls an IOC suspicious | +1 |
| Reply-To domain unrelated to the From domain | +3 |
| DKIM fail | +2 |
| SPF fail | +2 |
| DMARC fail | +2 |

| Score | Severity | Default Action |
|---|---|---|
| ≥ 10 | Critical | Quarantine + alert + block recommendation |
| 5–9 | High | Quarantine + alert |
| 1–4 | Medium | Quarantine only |
| 0, but some IOCs have no verdict | Unknown | Log only |
| 0 | Clean | Log only |

Things to know about these rules:

- Header signals alone can add up to 9, so an email can be High, quarantined and alerted on with no VirusTotal detection.
- One suspicious engine hit or one DKIM failure is enough for Medium, which quarantines. Forwarded mail and mailing lists often fail these checks. Raise `SEVERITY_MEDIUM` to be less aggressive; scores below it are then logged as Low. Low does not occur with the default thresholds.
- Only an explicit `fail` scores. `softfail`, `none` and error results are reported but add nothing.
- Unknown means nothing bad was found, but at least one IOC was not in VirusTotal, failed to look up, or was over the per-email limit.

---

## Limitations

- Each email gets at most 5 URL, 5 domain, 3 IP and 10 hash lookups. The rest are listed as `skipped`.
- On the free tier the rate limit, not the number of workers, sets the speed: an email with 10 new IOCs takes about 2.5 minutes.
- Emails that are not quarantined stay unread, so the next run analyzes them again.
- There is no allowlist. IPv6 addresses, QR codes, shortened-link targets and the contents of archives are not analyzed.
- The parent/subdomain check for Reply-To does not use the Public Suffix List, so sibling subdomains count as a mismatch.
- `Received` headers below your own server's can be forged, so IPs taken from them are leads, not proof.
- Reports and logs contain email metadata. Treat them as sensitive.

---

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests run offline against fictional emails, a small IMAP server on localhost, and stand-ins for SMTP and VirusTotal. They cover extraction, scoring, the quarantine safety rules, concurrency, and the full pipeline. Generated Sigma rules are parsed with pySigma and YARA rules are compiled with yara-python; the Splunk searches have not been run in Splunk. The automated tests do not cover a live mail server or the live VirusTotal API.

---

## Disclaimer

This tool is intended for authorized security operations, incident response, and educational use only. Ensure you have appropriate authorization before scanning any email account. Unauthorized usage may violate legal or ethical guidelines.

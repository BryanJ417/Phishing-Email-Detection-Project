import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from config import load_config
from email_handler import connect_to_email, fetch_emails
from ioc_extractor import extract_iocs
from phishing_detection import enrich_ioc_bundle, EnrichedReport, RateLimiter
from report_generator import (
    generate_ioc_report,
    write_report_to_disk,
    generate_campaign_summary,
)
from logger import log_event, get_severity_stats
from quarantine import quarantine_email
from alert import send_alert_email


def process_single_email(email_data: dict, config: dict, rate_limiter: RateLimiter,
                         mail=None) -> Optional[EnrichedReport]:
    """
    Full analysis pipeline for one email. Designed to run inside a ThreadPoolExecutor worker.
    Returns EnrichedReport, or None on unrecoverable failure.
    """
    try:
        email_id = email_data["id"]
        raw_message = email_data["raw_message"]

        # Step 1: Extract all IOCs (CPU-bound, no network)
        bundle = extract_iocs(raw_message, str(email_id))

        # Step 2: Enrich IOCs via VirusTotal (I/O-bound, uses rate limiter)
        enriched = enrich_ioc_bundle(bundle, config["VT_API_KEY"], rate_limiter, config)

        # Step 3: Generate NIST-aligned report and write to disk
        report = generate_ioc_report(enriched)
        report_path = write_report_to_disk(report, config["REPORTS_DIR"])
        print(f"[main] Report written: {report_path}")

        # Step 4: Take action based on severity
        action_taken = "logged_only"

        if enriched.is_phishing:
            # Quarantine (mail object is shared — IMAP operations are not thread-safe,
            # but we accept this risk for throughput; a queue-based approach would be safer
            # in very high volume environments)
            if mail is not None:
                quarantined = quarantine_email(mail, email_id, config["QUARANTINE_FOLDER"])
                if quarantined:
                    action_taken = "quarantined"

            # Send alert for high/critical severity
            if enriched.severity in ("critical", "high"):
                sent = send_alert_email(enriched, config)
                if sent:
                    action_taken = "quarantined_and_alerted" if "quarantined" in action_taken else "alerted"

        # Step 5: Log to SQLite + audit JSONL
        log_event(enriched, action_taken, config)

        severity_label = enriched.severity.upper()
        print(
            f"[main] Processed: [{severity_label}] {bundle.subject[:50]} "
            f"| {len(bundle.urls)} URLs, {len(bundle.domains)} domains, "
            f"{len(bundle.attachments)} attachments | action={action_taken}"
        )
        return enriched

    except Exception as e:
        print(f"[main] Failed to process email {email_data.get('id')}: {e}")
        return None


def run_batch(config: dict) -> None:
    """
    Main batch processing loop:
    1. Connect to IMAP and fetch unread emails
    2. Create shared RateLimiter
    3. Submit all emails to ThreadPoolExecutor
    4. Collect results and generate campaign summary
    """
    print("[main] Connecting to email server...")
    mail = connect_to_email(config)

    print("[main] Fetching unread emails...")
    emails = fetch_emails(mail, max_count=config["MAX_EMAILS_PER_RUN"])

    if not emails:
        print("[main] No unread emails found.")
        return

    print(f"[main] Processing {len(emails)} emails with {config['MAX_WORKERS']} workers "
          f"({config['VT_REQUESTS_PER_MINUTE']} VT req/min)...")

    rate_limiter = RateLimiter(config["VT_REQUESTS_PER_MINUTE"])
    results = []

    with ThreadPoolExecutor(max_workers=config["MAX_WORKERS"]) as executor:
        futures = {
            executor.submit(process_single_email, email_data, config, rate_limiter, mail): email_data
            for email_data in emails
        }

        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                results.append(result)

    # Post-incident campaign summary
    if results:
        summary = generate_campaign_summary(results)
        reports_dir = config["REPORTS_DIR"]
        from datetime import datetime, timezone
        date_dir = os.path.join(reports_dir, datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        os.makedirs(date_dir, exist_ok=True)
        summary_path = os.path.join(date_dir, "campaign_summary.json")
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        print("\n" + "=" * 60)
        print("TRIAGE SUMMARY")
        print("=" * 60)
        print(f"Emails analyzed:  {summary['total_emails_analyzed']}")
        print(f"Phishing detected: {summary['phishing_detected']}")
        print(f"Clean:            {summary['clean_emails']}")
        print(f"Severity breakdown: {summary['severity_distribution']}")
        if summary["top_malicious_domains"]:
            print(f"Top malicious domains: {list(summary['top_malicious_domains'].keys())[:5]}")
        print(f"Campaign summary: {summary_path}")
        print("=" * 60)

        # Show 24h stats from DB
        stats = get_severity_stats(config["DB_PATH"], since_hours=24)
        if "severity_counts" in stats:
            print(f"\n24h database totals: {stats['severity_counts']}")


def run():
    """Entry point."""
    config = load_config()
    run_batch(config)


if __name__ == "__main__":
    run()

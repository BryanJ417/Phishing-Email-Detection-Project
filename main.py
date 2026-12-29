import argparse
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from config import load_config
from email_handler import connect_to_email, disconnect, fetch_emails, open_inbox_for_quarantine
from ioc_extractor import extract_iocs
from phishing_detection import enrich_ioc_bundle, EnrichedReport, RateLimiter, VTCache
from report_generator import (
    generate_ioc_report,
    write_report_to_disk,
    generate_campaign_summary,
)
from logger import log_event, get_severity_stats, is_own_alert
from quarantine import quarantine_email
from alert import send_alert_email


def analyze_email(email_data: dict, config: dict, rate_limiter: RateLimiter,
                  cache: VTCache) -> EnrichedReport:
    """
    Extract and enrich one email. Runs in a worker thread, so it must not touch the
    IMAP connection or the database.
    """
    bundle = extract_iocs(email_data["raw_message"], email_data["id"].decode(),
                          config["TRUSTED_AUTHSERV_ID"])
    return enrich_ioc_bundle(bundle, config["VT_API_KEY"], rate_limiter, config, cache)


class Responder:
    """
    Acts on finished analyses: report, quarantine, alert, log. Used only from the main
    thread, because an IMAP connection cannot be shared between threads.
    """

    def __init__(self, config: dict, uidvalidity: str, dry_run: bool = False):
        self.config = config
        self.uidvalidity = uidvalidity
        self.dry_run = dry_run
        self.mail = None

    def handle(self, enriched: EnrichedReport, uid: bytes) -> str:
        """Returns the action taken, as recorded in the report and logs."""
        bundle = enriched.ioc_bundle

        # Written before acting, so the evidence exists even if a later step fails
        report = generate_ioc_report(enriched)
        report_path = write_report_to_disk(report, self.config["REPORTS_DIR"])

        action_taken = "logged_only"
        if enriched.is_phishing:
            if self.dry_run:
                action_taken = "dry_run"
            else:
                action_taken = self._quarantine(uid)
                if enriched.severity in ("critical", "high"):
                    sent = send_alert_email(enriched, self.config)
                    action_taken += "_and_alerted" if sent else "_alert_failed"

        report["containment"]["action_taken"] = action_taken
        log_event(enriched, action_taken, self.config)
        write_report_to_disk(report, self.config["REPORTS_DIR"])

        print(
            f"[main] Processed: [{enriched.severity.upper()}] {bundle.subject[:50]} "
            f"| {len(bundle.urls)} URLs, {len(bundle.domains)} domains, "
            f"{len(bundle.attachments)} attachments | action={action_taken} | {report_path}"
        )
        return action_taken

    def _quarantine(self, uid: bytes) -> str:
        try:
            self.mail = open_inbox_for_quarantine(self.config, self.uidvalidity, self.mail)
        except Exception as e:
            self.mail = None
            print(f"[main] Cannot quarantine UID {uid.decode()}: {e}")
            return "quarantine_failed"
        return quarantine_email(self.mail, uid, self.config["QUARANTINE_FOLDER"])


def run_batch(config: dict, dry_run: bool = False) -> None:
    """
    Main batch processing loop:
    1. Fetch unread emails, then close the connection
    2. Analyze emails in a ThreadPoolExecutor with a shared RateLimiter
    3. Act on each result in this thread as it completes
    4. Write the campaign summary
    """
    print("[main] Connecting to email server...")
    mail = connect_to_email(config)
    try:
        print("[main] Fetching unread emails...")
        emails, uidvalidity = fetch_emails(mail, max_count=config["MAX_EMAILS_PER_RUN"])
    finally:
        disconnect(mail)

    emails = [e for e in emails if not is_own_alert(
        str(e["raw_message"].get("Message-ID", "")).strip(), config["DB_PATH"])]
    if not emails:
        print("[main] No unread emails found.")
        return

    print(f"[main] Processing {len(emails)} emails with {config['MAX_WORKERS']} workers "
          f"({config['VT_REQUESTS_PER_MINUTE']} VT req/min)"
          f"{' - dry run, no quarantine or alerts' if dry_run else ''}...")

    rate_limiter = RateLimiter(config["VT_REQUESTS_PER_MINUTE"])
    cache = VTCache()
    responder = Responder(config, uidvalidity, dry_run)
    results = []
    failed = 0

    with ThreadPoolExecutor(max_workers=config["MAX_WORKERS"]) as executor:
        futures = {
            executor.submit(analyze_email, email_data, config, rate_limiter, cache): email_data["id"]
            for email_data in emails
        }
        for future in as_completed(futures):
            uid = futures[future]
            try:
                enriched = future.result()
                responder.handle(enriched, uid)
                results.append(enriched)
            except Exception as e:
                failed += 1
                print(f"[main] Failed to process email UID {uid.decode()}: {type(e).__name__}: {e}")
    disconnect(responder.mail)

    summary = generate_campaign_summary(results)
    summary["failed_emails"] = failed
    now = datetime.now(timezone.utc)
    date_dir = os.path.join(config["REPORTS_DIR"], now.strftime("%Y-%m-%d"))
    os.makedirs(date_dir, exist_ok=True)
    # Time in the name so a second run on the same day does not overwrite the first
    summary_path = os.path.join(date_dir, f"campaign_summary_{now.strftime('%H%M%S')}.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n" + "=" * 60)
    print("TRIAGE SUMMARY")
    print("=" * 60)
    print(f"Emails analyzed:   {len(results)}")
    print(f"Failed:            {failed}")
    if results:
        print(f"Phishing detected: {summary['phishing_detected']}")
        print(f"Clean:             {summary['clean_emails']}")
        print(f"Unknown:           {summary['unknown_emails']}")
        print(f"Severity breakdown: {summary['severity_distribution']}")
        if summary["top_malicious_domains"]:
            print(f"Top malicious domains: {list(summary['top_malicious_domains'].keys())[:5]}")
    print(f"Campaign summary: {summary_path}")
    print("=" * 60)

    stats = get_severity_stats(config["DB_PATH"], since_hours=24)
    if "severity_counts" in stats:
        print(f"\n24h database totals: {stats['severity_counts']}")


def run():
    """Entry point."""
    parser = argparse.ArgumentParser(description="Analyze unread emails for phishing indicators.")
    parser.add_argument("--dry-run", action="store_true",
                        help="analyze and write reports, but do not quarantine or send alerts")
    args = parser.parse_args()
    run_batch(load_config(), dry_run=args.dry_run)


if __name__ == "__main__":
    run()

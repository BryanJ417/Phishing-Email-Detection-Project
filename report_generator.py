import json
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import quote

from phishing_detection import EnrichedReport

# The report sections follow the Rev. 2 incident response phases. NIST withdrew Rev. 2 in
# April 2025; Rev. 3 replaces the phases with the CSF 2.0 Functions.
NIST_FRAMEWORK = "SP 800-61 Rev. 2 phases (withdrawn April 2025, superseded by Rev. 3)"


def generate_ioc_report(enriched_report: EnrichedReport) -> dict:
    """
    Generate an IOC report as a structured dict.
    Each section is tagged with a NIST SP 800-61 Rev. 2 incident response phase.
    """
    bundle = enriched_report.ioc_bundle
    report_id = str(uuid.uuid4())

    malicious_results = [r for r in enriched_report.vt_results if r.malicious_count > 0]
    statuses = Counter(r.status for r in enriched_report.vt_results)
    recommended_actions = _get_recommended_actions(enriched_report.severity)

    return {
        "report_metadata": {
            "report_id": report_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "nist_framework": NIST_FRAMEWORK,
            "schema_version": "1.1",
        },
        "incident_summary": {
            "nist_phase": "Detection & Analysis",
            "severity": enriched_report.severity,
            "severity_score": enriched_report.severity_score,
            "is_phishing": enriched_report.is_phishing,
            "email_id": bundle.email_id,
            "subject": bundle.subject,
            "sender": bundle.sender,
            "timestamp": bundle.timestamp,
            "processing_time_seconds": enriched_report.processing_time_seconds,
        },
        "authentication_analysis": {
            "nist_phase": "Detection",
            "dkim": bundle.dkim_result,
            "spf": bundle.spf_result,
            "dmarc": bundle.dmarc_result,
            "reply_to": bundle.reply_to,
            "reply_to_mismatch": bundle.reply_to_mismatch,
            "return_path": bundle.return_path,
            "x_mailer": bundle.x_mailer,
        },
        "iocs": {
            "nist_phase": "Detection",
            "urls": bundle.urls,
            "domains": bundle.domains,
            "ip_addresses": bundle.ip_addresses,
            "file_hashes": bundle.body_hashes,
            "attachments": [
                {
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "md5": a.md5,
                    "sha1": a.sha1,
                    "sha256": a.sha256,
                    "size_bytes": a.size_bytes,
                }
                for a in bundle.attachments
            ],
        },
        "virustotal_results": {
            "nist_phase": "Analysis",
            "total_iocs_checked": statuses["found"] + statuses["not_found"],
            "no_verdict_iocs": statuses["not_found"],
            "failed_lookups": statuses["error"],
            "skipped_iocs": statuses["skipped"],
            "malicious_iocs": len(malicious_results),
            "results": [
                {
                    "ioc_type": r.ioc_type,
                    "ioc_value": r.ioc_value,
                    "status": r.status,
                    "detail": r.detail,
                    "malicious_count": r.malicious_count,
                    "suspicious_count": r.suspicious_count,
                    "total_engines": r.total_engines,
                    "threat_labels": r.threat_labels,
                    "vt_link": r.vt_link,
                }
                for r in enriched_report.vt_results
            ],
        },
        "containment": {
            "nist_phase": "Containment",
            "recommended_actions": recommended_actions,
            "action_taken": None,  # filled in by main.py after the action
        },
        "detection_rules": {
            "nist_phase": "Eradication",
            **generate_detection_rules(enriched_report),
        },
    }


def defang(text: str) -> str:
    """Make URLs and domains unclickable: http://a.example -> hxxp://a[.]example"""
    text = re.sub(r"http(s?)://", r"hxxp\1://", text, flags=re.IGNORECASE)
    return re.sub(r"\.(?=\w)", "[.]", text)


def generate_alert_summary(enriched_report: EnrichedReport) -> str:
    """Plain-text SOC analyst summary suitable for a ticket. Sender-controlled text is defanged."""
    bundle = enriched_report.ioc_bundle
    lines = [
        f"SEVERITY:    {enriched_report.severity.upper()}",
        f"SUBJECT:     {defang(bundle.subject)}",
        f"SENDER:      {defang(bundle.sender)}",
        f"REPLY-TO:    {defang(bundle.reply_to) or 'N/A'}" +
        (" [MISMATCH]" if bundle.reply_to_mismatch else ""),
        f"AUTH:        DKIM={bundle.dkim_result} | SPF={bundle.spf_result} | DMARC={bundle.dmarc_result}",
        "",
        "TOP MALICIOUS IOCs:",
    ]

    malicious = sorted(
        [r for r in enriched_report.vt_results if r.malicious_count > 0],
        key=lambda r: r.malicious_count,
        reverse=True,
    )
    if malicious:
        for r in malicious[:5]:
            lines.append(f"  [{r.ioc_type.upper()}] {defang(r.ioc_value)}")
            lines.append(f"    Detections: {r.malicious_count}/{r.total_engines}")
            if r.threat_labels:
                lines.append(f"    Labels: {', '.join(r.threat_labels[:3])}")
            lines.append(f"    VT Link: {r.vt_link}")
    else:
        lines.append("  None confirmed malicious via VirusTotal")

    lines.append("")
    lines.append(f"RECOMMENDED ACTION: {_get_recommended_actions(enriched_report.severity)[0]}")

    return "\n".join(lines)


def generate_detection_rules(enriched_report: EnrichedReport) -> dict:
    """
    Generate Splunk SPL, SIGMA YAML, and YARA hash rules from confirmed malicious IOCs.
    A rule is None when there is nothing to put in it. URLs come from the attacker, so
    every value goes through _rule_value() before it is placed inside a rule.
    """
    malicious: Dict[str, List[str]] = {"url": [], "domain": [], "ip": [], "hash": []}
    for r in enriched_report.vt_results:
        if r.malicious_count > 0:
            malicious[r.ioc_type].append(_rule_value(r.ioc_value))
    attachment_hashes = {a.sha256 for a in enriched_report.ioc_bundle.attachments}

    return {
        "splunk_spl": _build_spl(malicious, enriched_report.severity),
        "sigma": _build_sigma(malicious, enriched_report.severity),
        "yara_hashes": _build_yara([h for h in malicious["hash"] if h in attachment_hashes],
                                   enriched_report.severity),
    }


def _rule_value(value: str) -> str:
    """
    Percent-encode everything that is not plain URL text. This removes quotes, backslashes,
    backticks, pipes, asterisks and line breaks, so a value cannot end its string or act
    as a wildcard in SPL, YAML or YARA.
    """
    return quote(value, safe=":/?#[]@!$&()+,;=%-._~")


def _build_spl(malicious: Dict[str, List[str]], severity: str) -> Optional[str]:
    # Index and field names are placeholders; change them to match your own data
    fields = {"url": "url", "domain": "domain", "ip": "src_ip"}
    conditions = [f'{fields[t]}="{v}"' for t in fields for v in malicious[t]]
    if not conditions:
        return None
    return (
        f'index=email_logs ({" OR ".join(conditions)})\n'
        f'| eval severity="{severity}"\n'
        f'| table _time, sender, subject, url, domain, src_ip, severity'
    )


def _build_sigma(malicious: Dict[str, List[str]], severity: str) -> Optional[str]:
    values = malicious["url"] + malicious["domain"] + malicious["ip"]
    if not values:
        return None
    # "?" is a single-character wildcard in Sigma and is escaped with a backslash
    keywords = "\n".join("    - '{}'".format(v.replace("?", "\\?")) for v in values)
    return f"""title: Phishing Email IOC Match
id: {uuid.uuid4()}
status: experimental
description: Detects phishing email IOCs identified by VirusTotal analysis
references:
  - https://www.virustotal.com
author: Phishing Email Analysis Tool
date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}
tags:
  - attack.initial-access
  - attack.t1566
logsource:
  category: email
detection:
  keywords:
{keywords}
  condition: keywords
falsepositives:
  - Legitimate services sharing infrastructure with malicious actors
level: {'high' if severity in ('critical', 'high') else 'medium'}
"""


def _build_yara(sha256_hashes: List[str], severity: str) -> Optional[str]:
    if not sha256_hashes:
        return None
    hash_conditions = " or\n        ".join(
        f'hash.sha256(0, filesize) == "{h}"' for h in sha256_hashes
    )
    return f"""import "hash"

rule PhishingAttachment_{sha256_hashes[0][:8]} {{
    meta:
        description = "Malicious attachment identified via VirusTotal"
        severity = "{severity}"
    condition:
        {hash_conditions}
}}"""


def write_report_to_disk(report: dict, reports_dir: str) -> str:
    """Write JSON report to reports/YYYY-MM-DD/{report_id}.json. Returns file path."""
    date_dir = os.path.join(
        reports_dir,
        datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    )
    os.makedirs(date_dir, exist_ok=True)
    report_id = report["report_metadata"]["report_id"]
    file_path = os.path.join(date_dir, f"{report_id}.json")
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    return file_path


def generate_campaign_summary(enriched_reports: List[EnrichedReport]) -> dict:
    """
    Post-incident summary across a full batch run.
    Groups by sender domain, top malicious domains, severity distribution.
    """
    if not enriched_reports:
        return {}

    severity_counts = Counter(r.severity for r in enriched_reports)
    phishing_count = sum(1 for r in enriched_reports if r.is_phishing)

    sender_domains = Counter()
    for r in enriched_reports:
        if r.ioc_bundle.sender_domain:
            sender_domains[r.ioc_bundle.sender_domain] += 1

    top_malicious_domains = Counter()
    top_malicious_urls = Counter()
    all_threat_labels = Counter()

    for r in enriched_reports:
        for vt in r.vt_results:
            if vt.malicious_count > 0:
                if vt.ioc_type == "domain":
                    top_malicious_domains[vt.ioc_value] += vt.malicious_count
                elif vt.ioc_type == "url":
                    top_malicious_urls[vt.ioc_value] += vt.malicious_count
                for label in vt.threat_labels:
                    all_threat_labels[label] += 1

    return {
        "nist_phase": "Post-Incident Activity",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_emails_analyzed": len(enriched_reports),
        "phishing_detected": phishing_count,
        "clean_emails": severity_counts["clean"],
        "unknown_emails": severity_counts["unknown"],
        "severity_distribution": dict(severity_counts),
        "top_sender_domains": dict(sender_domains.most_common(10)),
        "top_malicious_domains": dict(top_malicious_domains.most_common(10)),
        "top_malicious_urls": dict(top_malicious_urls.most_common(5)),
        "top_threat_labels": dict(all_threat_labels.most_common(10)),
        "avg_processing_time_seconds": round(
            sum(r.processing_time_seconds for r in enriched_reports) / len(enriched_reports), 2
        ),
    }


def _get_recommended_actions(severity: str) -> List[str]:
    """Return NIST Containment/Eradication recommended actions by severity."""
    actions = {
        "critical": [
            "Immediately quarantine email and block sender domain at mail gateway",
            "Block all identified malicious URLs and IPs at perimeter firewall",
            "Initiate incident response — notify SOC lead and management",
            "Scan endpoints that received similar emails for compromise indicators",
            "Review the generated Splunk SPL and SIGMA rules, then deploy to SIEM",
        ],
        "high": [
            "Quarantine email and flag sender domain for monitoring",
            "Block identified malicious URLs at proxy/email gateway",
            "Alert user who received email — conduct phishing awareness check",
            "Add malicious IOCs to threat intelligence platform",
            "Review the generated detection rules, then deploy to SIEM",
        ],
        "medium": [
            "Quarantine email for analyst review",
            "Flag suspicious URLs for secondary analysis",
            "Monitor sender domain for additional suspicious activity",
            "Consider blocking sender at mail gateway pending further review",
        ],
        "low": [
            "Log and monitor — no immediate action required",
            "Flag for weekly threat intelligence review",
        ],
        "clean": [
            "No action required — VirusTotal and header checks found nothing",
        ],
        "unknown": [
            "No malicious signals, but some IOCs have no VirusTotal verdict — review if suspicious",
        ],
    }
    return actions.get(severity, ["Review manually"])

import json
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import List

from phishing_detection import EnrichedReport, VTResult


def generate_ioc_report(enriched_report: EnrichedReport) -> dict:
    """
    Generate a NIST SP 800-61 Rev. 2 aligned IOC report as a structured dict.
    Each section is tagged with the corresponding NIST IR phase.
    """
    bundle = enriched_report.ioc_bundle
    report_id = str(uuid.uuid4())

    malicious_results = [r for r in enriched_report.vt_results if r.malicious_count > 0]
    recommended_actions = _get_recommended_actions(enriched_report.severity)

    return {
        "report_metadata": {
            "report_id": report_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "nist_framework": "SP 800-61 Rev. 2",
            "schema_version": "1.0",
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
            "total_iocs_checked": len(enriched_report.vt_results),
            "malicious_iocs": len(malicious_results),
            "results": [
                {
                    "ioc_type": r.ioc_type,
                    "ioc_value": r.ioc_value,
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
            "action_taken": None,  # filled in by logger after action
        },
        "detection_rules": {
            "nist_phase": "Eradication",
            **generate_detection_rules(enriched_report),
        },
    }


def generate_alert_summary(enriched_report: EnrichedReport) -> str:
    """Plain-text SOC analyst summary suitable for a ticket or Slack alert."""
    bundle = enriched_report.ioc_bundle
    lines = [
        f"SEVERITY:    {enriched_report.severity.upper()}",
        f"SUBJECT:     {bundle.subject}",
        f"SENDER:      {bundle.sender}",
        f"REPLY-TO:    {bundle.reply_to or 'N/A'}" +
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
            lines.append(f"  [{r.ioc_type.upper()}] {r.ioc_value}")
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
    """
    bundle = enriched_report.ioc_bundle
    malicious = [r for r in enriched_report.vt_results if r.malicious_count > 0]

    malicious_urls = [r.ioc_value for r in malicious if r.ioc_type == "url"]
    malicious_domains = [r.ioc_value for r in malicious if r.ioc_type == "domain"]
    malicious_ips = [r.ioc_value for r in malicious if r.ioc_type == "ip"]
    malicious_hashes = [r.ioc_value for r in malicious if r.ioc_type == "hash"]

    # Splunk SPL
    conditions = []
    if malicious_urls:
        url_list = " OR ".join(f'url="{u}"' for u in malicious_urls)
        conditions.append(f"({url_list})")
    if malicious_domains:
        domain_list = " OR ".join(f'domain="{d}"' for d in malicious_domains)
        conditions.append(f"({domain_list})")
    if malicious_ips:
        ip_list = " OR ".join(f'src_ip="{ip}"' for ip in malicious_ips)
        conditions.append(f"({ip_list})")

    if conditions:
        spl = (
            f'index=email_logs {" OR ".join(conditions)}\n'
            f'| eval severity="{enriched_report.severity}"\n'
            f'| eval sender="{bundle.sender}"\n'
            f'| table _time, sender, subject, url, domain, src_ip, severity'
        )
    else:
        spl = "| No malicious IOCs identified for detection rule generation"

    # SIGMA YAML
    sigma_condition_parts = []
    if malicious_domains:
        sigma_condition_parts.append("keywords")
    sigma = f"""title: Phishing Email IOC Match
status: experimental
description: Detects phishing email IOCs identified by VirusTotal analysis
author: Phishing Email Analysis Tool
date: {datetime.now(timezone.utc).strftime('%Y/%m/%d')}
references:
  - https://www.virustotal.com
logsource:
  category: email
detection:
  keywords:
{chr(10).join(f"    - '{d}'" for d in (malicious_domains + malicious_ips)[:10])}
  condition: keywords
falsepositives:
  - Legitimate services sharing infrastructure with malicious actors
level: {'high' if enriched_report.severity in ('critical', 'high') else 'medium'}
"""

    # YARA hashes
    sha256_hashes = []
    for a in bundle.attachments:
        if a.sha256 in malicious_hashes or a.sha256 in [
            r.ioc_value for r in malicious if r.ioc_type == "hash"
        ]:
            sha256_hashes.append(a.sha256)

    if sha256_hashes:
        hash_conditions = " or\n        ".join(
            f'hash.sha256(0, filesize) == "{h}"' for h in sha256_hashes
        )
        yara = f"""rule PhishingAttachment {{
    meta:
        description = "Malicious attachment identified via VirusTotal"
        severity = "{enriched_report.severity}"
    condition:
        {hash_conditions}
}}"""
    else:
        yara = "// No confirmed malicious attachment hashes for YARA rule"

    return {
        "splunk_spl": spl,
        "sigma": sigma,
        "yara_hashes": yara,
    }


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
        sender = r.ioc_bundle.sender
        if "@" in sender:
            domain = sender.split("@")[-1].strip(">")
            sender_domains[domain] += 1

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
        "clean_emails": len(enriched_reports) - phishing_count,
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
            "Deploy Splunk SPL and SIGMA detection rules to SIEM immediately",
        ],
        "high": [
            "Quarantine email and flag sender domain for monitoring",
            "Block identified malicious URLs at proxy/email gateway",
            "Alert user who received email — conduct phishing awareness check",
            "Add malicious IOCs to threat intelligence platform",
            "Deploy generated detection rules to SIEM within 4 hours",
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
            "No action required — email cleared by analysis",
            "Release from quarantine if held",
        ],
    }
    return actions.get(severity, ["Review manually"])

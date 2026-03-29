import base64
import time
import threading
from dataclasses import dataclass, field
from typing import List, Optional
import requests

from ioc_extractor import IOCBundle


@dataclass
class VTResult:
    ioc_type: str       # "url", "domain", "ip", "hash"
    ioc_value: str
    malicious_count: int
    suspicious_count: int
    harmless_count: int
    total_engines: int
    reputation_score: int
    threat_labels: List[str]
    vt_link: str
    raw_response: dict


@dataclass
class EnrichedReport:
    ioc_bundle: IOCBundle
    vt_results: List[VTResult] = field(default_factory=list)
    severity: str = "clean"
    severity_score: int = 0
    is_phishing: bool = False
    processing_time_seconds: float = 0.0


class RateLimiter:
    """Token bucket rate limiter, thread-safe."""

    def __init__(self, requests_per_minute: int):
        self._interval = 60.0 / max(requests_per_minute, 1)
        self._lock = threading.Lock()
        self._last_request_time = 0.0

    def acquire(self) -> None:
        """Block until a token is available."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            if elapsed < self._interval:
                time.sleep(self._interval - elapsed)
            self._last_request_time = time.monotonic()


def enrich_ioc_bundle(bundle: IOCBundle, api_key: str, rate_limiter: RateLimiter, config: dict) -> EnrichedReport:
    """Enrich all IOCs in the bundle via VirusTotal API."""
    start = time.time()
    vt_results = []

    thresholds = config.get("SEVERITY_THRESHOLDS", {"critical": 10, "high": 5, "medium": 1})

    # Limit IOCs per type to avoid excessive API calls
    for url in bundle.urls[:5]:
        result = _lookup_url(url, api_key, rate_limiter)
        if result:
            vt_results.append(result)

    for domain in bundle.domains[:5]:
        result = _lookup_domain(domain, api_key, rate_limiter)
        if result:
            vt_results.append(result)

    for ip in bundle.ip_addresses[:3]:
        result = _lookup_ip(ip, api_key, rate_limiter)
        if result:
            vt_results.append(result)

    for attachment in bundle.attachments[:5]:
        result = _lookup_hash(attachment.sha256, api_key, rate_limiter)
        if result:
            vt_results.append(result)

    for h in bundle.body_hashes[:5]:
        result = _lookup_hash(h, api_key, rate_limiter)
        if result:
            vt_results.append(result)

    severity, score = _calculate_severity(vt_results, bundle, thresholds)
    is_phishing = severity in ("critical", "high", "medium")

    return EnrichedReport(
        ioc_bundle=bundle,
        vt_results=vt_results,
        severity=severity,
        severity_score=score,
        is_phishing=is_phishing,
        processing_time_seconds=round(time.time() - start, 2),
    )


def _lookup_url(url: str, api_key: str, rate_limiter: RateLimiter) -> Optional[VTResult]:
    """Look up URL reputation on VirusTotal."""
    try:
        rate_limiter.acquire()
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        headers = {"x-apikey": api_key}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=15,
        )
        if resp.status_code == 404:
            rate_limiter.acquire()
            requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=15,
            )
            return VTResult(
                ioc_type="url", ioc_value=url,
                malicious_count=0, suspicious_count=0, harmless_count=0,
                total_engines=0, reputation_score=0, threat_labels=[],
                vt_link=_build_vt_link("url", url), raw_response={},
            )
        if resp.status_code != 200:
            return None
        return _parse_vt_response(resp.json(), "url", url)
    except Exception as e:
        print(f"[vt] URL lookup failed for {url[:50]}: {e}")
        return None


def _lookup_domain(domain: str, api_key: str, rate_limiter: RateLimiter) -> Optional[VTResult]:
    """Look up domain reputation on VirusTotal."""
    try:
        rate_limiter.acquire()
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": api_key},
            timeout=15,
        )
        if resp.status_code != 200:
            return None
        return _parse_vt_response(resp.json(), "domain", domain)
    except Exception as e:
        print(f"[vt] Domain lookup failed for {domain}: {e}")
        return None


def _lookup_ip(ip: str, api_key: str, rate_limiter: RateLimiter) -> Optional[VTResult]:
    """Look up IP address reputation on VirusTotal."""
    try:
        rate_limiter.acquire()
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": api_key},
            timeout=15,
        )
        if resp.status_code != 200:
            return None
        return _parse_vt_response(resp.json(), "ip", ip)
    except Exception as e:
        print(f"[vt] IP lookup failed for {ip}: {e}")
        return None


def _lookup_hash(file_hash: str, api_key: str, rate_limiter: RateLimiter) -> Optional[VTResult]:
    """Look up file hash reputation on VirusTotal. Works for MD5, SHA1, SHA256."""
    try:
        rate_limiter.acquire()
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": api_key},
            timeout=15,
        )
        if resp.status_code != 200:
            return None
        return _parse_vt_response(resp.json(), "hash", file_hash)
    except Exception as e:
        print(f"[vt] Hash lookup failed for {file_hash[:16]}...: {e}")
        return None


def _parse_vt_response(data: dict, ioc_type: str, ioc_value: str) -> VTResult:
    """Parse VirusTotal API response into a VTResult."""
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    threat_labels = []
    for engine_result in results.values():
        if engine_result.get("category") in ("malicious", "suspicious"):
            label = engine_result.get("result")
            if label and label not in threat_labels:
                threat_labels.append(label)

    return VTResult(
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        malicious_count=stats.get("malicious", 0),
        suspicious_count=stats.get("suspicious", 0),
        harmless_count=stats.get("harmless", 0),
        total_engines=sum(stats.values()) if stats else 0,
        reputation_score=attrs.get("reputation", 0),
        threat_labels=threat_labels[:10],
        vt_link=_build_vt_link(ioc_type, ioc_value),
        raw_response=data,
    )


def _calculate_severity(vt_results: List[VTResult], bundle: IOCBundle, thresholds: dict) -> tuple:
    """Score severity based on malicious counts and email authentication failures."""
    score = 0

    for result in vt_results:
        score += result.malicious_count * 2
        score += result.suspicious_count

    if bundle.reply_to_mismatch:
        score += 3
    if bundle.dkim_result == "fail":
        score += 2
    if bundle.spf_result == "fail":
        score += 2
    if bundle.dmarc_result == "fail":
        score += 2

    if score >= thresholds.get("critical", 10):
        return "critical", score
    elif score >= thresholds.get("high", 5):
        return "high", score
    elif score >= thresholds.get("medium", 1):
        return "medium", score
    elif any(r.suspicious_count > 0 for r in vt_results):
        return "low", score
    return "clean", score


def _build_vt_link(ioc_type: str, ioc_value: str) -> str:
    """Return the direct VirusTotal GUI URL for the IOC."""
    base = "https://www.virustotal.com/gui"
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().rstrip("=")
        return f"{base}/url/{url_id}"
    elif ioc_type == "domain":
        return f"{base}/domain/{ioc_value}"
    elif ioc_type == "ip":
        return f"{base}/ip-address/{ioc_value}"
    elif ioc_type == "hash":
        return f"{base}/file/{ioc_value}"
    return base

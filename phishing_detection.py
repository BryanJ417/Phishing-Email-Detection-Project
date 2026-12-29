import base64
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from urllib.parse import quote

import requests

from ioc_extractor import IOCBundle

_VT_API = "https://www.virustotal.com/api/v3"
_VT_ENDPOINTS = {"url": "urls", "domain": "domains", "ip": "ip_addresses", "hash": "files"}
_VT_GUI_PATHS = {"url": "url", "domain": "domain", "ip": "ip-address", "hash": "file"}

# Most IOCs looked up per email, to protect the API quota
_MAX_LOOKUPS = {"url": 5, "domain": 5, "ip": 3, "hash": 10}


@dataclass
class VTResult:
    ioc_type: str       # "url", "domain", "ip", "hash"
    ioc_value: str
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    total_engines: int = 0
    reputation_score: int = 0
    threat_labels: List[str] = field(default_factory=list)
    vt_link: str = ""
    # "found": engines gave a verdict. "not_found": VirusTotal has no verdict for it.
    # "error": the lookup failed. "skipped": over the per-email limit.
    # Only "found" with zero detections is evidence that an IOC is clean.
    status: str = "found"
    detail: str = ""


@dataclass
class EnrichedReport:
    ioc_bundle: IOCBundle
    vt_results: List[VTResult] = field(default_factory=list)
    severity: str = "clean"
    severity_score: int = 0
    is_phishing: bool = False
    processing_time_seconds: float = 0.0


class RateLimiter:
    """
    Spaces requests evenly across all threads. Sleeping while holding the lock is
    deliberate: waiting threads queue on the lock, so no two can start a request
    inside the same interval.
    """

    def __init__(self, requests_per_minute: int):
        self._interval = 60.0 / max(requests_per_minute, 1)
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> None:
        """Block until the next request may be sent."""
        with self._lock:
            wait = self._next_allowed - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._next_allowed = time.monotonic() + self._interval


class VTCache:
    """
    Remembers lookups for one batch so an IOC seen in several emails costs one request.
    The per-IOC lock makes a second thread wait for a lookup already in progress.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._ioc_locks: Dict[tuple, threading.Lock] = {}
        self._results: Dict[tuple, VTResult] = {}

    def get_or_lookup(self, key: tuple, lookup: Callable[[], VTResult]) -> VTResult:
        with self._lock:
            ioc_lock = self._ioc_locks.setdefault(key, threading.Lock())
        with ioc_lock:
            if key in self._results:
                return self._results[key]
            result = lookup()
            if result.status != "error":  # let a later email retry a failed lookup
                self._results[key] = result
            return result


def enrich_ioc_bundle(bundle: IOCBundle, api_key: str, rate_limiter: RateLimiter, config: dict,
                      cache: Optional[VTCache] = None) -> EnrichedReport:
    """Enrich the IOCs in the bundle via VirusTotal API."""
    start = time.time()
    cache = cache or VTCache()
    vt_results = []
    thresholds = config.get("SEVERITY_THRESHOLDS", {"critical": 10, "high": 5, "medium": 1})
    submit_unknown = config.get("VT_SUBMIT_UNKNOWN_URLS", False)

    # dict.fromkeys: a hash can be both an attachment and quoted in the body
    hashes = list(dict.fromkeys([a.sha256 for a in bundle.attachments] + bundle.body_hashes))
    iocs = {"url": bundle.urls, "domain": bundle.domains, "ip": bundle.ip_addresses, "hash": hashes}

    for ioc_type, values in iocs.items():
        limit = _MAX_LOOKUPS[ioc_type]
        for value in values[:limit]:
            vt_results.append(cache.get_or_lookup(
                (ioc_type, value),
                lambda: _lookup(ioc_type, value, api_key, rate_limiter, submit_unknown),
            ))
        for value in values[limit:]:
            vt_results.append(VTResult(ioc_type, value, status="skipped",
                                       detail="per-email lookup limit"))

    severity, score = _calculate_severity(vt_results, bundle, thresholds)

    return EnrichedReport(
        ioc_bundle=bundle,
        vt_results=vt_results,
        severity=severity,
        severity_score=score,
        is_phishing=severity in ("critical", "high", "medium"),
        processing_time_seconds=round(time.time() - start, 2),
    )


def _lookup(ioc_type: str, value: str, api_key: str, rate_limiter: RateLimiter,
            submit_unknown: bool = False) -> VTResult:
    """Look up one IOC on VirusTotal. Always returns a result; check its status."""
    headers = {"x-apikey": api_key}
    # VT identifies a URL by its unpadded URL-safe base64 form
    ioc_id = _url_id(value) if ioc_type == "url" else quote(value, safe="")
    try:
        rate_limiter.acquire()
        resp = requests.get(f"{_VT_API}/{_VT_ENDPOINTS[ioc_type]}/{ioc_id}",
                            headers=headers, timeout=15)
        if resp.status_code == 404:
            detail = "not in VirusTotal"
            if ioc_type == "url" and submit_unknown:
                rate_limiter.acquire()
                post = requests.post(f"{_VT_API}/urls", headers=headers,
                                     data={"url": value}, timeout=15)
                detail += ("; submitted for scanning" if post.status_code == 200
                           else f"; submission failed (HTTP {post.status_code})")
            return VTResult(ioc_type, value, status="not_found", detail=detail)
        if resp.status_code != 200:
            print(f"[vt] {ioc_type} lookup failed: HTTP {resp.status_code}")
            return VTResult(ioc_type, value, status="error", detail=f"HTTP {resp.status_code}")
        return _parse_vt_response(resp.json(), ioc_type, value)
    except (requests.RequestException, ValueError, AttributeError, TypeError) as e:
        print(f"[vt] {ioc_type} lookup failed: {type(e).__name__}")
        return VTResult(ioc_type, value, status="error", detail=type(e).__name__)


def _url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _parse_vt_response(data: dict, ioc_type: str, ioc_value: str) -> VTResult:
    """Parse VirusTotal API response into a VTResult."""
    obj = data.get("data", {})
    attrs = obj.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    threat_labels = []
    for engine_result in attrs.get("last_analysis_results", {}).values():
        if engine_result.get("category") in ("malicious", "suspicious"):
            label = engine_result.get("result")
            if label and label not in threat_labels:
                threat_labels.append(label)

    # Leave out engines that timed out or do not support the file type
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))

    return VTResult(
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        malicious_count=stats.get("malicious", 0),
        suspicious_count=stats.get("suspicious", 0),
        harmless_count=stats.get("harmless", 0),
        total_engines=total,
        reputation_score=attrs.get("reputation", 0),
        threat_labels=threat_labels[:10],
        vt_link=(f"https://www.virustotal.com/gui/{_VT_GUI_PATHS[ioc_type]}/"
                 f"{quote(obj.get('id') or ioc_value, safe='')}"),
        status="found" if total else "not_found",
        detail="" if total else "no engine verdicts",
    )


def _calculate_severity(vt_results: List[VTResult], bundle: IOCBundle, thresholds: dict) -> tuple:
    """Score severity based on malicious counts and email authentication failures."""
    score = 0

    for result in vt_results:
        score += result.malicious_count * 2
        score += result.suspicious_count

    if bundle.reply_to_mismatch:
        score += 3
    # Only an explicit "fail" scores. softfail, none and errors are reported but not scored.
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
    elif score > 0:
        return "low", score
    # Nothing bad was found, but that only means "clean" if every IOC got a verdict
    if any(r.status != "found" for r in vt_results):
        return "unknown", score
    return "clean", score

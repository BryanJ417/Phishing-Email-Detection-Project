import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import phishing_detection as pd
from conftest import load
from fakes import FakeVirusTotal
from ioc_extractor import IOCBundle, extract_iocs

FAST = pd.RateLimiter(1_000_000)


def bundle(**kwargs):
    return IOCBundle("1", "", "", "", "", kwargs.pop("reply_to_mismatch", False), "", **kwargs)


def enrich(b, **config):
    return pd.enrich_ioc_bundle(b, "key", FAST, config)


@pytest.mark.parametrize("malicious, suspicious, headers, expected", [
    (0, 0, {}, ("clean", 0)),
    (0, 1, {}, ("medium", 1)),
    (2, 0, {}, ("medium", 4)),
    (2, 1, {}, ("high", 5)),
    (4, 1, {}, ("high", 9)),
    (5, 0, {}, ("critical", 10)),
    (0, 0, {"dkim_result": "fail"}, ("medium", 2)),
    (0, 0, {"reply_to_mismatch": True, "spf_result": "fail"}, ("high", 5)),
    # header signals alone: at most 9, so High but never Critical
    (0, 0, {"reply_to_mismatch": True, "dkim_result": "fail", "spf_result": "fail",
            "dmarc_result": "fail"}, ("high", 9)),
    (0, 0, {"dkim_result": "none", "spf_result": "softfail", "dmarc_result": "permerror"}, ("clean", 0)),
])
def test_readme_scoring_table(malicious, suspicious, headers, expected):
    vt = [pd.VTResult("url", "u", malicious, suspicious, total_engines=70)]
    assert pd._calculate_severity(vt, bundle(**headers), {"critical": 10, "high": 5, "medium": 1}) == expected


def test_low_needs_a_raised_medium_threshold():
    vt = [pd.VTResult("url", "u", 0, 1, total_engines=70)]
    assert pd._calculate_severity(vt, bundle(), {"critical": 10, "high": 5, "medium": 2}) == ("low", 1)


def test_all_clean_verdicts_is_clean(offline):
    r = enrich(bundle(urls=["http://a.example/?q=1"]))
    assert r.severity == "clean" and r.vt_results[0].status == "found"
    assert r.vt_results[0].total_engines == 60      # engines that timed out are not counted


@pytest.mark.parametrize("code", [401, 429, 500])
def test_failed_lookup_is_not_clean(offline, code):
    offline(FakeVirusTotal(fail_with=code))
    r = enrich(bundle(domains=["a.example"]))
    assert r.severity == "unknown"
    assert (r.vt_results[0].status, r.vt_results[0].detail) == ("error", f"HTTP {code}")


def test_network_error_is_not_clean(monkeypatch):
    def fail(*args, **kwargs):
        raise pd.requests.ConnectionError("down")
    monkeypatch.setattr(pd.requests, "get", fail)
    assert enrich(bundle(domains=["a.example"])).severity == "unknown"


def test_unknown_url_is_not_clean_and_not_uploaded_by_default(offline):
    url = "http://a.example/reset?token=private"
    vt = offline(FakeVirusTotal(unknown=[url]))
    r = enrich(bundle(urls=[url]))
    assert r.severity == "unknown" and r.vt_results[0].status == "not_found"
    assert vt.submitted == []
    enrich(bundle(urls=[url]), VT_SUBMIT_UNKNOWN_URLS=True)
    assert vt.submitted == [url]


def test_iocs_over_the_limit_are_reported_as_skipped(offline):
    r = enrich(bundle(urls=[f"http://a.example/{i}" for i in range(7)]))
    assert [x.status for x in r.vt_results] == ["found"] * 5 + ["skipped"] * 2
    assert r.severity == "unknown"


def test_repeat_iocs_are_looked_up_once_across_threads(offline, monkeypatch):
    vt = offline(FakeVirusTotal())
    slow_get = vt.get
    monkeypatch.setattr(pd.requests, "get", lambda *a, **k: (time.sleep(0.05), slow_get(*a, **k))[1])
    cache = pd.VTCache()
    b = extract_iocs(load("credential_phish"), "1")
    with ThreadPoolExecutor(8) as pool:
        reports = list(pool.map(lambda _: pd.enrich_ioc_bundle(b, "key", FAST, {}, cache), range(8)))
    assert len(vt.lookups) == len(set(vt.lookups))
    assert all(len(r.vt_results) == len(reports[0].vt_results) for r in reports)


def test_failed_lookup_is_retried_for_the_next_email(offline):
    cache = pd.VTCache()
    offline(FakeVirusTotal(fail_with=429))
    pd.enrich_ioc_bundle(bundle(domains=["a.example"]), "key", FAST, {}, cache)
    offline(FakeVirusTotal())
    r = pd.enrich_ioc_bundle(bundle(domains=["a.example"]), "key", FAST, {}, cache)
    assert r.severity == "clean"


def test_hash_of_attachment_quoted_in_body_is_counted_once(offline):
    b = extract_iocs(load("malicious_attachment"), "1")
    digest = b.attachments[0].sha256
    b.body_hashes = [digest]
    offline(FakeVirusTotal(malicious={digest: 3}))
    assert enrich(b).severity_score == 6


def test_rate_limiter_spaces_requests_across_threads():
    limiter = pd.RateLimiter(1200)      # one every 50 ms
    times, lock = [], threading.Lock()

    def worker():
        for _ in range(2):
            limiter.acquire()
            with lock:
                times.append(time.monotonic())

    threads = [threading.Thread(target=worker) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert max(times) - min(times) >= 7 * 0.05 - 0.02

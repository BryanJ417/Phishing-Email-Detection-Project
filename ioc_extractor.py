import email
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict
from urllib.parse import urlparse


# RFC-1918 private IP ranges to exclude from extracted IPs
_PRIVATE_IP_PATTERNS = re.compile(
    r'^(10\.\d+\.\d+\.\d+'
    r'|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+'
    r'|192\.168\.\d+\.\d+'
    r'|127\.\d+\.\d+\.\d+'
    r'|0\.0\.0\.0)$'
)

_URL_REGEX = re.compile(r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+')
_IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_MD5_REGEX = re.compile(r'\b[a-fA-F0-9]{32}\b')
_SHA1_REGEX = re.compile(r'\b[a-fA-F0-9]{40}\b')
_SHA256_REGEX = re.compile(r'\b[a-fA-F0-9]{64}\b')


@dataclass
class Attachment:
    filename: str
    content_type: str
    md5: str
    sha1: str
    sha256: str
    size_bytes: int


@dataclass
class IOCBundle:
    email_id: str
    timestamp: str
    sender: str
    reply_to: str
    return_path: str
    reply_to_mismatch: bool
    subject: str
    raw_headers: Dict[str, str]
    urls: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    body_hashes: List[str] = field(default_factory=list)
    attachments: List[Attachment] = field(default_factory=list)
    x_mailer: str = ""
    dkim_result: str = "none"
    spf_result: str = "none"
    dmarc_result: str = "none"


def extract_iocs(msg: email.message.Message, email_id: str) -> IOCBundle:
    """Top-level coordinator. Calls all sub-extractors and returns IOCBundle."""
    body = _get_body_text(msg)
    sender = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    x_mailer = msg.get("X-Mailer", "")

    raw_headers = {k: v for k, v in msg.items()}

    urls = _extract_urls(body)
    url_domains = _extract_domains_from_urls(urls)
    header_domains = _extract_domains_from_headers(msg)
    domains = _dedupe_ordered(url_domains + header_domains)

    dkim, spf, dmarc = _parse_auth_results(msg)

    return IOCBundle(
        email_id=email_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        sender=sender,
        reply_to=reply_to,
        return_path=return_path,
        reply_to_mismatch=_check_reply_to_mismatch(msg),
        subject=subject,
        raw_headers=raw_headers,
        urls=urls,
        domains=domains,
        ip_addresses=_extract_ip_addresses(msg),
        body_hashes=_extract_body_hashes(body),
        attachments=_extract_attachments(msg),
        x_mailer=x_mailer,
        dkim_result=dkim,
        spf_result=spf,
        dmarc_result=dmarc,
    )


def _get_body_text(msg: email.message.Message) -> str:
    """Extract plain text body from email message."""
    parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    try:
                        parts.append(payload.decode(charset, errors="replace"))
                    except (LookupError, UnicodeDecodeError):
                        parts.append(payload.decode("latin-1", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            try:
                parts.append(payload.decode(charset, errors="replace"))
            except (LookupError, UnicodeDecodeError):
                parts.append(payload.decode("latin-1", errors="replace"))
    return "\n".join(parts)


def _extract_urls(text: str) -> List[str]:
    """Extract URLs, strip trailing punctuation, deduplicate."""
    raw = _URL_REGEX.findall(text)
    cleaned = []
    for url in raw:
        # Strip trailing punctuation that is not part of the URL
        url = url.rstrip(".,;:!?)>\"'")
        cleaned.append(url)
    return _dedupe_ordered(cleaned)


def _extract_domains_from_urls(urls: List[str]) -> List[str]:
    """Extract netloc from each URL using urlparse."""
    domains = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.netloc:
            domains.append(parsed.netloc.lower())
    return _dedupe_ordered(domains)


def _extract_domains_from_headers(msg: email.message.Message) -> List[str]:
    """Parse From, Reply-To, Return-Path, and Received headers for domains."""
    domains = []
    for header in ("From", "Reply-To", "Return-Path"):
        value = msg.get(header, "")
        if "@" in value:
            # Extract domain after @ symbol
            match = re.search(r'@([\w.\-]+)', value)
            if match:
                domains.append(match.group(1).lower())

    # Extract domains from Received headers
    for received in msg.get_all("Received", []):
        matches = re.findall(r'from\s+([\w.\-]+)', received, re.IGNORECASE)
        domains.extend(d.lower() for d in matches)

    return _dedupe_ordered(domains)


def _extract_ip_addresses(msg: email.message.Message) -> List[str]:
    """Parse Received headers for public IP addresses."""
    ips = []
    for received in msg.get_all("Received", []):
        for ip in _IP_REGEX.findall(received):
            if not _PRIVATE_IP_PATTERNS.match(ip):
                ips.append(ip)
    return _dedupe_ordered(ips)


def _extract_body_hashes(text: str) -> List[str]:
    """Find MD5/SHA1/SHA256 hash strings in email body text."""
    # SHA256 first to avoid matching subsets
    sha256 = _SHA256_REGEX.findall(text)
    remaining = _SHA256_REGEX.sub("", text)
    sha1 = _SHA1_REGEX.findall(remaining)
    remaining = _SHA1_REGEX.sub("", remaining)
    md5 = _MD5_REGEX.findall(remaining)
    return _dedupe_ordered(sha256 + sha1 + md5)


def _extract_attachments(msg: email.message.Message) -> List[Attachment]:
    """Walk MIME parts, hash any attachments found."""
    attachments = []
    for part in msg.walk():
        disposition = part.get_content_disposition()
        if disposition and "attachment" in disposition.lower():
            filename = part.get_filename() or "unnamed"
            content_type = part.get_content_type()
            raw_bytes = part.get_payload(decode=True)
            if raw_bytes is None:
                continue
            attachments.append(Attachment(
                filename=filename,
                content_type=content_type,
                md5=hashlib.md5(raw_bytes).hexdigest(),
                sha1=hashlib.sha1(raw_bytes).hexdigest(),
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
                size_bytes=len(raw_bytes),
            ))
    return attachments


def _check_reply_to_mismatch(msg: email.message.Message) -> bool:
    """Return True if Reply-To domain differs from From domain."""
    from_match = re.search(r'@([\w.\-]+)', msg.get("From", ""))
    reply_match = re.search(r'@([\w.\-]+)', msg.get("Reply-To", ""))
    if from_match and reply_match:
        return from_match.group(1).lower() != reply_match.group(1).lower()
    return False


def _parse_auth_results(msg: email.message.Message) -> tuple:
    """Parse Authentication-Results header for dkim, spf, dmarc values."""
    auth_header = msg.get("Authentication-Results", "")
    dkim = _extract_auth_result(auth_header, "dkim")
    spf = _extract_auth_result(auth_header, "spf")
    dmarc = _extract_auth_result(auth_header, "dmarc")
    return dkim, spf, dmarc


def _extract_auth_result(header: str, protocol: str) -> str:
    """Extract pass/fail/none result for a given auth protocol from header."""
    match = re.search(rf'{protocol}=(\w+)', header, re.IGNORECASE)
    return match.group(1).lower() if match else "none"


def _dedupe_ordered(items: List[str]) -> List[str]:
    """Remove duplicates while preserving first-seen order."""
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result

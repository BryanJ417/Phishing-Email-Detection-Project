import email.errors
import email.message
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import List, Dict, Tuple
from urllib.parse import urlsplit


# Address ranges that are never useful to look up. Listed explicitly rather than using
# ipaddress.is_private, which also covers the documentation ranges used in the tests.
_NON_PUBLIC_NETWORKS = [
    ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    )
]
_INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".localdomain", ".localhost")

_URL_REGEX = re.compile(r'https?://[^\s<>"]+', re.IGNORECASE)
_IP_REGEX = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
_DOMAIN_REGEX = re.compile(r'^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$')

# A hash must stand alone. Hex next to "@" or "-" is part of a message ID, UUID or token.
_HASH_REGEX = re.compile(
    r'(?<![\w@./+-])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![\w@/+=-]|\.\w)',
    re.IGNORECASE,
)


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
    urls: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    body_hashes: List[str] = field(default_factory=list)
    attachments: List[Attachment] = field(default_factory=list)
    x_mailer: str = ""
    dkim_result: str = "none"
    spf_result: str = "none"
    dmarc_result: str = "none"
    sender_domain: str = ""


def extract_iocs(msg: email.message.Message, email_id: str,
                 trusted_authserv_id: str = "") -> IOCBundle:
    """Top-level coordinator. Calls all sub-extractors and returns IOCBundle."""
    text, links = _get_body_text(msg)
    text = _refang(text)

    urls = _dedupe_ordered(_extract_urls(text) + links)
    url_domains, url_ips = _extract_hosts_from_urls(urls)
    from_domains = _address_domains(msg, "From")
    dkim, spf, dmarc = _parse_auth_results(msg, trusted_authserv_id)

    return IOCBundle(
        email_id=email_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        sender=_decode_header(msg.get("From", "")),
        reply_to=_decode_header(msg.get("Reply-To", "")),
        return_path=_decode_header(msg.get("Return-Path", "")),
        reply_to_mismatch=_check_reply_to_mismatch(msg),
        subject=_decode_header(msg.get("Subject", "")),
        urls=urls,
        domains=_dedupe_ordered(url_domains + _extract_domains_from_headers(msg)),
        ip_addresses=_dedupe_ordered(url_ips + _extract_ip_addresses(msg)),
        body_hashes=_extract_body_hashes(text),
        attachments=_extract_attachments(msg),
        x_mailer=_decode_header(msg.get("X-Mailer", "")),
        dkim_result=dkim,
        spf_result=spf,
        dmarc_result=dmarc,
        sender_domain=from_domains[0] if from_domains else "",
    )


def _decode_header(value) -> str:
    """
    Decode an RFC 2047 header (=?utf-8?B?...?=) to a single printable line.
    Senders control this text, so line breaks and control characters are removed here,
    before it reaches the console, the logs or the alert email's own headers.
    """
    text = str(value)
    try:
        text = str(make_header(decode_header(text)))
    except (LookupError, ValueError, email.errors.HeaderParseError):
        pass  # malformed or unknown charset: keep the raw value
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())


class _HTMLExtractor(HTMLParser):
    """Collects visible text and link targets. The parser also decodes &amp; and similar."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: List[str] = []
        self.links: List[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src", "action") and value:
                # Browsers drop tabs and newlines inside a URL, so do the same
                url = re.sub(r'[\t\r\n]', '', value).strip()
                if re.match(r'https?://', url, re.IGNORECASE):
                    self.links.append(url)

    def handle_data(self, data):
        self.text.append(data)


def _get_body_text(msg: email.message.Message) -> Tuple[str, List[str]]:
    """Return the text of every text/plain and text/html part, plus HTML link targets."""
    texts, links = [], []
    for part in msg.walk():
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        try:
            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            content = payload.decode("latin-1")
        if content_type == "text/html":
            parser = _HTMLExtractor()
            try:
                parser.feed(content)
                parser.close()
            except AssertionError:  # html.parser gives up on some malformed markup
                texts.append(content)
            texts.append("\n".join(parser.text))
            links.extend(parser.links)
        else:
            texts.append(content)
    return "\n".join(texts), links


def _refang(text: str) -> str:
    """Undo common defanging (hxxp://evil[.]example) so reported phish are parsed too."""
    text = re.sub(r'\[\.\]|\(\.\)|\[dot\]|\(dot\)', '.', text, flags=re.IGNORECASE)
    text = text.replace("[:]", ":").replace("[://]", "://")
    return re.sub(r'\bhxxp(s?)://', r'http\1://', text, flags=re.IGNORECASE)


def _extract_urls(text: str) -> List[str]:
    """Extract URLs, strip trailing punctuation, deduplicate."""
    return _dedupe_ordered([_strip_trailing(u) for u in _URL_REGEX.findall(text)])


def _strip_trailing(url: str) -> str:
    """Drop sentence punctuation after a URL. Closing brackets stay if they are balanced."""
    while url:
        last = url[-1]
        if last in ".,;:!?'*":
            url = url[:-1]
        elif last in ")]}" and url.count(last) > url.count({")": "(", "]": "[", "}": "{"}[last]):
            url = url[:-1]
        else:
            break
    return url


def _extract_hosts_from_urls(urls: List[str]) -> Tuple[List[str], List[str]]:
    """Return (domains, public IPv4 addresses) used as URL hosts."""
    domains, ips = [], []
    for url in urls:
        try:
            # .hostname drops the port and any "bank.example@" userinfo trick
            host = urlsplit(url).hostname or ""
        except ValueError:
            continue  # malformed host; the URL itself is still reported
        if _is_public_ip(host):
            ips.append(host)
        else:
            domains.append(_clean_domain(host))
    return _dedupe_ordered(domains), _dedupe_ordered(ips)


def _clean_domain(host: str) -> str:
    """Normalise a hostname, or return "" if it is not a public-looking domain."""
    host = host.strip().rstrip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    if host.endswith(_INTERNAL_SUFFIXES) or not _DOMAIN_REGEX.match(host):
        return ""
    return host


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not any(ip in net for net in _NON_PUBLIC_NETWORKS)


def _address_domains(msg: email.message.Message, header: str) -> List[str]:
    """Domains of the real addresses in a header, ignoring any "@" in the display name."""
    values = [str(v) for v in msg.get_all(header, [])]
    addresses = [addr for _, addr in getaddresses(values) if "@" in addr]
    if not addresses:
        # getaddresses gives up on malformed headers; fall back to the last address in each
        addresses = [m[-1] for m in (re.findall(r'[^\s<>"]+@[\w.\-]+', v) for v in values) if m]
    return _dedupe_ordered([_clean_domain(a.rsplit("@", 1)[1]) for a in addresses])


def _received_from_clauses(msg: email.message.Message) -> List[str]:
    """
    The "from ..." half of each Received header. The "by ..." half names the receiving
    server and its software version, which are not indicators.
    """
    clauses = []
    for received in msg.get_all("Received", []):
        text = " ".join(str(received).split())
        if text.lower().startswith("from "):
            clauses.append(re.split(r'\sby\s', text, maxsplit=1, flags=re.IGNORECASE)[0])
    return clauses


def _extract_domains_from_headers(msg: email.message.Message) -> List[str]:
    """Parse From, Reply-To, Return-Path, and Received headers for domains."""
    domains = []
    for header in ("From", "Reply-To", "Return-Path"):
        domains.extend(_address_domains(msg, header))
    for clause in _received_from_clauses(msg):
        domains.append(_clean_domain(clause.split()[1]))
    return _dedupe_ordered(domains)


def _extract_ip_addresses(msg: email.message.Message) -> List[str]:
    """Parse Received headers for public IPv4 addresses."""
    ips = []
    for clause in _received_from_clauses(msg):
        ips.extend(ip for ip in _IP_REGEX.findall(clause) if _is_public_ip(ip))
    return _dedupe_ordered(ips)


def _extract_body_hashes(text: str) -> List[str]:
    """Find standalone MD5/SHA1/SHA256 strings in body text, ignoring hex inside URLs."""
    return _dedupe_ordered([h.lower() for h in _HASH_REGEX.findall(_URL_REGEX.sub(" ", text))])


def _extract_attachments(msg: email.message.Message) -> List[Attachment]:
    """Walk MIME parts and hash attachments, including named parts marked inline."""
    attachments = []
    for part in msg.walk():
        filename = part.get_filename()
        if part.get_content_disposition() != "attachment" and not filename:
            continue
        raw_bytes = part.get_payload(decode=True)
        if raw_bytes is None:
            continue  # container part; walk() visits what is inside it
        attachments.append(Attachment(
            filename=_decode_header(filename or "unnamed"),
            content_type=part.get_content_type(),
            md5=hashlib.md5(raw_bytes).hexdigest(),
            sha1=hashlib.sha1(raw_bytes).hexdigest(),
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            size_bytes=len(raw_bytes),
        ))
    return attachments


def _check_reply_to_mismatch(msg: email.message.Message) -> bool:
    """
    True if a Reply-To domain is unrelated to the From domain. A parent or subdomain
    (corp.example / support.corp.example) counts as related.
    """
    from_domains = _address_domains(msg, "From")
    if not from_domains:
        return False
    sender = from_domains[0]
    return any(
        reply != sender and not reply.endswith("." + sender) and not sender.endswith("." + reply)
        for reply in _address_domains(msg, "Reply-To")
    )


def _parse_auth_results(msg: email.message.Message, trusted_authserv_id: str = "") -> tuple:
    """
    Return (dkim, spf, dmarc) from Authentication-Results.

    A sender can put this header in their own message, so only headers carrying the
    receiving server's ID (RFC 8601 authserv-id) are read. If no ID is configured, the ID
    of the topmost header is used, because receiving servers add theirs at the top.
    """
    results: Dict[str, str] = {}
    trusted = trusted_authserv_id.lower()
    for header in msg.get_all("Authentication-Results", []):
        parts = _strip_comments(str(header)).split(";")
        authserv_id = (parts[0].split() or [""])[0].lower()
        trusted = trusted or authserv_id
        if authserv_id != trusted:
            continue
        found: Dict[str, List[str]] = {}
        for part in parts[1:]:
            match = re.match(r'\s*(dkim|spf|dmarc)\s*=\s*(\w+)', part, re.IGNORECASE)
            if match:
                found.setdefault(match.group(1).lower(), []).append(match.group(2).lower())
        for protocol, values in found.items():
            # A message can have several DKIM signatures; one valid signature is a pass
            results.setdefault(protocol, "pass" if "pass" in values else values[0])
    return tuple(results.get(p, "none") for p in ("dkim", "spf", "dmarc"))


def _strip_comments(header: str) -> str:
    """Remove quoted strings and (nested) comments, which can contain sender-chosen text."""
    header = re.sub(r'"(?:\\.|[^"\\])*"', '', header)
    previous = None
    while previous != header:
        previous = header
        header = re.sub(r'\([^()]*\)', ' ', header)
    return header


def _dedupe_ordered(items: List[str]) -> List[str]:
    """Remove duplicates and empty strings while preserving first-seen order."""
    return list(dict.fromkeys(item for item in items if item))

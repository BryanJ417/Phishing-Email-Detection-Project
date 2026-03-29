import email
import imaplib
import time
from typing import List, Dict


def connect_to_email(config: dict) -> imaplib.IMAP4_SSL:
    """Connect to IMAP server with exponential backoff retry."""
    max_retries = 3
    for attempt in range(max_retries):
        try:
            mail = imaplib.IMAP4_SSL(config["IMAP_SERVER"], config["IMAP_PORT"])
            mail.login(config["EMAIL_ADDRESS"], config["EMAIL_PASSWORD"])
            return mail
        except (imaplib.IMAP4.error, OSError) as e:
            if attempt == max_retries - 1:
                raise
            wait = 2 ** attempt
            print(f"[email_handler] Connection attempt {attempt + 1} failed: {e}. Retrying in {wait}s...")
            time.sleep(wait)


def fetch_emails(mail: imaplib.IMAP4_SSL, max_count: int = 100) -> List[Dict]:
    """
    Fetch unread emails from inbox without marking them as read.
    Returns list of dicts with: id, from, subject, body, raw_message.
    raw_message is the email.message.Message object for ioc_extractor.
    """
    mail.select("inbox")
    _, data = mail.search(None, "UNSEEN")

    email_ids = data[0].split()
    if max_count:
        email_ids = email_ids[:max_count]

    emails = []

    for email_id in email_ids:
        try:
            _, msg_data = mail.fetch(email_id, "(BODY.PEEK[])")
            raw_bytes = msg_data[0][1]
            msg = email.message_from_bytes(raw_bytes)

            body = _extract_body(msg)

            email_info = {
                "id": email_id,
                "from": msg.get("From", ""),
                "subject": msg.get("Subject", ""),
                "body": body,
                "raw_message": msg,
            }
            emails.append(email_info)
        except Exception as e:
            print(f"[email_handler] Failed to fetch email {email_id}: {e}")
            continue

    return emails


def _extract_body(msg: email.message.Message) -> str:
    """Extract plain text body from email message."""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset()
                return _safe_decode(payload, charset)
    else:
        payload = msg.get_payload(decode=True)
        charset = msg.get_content_charset()
        return _safe_decode(payload, charset)
    return ""


def _safe_decode(payload: bytes, charset: str) -> str:
    """Safely decode email payload without crashing on invalid bytes."""
    if not payload:
        return ""
    if charset:
        try:
            return payload.decode(charset, errors="ignore")
        except (LookupError, UnicodeDecodeError):
            pass
    try:
        return payload.decode("utf-8", errors="ignore")
    except UnicodeDecodeError:
        pass
    return payload.decode("latin-1", errors="ignore")

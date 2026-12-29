import email
import email.message
import imaplib
import re
import ssl
import time
from typing import List, Dict, Optional, Tuple

_IMAP_TIMEOUT_SECONDS = 60


def connect_to_email(config: dict) -> imaplib.IMAP4_SSL:
    """Connect to IMAP server with exponential backoff retry. A rejected login is not retried."""
    max_retries = 3
    for attempt in range(max_retries):
        try:
            # imaplib does not verify the server certificate unless given a context
            mail = imaplib.IMAP4_SSL(
                config["IMAP_SERVER"], config["IMAP_PORT"],
                ssl_context=ssl.create_default_context(), timeout=_IMAP_TIMEOUT_SECONDS,
            )
            break
        except (imaplib.IMAP4.error, OSError) as e:
            if attempt == max_retries - 1:
                raise
            wait = 2 ** attempt
            print(f"[email_handler] Connection attempt {attempt + 1} failed: {e}. Retrying in {wait}s...")
            time.sleep(wait)
    mail.login(config["EMAIL_ADDRESS"], config["EMAIL_PASSWORD"])
    return mail


def disconnect(mail: Optional[imaplib.IMAP4_SSL]) -> None:
    """Log out, ignoring a connection the server has already closed."""
    if mail is not None:
        try:
            mail.logout()
        except (imaplib.IMAP4.error, OSError):
            pass


def _select_inbox(mail: imaplib.IMAP4_SSL, readonly: bool) -> str:
    """Select INBOX and return its UIDVALIDITY."""
    status, data = mail.select("INBOX", readonly=readonly)
    if status != "OK":
        raise imaplib.IMAP4.error(f"could not select INBOX: {data}")
    value = mail.response("UIDVALIDITY")[1][0]
    return value.decode() if value else ""


def fetch_emails(mail: imaplib.IMAP4_SSL, max_count: int = 100) -> Tuple[List[Dict], str]:
    """
    Fetch the newest unread emails from the inbox without marking them as read.
    Returns (emails, uidvalidity). Each email is a dict with: id (the IMAP UID, bytes)
    and raw_message (email.message.Message).

    UIDs are used because sequence numbers are renumbered whenever a message is expunged.
    """
    uidvalidity = _select_inbox(mail, readonly=True)
    status, data = mail.uid("SEARCH", "UNSEEN", "UNDELETED")
    if status != "OK":
        raise imaplib.IMAP4.error(f"search failed: {data}")

    uids = sorted((data[0] or b"").split(), key=int)
    if max_count:
        uids = uids[-max_count:]

    emails = []
    for uid in uids:
        try:
            status, msg_data = mail.uid("FETCH", uid.decode(), "(UID BODY.PEEK[])")
            raw_bytes = _find_message(msg_data, uid) if status == "OK" else None
            if raw_bytes is None:
                print(f"[email_handler] Email UID {uid.decode()} is no longer available, skipped")
                continue
            emails.append({"id": uid, "raw_message": email.message_from_bytes(raw_bytes)})
        except imaplib.IMAP4.abort:
            raise  # connection lost
        except Exception as e:
            print(f"[email_handler] Failed to fetch email UID {uid.decode()}: {e}")

    return emails, uidvalidity


def _find_message(msg_data: list, uid: bytes) -> Optional[bytes]:
    """Pick the body for this UID; servers may mix unrelated flag updates into the reply."""
    for item in msg_data:
        if isinstance(item, tuple) and re.search(rb'\bUID ' + uid + rb'\b', item[0]):
            return item[1]
    return None


def open_inbox_for_quarantine(config: dict, uidvalidity: str,
                              mail: Optional[imaplib.IMAP4_SSL] = None) -> imaplib.IMAP4_SSL:
    """
    Return a live connection with INBOX open for writing, reusing `mail` if it still works.
    Rate-limited lookups can take longer than the server's idle timeout, so the connection
    is checked before each use. UIDs only stay valid while UIDVALIDITY is unchanged.
    """
    if mail is not None:
        try:
            if mail.noop()[0] == "OK":
                return mail
        except (imaplib.IMAP4.error, OSError):
            pass
    mail = connect_to_email(config)
    if _select_inbox(mail, readonly=False) != uidvalidity:
        disconnect(mail)
        raise imaplib.IMAP4.error("UIDVALIDITY changed since the emails were fetched")
    return mail

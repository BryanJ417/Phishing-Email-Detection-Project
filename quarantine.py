import imaplib


def quarantine_email(mail: imaplib.IMAP4_SSL, uid: bytes, folder: str = "Quarantine") -> str:
    """
    Move one email to the quarantine folder using standard IMAP (not Gmail-only).
    The original is only touched once the copy is confirmed.

    1. Create the folder (the server answers NO if it already exists)
    2. UID COPY the email and confirm it was copied
    3. Mark the original \\Deleted
    4. UID EXPUNGE that one email, if the server supports UIDPLUS (RFC 4315)

    A plain EXPUNGE is never sent, because it would also permanently remove any other
    email the user had marked for deletion.

    Returns "quarantined", "copied_not_removed" (the copy exists but the original is
    still in the inbox), or "quarantine_failed" (the original was not changed).
    """
    uid = uid.decode()
    # imaplib does not quote mailbox names, so "My Quarantine" would be read as two arguments
    mailbox = '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'
    copied = False
    try:
        has_uidplus = _has_uidplus(mail)
        mail.create(mailbox)

        # COPY of a UID that no longer exists still returns OK, so OK alone proves nothing
        if not has_uidplus and not _uid_exists(mail, uid):
            print(f"[quarantine] Email UID {uid} is no longer in the inbox.")
            return "quarantine_failed"

        mail.response("COPYUID")  # clear any earlier value
        status, data = mail.uid("COPY", uid, mailbox)
        if status != "OK":
            print(f"[quarantine] Copy of UID {uid} to '{folder}' failed: {data}")
            return "quarantine_failed"
        if has_uidplus and not _copy_confirmed(mail, uid):
            print(f"[quarantine] Server did not confirm the copy of UID {uid}; original left alone.")
            return "quarantine_failed"
        copied = True

        status, data = mail.uid("STORE", uid, "+FLAGS.SILENT", "(\\Deleted)")
        if status != "OK":
            print(f"[quarantine] UID {uid} copied, but not marked deleted: {data}")
            return "copied_not_removed"
        if not has_uidplus:
            print(f"[quarantine] UID {uid} copied and marked deleted. No UIDPLUS, so not expunged.")
            return "copied_not_removed"
        status, data = mail.uid("EXPUNGE", uid)
        if status != "OK":
            print(f"[quarantine] UID {uid} copied, but expunge failed: {data}")
            return "copied_not_removed"

        print(f"[quarantine] Email UID {uid} moved to '{folder}'.")
        return "quarantined"

    except (imaplib.IMAP4.error, OSError, UnicodeError) as e:
        print(f"[quarantine] Error quarantining email UID {uid}: {e}")
        return "copied_not_removed" if copied else "quarantine_failed"


def _has_uidplus(mail: imaplib.IMAP4_SSL) -> bool:
    # Asked after login, because many servers only advertise UIDPLUS then
    _, data = mail.capability()
    return b"UIDPLUS" in (data[-1] or b"").upper().split()


def _uid_exists(mail: imaplib.IMAP4_SSL, uid: str) -> bool:
    status, data = mail.uid("SEARCH", "UID", uid)
    return status == "OK" and uid.encode() in (data[0] or b"").split()


def _copy_confirmed(mail: imaplib.IMAP4_SSL, uid: str) -> bool:
    """UIDPLUS servers answer COPY with [COPYUID <validity> <source uid> <new uid>]."""
    value = mail.response("COPYUID")[1][0]
    fields = value.split() if value else []
    return len(fields) == 3 and fields[1] == uid.encode()

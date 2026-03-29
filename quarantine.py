import imaplib


def quarantine_email(mail: imaplib.IMAP4_SSL, email_id: bytes, folder: str = "Quarantine") -> bool:
    """
    Move email to quarantine folder using standard IMAP (works on any server, not Gmail-only).
    1. Create folder if it doesn't exist (ignore ALREADYEXISTS error)
    2. Copy email to quarantine folder
    3. Mark original as deleted
    4. Expunge
    Returns True on success, False on failure.
    """
    try:
        # Create folder — silently ignore if it already exists
        result = mail.create(folder)
        if result[0] not in ("OK", "NO"):
            print(f"[quarantine] Could not create folder '{folder}': {result}")

        # Copy to quarantine
        copy_result = mail.copy(email_id, folder)
        if copy_result[0] != "OK":
            print(f"[quarantine] Copy to '{folder}' failed: {copy_result}")
            return False

        # Mark original for deletion
        mail.store(email_id, "+FLAGS", "\\Deleted")
        mail.expunge()

        print(f"[quarantine] Email {email_id} moved to '{folder}'.")
        return True

    except imaplib.IMAP4.error as e:
        print(f"[quarantine] IMAP error quarantining email {email_id}: {e}")
        return False
    except Exception as e:
        print(f"[quarantine] Unexpected error quarantining email {email_id}: {e}")
        return False

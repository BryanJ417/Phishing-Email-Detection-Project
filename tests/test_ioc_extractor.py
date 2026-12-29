import email
import hashlib

import pytest

from conftest import load
from ioc_extractor import extract_iocs


def extract(text, trusted=""):
    return extract_iocs(email.message_from_bytes(text.encode()), "1", trusted)


def body(text):
    return extract("From: a@corp.example\n\n" + text)


def test_credential_phish_fixture():
    b = extract_iocs(load("credential_phish"), "1", "mx.receiver.example")
    assert b.subject == "Urgent: verify your account"
    # link target and visible text are both reported, with &amp; decoded
    assert b.urls == ["http://login.phish.example/verify", "https://www.bank.example/login",
                      "http://login.phish.example/verify?id=1&u=2"]
    assert b.ip_addresses == ["203.0.113.25"]          # not 10.1.2.3
    assert "workstation.internal" not in b.domains
    assert b.body_hashes == []                         # the message ID is not a hash
    assert b.reply_to_mismatch
    assert (b.dkim_result, b.spf_result, b.dmarc_result) == ("fail", "softfail", "fail")


@pytest.mark.parametrize("text, expected", [
    ("hxxps://evil[.]example/x", ["https://evil.example/x"]),
    ("hXXp[:]//evil(.)example", ["http://evil.example"]),
    ("(see http://a.example/b).", ["http://a.example/b"]),
    ("http://a.example/wiki_(x)", ["http://a.example/wiki_(x)"]),
    ("HTTP://A.example/ and http://a.example/, http://a.example/", ["HTTP://A.example/", "http://a.example/"]),
])
def test_url_text(text, expected):
    assert body(text).urls == expected


def test_url_hosts():
    b = body("http://bank.example@evil.example:8080/x http://203.0.113.9/a http://192.168.0.1/ "
             "http://ex\u00e4mple.example/")
    assert b.domains == ["evil.example", "xn--exmple-cua.example", "corp.example"]
    assert b.ip_addresses == ["203.0.113.9"]


def test_malformed_url_does_not_stop_the_analysis():
    b = body("http://[broken/x http://evil.example/")
    assert "http://evil.example/" in b.urls and "evil.example" in b.domains


def test_adjacent_html_text_is_not_joined_to_a_url():
    b = extract("Content-Type: text/html\n\n<p>http://a.example/x</p><p>Hello</p>")
    assert b.urls == ["http://a.example/x"]


def test_hashes():
    md5, sha1, sha256 = "a" * 32, "b" * 40, "C" * 64
    b = body(f"MD5:{md5} {sha1}. ({sha256})\n"
             f"{'d' * 32}@mail.example http://a.example/{'e' * 64} {'f' * 50} x-{'1' * 32}")
    assert b.body_hashes == [md5, sha1, sha256.lower()]


def test_received_ignores_receiving_server_and_invalid_addresses():
    b = extract("Received: from a.example ([198.51.100.7]) by mx.example (8.14.4.2) with SMTP\n"
                "Received: from b.example ([999.1.1.1]) by a.example\n"
                "Received: from localhost ([100.64.0.1]) by b.example\n\n")
    assert b.ip_addresses == ["198.51.100.7"]
    assert b.domains == ["a.example", "b.example"]


def test_attachments_including_inline():
    a = extract_iocs(load("malicious_attachment"), "1").attachments[0]
    content = b"harmless test content standing in for malware\n"
    assert (a.filename, a.sha256, a.md5, a.size_bytes) == (
        "invoice.bin", hashlib.sha256(content).hexdigest(), hashlib.md5(content).hexdigest(), len(content))
    inline = extract('Content-Type: application/pdf\nContent-Disposition: inline; filename="a.pdf"\n\nx')
    assert inline.attachments[0].filename == "a.pdf"


def test_encoded_header_cannot_contain_line_breaks():
    b = extract_iocs(load("hostile_fields"), "1")
    assert b.subject == "<img src=x onerror=alert(1)> Bcc: victim@other.example"
    assert extract("Subject: =?no-such-charset?B?AAAA?=\n\n").subject  # does not raise


@pytest.mark.parametrize("sender, reply_to, mismatch", [
    ("a@corp.example", "b@support.corp.example", False),
    ("a@mail.corp.example", "b@corp.example", False),
    ("a@corp.example", "b@notcorp.example", True),
    ('"a@bank.example" <x@evil.example>', "b@evil.example", False),   # display name is not the address
    ("a@corp.example", "b@corp.example, c@evil.example", True),
    ("a@corp.example", "", False),
])
def test_reply_to_mismatch(sender, reply_to, mismatch):
    assert extract(f"From: {sender}\nReply-To: {reply_to}\n\n").reply_to_mismatch is mismatch


def auth(headers, trusted="mx.receiver.example"):
    b = extract(headers + "\n\n", trusted)
    return b.dkim_result, b.spf_result, b.dmarc_result


def test_auth_results_from_other_servers_are_ignored():
    forged = "Authentication-Results: evil.example; dkim=pass; spf=pass; dmarc=pass"
    real = "Authentication-Results: mx.receiver.example; dkim=fail; spf=fail; dmarc=fail"
    assert auth(forged) == ("none", "none", "none")
    assert auth(forged + "\n" + real) == ("fail", "fail", "fail")
    # with no ID configured, the topmost header decides
    assert auth(real + "\n" + forged, trusted="") == ("fail", "fail", "fail")


def test_auth_results_syntax():
    # one header per check, as opendkim and opendmarc write them
    assert auth("Authentication-Results: mx.receiver.example; dmarc=none\n"
                "Authentication-Results: mx.receiver.example; dkim=fail") == ("fail", "none", "none")
    # sender-chosen text in comments and quotes is not a result
    assert auth('Authentication-Results: mx.receiver.example; spf=fail (x; dkim=pass (y; dmarc=pass))'
                ' smtp.mailfrom="; dkim=pass"') == ("none", "fail", "none")
    # one valid signature out of several is a pass
    assert auth("Authentication-Results: mx.receiver.example; dkim=fail; dkim=pass")[0] == "pass"

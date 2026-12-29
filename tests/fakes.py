"""Offline stand-ins for the mail server, the SMTP server and VirusTotal."""
import base64
import re
import socketserver
import threading


class FakeIMAPServer:
    """
    A small IMAP server on 127.0.0.1, so the tests run the real imaplib parsing code.
    Messages are kept as {uid: {"raw", "flags"}} per folder.
    """

    def __init__(self, raw_messages, uidplus=True, copy_mode="ok", first_uid=101):
        self.inbox = {first_uid + i: {"raw": raw, "flags": set()}
                      for i, raw in enumerate(raw_messages)}
        self.folders = {"INBOX": self.inbox}
        self.uidplus = uidplus
        self.copy_mode = copy_mode      # "ok", "no" (refused), "unconfirmed" (no COPYUID)
        self.uidvalidity = 7
        self.commands = []
        self.drop_next_noop = False     # simulate an idle timeout
        self.connections = 0
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                fake.connections += 1
                self.wfile.write(b"* OK ready\r\n")
                state = {"readonly": True}
                while True:
                    line = self.rfile.readline().decode().rstrip("\r\n")
                    if not line:
                        return
                    tag, command = line.split(" ", 1)
                    fake.commands.append(command)
                    if command == "NOOP" and fake.drop_next_noop:
                        fake.drop_next_noop = False
                        return
                    self.wfile.write(fake.reply(tag, command, state))
                    if command == "LOGOUT":
                        return

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def reply(self, tag, command, state):
        def ok(text="done", *untagged):
            return b"".join(u + b"\r\n" for u in untagged) + f"{tag} OK {text}\r\n".encode()

        no = f"{tag} NO refused\r\n".encode()
        words = command.split()
        verb = words[0]
        if verb == "CAPABILITY":
            return ok("done", b"* CAPABILITY IMAP4rev1" + (b" UIDPLUS" if self.uidplus else b""))
        if verb in ("SELECT", "EXAMINE"):
            state["readonly"] = verb == "EXAMINE"
            return ok("selected", b"* %d EXISTS" % len(self.inbox),
                      b"* OK [UIDVALIDITY %d] valid" % self.uidvalidity)
        if verb == "CREATE":
            name = re.search(r'"(.*)"', command).group(1)
            if name in self.folders:
                return no
            self.folders[name] = {}
            return ok()
        if verb == "LOGOUT":
            return ok("bye", b"* BYE")
        if verb == "EXPUNGE":
            self._expunge(list(self.inbox))
            return ok()
        if verb != "UID":
            return ok()

        action = words[1]
        if action == "SEARCH":
            if words[2] == "UID":
                hits = [u for u in self.inbox if u == int(words[3])]
            else:
                hits = [u for u, m in self.inbox.items()
                        if "\\Seen" not in m["flags"] and "\\Deleted" not in m["flags"]]
            return ok("done", b"* SEARCH " + " ".join(map(str, hits)).encode())

        uid = int(words[2])
        message = self.inbox.get(uid)
        if action == "FETCH":
            if message is None:
                return ok()
            raw = message["raw"]
            seq = list(self.inbox).index(uid) + 1
            # An unrelated flag update comes first, as real servers sometimes do
            return (b"* 1 FETCH (FLAGS ())\r\n* %d FETCH (UID %d BODY[] {%d}\r\n" % (seq, uid, len(raw))
                    + raw + b")\r\n" + ok())
        if state["readonly"]:
            return no
        if action == "COPY":
            if self.copy_mode == "no":
                return no
            if message is None:
                return ok("nothing copied")     # RFC 4315 example: still OK
            folder = self.folders[re.search(r'"(.*)"', command).group(1)]
            folder[len(folder) + 1] = dict(message)
            if self.uidplus and self.copy_mode == "ok":
                return ok(f"[COPYUID 9 {uid} {len(folder)}] copied")
            return ok("copied")
        if action == "STORE":
            if message is not None:
                message["flags"].add("\\Deleted")
            return ok()
        if action == "EXPUNGE":
            if not self.uidplus:
                return f"{tag} BAD unknown command\r\n".encode()
            self._expunge([uid])
            return ok()
        return no

    def _expunge(self, uids):
        for uid in uids:
            if uid in self.inbox and "\\Deleted" in self.inbox[uid]["flags"]:
                del self.inbox[uid]


class FakeResponse:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self._body = body or {}

    def json(self):
        return self._body


class FakeVirusTotal:
    """
    Answers like the v3 API. `malicious` maps an IOC to its engine count; anything in
    `unknown` is a 404; `fail_with` makes every lookup return that status code.
    """

    def __init__(self, malicious=None, unknown=(), fail_with=None):
        self.malicious = malicious or {}
        self.unknown = set(unknown)
        self.fail_with = fail_with
        self.lookups = []
        self.submitted = []
        self._lock = threading.Lock()

    def get(self, url, headers=None, timeout=None):
        kind, ioc_id = url.split("/api/v3/")[1].split("/", 1)
        if kind == "urls":
            assert "=" not in ioc_id
            ioc = base64.urlsafe_b64decode(ioc_id + "=" * (-len(ioc_id) % 4)).decode()
        else:
            ioc = ioc_id
        with self._lock:
            self.lookups.append((kind, ioc))
        if self.fail_with:
            return FakeResponse(self.fail_with)
        if ioc in self.unknown:
            return FakeResponse(404)
        count = self.malicious.get(ioc, 0)
        results = {f"Engine{i}": {"category": "malicious", "result": "phishing"}
                   for i in range(count)}
        return FakeResponse(200, {"data": {"id": "vt-id", "attributes": {
            "last_analysis_stats": {"malicious": count, "suspicious": 0, "undetected": 10,
                                    "harmless": 50, "timeout": 3},
            "last_analysis_results": results,
        }}})

    def post(self, url, headers=None, data=None, timeout=None):
        self.submitted.append(data["url"])
        return FakeResponse(200)


class FakeSMTP:
    """Collects sent messages in FakeSMTP.sent."""
    sent = []
    refuse = False

    def __init__(self, host, port, timeout=None):
        if FakeSMTP.refuse:
            raise ConnectionRefusedError("refused")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        pass

    def starttls(self, context=None):
        assert context is not None and context.check_hostname, "server certificate not verified"

    def login(self, user, password):
        pass

    def sendmail(self, sender, recipient, message):
        FakeSMTP.sent.append(message)

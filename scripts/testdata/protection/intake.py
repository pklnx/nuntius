"""Local fake durable intake. No real mailbox/database/key service is modeled."""
import email
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import socketserver
import threading
import time

lock = threading.Lock()
rows = {}
events = []
pending = threading.Event()
release = threading.Event()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/redirect.ndb", "/fixture.ndb"):
            with lock:
                events.append({"event": "update-request", "path": self.path, "ns": time.monotonic_ns()})
            if self.path == "/redirect.ndb":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:17443/fixture.ndb")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.reply(200, b"Nuntius.Fixture.Updated:0:*:4e756e746975732073796e74686574696320757064617465206d61726b6572\n")
            return
        if self.path == "/release":
            release.set()
        with lock:
            data = {"rows": rows, "events": events, "pending": pending.is_set()}
            self.reply(200, json.dumps(data).encode())

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 65536:
            self.reply(413, b"too large")
            return
        content = self.rfile.read(size)
        msg = email.message_from_bytes(content)
        case = msg.get("X-Fixture-Case", "clean")
        operation = msg.get("X-Fixture-Operation", "missing")
        with lock:
            events.append({"event": "request", "case": case, "operation": operation, "ns": time.monotonic_ns()})
        if case.endswith("timeout"):
            self.connection.settimeout(3)
            try:
                self.connection.recv(1)  # Peer timeout/close is the observable event.
            except socket.timeout:
                pass
            return
        if case == "pending":
            pending.set()
            if not release.wait(float(os.environ.get("FIXTURE_PENDING_TIMEOUT", "3"))):
                return
        if case.endswith("fail"):
            self.reply(503, b"failed before commit")
            return
        if case.endswith("202"):
            self.reply(202, b"accepted but uncommitted")
            return
        if case.endswith("body"):
            self.reply(200, b"invalid receipt")
            return
        digest = hashlib.sha256(content).hexdigest()
        receipt = {"version": 1, "operation": operation, "digest": digest,
                   "receipt": hashlib.sha256((operation + digest).encode()).hexdigest()}
        encoded = json.dumps(receipt).encode()
        with lock:
            # A small fsynced fake row journal establishes this fixture's
            # ordering. It does not claim future PostgreSQL/encryption proof.
            with open("/tmp/fixture-rows.jsonl", "ab") as journal:
                journal.write(encoded + b"\n")
                journal.flush()
                os.fsync(journal.fileno())
            rows[operation] = receipt
            events.append({"event": "commit", "operation": operation, "ns": time.monotonic_ns()})
        if case == "lost-ack":
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.reply(200, encoded)


class Sink(socketserver.StreamRequestHandler):
    """Small SMTP delivery recorder; no relay or filesystem message spool."""
    def handle(self):
        self.request.settimeout(5)
        self.wfile.write(b"220 fixture sink\r\n")
        sender, recipients = "", []
        while line := self.rfile.readline(4096):
            command = line.split(b" ", 1)[0].upper().strip()
            if command in (b"EHLO", b"HELO"):
                response = b"250 fixture\r\n"
            elif command == b"MAIL":
                sender = line.decode().strip()
                recipients = []
                response = b"250 sender\r\n"
            elif command == b"RCPT":
                recipients.append(line.decode().strip())
                response = b"250 recipient\r\n"
            elif command == b"DATA":
                self.wfile.write(b"354 data\r\n")
                content = bytearray()
                while True:
                    chunk = self.rfile.readline(65537)
                    if not chunk:
                        return
                    if chunk == b".\r\n":
                        break
                    content.extend(chunk[1:] if chunk.startswith(b"..") else chunk)
                    if len(content) > 65536:
                        self.wfile.write(b"552 too large\r\n")
                        return
                msg = email.message_from_bytes(bytes(content))
                with lock:
                    events.append({"event": "delivery", "case": msg.get("X-Fixture-Case"),
                                   "sender": sender, "recipients": recipients,
                                   "bytes": len(content), "ns": time.monotonic_ns()})
                response = b"250 delivered\r\n"
            elif command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            elif command == b"RSET":
                recipients = []
                response = b"250 reset\r\n"
            else:
                response = b"502 unsupported\r\n"
            self.wfile.write(response)


sink = socketserver.ThreadingTCPServer(("127.0.0.1", 10025), Sink)
sink.daemon_threads = True
threading.Thread(target=sink.serve_forever, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", 17443), Handler).serve_forever()

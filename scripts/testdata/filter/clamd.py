"""In place of clamd: answers what the mail asks for in a line "X-Fake: <name>"."""
import re
import socket
import struct
import sys
import threading
import time

ANSWERS = {
    "ok": b"stream: OK\0",
    "virus": b"stream: Test.Virus-1 FOUND\0",
    "encrypted": b"stream: Heuristics.Encrypted.Zip FOUND\0",
    "limit": b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0",
    "time": b"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\0",
    "macros": b"stream: Heuristics.OLE2.ContainsMacros.VBA FOUND\0",
    "phishing": b"stream: Heuristics.Phishing.Email.SpoofedDomain FOUND\0",
    "guess": b"stream: Heuristics.Broken.Media.JPEG FOUND\0",
    "format": b"stream: Bad format or broken data ERROR\0",
    "parse": b"stream: Can't parse data ERROR\0",
    "unpack": b"stream: Can't unpack some data ERROR\0",
    "time-error": b"stream: Exceeded time limit ERROR\0",
    "no-temporary": b"stream: Can't create temporary file ERROR\0",
    "no-memory": b"stream: Can't allocate memory ERROR\0",
    "unknown": b"stream: A text of a later version ERROR\0",
    "too-long": b"INSTREAM size limit exceeded. ERROR\0",
    "empty": b"\0",
    "other": b"hello\0",
    "half": b"stream: O",
    "no-end": b"stream: OK",
    "closed": b"",
    # Not at the start: "stream: x OK" is no clean answer.
    "ok-inside": b"stream: x OK\0",
}
count = {}
lock = threading.Lock()


def handle(connection):
    with connection:
        stream = connection.makefile("rb")
        if stream.read(10) != b"zINSTREAM\0":
            return
        text = b""
        while size := struct.unpack(">I", stream.read(4))[0]:
            text += stream.read(size)
        whole = text.startswith(b"Received: from nuntius\r\n")
        name = re.search(rb"X-Fake: *([a-z0-9-]+)", text)
        name = name[1].decode() if name else "ok"
        mail = re.search(rb"X-Id: *(\w+)", text)
        with lock:
            nth = count[mail and mail[1]] = count.get(mail and mail[1], 0) + 1
        # One write: several threads report.
        sys.stdout.write(f"asked {mail and mail[1].decode()} {'whole' if whole else 'part'} {name} {len(text)}\n")
        sys.stdout.flush()
        if name == "silent":
            # Until the other side gives up.
            connection.recv(1)
        elif name == "late":
            time.sleep(3)
            connection.sendall(ANSWERS["ok"])
        elif name.startswith("once-"):
            connection.sendall(ANSWERS[name[5:] if nth == 1 else "ok"])
        else:
            connection.sendall(ANSWERS[name])


with socket.create_server(("0.0.0.0", 3310), backlog=100) as server:
    print("ready", flush=True)
    while True:
        threading.Thread(target=handle, args=(server.accept()[0],), daemon=True).start()

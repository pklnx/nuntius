"""ClamAV's update server and its name server, for scripts/signatures-test.sh.

It serves the files of /mirror over HTTPS as database.clamav.net and tells their
versions over DNS as current.cvd.clamav.net does. The file /state/mode says how:

  ok        as it should be
  newer     the name server speaks of a version of `daily` that is not there yet
  error     500 for every file
  refused   403, as for an address that asked too often
  damaged   one byte in the middle of `daily` is another one

Each question is a line in the log: `asked <method> <path>` or `name <type> <name>`. A
further line, `from <text>`, has what freshclam says of itself.
"""
import http.server
import pathlib
import socket
import ssl
import struct
import sys
import threading
import time

MIRROR = pathlib.Path("/mirror")
# All that it serves: a path that is not here gets 404.
FILES = {f"/{name}.cvd": MIRROR / f"{name}.cvd" for name in ("main", "daily", "bytecode")}
ADDRESS = sys.argv[1]


def mode():
    return pathlib.Path("/state/mode").read_text().strip()


def version(name):
    # ClamAV-VDB:<time>:<version>:<signatures>:<level>:...
    with open(MIRROR / f"{name}.cvd", "rb") as file:
        return int(file.read(512).split(b":")[2])


def answer(question):
    labels, i = [], 12
    while question[i]:
        labels.append(question[i + 1:i + 1 + question[i]].decode("ascii", "replace"))
        i += 1 + question[i]
    name, kind = ".".join(labels).lower(), struct.unpack("!H", question[i + 1:i + 3])[0]
    print("name", {1: "A", 16: "TXT", 28: "AAAA"}.get(kind, kind), name, flush=True)
    data = b""
    if (name, kind) == ("database.clamav.net", 1):
        data = socket.inet_aton(ADDRESS)
    elif (name, kind) == ("current.cvd.clamav.net", 16):
        daily = version("daily") + (mode() == "newer")
        text = f"1.4.7:{version('main')}:{daily}:{int(time.time())}:0:90:49192:{version('bytecode')}".encode()
        data = bytes([len(text)]) + text
    head = question[:2] + b"\x81\x80" + question[4:6] + struct.pack("!HHH", bool(data), 0, 0) + question[12:i + 5]
    return head + (b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 0, len(data)) + data if data else b"")


def names():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((ADDRESS, 53))
        while True:
            packet, peer = udp.recvfrom(4096)
            udp.sendto(answer(packet), peer)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path, now = self.path.partition("?")[0], mode()
        print("asked", self.command, path, flush=True)
        print("from", self.headers.get("User-Agent"), flush=True)
        file = FILES.get(path)
        code = {"error": 500, "refused": 403}.get(now) or (200 if file else 404)
        if code != 200:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = bytearray(file.read_bytes())
        if now == "damaged" and file.name == "daily.cvd":
            data[len(data) // 2] ^= 1
        # freshclam reads the head of a file first, with a range.
        first, _, last = self.headers.get("Range", "bytes=0-").removeprefix("bytes=").partition("-")
        part = data[int(first):int(last) + 1 if last else None]
        self.send_response(206 if "Range" in self.headers else 200)
        self.send_header("Content-Length", str(len(part)))
        self.end_headers()
        self.wfile.write(part)

    def log_message(self, *_):
        pass


threading.Thread(target=names, daemon=True).start()
server = http.server.ThreadingHTTPServer((ADDRESS, 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain("/state/tls.pem")
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("ready", flush=True)
server.serve_forever()

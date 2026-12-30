"""The name server of scripts/filter-test.sh. It knows the names of the senders in sender.py
and no other, and writes down every question. The DKIM records are in /keys/records.json: name
to text. A name with the label "broken" gets an error, one with "silent" no answer. With the
file /keys/no-arpa the question for "arpa" gets an error, as from a resolver without a way out."""
import json
import pathlib
import socket
import struct
import threading

TXT, NS = 16, 2
RECORDS = {
    "pass.example.test": "v=spf1 ip4:192.0.2.1 -all",
    "network.example.test": "v=spf1 ip4:10.0.0.0/8 -all",
    "through.example.test": "v=spf1 include:pass.example.test -all",
    "fail.example.test": "v=spf1 ip4:192.0.2.77 -all",
    "soft.example.test": "v=spf1 ip4:192.0.2.77 ~all",
    "neutral.example.test": "v=spf1 ?ip4:192.0.2.1 -all",
    "everybody.example.test": "v=spf1 +all",
    # rspamd steps over a word that it does not know. The address must still be there.
    "word.example.test": "v=spf1 nonsense:x ip4:192.0.2.1 -all",
    "only-word.example.test": "v=spf1 nonsense:x -all",
    # Errors that it reports, also when the address was found.
    "gone.example.test": "v=spf1 ip4:192.0.2.1 redirect=unknown.example.test",
    "itself.example.test": "v=spf1 include:itself.example.test ip4:192.0.2.1 -all",
    "into-silent.example.test": "v=spf1 include:silent.example.test ip4:192.0.2.1 -all",
    "no-spf.example.test": "another text",
}


def records():
    path = pathlib.Path("/keys/records.json")
    return RECORDS | (json.loads(path.read_text()) if path.exists() else {})


def answer(question):
    labels, i = [], 12
    while question[i]:
        labels.append(question[i + 1:i + 1 + question[i]].decode("ascii", "replace").lower())
        i += 1 + question[i]
    name, kind = ".".join(labels), struct.unpack("!H", question[i + 1:i + 3])[0]
    print("question", name or "(root)", kind, flush=True)
    if "silent" in labels:
        return None
    code, data = 3, None
    if "broken" in labels or name == "arpa" and pathlib.Path("/keys/no-arpa").exists():
        code = 2
    elif name == "arpa" and kind == NS:
        code, data = 0, b"\1a\7example\4test\0"
    elif name in (known := records()):
        code = 0
        if kind == TXT:
            text = known[name].encode()
            data = b"".join(bytes([len(text[j:j + 255])]) + text[j:j + 255] for j in range(0, len(text), 255))
    # An answer to a question with EDNS has none: a server may leave it out.
    reply = question[:2] + bytes([0x81, 0x80 | code]) + question[4:6] + struct.pack("!HHH", data is not None, 0, 0) + question[12:i + 5]
    if data is not None:
        reply += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 1, len(data)) + data
    return reply


def tcp(connection):
    with connection:
        stream = connection.makefile("rwb")
        while size := stream.read(2):
            if reply := answer(stream.read(struct.unpack("!H", size)[0])):
                stream.write(struct.pack("!H", len(reply)) + reply)
                stream.flush()


def serve_tcp():
    with socket.create_server(("0.0.0.0", 53)) as server:
        while True:
            threading.Thread(target=tcp, args=(server.accept()[0],), daemon=True).start()


threading.Thread(target=serve_tcp, daemon=True).start()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind(("0.0.0.0", 53))
    print("ready", flush=True)
    while True:
        packet, peer = udp.recvfrom(4096)
        try:
            if reply := answer(packet):
                udp.sendto(reply, peer)
        except IndexError:
            print("question not readable", flush=True)

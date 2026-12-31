"""The name server of scripts/filter-test.sh. It knows the names of the senders in sender.py,
ordinary.py, spam.py and forward.py and no other, and writes down every question. The DKIM records are in /keys/records.json: name
to text. A name with the label "broken" gets an error, one with "silent" no answer. With the
file /keys/no-arpa the question for "arpa" gets an error, as from a resolver without a way out.

It also plays the block lists. On port 5300 lists.py says what they answer from now on, as JSON: a
name, or "*." and a zone, to addresses, "silent" or "broken"; every other name is on no list. The answer
is the names that were asked for since the last time. From then on until null comes, these questions are not
in the log."""
import json
import pathlib
import socket
import struct
import threading

ZONES = ("zen.spamhaus.org", "dbl.spamhaus.org", "multi.surbl.org", "rep.mailspike.net")
lists, asked, lock = None, [], threading.Lock()

A, NS, PTR, MX, TXT = 1, 2, 12, 15, 16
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
    # Of ordinary.py.
    "partner.example.test": "v=spf1 mx -all", "_dmarc.partner.example.test": "v=DMARC1; p=none",
    "big.example.test": "v=spf1 ip4:192.0.2.12 -all", "_dmarc.big.example.test": "v=DMARC1; p=reject",
    "news.example.test": "v=spf1 ip4:192.0.2.14 ~all", "_dmarc.news.example.test": "v=DMARC1; p=quarantine",
    "list.uni.example.test": "v=spf1 a -all",
    # Of learn.py: a sender with two servers.
    "two.example.test": "v=spf1 ip4:192.0.2.11 ip4:192.0.2.12 -all",
    # Beside the mail server's name (forward.py).
    "web.example.org": "v=spf1 ip4:192.0.2.11 -all",
    # Ours: for a signed mail that another server passes on.
    "_dmarc.on-alias.example.test": "v=DMARC1; p=reject",
    # A key for the signature that a mailing list broke.
    "s1._domainkey.big.example.test": "v=DKIM1; k=rsa; p=@KEY@",
}
# The addresses of servers, with their names, and the mail servers of domains.
HOSTS = {
    "mx1.partner.example.test": "192.0.2.11", "out.big.example.test": "192.0.2.12", "static.13.2.0.192.clients.host.example.test": "192.0.2.13",
    "bulk.news.example.test": "192.0.2.14", "dsl-15.isp.example.test": "192.0.2.15", "list.uni.example.test": "192.0.2.16",
    "forward.uni.example.test": "192.0.2.17", "smtp.club.example.test": "192.0.2.21",
}
NAMES = {".".join(reversed(address.split("."))) + ".in-addr.arpa": host for host, address in HOSTS.items()}
MAIL = {
    "partner.example.test": "mx1.partner.example.test", "big.example.test": "out.big.example.test", "news.example.test": "bulk.news.example.test",
    "shop.example.test": "static.13.2.0.192.clients.host.example.test", "club.example.test": "smtp.club.example.test",
}


def packed(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def records():
    path = pathlib.Path("/keys/records.json")
    keys = json.loads(path.read_text()) if path.exists() else {}
    known = RECORDS | keys
    # Any key will do for a signature that nothing fits.
    some = next(iter(keys.values()), "p=").partition("p=")[2]
    return {name: text.replace("@KEY@", some) for name, text in known.items()}


def listed(question, i, found):
    if found == "silent":
        return None
    code, found = (2, []) if found == "broken" else (0 if found else 3, found)
    reply = question[:2] + bytes([0x81, 0x80 | code]) + question[4:6] + struct.pack("!HHH", len(found), 0, 0) + question[12:i + 5]
    return reply + b"".join(b"\xc0\x0c" + struct.pack("!HHIH", A, 1, 1, 4) + socket.inet_aton(address) for address in found)


def orders():
    global lists
    with socket.create_server(("0.0.0.0", 5300)) as server:
        while True:
            with server.accept()[0] as connection:
                new = json.loads(connection.makefile("rb").readline())
                with lock:
                    lists, names = new, asked[:]
                    asked.clear()
                connection.sendall(json.dumps(names).encode() + b"\n")


def answer(question):
    labels, i = [], 12
    while question[i]:
        labels.append(question[i + 1:i + 1 + question[i]].decode("ascii", "replace").lower())
        i += 1 + question[i]
    name, kind = ".".join(labels), struct.unpack("!H", question[i + 1:i + 3])[0]
    zone = next((z for z in ZONES if name.endswith("." + z)), None)
    with lock:
        if zone and lists is not None:
            asked.append(name)
            return listed(question, i, lists.get(name, lists.get("*." + zone, [])))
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
    if name in HOSTS or name in NAMES or name in MAIL:
        code = 0
        if kind == A and name in HOSTS:
            data = socket.inet_aton(HOSTS[name])
        elif kind == PTR and name in NAMES:
            data = packed(NAMES[name])
        elif kind == MX and name in MAIL:
            data = struct.pack("!H", 10) + packed(MAIL[name])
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
threading.Thread(target=orders, daemon=True).start()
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

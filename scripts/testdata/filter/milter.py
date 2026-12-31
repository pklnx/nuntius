"""A small client of the milter protocol, for mails that Postfix would change first."""
import json
import os
import socket
import struct

# The steps that the other side does not want, and those that it does not answer
# (libmilter, mfdef.h).
SKIP = {b"C": 0x1, b"H": 0x2, b"M": 0x4, b"R": 0x8, b"B": 0x10, b"L": 0x20, b"N": 0x40, b"T": 0x200}
SILENT = {b"L": 0x80, b"C": 0x1000, b"H": 0x2000, b"M": 0x4000, b"R": 0x8000, b"T": 0x10000, b"N": 0x40000, b"B": 0x80000}


def quarantine(order):
    """An order for quarantine.py, and its answer."""
    with socket.create_connection((os.environ["FILTER_NET"] + ".48", 7403), timeout=60) as connection:
        connection.sendall(order.encode() + b"\n")
        return json.loads(connection.makefile("rb").read())


def ask(host, mail, port=11332, timeout=300, login=None, sender="a@example.test", to=("b@example.test",), client="192.0.2.1", changes=None, helo="client.example.test"):
    """Returns the answer, such as "250" or "554 5.7.1 text", and the headers added. With
    a dictionary as changes, "from" has the new sender in it and "removed" the headers."""
    with socket.create_connection((host, port), timeout=10) as connection:
        connection.settimeout(timeout)
        stream = connection.makefile("rb")

        def read():
            size = stream.read(4)
            if len(size) < 4:
                raise EOFError("closed")
            return stream.read(struct.unpack("!I", size)[0])

        def send(step, data=b""):
            connection.sendall(struct.pack("!I", 1 + len(data)) + step + data)

        send(b"O", struct.pack("!III", 6, 0x1ff, 0x1fffff))
        protocol = struct.unpack("!III", read()[1:13])[2]

        def tell(step, data=b""):
            if protocol & SKIP[step]:
                return
            send(step, data)
            if not protocol & SILENT[step] and (reply := read()) != b"c":
                raise ValueError(reply)

        tell(b"C", b"client.example.test\0" + ((b"6" if ":" in client else b"4") + struct.pack("!H", 1234) + client.encode() + b"\0" if client else b"U"))
        tell(b"H", helo.encode() + b"\0")
        if login:
            send(b"D", b"M{auth_authen}\0" + login.encode() + b"\0")
        tell(b"M", b"<" + sender.encode() + b">\0")
        for one in to:
            tell(b"R", b"<" + one.encode() + b">\0")
        tell(b"T")
        head, _, body = mail.partition(b"\r\n\r\n")
        for line in head.replace(b"\r\n\t", b"\n\t").replace(b"\r\n ", b"\n ").split(b"\r\n"):
            name, _, value = line.partition(b":")
            tell(b"L", name + b"\0" + value + b"\0")
        tell(b"N")
        for i in range(0, len(body), 65535):
            tell(b"B", body[i:i + 65535])
        send(b"E")
        added = []
        while True:
            reply = read()
            step, data = reply[:1], reply[1:].rstrip(b"\0").decode("utf-8", "replace")
            if step in b"hi":
                added.append(data[4 if step == b"i" else 0:].replace("\0", ":"))
            elif step == b"e" and changes is not None:
                changes["from"] = data.split("\0")[0]
            elif step == b"m" and changes is not None:
                changes.setdefault("removed", []).append(data[4:].replace("\0", ":"))
            elif step == b"y":
                return data, added
            elif step in b"acrtd":
                return {b"a": "250", b"c": "250", b"r": "reject", b"t": "tempfail", b"d": "discard"}[step], added

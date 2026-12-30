"""Takes the mails that Postfix delivers over LMTP (port 24) and tells what came
(port 25000: one line of JSON for each mail)."""
import hashlib
import json
import socket
import threading

mails = []
arrived = threading.Condition()


def lmtp(connection):
    with connection:
        stream = connection.makefile("rb")

        def say(line):
            connection.sendall(line + b"\r\n")

        say(b"220 sink")
        while line := stream.readline():
            word = line[:4].upper()
            if word == b"LHLO":
                say(b"250-sink\r\n250 SIZE")
            elif word == b"DATA":
                say(b"354 go")
                head, digest, size, inside, start = [], hashlib.sha256(), 0, True, b""
                while (line := stream.readline()) != b".\r\n":
                    if not line:
                        return
                    line = line[1:] if line.startswith(b"..") else line
                    if inside:
                        inside = line != b"\r\n"
                        head.append(line.decode("latin-1").rstrip("\r\n"))
                    else:
                        digest.update(line)
                        size += len(line)
                        start += line if size < 10000 else b""
                with arrived:
                    mails.append({"from": sender, "head": head, "size": size, "sha256": digest.hexdigest(), "start": start.decode("latin-1")})
                    arrived.notify_all()
                say(b"250 taken")
            elif word == b"MAIL":
                sender = line[line.index(b"<") + 1:line.index(b">")].decode("latin-1")
                say(b"250 ok")
            elif word == b"QUIT":
                say(b"221 bye")
                return
            else:
                say(b"250 ok")


def tell(connection):
    # The client names a text; the answer comes when a mail with it has arrived.
    with connection:
        want = connection.makefile("r").readline().strip()
        with arrived:
            arrived.wait_for(lambda: any(want in line for mail in mails for line in mail["head"]))
            found = [mail for mail in mails if any(want in line for line in mail["head"])]
        connection.sendall(json.dumps(found).encode())


def serve(port, function):
    with socket.create_server(("0.0.0.0", port), backlog=100) as server:
        print("ready", port, flush=True)
        while True:
            threading.Thread(target=function, args=(server.accept()[0],), daemon=True).start()


threading.Thread(target=serve, args=(25000, tell), daemon=True).start()
serve(24, lmtp)

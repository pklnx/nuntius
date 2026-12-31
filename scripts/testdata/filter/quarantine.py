"""Stands in for the filter gate and control: takes the copies of refused mail on port 7402
(scripts/filter-test.sh, container test-quarantine), and orders of the test on port 7403:

  mode good|failed|<word>   the answer from now on: kept, 503 failed, or 200 with that word
  mode silent               takes the connection and never answers
  mode closed               the port is closed
  forget                    nothing came so far
  copies                    what came so far, as JSON; `open` is how many connections there are,
                            `most` how many there were at once since `forget`
"""
import hashlib
import json
import os
import socketserver
import threading

NET = os.environ["FILTER_NET"]
lock = threading.Lock()
mode, copies, connections, most, server = "good", [], set(), 0, None
ended = threading.Event()  # the silent connections of a mode that is over


class Copy(socketserver.StreamRequestHandler):
    def handle(self):
        global most
        with lock:
            now, end = mode, ended
            connections.add(self)
            most = max(most, len(connections))
        try:
            self.take(now, end)
        except OSError:
            pass
        finally:
            with lock:
                connections.discard(self)

    def take(self, now, end):
        if now == "silent":
            return end.wait()
        head = [self.rfile.readline()]
        while head[-1] not in (b"\r\n", b""):
            head.append(self.rfile.readline())
        names = {name.strip().lower(): value.strip() for name, _, value in (h.partition(b":") for h in head[1:-1])}
        length = int(names.get(b"content-length", b"0"))
        body = self.rfile.read(length)
        line, _, mail = body.partition(b"\n")
        with lock:
            copies.append({"request": head[0].decode("latin-1").strip(), "plain": not {b"expect", b"transfer-encoding", b"content-encoding"} & set(names),
                           "complete": len(body) == length, "line": line.decode("latin-1"), "bytes": len(mail),
                           "head": mail.partition(b"\r\n\r\n")[0][:2000].decode("latin-1"), "sha256": hashlib.sha256(mail).hexdigest(), "mode": now})
        status, word = (b"503 Service Unavailable", b"failed") if now == "failed" else (b"200 OK", b"kept" if now == "good" else now.encode())
        with lock:
            connections.discard(self)  # with the answer the next one may come
        self.wfile.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (len(word) + 1) + word + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
    request_queue_size = 32


def switch(new):
    global mode, server, ended
    with lock:
        mode = new
        ended.set()
        ended = threading.Event()
    if new == "closed" and server:
        server.shutdown()
        server.server_close()
        server = None
    elif new != "closed" and not server:
        server = Server((NET + ".48", 7402), Copy)
        threading.Thread(target=server.serve_forever, daemon=True).start()


class Order(socketserver.StreamRequestHandler):
    def handle(self):
        global most
        order, _, word = self.rfile.readline().decode().strip().partition(" ")
        if order == "mode":
            switch(word)
        with lock:
            if order == "forget":
                copies.clear()
                most = len(connections)
            self.wfile.write(json.dumps({"copies": copies if order == "copies" else [], "open": len(connections), "most": most}).encode() + b"\n")


switch("good")
Server((NET + ".48", 7403), Order).serve_forever()

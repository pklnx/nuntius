"""Bounded local clamd protocol; signatures and content are synthetic."""
import argparse
import json
import socket
import struct


def clamd(command, body=None):
    with socket.create_connection(("127.0.0.1", 3310), timeout=5) as conn:
        conn.sendall(b"z" + command.encode() + b"\0")
        if body is not None:
            conn.sendall(struct.pack("!I", len(body)) + body + b"\0\0\0\0")
        result = bytearray()
        while len(result) < 4096:
            data = conn.recv(4096 - len(result))
            if not data:
                break
            result.extend(data)
            if b"\0" in data:
                break
        return result.decode().strip("\0\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("ping", "clean", "updated", "empty", "oversize"))
    mode = parser.parse_args().mode
    bodies = {"clean": b"Bounded innocent fixture", "updated": b"Nuntius synthetic update marker",
              "empty": b"", "oversize": b"X" * 65537}
    result = clamd("PING") if mode == "ping" else clamd("INSTREAM", bodies[mode])
    print(json.dumps({"mode": mode, "response": result}))

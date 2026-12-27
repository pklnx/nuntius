"""A name server that knows no name and writes down every question."""
import socket
import struct
import threading


def answer(question):
    labels, i = [], 12
    while question[i]:
        labels.append(question[i + 1:i + 1 + question[i]].decode("ascii", "replace"))
        i += 1 + question[i]
    print("question", ".".join(labels), flush=True)
    return question[:2] + b"\x81\x83" + question[4:6] + bytes(6) + question[12:i + 5]


def tcp(connection):
    with connection:
        stream = connection.makefile("rwb")
        while size := stream.read(2):
            reply = answer(stream.read(struct.unpack("!H", size)[0]))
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
            udp.sendto(answer(packet), peer)
        except IndexError:
            print("question not readable", flush=True)

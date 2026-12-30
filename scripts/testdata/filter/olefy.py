"""In place of olefy: answers what the file asks for in a line "X-Fake: <name>"."""
import re
import socket
import sys
import threading

def macro(*found):
    """An answer about a macro in which olevba found these: type and description."""
    found = b", ".join(b'{"type": "%s", "keyword": "x", "description": "%s"}' % pair for pair in found)
    return b'[ {"json_conversion_successful": true, "type": "OLE", "analysis": [' + found + b"]} ]" + END


STARTS, RUNS = (b"AutoExec", b"Runs when the Word document is opened"), (b"Suspicious", b"May run an executable file or a system command")
READ = b'{"json_conversion_successful": true, "type": "OLE"}'
END = b"\t\n\n\t"
ANSWERS = {
    # Only the last does something without being asked.
    "macro-starts": macro(STARTS, (b"Suspicious", b"May open a file")),
    "macro-runs": macro(RUNS, (b"Suspicious", b"Hex-encoded strings were detected")),
    "macro-active": macro(STARTS, RUNS),
    "read": b"[ " + READ + b" ]" + END,
    # An error beside a success, in both orders: not everything was read.
    "error-read": b'[ {"type": "msg", "level": "ERROR", "msg": "x"}, ' + READ + b" ]" + END,
    "read-error": b"[ " + READ + b', {"type": "msg", "level": "ERROR", "msg": "x"} ]' + END,
    "password": b"[ " + READ + b', {"type": "msg", "level": "ERROR", "msg": "Decrypt failed, x"} ]' + END,
    "health": b"PONG",
    "warning": b'[ {"type": "msg", "level": "WARNING", "msg": "x"}, ' + READ + b" ]" + END,
    "error": b'[ {"type": "error", "message": "x"} ]' + END,
    "time": b'[ { "error": "olevba: time limit" } ]' + END,
    "ended": b'[ { "error": "olevba: ended early" } ]' + END,
    "too-long": b'[ { "error": "olevba: answer too long" } ]' + END,
    # None of these says that the file was read.
    "unknown": b'[ { "error": "a text of a later version" } ]' + END,
    "read-unknown": b"[ " + READ + b', { "error": "a text of a later version" } ]' + END,
    "not-read": b'[ {"json_conversion_successful": false} ]' + END,
    "head": b'[ {"type": "MetaInformation"} ]' + END,
    "empty-list": b"[]" + END,
    "object": b"{}" + END,
    "word": b'["x"]' + END,
    "garbage": b"hello" + END,
    "nothing": END,
    "half": b"[ " + READ + b', {"type": "OL',
    "half-list": b"[ " + READ + b" " + END,
    "no-end": b"[ " + READ + b" ]",
    "closed": b"",
}


def handle(connection):
    with connection:
        data = b""
        while piece := connection.recv(65536):
            data += piece
        name = re.search(rb"X-Fake: *([a-z0-9-]+)", data)
        name = name[1].decode() if name else "health"  # the image's own check
        # One write: several threads report.
        sys.stdout.write(f"asked {name}\n")
        sys.stdout.flush()
        if name == "silent":
            # Until the script ends; the other side has given up by then.
            threading.Event().wait()
        connection.sendall(ANSWERS[name])


with socket.create_server(("0.0.0.0", 10050), backlog=100) as server:
    print("ready", flush=True)
    while True:
        threading.Thread(target=handle, args=(server.accept()[0],), daemon=True).start()

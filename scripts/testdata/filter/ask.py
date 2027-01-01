"""Sends mails and compares the answers (scripts/filter-test.sh, container test-client).

  ask.py ready <address>...        waits for a milter that answers
  ask.py postfix <mail>=<want>...  through Postfix, and looks at what arrives
  ask.py gates <mail>=<want>...    through Postfix and both gates, and the sender becomes empty
  ask.py milter <mail>=<want>...   directly to rspamd
  ask.py forms                     every way to send the test virus is refused
  ask.py other                     another rule wants another result (other-rule.lua)
  ask.py beside <mail> <n> <s> <s> <mail>=<want>...
                                   the others while n of the first are being checked;
                                   the most seconds for one of the first and the others
  ask.py series <n> <m> <s>        through both gates: n of the costliest mails of
                                   100 MiB, one after another, and all the time m of
                                   7.9 MiB and s of 0.9 MiB beside them; and refused
                                   ones of 24.9 MiB, so that two copies always wait for
                                   control (test-quarantine), which is silent
  ask.py envelope                  through both gates: three open sessions with ten times
                                   1000 recipients and RSET, and beside them mails of
                                   2 and 9 MiB, and one with a header of 100 KiB
  ask.py nothing-refused-arrived   none of the mails that were not accepted came

<mail> is a name of mails.py, fake:<answer of clamd.py> or olefy:<answer of olefy.py>. <want> is 250 (no mark),
mark:<reason>, 554, 451 (our rule), down (no milter) or 552.
"""
import concurrent.futures
import hashlib
import json
import os
import smtplib
import socket
import sys
import threading
import time
import uuid

import mails
import milter

NET = os.environ["FILTER_NET"]
RSPAMD, SINK = NET + ".10", NET + ".42"
POSTFIX = {"postfix": NET + ".40", "gates": NET + ".46"}
WANT = {
    "554": "554 5.7.1 this mail contains a virus",
    "451": "451 4.7.1 this mail could not be checked, try again later",
    "down": "451 4.7.1 Service unavailable - try again later",
    "552": "552 5.3.4 ",
}
# What the rule adds if ClamAV did not get to the end of a mail in time (MaxScanTime).
LATE = "X-Nuntius-Scan: incomplete (time limit)"
failed = False


def report(ok, text):
    global failed
    failed = failed or not ok
    # One write: several threads report.
    sys.stdout.write(f"{'ok  ' if ok else 'FAIL'} {text}\n")
    sys.stdout.flush()


def build(name):
    kind, _, answer = name.partition(":")
    return {"fake": mails.fake, "olefy": mails.fake_office}[kind](answer)() if answer else mails.MAILS[name]()


def arrived(what, wait=True):
    with socket.create_connection((SINK, 25000), timeout=60) as connection:
        connection.sendall(what.encode() + b"\n")
        return json.loads(connection.makefile("rb").read())


def through_postfix(way, mail, accepted):
    """Returns the answer and the marks of the mail that arrived. accepted: True, False, or
    "late": only with the mark LATE."""
    ident = uuid.uuid4().hex
    note = {True: "yes", False: "not", "late": "late"}[accepted]
    mail = f"X-Id: {ident}\r\nX-Accepted: {note}\r\n".encode() + mail
    try:
        with smtplib.SMTP(POSTFIX[way], 25, timeout=400) as smtp:
            smtp.sendmail("a@example.test", ["b@example.test"], mail)
    except smtplib.SMTPResponseException as error:
        return f"{error.smtp_code} {error.smtp_error.decode()}", []
    copies = arrived(ident)
    body = mail.partition(b"\r\n\r\n")[2]
    if len(copies) != 1 or copies[0]["sha256"] != hashlib.sha256(body).hexdigest():
        return "250, but not complete or not once", []
    # Nothing confirms this sender. Both gates must pass the change on.
    if way == "gates" and (copies[0]["from"] != "" or "X-Nuntius-Sender: a@example.test" not in copies[0]["head"]):
        return f"250, but from <{copies[0]['from']}>", []
    return "250", [line for line in copies[0]["head"] if line.lower().startswith("x-nuntius-scan")]


def compare(way, name, want, note="", mail=None, most=None):
    mail = mail or build(name)
    start = time.monotonic()
    try:
        if way in POSTFIX:
            got, marks = through_postfix(way, mail, want == "250" or want.startswith("mark:"))
        else:
            got, added = milter.ask(RSPAMD, mail)
            marks = [line for line in added if line.lower().startswith("x-nuntius-scan")]
    except (OSError, EOFError, smtplib.SMTPException) as error:
        got, marks = repr(error), []
    took = time.monotonic() - start
    marks = [m.split(":", 1)[1].strip() for m in marks]
    if want.startswith("mark:"):
        ok = got == "250" and marks == [f"incomplete ({want[5:]})"]
    elif want == "250":
        ok = got == "250" and not marks
    else:
        ok = got.startswith(WANT[want])
    detail = "" if ok else f": got {got!r} with marks {marks}, want {want}"
    if most and took > most:
        ok, detail = False, detail + f": want it after at most {most} s"
    report(ok, f"{note}{name}: {want} after {took:.1f} s{detail}")


def pairs(arguments):
    return [a.rsplit("=", 1) for a in arguments]


def together(jobs, workers=8):
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for future in [pool.submit(*job) for job in jobs]:
            future.result()


def ready(addresses):
    # The other side opens its port when it is ready.
    for address in addresses:
        deadline = time.monotonic() + 60
        while True:
            try:
                with socket.create_connection((address, 11332), timeout=5) as connection:
                    connection.settimeout(5)
                    connection.sendall(b"\0\0\0\x0dO\0\0\0\6\0\0\x01\xff\0\x1f\xff\xff")
                    if connection.recv(5)[4:] == b"O":
                        break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise SystemExit(f"FAIL no milter answers at {address}")
            time.sleep(0.1)


def other():
    # What another rule wants, and what comes of it for a clean mail, one that could not
    # be checked, a virus, and with a login: a From line of somebody else, and a domain that
    # has no key. Ours wins except in the last three lines: these are the
    # ways past the rule that rspamd.conf must never use.
    ours = ("250", "451", "554", "554", "451")
    table = [(f"{when}/{what}/0", ours)
             for when in ("prefilter", "normal", "postfilter", "idempotent")
             for what in ("no action", "add header", "soft reject", "score", "least", "process all")]
    table += [("normal/no action/999", ours), ("postfilter/quarantine/0", ours), ("postfilter/discard/0", ours)]
    past = [(want, ("250",) * 5) for want in ("prefilter/no action/2000", "prefilter/skip/0", "prefilter/switch off/0")]

    def one(want, results, counter):
        got = []
        for answer, login in (("ok", None), ("no-memory", None), ("virus", None), ("ok", "a@on.example.test"), ("ok", "a@no-key.example.test")):
            mail = mails.text(extra=f"X-Fake: {answer}\r\nX-Want: {want}\r\n".encode())
            if login and "no-key" in login:
                mail = mail.replace(b"From: a@example.test", b"From: " + login.encode())
            try:
                got.append(milter.ask(RSPAMD, mail, login=login, sender=login or "a@example.test")[0])
            except (OSError, EOFError) as error:
                got.append(repr(error))
        # A clean mail may be refused or put off by another rule, never the other way.
        ok = all(g.startswith(w) for g, w in zip(got[1:], results[1:])) and (not counter or got[0] == "250")
        report(ok, f"{'counter-proof: ' if counter else ''}another rule wants {want}: {[g[:3] for g in got]}"
               + ("" if ok else f" {got}, want {results}"))

    together([(one, want, results, False) for want, results in table]
             + [(one, want, results, True) for want, results in past])


def beside(name, number, most, most_others, others):
    built = [mails.costly(i) if name == "costly" else build(name) for i in range(number)]
    small = [(n, w, build(n)) for n, w in others]
    reason = "mark:time limit"
    threads = [threading.Thread(target=compare, args=("milter", name, reason, "", mail, most)) for mail in built]
    for thread in threads:
        thread.start()
    # A moment for the scanners to take them; whether they did shows in the times.
    time.sleep(3)
    late = [threading.Thread(target=compare, args=("milter", n, w, f"beside {number} x {name}: ", mail, most_others))
            for n, w, mail in small]
    for thread in late:
        thread.start()
    for thread in threads + late:
        thread.join()


def envelope():
    # The steps before a mail are no mail: they must not take the places for large ones.
    sessions = []
    for _ in range(3):
        smtp = smtplib.SMTP(POSTFIX["gates"], 25, timeout=400)
        smtp.ehlo()
        for _ in range(10):
            codes = {smtp.mail("a@example.test")[0]}
            for _ in range(10):
                smtp.send(b"RCPT TO:<b@example.test>\r\n" * 100)
                codes |= {smtp.getreply()[0] for _ in range(100)}
            codes.add(smtp.rset()[0])
            if codes != {250}:
                return report(False, f"the recipients: {codes}")
        sessions.append(smtp)
    for size in (2, 9):
        compare("gates", f"{size} MiB", "250", "beside 30,000 recipients without a mail: ", mails.text(b"a line of text\r\n" * (size << 16)), 30)
    long = b"X-Long: " + b"\r\n ".join([b"x" * 900] * 110) + b"\r\n" + mails.text()
    compare("gates", "header of 100 KiB", "250", "", long)
    for smtp in sessions:
        smtp.quit()


def series(large, medium, small, copies=1):
    # One after another each, so that these are the numbers at the same time.
    done = threading.Event()
    passed, tried = {}, {}

    def loop(size, times):
        mail = mails.text(mails.links(size), kind=b"text/html")
        while times or not done.is_set():
            start = time.monotonic()
            try:
                got = through_postfix("gates", mail, True)
            except (OSError, smtplib.SMTPException) as error:
                got = repr(error)
            took = time.monotonic() - start
            tried[size] = tried.get(size, 0) + 1
            if got != ("250", []):
                report(False, f"a mail of {size} bytes in the series: {got} at {time.strftime('%X', time.gmtime())} after {took:.1f} s")
            else:
                passed.setdefault(size, []).append(took)
            times -= times > 0
            if times == 0 and size == mails.SERIES[0]:
                return

    threads = [threading.Thread(target=loop, args=(size, 0))
               for size, n in zip(mails.SERIES[1:], (medium, small)) for _ in range(n)]
    first = threading.Thread(target=loop, args=(mails.SERIES[0], large))
    answers, two = [], 0

    def keep_copies():
        nonlocal two
        mail = mails.refused(mails.COPY)
        while not done.is_set():
            if milter.quarantine("open")["open"] == 2:
                two += 1
                done.wait(1)
                continue
            start = time.monotonic()
            try:
                got, marks = through_postfix("gates", mail, "late")
            except (OSError, smtplib.SMTPException) as error:
                got, marks = repr(error), []
            answers.append((got, marks, f"{time.strftime('%X', time.gmtime())} after {time.monotonic() - start:.1f} s"))

    milter.quarantine("mode silent")
    threads += [threading.Thread(target=keep_copies)] * copies
    for thread in [first] + threads:
        thread.start()
    first.join()
    done.set()
    for thread in threads:
        thread.join()
    # A thread that ended with an error of its own would only leave mails out.
    if tried.get(mails.SERIES[0]) != large or len(tried) != len(mails.SERIES):
        report(False, f"the series sent only {tried}")
    others = [a for a in answers if not a[0].startswith(WANT["554"])]
    refused = len(answers) - len(others)
    # On a CI runner a scan can stand still for longer than MaxScanTime (flaky-tests.md). The rule
    # delivers such a mail with its mark. Once is the machine; more often, or without the mark, is a fault.
    late = [a for a in others if a[:2] == ("250", [LATE])]
    report(not copies or refused and len(others) == len(late) <= 1 and two > 10,
           f"{refused} mails of {mails.COPY / mails.MIB:.1f} MiB refused beside them, {len(late)} over ClamAV's time limit,"
           f" and two copies on their way for {two} s" + "".join(f"; {got[:120]!r} {marks} at {when}" for got, marks, when in others[:3]))
    for size, times in sorted(passed.items()):
        report(True, f"{len(times)} mails of {size / mails.MIB:.1f} MiB passed, the slowest after {max(times):.1f} s")
    print("     the largest ones one after another: " + ", ".join(f"{t:.1f} s" for t in passed.get(mails.SERIES[0], [])))


command, arguments = sys.argv[1], sys.argv[2:]
if command == "ready":
    ready(arguments)
elif command in ("postfix", "gates", "milter"):
    together([(compare, command, name, want) for name, want in pairs(arguments)])
elif command == "forms":
    together([(compare, "milter", f"test virus {name}", "554", "", mail) for name, mail in mails.forms().items()], 4)
elif command == "other":
    other()
elif command == "beside":
    beside(arguments[0], *map(int, arguments[1:4]), pairs(arguments[4:]))
elif command == "envelope":
    envelope()
elif command == "series":
    series(*map(int, arguments))
elif command == "login":
    print(milter.ask(RSPAMD, mails.text(), login=arguments[0])[0])
elif command == "nothing-refused-arrived":
    # A last mail: everything that Postfix took before it has been delivered by then.
    compare("postfix", "text", "250")
    came = arrived("X-Accepted: ")
    wrong = [m for m in came if "X-Accepted: not" in m["head"] or "X-Accepted: late" in m["head"] and LATE not in m["head"]]
    report(not wrong, f"none of the mails that were not accepted arrived ({len(came) - len(wrong)} others did)"
           + "".join(f"; one of {m['size']} bytes with {[h[:120] for h in m['head'] if h.startswith('X-Nuntius-')]}" for m in wrong[:3]))
else:
    raise SystemExit(__doc__)
sys.exit(failed)

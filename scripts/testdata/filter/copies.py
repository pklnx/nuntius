"""The copies of refused mail (scripts/filter-test.sh, part quarantine; container test-client).
quarantine.py stands in for the filter gate and control. For this points.lua has 6 as the
limit for 554.

  copies.py kept         a virus, spam and our own address at an alias outside leave a copy: the
                         same bytes, and the right reason and data
  copies.py none         mail with a login and the gate's proof are refused without a copy
  copies.py refused <n>  n mails with a virus at once, each refused within two seconds, and an
                         ordinary mail beside them
  copies.py crowd        twelve at once while control is silent. When it answers, the ten that
                         have a place come, never more than two at the same time
  copies.py large <n>    n mails of 20 MiB with a virus, one after another
  copies.py limit        the largest mail that goes as a copy, and of one byte more only the line
  copies.py back         control fails first and comes back: the copy of a large mail has the same
                         bytes, though rspamd has had other large mails in between
  copies.py line         the longest line about a mail: writes it to stdout, the rest to stderr
"""
import concurrent.futures
import hashlib
import json
import sys
import time

import mails
import milter
import ordinary
import sender
import spam

VIRUS = "554 5.7.1 this mail contains a virus"
GOOD_LINE = 64 << 10  # maxLine in internal/quarantine/intake.go
MAX_COPY = 26_214_400  # max_copy in rspamd.conf


def digest(mail):
    return hashlib.sha256(mail).hexdigest()


def came(want, seconds=60, mode="good"):
    """Waits for the copy of this mail and returns it, or None."""
    end = time.monotonic() + seconds
    while True:
        for copy in milter.quarantine("copies")["copies"]:
            if copy["sha256"] == digest(want) and copy["mode"] == mode:
                return copy
        if time.monotonic() > end:
            return None
        time.sleep(0.2)


def virus(text):
    return mails.mixed(mails.HELLO, mails.part("eicar.com", mails.EICAR)).replace(b"Subject: test", b"Subject: " + text)


def kept():
    cases = {
        "virus": (ordinary.PARTNER, virus(b"kept"), VIRUS, "virus", "Eicar"),
        "spam": (ordinary.PARTNER, ordinary.mail(ordinary.KIM_BIG, "kept"), spam.SPAM, "spam", "points"),
        "rule": (ordinary.PARTNER | {"to": ["away@off.example.test"]}, ordinary.mail(f"Anna <{ordinary.ANNA}>", "kept"), spam.UNPROVED, "rule", "own address not confirmed"),
    }

    def one(what, envelope, mail, answer, reason, finding):
        got, _ = milter.ask(sender.RSPAMD, mail, **envelope)
        copy = came(mail, 15)
        if not copy:
            return sender.report(False, f"{what}: {got}, and no copy, only {[c['head'] for c in milter.quarantine('copies')['copies']]}")
        line = json.loads(copy["line"])
        want = {"reason": reason, "size": len(mail), "from": envelope["sender"], "to": envelope.get("to", ["b@example.test"]), "recipients": 1,
                "subject": "kept", "client": envelope["client"]}
        ok = got == answer and copy["plain"] and copy["complete"] and copy["request"] == "POST /quarantine/v1/mails HTTP/1.1"
        ok = ok and finding in line.pop("finding") and line == want
        sender.report(ok, f"{what}: refused, and a copy with the same bytes and its reason" + ("" if ok else f": {got}, {copy}, want {want}"))

    sender.side_by_side(one, cases, [])


def none():
    for what, more in {"with a login": {"login": "0a1b2c3d/ann@on.example.test", "sender": "ann@on.example.test"}, "the gate's proof": {"client": None}}.items():
        mail = virus(what.encode()).replace(b"From: a@example.test", b"From: ann@on.example.test")
        got, _ = milter.ask(sender.RSPAMD, mail, **more)
        after = virus(b"after " + what.encode())
        milter.ask(sender.RSPAMD, after)
        # Copies leave one after another, so the one of the later mail shows that none came.
        ok = got == VIRUS and came(after, 15) and not came(mail, 1)
        sender.report(ok, f"{what}: refused" + (" without a copy" if ok else f" ({got}), but there is a copy, or none of the mail after it"))


def refused(number):
    def one(i):
        start = time.monotonic()
        got, _ = milter.ask(sender.RSPAMD, virus(b"many %d" % i) if i else ordinary.mail(ordinary.KIM, "beside"), **({} if i else ordinary.PARTNER))
        return got, time.monotonic() - start

    with concurrent.futures.ThreadPoolExecutor(number + 1) as pool:
        beside, *answers = pool.map(one, range(number + 1))
    slowest = max(took for _, took in answers + [beside])
    ok = beside[0] == "250" and all(got == VIRUS for got, _ in answers) and slowest < 2
    sender.report(ok, f"{number} refused at once, and a good mail beside them, the slowest after {slowest:.1f} s" + ("" if ok else f": {answers}, beside {beside}"))


def crowd():
    end = time.monotonic() + 60
    while milter.quarantine("open")["open"] and time.monotonic() < end:
        time.sleep(0.2)
    milter.quarantine("forget")
    milter.quarantine("mode silent")
    refused(12)
    # The requests begin a moment after the answers: time for all that rspamd sends at once.
    end = time.monotonic() + 2
    while milter.quarantine("open")["most"] < 10 and time.monotonic() < end:
        time.sleep(0.05)
    milter.quarantine("mode good")
    end = time.monotonic() + 60
    while True:
        got = milter.quarantine("copies")
        number = len({c["sha256"] for c in got["copies"] if c["mode"] == "good"})
        if number >= 10 or time.monotonic() > end:
            break
        time.sleep(0.2)
    sender.report(number == 10 and got["most"] == 2, f"{number} of the twelve left a copy, {got['most']} at the same time")


def large(number):
    for i in range(number):
        got, _ = milter.ask(sender.RSPAMD, mails.refused(20 * mails.MIB, b"%d" % i))
        sender.report(got == VIRUS, f"large mail {i + 1}: {got}")


def limit():
    mail = mails.refused(MAX_COPY)
    mail += b"x" * (MAX_COPY - len(mail))
    for what, mail, copied in (("the largest copy", mail, mail), ("one byte more", mail + b"x", b"")):
        got, _ = milter.ask(sender.RSPAMD, mail)
        copy = came(copied, 15)
        size = copy and json.loads(copy["line"])["size"]
        ok = got == VIRUS and copy and copy["complete"] and size == len(mail)
        sender.report(ok, f"{what}: {got}, a line with the size {size} and {copy['bytes']} bytes of the mail" if copy else f"{what}: {got}, and no request with {len(copied)} bytes of the mail")


def back():
    size = 20 * mails.MIB
    mail = mails.refused(size, b"k")
    milter.quarantine("mode failed")
    try:
        got, _ = milter.ask(sender.RSPAMD, mail)
        first = came(mail, 15, "failed")
        # Other mails of that size take the memory that the first one had.
        for fill in (b"l", b"m", b"n"):
            milter.ask(sender.RSPAMD, mails.refused(size, fill, b"hello"))
        milter.quarantine("mode good")
        copy = came(mail, 30)
        whole = [c["bytes"] for c in milter.quarantine("copies")["copies"] if c["mode"] == "good"]
        ok = got == VIRUS and first and copy
        sender.report(ok, "control comes back: the copy has the same bytes" if ok else f"control comes back: {got}, first try {bool(first)}, copies of {whole[-3:]} bytes, none with the same bytes")
    except OSError as error:
        sender.report(False, f"control comes back: rspamd ended: {error!r}")
    finally:
        milter.quarantine("mode good")


def line():
    # Bytes that JSON must escape, and some that are no UTF-8.
    odd = b"\\\"\x01\x7f"
    to = ["\"" + "\\\"" * 400 + f"{i}\"@example.test" for i in range(1000)]
    mail = virus(odd + b"\xff\xfe\xe4" + odd * 5000)
    got, _ = milter.ask(sender.RSPAMD, mail, to=to, sender=to[0], client="2001:db8:1:2:3:4:5:6")
    copy = came(mail, 15)
    sys.stdout, out = sys.stderr, sys.stdout
    if not copy:
        return sender.report(False, f"the longest line: {got}, and no copy")
    text = copy["line"]
    found = json.loads(text)
    ok = got == VIRUS and len(text) < GOOD_LINE and found["recipients"] == 1000 and len(found["to"]) == 20 and len(found["subject"]) == 2000
    sender.report(ok, f"the longest line has {len(text)} bytes, {len(found['to'])} of {found['recipients']} recipients")
    out.buffer.write(text.encode("latin-1") + b"\n")
    out.flush()


if __name__ == "__main__":
    mode, rest = sys.argv[1], sys.argv[2:]
    milter.quarantine("forget")  # an older run may have sent the same mails
    {"kept": kept, "none": none, "refused": lambda: refused(int(rest[0])), "crowd": crowd,
     "large": lambda: large(int(rest[0])), "limit": limit, "back": back, "line": line}[mode]()
    sys.exit(sender.failed)

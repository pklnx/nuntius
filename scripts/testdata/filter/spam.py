"""Points, and mail that uses one of our own addresses (scripts/filter-test.sh, part spam;
container test-client).

  spam.py points [<name>...]    the points of each thing that can be found. For this points.lua
                                has 0 as the limit for the folder Junk: then every mail says
                                its points in X-Nuntius-Reason.
  spam.py ordinary [<name>...]  the same for ordinary mails (ordinary.py)
  spam.py ordinary-places       they all reach the inbox
  spam.py rules [<name>...]     where mails go: the inbox, Junk with its reason, or 554
  spam.py clamd [<name>...]     the same for the answers of clamd.py
  spam.py olefy [<name>...]     the same for the answers of olefy.py
  spam.py parent [<name>...]    the same with example.org as the name of the mail server
  spam.py asks                  three mails, with a login, without a client address as the gate's
                                proof, and from outside. Each has names of its own, for the
                                name server's log.
  spam.py slow [<name>...]      mails that a pattern could need very long for, and the time of
                                each beside that of a plain mail of the same size
  spam.py slow-small [<name>...]  the same with one line or name, for a rule that is slow
  spam.py waits                 our own resolver does not get the DKIM key of our domain
  spam.py refused               the limit for 554 is 6 points

With names, only these. Every mail has marks from outside, which must be gone."""
import sys
import time

import mails
import milter
import ordinary
import sender
from ordinary import ANNA, BIG, CLUB, KIM, KIM_BIG, LIST, PARTNER, TRACKED, TRUSTED, attached, html, mail, raw

JUNK, REASON = "x-nuntius-junk", "x-nuntius-reason"
FORGED = b"X-Nuntius-Junk: yes\r\nx-nuntius-junk: YES\r\nX-Nuntius-Reason: forged\r\n"
SPAM = "554 5.7.1 this mail looks like spam"
UNPROVED = "554 5.7.1 not forwarded to another server: own address not confirmed"
QUARANTINE = "news@news.example.test"
OWN = "junk, own address not confirmed"
DELAYED = "451 4.7.1 please try again in 5 minutes"


def where(envelope, whole):
    """Where a mail goes, and its points if it says them."""
    changes = {}
    got, added = milter.ask(sender.RSPAMD, FORGED + whole, changes=changes, **envelope)
    if got != "250":
        return got, None
    ours = {}
    for line in added:
        name, _, value = line.partition(":")
        if name.lower() in (JUNK, REASON):
            ours.setdefault(name.lower(), []).append(value.strip())
    gone = [line.partition(":")[0].lower() for line in changes.get("removed", [])]
    if gone.count(JUNK) != 2 or gone.count(REASON) != 1:
        return f"with marks from outside, only {gone} removed", None
    if not ours:
        return "inbox", None
    if ours.get(JUNK) != ["yes"] or len(ours.get(REASON, [])) != 1:
        return f"marks {ours}", None
    text, _, points = ours[REASON][0].partition(" (")
    return "junk, " + text, int(points.rstrip(")"))


def check_points(cases, only):
    def one(what, envelope, whole, want):
        start = time.monotonic()
        got, points = where(envelope, whole)
        sender.report(points == want, f"{what}: {points} points after {time.monotonic() - start:.1f} s" + ("" if points == want else f" ({got}), want {want}"))

    sender.side_by_side(one, cases, only)


def check_places(cases, only):
    def one(what, envelope, whole, want):
        got, _ = where(envelope, whole)
        sender.report(got == want, f"{what}: {got}" + ("" if got == want else f"; want {want}"))

    sender.side_by_side(one, cases, only)


GOOD = mail(KIM, "Protokoll")


def without(whole, *names):
    lines = whole.split(b"\r\n")
    end = lines.index(b"")
    return b"\r\n".join([line for line in lines[:end] if not line.startswith(names)] + lines[end:])


PROGRAM = attached(("a.exe", b"MZ" + bytes(500), "application/octet-stream"))


def points_cases():
    link = lambda href, text="hier": html(KIM, "Protokoll", f'<p><a href="{href}">{text}</a></p>')
    words = lambda text: mail(KIM, "Protokoll", text + "\n")
    cases = {
        "nothing": (PARTNER, GOOD, 0),
        # Who sends.
        "DMARC says refuse": (PARTNER, mail(KIM_BIG, "Protokoll"), 6),
        "DMARC says quarantine": (PARTNER, mail("news@news.example.test", "Protokoll"), 3),
        "DMARC says refuse, through a list": (LIST, mail(KIM_BIG, "Protokoll", head=ordinary.LIST_HEAD), 4),
        "DMARC says quarantine, through a list": (LIST, mail("news@news.example.test", "Protokoll", head=ordinary.LIST_HEAD), 2),
        "DMARC says refuse, but the signature is good, passed on": (ordinary.FORWARD, b"Message-ID: <3@on.example.test>\r\nDate: " + ordinary.DATE.encode() + b"\r\n" + sender.signed_mail("on-alias"), 1),
        "two addresses in From": (PARTNER, mail(f"{KIM_BIG}, {KIM}", "Protokoll"), 6),
        "two addresses in From, all confirmed": (PARTNER, mail(f"{KIM}, Toni <toni@partner.example.test>", "Protokoll"), 0),
        "a foreign address that goes on after a space": (PARTNER, mail("kim@partner.example.test .example.test", "Protokoll"), 6),
        "a foreign address that programs read in two ways": (PARTNER, mail(f"{KIM_BIG}\u00a0", "Protokoll"), 6),
        "two From lines": (PARTNER, GOOD.replace(b"\r\nTo:", f"\r\nFrom: {KIM_BIG}\r\nTo:".encode(), 1), 6),
        "SPF fails": (PARTNER | {"client": "192.0.2.21"}, GOOD, 1),
        "a broken signature": (PARTNER, raw(ordinary.BROKEN) + GOOD, 1),
        "a broken signature through a list": (LIST, raw(ordinary.BROKEN) + mail(KIM, "Protokoll", head=ordinary.LIST_HEAD), 0),
        "our address": (PARTNER, mail(f"Anna <{ANNA}>", "Protokoll"), 6),
        "all of who sends": (PARTNER | {"client": "192.0.2.21"}, raw(ordinary.BROKEN) + mail(f"{KIM_BIG}, {ANNA}", "Protokoll"), 6),
        # The form.
        "a name without a domain": (PARTNER | {"helo": "server1"}, GOOD, 1),
        "another address as the name": (PARTNER | {"helo": "192.0.2.99"}, GOOD, 2),
        "another address in brackets as the name": (PARTNER | {"helo": "[192.168.1.20]"}, GOOD, 2),
        "its own address as the name": (PARTNER | {"helo": "[192.0.2.11]"}, GOOD, 0),
        "an address without a name": (CLUB | {"client": "192.0.2.99"}, GOOD, 1),
        "an IPv6 address without a name": (CLUB | {"client": "2001:db8::1"}, GOOD, 1),
        "a dial-up address": (CLUB | {"client": "192.0.2.15"}, GOOD, 1),
        "no mail server": (CLUB | {"sender": "kim@nowhere.example.test"}, GOOD, 1),
        "no Date": (PARTNER, without(GOOD, b"Date:"), 1),
        "no Message-ID": (PARTNER, without(GOOD, b"Message-ID:"), 1),
        "capitals": (PARTNER, mail(KIM, "YOU WON 1.000.000 USD"), 1),
        "a short word in capitals": (PARTNER, mail(KIM, "USA 2027"), 0),
        "a number": (PARTNER, mail(KIM, "2026-12-30 118"), 0),
        "all of the form": (CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99", "sender": "kim@nowhere.example.test"}, without(mail(KIM, "YOU WON 1.000.000 USD"), b"Date:", b"Message-ID:"), 3),
        # What is inside.
        "a link to a similar name": (PARTNER, link("https://www.examp1e.org/login", "www.example.org"), 3),
        "a link to another name": (PARTNER, link("https://www.iana.org/", "www.example.org"), 1),
        "two links to other names": (PARTNER, html(KIM, "Protokoll", TRACKED + TRACKED.replace("/c/1", "/c/2")), 1),
        "a link to the same name": (PARTNER, link("https://www.example.org/x", "www.example.org"), 0),
        "a link to an address": (PARTNER, link("http://198.51.100.99/x"), 3),
        "a link to an IPv6 address": (PARTNER, link("http://[2001:db8::99]/x"), 3),
        **{f"a link to {a}": (PARTNER, link(f"http://{a}/x"), 0) for a in ("10.1.2.3", "172.20.1.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.1.1", "[fd00::1]", "[fe80::1]")},
        "a Cyrillic letter in a Latin word": (PARTNER, words("Ihr p\u0430ypal Konto"), 2),
        "a Cyrillic letter in the subject": (PARTNER, mail(KIM, "=?utf-8?Q?Ihr_p=D0=B0ypal_Konto?="), 2),
        # The real olevba. It also reads the source of a macro that is saved as plain text.
        "a macro that starts by itself and runs something": (PARTNER, attached(("a.doc", b'Sub AutoOpen()\r\nx = Shell("calc.exe", 1)\r\nEnd Sub\r\n', "application/msword")), 4),
        "a macro that starts by itself": (PARTNER, attached(("a.doc", b'Sub AutoOpen()\r\nMsgBox "Hallo"\r\nEnd Sub\r\n', "application/msword")), 0),
        "an old Office file": (PARTNER, attached(("a.doc", mails.old_office([b"\xec\xa5text"]), "application/msword")), 0),
        "hidden text": (PARTNER, html(KIM, "Protokoll", ordinary.PREVIEW * 3 + "<p>Text</p>"), 1),
        "hidden spaces": (PARTNER, html(KIM, "Protokoll", '<div style="display:none">&nbsp;&zwnj;&nbsp;</div><p>Text</p>'), 0),
        "a program with its name only in Content-Type": (PARTNER, PROGRAM.replace(b'filename="a.exe"', b'filename="a.pdf"'), 5),
        "a program with its name only in Content-Disposition": (PARTNER, PROGRAM.replace(b' name="a.exe"', b' name="a.pdf"'), 5),
        "all of what is inside": (PARTNER, attached(("a.exe", b"MZ" + bytes(500), "application/octet-stream"), ("a.html", b'<a href="http://198.51.100.99/">x</a>', "text/html")), 5),
    }
    return cases | {f"the file {name!r}": (PARTNER, whole, want) for name, (whole, want) in ordinary.files().items()}


# Lines that programs read in different ways. All of them can show our address.
OTHER = "kim@partner.example.test"
ODD = {f"odd line {i}": line for i, line in enumerate((
    f'(") {ANNA} (") <@y.example.test>', f'(") {ANNA} (") , {OTHER}', f'(a " b) <{ANNA}> (c " d), {OTHER}', f'(") {ANNA} (") , hidden:x@y.example.test;', f'(") <{ANNA}> (") {OTHER}',
    f"=?utf-8?q? <{ANNA}>, ?= <{OTHER}>", f"=?utf-8?q?<{ANNA}>?= , {OTHER}", f"anna\\@on.example.test, {OTHER}", "anna@on\\.example.test", "anna@on.exampl\\e.test",
    f"anna@=?utf-8?Q?on.example.test?=, {OTHER}", f"=?utf-8?B?YW5uYUBvbi5leGFtcGxlLnRlc3Q=?=, {OTHER}", f'<anna@"on.example.test">, {OTHER}',
    "anna@on(x).example.test", f"anna@on(x(y)z).example.test, {OTHER}", f"anna@on .example.test, {OTHER}", "anna@on.\n example.test", f"{OTHER},\n {ANNA}",
    f"{ANNA}\u00a0", f"<{ANNA}\u00a0>", f"Anna <{ANNA}\u00a0>, {OTHER}", "anna@bücher.example.test\u00a0", f"{ANNA}\udcff", f"<{ANNA}\udca0>",
    f"{'x' * 5000} <{OTHER}>", f"{ANNA}\u00a0x, {OTHER}",
    f"=?utf-8?B? <{ANNA}> ?= , {OTHER}", f"=?utf-8?B?\n <{ANNA}> ?= , {OTHER}",
    f"anna@{'(' * 12}x{')' * 12}on.example.test", f"Anna <anna@on.{'(' * 12}x{')' * 12}example.test>", "anna@(\\))on.example.test", "anna@(\\()on.example.test",
    "Anna <anna@(\\))on.example.test>", "x:anna@(\\))on.example.test;", "<@a.example.test,@b.example.test:anna@(\\))on.example.test>", f"anna@(a\\)b)on.example.test, {OTHER}",
    "anna@=?utf-8?q??=on.example.test", "anna@on (x).example.test", f"anna@on.example (x).test, {OTHER}", 'anna@on".example.test"', "anna@on. example. test", "anna@[on.example.test]",
    "anna@\u00a0on.example.test", "anna@\udcffon.example.test", "anna@\von.example.test", "anna@on\f.example.test", f"{OTHER}\r, {ANNA}",
    "anna@on(\\)x).example.test", "anna@on(\\(x).example.test", "Anna <anna@(\\)x)on.example.test>", f"anna@on{'(' * 11}x{')' * 11}.example.test", 'Anna <anna@on. example.test"x">',
    f"=?utf-8?q? <{OTHER}> (?=<{ANNA}>)", f'=?utf-8?q? "?=<{ANNA}>," <{OTHER}>', f"=?utf-8?q?anna=40on.example.test=2C?= =?x {OTHER}",
    "anna@.on.example.test", "anna@on..example.test", f"anna@on{' .' * 10} example.test", 'anna@on"x".example.test'), 1)}


def rules_cases():
    """Mail that uses one of our addresses. PARTNER has a proof for its own domain only."""
    # A lone surrogate is a single byte that is no UTF-8.
    of = lambda line: f"From: {line}\n".replace("\n", "\r\n").encode(errors="surrogateescape") + without(GOOD, b"From:")
    signed = sender.signed_mail()
    ours = lambda address: PARTNER | {"sender": address}
    cases = {f"From: {what}": (PARTNER, of(line), OWN) for what, line in {
        "plain": ANNA, "with a name": f"Anna <{ANNA}>", "in capitals": "Anna@ON.Example.TEST", "with a word": "anna+x@on.example.test",
        "an alias domain": "anna@on-alias.example.test", "a domain that is off": "anna@locked.example.test", "the mail server": "root@mail.example.org",
        "the domain above the mail server": "chef@example.org", "a dot at the end": ANNA + ".", "special letters": "anna@bücher.example.test",
        "special letters in capitals": "anna@BÜCHER.example.test", "special letters as in the DNS": "anna@xn--bcher-kva.example.test",
        "the second of two": f"{KIM}, {ANNA}", "the first of two": f"{ANNA}, {KIM}", "in two lines": f"Anna\n <{ANNA}>", "a comment": f"{ANNA} (Anna)",
        "as the name without quotes": f"{ANNA} <kim@partner.example.test>", "an open quote": f'"Anna <{ANNA}>', "an odd number of quotes": f'Anna" <{ANNA}> "x" <kim@partner.example.test>', "a quoted local part": '"an na"@on.example.test',
        "encoded as a whole": "=?utf-8?B?YW5uYUBvbi5leGFtcGxlLnRlc3Q=?=", "a space before the at sign": "anna @on.example.test",
        **ODD}.items()}
    cases |= {f"From: {what}": (PARTNER, of(line), "inbox") for what, line in {
        "a domain below ours": "anna@x.on.example.test", "a domain that ends like ours": "anna@notion.example.test", "the ending of the mail server": "anna@org",
        "our address as a quoted name": f'"{ANNA}" <kim@partner.example.test>', "our address in an encoded name": "=?utf-8?Q?anna=40on.example.test?= <kim@partner.example.test>",
        "our address in a comment": f"kim@partner.example.test ({ANNA})"}.items()}
    outside, sub = "away@off.example.test", "away+x@off-alias.example.test"
    forged = of(ANNA)
    return cases | {
        "a second From line": (PARTNER, GOOD.replace(b"\r\nTo:", f"\r\nFrom: {ANNA}\r\nTo:".encode(), 1), OWN),
        "a second From line in small letters with a space": (PARTNER, GOOD.replace(b"\r\nTo:", f"\r\nfrom : {ANNA}\r\nTo:".encode(), 1), OWN),
        "a second From line behind a single CR": (PARTNER, GOOD.replace(b"\r\nTo:", f"\r\nX-A: a\rFrom: {ANNA}\r\nTo:".encode(), 1), OWN),
        "a second From line behind a single CR, in two lines": (PARTNER, GOOD.replace(b"\r\nTo:", f"\r\nX-A: a\rFrom: {KIM},\r\n {ANNA}\r\nTo:".encode(), 1), OWN),
        "a line end with a CR too many": (PARTNER, GOOD.replace(b"\r\nTo:", b"\r\r\nTo:", 1), "inbox"),
        "the sender alone": (ours(ANNA), GOOD, OWN),
        "the sender alone, in capitals with a word": (ours("Anna+x@ON-Alias.example.test"), GOOD, OWN),
        "an empty sender": (ours(""), forged, OWN),
        "the sender alone, in quotes": (ours('"an na"@on.example.test'), GOOD, OWN),
        "a foreign sender in quotes": (ours('"kim x"@partner.example.test'), GOOD, "inbox"),
        # A proof.
        "signed by us": (PARTNER | {"to": [ANNA]}, signed, "inbox"),
        "signed by us, from a sender of ours": (ours("ann@on.example.test"), signed, "inbox"),
        "signed by us, and changed": (PARTNER, signed.replace(b"world", b"earth"), OWN),
        "signed by us, and another address of the same domain": (ours("ann@on-alias.example.test"), signed, "inbox"),
        "signed by one of our domains, the sender of another": (ours("anna@early.example.test"), signed, OWN),
        "signed, but our key gets an error": (PARTNER, signed.replace(b"s=one", b"s=broken"), OWN),
        "a trusted sender": (TRUSTED, forged, "inbox"),
        "a trusted sender, its alias domain": (TRUSTED | {"sender": "x@on-alias.example.test"}, forged, "inbox"),
        "a trusted sender with another sender address": (TRUSTED | {"sender": "www-data@partner.example.test"}, forged, "inbox"),
        "a trusted sender of another domain": (TRUSTED | {"sender": "x@off.example.test"}, forged, OWN),
        "beside a trusted network": (TRUSTED | {"client": "198.51.100.16"}, forged, OWN),
        "a trusted IPv6 network": (TRUSTED | {"client": "2001:db8:7:1::5", "sender": "x@off.example.test"}, of("x@off.example.test"), "inbox"),
        "beside a trusted IPv6 network": (TRUSTED | {"client": "2001:db8:8::5", "sender": "x@off.example.test"}, of("x@off.example.test"), OWN),
        # To an alias that leads outside.
        "to an alias outside": (PARTNER | {"to": [outside]}, forged, UNPROVED),
        "to an alias outside, with a word and an alias domain": (PARTNER | {"to": [sub]}, forged, UNPROVED),
        "to a mailbox and an alias outside": (PARTNER | {"to": [ANNA, outside]}, forged, UNPROVED),
        "to an alias outside, from a trusted sender": (TRUSTED | {"to": [outside]}, forged, "inbox"),
        "to an alias outside, signed, but our key gets an error": (PARTNER | {"to": [outside]}, signed.replace(b"s=one", b"s=broken"), sender.LATER),
        "to an alias outside, signed, but our key gets no answer": (PARTNER | {"to": [outside]}, signed.replace(b"s=one", b"s=silent"), sender.LATER),
        "to an alias outside, signed, but there is no such key": (PARTNER | {"to": [outside]}, signed.replace(b"s=one", b"s=none"), UNPROVED),
        "to an alias outside, a line that is too long": (PARTNER | {"to": [outside]}, of(f"{'x' * 5000} <{OTHER}>"), UNPROVED),
        "very long header lines": (PARTNER, b"X-Other: " + b"\r\nX-Other: ".join([b"y" * 90000] * 12) + b"\r\n" + GOOD, OWN),
        "to an alias outside, from others": (PARTNER | {"to": [outside]}, GOOD, "inbox"),
        # Files, and mail with a login.
        "a program file": (PARTNER, ordinary.files()["Rechnung.pdf.exe"][0], "junk, program file attached"),
        "a program file and our address": (PARTNER, attached(("a.exe", b"MZ", "application/octet-stream"), sender=ANNA), "junk, program file attached"),
        "a program file, with a login": (PARTNER | {"sender": "ann@on.example.test", "login": "0a1b2c3d/ann@on.example.test"}, attached(("a.exe", b"MZ", "application/octet-stream"), sender="ann@on.example.test"), "inbox"),
        "many points": (CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99"}, html(KIM_BIG, "YOU WON 1.000.000 USD", '<a href="http://198.51.100.99/">x</a>'), "junk, looks like spam"),
    }


def clamd_cases():
    fake = lambda name: (PARTNER, b"X-Fake: " + name.encode() + b"\r\n" + GOOD)
    return {
        "ClamAV finds nothing": (*fake("ok"), "inbox"),
        "ClamAV guesses at a virus": (*fake("guess"), "junk, possible virus"),
        "ClamAV finds a virus": (*fake("virus"), "554 5.7.1 this mail contains a virus"),
        # 3 points, and 3 for DMARC.
        "ClamAV guesses at phishing": (*fake("phishing"), "inbox"),
        "ClamAV guesses at phishing, and DMARC fails": (PARTNER, b"X-Fake: phishing\r\n" + mail(QUARANTINE, "Protokoll"), "junk, looks like spam"),
        **{f"ClamAV says {what}": (*fake(what), "inbox") for what in ("macros", "encrypted", "limit", "time", "format")},
    }


def olefy_cases():
    office = lambda name, of: attached(("a.doc", b"X-Fake: " + name.encode() + b"\r\n", "application/msword"), sender=of)
    # 4 points, and 3 for DMARC.
    return {f"olevba says {what}, from {of}": (PARTNER, office(what, of), want) for what, of, want in (
        ("macro-starts", QUARANTINE, "inbox"), ("macro-runs", QUARANTINE, "inbox"), ("macro-active", QUARANTINE, "junk, looks like spam"), ("macro-active", KIM, DELAYED))}


def slow(only, few):
    """No mail may need much longer than a plain one of the same size, here at most 10 times as
    long and 2 s: rspamd checks one mail after another. A name in a ZIP has at most 65,535
    bytes, a line that Postfix passes on about 100,000."""
    lines, names = (5, 1) if few else (10, 100)

    def head(text, name="From", lines=lines):
        return "".join(f"{name}: {text}\r\n" for _ in range(lines)).encode() + without(GOOD, b"From:")

    def zipped(name):
        return attached(("a.zip", mails.pack(*[(f"{i}{name}", b"") for i in range(names)]), "application/zip"))

    wide, long = 60000, 30000 if few else 90000
    shapes = {f"names in a ZIP, {n}": (zipped(sign * wide + "x"), zipped("y" * wide + "x")) for n, sign in (("spaces", " "), ("dots", "."))}
    shapes["names in a ZIP, both"] = (zipped(" ." * (wide // 2) + "x"), shapes["names in a ZIP, dots"][1])
    for n, sign in (("spaces", " "), ("dots", ".")):
        file = lambda text: attached((f"a{text}x", b"text", "application/octet-stream"))
        shapes[f"the name of a file, {n}"] = (file(sign * long), file("y" * long))
    for n, sign in {"round brackets": "(", "pairs of brackets": "()", "at signs": "@", "quotes": '"', "backslashes": "\\", "encoded words": "=?", "whole encoded words": "=?a?q?b?=", "angle brackets": "<", "commas": ",", "single CRs": "\r"}.items():
        shapes[f"From, {n}"] = (head(sign * (long // len(sign)) + "x"), head("y" * long, "X-Other"))
        # The same just below what is read, in one line and in all.
        shapes[f"From, {n}, short"] = (head(sign * (4000 // len(sign)) + "x", lines=240), head("y" * 4000, "X-Other", lines=240))
    shapes["From, dots behind an at sign"] = (head("a@" + "." * long + "x"), head("y" * long, "X-Other"))
    shapes["From, dots behind an at sign, short"] = (head("a@" + "." * 4000 + "x", lines=240), head("y" * 4000, "X-Other", lines=240))
    shapes["many header lines"] = (head("y" * long, lines=1000 if not few else 1), head("y" * long, "X-Other", lines=1000 if not few else 1))

    def took(whole, more):
        start = time.monotonic()
        try:
            got, _ = milter.ask(sender.RSPAMD, whole, timeout=600, **PARTNER | more)
        except (EOFError, OSError) as error:
            got = repr(error)
        return time.monotonic() - start, got

    # One after another: they would wait for each other.
    for what, (whole, plain) in shapes.items():
        if only and what not in only:
            continue
        want, first = took(plain, {})
        for how, more in (("", {}), (", with a login", {"sender": "ann@on.example.test", "login": "0a1b2c3d/ann@on.example.test"})):
            needed, got = took(whole, more)
            good = needed <= 10 * want + (0.5 if few else 2) and first == "250" and got[:3] in ("250", "554")
            sender.report(good, f"{what}{how}: {len(whole) / 1e6:.1f} MB in {needed:.1f} s, a plain mail in {want:.1f} s ({got[:40]})")


def main():
    mode, only = sys.argv[1], sys.argv[2:]
    if mode == "points":
        check_points(points_cases(), only)
    elif mode == "ordinary":
        check_points(ordinary.MAILS, only)
    elif mode == "ordinary-places":
        check_places({n: (e, m, "inbox") for n, (e, m, _) in ordinary.MAILS.items()}, only)
    elif mode == "rules":
        check_places(rules_cases(), only)
        # A trusted sender confirms the sender address too: without that it is empty.
        for what, envelope, want in (("a trusted sender: its address stays", TRUSTED, None), ("beside a trusted network: no address", TRUSTED | {"client": "198.51.100.16"}, "")):
            if not only or what in only:
                changes = {}
                milter.ask(sender.RSPAMD, GOOD, changes=changes, **envelope)
                sender.report(changes.get("from") == want, f"{what}: {changes.get('from')}, want {want}")
    elif mode in ("slow", "slow-small"):
        slow(only, mode == "slow-small")
    elif mode == "clamd":
        check_places(clamd_cases(), only)
    elif mode == "olefy":
        check_places(olefy_cases(), only)
    elif mode == "parent":
        of = lambda line: raw(f"From: {line}\n") + without(GOOD, b"From:")
        check_places({"the domain of the mail server": (PARTNER, of("chef@example.org"), OWN), "its ending": (PARTNER, of("chef@org"), "inbox"),
                      "another name with it": (PARTNER, of("chef@mail.example.org"), "inbox")}, only)
    elif mode == "asks":
        for name, more in {"login": {"login": "0a1b2c3d/a@login.example.test", "client": "192.0.2.77"}, "proof": {"client": ""}, "outside": {"client": "192.0.2.78"}}.items():
            here = f"{name}.example.test"
            signed = raw(ordinary.BROKEN).replace(b"big.example.test", b"signed." + here.encode())
            for address in (f"a@{here}", ""):
                # Without a Received line, as the gate's: rspamd would take its address.
                whole = signed + without(mail(f"a@{here}", "Protokoll"), b"Received:", b"\tby", b"\tWed")
                got, _ = milter.ask(sender.RSPAMD, whole, sender=address, to=[ANNA], helo="helo." + here, **more)
                sender.report(got == "250", f"{name}, sender [{address}]: {got}")
    elif mode == "waits":
        check_places({"no DKIM key of our domain, and no way out": (PARTNER, sender.signed_mail().replace(b"s=one", b"s=broken"), sender.LATER)}, only)
    elif mode == "refused":
        check_places({"many points": (*rules_cases()["many points"][:2], SPAM), "few points": (PARTNER, GOOD, "inbox")}, only)
    else:
        raise SystemExit(__doc__)
    return sender.failed


if __name__ == "__main__":
    sys.exit(main())

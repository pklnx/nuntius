"""Block lists, played by dns.py (scripts/filter-test.sh, part lists; container test-client). No list
is asked: no container of the test has a way out.

  lists.py asks <list>...       which names are asked about, with these lists on: only those of their
                                own zones, only those of links, and none for a mail with a login or without
                                a client address
  lists.py letter               writes a mail about which all lists would be asked
  lists.py nobody <what>        nobody was asked since the last order
  lists.py points <list>...     what each answer counts. For this points.lua has 0 as the limit for
                                the folder Junk: then every mail says its points
  lists.py place                a mail that two lists know reaches the folder Junk, and does not go on to
                                another server
  lists.py refused <n>          a list that refuses us: n mails, and it is asked about the first only
  lists.py silent <how> <n>     no list answers (how: silent or broken): n mails arrive, and each zone is
                                asked about one name for each of the first two only
  lists.py apart                no answer, an answer, and no answer again: the lists are still asked
  lists.py lost                 one mail without an answer, then one that asks nobody
  lists.py back                 the lists answer again: waits until they count
  lists.py one                  one mail that no list knows, or whose lists are away: it arrives
  lists.py set <json>           the answers from now on; null ends the part
"""
import json
import os
import socket
import sys
import time

import forward
import milter
import sender
from ordinary import ANNA, KIM, PARTNER, TRUSTED, html, mail
from spam import where

LISTS = {"spamhaus": ("zen.spamhaus.org", "dbl.spamhaus.org"), "surbl": ("multi.surbl.org",), "mailspike": ("rep.mailspike.net",)}
ZEN, REP, DBL, SURBL = "11.2.0.192.zen.spamhaus.org", "11.2.0.192.rep.mailspike.net", "example.com.dbl.spamhaus.org", "example.com.multi.surbl.org"
LINKS = "".join(f"{link}\n" for link in (
    "https://www.example.com/secret/path?who=anna", "https://example.com/again", "http://a.b.other.co.uk/", "https://www.on.example.test/ours",
    "https://www.example.org/beside", "http://10.1.2.3/x", "http://192.0.2.80/x", "http://wiki/start", "http://nas.local/"))

# What looks like a link and is none, beside one link of each kind. Only our own name server hears of them.
# No comma behind a word: then rspamd does not take it for a link.
WORDS = ("https://www.example.com/go?u=https%3A%2F%2Fwww.query-example.org%2Fp&v=www.query2-example.org\n"
         "Im Anhang sind gehalt-anna.zip und readme.md von Meier.Consulting und word-example.org sowie ftp://ftp-example.org/x\nWWW.www-example.org\nHTTP://upper-example.org\n")
WORDS_ASKED = ["example.com", "upper-example.org", "www-example.org"]
HTML = ('<a href="https://www.example.com/?u=https://query-example.org/">shown-example.org</a> <a href="www.www-example.org/x">www.shown2-example.org</a> '
        '<a href="word-example.org">x</a> <a href="readme.md">x</a> <a href="mailto:kim@mail-example.org">Kim</a> <img src="https://image-example.org/x.png">'
        '<form action="https://form-example.org/"></form><map><area href="https://area-example.org/"></map><p>gehalt-anna.zip https://text-example.org/x</p>')
HTML_ASKED = ["area-example.org", "example.com", "text-example.org", "www-example.org"]
# The same address as a word of the text and as a link in HTML, as newsletters have it.
BOTH = ("--bb\nContent-Type: text/plain\n\nBesuchen Sie both-example.org\n--bb\nContent-Type: text/html\n\n"
        '<html><body><a href="http://both-example.org">x</a></body></html>\n--bb--\n')


def answers(new):
    """Sets what the lists answer, and returns the names that they were asked for before."""
    with socket.create_connection((os.environ["FILTER_NET"] + ".53", 5300), timeout=60) as connection:
        connection.sendall(json.dumps(new).encode() + b"\n")
        return sorted(set(json.loads(connection.makefile("rb").readline())))


def letter(links="https://www.example.com/x\n"):
    return mail(KIM, "Protokoll", "Hallo Anna,\n" + links)


def asks(on):
    whole = forward.signed(letter(LINKS), "example.net")
    linked, address = ["example.com", "other.co.uk"], "11.2.0.192"
    want = {"spamhaus": [address + ".zen.spamhaus.org"] + [d + ".dbl.spamhaus.org" for d in linked + ["example.net"]],
            "surbl": [d + ".multi.surbl.org" for d in linked], "mailspike": [address + ".rep.mailspike.net"]}
    # The lists about domains with these names, and those about addresses.
    named = lambda domains: sorted([f"{d}.{z}" for name in on for z in LISTS[name] if not z.startswith(("zen", "rep")) for d in domains]
                                   + [n for name in on for n in want[name] if n.startswith(address)])
    # A link to a name whose first part has that many letters.
    href = lambda n, i: f'<a href="http://{(chr(97 + i) * n)[:n - 8]}-example.org/">x</a>' if n else '<a href="http://example.com/">x</a>'
    subject = "Rechnung von www.subject-example.org, https://subject2-example.org/x und subject3-example.org"
    v6 = ".".join(reversed("20010db8000000000000000000000001"))
    cases = {
        "a mail from outside": (PARTNER, whole, sorted(n for name in on for n in want[name])),
        "from an IPv6 address": (PARTNER | {"client": "2001:db8::1"}, letter(""), sorted(f"{v6}.{LISTS[n][0]}" for n in on if n != "surbl")),
        "words, a subject and a link in a link": (PARTNER, mail(KIM, subject, WORDS), named(WORDS_ASKED)),
        "HTML": (PARTNER, html(KIM, subject, HTML), named(HTML_ASKED)),
        "a word that is a link in HTML": (PARTNER, mail(KIM, "Neues", BOTH, 'multipart/alternative; boundary="bb"'), named(["both-example.org"])),
        "a name at a shared service": (PARTNER, letter("https://eva.github.io/x\n"), named(["eva.github.io"])),
        "names that DNS does not allow, and one of 63 letters": (PARTNER, html(KIM, "Neues", href(64, 0) + href(63, 1) + href(0, 2)), named(["b" * 55 + "-example.org", "example.com"])),
        "20 names that DNS does not allow, and a link": (PARTNER, html(KIM, "Neues", "".join(href(64, i) for i in range(20)) + href(0, 20)), named(["example.com"])),
        "from a trusted device": (TRUSTED, mail("nas@on.example.test", "Backup", "https://www.example.com/x\n"), [n for n in named(["example.com"]) if not n.startswith(address)]),
        "beside a trusted device": (TRUSTED | {"client": "198.51.100.16"}, letter(""), sorted(f"16.100.51.198.{LISTS[n][0]}" for n in on if n != "surbl")),
        "from a private address": (PARTNER | {"client": "10.1.2.3"}, letter(""), []),
        "with a login": (PARTNER | {"client": "192.0.2.11", "login": "0a1b2c3d/ann@on.example.test", "sender": "ann@on.example.test"}, letter(LINKS).replace(KIM.encode(), b"ann@on.example.test"), []),
        # As the gate's proof: no Received line, from which rspamd would take an address.
        "without a client address": (PARTNER | {"client": ""}, letter(LINKS).split(b"\r\n", 3)[3], []),
        "with 30 domains, at most 20 of them": (PARTNER | {"client": "10.1.2.3"}, letter("".join(f"https://www.n{i}.example.com/ https://www.n{i}-example.org/\n" for i in range(30))), None),
    }
    for what, (envelope, one, names) in cases.items():
        answers({})
        got, _ = milter.ask(sender.RSPAMD, one, **envelope)
        asked = answers({})
        if names is None:
            zones = [z for name in on for z in LISTS[name] if not z.startswith(("zen", "rep"))]
            counts = [sum(n.endswith("." + z) for n in asked) for z in zones]
            sender.report(got == "250" and counts == [20] * len(zones), f"{', '.join(on) or 'no list'}: {what}: {got}, asked about {counts}")
        else:
            sender.report(got == "250" and asked == names, f"{', '.join(on) or 'no list'}: {what}: {got}, asked about {' '.join(asked) or 'nothing'}" + ("" if asked == names else f"; want {names}"))


def points(on):
    local = lambda *numbers: [f"127.0.{n}" for n in numbers]
    cases = {
        "spamhaus": [(ZEN, local(n), 5) for n in ("0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.9")]
        + [(ZEN, local(n), 2) for n in ("0.10", "0.11")] + [(ZEN, local("0.2", "0.4"), 5), (ZEN, local("0.4", "0.10"), 7), (ZEN, local("0.99"), 0)]
        + [(DBL, local(n), 5) for n in ("1.2", "1.4", "1.5", "1.6")] + [(DBL, local(n), 2) for n in ("1.102", "1.103", "1.104", "1.105", "1.106")]
        + [(DBL, local("1.255"), 0), (DBL, ["192.0.2.2"], 0), (ZEN, ["192.0.2.2"], 0)],
        "surbl": [(SURBL, local(n), 5) for n in ("0.8", "0.16", "0.64", "0.80", "0.12", "0.48", "0.192", "0.254")]
        + [(SURBL, local(n), 2) for n in ("0.128", "0.132", "0.160")] + [(SURBL, local(n), 0) for n in ("0.2", "0.4", "0.32", "0.36")] + [(SURBL, local("0.4", "0.32"), 0), (SURBL, ["192.0.2.64"], 0)],
        "mailspike": [(REP, local(n), 5) for n in ("0.10", "0.11", "0.12")] + [(REP, local(n), 0) for n in ("0.13", "0.14", "0.16", "0.17", "0.20")],
    }
    todo = [({name: found}, want) for one in on for name, found, want in cases[one]] + [({}, 0)]
    if len(on) == 3:
        todo += [({ZEN: local("0.2"), REP: local("0.10")}, 5), ({ZEN: local("0.2"), DBL: local("1.2"), SURBL: local("0.128")}, 8)]
    todo = [(PARTNER, letter(), found, want, "") for found, want in todo]
    # For a trusted device the address does not count, and a listed domain does.
    device = mail("nas@on.example.test", "Backup", "https://www.example.com/x\n")
    everywhere = {name.replace("11.2.0.192", "7.100.51.198"): local(number) for name, number in ((ZEN, "0.2"), (REP, "0.10"))}
    todo += [(TRUSTED, device, everywhere, 0, "a trusted device: ")]
    if "spamhaus" in on:
        todo += [(TRUSTED, device, everywhere | {DBL: local("1.2")}, 5, "a trusted device: ")]
    for envelope, one, found, want, what in todo:
        answers(found)
        got, number = where(envelope, one)
        sender.report(number == want, f"{what}{found or 'on no list'}: {number} points" + ("" if number == want else f" ({got}), want {want}"))


def main():
    mode, more = sys.argv[1], sys.argv[2:]
    if mode == "asks":
        asks(more)
    elif mode == "points":
        points(more)
    elif mode == "set":
        answers(json.loads(more[0]))
    elif mode == "one":
        got, _ = where(PARTNER, letter())
        sender.report(got == "inbox", f"a mail: {got}")
    elif mode == "place":
        answers({ZEN: ["127.0.0.2"], DBL: ["127.0.1.2"]})
        got, _ = where(PARTNER, letter())
        sender.report(got == "junk, looks like spam", f"a mail that two lists know: {got}")
        # A mail that is forwarded comes to the filter once, on port 25 (TestForward counts it). The
        # lists are asked then, about the same names as for a mailbox.
        for to in ([ANNA], ["away@off.example.test"], [ANNA, "away@off.example.test"]):
            listed = "junk, looks like spam" if to == [ANNA] else forward.REFUSED + "looks like spam"
            for found, want in (({ZEN: ["127.0.0.2"], DBL: ["127.0.1.2"]}, listed), ({}, "inbox")):
                answers(found)
                got, _ = where(PARTNER | {"to": to}, letter())
                asked = answers({})
                sender.report(got == want and asked == sorted([ZEN, DBL, SURBL, REP]), f"to {' and '.join(to)}, {'two lists know it' if found else 'on no list'}: {got}, asked about {' '.join(asked)}")
    elif mode == "refused":
        for zone, code in ((ZEN, "127.255.255.254"), (DBL, "127.255.255.255"), (SURBL, "127.0.0.1")):
            everything = {"*." + z: ["127.0.0.2"] for zones in LISTS.values() for z in zones if not zone.endswith(z)}
            answers(everything | {zone: [code]})
            got = [where(PARTNER, letter())[0] for _ in range(int(more[0]))]
            asked = [n for n in answers({}) if n == zone]
            answers({zone: ["127.0.0.2" if zone != DBL else "127.0.1.2"]})
            where(PARTNER, letter())
            after = [n for n in answers({}) if n == zone]
            sender.report("554" not in " ".join(got) and "451" not in " ".join(got) and asked == [zone] and not after, f"{zone} refuses us: {got[0]}, asked {len(asked)} name, then {len(after)}")
    elif mode == "silent":
        everything = {"*." + z: more[0] for zones in LISTS.values() for z in zones}
        answers(everything)
        for i in range(int(more[1])):
            start = time.monotonic()
            got, _ = where(PARTNER, letter(LINKS))
            asked = answers(everything)
            zones = sorted(".".join(name.split(".")[-3:]) for name in asked)
            want = sorted(z for zones in LISTS.values() for z in zones) if i < 2 else []
            sender.report(got == "inbox" and zones == want, f"{more[0]}, mail {i + 1}: {got} after {time.monotonic() - start:.1f} s, asked {len(asked)} zones about one name each")
    elif mode == "letter":
        sys.stdout.buffer.write(letter(LINKS))
    elif mode == "nobody":
        asked = answers({})
        sender.report(not asked, f"{more[0]}: asked about {' '.join(asked) or 'nothing'}")
    elif mode == "apart":
        broken = {"*." + z: "broken" for zones in LISTS.values() for z in zones}
        asked = []
        for now in ({}, broken, {}, broken, {}):
            answers(now)
            where(PARTNER, letter())
            asked = answers({})
        sender.report(len(asked) == 4, f"no answer, an answer, no answer: then {len(asked)} zones are asked")
    elif mode == "lost":
        answers({"*." + z: "broken" for zones in LISTS.values() for z in zones})
        got, _ = where(PARTNER, letter())
        answers({})
        sender.report(got == "inbox", f"a mail without an answer of a list: {got}")
    elif mode == "back":
        answers({ZEN: ["127.0.0.2"], DBL: ["127.0.1.2"]})
        end = time.monotonic() + 120
        while (got := where(PARTNER, letter())[0]) == "inbox" and time.monotonic() < end:
            time.sleep(0.2)
        sender.report(got == "junk, looks like spam", f"the lists answer again: {got}")
    else:
        raise SystemExit(__doc__)
    return sender.failed


if __name__ == "__main__":
    sys.exit(main())

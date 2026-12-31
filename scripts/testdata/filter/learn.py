"""Mails with made-up words for scripts/filter-test.sh, part learn.

  learn.py mails <spam|normal> <first> <n>   mails that the operator teaches, one in each line (base64)
  learn.py ask <case>=<want>...              sends the mail of a case. want: inbox, junk, wait, 250,
                                             554 or 451
  learn.py fill <n>                          n mails with many points from one stranger
  learn.py sent <n> <mailbox>                n mails that a user sends to somebody outside
  learn.py show <case>                       the mail of a case, as a file for nuntius-teach

Spam, normal mail and the words of strangers have no word in common, so that what the filter
says about them does not depend on chance."""
import base64
import random
import sys

import mails
import ordinary
import sender
import spam
from ordinary import ANNA, CLUB, KIM, PARTNER, attached, html, mail

SOUNDS = [a + b for a in "bdfgklmnprst" for b in "aeiou"]


def words(kind, number, count=40):
    """Always the same ones: the vocabulary of a kind has 25, and the number picks some. rspamd
    counts pairs of words, so with few words it knows most pairs of a mail that it never saw."""
    own = random.Random(kind)
    vocabulary = ["".join(own.choice(SOUNDS) for _ in range(4)) + kind[0] for _ in range(25)]
    pick = random.Random(f"{kind} {number}")
    return " ".join(pick.choice(vocabulary) for _ in range(count))


def letter(kind, number, **more):
    return mail(KIM, "Nachricht", words(kind, number) + "\n", ident=f"{kind}{number}", **more)


ANN = "ann@on.example.test"
KIM_ADDRESS = "kim@partner.example.test"


def user(address=ANN, to=KIM_ADDRESS):
    return ordinary.envelope("203.0.113.9", "[192.168.1.20]", address, to, login="0a1b2c3d/" + address)


def sent(number, address=ANN, line=None, **more):
    return mail(line or address, "Nachricht", words("user", f"{address} {number}") + "\n", ident=f"sent{number}", to=KIM_ADDRESS, **more)


# 4 points: olevba reads the source of a macro that starts by itself and runs a program.
DOUBTFUL_FILE = ("a.doc", b'Sub AutoOpen()\r\nx = Shell("calc.exe", 1)\r\nEnd Sub\r\n', "application/msword")


def user_file(number, *file):
    """A mail of a user with a file, and with enough words to teach."""
    return attached(file, sender=ANN).replace("anbei wie besprochen.".encode(), words("user", number).encode())


TWO = PARTNER | {"sender": "kim@two.example.test"}
DOUBTFUL = attached(DOUBTFUL_FILE, sender="kim@two.example.test")
# Points for the form only, 3.
FORM = (CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99"}, mail("kasse@club.example.test", "Protokoll"))
# As FORM, and 1 point for a link: no confirmed sender, 4 points.
OPEN = html("kasse@club.example.test", "Protokoll", f"<p>Raum: {ordinary.TRACKED}</p>")


def cases():
    unsafe = lambda **more: CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99"} | more
    return {
        "learned spam": (PARTNER, letter("spam", 1000)),
        "learned spam to somebody else": (PARTNER | {"to": ["b@on.example.test"]}, letter("spam", 1001)),
        "learned normal mail": (PARTNER, letter("normal", 1000)),
        "unknown words": (PARTNER, letter("other", 1000)),
        "the words of the stranger": (PARTNER, letter("stranger", 5000)),
        # 6 points for a sender that DMARC refuses; the words are normal.
        "a forgery with normal words": (PARTNER, mail(ordinary.KIM_BIG, "Nachricht", words("normal", 1000) + "\n")),
        "doubtful": (TWO, DOUBTFUL),
        "doubtful, from another server of the sender": (TWO | {"client": "192.0.2.12", "helo": "out.big.example.test"}, DOUBTFUL),
        "doubtful, to somebody else": (TWO | {"to": ["b@on.example.test"]}, DOUBTFUL),
        "doubtful, with a login": (user(), user_file("doubtful", *DOUBTFUL_FILE)),
        "doubtful, not confirmed": (unsafe(), OPEN),
        "doubtful, not confirmed, from a neighbour": (unsafe(client="192.0.2.99"), OPEN),
        "doubtful, not confirmed, from another network": (unsafe(client="198.51.100.99"), OPEN),
        "not doubtful": FORM,
        # With a login: what teaches, and what does not.
        "sent": (user(), sent(1)),
        "sent again": (user(), sent(1)),
        "sent to somebody here": (user(to=ANNA), sent(2)),
        "sent to somebody here, other words": (user(to=ANNA), sent(6)),
        "sent with a macro": (user(), user_file("macro", *DOUBTFUL_FILE)),
        "sent with a virus": (user(), user_file("virus", "e.com", mails.EICAR, "application/octet-stream")),
        "sent with a file that has a password": (user(), user_file("password", "a.zip", mails.encrypted(mails.pack(("a.txt", b"x"))), "application/zip")),
        "sent with a broken name in From": (user(), sent(3, line=f"Ann =?utf-8?Q?M=C3=BC ller?= <{ANN}>")),
        "sent, and the operator taught it": (user(), sent(5)),
        "from outside": (PARTNER, letter("normal", 1001)),
        "the proof of the gate": ({"client": ""}, sent(4)),
    }


def ask(wants):
    known = cases()

    def one(what, want):
        got, _ = spam.where(*known[what])
        ok = got.startswith("junk") if want == "junk" else got == spam.DELAYED if want == "wait" else got.startswith(want)
        sender.report(ok, f"{what}: {got}" + ("" if ok else f"; want {want}"))

    # In this order: one mail can change what comes of the next.
    for each in wants:
        one(*each.rsplit("=", 1))


def main():
    mode, *rest = sys.argv[1:]
    if mode == "mails":
        kind, first, number = rest[0], int(rest[1]), int(rest[2])
        for i in range(first, first + number):
            print(base64.b64encode(letter(kind, i)).decode())
    elif mode == "ask":
        ask(rest)
    elif mode == "fill":
        envelope = CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99"}
        lots = lambda i: attached(("a.exe", b"MZ" + bytes(500), "application/octet-stream"), sender=ordinary.KIM_BIG).replace(b"anbei wie besprochen.", words("stranger", i).encode())
        got = {}
        for i in range(int(rest[0])):
            answer = spam.where(envelope, lots(i))
            got[answer] = got.get(answer, 0) + 1
        print("ok  " if all(text.startswith(("junk", "554")) for text, _ in got) else "FAIL", f"{rest[0]} mails of a stranger with many points: {got}")
    elif mode == "show":
        sys.stdout.buffer.write(cases()[rest[0]][1])
    elif mode == "sent":
        for i in range(int(rest[0])):
            got, _ = spam.where(user(rest[1]), sent(100 + i, rest[1]))
            sender.failed = sender.failed or got != "inbox"
        sender.report(not sender.failed, f"{rest[0]} mails of {rest[1]}")
    else:
        raise SystemExit(__doc__)
    return sender.failed


if __name__ == "__main__":
    sys.exit(main())

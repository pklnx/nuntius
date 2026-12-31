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
import io
import random
import sys
import zipfile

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
# An alias of ours that leads to another server, and the return address of a mail that went on.
ALIAS = "away@off.example.test"
BACK = "SRS0=abcdefghijkl=kr=partner.example.test=kim@mail.example.org"


def user(address=ANN, to=KIM_ADDRESS):
    return ordinary.envelope("203.0.113.9", "[192.168.1.20]", address, to, login="0a1b2c3d/" + address)


def sent(number, address=ANN, line=None, **more):
    return mail(line or address, "Nachricht", words("user", f"{address} {number}") + "\n", ident=f"sent{number}", to=KIM_ADDRESS, **more)


# 4 points: olevba reads the source of a macro that starts by itself and runs a program.
DOUBTFUL_FILE = ("a.doc", b'Sub AutoOpen()\r\nx = Shell("calc.exe", 1)\r\nEnd Sub\r\n', "application/msword")


def user_file(number, *file):
    """A mail of a user with a file, and with enough words to teach."""
    return attached(file, sender=ANN).replace("anbei wie besprochen.".encode(), words("user", number).encode())


def nested(text):
    """Parts that hold somebody else's mail or a file, with no name and no line that says so."""
    lines = f"From: {ANNA}\nSubject: Sommerfest im Garten\nMIME-Version: 1.0\n"
    plain = f"{lines}Content-Type: text/plain; charset=UTF-8\n\n{text}\n"
    both = f'{lines}Content-Type: multipart/alternative; boundary="ii"\n\n--ii\nContent-Type: text/plain\n\n{text}\n\n--ii\nContent-Type: text/html\n\n<p>{text}</p>\n\n--ii--\n'
    parts = [
        f"Content-Type: message/rfc822\n\n{plain}",
        f"Content-Type: message/rfc822\nContent-Disposition: inline\n\n{both}",
        f"Content-Type: message/global\n\n{both}",
        f"Content-Type: message/rfc822\n\n{lines}Content-Type: message/rfc822\n\n{both}",
        f'Content-Type: multipart/mixed; boundary="mm"\n\n--mm\nContent-Type: message/rfc822\n\n{plain}\n--mm--\n',
        f'Content-Type: multipart/digest; boundary="dd"\n\n--dd\n\n{plain}\n--dd--\n',
        f"Content-Type: text/rfc822-headers\n\nSubject: {text}\n",
        f"Content-Type: text/csv\n\n{text}\n",
    ]
    return "".join(f"--aa\n{part}\n" for part in parts)


def around(number, subject=None, more=lambda own: ""):
    """A mail of a user with words of its own. All other things are always the same: the shown name,
    a header, the time, links, and the names and the text of attached files."""
    extra = words("file", 1, 20)
    office = io.BytesIO()
    with zipfile.ZipFile(office, "w") as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" '
                   'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r" Target="word/document.xml" '
                   'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"/></Relationships>')
        z.writestr("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{extra}</w:t></w:r></w:p></w:body></w:document>')
    own = words(f"text {number}", 1, 40)
    files = "".join(f'--aa\nContent-Type: {kind}; name="{name}"\nContent-Disposition: attachment; filename="{name}"\nContent-Transfer-Encoding: base64\n\n{base64.encodebytes(data).decode()}\n'
                    for name, kind, data in (("Vertrag Hof Nord.txt", "text/plain", extra.encode()),
                                             ("Bericht Haus West.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", office.getvalue()),
                                             ("Garten im Mai.png", "image/png", PICTURE)))
    return ordinary.raw(f"Message-ID: <around{number}@on.example.test>\nDate: {ordinary.DATE}\nFrom: Kunigunde Abendroth Zwiebel <{ANN}>\nTo: {KIM_ADDRESS}\n"
                        f"Subject: {subject or words(f'subject {number}', 1, 4)}\nUser-Agent: Mozilla Thunderbird\nOrganization: Kegelclub Nord West\n"
                        'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="aa"\n\n'
                        f"--aa\nContent-Type: text/plain; charset=UTF-8\n\n{own}\nhttps://shop.example.com/a https://club.example.org/b\n\n"
                        f'--aa\nContent-Type: text/html; charset=UTF-8\n\n<html><body>{own} <a href="https://shop.example.com/a">{own}</a></body></html>\n\n{files}'
                        f"--aa\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=a.eml\n\nFrom: {ANNA}\nSubject: Sommerfest im Garten\n\n{extra}\n\n{more(own)}--aa--\n")


PICTURE = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def long(parts, address=ANN):
    """A mail with 1000 other words in each part."""
    own = random.Random(f"{parts} {address}")
    text = lambda: " ".join("".join(own.choice(SOUNDS) for _ in range(4)) for _ in range(1000))
    body = "".join(f"--aa\nContent-Type: text/plain; charset=UTF-8\n\n{text()}\n\n" for _ in range(parts))
    return ordinary.raw(f"Message-ID: <long{parts}@on.example.test>\nDate: {ordinary.DATE}\nFrom: {address}\nTo: {KIM_ADDRESS}\nSubject: Bericht\n"
                        f'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="aa"\n\n{body}--aa--\n')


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
        "doubtful, over IPv6": (unsafe(client="2001:db8:1:1::5"), OPEN),
        "doubtful, over IPv6, from a neighbour": (unsafe(client="2001:db8:1:1:9::7"), OPEN),
        "doubtful, over IPv6, from another network": (unsafe(client="2001:db8:1:2::5"), OPEN),
        "not doubtful": FORM,
        # With a login: what teaches, and what does not.
        "sent": (user(), sent(1)),
        "sent again": (user(), sent(1)),
        # Words that no other mail has: what was learned before says nothing about it.
        "sent, other words": (user(), mail(ANN, "Nachricht", words("fresh", 1) + "\n", ident="fresh", to=KIM_ADDRESS)),
        "sent, with many entries in Valkey": (user(), mail(ANN, "Nachricht", words("many", 1) + "\n", ident="many", to=KIM_ADDRESS)),
        "sent to somebody here": (user(to=ANNA), sent(2)),
        "sent to somebody here, other words": (user(to=ANNA), sent(6)),
        # Mail that goes on to another server, and what comes back.
        "sent to an alias outside": (user(to=ALIAS), sent(10)),
        "sent to a return address": (user(to=BACK), sent(11)),
        "from outside to an alias outside": (PARTNER | {"to": [ALIAS]}, letter("normal", 1002)),
        "from outside to a return address": (PARTNER | {"to": [BACK]}, letter("normal", 1003)),
        "a notice to a return address": (PARTNER | {"sender": "", "to": [BACK]}, letter("normal", 1004)),
        "doubtful, to an alias outside": (TWO | {"to": [ALIAS]}, DOUBTFUL),
        "sent with a macro": (user(), user_file("macro", *DOUBTFUL_FILE)),
        "sent with a virus": (user(), user_file("virus", "e.com", mails.EICAR, "application/octet-stream")),
        "sent with a file that has a password": (user(), user_file("password", "a.zip", mails.encrypted(mails.pack(("a.txt", b"x"))), "application/zip")),
        "sent with a broken name in From": (user(), sent(3, line=f"Ann =?utf-8?Q?M=C3=BC ller?= <{ANN}>")),
        "sent, and the operator taught it": (user(), sent(5)),
        "around one text": (user(), around(1)),
        "around another text": (user(), around(2)),
        "around one text, with nested mails": (user(), around(1, more=lambda _: nested(words("file", 1, 20)))),
        "around another text, with nested mails": (user(), around(2, more=lambda _: nested(words("file", 1, 20)))),
        "around one text, nested mails with its words turned round": (user(), around(1, more=lambda own: nested(" ".join(reversed(own.split()))))),
        "pictures and no text": (user(), ordinary.raw(f"Message-ID: <pictures@on.example.test>\nDate: {ordinary.DATE}\nFrom: Kunigunde Abendroth Zwiebel <{ANN}>\nTo: {KIM_ADDRESS}\nSubject: Hi\n"
                                                     'User-Agent: Mozilla Thunderbird\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="aa"\n\n'
                                                     + "".join(f'--aa\nContent-Type: image/png; name="Bild {i}.png"\nContent-Disposition: attachment; filename="Bild {i}.png"\nContent-Transfer-Encoding: base64\n\n'
                                                               f"{base64.encodebytes(PICTURE).decode()}\n" for i in range(6)) + "--aa--\n")),
        "one subject": (user(), around(3, "Kegelabend Turnhalle Dienstag Vereinsheim")),
        "the same subject": (user(), around(4, "Kegelabend Turnhalle Dienstag Vereinsheim")),
        "sent with the words of spam": (user(), mail(ANN, "Nachricht", words("spam", 1000) + "\n", ident="sent-spam", to=KIM_ADDRESS)),
        # test-clamd answers what this header says.
        "sent, ClamAV guesses at a virus": (user(), sent(7, head="X-Fake: guess\n")),
        "sent, ClamAV guesses at phishing": (user(), sent(8, head="X-Fake: phishing\n")),
        "sent with 5 long parts": (user(), long(5)),
        "sent with 50 long parts": (user(), long(50)),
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

"""Mail that goes on to another server (scripts/filter-test.sh, part forward; container
test-client): to an alias with a target outside, or to a return address of a mail that we
passed on. The name of the mail server is mail.example.org.

  forward.py cases [<name>...]     each mail to an alias, to a return address and to a mailbox
  forward.py old [<name>...]       the same while the filter does not know the alias yet
  forward.py no-name [<name>...]   the same without the name of the mail server in filter.json
  forward.py no-data [<name>...]   the same without filter.json
  forward.py guess [<name>...]     a guess of ClamAV, from clamd.py
  forward.py addresses [<name>...] which recipients lead to another server
  forward.py spellings             the recipients of recipient-spellings.json, with the data of
  forward.py spellings-data        this file, which makes filter.json from it
  forward.py ordinary [<name>...]  the mails of ordinary.py to an alias
  forward.py copies                the reason that the copy of a refused mail has
  forward.py login                 mail with a login has nothing of this
  forward.py arrives               the header through Postfix
  forward.py commands [<name>...]  forms of a return address in the RCPT command, through Postfix
  forward.py beside <mail name>    names beside the mail server's, with this name in filter.json

With names, only these. Every mail has a header X-Nuntius-Stay from outside, which must be gone."""
import base64
import hashlib
import json
import pathlib
import re
import smtplib
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import mails
import milter
import ordinary
import sender
from ordinary import ANNA, CLUB, KIM, PARTNER, attached, html, mail

STAY = "x-nuntius-stay"
FORGED = b"X-Nuntius-Stay: forged\r\nx-nuntius-stay: forged\r\n"
ALIAS = "away@off.example.test"
BACK = "SRS0=abcdefghijkl=kr=partner.example.test=kim@mail.example.org"
REFUSED = "554 5.7.1 not forwarded to another server: "
VIRUS = "554 5.7.1 this mail contains a virus"
OWN, SPAM = "own address not confirmed", "looks like spam"
NOBODY = "neither SPF nor DKIM confirms the sender"
ONCE = "it was already forwarded once"
NO_NAME = "the filter does not know the name of the mail server yet"
JUNK_OWN, JUNK_SPAM = "junk, " + OWN, "junk, " + SPAM


def signed(whole, domain, selector="one"):
    """The mail with a signature of this domain (RFC 6376, relaxed/relaxed). part_forward made the keys."""
    def one(line):
        name, _, value = line.partition(":")
        return name.lower().strip() + ":" + re.sub(r"[ \t]+", " ", value.replace("\r\n", "")).strip()

    head, _, body = whole.decode().partition("\r\n\r\n")
    text = "\r\n".join(re.sub(r"[ \t]+", " ", line).rstrip(" ") for line in body.split("\r\n")).rstrip("\r\n") + "\r\n"
    lines = [line for line in re.split(r"\r\n(?![ \t])", head) if line.split(":")[0].lower() in ("from", "subject", "date", "message-id")]
    start = (f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; h={':'.join(line.split(':')[0] for line in lines)}; "
             f"bh={base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}; b=")
    [key] = [k for k in json.loads(pathlib.Path("/keys/forward.json").read_text()) if k["domain"] == domain]
    made = serialization.load_pem_private_key(key["private_key"].encode(), None).sign(
        ("".join(one(line) + "\r\n" for line in lines) + one(start)).encode(), padding.PKCS1v15(), hashes.SHA256())
    return (start + base64.b64encode(made).decode() + "\r\n").encode() + whole


def signed_by_us():
    """The filter signs nothing without filter.json, so the first mail stays for later."""
    kept = pathlib.Path("/tmp/signed")
    if not kept.exists():
        kept.write_bytes(sender.signed_mail())
    return kept.read_bytes()


def cases():
    """name: envelope, mail, why it stays here (None: it may go on), whether that can change at
    the next try, and where it goes in a mailbox here."""
    of = lambda address: PARTNER | {"sender": address}
    says = lambda line, address=KIM: mail(address, "Protokoll", head=line + "\n")
    shop, brand = "Shop <info@shop.example.org>", "Shop <info@brand.example.test>"
    web = of("www@web1.brand.example.test")
    ours = signed_by_us()
    good = mail(KIM, "Protokoll")
    program = lambda address: attached(("a.exe", b"MZ" + bytes(500), "application/octet-stream"), sender=address)
    return {
        "SPF confirms the sender": (PARTNER, good, None, False, "inbox"),
        "a sender with a dot at the end": (of("kim@partner.example.test."), good, None, False, "inbox"),
        "no sender": (of(""), good, None, False, "inbox"),
        # What goes into Junk here.
        "a virus": (PARTNER, mails.mixed(mails.HELLO, mails.part("e.com", mails.EICAR)), VIRUS, False, VIRUS),
        "many points": (CLUB | {"client": "192.0.2.15", "helo": "192.0.2.99"}, html(ordinary.KIM_BIG, "YOU WON 1.000.000 USD", '<a href="http://198.51.100.99/">x</a>'), SPAM, False, JUNK_SPAM),
        "a program file": (PARTNER, program(KIM), "program file attached", False, "junk, program file attached"),
        "our address": (PARTNER, mail(f"Anna <{ANNA}>", "Protokoll"), OWN, False, JUNK_OWN),
        "our address, an empty sender": (of(""), mail(ANNA, "Protokoll"), OWN, False, JUNK_OWN),
        "our address as the sender": (of(ANNA), good, OWN, False, JUNK_OWN),
        "our address as the sender, a dot at the end": (of(ANNA + "."), good, OWN, False, JUNK_OWN),
        "our address, signed by us": (PARTNER, ours, None, False, "inbox"),
        "our address, our key gets an error": (PARTNER, ours.replace(b"s=one", b"s=broken"), OWN, True, JUNK_OWN),
        "our address, our key gets no answer": (PARTNER, ours.replace(b"s=one", b"s=silent"), OWN, True, JUNK_OWN),
        "our address, a trusted sender": (ordinary.TRUSTED, mail(ANNA, "Protokoll"), None, False, "inbox"),
        "the domain above the mail server": (PARTNER, mail("chef@example.org", "Protokoll"), OWN, False, JUNK_OWN),
        "the mail server": (PARTNER, mail("root@mail.example.org", "Protokoll"), OWN, False, JUNK_OWN),
        # The names beside the mail server's count only for mail that goes on.
        "a name beside the mail server": (PARTNER, mail(shop, "Protokoll"), OWN, False, "inbox"),
        "a name beside the mail server, an empty sender": (of(""), mail(shop, "Protokoll"), OWN, False, "inbox"),
        "a name far below": (PARTNER, mail("a@b.shop.example.org", "Protokoll"), OWN, False, "inbox"),
        "a name below the mail server": (PARTNER, mail("a@x.mail.example.org", "Protokoll"), OWN, False, "inbox"),
        "a name beside the mail server, signed by it": (PARTNER, signed(mail(shop, "Protokoll"), "shop.example.org"), None, False, "inbox"),
        "a name beside the mail server, its key gets an error": (PARTNER, signed(mail(shop, "Protokoll"), "shop.example.org", "broken"), OWN, True, "inbox"),
        "a name beside the mail server, signed by the domain above": (PARTNER, signed(mail(shop, "Protokoll"), "example.org"), OWN, False, "inbox"),
        "a name beside the mail server, its name server has an error": (of("a@broken.example.org"), mail("a@broken.example.org", "Protokoll"), OWN, True, "inbox"),
        "a name beside the mail server, SPF confirms it": (of("info@web.example.org"), mail("info@web.example.org", "Protokoll"), None, False, "inbox"),
        "a name beside the mail server, only another one signed": (PARTNER, signed(mail("info@web.example.org", "Protokoll"), "shop.example.org"), OWN, False, "inbox"),
        # Who confirms the sender.
        "SPF and DKIM say nothing": (CLUB, mail("kasse@club.example.test", "Protokoll"), NOBODY, False, "inbox"),
        "SPF says no": (PARTNER | {"client": "192.0.2.21"}, good, NOBODY, False, "inbox"),
        "the sender's name server has an error": (of("a@broken.example.test"), good, NOBODY, True, "inbox"),
        "the sender's name server is silent": (of("a@silent.example.test"), good, NOBODY, True, "inbox"),
        "signed by the domain of the sender": (of("info@brand.example.test"), signed(mail(brand, "Protokoll"), "brand.example.test"), None, False, "inbox"),
        "signed by the domain above the sender's": (web, signed(mail(brand, "Protokoll"), "brand.example.test"), None, False, "inbox"),
        "signed by the domain above, its key gets an error": (web, signed(mail(brand, "Protokoll"), "brand.example.test", "broken"), NOBODY, True, "inbox"),
        "signed by the domain above, there is no such key": (web, signed(mail(brand, "Protokoll"), "brand.example.test", "none"), NOBODY, False, "inbox"),
        "signed by the domain above, and changed": (web, signed(mail(brand, "Protokoll"), "brand.example.test").replace(b"morgen", b"heute"), NOBODY, False, "inbox"),
        "signed by a domain below the sender's": (of("info@brand.example.test"), signed(mail(brand, "Protokoll"), "web1.brand.example.test"), NOBODY, False, "inbox"),
        "signed by a domain beside the sender's": (of("www@web2.brand.example.test"), signed(mail(brand, "Protokoll"), "web1.brand.example.test"), NOBODY, False, "inbox"),
        "signed by a domain that ends the sender's name": (of("www@mybrand.example.test"), signed(mail(brand, "Protokoll"), "brand.example.test"), NOBODY, False, "inbox"),
        "signed by a name without a dot": (web, signed(mail(brand, "Protokoll"), "test"), NOBODY, False, "inbox"),
        "signed by another domain": (of("b-1@mailer.example.test"), signed(mail(brand, "Protokoll"), "brand.example.test"), NOBODY, False, "inbox"),
        "signed by us, our key gets an error, the sender is another": (of("b-1@mailer.example.test"), signed(mail(brand, "Protokoll"), "brand.example.test", "broken").replace(b"d=brand.", b"d=on."), NOBODY, False, "inbox"),
        # Mail that comes back.
        "the mark of our mail server": (PARTNER, says("X-Nuntius-Forwarded: mail.example.org"), ONCE, False, "inbox"),
        "the mark in capitals, behind another": (PARTNER, says("X-Nuntius-Forwarded: mail.partner.example.test\nX-NUNTIUS-FORWARDED:Mail.Example.ORG "), ONCE, False, "inbox"),
        "the mark in two lines": (PARTNER, says("X-Nuntius-Forwarded:\n mail.example.org"), ONCE, False, "inbox"),
        "the mark, an empty sender": (of(""), says("X-Nuntius-Forwarded: mail.example.org"), ONCE, False, "inbox"),
        "the mark, from our return address": (of(BACK), says("X-Nuntius-Forwarded: mail.example.org"), ONCE, False, JUNK_OWN),
        "the mark of a server with a longer name": (PARTNER, says("X-Nuntius-Forwarded: mail.example.org.example.test"), None, False, "inbox"),
        "the mark of another server": (PARTNER, says("X-Nuntius-Forwarded: mail.partner.example.test"), None, False, "inbox"),
    }


# In Junk only because of the name of the mail server.
BY_NAME = ("the domain above the mail server", "the mail server", "the mark, from our return address")


def look(envelope, whole):
    """Where a mail goes, and what its header X-Nuntius-Stay says. The marks for Junk as in spam.py."""
    changes = {}
    got, added = milter.ask(sender.RSPAMD, FORGED + whole, changes=changes, **envelope)
    if got != "250":
        return got, None
    ours = {}
    for line in added:
        name, _, value = line.partition(":")
        ours.setdefault(name.lower(), []).append(value.strip())
    if [line.partition(":")[0].lower() for line in changes.get("removed", [])].count(STAY) != 2:
        return "with the header from outside", None
    if len(ours.get(STAY, [])) > 1:
        return f"with {ours[STAY]}", None
    place = "junk, " + ours["x-nuntius-reason"][0].partition(" (")[0] if "x-nuntius-junk" in ours else "inbox"
    return place, ours.get(STAY, [None])[0]


def check(what, envelope, whole, want):
    got = look(envelope, whole)
    say = lambda result: result[0] + (f", stays: {result[1]}" if result[1] else "")
    sender.report(got == want, f"{what}: {say(got)}" + ("" if got == want else f"; want {say(want)}"))


def check_cases(only, alias=True, name=True, data=True):
    """alias, name, data: whether the filter knows the alias, the name of the mail server, anything."""
    def one(what, envelope, whole, why, again, place):
        if place == VIRUS:
            goes = here = (VIRUS, None)
        else:
            if not name:
                why, again = NO_NAME, True
            goes = (sender.LATER if again else REFUSED + why, None) if why else (place, None)
            # Without that name these are nobody's.
            here = ("inbox" if not name and what in BY_NAME else place, why)
        for to, want in ((ALIAS, goes if alias else here), (BACK, goes), (ANNA, here)):
            if not data:
                # Nobody knows which addresses are ours.
                want = ("inbox", want[1]) if want[0] == JUNK_OWN else want
            check(f"{what}, to {to.partition('=')[0]}", envelope | {"to": [to]}, whole, want)

    sender.side_by_side(one, cases(), only)


def check_addresses(only):
    forged = mail(ANNA, "Protokoll")
    goes, here = (REFUSED + OWN, None), (JUNK_OWN, OWN)
    recipients = {
        "an alias with a word": (["away+x@off.example.test"], goes), "an alias in capitals": (["AWAY@Off.Example.Test"], goes),
        "an alias in an alias domain": (["away@off-alias.example.test"], goes), "an alias, a dot at the end": ([ALIAS + "."], goes),
        "all of that at once": (["Away+x@OFF-alias.example.test."], goes), "that alias of another domain": (["away@on.example.test"], here),
        "a mailbox and an alias": ([ANNA, ALIAS], goes), "an alias and a mailbox": ([ALIAS, ANNA], goes), "a mailbox and a return address": ([ANNA, BACK], goes),
        "a return address in small letters": ([BACK.lower()], goes), "a return address, a dot at the end": ([BACK + "."], goes),
        "a return address, the name in quotes": (['"SRS0=abcdefghijkl=kr=partner.example.test=kim b"@mail.example.org'], goes),
        "a return address, an at sign in quotes": (['"SRS0=abcdefghijkl=kr=partner.example.test=kim@b"@mail.example.org'], goes),
        "a return address, a quoted quote": (['"SRS0=abcdefghijkl=kr=partner.example.test=kim\\"b"@mail.example.org'], goes),
        "a return address, a backslash": (['"\\SRS0=abcdefghijkl=kr=partner.example.test=kim"@mail.example.org'], goes),
        "a return address, two dots": (["SRS0=abcdefghijkl=kr=partner.example.test=kim..b@mail.example.org"], goes),
        "a return address, a dot at the end of the name": (["SRS0=abcdefghijkl=kr=partner.example.test=kim.@mail.example.org"], goes),
        "a return address, signs": (["SRS0=abcdefghijkl=kr=partner.example.test=b=a#!$%&'*+-/=?^_`{|}~@mail.example.org"], goes),
        "a long return address": ([f"SRS0=abcdefghijkl=kr=partner.example.test={'k' * 190}@mail.example.org"], goes),
        "a return address in a domain of ours": (["SRS0=abcdefghijkl=kr=partner.example.test=kim@on.example.test"], goes),
        "a mailbox at the name of the mail server": (["postmaster@mail.example.org"], here), "a name with SRS0 inside": (["x-SRS0=a@on.example.test"], here),
    }
    sender.side_by_side(lambda what, to, want: check(f"to {what}", PARTNER | {"to": to}, forged, want), recipients, only)


# In the RCPT command. rspamd leaves out most of them, and each is the only recipient of its mail.
COMMANDS = {
    "a return address": b"<" + BACK.encode() + b">",
    "a return address, no brackets": BACK.encode(),
    "a return address, a route of one server": b"<@a.example.test:" + BACK.encode() + b">",
    "a return address, a route of two servers": b"<@a.example.test,@b.example.test:" + BACK.encode() + b">",
    "a return address, two dots": b"<SRS0=abcdefghijkl=kr=partner.example.test=kim..b@mail.example.org>",
    "a return address, a dot at the end of the name": b"<SRS0=abcdefghijkl=kr=partner.example.test=kim.@mail.example.org>",
    "a return address, a byte that is not ASCII": b"<SRS0=abcdefghijkl=kr=partner.example.test=k\xe4@mail.example.org>",
    "a return address, a tab in quotes": b'<"SRS0=abcdefghijkl=kr=partner.example.test=kim\tb"@mail.example.org>',
    "a return address, one part in quotes": b'<"SRS0=abcdefghijkl=kr=partner.example.test=kim".b@mail.example.org>',
}


def check_commands(only):
    def one(what, recipient):
        with smtplib.SMTP(sender.NET + ".40", 25, timeout=60) as smtp:
            smtp.ehlo("client.example.test")
            taken = smtp.docmd("MAIL FROM:<a@network.example.test>")[0]
            smtp.send(b"RCPT TO:" + recipient + b"\r\n")
            assert (taken, smtp.getreply()[0]) == (250, 250), "Postfix does not take it"
            code, text = smtp.data(mail(ANNA, "Protokoll"))
        got, want = f"{code} {text.decode()}", REFUSED + OWN
        sender.report(got == want, f"through Postfix, to {what}: {got}" + ("" if got == want else f"; want {want}"))

    sender.side_by_side(one, {what: (recipient,) for what, recipient in COMMANDS.items()}, only)


# The name of the mail server: names beside it, and whether they are in the domain that somebody registered.
BESIDE = {
    "mail.eu.example.org": {"a@example.org": OWN, "a@shop.example.org": OWN, "a@myexample.org": None},
    "mail.example.co.uk": {"a@shop.example.co.uk": OWN, "a@other.co.uk": None},
}


def check_beside(name):
    for address, why in BESIDE[name].items():
        for to, want in ((ALIAS, (REFUSED + why if why else "inbox", None)), (ANNA, ("inbox", why))):
            check(f"the mail server is {name}, From: {address}, to {to}", PARTNER | {"to": [to]}, mail(address, "Protokoll"), want)


SPELLINGS = "/keys/recipient-spellings.json"
# For the filter these lead outside too, but the edge refuses each of them at RCPT: rspamd takes the
# quotes off, and cannot read the next five at all.
WIDER = {'"team"@example.test', "team+a..b@example.test", "team+a.@example.test", "team+a b@example.test", 'team+a"b@example.test', "team@example.test..",
         "team@off.test", "team@alias-off.test", "team@alias-of-off.test"}


def spellings_data():
    file = json.loads(pathlib.Path(SPELLINGS).read_text())
    ids = {d["name"]: d["id"] for d in file["domains"]}
    split = [a["address"].split("@") for a in file["aliases"] if a["active"]]
    json.dump({
        "version": 1, "mail_name": "mail.example.org", "dkim_keys": [], "trusted_senders": [],
        "domains": [d | {"sending": True} for d in file["domains"]], "alias_domains": [a | {"sending": True} for a in file["alias_domains"]],
        "external_aliases": [{"domain_id": ids[domain], "local_part": name} for name, domain in split],
    }, sys.stdout)


def spellings():
    file = json.loads(pathlib.Path(SPELLINGS).read_text())
    found = {c["recipient"]: ("refused" if c["alias"] or c["recipient"] in WIDER else "here",) for c in file["cases"]}
    assert WIDER <= set(found) and len(found) > 25

    def one(to, want):
        got, stay = look(PARTNER | {"to": [to]}, mail("chef@example.org", "Protokoll"))
        got = "refused" if got == REFUSED + OWN else "here" if (got, stay) == (JUNK_OWN, OWN) else got
        sender.report(got == want, f"the recipient {to}: {got}" + ("" if got == want else f", want {want}"))

    sender.side_by_side(one, found, [])


# Nothing confirms the sender of these; all others may go on.
STAYS = ("a club without SPF and DKIM", "a scanner of another office", "a storage of others", "cron", "an order in a shop", "a form on a website", "passed on")


def check_ordinary(only):
    some = {what: case for what, case in ordinary.MAILS.items() if not what.startswith("From: ")}
    assert set(STAYS) <= set(some) and len(some) == 34, len(some)
    sender.side_by_side(lambda what, envelope, whole, _: check(f"{what}, to an alias", envelope | {"to": [ALIAS]}, whole, (REFUSED + NOBODY if what in STAYS else "inbox", None)), some, only)


def copies():
    milter.quarantine("forget")
    known = cases()
    # Those that wait at the sender have no copy. The last one shows that no other comes.
    for what, reason, finding in (("our address, our key gets an error", None, None), ("a virus", "virus", "Eicar"), ("many points", "spam", " points: "),
                                  ("a program file", "rule", "program file attached"), ("our address", "rule", OWN), ("a name beside the mail server", "rule", OWN),
                                  ("the mark of our mail server", "rule", ONCE), ("SPF and DKIM say nothing", "rule", NOBODY)):
        whole = b"X-Case: " + what.encode() + b"\r\n" + known[what][1]
        milter.ask(sender.RSPAMD, whole, **known[what][0] | {"to": [ALIAS]})
        found, end = [], time.monotonic() + 15
        while reason and not found and time.monotonic() < end:
            time.sleep(0.1)
            found = [json.loads(c["line"]) for c in milter.quarantine("copies")["copies"] if c["sha256"] == hashlib.sha256(whole).hexdigest()]
        got = [(line["reason"], line["finding"]) for line in found]
        ok = not reason or len(got) == 1 and got[0][0] == reason and finding in got[0][1]
        sender.report(ok, f"{what}: " + (f"a copy with {got}" if reason else "waits") + ("" if ok else f", want {reason} and {finding}"))
    number = sum(c["head"].startswith("X-Case: ") for c in milter.quarantine("copies")["copies"])
    sender.report(number == 7, f"{number} copies of 7 refused mails, none of the one that waits")


def login():
    own = "ann@on.example.test"
    whole = mail(own, "Protokoll", head="X-Nuntius-Forwarded: mail.example.org\n")
    for what, to in (("an alias", ALIAS), ("a mailbox", ANNA)):
        check(f"with a login, the mark of our mail server, to {what}", PARTNER | {"sender": own, "login": "0a1b2c3d/" + own, "to": [to]}, whole, ("inbox", None))


def arrives():
    for address, want in (("a@network.example.test", []), ("a@fail.example.test", ["X-Nuntius-Stay: " + NOBODY])):
        copy, _ = sender.through(sender.NET + ".40", address, FORGED + mail(KIM, "Protokoll"))
        kept = [h for h in copy["head"] if h.lower().startswith(STAY)]
        sender.report(kept == want, f"through Postfix, from {address}: {kept}")


def main():
    mode, only = sys.argv[1], sys.argv[2:]
    if mode == "spellings-data":
        return spellings_data()
    if mode == "cases":
        check_cases(only)
    elif mode == "old":
        check_cases(only, alias=False)
    elif mode == "no-name":
        check_cases(only, name=False)
    elif mode == "no-data":
        check_cases(only, alias=False, name=False, data=False)
    elif mode == "guess":
        whole = b"X-Fake: guess\r\n" + mail(KIM, "Protokoll")
        for to, want in ((ALIAS, (REFUSED + "possible virus", None)), (BACK, (REFUSED + "possible virus", None)), (ANNA, ("junk, possible virus", "possible virus"))):
            check(f"a guess of ClamAV, to {to.partition('=')[0]}", PARTNER | {"to": [to]}, whole, want)
    elif mode == "addresses":
        check_addresses(only)
    elif mode == "commands":
        check_commands(only)
    elif mode == "beside":
        check_beside(*only)
    elif mode == "spellings":
        spellings()
    elif mode == "ordinary":
        check_ordinary(only)
    elif mode == "copies":
        copies()
    elif mode == "login":
        login()
    elif mode == "arrives":
        arrives()
    else:
        raise SystemExit(__doc__)
    return sender.failed


if __name__ == "__main__":
    sys.exit(main())

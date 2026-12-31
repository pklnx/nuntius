"""Who sends a mail (scripts/filter-test.sh, part sender; container test-client).

  sender.py files <address>     reads the keys of dkim-probe on stdin, writes filter.json and
                                the DNS records into /out
  sender.py login [<name>...]   what a mail with a login gets, and its signature
  sender.py outside [<name>...] which senders are confirmed without a login
  sender.py repeats <header>... says of each what a mail with two such lines and a login gets
  sender.py arrives             the same two through Postfix, as they arrive
  sender.py no-data             filter.json is not there
  sender.py too-slow            the check of the sender takes longer than task_timeout
  sender.py waits-for-key       our own resolver has the SPF record, but no way to the DKIM key
  sender.py waits-for-us        our own resolver is silent

With names, only these. Each table says what it wants. dkim-probe judges the signatures."""
import concurrent.futures
import json
import os
import pathlib
import re
import smtplib
import socket
import subprocess
import sys
import time
import uuid

import milter

NET = os.environ["FILTER_NET"]
RSPAMD = NET + ".10"
REFUSED = "554 5.7.1 the From line must hold one address of the domain of the sender"
TWICE = "554 5.7.1 the mail must not have the same header line twice: "
LATER = "451 4.7.1 this mail could not be checked, try again later"
CLIENT = "192.0.2.1"

# id, name, active and sending. "early" has its key, but the switch is not here yet.
DOMAINS = [(1, "on", True, True), (2, "early", True, False), (3, "no-key", True, True), (4, "off", True, False), (5, "locked", False, True),
           (6, "xn--bcher-kva", True, False)]
ALIASES = [("on-alias", 1, True), ("off-alias", 4, False), ("no-key-alias", 1, True)]
KEYS = ("on", "on-alias", "early", "locked")


def name(short):
    return short + ".example.test"


def files():
    keys = json.load(sys.stdin)
    data = {
        "version": 1, "mail_name": "mail.example.org",
        "domains": [{"id": i, "name": name(n), "active": a, "sending": s} for i, n, a, s in DOMAINS],
        "alias_domains": [{"name": name(n), "domain_id": i, "active": True, "sending": s} for n, i, s in ALIASES],
        "dkim_keys": [{k: key[k] for k in ("domain", "selector", "private_key")} for key in keys if key["domain"] != name("other-key")],
        "external_aliases": [{"domain_id": 4, "local_part": "away"}],
        "trusted_senders": [{"domain_id": 1, "network": "198.51.100.0/28"}, {"domain_id": 4, "network": "2001:db8:7::/48"}],
    }
    assert {k["domain"] for k in data["dkim_keys"]} == {name(k) for k in KEYS}
    pathlib.Path("/out/filter.json").write_text(json.dumps(data))
    known = {f"{k['selector']}._domainkey.{k['domain']}": k["record"] for k in keys}
    pathlib.Path("/out/records.json").write_text(json.dumps(known))


def record(domain):
    return json.loads(pathlib.Path("/keys/records.json").read_text())["one._domainkey." + domain]


failed = False


def report(ok, text):
    global failed
    failed = failed or not ok
    # One write: several threads report.
    sys.stdout.write(f"{'ok  ' if ok else 'FAIL'} {text}\n")
    sys.stdout.flush()


def mail(from_line="From: ann@on.example.test", extra="", body="hello  world \r\n\r\n"):
    head = (from_line + "\r\n" if from_line else "") + "To: b@off.example.test\r\nSubject: a  test\r\n" + extra
    return (head + "Content-Type: text/plain\r\n\r\n" + body).encode()


def signatures(whole, domain):
    """dkim-probe's lines about the signatures of a mail."""
    done = subprocess.run(["/keys/dkim-probe", "verify", record(domain)], input=whole, capture_output=True, check=True)
    return done.stdout.decode().splitlines()


def with_headers(whole, headers):
    return "".join(re.sub(r"^([^:]*):\s*", r"\1: ", h).replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n" for h in headers).encode() + whole


# From lines of a mail from ann@on.example.test. The good ones first.
A = "ann@on.example.test"
GOOD = {
    "plain": A, "in brackets": f"<{A}>", "with a name": f"Ann Doe <{A}>", "capitals": "Ann@ON.Example.TEST",
    "a quoted name with a comma": f'"Doe, Ann" <{A}>', "a quoted name with an address": f'"x@other.example.test" <{A}>',
    "a quoted quote": f'"Ann \\"A\\" Doe" <{A}>', "an encoded name": f"=?utf-8?Q?Doe=2C_Ann_=3Cx=40other.example.test=3E?= <{A}>",
    "a name in UTF-8": f"Jörg Müller <{A}>", "a dot in the name": f"Ann B. Doe <{A}>", "brackets in the name": f"[Shop] Ann <{A}>",
    "brackets in a quoted name": f'"[Shop] Ann" <{A}>', "brackets behind the name": f"Ann [Shop] <{A}>",
    "brackets and an encoded name": f"[Shop] =?utf-8?Q?J=C3=B6rg?= <{A}>", "brackets in an encoded name": f"=?utf-8?Q?[Shop]_J=C3=B6rg?= <{A}>",
    "brackets and a base64 name": f"[Shop] =?utf-8?B?SsO2cmc=?= <{A}>", "brackets in a base64 name": f"=?utf-8?B?W1Nob3BdIErDtnJn?= <{A}>",
    "brackets and an old charset": f"[Shop] =?iso-8859-1?q?J=F6rg?= <{A}>", "brackets and Japanese": f"[Shop] =?iso-2022-jp?B?GyRCJSIbKEI=?= <{A}>",
    "quoted brackets and a name": f'"[Shop]" Ann <{A}>', "brackets and a quoted name": f'[Shop] "Ann" <{A}>',
    "a comment behind": f"{A} (Ann Doe)", "a comment in front": f"(Ann) <{A}>", "two lines": f"Ann Doe\r\n <{A}>",
    "another person of the domain": "bob@on.example.test", "a plus": "ann+shop@on.example.test", "no name": f'"" <{A}>',
}
BAD = {
    "another domain": "ann@other.example.test", "another domain of ours": "ann@off.example.test", "a domain below": "ann@x.on.example.test",
    "the domain above": "ann@example.test", "two addresses": f"{A}, x@other.example.test", "two of the domain": f"{A}, bob@on.example.test",
    "two in brackets": f"<{A}> <x@other.example.test>", "an address as the name": f"x@other.example.test <{A}>",
    "a group": f"us: {A};", "empty": "", "no address": "Ann Doe", "no domain": "ann", "empty brackets": "<>",
    "an open bracket": f"<{A}", "an open quote": f'"Ann <{A}>', "a closed bracket": f"{A}>", "an open comment": f"(Ann <{A}>",
    "text behind": f"<{A}> x", "a second address behind": f"{A} x@other.example.test", "a semicolon": f"{A}; x@other.example.test",
    "a route": f"<@other.example.test:{A}>", "two at signs": "x@other.example.test@on.example.test", "a dot at the end": A + ".",
    # Versions of rspamd read these in different ways.
    "a comment in a comment": f"(a (b) c) {A}", "a comment in a comment behind": f"{A} (a (x@other.example.test) b)",
    "a quote in a comment": f'("a) x@other.example.test (") {A}', "a quoted local part": '"ann"@on.example.test',
    "a quoted local part with an address": '<"x@other.example.test"@on.example.test>', "spaces around the at sign": "ann @ on.example.test",
    "a space behind the at sign": "<ann@ on.example.test>", "a comment before the at sign": "ann(x)@on.example.test",
    "a comment in the domain": "ann@on(x).example.test", "spaces in the brackets": f"< {A} >",
    "an address literal": "ann@[192.0.2.1]", "a domain in UTF-8": "ann@ön.example.test", "a control character": f"Ann\x01 <{A}>",
    # Brackets, and an @ in the name.
    "brackets and a quoted address": f'[Shop] "x@other.example.test" <{A}>', "a quoted address and a bracket": f'"x@other.example.test" ] <{A}>',
    "brackets and an encoded address": f"[Shop] =?utf-8?Q?x=40other.example.test?= <{A}>", "an encoded address and a bracket": f"=?utf-8?Q?x=40other.example.test?= ] <{A}>",
    "brackets in an encoded address": f"=?utf-8?Q?[Shop]_x@other.example.test?= <{A}>", "brackets and a base64 address": f"[Shop] =?utf-8?B?eEBvdGhlci5leGFtcGxlLnRlc3Q=?= <{A}>",
    "an encoded word in the address": "=?utf-8?B?eEBvdGhlci5leGFtcGxlLnRlc3Q=?=@on.example.test", "an encoded word in the address in <>": "Ann <=?utf-8?Q?x=40other.example.test?=@on.example.test>",
    "brackets and an encoded address in a quoted name": f'[Shop] "=?utf-8?Q?x=40other.example.test?=" <{A}>',
    "brackets and an address encoded twice": f"[Shop] =?utf-8?Q?=3D=3Futf-8=3FQ=3Fx=3D40other.example.test=3F=3D?= <{A}>",
    # Brackets, and an encoded word that cannot be decoded in one way.
    "brackets and UTF-7": f"[Shop] =?utf-7?Q?x+AEA-other.example.test?= <{A}>", "brackets and UTF-16": f"[Shop] =?utf-16be?B?AEoA9g==?= <{A}>",
    "brackets and an unknown charset": f"[Shop] =?nonsense?Q?Ann?= <{A}>", "brackets and a wrong byte": f"[Shop] =?utf-8?Q?J=F6rg?= <{A}>",
    "brackets and wrong base64": f"[Shop] =?utf-8?B?SsO!cmc=?= <{A}>", "brackets and half an encoded word": f"[Shop] =?utf-8?Q?Ann <{A}>",
    "a tab in the address": "ann@on.\texample.test", "two lines in the address": "ann@on\r\n .example.test",
}


def login_cases():
    here, outside, away = "b@off.example.test", "b@elsewhere.example.test", "away@off.example.test"
    # name: sender, From line, recipients, what comes: a signature's domain, "unsigned", or a text.
    cases = {f"From: {n}": (A, "From: " + v, [here], name("on")) for n, v in GOOD.items()}
    cases |= {f"From: {n}": (A, "From: " + v, [here], REFUSED) for n, v in BAD.items()}
    for n in ("on", "on-alias", "early", "locked"):
        cases[f"a key: {n}"] = (f"ann@{name(n)}", f"From: ann@{name(n)}", [here, outside], name(n))
    cases |= {
        "no From line": (A, "", [here], REFUSED),
        "two From lines": (A, f"From: {A}\r\nFrom: {A}", [here], REFUSED),
        "two From lines, one in small letters": (A, f"From: {A}\r\nfrom: x@other.example.test", [here], REFUSED),
        "a second From line with a space": (A, f"From : x@other.example.test\r\nFrom: {A}", [here], REFUSED),
        "a second From line behind a single CR": (A, f"X-A: a\rFrom: x@other.example.test\r\nFrom: {A}", [here], REFUSED),
        "an empty sender, From of the login": ("", f"From: {A}", [here], name("on")),
        "an empty sender, From of another domain": ("", "From: ann@off.example.test", [here], REFUSED),
        "an empty sender, From of an alias domain": ("", "From: ann@on-alias.example.test", [here], name("on-alias")),
        "an empty sender, From of an alias domain without a key": ("", "From: ann@no-key-alias.example.test", [here], LATER),
        "an empty sender, From of an alias domain of another domain": ("", "From: ann@off-alias.example.test", [here], REFUSED),
        "an empty sender, From of a domain that is not in the file": ("", "From: ann@new.example.test", [here], REFUSED),
        "From of an alias domain of the sender": (A, "From: ann@on-alias.example.test", [here], REFUSED),
        "From of the domain of the sender's alias domain": ("ann@on-alias.example.test", f"From: {A}", [here], REFUSED),
        "a sender of another domain of ours than the login": ("ann@off.example.test", f"From: {A}", [here], REFUSED),
        "a sender in capitals": ("Ann@ON.example.test", f"From: {A}", [here], name("on")),
        "a domain that is on and has no key": ("ann@no-key.example.test", "From: ann@no-key.example.test", [here], LATER),
        "an alias domain that is on and has no key": ("ann@no-key-alias.example.test", "From: ann@no-key-alias.example.test", [here], LATER),
        "a domain that is not in the file, to us": ("ann@new.example.test", "From: ann@new.example.test", [here], "unsigned"),
    }
    off = "ann@off.example.test"
    for n, lines, want in (
        ("To", "To: x@off.example.test", TWICE + "To"), ("To, the same address", "To: b@off.example.test", TWICE + "To"),
        ("To, in small letters", "to: x@off.example.test", TWICE + "To"), ("Cc", "Cc: a@off.example.test\r\nCc: b@off.example.test", TWICE + "Cc"),
        ("Subject", "Subject: b", TWICE + "Subject"), ("Message-ID", "Message-ID: <a@on.example.test>\r\nMessage-Id: <b@on.example.test>", TWICE + "Message-ID"),
        ("To and Subject", "Subject: b\r\nTo: x@off.example.test", TWICE + "To, Subject"),
        ("Date", "Date: Mon, 1 Jan 2024 00:00:00 +0000\r\nDate: Mon, 1 Jan 2024 00:00:01 +0000", name("on")),
        ("Received", "Received: from a by b; Mon, 1 Jan 2024 00:00:00 +0000\r\nReceived: from b by c; Mon, 1 Jan 2024 00:00:00 +0000", name("on")),
    ):
        cases[f"two lines: {n}"] = (A, f"From: {A}\r\n{lines}", [here], want)
    cases["two lines: To, a domain without a key"] = (off, f"From: {off}\r\nTo: x@off.example.test", [here], "unsigned")
    for n, to, want in (
        ("one here", [here], "unsigned"), ("two here", [here, "x@on.example.test"], "unsigned"), ("one of an alias domain", ["b@off-alias.example.test"], "unsigned"),
        ("one outside", [outside], LATER), ("one here and one outside", [here, outside], LATER),
        ("a domain below ours", ["b@x.off.example.test"], LATER), ("an alias to outside", [away], LATER), ("an alias to outside in capitals", ["AWAY@Off.Example.Test"], LATER),
        ("an alias to outside with a word", ["away+word@off.example.test"], LATER), ("an alias to outside in an alias domain", ["away@off-alias.example.test"], LATER),
        ("all of that at once", ["Away+Word@OFF-alias.example.test"], LATER), ("that alias of another domain", ["away@on.example.test"], "unsigned"),
        ("a recipient that rspamd cannot read", ["b@off..example.test"], LATER),
        ("an address with quotes", ['"away"@off.example.test'], LATER),
    ):
        cases[f"off, {n}"] = (off, f"From: {off}", to, want)
    return cases


def side_by_side(function, cases, only):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for done in [pool.submit(function, what, *case) for what, case in cases.items() if not only or what in only]:
            done.result()


def login(only):
    def one(what, sender, from_line, to, want):
        whole, changes = mail(from_line, "X-Nuntius-Sender: forged\r\n"), {}
        # The name as the edge writes it. The client's address is one that SPF confirms.
        got, added = milter.ask(RSPAMD, whole, login="0a1b2c3d/ann@on.example.test", sender=sender, to=to, client=CLIENT, changes=changes)
        if got == "250":
            found = signatures(with_headers(whole, added), want if "one._domainkey." + want in json.loads(pathlib.Path("/keys/records.json").read_text()) else name("on"))
            got = "unsigned" if not found else found[0].removesuffix(" one good") if len(found) == 1 else str(found)
            if "from" in changes or any(h.lower().startswith("x-nuntius-sender") for h in added):
                got += ", with a changed sender"
            if not any(h.lower().startswith("x-nuntius-sender") for h in changes.get("removed", [])):
                got += ", with the forged header"
        elif added or "from" in changes:
            got += ", with changes"
        report(got == want, f"login, {what}: {got[:60]}" + ("" if got == want else f"; want {want}"))

    side_by_side(one, login_cases(), only)


def repeats(names):
    for header in names:
        value = {"mime-version": "1.0", "content-type": "text/plain", "content-transfer-encoding": "7bit"}.get(header, "<a@on.example.test>")
        whole = mail(extra=f"{header}: {value}\r\n" * 2)
        got, added = milter.ask(RSPAMD, whole, login=f"0a1b2c3d/{A}", sender=A, to=["b@off.example.test"])
        found = signatures(with_headers(whole, added), name("on")) if got == "250" else []
        print(header, "good" if len(found) == 1 and found[0].endswith(" good") else "broken" if found else "refused" if got.lower() == (TWICE + header).lower() else got)


def signed_mail(domain="on", **more):
    """A mail with a signature of our own rspamd."""
    whole = mail(f"From: ann@{name(domain)}", **more)
    got, added = milter.ask(RSPAMD, whole, login="0a1b2c3d/x@on.example.test", sender="ann@" + name(domain), to=["b@off.example.test"])
    assert got == "250" and len(added) == 1, (got, added)
    return with_headers(whole, added)


def other_key(signed):
    """The signature says that its key is one that gets an error in the DNS."""
    return signed.replace(b"d=on.example.test", b"d=fail.example.test").replace(b"s=one", b"s=broken")


def outside_cases():
    good, plain = signed_mail(), mail()
    moved = lambda to: good.replace(b"d=on.example.test", b"d=" + to)
    yes, no = True, False
    spf = {"pass": yes, "through": yes, "fail": no, "soft": no, "neutral": no, "everybody": no, "word": yes, "only-word": no,
           "gone": no, "itself": no, "into-silent": no, "no-spf": no, "unknown": no, "broken": no, "silent": no, "x.pass": no}
    cases = {f"SPF: {n}": (f"a@{name(n)}", plain, CLIENT, want) for n, want in spf.items()}
    return cases | {
        "SPF: pass, in capitals": ("A@PASS.example.test", plain, CLIENT, yes),
        "SPF: pass, from another address": ("a@pass.example.test", plain, "192.0.2.2", no),
        "DKIM: the domain itself": (A, good, "192.0.2.2", yes),
        "DKIM: in capitals": ("Ann@ON.example.test", good, "192.0.2.2", yes),
        "DKIM: a changed word": (A, good.replace(b"world", b"earth"), "192.0.2.2", no),
        "DKIM: a changed subject": (A, good.replace(b"a  test", b"another test"), "192.0.2.2", no),
        "DKIM: a second From line": (A, b"From: x@other.example.test\r\n" + good, "192.0.2.2", no),
        "DKIM: a domain below": ("ann@x.on.example.test", good, "192.0.2.2", yes),
        "DKIM: a domain beside": ("ann@off.example.test", good, "192.0.2.2", no),
        "DKIM: the domain above": ("ann@example.test", good, "192.0.2.2", no),
        "DKIM: another domain": ("ann@fail.example.test", good, CLIENT, no),
        "DKIM: the key of another domain": ("ann@other-key.example.test", moved(b"other-key.example.test"), "192.0.2.2", no),
        "DKIM: no key in DNS": ("ann@pass.example.test", moved(b"pass.example.test"), "192.0.2.2", no),
        "DKIM: a silent name server": ("ann@silent.example.test", moved(b"silent.example.test"), "192.0.2.2", no),
        "DKIM: the key does not come, SPF does": ("ann@fail.example.test", other_key(good), CLIENT, no),
        "DKIM: another domain's name server is silent": ("ann@pass.example.test", moved(b"silent.example.test"), CLIENT, yes),
        "our own domain without a login, from the gateway": (A, plain, NET + ".1", no),
        "our own domain without a login, from 127.0.0.1": (A, plain, "127.0.0.1", no),
        "an empty sender": ("", plain, CLIENT, None),
        "an address literal": ("a@[192.0.2.1]", plain, CLIENT, no),
        # rspamd does not read these, and nobody knows what they were.
        "a sender without a domain": ("ann", plain, CLIENT, None),
        "two dots": ("a@pass..example.test", plain, CLIENT, None),
        "two at signs": ("a@pass.example.test@pass.example.test", plain, CLIENT, None),
        "a label that is too long": (f"a@{'x' * 70}.example.test", plain, CLIENT, no),
        "a domain that is too long": (f"a@{'x.' * 140}example.test", plain, CLIENT, no),
        "a quoted name": ('"a b"@pass.example.test', plain, CLIENT, no),
    }


def outside(only):
    # Twice: the second time rspamd has the SPF records.
    for turn in ("", ", again"):
        def one(what, sender, whole, client, want, turn=turn):
            whole, changes, start = b"X-Nuntius-Sender: forged\r\nx-nuntius-sender: forged\r\n" + whole, {}, time.monotonic()
            got, added = milter.ask(RSPAMD, whole, sender=sender, client=client, changes=changes)
            ours = [h.split(":", 1)[1].strip() for h in added if h.lower().startswith("x-nuntius-sender")]
            answer = got
            if got == "250":
                if changes.get("from") == "" and (ours == [sender] or want is None and not ours):
                    answer = "not confirmed"
                elif "from" not in changes and not ours:
                    answer = "confirmed"
                else:
                    answer = f"{changes.get('from')!r} and {ours}"
                if any(h.lower().startswith("dkim-signature") for h in added):
                    answer += ", signed"
                if not changes.get("removed"):
                    answer += ", with the forged header"
            text = "confirmed" if want else "not confirmed"
            report(answer == text, f"no login{turn}, {what}: {answer} after {time.monotonic() - start:.1f} s" + ("" if answer == text else f"; want {text}"))

        side_by_side(one, outside_cases(), only)


def through(host, sender, whole):
    ident = uuid.uuid4().hex
    with smtplib.SMTP(host, 25, timeout=60) as smtp:
        smtp.sendmail(sender, ["b@example.test"], f"X-Id: {ident}\r\n".encode() + whole)
    with socket.create_connection((NET + ".42", 25000), timeout=60) as connection:
        connection.sendall(ident.encode() + b"\n")
        [copy] = json.loads(connection.makefile("rb").read())
    return copy, ("\r\n".join(copy["head"]) + "\r\n" + copy["start"]).encode("latin-1")


def arrives():
    # test-login says for every mail that it has the login 0a1b2c3d/ann@on.example.test.
    copy, whole = through(NET + ".47", A, mail("From: Ann <ann@on.example.test>"))
    found = signatures(whole, name("on"))
    report(copy["from"] == A and found == ["on.example.test one good"], f"with a login it arrives from {copy['from']}, signed: {found}")
    for what, changed in (("another word in the text", whole.replace(b"world", b"earth")), ("another subject", whole.replace(b"a  test", b"b test")),
                          ("a second From line", b"From: x@other.example.test\r\n" + whole)):
        assert changed != whole
        found = signatures(changed, name("on"))
        report(len(found) == 1 and not found[0].endswith(" good"), f"counter-proof: with {what}: {found}")
    found = signatures(whole, name("other-key"))
    report(len(found) == 1 and not found[0].endswith(" good"), f"counter-proof: with the key of another domain: {found}")
    for sender, want in (("a@network.example.test", "a@network.example.test"), ("a@fail.example.test", "")):
        copy, _ = through(NET + ".40", sender, mail(extra="X-Nuntius-Sender: forged\r\n"))
        kept = [h for h in copy["head"] if h.lower().startswith("x-nuntius-sender")]
        report(copy["from"] == want and kept == ([] if want else [f"X-Nuntius-Sender: {sender}"]), f"without a login {sender} arrives from <{copy['from']}> with {kept}")


def expect(what, want, **more):
    changes, start = {}, time.monotonic()
    got, _ = milter.ask(RSPAMD, more.pop("whole", mail()), changes=changes, **more)
    if got == "250":
        got = "not confirmed" if "from" in changes else "confirmed"
    report(got == want, f"{what}: {got[:60]} after {time.monotonic() - start:.1f} s" + ("" if got == want else f"; want {want}"))


def main():
    mode, only = sys.argv[1], sys.argv[2:]
    if mode == "files":
        return files()
    if mode == "login":
        login(only)
    elif mode == "outside":
        outside(only)
    elif mode == "repeats":
        repeats(only)
    elif mode == "arrives":
        arrives()
    elif mode == "no-data":
        expect("without filter.json, with a login", LATER, login=f"0a1b2c3d/{A}", sender=A)
        expect("without filter.json, with a login, an empty sender and an alias domain", LATER, login=f"0a1b2c3d/{A}", sender="", whole=mail("From: ann@on-alias.example.test"))
        expect("without filter.json, no login", "confirmed", sender="a@pass.example.test")
    elif mode == "too-slow":
        expect("the check of the sender does not end in time", "451 4.7.1 timeout processing message", sender="a@silent.example.test", client=CLIENT)
    elif mode == "waits-for-key":
        expect("our resolver gets no DKIM key", LATER, sender="ann@fail.example.test", client=CLIENT, whole=other_key(signed_mail()))
    elif mode == "waits-for-us":
        # Names that nobody asked for yet, so that no answer is known.
        expect("our resolver is silent, SPF", LATER, sender="a@later.example.test")
        expect("our resolver is silent, an empty sender", "not confirmed", sender="")
        expect("our resolver is silent, with a login", "confirmed", login=f"0a1b2c3d/{A}", sender=A, to=["b@off.example.test"])
    else:
        raise SystemExit(__doc__)
    return failed


if __name__ == "__main__":
    sys.exit(main())

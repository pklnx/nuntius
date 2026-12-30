"""Ordinary mails for scripts/filter-test.sh, part spam: made up, in the form that mail
programs, devices and shops give them. None may be refused or reach the folder Junk.

MAILS: name -> (envelope, mail, the points it gets). An envelope is what milter.ask takes.
The DNS of the senders is in dns.py. Our own domain is on.example.test."""
import base64

import mails

DATE = "Wed, 30 Dec 2026 05:12:33 +0100"
ANNA = "anna@on.example.test"


def envelope(client, helo, sender, to=ANNA, **more):
    return dict(client=client, helo=helo, sender=sender, to=[to], **more)


# Mail servers with everything in order, a small web server, a sender of newsletters, a
# device at a private connection, a mailing list, and a server that passes mail on.
PARTNER = envelope("192.0.2.11", "mx1.partner.example.test", "kim@partner.example.test")
BIG = envelope("192.0.2.12", "out.big.example.test", "kim@big.example.test")
WEB = envelope("192.0.2.13", "static.13.2.0.192.clients.host.example.test", "www-data@static.13.2.0.192.clients.host.example.test")
NEWS = envelope("192.0.2.14", "bulk.news.example.test", "bounce-771-anna=on.example.test@news.example.test")
DEVICE = envelope("192.0.2.15", "localhost", "mfp@office.example.test")
LIST = envelope("192.0.2.16", "list.uni.example.test", "seminar-bounces@list.uni.example.test")
FORWARD = envelope("192.0.2.17", "forward.uni.example.test", "kim@partner.example.test")
CLUB = envelope("192.0.2.21", "smtp.club.example.test", "kasse@club.example.test")
TRUSTED = envelope("198.51.100.7", "DiskStation", "nas@on.example.test")


def raw(text):
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode()


def mail(sender, subject, body="Hallo Anna, das Protokoll kommt morgen.\n", kind="text/plain", head="", ident="1", to=ANNA):
    where = sender.rpartition("@")[2].rstrip(">")
    return raw(f"Received: from [192.168.1.20] (unknown [203.0.113.9])\n\tby mx.{where} (Postfix) with ESMTPSA id 4WnQ;\n\t{DATE}\n"
               f"Message-ID: <{ident}@{where}>\nDate: {DATE}\nFrom: {sender}\nTo: {to}\nSubject: {subject}\n{head}MIME-Version: 1.0\n"
               f"Content-Type: {kind}; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n{body}")


def html(sender, subject, body, **more):
    return mail(sender, subject, f"<html><body>{body}</body></html>\n", "text/html", **more)


def attached(*files, sender="Kim <kim@partner.example.test>"):
    """files: name, content, type."""
    parts = "".join(f'--aa\nContent-Type: {kind}; name="{name}"\nContent-Disposition: attachment; filename="{name}"\n'
                    f"Content-Transfer-Encoding: base64\n\n{base64.encodebytes(data).decode()}\n" for name, data, kind in files)
    return raw(f"Message-ID: <2@partner.example.test>\nDate: {DATE}\nFrom: {sender}\nTo: Anna <{ANNA}>\nSubject: Unterlagen Dezember\n"
               f'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="aa"\n\n--aa\nContent-Type: text/plain; charset=UTF-8\n\n'
               f"Hallo Anna,\n\nanbei wie besprochen.\n\n{parts}--aa--\n")


def scan(sender, head=""):
    # What a multifunction printer writes: no Message-ID, and often no date.
    return raw(f"From: {sender}\nTo: {ANNA}\nSubject: Scan from MFP-07C2\n{head}MIME-Version: 1.0\n"
               'Content-Type: multipart/mixed; boundary="=_scan"\n\n--=_scan\nContent-Type: text/plain; charset="us-ascii"\n\n'
               'This E-mail was sent from "MFP-07C2".\n\n--=_scan\nContent-Type: application/pdf; name="202612300912.pdf"\n'
               'Content-Disposition: attachment; filename="202612300912.pdf"\nContent-Transfer-Encoding: base64\n\n'
               f"{base64.encodebytes(PDF).decode()}\n--=_scan--\n")


PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000") + b"x" * 4000
OTHER = "application/octet-stream"
KIM, KIM_BIG, SHOP = "Kim <kim@partner.example.test>", "Kim Berger <kim@big.example.test>", '"Fahrradladen" <info@shop.example.test>'
LIST_HEAD = ("List-Id: Seminar <seminar.list.uni.example.test>\nList-Unsubscribe: <mailto:seminar-leave@list.uni.example.test>\n"
             "List-Post: <mailto:seminar@list.uni.example.test>\nPrecedence: list\nX-Mailman-Version: 3.3.9\n")
# Nobody has the key: to rspamd it is a signature that the list has broken.
BROKEN = ("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=big.example.test; s=s1;\n\th=from:to:subject:date:message-id;\n"
          "\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;\n\tb=" + "A" * 342 + "==\n")
BULK = "List-Id: <customers.news.example.test>\nList-Unsubscribe: <https://click.news.example.test/unsub/771>\nPrecedence: bulk\n"
PREVIEW = '<div style="display:none;font-size:0">Vorschau Text für den Januar</div>'
# Example names that rspamd's list of endings has, so that it compares the names of a link.
# These two have nothing in common.
TRACKED = '<a href="https://www.iana.org/c/1">www.example.org</a>'
WRAPPED = '<a href="https://www.iana.org/?url=https%3A%2F%2Fwww.example.org%2F&amp;data=05">www.example.org</a>'
WORD = ('<html xmlns:o="urn:schemas-microsoft-com:office:office"><head><meta name="Generator" content="Microsoft Word 15 (filtered medium)"></head>'
        '<body lang="DE"><p class="MsoNormal">anbei der Vertrag.<o:p></o:p></p><p><a href="http://www.big.example.test/">www.big.example.test</a></p></body></html>\n')
OFFICE = "<p>Die Sicherung ist fertig.</p><a href=\"http://192.168.178.20:5000/\">DiskStation</a>"

# Forms of names in From, many of them not quite as the standard wants.
NAMES = (
    "Mueller, Hans <@>", "Fahrradladen, Inh. Meier <@>", "Firma: Vertrieb <@>", "@ <@>", "Hans [Firma] <@>", "Hans Müller <@>", '"Hans" Müller <@>', "Dr. Hans Müller <@>",
    "Hans Müller <@>;", "Hans Müller<@>", "Hans Müller <@> (Kasse)", "Müller & Söhne <@>", "Max O'Brien <@>", "Info | Firma <@>", "Firma.de Kundenservice <@>", "Hans Müller <@>,",
    "<@>", "@", '"Müller, Hans" <@>', "Hans (Müller, Kasse) <@>", 'Hans "der Kassierer" Müller <@>', "Verein e.V. <@>", "Hans Müller < @ >", "Hans Müller <@ >", "Kasse(at)Club <@>",
    "noreply via Dienst <@>", "=?utf-8?Q?M=C3=BCller=2C_Hans?= <@>", "=?iso-8859-1?Q?M=FCller?=, Hans <@>", "Hans =?utf-8?Q?M=C3=BCller?= <@>", '"Hans Müller"<@>', "undisclosed-recipients:;",
    "'@' <@>", "'@' via Seminar <@>", "Hans [@] <@>", "@<@>", "@ (Shop) <@>", "=?utf-8?Q?M=C3=BCller_(Shop)?= <@>", "=?utf-8?Q?Hans Meier?= <@>", "Hans (@), Kasse <@>")
FORMS = {f"From: {n}": n.replace("@", "kasse@club.example.test") for n in NAMES} | {f"From: {n}": n for n in ("Kasse@Club <kasse@club.example.test>", "Kasse @ Fa. Müller <kasse@club.example.test>")}

MAILS = {
    # People.
    "Thunderbird": (PARTNER, mail("=?UTF-8?Q?Kim_M=C3=BCller?= <kim@partner.example.test>", "=?UTF-8?Q?Angebot_T=C3=BCranlage?=", head="User-Agent: Mozilla Thunderbird\n"), 0),
    "Outlook": (BIG, mail(KIM_BIG, "Vertrag 2026-118", WORD, "text/html", head="Thread-Topic: Vertrag 2026-118\nX-MS-Has-Attach: yes\n"), 0),
    "iPhone": (BIG, mail(KIM_BIG, "Re: Termin", "Passt.\n\nVon meinem iPhone gesendet\n", head="X-Mailer: iPhone Mail (22F76)\n"), 0),
    "a photo": (PARTNER, attached(("IMG_0815.jpeg", JPEG, "image/jpeg")), 0),
    "one word": (PARTNER, mail("kim@partner.example.test", "Test", "Hallo\n"), 0),
    "an invitation": (BIG, mail(KIM_BIG, "Einladung: Jour fixe", "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:1@big.example.test\nEND:VEVENT\nEND:VCALENDAR\n", "text/calendar; method=REQUEST"), 0),
    "a club without SPF and DKIM": (CLUB, mail("kasse@club.example.test", "Beitrag 2027"), 0),
    "units and Greek letters": (PARTNER, mail(KIM, "Messung", "12 µm dick, 47 kΩ, α-Strahlung und β-Blocker, ΔT = 5 K, 5 μF, Version 7.29.1.4.\n"), 0),
    "Russian with Latin words": (PARTNER, mail(KIM, "=?UTF-8?B?0J/RgNC40LLQtdGC?=", "Привет Anna, вот PDF-файл и USB-кабель, SMSка пришла, IT-отдел проверит Word-документ.\n"), 0),
    "a link in a signature": (PARTNER, html(KIM, "Angebot", f"<p>Gruß Kim</p>{TRACKED}"), 1),
    "a link rewritten by a scanner": (BIG, html(KIM_BIG, "AW: Angebot", f"<p>Siehe {WRAPPED}</p>"), 0),
    # Names of people in every form.
    "a name in quotes with a comma": (PARTNER, mail('"Berger, Kim (Einkauf)" <kim@partner.example.test>', "Protokoll"), 0),
    "a name with a comment": (PARTNER, mail("Kim (Einkauf) <kim@partner.example.test>", "Protokoll"), 0),
    "a comment behind the address": (PARTNER, mail("kim@partner.example.test (Kim Berger)", "Protokoll", ident="3"), 0),
    "a name with umlauts, not encoded": (PARTNER, mail("Käthe Müller-Lüdenscheid <kim@partner.example.test>", "Protokoll"), 0),
    "a name with signs, not in quotes": (PARTNER, mail("Kim Berger, Partner GmbH <kim@partner.example.test>", "Protokoll"), 0),
    "the address as the name": (PARTNER, mail("kim@partner.example.test <kim@partner.example.test>", "Protokoll"), 0),
    "the address as the name, in quotes": (PARTNER, mail('"kim@partner.example.test" <kim@partner.example.test>', "Protokoll"), 0),
    "a name with an at sign": (PARTNER, mail("Kim @ Partner <kim@partner.example.test>", "Protokoll"), 0),
    "an encoded name with an at sign": (PARTNER, mail("=?utf-8?Q?Kim_=40_M=C3=BCller?= <kim@partner.example.test>", "Protokoll"), 0),
    "two people of one office": (PARTNER, mail("Kim <kim@partner.example.test>, Toni <toni@partner.example.test>", "Protokoll"), 0),
    **{what: (CLUB, mail(line, "Protokoll", ident="kasse"), 0) for what, line in FORMS.items()},
    # Devices, services and web servers.
    "a scanner of another office": (DEVICE, scan("mfp@office.example.test"), 3),
    "our scanner, a trusted sender": (TRUSTED | {"helo": "localhost", "sender": "scanner@on.example.test"}, scan("scanner@on.example.test"), 0),
    "our storage, a trusted sender": (TRUSTED, html("DiskStation <nas@on.example.test>", "Backup", OFFICE), 0),
    "a storage of others": (DEVICE | {"helo": "DiskStation"}, html("DiskStation <mfp@office.example.test>", "Backup", OFFICE), 3),
    "cron": (WEB | {"helo": "server1", "sender": "root@server1.shop.example.test"}, mail("root@server1.shop.example.test (Cron Daemon)", "Cron <root@server1> /usr/local/bin/backup", "backup ok\n", head="Auto-Submitted: auto-generated\n"), 2),
    "an order in a shop": (WEB | {"sender": "info@shop.example.test"}, html(SHOP, "=?utf-8?Q?Ihre_Bestellung_#10482_ist_eingegangen!?=", '<h1>Vielen Dank!</h1><p><a href="https://shop.example.test/10482">Bestellung ansehen</a></p>', head="X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)\n"), 0),
    "a form on a website": (WEB, mail("form@shop.example.test", "Kontaktformular", "Name: Kim\nNachricht: Haben Sie am Samstag offen?\n", head="X-PHP-Originating-Script: 0:contact.php\n"), 0),
    "a parcel": (BIG, html("Parcel Service <noreply@big.example.test>", "Your parcel is on its way", f"<p>Track it: {TRACKED}</p>"), 1),
    "a bounce": (PARTNER | {"sender": ""}, mail("MAILER-DAEMON@partner.example.test (Mail Delivery System)", "Undelivered Mail Returned to Sender", "user unknown\n", head="Auto-Submitted: auto-replied\n"), 0),
    # Many recipients, and mail that another server passes on.
    "a newsletter": (NEWS, html('"Baumarkt News" <news@news.example.test>', "=?UTF-8?Q?=F0=9F=8E=89_Nur_bis_Sonntag!?=", f"{PREVIEW}<p>Jetzt sparen: {TRACKED}</p>", head=BULK), 2),
    "a mailing list": (LIST, mail(KIM_BIG, "[Seminar] Raum im Januar", head=LIST_HEAD, to="seminar@list.uni.example.test"), 4),
    "a mailing list that broke the signature": (LIST, raw(BROKEN) + html(KIM_BIG, "[Seminar] Raum", f"<p>Raum: {TRACKED}</p>", head=LIST_HEAD), 5),
    "passed on": (FORWARD, mail(KIM, "Protokoll", to="anna@uni.example.test"), 1),
}


def files():
    """Attachments of an ordinary mail: name -> (files, points)."""
    pack, office = mails.pack, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    zipped = lambda *inside: pack(*inside)
    good = {
        "Angebot.docx": mails.docx(), "Rechnung.2026.12.pdf": PDF, "Angebot.docx.pdf": PDF, "Rechnung.xml": b'<?xml version="1.0"?><Invoice/>',
        "Unterlagen.zip": zipped(("Angebot.docx", mails.docx()), ("Plan.pdf", PDF)), "Rechnung.pdf.zip": zipped(("Rechnung.pdf", PDF)),
        "Projekt.zip": zipped(("fotos.zip", zipped(("a.jpg", b"x"))), ("Plan.pdf", PDF)),
        "website.zip": zipped(("index.html", b"<html></html>"), ("js/app.js", b"var a=1;"), ("css/a.css", b"a{}")),
        "plugin.zip": zipped(("plugin.xml", b"<a/>"), ("lib/a.jar", b"PK")), "Lohn_12.zip": mails.encrypted(zipped(("Lohn.pdf", PDF))),
        "logo.svg": b'<svg xmlns="http://www.w3.org/2000/svg"></svg>', "Fax.html": b"<html><body>Fax</body></html>", "Link.url": b"[InternetShortcut]\r\n",
        "daten.mdb": b"some text here\n", "messung.mat": b"some text here\n", "skript.pl": b"some text here\n", "drucker.inf": b"some text here\n",
        "abbild.iso": bytes(4096), "smime.p7m": b"0\x80abc", "Ihre Buchung bei example.com": b"some text here\n", "notizen.txt": b"some text here\n", "skript.ps1": b"some text here\n",
    }
    program = b"MZ" + bytes(500)
    bad = {
        "rechnung.exe": program, "Rechnung.pdf.exe": program, "RECHNUNG.EXE": program, "rechnung.exe. ": program, "start.bat": b"echo hi\r\n", "start.com": program, "Rechnung.pdf.com": b"some text here\n",
        "rechnung.exe\u00a0": program, "rechnung.exe\u2003": program, "rechnung.exe\t": program,
        "Ordner.lnk": b"L\0\0\0", "skript.js": b"var a=1;", "makro.vbs": b"a=1", "app.apk": program, "Paket.pkg": program, "lauf.command": b"ls",
        "Setup.zip": zipped(("setup.exe", program)), "Rechnung.zip": zipped(("Rechnung.js", b"var a=1;")),
        "Bilder.zip": zipped(("a.jpg", JPEG), ("Rechnung.pdf.js", b"var a=1;")), "Programm.zip": zipped(("Rechnung.app/Contents/MacOS/Rechnung", program)),
    }
    kinds = {"docx": office, "pdf": "application/pdf", "zip": "application/zip"}
    return {name: (attached((name, data, kinds.get(name.rpartition(".")[2], OTHER))), points)
            for some, points in ((good, 0), (bad, 5)) for name, data in some.items()}

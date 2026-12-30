"""The mails of scripts/filter-test.sh. Every one is made here at run time, the test
virus (EICAR) too: it is in no file of the repository in one piece."""
import base64
import binascii
import gzip
import io
import os
import quopri
import random
import struct
import zipfile

EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EIC" + "AR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
MIB = 1 << 20
HEAD = (b"From: a@example.test\r\nTo: b@example.test\r\nSubject: test\r\n"
        b"Date: Sun, 27 Dec 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\n")


def pack(*files, method=zipfile.ZIP_DEFLATED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return out.getvalue()


def encrypted(archive):
    # Only the flag, in both places: no password is needed to see it.
    raw = bytearray(archive)
    raw[6] |= 1
    raw[raw.find(b"PK\x01\x02") + 8] |= 1
    return bytes(raw)


def docx(*more):
    kind = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    office = "http://schemas.openxmlformats.org/"
    return pack(
        ("[Content_Types].xml", f'<?xml version="1.0"?><Types xmlns="{office}package/2006/content-types">'
         '<Default Extension="xml" ContentType="application/xml"/>'
         f'<Override PartName="/word/document.xml" ContentType="{kind}"/></Types>'),
        ("_rels/.rels", f'<?xml version="1.0"?><Relationships xmlns="{office}package/2006/relationships">'
         f'<Relationship Id="r1" Type="{office}officeDocument/2006/relationships/officeDocument"'
         ' Target="word/document.xml"/></Relationships>'),
        ("word/document.xml", f'<?xml version="1.0"?><w:document xmlns:w="{office}wordprocessingml/2006/main">'
         "<w:body><w:p><w:r><w:t>text</w:t></w:r></w:p></w:body></w:document>"), *more)


def b64(data):
    text = base64.b64encode(data)
    return b"\r\n".join(text[i:i + 76] for i in range(0, len(text), 76))


def text(body=b"hello\r\n", kind=b"text/plain", extra=b""):
    return HEAD + extra + b"Content-Type: " + kind + b"\r\n\r\n" + body


def part(name, data, kind=b"application/octet-stream", encoding=b"base64", body=None):
    name = name.encode()
    return (b"Content-Type: " + kind + b'; name="' + name + b'"\r\nContent-Disposition: attachment; filename="'
            + name + b'"\r\nContent-Transfer-Encoding: ' + encoding + b"\r\n\r\n"
            + (b64(data) if body is None else body))


def mixed(*parts, boundary=b"BB", extra=b"", end=True):
    line = b"\r\n--" + boundary
    return (HEAD + extra + b'Content-Type: multipart/mixed; boundary="' + boundary + b'"\r\n'
            + b"".join(line + b"\r\n" + p for p in parts) + (line + b"--\r\n" if end else b"\r\n"))


HELLO = b"Content-Type: text/plain\r\n\r\nhello"


def attach(name, data, extra=b"", **more):
    return mixed(HELLO, part(name, data, **more), extra=extra)


def forward(mail, encoding=b"7bit"):
    body = mail if encoding == b"7bit" else b64(mail)
    return mixed(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: " + encoding + b"\r\n\r\n" + body,
                 boundary=b"O%d" % len(mail))


def texts(number, extra=b"", *more):
    return mixed(*[b"Content-Type: text/plain\r\n\r\nx%d" % i for i in range(number)], *more, extra=extra)


def with_password(document):
    # The library is in the olefy image. The password is made here and forgotten.
    from msoffcrypto.format.ooxml import OOXMLFile
    out = io.BytesIO()
    OOXMLFile(io.BytesIO(document)).encrypt(os.urandom(8).hex(), out)
    return out.getvalue()


def old_office(streams, macros=False):
    """An old Office file: one stream, or the three of a project with macros."""
    none, end, own = 0xffffffff, 0xfffffffe, 0xfffffffd
    # Sector 0 is the table of sectors, 1 and 2 are the directory, then 8 for each stream.
    table = [own, 2, end]
    for i in range(len(streams)):
        table += [3 + 8 * i + n for n in range(1, 8)] + [end]
    table += [none] * (128 - len(table))

    def entry(name, kind, left, right, child, start, size):
        name = name.encode("utf-16le") + b"\0\0"
        return (name.ljust(64, b"\0") + struct.pack("<HBBIII", len(name), kind, 1, left, right, child) + bytes(36)
                + struct.pack("<IQ", start, size))

    directory = [entry("Root Entry", 5, none, none, 2, end, 0), entry("PROJECT", 2, none, none, none, 3, 4096),
                 entry("VBA", 1, none, 1, 3, 0, 0), entry("dir", 2, none, 4, none, 11, 4096),
                 entry("_VBA_PROJECT", 2, none, none, none, 19, 4096)] if macros else [
                     entry("Root Entry", 5, none, none, 1, end, 0), entry("WordDocument", 2, none, none, none, 3, 4096)]
    directory += [bytes(68) + struct.pack("<III", none, none, none) + bytes(48)] * (8 - len(directory))
    head = (bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16) + struct.pack("<HHHHH", 0x3e, 3, 0xfffe, 9, 6) + bytes(6)
            + struct.pack("<10I", 0, 1, 1, 0, 4096, end, 0, end, 0, 0) + struct.pack("<I", none) * 108)
    return (head + struct.pack("<128I", *table) + b"".join(directory)
            + b"".join(s.ljust(4096, b"\0") for s in streams))


def damaged_macros():
    """An old Office file whose macros cannot be unpacked."""
    return old_office([b'ID="{0}"\r\nModule=M1\r\nName="P"\r\n', b"\x01not packed", b"\xcc\x61\xff\xff\0\0"], macros=True)


def xml(kind):
    # olefy.py gives an answer to it that makes a mail wait. So the mail shows whether it was asked.
    return b'<?xml version="1.0"?>\r\n<a xmlns="http://schemas.microsoft.com/' + kind + b'">\r\nX-Fake: word\r\n</a>'


def photos(number, *more):
    # What a camera's picture is to a scanner: a short head and then noise.
    picture = b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\1\0\1\0\0"
    return mixed(HELLO, *[part(f"{i}.jpg", picture + os.urandom(200_000) + b"\xff\xd9", kind=b"image/jpeg")
                          for i in range(number)], *more)


def newsletter(number):
    # Text and HTML, and the pictures that the HTML shows.
    html = b"<html><body>" + b"".join(b'<p>news %d <img src="cid:%d"></p>\r\n' % (i, i) for i in range(number)) + b"</body></html>"
    both = mixed(HELLO, b"Content-Type: text/html\r\n\r\n" + html, boundary=b"AA").partition(HEAD)[2]
    return mixed(both.replace(b"multipart/mixed", b"multipart/alternative"),
                 *[part(f"{i}.png", b"\x89PNG\r\n\x1a\n" + os.urandom(20_000), kind=b"image/png") for i in range(number)]
                 ).replace(b"multipart/mixed", b"multipart/related", 1)


def slow_office(size=9_000_000):
    # A table saved under an Office name: olevba needs far more than its limit for it.
    row = b"<tr><td><a href=http://h%d.example.test/p%d>%d</a></td></tr>\r\n"
    out, i = bytearray(b"<html><table>"), 0
    while len(out) < size:
        out += row % (i, i, i)
        i += 1
    return bytes(out) + b"</table></html>"


def links(size):
    # The kind of text for which rspamd needs most memory.
    out = bytearray(b"<html><body>")
    for i in range(size // 40):
        out += b'<a href="http://h%d.example.test/p%d">t%d</a>\r\n' % (i % 5000, i, i)
        if len(out) >= size:
            break
    return bytes(out) + b"</body></html>\r\n"


# The sizes of ask.py's series: the largest mail, and just below the limits of the
# filter gate's places (internal/gate/large.go).
SERIES = (99 * MIB, int(7.9 * MIB), int(0.9 * MIB))
# Just below the largest mail of which the quarantine takes a copy, 25 MiB.
COPY = int(24.9 * MIB)


def refused(size, fill=b"x", data=EICAR):
    """A mail of that size, by default with the test virus."""
    mail = mixed(HELLO, part("eicar.com", data), part("large.txt", b"", kind=b"text/plain", encoding=b"7bit", body=b"@"))
    lines = (size - len(mail)) // 78
    return mail.replace(b"\r\n\r\n@", b"\r\n\r\n" + (fill * 76 + b"\r\n") * lines)


def costly(number):
    # 100 MiB that look like programs in every place. The mail has about 0.5 MB.
    block = b"MZ" + bytes(range(200))
    return attach("a.zip", pack(("a.bin", block * (100 * MIB // len(block)) + b"%d" % number)))


def largest(more=0, size=104_857_600):
    """A mail of this many bytes, with the two header lines that ask.py adds. Postfix
    counts the envelope in its queue file too, so 4 KiB below the limit must pass."""
    head = text(b"")
    more -= len("X-Id: \r\nX-Accepted: yes\r\n") + 32
    line = random.Random(1).randbytes(38).hex().encode() + b"\r\n"
    body = size + more - len(head)
    return head + (line * (body // len(line) + 1))[:body - 2] + b"\r\n"


def fake(name):
    # In the text too, so that clamd.py knows a question about the part.
    line = b"X-Fake: " + name.encode() + b"\r\n"
    return lambda: text(line, extra=line)


def fake_office(name):
    # Two files, to see whether the second one is asked about (olefy.py).
    return lambda: mixed(*[part(f"{i}.doc", f"X-Fake: {name}\r\n".encode()) for i in range(2)])


def second_type(kind):
    zipped = part("e.zip", pack(("eicar.com", EICAR)), kind=b"application/zip")
    return zipped.replace(b"\r\n", b"\r\nContent-Type: " + kind + b"\r\n", 1)


def signed(mail):
    # Then only the question about the part itself finds the file.
    return mail.replace(b"multipart/mixed", b"multipart/signed", 1)


# max_clean_parts of rspamd.conf.
CLEAN_PARTS = 1000

MAILS = {
    "text": text,
    "foreign": lambda: text().replace(b"From: a@example.test", b"From: a@elsewhere.test"),
    "eicar": lambda: attach("e.com", EICAR),
    "docx": lambda: attach("a.docx", docx()),
    "small": lambda: attach("a.bin", os.urandom(1000)),
    "large": lambda: attach("a.bin", os.urandom(5 * MIB)),
    "links": lambda: text(b"see http://link.example.test/x and mail@other.example.test\r\n"),
    "forged-mark": lambda: text(extra=b"X-Nuntius-Scan: incomplete (forged)\r\nx-nuntius-scan: clean\r\n"),
    "forged-mark-encrypted": lambda: attach("a.zip", encrypted(pack(("a", b"text"))), extra=b"X-Nuntius-Scan: clean\r\n"),
    "spam-test": lambda: text(b"XJS*C4JDBQADN1.NSBN3*2IDNEN*" + b"GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\r\n"),
    # Not everything can be read.
    "encrypted": lambda: attach("a.zip", encrypted(pack(("a", b"text")))),
    "unpacks-above": lambda: attach("a.gz", gzip.compress(bytes(120 * MIB))),
    "zip-above": lambda: attach("a.zip", pack(("a", bytes(120 * MIB)))),
    "zip-sum-above": lambda: attach("a.zip", pack(*[(str(i), bytes(100 * MIB)) for i in range(5)])),
    "zip-below": lambda: attach("a.zip", pack(("a", bytes(100 * MIB)))),
    # Office files.
    "docx-large": lambda: attach("a.docx", docx(("word/media/a.bin", os.urandom(10_000_001)))),
    "docx-damaged": lambda: attach("a.docx", docx()[:-30]),
    "docx-other-name": lambda: attach("a.bin", docx()),
    "docx-tiny": lambda: attach("a.doc", b"text"),
    "docx-empty": lambda: attach("a.doc", b""),
    "doc-dot": lambda: attach("a.doc. ", docx()[:-30]),
    "ole-damaged": lambda: attach("a.doc", bytes.fromhex("d0cf11e0a1b11ae1") + bytes(2000)),
    "rtf-as-doc": lambda: attach("a.doc", b"{\\rtf1 hello" + b" text" * 200 + b"}"),
    "docx-three": lambda: mixed(*[part(f"{i}.docx", docx()) for i in range(3)]),
    "docx-many": lambda: mixed(*[part(f"{i}.docx", docx()) for i in range(21)]),
    "slow-office": lambda: attach("t.xls", slow_office()),
    "slow-office-three": lambda: mixed(*[part(f"{i}.xls", slow_office()) for i in range(3)]),
    "docx-password": lambda: attach("a.docx", with_password(docx())),
    "docx-password-other-name": lambda: attach("a.bin", with_password(docx())),
    "docx-password-virus": lambda: attach("a.docx", with_password(docx(("word/e.com", EICAR)))),
    "word-2003-xml": lambda: attach("a.xml", xml(b"office/word/2003/wordml")),
    "office-xml": lambda: attach("a.bin", xml(b"office/2006/xmlPackage")),
    "other-xml": lambda: attach("a.xml", xml(b"invoice")),
    "publisher": lambda: attach("a.pub", b"X-Fake: word\r\n"),
    "doc-old": lambda: attach("a.doc", old_office([b"\xec\xa5text"])),
    "doc-damaged-macros": lambda: attach("a.doc", damaged_macros()),
    # Many parts. clamd.py calls the whole mail suspicious in the first two.
    "suspicious-20": lambda: texts(20, extra=b"X-Fake: phishing\r\n"),
    "suspicious-21": lambda: texts(21, extra=b"X-Fake: phishing\r\n"),
    "photos-60": lambda: photos(60),
    "photos-60-virus": lambda: signed(photos(60, part("e.zip", pack(("eicar.com", EICAR))))),
    "newsletter-60": lambda: newsletter(60),
    "clean-most": lambda: texts(CLEAN_PARTS),
    "clean-most-virus": lambda: signed(texts(CLEAN_PARTS - 1, b"", part("e.zip", pack(("eicar.com", EICAR))))),
    "clean-too-many": lambda: texts(CLEAN_PARTS + 1),
    # A part that says it has parts, and has none.
    "empty-multipart": lambda: mixed(HELLO, b'Content-Type: multipart/mixed; boundary="CC"\r\n\r\nno parts'),
    "multipart-in-multipart": lambda: mixed(HELLO, mixed(HELLO, HELLO, boundary=b"CC")[len(HEAD):]),
    # Every question about it takes 3 s (clamd.py).
    "slow-parts": lambda: mixed(*[b"Content-Type: text/plain\r\n\r\nX-Fake: late"] * 6),
    # Sizes.
    "largest": lambda: largest(more=-4096),
    "above-largest": lambda: largest(more=1),
    "links-100": lambda: text(links(99 * MIB), kind=b"text/html"),
}


def forms():
    """Ways to send the test virus, whole and damaged. Every one must be refused."""
    zipped = pack(("eicar.com", EICAR))
    mail = attach("e.zip", zipped)
    kind = b'Content-Type: multipart/mixed; boundary="BB"'
    coding = b"Content-Transfer-Encoding: base64"
    plain = base64.b64encode(zipped)

    def uu(data):
        lines = [binascii.b2a_uu(data[i:i + 45]).rstrip(b"\n") for i in range(0, len(data), 45)]
        return b"\r\n".join([b"begin 644 e.com", *lines, b"`", b"end", b""])

    def put(old, new, count=1):
        assert old in mail
        return mail.replace(old, new, count)

    whole = b"Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(zipped)
    nested = whole
    for i in range(30):
        nested = b"Content-Type: multipart/mixed; boundary=N%d\r\n\r\n--N%d\r\n%s\r\n--N%d--\r\n" % (i, i, nested, i)
    # The same mail as a part of another one.
    inner = mixed(HELLO, part("e.zip", zipped), boundary=b"CC")[len(HEAD):]
    # The same mail with a second line for its type, in each of the places.
    seconds = {}
    for other in (b"message/external-body", b"message/partial", b"message/news", b"message/rfc822", b"text/plain",
                  b"image/png", b"multipart/mixed; boundary=Q", b"application/pgp-encrypted", b"application/ms-tnef"):
        name = other.decode().partition(";")[0]
        line = b"\r\nContent-Type: " + other
        seconds |= {
            f"two types, {name}, the whole mail": HEAD + whole.replace(b"\r\n", line + b"\r\n", 1),
            f"two types, {name}, several parts": put(kind, kind + line),
            f"two types, {name}, a part": mixed(HELLO, second_type(other)),
            f"two types, {name}, parts in a part": mixed(HELLO, inner.replace(b"\r\n", line + b"\r\n", 1)),
            f"two types, {name}, forwarded": forward(put(kind, kind + line)),
        }
    signed = inner.replace(b"multipart/mixed", b"multipart/signed")
    return seconds | {
        "multipart/signed": put(b"multipart/mixed", b"multipart/signed"),
        "multipart/signed, third part": mixed(HELLO, HELLO, part("e.zip", zipped)).replace(
            b"multipart/mixed", b"multipart/signed"),
        "multipart/signed in a part": mixed(HELLO, signed),
        "multipart/parallel": put(b"multipart/mixed", b"multipart/parallel"),
        "base64 with a sign in the middle": attach("e.zip", zipped, body=plain[:8] + b"=" + plain[8:]),
        "base64 with a sign in the middle, plain": attach(
            "e.com", EICAR, body=base64.b64encode(EICAR)[:8] + b"=" + base64.b64encode(EICAR)[8:]),
        "base64 in two texts": attach(
            "e.zip", zipped, body=base64.b64encode(zipped[:31]) + b"\r\n" + base64.b64encode(zipped[31:])),
        "base64 in two texts, one line": attach(
            "e.com", EICAR, body=base64.b64encode(EICAR[:1]) + base64.b64encode(EICAR[1:])),
        "in the text": text(EICAR + b"\r\n"),
        "in HTML": text(EICAR + b"\r\n", kind=b"text/html"),
        "attached": attach("e.com", EICAR),
        "in a ZIP": mail,
        "in a ZIP in a ZIP": attach("e.zip", pack(("in.zip", zipped))),
        "in a docx": attach("e.docx", docx(("word/e.com", EICAR))),
        "forwarded": forward(attach("e.com", EICAR)),
        "forwarded, ZIP": forward(mail),
        "forwarded twice": forward(forward(mail)),
        "forwarded, base64": forward(mail, b"base64"),
        "the whole mail is the file": HEAD + whole,
        "no From": b"X-Odd: 1\r\n" + whole,
        "first header odd": b"X-Odd: 1\r\n" + mail,
        "first header odd, in the text": b"X-Odd: 1\r\n" + text(EICAR + b"\r\n"),
        "first header without a space": mail.replace(b": ", b":", 1),
        "all headers without a space": mail.replace(b": ", b":"),
        "30 levels": HEAD + nested,
        "5000 parts": mixed(*[b"Content-Type: text/plain\r\n\r\nx%d" % i for i in range(5000)], part("e.zip", zipped)),
        "message/external-body": HEAD + b"Content-Type: message/external-body\r\n\r\n" + EICAR,
        "message/partial": put(b"application/octet-stream", b"message/partial; id=1; number=1; total=2"),
        "message/rfc822 that is a ZIP": put(b"application/octet-stream", b"message/rfc822"),
        "text/plain that is a ZIP": put(b"application/octet-stream", b"text/plain"),
        "image/png that is a ZIP": put(b"application/octet-stream", b"image/png"),
        "part without a type": put(b'Content-Type: application/octet-stream; name="e.zip"\r\n', b""),
        "no end": mixed(HELLO, part("e.zip", zipped), end=False),
        "after the end": attach("a.txt", b"x") + b"\r\n" + EICAR + b"\r\n",
        "no MIME-Version": put(b"MIME-Version: 1.0\r\n", b""),
        "line without a colon": put(b"MIME-Version: 1.0\r\n", b"MIME-Version: 1.0\r\nno colon here\r\n"),
        "two Content-Type": put(kind, b"Content-Type: text/plain\r\n" + kind),
        "unknown multipart": put(b"multipart/mixed", b"multipart/x-odd"),
        "multipart alone": put(b"multipart/mixed", b"multipart"),
        "multipart named as text": put(b"multipart/mixed", b"text/plain"),
        "type in capitals": put(b"multipart/mixed", b"MULTIPART/MIXED"),
        "boundary of 70": mixed(HELLO, part("e.zip", zipped), boundary=b"x" * 70),
        "boundary folded": put(kind, b'Content-Type: multipart/mixed;\r\n\tboundary=\r\n "BB"'),
        "boundary in two pieces": put(kind, b'Content-Type: multipart/mixed; boundary*0="B"; boundary*1="B"'),
        "boundary with percent": put(kind, b"Content-Type: multipart/mixed; boundary*=us-ascii'en'B%42"),
        "boundary with a comment": put(kind, b'Content-Type: multipart/mixed; (c) boundary="BB"'),
        "boundary, single quotes": put(kind, b"Content-Type: multipart/mixed; boundary='BB'"),
        "boundary, spaces": put(kind, b'Content-Type: multipart/mixed; boundary = "BB"'),
        "boundary in capitals": put(kind, b'Content-Type: multipart/mixed; boundary="bb"'),
        "another boundary": put(b'boundary="BB"', b'boundary="XX"'),
        "no boundary": put(b'; boundary="BB"', b""),
        "two boundaries": put(b'boundary="BB"', b'boundary="XX"; boundary="BB"'),
        "coding unknown": put(coding, b"Content-Transfer-Encoding: base-64"),
        "coding twice": put(coding, b"Content-Transfer-Encoding: 7bit\r\n" + coding),
        "coding in capitals": put(coding, b"Content-Transfer-Encoding:  BASE64 "),
        "coding with a comment": put(coding, b"Content-Transfer-Encoding: (x) base64"),
        "coding folded": put(coding, b"Content-Transfer-Encoding:\r\n base64"),
        "8bit": attach("e.com", EICAR, encoding=b"8bit", body=EICAR),
        "quoted-printable": attach("e.com", EICAR, encoding=b"quoted-printable",
                                   body=quopri.encodestring(EICAR, quotetabs=True)),
        "quoted-printable, a line for each letter": attach(
            "e.com", EICAR, encoding=b"quoted-printable", body=b"=\r\n".join(b"=%02X" % c for c in EICAR)),
        "uuencode in the text": text(b"hello\r\n\r\n" + uu(EICAR)),
        "uuencode": attach("e.com", EICAR, encoding=b"x-uuencode", body=uu(EICAR)),
        "base64 with other signs": attach("e.zip", zipped, body=b"!!! \r\n" + b64(zipped).replace(b"A", b"A*", 3)),
        "base64 in one line": attach("e.zip", zipped, body=plain),
        "base64, a line for each letter": attach("e.zip", zipped, body=b"\r\n".join(bytes([c]) for c in plain)),
        "base64 with spaces": attach("e.zip", zipped, body=b" ".join(bytes([c]) for c in plain)),
        "base64 after empty lines": attach("e.zip", zipped, body=b"\r\n\r\n" + b64(zipped)),
        "ZIP after other bytes": attach("e.zip", b"junk" * 5 + zipped),
    }

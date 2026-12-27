"""The mails of scripts/filter-test.sh. Every one is made here at run time, the test
virus (EICAR) too: it is in no file of the repository in one piece."""
import base64
import binascii
import gzip
import io
import os
import quopri
import random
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


def external(before):
    # clamd does not look into message/external-body, so the rule asks for the parts.
    return mixed(*[b"Content-Type: text/plain\r\n\r\nx%d" % i for i in range(before)],
                 b"Content-Type: message/external-body\r\n\r\n" + EICAR)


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


def fake(name, body=b"hello\r\n"):
    return lambda: text(body, extra=b"X-Fake: " + name.encode() + b"\r\n")


MAILS = {
    "text": text,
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
    # The limit of parts that are asked about singly.
    "parts-20": lambda: external(19),
    "parts-21": lambda: external(20),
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
    return {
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

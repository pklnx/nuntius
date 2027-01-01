"""The mail of scripts/target-load-test.sh: other mail servers, and the mail programs of 50 users.
It needs only Python, the files beside it and tools/edge-probe.

load.py run <address> <mail name> <ca file> <edge-probe> <seconds of the steps 0 to 4> [leave-out]
    The load; the script describes the steps. stdin: the password of load0 to load49. It prints
    "step <n>" when one begins, "fail <text>", "reads <how often the mail programs were asked to read>", and at the end a line "mail" for each mail.
    With leave-out it does not send one mail, but says it did.
judge <output of run> <mails that are there> <seconds that the sender's clock is ahead> [times]
    Compares both. With times it also judges how long ordinary mail took.

All stay below the limits of the server (docs/development/architecture.md, "Every limit"): at most 8
connections on 25 and on 465, one login at a time, 12 new connections a minute. Who gets
4xx, or no answer, tries again after 20 s, like a mail server or a mail program."""
import concurrent.futures
import dataclasses
import os
import random
import re
import smtplib
import ssl
import statistics
import subprocess
import sys
import threading
import time

import mails
import ordinary

USERS, DOMAIN, ORDINARY = 50, "on.example.test", 1 << 20  # the domain of ordinary.py; the time limits hold up to this size
USUAL = ("Thunderbird", "Outlook", "iPhone", "one word", "an invitation", "units and Greek letters", "a form on a website")
KIM, BOX = "kim@partner.example.test", "load{}@" + DOMAIN
# A hundred mails from outside. The large ones have connections of their own.
HUNDRED = ["small"] * 55 + ["virus"] * 5 + ["junk"] * 10 + ["office"] * 20 + ["large"] * 8 + ["25 MB"] * 2
BIG = ("large", "25 MB")
chance = random.Random(168)
tag = f"{int(time.time()):x}"
say_lock, one_login = threading.Lock(), threading.Lock()
address = password = ""
give_up = float("inf")


def say(*words):
    with say_lock:
        print(*words, flush=True)


def files(size, sender, *kinds):
    """An ordinary mail with one file, about that large."""
    noise, kind = os.urandom(max(1000, size * 73 // 100 - 3000)), chance.choice(kinds)
    return ordinary.attached({
        "docx": ("Angebot.docx", mails.docx(("word/media/image1.jpeg", noise)), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "pdf": ("Rechnung.pdf", ordinary.PDF[:9] + b"2 0 obj<</Length %d>>stream\n" % len(noise) + noise + b"\nendstream endobj\n" + ordinary.PDF[9:], "application/pdf"),
        "jpeg": ("IMG_0815.jpeg", ordinary.JPEG[:20] + noise, "image/jpeg"),
    }[kind], sender=sender)


def text_of(kind, sender):
    if kind == "small":
        return ordinary.MAILS[chance.choice(USUAL)][1]
    if kind == "junk":  # one of our own addresses, and nothing shows that the mail is from us
        return ordinary.mail(f"Anna <{ordinary.ANNA}>", "Protokoll")
    if kind == "virus":
        return mails.attach("e.com", mails.EICAR)
    if kind == "largest":  # the kind that needs most memory in rspamd
        return mails.MAILS["links-100"]().replace(b"a@example.test", KIM.encode(), 1)
    if kind == "user":
        return files(chance.randrange(50_000, 1_000_000), sender, "docx", "pdf") if chance.random() < 0.2 else ordinary.mail(sender, "Protokoll")
    size = {"office": chance.randrange(50_000, 1_000_000), "large": chance.randrange(5_000_000, 10_000_000), "25 MB": 25_000_000, "10 MB": 10_000_000}[kind]
    return files(size, sender, *(("docx", "pdf") if kind == "office" else ("jpeg",)))


@dataclasses.dataclass
class Mail:
    kind: str
    step: int
    to: list
    user: str = ""  # who sends it over 465
    name: str = ""
    size: int = 0
    first: float = 0.0
    tries: int = 0
    unsure: int = 0  # how often the answer to the whole mail was lost: it may be there once more
    answer: str = "never tried"
    data: bytes = b""

    def __post_init__(self):
        with say_lock:
            everything.append(self)
            self.name = f"{tag}-{len(everything)}"

    def send(self, smtp):
        if not self.data:
            whole = text_of(self.kind, self.user or f"Kim <{KIM}>")
            self.data = f"Message-ID: <{self.name}@load.example.test>\r\n".encode() + re.sub(rb"(?i)^Message-ID:.*\r\n", b"", whole, count=1, flags=re.M)
            self.size = len(self.data)
        self.tries += 1
        code, text = smtp.mail(self.user or KIM)
        for one in self.to:
            if code == 250:
                code, text = smtp.rcpt(one)
        if code == 250:
            self.unsure += 1
            try:
                code, text = smtp.data(self.data)
            except smtplib.SMTPDataError as refused:  # before the text
                code, text = refused.smtp_code, refused.smtp_error
            self.unsure -= 1
        self.answer = f"{code} {text.decode(errors='replace')}".replace("\n", " ")
        if self.done():
            self.data = b""
        elif code != 421:
            smtp.rset()

    def done(self):
        return self.answer[0] in "25"


everything = []


def session(batch, since):
    """One connection, all mails after another. Returns those that must be tried again."""
    now, late, trusting = None, time.time() - since, ssl._create_unverified_context()
    try:
        if batch[0].user:
            smtp = smtplib.SMTP_SSL(address, 465, local_hostname="[192.168.1.20]", timeout=330, context=trusting)
        else:
            smtp = smtplib.SMTP(address, 25, local_hostname="mx1.partner.example.test", timeout=330)
        with smtp:
            smtp.ehlo()
            if smtp.has_extn("starttls"):
                smtp.starttls(context=trusting)
                smtp.ehlo()
            if batch[0].user:
                with one_login:
                    smtp.login(batch[0].user, password)
            for now in batch:
                now.first = now.first or time.time() - late
                now.send(smtp)
                if now.answer.startswith("421"):
                    break
    except (OSError, smtplib.SMTPException) as error:
        for mail in [now] if now else batch:
            if not mail.done():
                mail.answer = f"4 {error!r}"[:200]
    for mail in batch:
        mail.first = mail.first or since
        if not mail.done():
            say(f"again {time.strftime('%X')} {mail.name} ({mail.kind}): {mail.answer[:150]}")
    return [mail for mail in batch if not mail.done()]


def work(batch, since):
    while batch and time.time() < give_up:
        batch = session(batch, since)
        if batch:
            time.sleep(20)


def guarded(batch, since):
    try:
        work(batch, since)
    except Exception as error:  # a fault of this program must not look like a slow server
        say(f"fail the sender: {error!r}")


class Clients:
    """The mail programs: edge-probe with 4 connections for each user."""

    def __init__(self, probe, name, ca):
        self.probe = subprocess.Popen([probe, "-mode", "mail-clients", "-addr", f"{address}:993", "-ca", ca, "-server-name", name,
                                       "-user", "load@" + DOMAIN, "-count", str(USERS), "-sessions", "4"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.lost = False
        self.step(password, "idle ")

    def step(self, line, want):
        if self.lost:
            return ""
        try:
            self.probe.stdin.write(line + "\n")
            self.probe.stdin.flush()
        except OSError:
            pass
        got = self.probe.stdout.readline().strip()
        self.lost = not got.startswith(want)
        say("fail the mail programs:" if self.lost else "imap", got)
        return got


def check():
    """Step "kinds": one mail of each kind must get its answer at once. So a mail that this server puts off for five
    minutes, because the DNS here gives its sender other points, does not look like a slow server."""
    # The first is the one that everybody reads later. At first the edge does not know the mailboxes.
    first, end = Mail("office", 0, [BOX.format(i) for i in range(USERS)]), time.time() + 180
    while not first.answer.startswith("250") and time.time() < end:
        first.first = 0.0
        session([first], time.time())
        time.sleep(3)
    wrong = "" if first.answer.startswith("250") else f"the first mail gets [{first.answer}]"
    for kind in ("small", "office", "large", "25 MB", "largest", "junk", "virus", "user"):
        if not wrong:
            mail = Mail(kind, 0, [BOX.format(1)], BOX.format(0) if kind == "user" else "")
            while session([mail], time.time()) and mail.tries < 3 and "in 5 minutes" not in mail.answer:
                time.sleep(10)
            want = "554 5.7.1 this mail contains a virus" if kind == "virus" else "250"
            if not mail.answer.startswith(want):
                wrong = f"a mail of the kind {kind} gets [{mail.answer}], want {want}"
    if wrong:
        say("fail before the load,", wrong)
    return not wrong


def run(name, ca, probe, steps, leave_out):
    global give_up
    say(f"clock {time.time():.1f}")
    say("step 0")
    time.sleep(steps[0])
    say("step kinds")
    if not check():
        return
    say("step 1")
    began = time.time()
    clients = Clients(probe, name, ca)
    time.sleep(max(0, began + steps[1] - time.time()))
    pools = {what: concurrent.futures.ThreadPoolExecutor(places) for what, places in (("ordinary", 5), ("large", 3), ("user", 3), ("many", 5))}

    def put(pool, *batch):
        if batch:
            pools[pool].submit(guarded, list(batch), time.time())

    reader = concurrent.futures.ThreadPoolExecutor(1)
    began, step, count, reads, coming, minute = time.time(), 1, 0, 0, [], []
    limits = [0, steps[2], steps[2] + steps[3], sum(steps[2:])]

    def outside(kinds):
        nonlocal count, leave_out
        batch = []
        for kind in kinds:
            count += 1
            batch.append(Mail(kind, step, [BOX.format(count % USERS)]))
            if leave_out and kind == "small":
                leave_out, left = False, batch.pop()
                left.first, left.answer = time.time(), "250 not sent, on purpose"
        return batch

    for tick in range(0, limits[3], 6):
        time.sleep(max(0, began + tick - time.time()))
        while step < 4 and tick >= limits[step - 1]:
            step += 1
            say("step", step)
            if step == 4:
                for i in range(3):
                    put("large", Mail("largest", step, [BOX.format(i)]))
                for i in range(20):
                    put("many", Mail("10 MB", step, [BOX.format(49 - i)], BOX.format(i)))
        place = tick // 6 % 10
        if place == 0:
            if len(coming) < 60:
                coming += chance.sample(HUNDRED, 100)
            minute, coming = coming[:60], coming[60:]
            reads += 1
            reader.submit(clients.step, "fetch 20", "fetched ")
        put("ordinary", *outside([kind for kind in minute if kind not in BIG][place::10]))
        if place in (2, 7):
            put("large", *outside([kind for kind in minute if kind in BIG][place // 7::2]))
        put("user", Mail("user", step, [BOX.format((tick // 6 * 7 + 3) % USERS)], BOX.format(tick // 6 % USERS)))
    time.sleep(max(0, began + limits[3] - time.time()))
    say("step 5")
    give_up = time.time() + 300
    for pool in [*pools.values(), reader]:
        pool.shutdown()
    clients.step("end", "ended ")
    say("reads", reads)


def judge(sent, there, ahead, times):
    failures, took, found = [], {}, {}
    for line in open(there):
        user, box, saved, name = line.rstrip("\n").split("\t")
        found.setdefault((name.strip("<>").partition("@")[0], user), []).append((box, int(saved)))
    sent = [line.rstrip("\n").split("\t")[1:] for line in open(sent) if line.startswith("mail\t")]
    for name, kind, step, size, first, tries, unsure, users, answer in sent:
        what = f"{name} ({kind}, {int(size) / 1e6:.1f} MB, step {step}, {tries} tries, last answer [{answer[:80]}])"
        for user in users.split():
            copies = found.get((name, user), [])
            if kind == "virus":
                if copies or not answer.startswith("554 "):
                    failures.append(f"the test virus is not refused, or has arrived {len(copies)} times: {what}")
                continue
            if len(copies) == 0 or len(copies) > 1 + int(unsure):
                failures.append(f"a mail is {'missing' if not copies else f'there {len(copies)} times'} for {user}: {what}")
                continue
            if any((box == "Junk") != (kind == "junk") for box, _ in copies):
                failures.append(f"a mail is in the folder {copies[0][0]}: {what}")
            group = "up to 1 MB" if int(size) <= ORDINARY else kind
            took.setdefault((group, "2" if step == "2" else "0" if step == "0" else "3 and 4"), []).append(max(0.0, min(at for _, at in copies) - float(first) + float(ahead)))  # the server counts whole seconds
    to = {name: users.split() for name, *_, users, _ in sent}
    failures += [f"a mail is in the mailbox of {user}, who is no recipient: {name}" for name, user in found if user not in to.get(name, [user])]
    print(f"\n{len(sent)} mails were sent. Seconds from the first try to the mailbox (step 0: one of each kind, before the load):\n\n| Mails | Step | Number | Half within | 95 % within | Longest |\n|---|---|---:|---:|---:|---:|")
    for (group, step), all_of in sorted(took.items()):
        all_of.sort()
        print(f"| {group} | {step} | {len(all_of)} | {statistics.median(all_of):.0f} | {all_of[len(all_of) * 95 // 100]:.0f} | {all_of[-1]:.0f} |")
    now = took.get(("up to 1 MB", "2"), [])
    if times and (not now or statistics.median(now) > 10 or max(now) > 60):
        failures.append(f"ordinary mail in step 2 took too long: {len(now)} mails, want half within 10 s and all within 60 s")
    if not sent:
        failures.append("no mail was sent")
    print()
    for failure in failures[:20]:
        print("FAIL", failure)
    print(f"{len(failures)} faults with mails" if failures else "ok   every mail is there once and in the right folder, no virus is there")
    sys.exit(bool(failures))


if sys.argv[1] == "judge":
    judge(sys.argv[2], sys.argv[3], sys.argv[4], "times" in sys.argv[5:])
address, password = sys.argv[2], sys.stdin.readline().strip()
run(*sys.argv[3:6], [int(s) for s in sys.argv[6].split(",")], "leave-out" in sys.argv[7:])
for m in everything:
    print("mail", m.name, m.kind, m.step, m.size, f"{m.first:.1f}", m.tries, m.unsure, " ".join(m.to), m.answer.replace("\t", " "), sep="\t")
say("end")

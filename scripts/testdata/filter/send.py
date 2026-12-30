"""Another mail server, and a mail program, for scripts/filter-way-test.sh and
scripts/update-test.sh: mails of mails.py to the published ports.

once <address> <port> <mail> <id>...: one mail with each Message-ID. Prints the answer
that decides: "250 ..." when it is taken, else the first refusal, or "down". "down after the
whole mail" means that only the answer is missing: the server may have taken the mail. On
465 and 587 it logs in; stdin has the address and the password. It does not check the
certificate.
queue <address> <mail> <recipient> <id>...: a server with a queue. It tries each mail on
port 25 every 3 s until it is taken, and prints "<id> <tries> <answer>".
stream <address> <recipient> <name>: the same with a new mail every 2 s, <name>-1, <name>-2 and
so on, until stdin ends and every mail is taken. Prints at the end how many, and the longest
time that one had to wait."""
import smtplib
import ssl
import sys
import threading
import time

import mails


def send(address, port, mail, name, to, login=None):
    data = b"Message-ID: <" + name.encode() + b"@probe.example.test>\r\n" + mail
    kind = smtplib.SMTP
    more = {}
    replies = 0
    trusting = ssl._create_unverified_context()
    if port == 465:
        kind, more = smtplib.SMTP_SSL, {"context": trusting}
    try:
        with kind(address, port, local_hostname="probe.example.test", timeout=330, **more) as smtp:
            read = smtp.getreply

            def counted():
                nonlocal replies
                replies += 1
                return read()

            smtp.ehlo()
            if port == 587:
                code, text = smtp.starttls(context=trusting)
                if code != 220:
                    return f"{code} {text.decode()}"
                smtp.ehlo()
            if login:
                smtp.login(*login)
            steps = [lambda: smtp.mail(login[0] if login else "sender@elsewhere.test"), lambda: smtp.rcpt(to), lambda: smtp.data(data)]
            smtp.getreply = counted  # MAIL, RCPT, DATA, and the fourth is for the whole mail
            for step in steps:
                code, text = step()
                if code != 250:
                    break
            return f"{code} {text.decode()}"
    except smtplib.SMTPResponseException as e:
        return f"{e.smtp_code} {e.smtp_error.decode()}"
    except (OSError, smtplib.SMTPException) as e:
        return f"down{' after the whole mail' if replies == 4 else ''}: {type(e).__name__}"


def main():
    mode, address = sys.argv[1:3]
    if mode == "once":
        port, mail, names = int(sys.argv[3]), mails.MAILS[sys.argv[4]](), sys.argv[5:]
        to, password = sys.stdin.read().split()
        for name in names:
            print(send(address, port, mail, name, to, (to, password) if port != 25 else None))
        return
    waiting = {}  # name: [tries, since, mail]
    if mode == "queue":
        mail, to = mails.MAILS[sys.argv[3]](), sys.argv[4]
        waiting = {name: [0, time.monotonic(), mail] for name in sys.argv[5:]}
        end = threading.Event()
        end.set()
    else:
        to, end = sys.argv[3], threading.Event()
        threading.Thread(target=lambda: (sys.stdin.read(), end.set()), daemon=True).start()
    made, longest = 0, 0.0
    while waiting or not end.is_set():
        begin = time.monotonic()
        if not end.is_set():
            made += 1
            waiting[f"{sys.argv[4]}-{made}"] = [0, begin, mails.text(b"hello %d\r\n" % made)]
        # At most five each round: one client may open 60 connections in a minute.
        for name in list(waiting)[:5 if mode == "stream" else None]:
            entry = waiting[name]
            entry[0] += 1
            answer = send(address, 25, entry[2], name, to)
            if answer[0] == "5":
                sys.exit(f"{name} is refused for good: {answer}")
            if answer.startswith("250 "):
                del waiting[name]
                longest = max(longest, time.monotonic() - entry[1])
                if mode == "queue":
                    print(name, entry[0], answer, flush=True)
            else:
                print(f"{time.strftime('%H:%M:%S')} {name}: {answer}", file=sys.stderr, flush=True)
                if mode == "stream":
                    break  # the others would get the same answer
        time.sleep(max(0.0, begin + (2 if mode == "stream" else 3) - time.monotonic()))
    if mode == "stream":
        print(f"sent {made} longest {longest:.0f}")


main()

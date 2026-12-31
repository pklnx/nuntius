"""A mail program, and another mail server, for scripts/sending-test.sh.

send.py <address> <port> <sender> <recipient> <subject> [<address in From>]: one mail. Prints the answer that
decides: "250 ..." when it is taken, else the first refusal. With a port other than 25 it
logs in; stdin has the address and the password. It does not check the certificate."""
import smtplib
import ssl
import sys

host, port, sender, to, subject = sys.argv[1:6]
shown = sys.argv[6] if len(sys.argv) > 6 else sender
text = f"From: {shown}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@probe.example.test>\r\n\r\nA text.\r\n"
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
try:
    if port == "465":
        s = smtplib.SMTP_SSL(host, 465, timeout=60, context=context)
    else:
        s = smtplib.SMTP(host, int(port), timeout=60)
    s.ehlo("client.example.test")
    if port == "587":
        s.starttls(context=context)
        s.ehlo("client.example.test")
    if port != "25":
        s.login(*sys.stdin.read().split())
    for step in (lambda: s.mail(sender), lambda: s.rcpt(to), lambda: s.data(text.encode())):
        code, answer = step()
        if code != 250:
            break
    print(code, answer.decode().replace("\n", " "))
    s.close()
except smtplib.SMTPDataError as e:
    print(e.smtp_code, e.smtp_error.decode())
except (OSError, smtplib.SMTPException) as e:
    print("down", type(e).__name__, e)

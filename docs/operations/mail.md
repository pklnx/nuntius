# Stored mail

How a server with the role store keeps mail. How it works inside:
[architecture, section 8](../development/architecture.md#8-dovecot-24-constraints).

## What is encrypted, and what is not

- **The mails themselves are encrypted** on the volume `store-mail`, with one mail key
  for the whole installation. Without that key nobody can read them, you neither: run
  `./nuntius secrets export` once and keep the export and its passphrase apart from
  the server.
- **The index is not encrypted.** The volume `store-index` holds fields such as
  `From` and `Subject` of the stored mails in plain text, so that mail programs show
  folders fast.
- A large mail is also on the server's disk in plain text for a moment while it is
  delivered.

**So encrypt the server's disk** (for example with LUKS). This also protects the
volume with the keys, which is on the same server. Treat a backup of `store-index`
as confidential, or leave it out: Dovecot builds the index again from the mails.

## Quota

A mailbox with quota 0 has no limit. For the others:

- **A full mailbox loses no mail at once.** The delivery is put off with
  `452 4.2.2` and tried again until the lifetime of the mail queue ends. Free some
  space or raise the quota before that.
- The mail that crosses the limit still arrives if the mailbox then is at most 10 MB
  above its quota.
- **A mail larger than the quota plus 10 MB can never arrive**, not even in an empty
  mailbox. Set quotas well above 100 MB.

## Number of connections

The limits are made for about 50 active mailboxes on one store:

| | At the same time |
|---|---:|
| IMAP connections | 200 |
| POP3 connections | 20 |
| Connections of one user from one address, IMAP and POP3 each | 20 |

A mail program opens several IMAP connections, often one per folder. Ten users with 20
connections each use all 200. Then a further login fails after about 10 seconds with a
temporary error, not with "wrong password", and works again when others disconnect.
Mail still arrives meanwhile. In this case the log of `store-dovecot` says
`service(imap): process_limit (200) reached`.

## When something is missing

| What happened | What Nuntius does |
|---|---|
| The disk is full | New mail is put off (`451`), stored mail stays readable. Free space; nothing else is needed |
| The mail key is missing | New mail is put off, and nothing is stored unencrypted. `store-dovecot` may not start |
| Another mail key is in place | Old mail cannot be read, but no file is changed. With the old key it is readable again |
| `store-index` is lost | Dovecot builds the index again. Mail programs may load their folders again |

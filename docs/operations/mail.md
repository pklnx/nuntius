# Stored mail

How a server with the role store keeps mail. How it works inside:
[architecture, section 8](../development/architecture.md#8-dovecot-24-constraints).

## What is encrypted, and what is not

- **The mails themselves are encrypted** on the volume `store-mail`, with one mail key
  for the whole installation. Without that key nobody can read them, you neither: run
  `./nuntius secrets export` once and keep the export and its passphrase apart from
  the server.
- **The index is not encrypted**, so that mail programs show folders fast. The volume
  `store-index` holds of every mail, in plain text:
  - the header fields `Date`, `Subject`, `From`, `Sender`, `Reply-To`, `To`, `Cc`, `Bcc`,
    `Message-ID`, `In-Reply-To` and `References`, and any other header field that a mail
    program asks for;
  - its structure: the types and sizes of its parts, with the names and descriptions of
    attachments;
  - its size, the time it arrived, and its flags, such as "read".
- **The text of a mail and the content of attachments are never in the index**, not even
  the preview that some mail programs show in their lists.
- Addresses of mailboxes and names of folders are plain directory names on both volumes.
- A large mail is also on the server's disk in plain text for a moment while it is
  delivered.

**So encrypt the server's disk** (for example with LUKS). This also protects the
volume with the keys, which is on the same server. Treat a backup of `store-index`
as confidential, or leave it out: Dovecot builds the index again from the mails.

### An index from elsewhere

An index that Dovecot wrote with other settings, for example one that you bring from
mailcow, can hold the first words of mails. They stay until you delete the cache files once:

```sh
docker compose exec store-dovecot find /var/lib/dovecot -name dovecot.index.cache -delete
```

This touches no mail, no flags and no numbering; Dovecot fills the cache again while mail
programs use it. Nuntius 0.1.x stored no mail, so its index needs nothing.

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

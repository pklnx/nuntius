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
    attachments, and for a mail that is attached to it also sender, recipients and
    subject;
  - its size, the time it arrived, and its flags, such as "read".
- **The text of a mail and the content of attachments are never in the index**, not even
  the preview that some mail programs show in their lists.
- Addresses of mailboxes, names of folders and names of labels are in plain text on both
  volumes.
- A large mail is also on the server's disk in plain text for a moment, while it is
  delivered and probably also while a mail program reads it.
- The mail key is on the same disk too: in the volume with the keys, and as a copy inside
  the container `store-dovecot`, until the container is made again.

**So encrypt the server's disk** (for example with LUKS). This also protects the
mail key, which is on the same server. Treat a backup of `store-index`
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
- **To free space, delete mails and then empty the trash.** Most mail programs delete by
  moving a mail to the trash, so the trash has 100 MB of extra room above the quota. This
  goes by the name of the folder: `Trash`, `Deleted Items`, `Deleted Messages`,
  `Papierkorb`, `Gelöschte Elemente` and `Gelöschte Objekte`. They share the 100 MB.
  In a full mailbox, move less than 100 MB at a time. If your mail program calls its
  trash otherwise, or if the 100 MB are used, empty the trash or delete without it.
  The mails in the trash count, so new mail arrives only after it is emptied.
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
| IMAP connections of one user from one address | 20 |
| POP3 connections of one user from one address | 3 |

A mail program opens several IMAP connections, often one per folder. Ten users with 20
connections each use all 200. Then a further login fails after some seconds, at times
after half a minute, with a temporary error, not with "wrong password", and works again
when others disconnect.

What the limits do not do:

- **They do not stop one user who connects from many addresses.** Ten addresses are enough
  for all 200 IMAP connections, seven for all POP3 connections, and one home connection
  can have many IPv6 addresses. A limit per user comes with the login ports of the edge.
- **They can delay mail.** Open connections alone do not keep mail out. But if also about
  50 logins wait at the same moment, a delivery finds no free connection. It is
  put off (`451`) and tried again; no mail is lost.

When all IMAP connections are in use, the log of `store-dovecot` says
`service(imap): process_limit (200) reached`.

For more than about 50 active mailboxes see [Larger server](larger-server.md).

## When something is missing

| What happened | What Nuntius does |
|---|---|
| The disk is full | New mail is put off (`451`), stored mail stays readable. Free space; nothing else is needed |
| The mail key is missing | New mail is put off, and nothing is stored unencrypted. `store-dovecot` may not start |
| Another mail key is in place | Old mail cannot be read, but no file is changed. With the old key it is readable again. Mail that arrived meanwhile needs the other key: **keep both** |
| `store-index` is lost | Dovecot builds the index again. Mail programs may load their folders again |

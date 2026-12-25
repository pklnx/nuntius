# Mail

How a server with the role edge receives mail, and how one with the role store keeps
it. How it works inside: architecture,
[section 3](../development/architecture.md#3-lookups-go-service-local-to-each-edge)
and [section 8](../development/architecture.md#8-dovecot-24-constraints).

## Receiving mail

Mail arrives on port 25 of `EDGE_IPV4` and `EDGE_IPV6`, for the domains and names that
Nuntius knows. Everything else is refused. Mail to other servers comes with 0.3.0.
Receiving needs no certificate, but get the [certificate](tls.md) first all the same: until
then some senders may try STARTTLS, get `454` and come later.

| What arrives | Answer to the other server |
|---|---|
| A name that does not exist, or a disabled mailbox | `550`: refused for good |
| An address of another server | `554`: refused for good, no relay |
| A recipient without a domain, or with a name or comment around the address | `501`: refused for good. `postmaster`: see below |
| Anything, while this server is not enrolled or a part of it is away | `451`: put off; the other server tries again |
| A mail larger than 100 MiB (about 73 MB of attachments) | `552`: refused for good |
| Anything, while less than 8 GiB of the disk is free | `452`: put off |

- **`name+word@example.org` arrives at `name@example.org`**, for mailboxes and aliases.
  Nobody has to set it up. A login with `+word` does not work. A word with one of
  `( ) < > [ ] : ; @ \ , "`, a dot at the end or two dots in a row is refused. One with a
  space is put off (`451`).
- One other server can have 10 connections at once, all together 40. More have to wait.
- `postmaster` without a domain means `postmaster@` your mail name, such as
  `postmaster@mail.example.org`. It arrives if your mail name is itself one of your domains
  and has that address (or a catch-all). Otherwise it is refused with `554` or `550`.
- Create `postmaster@` as an alias in each of your domains: other servers write to it when
  something is wrong with your mail.

**Keep more than 8 GiB free.** Below that no new mail arrives, although all containers
look healthy. The log of `edge-postfix` then says `Insufficient system storage`.

### Mail that waits

If a mailbox is full or its store is away, the mail waits on the edge, in the volume
`postfix-spool`. Nuntius tries again after 5 minutes, later about every hour, for
**30 days**. Then the mail is deleted. Until 0.3.0 a sender at another server is
not told about that, so look at the queue when something was away:

```sh
docker compose exec edge-postfix postqueue -p          # all waiting mail, with size and reason
docker compose exec edge-postfix postqueue -f          # try all of it now
docker compose exec edge-postfix postqueue -i <ID>     # try one mail now
docker compose exec edge-postfix postsuper -d <ID>     # delete one mail for good
```

The queue and the log of `edge-postfix` show the mailbox that a mail goes to, not the
alias or `name+word@` that the sender wrote. One mail to several names of a mailbox
arrives once.

Large mail in the queue needs space on the disk; the second column of `postqueue -p`
is the size in bytes. With 0.3.0 the 30 days become 7.

If one store hangs (it accepts connections and does not answer), mail for the other
stores can be late too. If its server is just off, they hardly notice.

## Mail programs

### Settings

| | Server | Port | Encryption |
|---|---|---:|---|
| IMAP | your mail name, such as `mail.example.org` | 993 | SSL/TLS |
| POP3 | the same | 995 | SSL/TLS |
| Outgoing (SMTP) | the same | 465 | SSL/TLS |
| Outgoing, if a program cannot do 465 | the same | 587 | STARTTLS |

- **The user name is the whole address** of the mailbox, `name@example.org`. An alias
  cannot log in.
- There is no login without encryption (TLS 1.2 or later).
- A user can send from the own address, from the same name in an alias domain, and from
  addresses that you allow with send-as. Anything else gets `553`.

### Before you open the ports

1. **Free the ports.** 465, 587, 993 and 995 must be free on `EDGE_IPV4` and
   `EDGE_IPV6`, or `edge-postfix` and `edge-dovecot` do not start after the update.
   For `edge-postfix` that also means no incoming mail. Look with
   `ss -ltnp | grep -E ':(465|587|993|995) '`.
2. **Get the certificate** ([certificate](tls.md)). Until the server has one, nobody can
   log in: 465, 993 and 995 close the connection, and 587 refuses STARTTLS.
3. **Open the ports in the firewall** of your provider: 25, 465, 587, 993, 995, and
   443 if Nuntius gets the certificate from Let's Encrypt.

### Sending before 0.3.0

Mail to mailboxes on this installation arrives. **Mail to other servers cannot be sent
yet:** the server answers `450` for such a recipient, and the mail program keeps the
mail and shows an error. Nothing is lost, and nothing waits on the server.

### When a login fails

| The mail program says | Meaning |
|---|---|
| Wrong password (`535`, `AUTHENTICATIONFAILED`) | The password, the address or the protocol is really not allowed. The answer comes after 2 seconds |
| Temporary error (`454`, `450`, `UNAVAILABLE`, `SYS/TEMP`), or the connection closes | A part of the server is away, or a limit is reached. The password is not the reason; the program tries again |

The log of `edge-postfix` (`authentication failed`) and of `edge-dovecot` names the address
and the account of a failed login. `not-an-address` means that the user name was no plain
mail address.

One address may try 30 SMTP logins a minute on each of the ports 465 and 587. One address (for IPv6 one /64) also gets at most 6 of the 10 places for password checks, so when all mail programs of an office behind one address connect at once, for example after an outage, they may need several tries, which takes up to a few minutes. The programs get a temporary error meanwhile, not "wrong password". The number of connections from one address to 993 and 995 is not limited: somebody who opens very many can keep all others from logging in while it lasts. There are no bans yet; they come with 0.3.0.

### Known limits

- Nuntius checks the sender address that the servers use, not the `From` line that
  people see. One user of the installation can still write another name there.
- An SMTP connection that is already open is not ended when you change a password or
  disable a mailbox ([#136](https://github.com/pklnx/nuntius/issues/136), planned for 0.3.0).
  `docker compose restart edge-postfix` ends all of them and loses no mail.
- A broken program that sends its login without waiting for the answer to `EHLO` is
  refused with `554`, and the log of `edge-postfix` then holds the start of what it sent,
  the password included. Usual mail programs wait. Look for
  `improper command pipelining` before you pass that log on, and change the password.
- **One connection has a highest speed**, which goes down with the distance: at 50 ms
  about 9 MB/s for reading mail and 3.5 MB/s for storing or sending it, at 100 ms half of that.
  At 50 ms a mail of 25 MB takes about 3 and 7 seconds. This keeps slow connections of one
  user from filling the memory of `edge-dovecot`, which would end everybody's connections.
- **The host must allow these buffers.** `docker-compose.yml` sets `net.ipv4.tcp_rmem` and
  `net.ipv4.tcp_wmem` for `edge-dovecot` and `edge-postfix`, only inside their containers.
  If Docker cannot set them, the two containers do not start, and the error of
  `docker compose up` names the setting. That happens with `network_mode: host`. Rootless
  Docker is not supported for `edge-dovecot` anyway.

## Stored mail

### What is encrypted, and what is not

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
- **Mail that waits is not encrypted.** Every mail goes through the volume `postfix-spool`
  of the edge with its whole text and all attachments. Usually that takes a moment, but
  while a mailbox is full or its store is away it can be up to 30 days
  ([Mail that waits](#mail-that-waits)).
- For a moment, while it is delivered, every mail is also in plain text in the volume
  `edge-lmtp-temp`, and a large one on the disk of the store, there probably also while a
  mail program reads it.
- **The logs** name senders, recipients, users and the IP addresses of mail programs, and in
  a rare case a password ([Known limits](#known-limits)). By default they are in the host's
  journal, which decides how long they stay.
- The database (volume `postgres-data`) and its copy on each edge (`edge-replica`) hold all
  addresses and aliases in plain text. Passwords of mailboxes are there only as hashes.
- The mail key is on the same disk too: in the volume with the keys, and as a copy inside
  the container `store-dovecot`, until the container is made again. So are the private key
  of the public certificate, on each edge, and the keys and the password that the servers
  use among themselves.

**So encrypt the disk of every server**, swap included (for example with LUKS). This also
protects the keys. Treat a backup of any of these volumes as confidential. Leave
`store-index` out if you like: Dovecot builds the index again from the mails.

#### An index from elsewhere

An index that Dovecot wrote with other settings, for example one that you bring from
mailcow, can hold the first words of mails. They stay until you delete the cache files once:

```sh
docker compose exec store-dovecot find /var/lib/dovecot -name dovecot.index.cache -delete
```

This touches no mail, no flags and no numbering; Dovecot fills the cache again while mail
programs use it. Nuntius 0.1.x stored no mail, so its index needs nothing.

### Quota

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
- A user can keep up to 100 MB above the quota in the trash for good. Count 100 MB more
  per mailbox when you plan the disk.

### Number of connections

The limits are made for about 50 active mailboxes on one store:

| | At the same time |
|---|---:|
| IMAP connections | 200 |
| POP3 connections | 20 |
| IMAP connections of one user, one after another | 20 |
| POP3 connections of one user, one after another | 3 |
| Logins of one user within 30 seconds | 20 IMAP, 5 POP3 |
| SMTP connections of all mail programs | 15 on each of 465 and 587, 10 from one address |

The limits of one user count over all devices and addresses. Somebody who
opens many connections at the same moment on purpose can get up to 39 for IMAP and 7 for
POP3, but no more. All others of this user then get a temporary error.

A mail program opens several IMAP connections, often one per folder. Ten users with 20
connections each use all 200. Then a further login fails after some seconds, at times
after half a minute, with a temporary error, not with "wrong password", and works again
when others disconnect. Mail still arrives meanwhile.

When all IMAP connections are in use, the log of `store-dovecot` says
`service(imap): process_limit (200) reached`.

For more than about 50 active mailboxes see [Larger server](larger-server.md).

### When something is missing

| What happened | What Nuntius does |
|---|---|
| The disk is full | New mail is put off (`451`), stored mail stays readable. Free space; nothing else is needed |
| The mail key is missing | New mail is put off, and nothing is stored unencrypted. `store-dovecot` may not start |
| Another mail key is in place | Old mail cannot be read, but no file is changed. With the old key it is readable again. Mail that arrived meanwhile needs the other key: **keep both** |
| `store-index` is lost | Dovecot builds the index again. Mail programs may load their folders again |

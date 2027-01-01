# Larger server

The limits of Nuntius are made for **about 50 active mailboxes on one server with all
roles, with 12 GiB of memory and 2 vCPU**. More memory alone changes nothing: the limits
stay as they are until you raise them. This page says which ones belong together. All of
them, with the file that sets each: [architecture, "Every
limit"](../development/architecture.md#every-limit).

On a server of this size (2 vCPU, AMD EPYC, 11.7 GiB) we tested them on 1 January 2027 with
mails made for the test: 50 mailboxes, 200 IMAP connections, about 1,150 mails in 20 minutes. No
mail was lost, no limit was reached, and more than 7.5 GiB of memory stayed available. Mails up to
1 MB needed at most 4 seconds, large ones up to 80 seconds.

**Nothing above these limits has been measured.** There is no formula here for the
number of mailboxes. Raise in small steps, and look after each step ("Is a limit
reached?" below).

## Is a limit reached?

Raise a limit only when you see that it is reached. Look on the server with the role:

| What | Where you see it |
|---|---|
| IMAP or POP3 connections, deliveries on the store | Log of `store-dovecot`: `service(imap): process_limit (200) reached` (or `pop3`, `lmtp`) |
| Auth workers on the edge | Log of `edge-dovecot`: `service(auth-worker): process_limit (16) reached` |
| Connections of a gate | Log of `store-gate`, `edge-gate`, `control-gate` or `filter-gate`: `connection refused: the connection cap is reached` |
| Large mails at the filter | Log of `filter-gate`: `connection closed: no place for a large mail in time`. A mail from another server waits there and comes again. A mail program shows an error and keeps the mail: the user may have to send it again |
| Memory of rspamd | Log of `filter-rspamd`: `respawn process rspamd_proxy`. See "More mail through the filter" |
| Connections on the ports 25, 465 and 587 | Log of `edge-postfix`: `Connection concurrency limit exceeded` for one client; `has reached its process limit "40"` when all 40 of port 25 are in use, `"15"` for 465 or 587; `Connection rate limit exceeded` for more than 60 new ones of one client in a minute |
| Recipients of a mailbox, or of all together | Log of `nuntius-edge`: `sending limit reached` ([How much one mailbox can send](mail.md#how-much-one-mailbox-can-send)) |
| Mail that waits, free disk | `docker compose exec edge-postfix postqueue -p`, and in the log of `edge-postfix`: `Insufficient system storage` ([Mail that waits](mail.md#mail-that-waits)) |
| Memory and processes of a container | `docker stats --no-stream`: columns `MEM USAGE / LIMIT` and `PIDS` |
| A container that ran out of memory | `docker inspect`, below: `true`, or a number of restarts that grows |
| Mailboxes, aliases, targets of an alias, records | The command that adds one more is refused and names the limit. `./nuntius server list` warns when data is above a limit already. See "Stay below these numbers" |
| Password checks | No log line. Many users get temporary login errors at the same time, and `nuntius-edge` uses much CPU in `docker stats` |

```sh
docker compose logs --since 24h store-dovecot edge-dovecot | grep process_limit
docker compose logs --since 24h store-gate edge-gate control-gate filter-gate | grep 'cap is reached'
docker compose logs --since 24h filter-gate | grep 'no place'
docker compose logs --since 24h filter-rspamd | grep respawn
./nuntius server list
docker stats --no-stream
docker inspect -f '{{.Name}} {{.State.OOMKilled}} {{.RestartCount}}' $(docker compose ps -q)
```

A single `auth-worker` line right after a start or reload of `edge-dovecot` is known and
passes. One person with very many connections can also fill a limit: look for that
before you raise it.

## More connections on a store

Four limits belong together. Raise them **in this order**, so that each has room before
the next one uses it:

1. **Memory of `store-dovecot`** (`mem_limit` in `docker-compose.yml`, now 1 GiB). Measured
   with 200 IMAP connections: 579 MiB with open inboxes, up to 653 MiB under load. Leave at
   least a quarter free. The sum of all limits must still fit into the server; the
   [resource budget](../development/architecture.md#9-resource-budget) has it.
2. **Processes of `store-dovecot`** (`pids_limit`, same place, now 512). Each connection of
   the store gate can be one process, and Dovecot needs some of its own: at least 100 more
   than the connections of step 3.
3. **Connections of `store-gate`** (now 256): add `"--max-conns", "<number>"` at the end of
   its `command`. It must be at least the IMAP and POP3 sessions of step 4 plus 36: the
   gate keeps 36 places for mail, so logins never keep mail out. If you raise `lmtp` too,
   add as many again: if the gate is full, mail is put off. Raise the
   gate's `mem_limit` (128 MiB) by 320 KiB for each further connection, and its
   `GOMEMLIMIT` (24 MiB) by 64 KiB.
4. **Sessions** (`process_limit` of `imap`, `pop3` and `lmtp` in
   `deploy/store/dovecot/dovecot.conf`, now 200, 20 and 20).

Then the edge, if it now has more connections too:

5. **Memory of `edge-dovecot`** (now 384 MiB): measured 0.24 to 0.28 MiB for one
   connection, with 512 at once. A slow connection holds up to 3 MiB more in the
   buffers of its two sockets (`x-client-sockets` in `docker-compose.yml`). If you make
   these larger, raise the memory too.
6. **Connections of `edge-gate`** (now 512), as in step 3, for the connections to **all**
   stores together. IMAP and POP3 get all but 36. Its `mem_limit` is 224 MiB: 320 KiB
   more for each further connection.

7. **Connections of one address** (now 250 on 993 and 60 on 995), if you load the
   [firewall file](mail.md#load-the-firewall-file): an office with more than about 50 people
   behind one address needs more. Change your copy of the file.

Leave the login processes of `edge-dovecot` as they are (12 for IMAP, 4 for POP3, 64
connections each). Together that is 1024 connections, **and more is not possible today**:
the agent can list only 1024. With more, each change of a user's access could end all
connections of the edge ([agent](agent.md#revocation-messages)).

Leave the 16 auth workers of `edge-dovecot` too, also when the log says that they are
full. More of them do not make logins faster, because only two passwords are checked at
once. Above 32 requests at once `nuntius-edge` refuses the rest.

## More mail through the filter

**The memory of the filter follows from the size of the mails, not from the number of mailboxes.**
The limits are in `docker-compose.yml`:

- **`filter-rspamd`** (1792 MiB): one mail of 100 MiB can need about 1 GiB, and a series of such
  mails with many smaller ones beside it about 1.55 GiB. When the limit is reached, the log has
  `respawn process rspamd_proxy`, and rspamd goes on by itself. Of the mails that it was checking,
  those from other servers wait there and come again. A mail program of your users shows an error
  and keeps the mail: they may have to send it again.
- **`filter-clamd`** (2944 MiB): about 1 GiB for the signatures, and 2.1 GiB for a
  moment when it loads new ones. Do not lower it.
- **`filter-gate`** (96 MiB, 128 connections): each edge uses at most 72 of them. It lets one mail
  above 8 MiB through at a time, and two between 1 and 8 MiB. These numbers are part of the program,
  not a setting.

## Make the change

The values are in files of the release: `docker-compose.yml` and
`deploy/store/dovecot/dovecot.conf`. **An update replaces these files.** Write your values
down and set them again after each update, before you start the containers.

Only for `mem_limit` and `pids_limit` there is another way: put them into a file of your
own, `docker-compose.override.yml`, next to `docker-compose.yml`. Compose reads it by
itself, and an update keeps it. For `agent` and `nuntius-edge` set `memswap_limit` to the
same value as `mem_limit`. All other values must be set again in the files of the release.

```yaml
services:
  store-dovecot:
    mem_limit: 2g
    pids_limit: 1024
```

Compose does not notice a change in `dovecot.conf`, so make the containers new. This ends
all connections once; mail programs connect again:

```sh
docker compose config --quiet
docker compose up -d --no-build --force-recreate store-dovecot store-gate
docker compose exec store-dovecot doveconf -h service/imap/process_limit
```

After a change on the edge, the same with `edge-dovecot edge-gate`.

## What stays as it is

- **Two password checks at once, and eight that wait.** They are part of the program, not
  a setting. Each check takes up to 64 MiB and a full CPU for a moment. On GitHub's
  servers that gave 11 to 14 logins per second, now up to a tenth less. More vCPU does not
  change the number two.
- **How passwords are stored** (Argon2id, 64 MiB, 3 passes). A cheaper setting would make
  stolen password hashes easier to guess.
- **64 active stores** in one installation. A further one does not become active.
- **The numbers of the next section.**

### Stay below these numbers

| In one installation | At most |
|---|---:|
| Mailboxes, disabled ones too | 20,000 |
| Aliases, disabled ones too | 20,000 |
| **Targets of one alias** | **100** |
| All records together: groups, domains, alias domains, mailboxes, aliases, each target of an alias, send-as addresses, servers, stores, revoked certificates | 100,000 |

**A command that would go above them changes nothing**, names the limit and exits 1. A
change that adds no record always works. Of the 100,000 records control accepts at most
95,904; the rest is kept for revoked certificates, so that you can always remove a server.
**Do not plan with the full number:** the edges also take at most 8 MiB, which no command
checks. With 20,000 mailboxes, 20,000 aliases and very many send-as grants, about 80,000
records were already too large.

An installation that is too large, or that was above a limit before this check existed,
cannot be published. Then **no change
reaches the edges any more, for the whole installation**: no new mailbox, no new
password, and a mailbox that you disable still works there. **After 5 to 6 days every
login fails and all mail is put off**, for all users.

- **How you see it:** `./nuntius server list` warns that the servers do not have the latest
  changes, in both cases. It names an exceeded limit. If the installation is only too
  large, it names none and points to the log.
- **How it ends:** go below the limit again, or make the installation smaller. The warning then stops, and logins and mail
  work again when the edges have the new state. For an alias, remove targets; this also
  lowers the number of records:

```sh
./nuntius alias list
./nuntius alias set <alias> --remove-target <mailbox>
```

For more than 100 people use several aliases with up to 100 mailboxes each. An alias
cannot have another alias as a target. **For mailboxes and aliases there is no way back
by command:** Nuntius cannot delete them yet, and disabled ones count. Stop before the
limit.

A second server with the role store would have its own connection limits, while the limits
of the edge count for all stores together. The template alone does not support a separate
store yet ([a store on another server](agent.md#a-store-on-another-server)).
Keep such servers near each other, with a round trip of a few milliseconds at most: at
10 ms one connection between them carries only about 2 MB/s, so a mail of 20 MB takes 8 to
10 seconds.

## What has not been measured

- More than 200 IMAP, 20 POP3 and 20 delivery sessions on a store.
- More than 512 connections through an edge.
- What a mail program sees when the login processes of the edge are full.
- How many connections a real person has. The limits count with four.
- How much a larger server needs for PostgreSQL, Valkey and SOGo, and for the filter with more
  mail than 50 people get. Their limits do not follow from the number of connections. Look at
  `docker stats`, and raise the `mem_limit` of a container that comes near it.

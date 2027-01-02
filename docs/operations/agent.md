# The agent

`nuntius agent` runs once on every server with the role control, edge, store or filter, as
the service `agent` of `docker-compose.yml`. It joins the server to control, writes
the configuration of the roles into their volumes, and applies it (the Dovecots
through their doveadm sockets, "Dovecot apply messages" below). It reports to control
what each component has applied and whether it is healthy ("Health messages" below).
Control makes a store active after its first healthy report ("Store activation"
below). See the [agent contract](../development/agent.md) for the exact files,
permissions and resource limits.

The agent needs no database, no KEK and no Docker socket. Its volume `agent-identity`
holds this server's private keys: nothing else may mount it, and a copy of it is
this server's identity towards control.

## Enrol a server

Until a server is enrolled, its agent waits and is healthy, `nuntius-edge` is
unhealthy, logins get "unavailable" and deliveries are deferred. Nothing is lost.

1. **Choose the name and the roles** in `.env`, before the first start:

   ```sh
   NUNTIUS_SERVER_NAME=mail-one
   COMPOSE_PROFILES=control,edge,acme,store,filter,groupware
   ```

   The agent takes the roles control, edge, store and filter from `COMPOSE_PROFILES`
   and ignores the other profiles. It reads them only from `.env` or the shell: with
   `docker compose --profile …` alone it sees none.
2. **Start:** `./nuntius migrate`, then `docker compose up -d --no-build`. Do not
   use `--wait` yet: it fails, because `nuntius-edge` is not healthy before step 5.
3. **On control**, add the server with **the same name and the same roles**, and set
   its gate addresses. Control creates the token once and does not store it:

   ```sh
   (umask 077; ./nuntius server add mail-one --roles control,edge,store,filter > token)
   ./nuntius server configure mail-one --store-gate-ipv4 172.29.8.40 --edge-gate-ipv4 172.29.2.20 --filter-gate-ipv4 172.29.8.50
   ```

   The addresses are those of `store-gate` and `filter-gate` in the network `mesh` and of
   `edge-gate` in `edge-private`; with another `NUNTIUS_SUBNET4` they start with that. Leave out
   the address of a role that the server does not have. **One of your servers must have the
   role filter**: without it, or without the address of its gate, no mail arrives and nobody can
   send ([the filter](mail.md#the-filter)). `./nuntius server list` warns then.
4. **On the new server**, give the agent the token, then delete the file:

   ```sh
   docker compose exec -T agent nuntius agent token < token && rm token
   ```

   The token goes in only over standard input. Never put it into an argument, an
   environment variable or a log. It works once and for one hour (`--ttl`).
5. **Check** `./nuntius server list`: `JOINED` shows a time within a few seconds, and
   `STORE` becomes `active` within some minutes. `docker compose logs agent` shows
   `enrolled` and then `agent: ready`.

What the agent's log says while it waits (each line comes once until it changes):

| Message | What to do |
| --- | --- |
| `not enrolled: set NUNTIUS_SERVER_NAME`, `not enrolled: set COMPOSE_PROFILES` | Step 1, then `docker compose up -d --no-build` |
| `not enrolled: give this server its token …` | Steps 3 and 4 |
| `not enrolled: control cannot be reached through this server's gate, or it is not the one of the token` | Normal for a moment after a start. If it stays, check `control-gate` and `nuntius`, or make a new token (below) |
| `control refuses the certificate for the role …`, `control sends bundles for the roles …, but this server has …` | The roles in `server add` and `COMPOSE_PROFILES` differ: "Start the enrolment again" |
| `control knows this server by another name than …` | The name in `server add` and `NUNTIUS_SERVER_NAME` differ: "Start the enrolment again" |
| `join_outcome_unknown` | Control refused the token (expired, or used before, perhaps by another server), or its answer was lost: "Start the enrolment again" |
| `this server's certificate expired at …` | Compare the time with a clock. If the server's clock is right: "Rejoin a server" |

Until the agent has sent a token, a new one replaces it:
`./nuntius server token mail-one`, then step 4.

**After the join, the name and the roles stay.** Until then `.env` decides, and you
can correct both there. Only the role filter may come and go. An enrolled agent ignores a changed name or other profiles,
goes on with what it was enrolled with, and logs an ERROR that names both. It stops
if the address of the edge gate changes: put the old `NUNTIUS_SUBNET4` back.

### A store on another server

**Before the second server joins, [load the firewall file of the edge](mail.md#load-the-firewall-file)**
on every server with the role edge. Edge Dovecot holds the key that opens the stores. With one
server nobody outside can use it; with a second one the stores listen in your private
network. Without the file somebody who takes over edge Dovecot can send the key out and use it
there.

The template alone does not support this yet. It builds the addresses of the mesh
and of control's gate from the server's own `NUNTIUS_SUBNET4`, so a separate store
server needs a private network to the first server that the template does not set up,
and a change to `docker-compose.yml`: its `store-gate` with an address of its own in
that network and with control's gate there in `--control` and `--mesh-net`. The first
server needs a change too: its `mesh` is a network inside that host, which no other
server reaches. It must be on the private network, with the new store gate's address
inside its mesh prefix (`NUNTIUS_MESH_PREFIXES`, and `--mesh-net` of `edge-gate` and the
agent). The store server's agent needs no change. `scripts/store-only-test.sh` in the
source repository tests only the store server's side, with two Compose projects that
share one network on one host.

### Rejoin a server

A server that has joined gets new keys for its agent, its store gate and its edge
Dovecot. Name, ID, roles, addresses, mailboxes and the stored mail stay.

**Use it when**

- **the certificate has expired.** It lasts 30 days, and the agent renews it from day 10
  on. So this happens when the server was off, or did not reach control, for 30 days;
  in the worst case 20 days are enough. It also happens when **control runs on this same
  server**. The agent's log says `this server's certificate expired at …`;
- volumes of the agent are lost, while the volume with the mail is still there;
- "Start the enrolment again" sends you here.

**Do not use it**

- for a server whose mail volume `store-mail` is lost: a rejoin cannot bring back mail. It
  would put an empty store in the place of the full one;
- if control's database is lost, or its key-encryption key and there is no export of it.
  In the one-server template this means: if *all* volumes are lost, there is nothing to
  rejoin;
- for `control_rollback`, or an `agent journal recovery required` with an unclear cause.
  The journal also protects against an old copy of control, and a rejoin removes it;
- as the only answer to a **stolen** key or volume: see the end of this section.

**It locks out the running agent** of the server you name, as soon as the token is used.
Nobody can undo that. Check the name twice.

1. **Was the server off for a long time?** First of all stop Postfix on an edge. Mail that
   has waited for 7 days is deleted when its next try fails, and it does fail until the
   server has joined again. Postfix starts with the machine, so this only makes the loss
   less likely:

   ```sh
   docker compose stop edge-postfix
   ```

2. **Compare** `NUNTIUS_SERVER_NAME` and `COMPOSE_PROFILES` in `.env` with the name and the
   roles in `./nuntius server list` on control. They must be the same. Do not change
   `NUNTIUS_SUBNET4`.
3. **Look at the names of the volumes** on the server:

   ```sh
   docker volume ls --quiet --filter name=_agent-
   docker volume ls --quiet --filter name=_store-mail
   ```

   The part before `_` is the name of the Compose project, normally `nuntius`. The lists
   also show volumes of other projects on this machine: **use only those with the prefix
   of this server's `store-mail`** (without the role store: the prefix that
   `docker compose ls -a` shows for this folder). There are four: `agent-identity`,
   `agent-journal`, `agent-staging` and `agent-token`, or fewer if some are lost.
   **If a server with the role store has no `store-mail` here, stop**: on a new machine
   Docker would create an empty one without a word.

   There is one exception: the role `store` was missing in `COMPOSE_PROFILES` ever since
   this server was set up, **and** `STORE` is `joining` for it in `./nuntius server list`.
   Then there has never been a `store-mail`. Leave out step 4, and run
   `docker compose up -d --no-build` right after step 6: it makes the volume. In every
   other case the volume is lost, so stop: if `STORE` is `active`, if this server has
   ever held mail, if you are not sure, or if control's database was restored from a copy.
4. **Is the mail there?** On a server with the role store that has mailboxes with mail,
   this must print the name of a file:

   ```sh
   docker compose exec -T store-dovecot find /srv/vmail -type f -print -quit
   ```

   If it prints nothing or fails, stop. Bring the volume back first.
5. **Remove the agent and its four volumes**, with the prefix from step 3, and start it
   again. Leave out a name that is already gone:

   ```sh
   docker compose rm --stop --force agent
   docker volume rm nuntius_agent-identity nuntius_agent-journal nuntius_agent-staging nuntius_agent-token
   docker compose up -d --no-build agent
   ```

   Always remove all four, and before the token: the agent does not start with only some
   of them. **Never use `docker compose down` here, no `prune` and no wildcard.** While
   the other containers of this server exist, Docker refuses to remove their volumes.
   After `down` nothing protects the mail, and nothing protects another project whose
   containers are gone.

   If you had to correct `.env`, run `docker compose up -d --no-build` without `agent` at
   the end of step 7, so that the other services get the change too.
6. **On control**, make the token. **On the server**, give it to the agent:

   ```sh
   (umask 077; ./nuntius server token mail-one --rejoin > token)
   docker compose exec -T agent nuntius agent token < token && rm token
   ```

   Treat this token like a password: whoever uses it becomes this server. **If the second
   command fails, or the name was wrong, delete the file `token` yourself**: it stays
   usable for up to an hour. A new token with `--rejoin` for the same server also makes an
   unused one worthless.

   `join_outcome_unknown` after this step can also mean that somebody else used the token.
   Control's log then has the warning `a server joined again`, as it also has when only the
   answer to this agent was lost. In both cases rejoin again with a new token. If others
   could have read the old one, treat it as a theft (below).
7. **Check.** `docker compose logs agent` shows `enrolled`, and `./nuntius server list` a new
   date under `AGENT CERTIFICATE EXPIRES`. If you stopped Postfix, start it again when a
   login over IMAP works. Until then the agent warns that Postfix does not greet, and is
   not ready:

   ```sh
   docker compose start edge-postfix
   ```

   Then the log shows `agent: ready`.

All sessions on this server's edge end once; mail programs log in again. For some seconds
stores may refuse this edge, and its mail waits.

**After a theft a rejoin is not enough.** It stops new access with the stolen keys.
It does not change what the thief may already have:

- from a store: the key for the stored mail, which is the same for **all** stores, and
  the hash of the master password. Nuntius cannot replace these yet;
- from an edge: the password hashes of the mailboxes, the master password, and the key of
  the public certificate, which is also in the volume `agent-journal`. Set new passwords
  (`./nuntius mailbox set`) and get a certificate with a new key ([A leaked
  key](tls.md#a-leaked-key));
- the old key of a store gate. A rejoin revokes its certificate, but the edges do not check
  that. Whoever has the key **and** can take over that gate's address in the mesh could
  still use it until it expires, at most 30 days. They would get the mail of that store
  and the master password.

### Start the enrolment again

Look at `JOINED` in `./nuntius server list` first.

**Was the token given to two servers?** One token enrols one server. The first one
joined and works. The second one's agent stops with `join_outcome_unknown` at every
start (`docker compose logs agent` there), while `JOINED` shows the time of the first;
an enrolled agent never logs that. A missing `enrolled` in a log proves nothing: the
log starts again when the container is recreated, as in every update. Do **not** remove
the first server or its volumes, and do not make a token with `--rejoin`: it would lock
out the first server. Only the second server starts again: remove the four
`agent-*` volumes as below, only on the server whose agent logs `join_outcome_unknown`.
Set a `NUNTIUS_SERVER_NAME` of its own there, and begin at step 3 with a `server add` for
that name.

**`JOINED` is empty (`-`):** control has not taken the token, so only the agent starts
again. Remove its private volumes with steps 3 and 5 of "Rejoin a server", then give it a
new token as in step 4 of "Enrol a server". The volumes hold this server's keys towards
control and the agent's notes, no mail.

**`JOINED` shows a time, and it was this server that joined:**

- **The answer was lost** (`join_outcome_unknown`), **or `.env` was wrong** (name or
  roles): correct `.env`, then "Rejoin a server".
- **`server add` was wrong** (name or roles): a rejoin does not help, because it keeps what
  control knows, and only the role filter can be changed (`./nuntius server roles`). If this
  server has **never held mail**, begin again as below. If it holds mail, or has held some,
  there is no way yet: keep every volume.

Check all three signs before you remove anything.
The first two commands run on control, the third on the server itself. This server must
be in the list of the first one; if it is missing, you are not on control:

```sh
./nuntius server list
./nuntius mailbox list
docker compose exec -T store-dovecot find /srv/vmail -type f
```

- `STORE` is `joining` or `-` for this server. A store that was once `active` never goes
  back to `joining`.
- No mailbox has this server in its column `STORE` (`mail-one.store.nuntius.internal`).
- `find` prints nothing, and no error. Check this also when the first two look right:
  a database restored from an old copy does not know newer mailboxes. A server
  without the role store has no `store-dovecot`; leave this command out there.

If control runs on this server, the first two must be true for **every** server: no
store is `active`, and the list of mailboxes is empty. `find` must print nothing on
**every** store server, also if this one has no store. Every store's mail needs the
key-encryption key on this server.

A missing `enrolled` in the agent's log is not a sign: the log starts again when the
container is recreated. **If you are not sure, or a command fails, keep every volume.**

- **Control runs on this server** (the one-server template): control cannot remove
  itself, so start the installation again. **This deletes every volume of the
  project:** all mail and the mail queue, the database with all domains, mailboxes and
  passwords, and the key-encryption key. Without that key, or an export of it, no
  copy of the mail can be read:

  ```sh
  docker compose down --volumes
  ```

  Then begin at step 1 of "Enrol a server".
- **Control runs on another server** (only with a changed template, see "A store on
  another server"; for a server with the role store alone): remove the server there with
  `./nuntius server remove mail-one`; this refuses while the store has mailboxes. On this
  server only the agent and its four volumes have to go: step 3 and the first two commands
  of step 5 of "Rejoin a server". Never use `docker compose down` here.

  Begin at step 1 of "Enrol a server" with a **new name** and other gate addresses: control
  keeps those of a removed server and does not give them out again. An edge would refuse
  the new ID, because its replica volume keeps the old one.

## Accounts of the host

The containers run under fixed user numbers. A person or program on the host whose
account has the same number can read what that container can read: mail, keys or the
database. It can also change what the container can write, and stop its processes. So give
no account of the host, also none from a directory such as LDAP, one of these numbers:

| Number | Container | What it could reach |
|---|---|---|
| 61143 | `store-dovecot`, `edge-dovecot` | all mail, the mail key, the edge's key for the stores |
| 65532 | the agent, control, the gates, `nuntius-edge` | keys, the database password |
| 999 | `postgres`, `filter-valkey` | the database: addresses and password hashes; what the spam filter has learned |
| 10025, 2527 | `edge-postfix`, the login processes of `edge-dovecot` | mail that waits, passwords while people log in |
| 11333, 10055, 1000 | `filter-rspamd`, `filter-olefy`, `filter-clamd` and `filter-freshclam` | every mail while the filter checks it; 11333 also the private DKIM keys. It could let a virus pass |
| 10053, 10060, 11211 | the resolvers and the role groupware | no mail |
| 65534 | the address check and the health check of `edge-dovecot`, each for a moment | no mail and no keys; three internal sockets of edge Dovecot and its `/tmp` |

Debian gives 61143 and 65532 to no person and, so far, to no package. **999 is different**: it
is often the first system account that a package creates on the host, and 1000 is
usually the first person. 65534 is `nobody`, which every Debian has. This command shows the
accounts with the other numbers; it should print nothing, or only 1000. That is fine if this
person administers the server and can become root anyway. If not, give the person another
number:

```sh
getent passwd 61143 65532 999 10025 2527 10053 10055 10060 11211 11333 1000
```

If 999 belongs to a program on the host, run nothing under that account that you would not
trust with the database, or keep Nuntius on a server of its own. The numbers 999 and 1000 come
from the official images of PostgreSQL, Valkey and ClamAV.

## Volumes that belong to 1000

Since 0.2.0 the mail volumes belong to the number 61143. Nuntius refuses volumes that belong to
1000 and changes nothing in them. The log says `this volume is from a test version before 0.2.0,
or a restore has lost its owner`, and these containers stop at every start:

- `agent`, so no configuration is written;
- `store-dovecot`, so nobody can read mail, and new mail waits on the edge;
- `edge-dovecot`, so nobody can log in.

No mail is lost by that. **Delete nothing before you know which of the two it is:**

- **0.2.0 or later has already run with these volumes,** and somebody has copied them or
  restored them from a backup. The mail is good, only its owner is wrong: 1000 is usually the
  first person on the host, who made the copy. [Set the owners again](#set-the-owners-again).
- **Only a test version before 0.2.0 has run with them.**
  [Start with new volumes](#start-with-new-volumes).

### Set the owners again

It is best to restore the backup once more, as root and with its owners: `sudo tar
--numeric-owner -xpf …`. That also repairs the other volumes of the same copy, which have other
owners (database, queue, keys).

If the backup itself has lost the owners, set those of the mail volumes on every server that has
them. The access rights must still be those of the original. An error for a volume that the
server does not have is harmless.

```sh
docker compose stop
for v in store-mail store-index edge-vmail edge-lmtp-temp; do
  sudo chown -R 61143:61143 "$(docker volume inspect -f '{{.Mountpoint}}' "nuntius_$v")"
done
for v in store-dovecot edge-dovecot; do
  sudo chown -R 65532:61143 "$(docker volume inspect -f '{{.Mountpoint}}' "nuntius_$v")"
done
docker compose up -d --no-build
```

### Start with new volumes

There is no way to take the volumes of such a test version along.

1. **Do you need the mail? Copy it with a mail program first.** The old volumes are unchanged,
   and the old version still runs with them: go back to its files and images. If Docker Compose
   asks whether to make `store-dovecot-api` again, say yes: it holds no mail. If the update has
   changed the database (`./nuntius migrate` has printed `applied`), the old version also needs
   the database from before.
2. On every server: `docker compose down --volumes`. **This deletes everything:** all
   mail, the mail queue, the database with all domains, mailboxes and passwords, and
   all keys.
3. Begin at step 1 of "Enrol a server".

## Restart, full disk, missing control

Mail does not wait for the agent. While it is stopped, cannot write or does not reach
control, the services go on with the files they have. Changes (new mailboxes,
passwords, disabled users) do not arrive meanwhile, and the edge stops accepting
logins and mail for a store when its last configuration expires
([edge service](../development/edge-service.md)); mail is then deferred, not refused.

The same happens while control cannot publish. `./nuntius server list` on control then
warns:

```text
warning: the servers do not have the latest changes (last publication: …): a limit is exceeded: alias all@example.com has 101 targets, the limit is 100
```

- **A limit is exceeded** (data from before control checked the limits): remove
  targets with `./nuntius alias set <alias> --remove-target <mailbox>`.
  This also lowers the number of records. Nuntius cannot delete mailboxes or aliases
  yet, so nothing else can be made smaller by command. The
  numbers: [Larger server](larger-server.md#stay-below-these-numbers).
- **`normal for some seconds after a change`**: run the command again after a minute. If
  the warning stays, control's log has `desired state not ready`; compare the addresses
  of the servers and the prefixes in `.env` ("Store addresses" below).
  In a very large installation the cause can also be its size
  ([Larger server](larger-server.md#stay-below-these-numbers)): remove targets.

Do not leave it for days: when the last configuration expires, every login fails and all
mail is put off.

Back up the four `agent-*` volumes only together, and never put back only some of
them.

`agent journal recovery required` right after a restart can also mean a **full disk**.
Check the free space first: once there is some, the agent recovers by itself.
One exception: if the disk was full while the server enrolled, the agent could not
write its journal for the first time and stays at this error also with free space.
Then follow "Rejoin a server". Do this only if the error has been there since the
enrolment, so `STORE` is still `joining` (or `-`) in `./nuntius server list`, or since a
rejoin that you have just done. A damaged journal on a server that worked before gives the
same error, and a log without `enrolled` does not tell them apart. **If you are not
sure, keep every volume.**

In every other case `agent journal recovery required` means a durable identity/list/G/counter or file
invariant failed. Preserve both identity and journal and the role volumes. Do not
remove markers, reset counters, rewrite a lower control G as a higher value, or
restore only selected files to make the error disappear. A gate volume that had
a publication and lost its `generation` file counts as wiped; a gate whose first
write failed (for example a read-only volume) is not wiped and retries once it is
writable. A lower restored control
publication remains refused even after agent restart. Recovery of a simultaneous
control and agent disk rollback is not claimed.

**No image downgrade across the journal upgrade** without [the way back](#back-to-020). A release with journal
version 2 (pklnx/nuntius#39) upgrades a version 1 journal once when the agent
starts. An older agent image refuses the upgraded journal with `agent journal
recovery required`; going back to it is not supported. Keep the journal volume
and start the newer image again. The same is true on an edge from the first answer
about public TLS (pklnx/nuntius#100): an older image does not know the file
`public-tls.json` in the journal volume.

`control_rollback: agent journal recovery required` identifies a lower control G,
conflicting content at an accepted G, or a signed list that regresses or conflicts
with accepted history. The agent stops and records `control_rollback` locally in
its journal, preserving every accepted floor, counter and published file. Only the
public mail certificate, which has its own protection, still reaches Postfix and
Dovecot ([Restore a backup](tls.md#restore-a-backup)). If that
diagnostic cannot be written, the terminal error also says persistence failed;
publication remains refused and diagnostic durability is not claimed. This does not
depend on the restored controller accepting a status report at the held G.

After a long control outage, public-list recovery can restore strict agent TLS.
It does not refresh an already-published consumer replica: the edge continues to
enforce its original signed deadline independently of agent/control health.

## Update of several servers

Version 0.3.0 works only with itself. **Update all servers on the same day,** control
first:

1. **Make an export and a backup.** On control, export the keys and back up the
   database with the commands in step 3 of [Update from 0.2.0](mail.md#update-from-020). **You can
   [go back to 0.2.0](#back-to-020) only with this backup:** 0.2.0 is not made for the database of
   0.3.0, and once that has a DKIM key, 0.2.0 does not start with it.
2. **Update control.** If it is on a server with other roles too, update only control:
   `./nuntius migrate`.
3. **Give one server the role filter.** From 0.3.0 on an edge takes no mail without a filter:

   ```sh
   ./nuntius server roles mail-one --add filter
   ./nuntius server configure mail-one --filter-gate-ipv4 <address>
   ```

   `mail-one` is the name of that server, and the address is the one of its `filter-gate` in
   the private network of your servers. `COMPOSE_PROFILES` in the `.env` of this server must name
   `filter`.

   Now also allow the network of your office: `./nuntius ban allow <network>`. Otherwise devices with
   old passwords can [get it banned](mail.md#when-an-address-is-banned) after step 5.
4. **Update the server with the filter** ([Update from 0.2.0](mail.md#update-from-020)), and wait
   until the log of its `filter-gate` has `listening listener=milter`.
5. **Update the edges, then the rest,** one after the other. So the mail of an edge waits only for
   a moment. If the filter is on an edge, its mail waits some minutes. On each edge also follow
   [Update from 0.2.0](mail.md#update-from-020): the firewall file, and the mail that waits.
6. **Check** `./nuntius server list`: no line says `(needs the update)`, and there is no warning
   that mail waits. Only then switch on [mail to other servers](mail.md#before-you-send).

**While a server still runs 0.2.0:**

- Mail and logins go on there for at least 5 days. Then mail waits and nobody can log in.
- **No change reaches it.** A locked mailbox can still log in there, an old password still
  works, and a server that you removed is still let in. New certificates wait too.
- `server list` shows `0.2.0 (needs the update)`, and control's log names the server once.
- `mailbox set` and `server remove` store the change and then warn: `mail-two still runs
  0.2.0 and does not get this change: update it now`.

If you update another server before control, it also goes on with its old data until control
has the update.

### Back to 0.2.0

0.2.0 cannot read the files that 0.3.0 wrote on an edge (pklnx/nuntius#160). So an older release
over the new one is not enough: every server needs these steps, also if the update stopped
halfway. You need the backup of the database from
[before the update](mail.md#update-from-020). **From step 4 until an edge has joined again, its
mail waits and nobody can send or log in there**, so do the steps without a pause. Mail that has
arrived stays, and mail that waits comes later.

**What you changed on control since the backup is gone**, also new passwords, and so are the
[copies of refused mail](mail.md#refused-mail). 0.2.0 does not know a mailbox or a domain that you
made after the backup: new mail to it is refused for good, and nobody can read its mail. Make it
again with the same address, on the same store, and its mail is there again.

1. **On control, check the backup**, in the directory `nuntius`:

   ```sh
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.2.0.dump
   ```

   It reads the whole file and must print nothing. If it prints an error, the file is no good:
   stop here. Nothing has changed yet.
2. **Stop control and save its database of 0.3.0 too:**

   ```sh
   docker compose stop nuntius
   (umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.3.0.dump)
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.3.0.dump
   ```

   With this file you can undo step 3, as long as you have not begun step 4: run its two commands
   again, the second with `nuntius-0.3.0.dump`. If one of the last two commands here prints an
   error, do not go on. This starts control again, also after you have undone step 3:

   ```sh
   docker compose start nuntius
   ```
3. **Put the backup in the place of the database:**

   ```sh
   docker compose exec -T postgres psql -U nuntius -d nuntius -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public'
   docker compose exec -T postgres pg_restore -U nuntius -d nuntius --exit-on-error < nuntius-0.2.0.dump
   ```

   The first command deletes the whole database of 0.3.0, because a restore over it leaves a mix
   of both. Its `NOTICE: drop cascades to …` is no error. The second must print nothing. If it
   prints an error, do not go on: run both again.
4. **On every server, control first**, remove the containers and the volumes of the gates. These
   volumes hold only certificates and lists, which the agent and control write again. With the lists
   from after the backup in them, the gates would refuse the older ones of the restored
   control. **Delete no other volume**: the others have your mail. `--remove-orphans` is for an
   update that stopped halfway: it also removes a container that only 0.2.0 has.

   ```sh
   docker compose down --remove-orphans
   docker volume rm nuntius_control-gate-pki nuntius_edge-gate-pki nuntius_store-gate-pki nuntius_filter-gate-pki
   ```

   The part before `_` is the name of the Compose project, normally `nuntius`. `no such volume` is
   harmless for a volume that the server does not have. If it comes for all four, the name of the
   project is wrong: this command lists the right ones.

   ```sh
   docker volume ls --quiet --filter name=gate-pki
   ```

   Then unpack the bundle of 0.2.0 over this one, as for an update. In `.env` nothing changes.
   (On the way back to 0.3.0 [`EDGE_IPV6` can need a change](next-update.md#back-to-030).)
   Start it: `docker compose up -d --no-build`.
5. [Rejoin](#rejoin-a-server) every server at once, the edges first. `filter` is then only in
   `COMPOSE_PROFILES`, not in `./nuntius server list`. That is right: 0.2.0 does not know this role.

## Store addresses

`server configure` on control sets the address at which every edge reaches a
store's gate:

```sh
nuntius server configure mail-one --store-gate-ipv4 172.29.8.30
```

**Every edge must accept the address of every store.** The `--mesh-net` of each
edge must contain it, both the agent's and the edge gate's. Check this before you
set or change an address, and also before a store becomes active for the first
time. Control checks an address only against its own `NUNTIUS_MESH_PREFIXES`, not
against the edges.

- If the agent's `--mesh-net` does not contain the address of an active store, the
  agent refuses the whole publication. It logs WARN `store gate address outside
  --mesh-net: this edge takes no update` with `store` and `address`, once until the
  cause changes. That edge then takes no updates **for any store**: new mailboxes are
  unknown there and their mail is rejected, and changed passwords and disabled
  mailboxes do not arrive.
- If only the gate's `--mesh-net` does not contain it, the gate refuses the new
  route file, for every store. The gate logs WARN `generation N refused:
  egress.json: listener I: the remote is outside the mesh subnet`. While it runs,
  it keeps its old routes. After a restart it has none, and that edge reaches **no
  store**. The agent waits for the gate, so this edge takes no other updates either:
  no new mailboxes, changed passwords or disabled mailboxes.

Correct the address, or the edge's `--mesh-net`, to end this. The gate and the
agent read `--mesh-net` only at start.

**Correct a wrong address** with the same command. This also works for an active
store with mailboxes. Give every address the store has, for every store, also those
that do not change:

```sh
nuntius server configure mail-one --store-gate-ipv4 172.29.8.31 --store-gate-ipv6 fd00:8::30
```

- For an active store, a call that leaves out an address it has is refused, and the
  message names that address. A store that is not active yet loses the address
  without a message. To remove one, say so with `--remove-store-gate-ipv4` or
  `--remove-store-gate-ipv6`, and give the other one. The last address cannot be
  removed.
- If a store has both, the edges use only the IPv4 address.
- The open connections of this store close once when an edge applies the change;
  clients connect again. Postfix retries a delivery that was in progress. If the
  connection broke just after the store saved a mail, that mail can arrive twice.
- A wrong address cuts off the whole store. Its users cannot log in, and its mail
  waits on the edges for up to 7 days ([Mail](mail.md#mail-that-waits)). The same command corrects
  it. Mail and logins do not go to another store at that address, because the edge
  checks the name in the gate's certificate.

**Move a store to a new address** (a new mesh address for its server, not a typo).
The store's own gate must listen on the new address. It binds the addresses in its
`--mesh` flag: at most one IPv4 and one IPv6 address, so it cannot listen on the old
and the new address of one family at the same time. The store is unreachable from
step 2 until the edges have applied step 3; mail waits on the edges.

1. Make sure that the new address is inside `--mesh-net` of every edge (agent and
   gate) and of the store's gate, and inside `NUNTIUS_MESH_PREFIXES` on control. All
   of them are read only at start, so restart what you change. **Add** a new
   network and keep the old one, until every edge has applied step 3 and no other
   store has an address in it. On control, stores of removed servers count too
   (pklnx/nuntius#94). Without the old network, an edge gate has no routes after its
   restart, and control cannot publish while a store still has an address there
   (`publication_invalid`). The store's gate does not start if its `--mesh` address
   is outside its `--mesh-net`.
2. Give the store's server the new address and start its gate again with the new
   `--mesh`. Its log must show `listening` with the new address for `imap`, `pop3`
   and `lmtp`. Until step 3 the edges still have the old address, so you can go back.
3. Run `server configure` with the new address.

**Swap the addresses of two stores** in three calls, because an address can belong
to only one store: move the first store to a free third address, then the second
store to the first one's old address, then the first store to the second one's old
address. Both stores are unreachable for part of that time.

## Store activation

A new store is `joining`: it has no route, and `mailbox add` does not choose it. It
becomes `active` by itself when its agent reports that the store gate and Dovecot
are healthy and run the current publication. There is no command for it. Check the
column `STORE` of `./nuntius server list`.

Control then logs INFO `store activated` with `server`, `gate` and `generation`. The
next publication carries the store's route to every edge.

If a healthy report does not activate the store, control logs `store not activated`
with a `cause`. The agent repeats its report every 30 seconds, and control tries
again each time. An INFO line clears by itself; if it repeats for some minutes, look
at the cause:

| `cause` | What to do |
| --- | --- |
| `not_current`, `not_healthy` | Normal after a change: a new publication is on its way. If it stays, look for `desired state not ready` in control's log and at the agent's health messages |
| `busy`, `lock_timeout`, `timeout` | Control or its database is slow or busy |
| `already_active`, `canceled` | Nothing |
| `component_missing` (WARN) | The store gate or Dovecot is missing from the report, not healthy or behind: see "Health messages" |
| `store_limit` (WARN) | 64 stores are active, and a publication cannot carry more. The store stays `joining` until you remove a server with an active store (`server remove`; its mailboxes must be gone first) |
| `no_route` (WARN) | Run `server configure` with the store's address |
| `forbidden` (WARN) | The server was removed |
| `store_rows`, `failed` (WARN) | Read control's and PostgreSQL's log around that time |

No line at all means that no healthy report of the store arrived: read the agent's
log.

**An active store stays active**, also when it fails. There is no way back to
`joining`. While it is down, its users cannot log in, and its mail waits on the edges
for up to 7 days ([Mail](mail.md#mail-that-waits)). `mailbox add` may still choose it; name another
store with `--store` until it works again. To take a store away for good, use
`server remove`; it refuses while the store has mailboxes.

## Too many certificates

WARN `a server asks for more certificates than it may have; none is issued` (with
`server` and `purpose`, at most once an hour): the server got four certificates for this
purpose within ten days. A working agent needs one. **The server now gets no changes**,
such as new passwords or removed mailboxes: control publishes the newest certificate, and
the agent takes nothing from a publication whose certificate is not for its own key. (With
`role` `filter` or `edge-gate` only the mail to the filter waits, and all changes arrive; that
server's agent then logs `control issues no certificate of filter-gate now`, or `of edge-gate`.
With `purpose` `filter` no mail waits: refused mail only leaves no copy, and the agent's line
says `of filter-client`.) Mail goes on for up to seven days. Then the revocation lists of the
server's gate expire and mail stops, so do not wait.

- If somebody restored or deleted volumes of the agent several times,
  [rejoin the server](#rejoin-a-server): that starts the count again, and the server
  gets the changes at once. Without that the limit ends by itself only within ten days;
  the agent then catches up.
- If nobody did, someone may be using this server's identity. Treat the server as taken
  over: [rejoin](#rejoin-a-server) it, or remove it.

## Revocation lists too large

Each revoked certificate stays on a list for up to 30 days, and a list can only hold
some hundred. Normal use never comes near that: a server has at most 16 valid
certificates for each purpose. It can happen on an installation that issued many more
before version 0.2.0.

`server remove` and `server token --rejoin` then fail with `the revocation lists are too
large` and change nothing. The message says which gates could not take the new lists;
there the certificates would go on working. An agent with a token from before gets `join_refused`.

1. **Cut the server off**, in your private network or firewall: no other server may accept
   connections from its address. The most important ports are 7400, 7401 and 7402 of
   control, 7332 of the filters and the gate ports of the stores. Or switch the machine off. That is what locks it
   out now.
2. **Wait** until enough of its certificates have expired (30 days at most) and repeat the
   command.

`server remove --force` removes the server all the same. It ends with an error that says
what no longer works:

- `no server gets a change`: from then on not even a new password reaches a server, and
  after seven days the gates' old lists expire and mail stops.
- `the control gate keeps its old lists`: the other servers get changes for up to seven
  days. Then the old lists expire, no agent reaches control, and no change arrives. The
  other gates' lists expire up to seven days later, and mail stops.

It ends by itself when enough certificates have expired. Use it only if you accept that.
Control starts in this state. `server list` names the cause, and control logs ERROR
`control gate bundle not written` at its start if the control gate's file is too large.

## Health messages

The agent logs one line when the health of a role changes (pklnx/nuntius#41):
INFO `report: the role is healthy` or WARN `report: the role is not healthy`
with `role`, `component` and `cause`. The line names the first component that
is not healthy; fix it, and the next line names the next one or says healthy. After
a start or a new generation one such line is normal; it clears within a minute.
Roles are `agent`, `edge`, `edge-dovecot`, `store` and `filter`.

| `cause` | What to do |
| --- | --- |
| `it has not applied anything yet`, `… has not applied the current generation yet`, `it does not have the current generation yet` | Wait a minute. If it stays, look at the component's own log |
| `the publication is not complete` | A gate or a write holds the generation back; see the other roles' lines |
| `the gate does not show the written files` | Check that the gate runs and that the agent mounts its status volume |
| `the status socket gives no answer` | `nuntius-edge` is down, or the agent does not mount its status volume |
| `its status contradicts itself or the written replica` | `nuntius-edge` gives an answer that cannot be true; the agent ignores it. Restart it. If it recurs, treat the container as compromised |
| `nuntius-edge refused the replica or its identity` | Read its log. A new generation usually clears it |
| `nuntius-edge is not ready` | Its replica is expired or not valid yet: check the connection to control and the clocks |
| `the replica of the current generation is not written yet` | The edge gate holds it back, see above |
| `the replica on the volume is not the written one`, `the replica volume cannot be read` | The volume was wiped or changed. The next generation writes the replica again |
| `the volume is not written`, `Postfix does not greet on its private address` | See "Postfix volume messages"; check `--edge-postfix-smtp` and that Postfix runs |
| `Dovecot does not show the set on the volume`, `the last apply step was not healthy`, `no complete set is on the volume`, `the volume cannot be read`, `users and master of the current generation are not written yet` | Dovecot is down or has not loaded the set; see "Dovecot apply messages" |
| `the volume does not hold the files of the current generation` | A new set waits for old sessions to end, see "Dovecot apply messages"; or `users` or `master` was changed from outside or by an agent upgrade: the next generation writes them again |
| `IMAP does not greet on the private address` | Dovecot answers LMTP but not IMAP on port 143: read its log |

WARN `report: the status of nuntius-edge contradicts itself or the written
replica; it is ignored` comes once when that starts.

## Postfix volume messages

The agent writes the Postfix volume on an edge and logs these on stderr with
`volume=postfix` (pklnx/nuntius#41). Each is logged once, not on every pass.

- WARN `the volume is not as the agent left it; it is written again` (with a
  cause): something other than the agent changed the volume, or an older
  journal was restored. The agent writes the files again under a higher
  number. Mail keeps flowing. Causes:
  - `generation is missing`: the volume was wiped or replaced;
  - `generation is above the journal`: a foreign write or a restored journal;
  - `generation is below the journal`: a foreign write or a restored volume;
  - `the files are not the journaled ones`: a file was changed or removed. This
    also appears once after an upgrade that adds a file to the volume; then
    there is nothing to do.

  If you did not restore or replace the volume or upgrade, find out what wrote
  to it: only the agent may have it writable.
- WARN `the volume could not be written; every pass tries again`: check that the
  volume is mounted read-write for the agent and that the disk is not full.
  Until then Postfix uses the certificate that is in the volume.
- `agent journal recovery required` with a file in the volume that the agent
  does not know, or a link, a wrong owner or a wrong mode: the agent overwrites
  nothing. Preserve the volume and the journal as for every recovery error.

## Public TLS messages

On an edge, the agent fetches the certificate for mail TLS and the challenges
from control (pklnx/nuntius#100) and gives it to Postfix and Dovecot. INFO `public
TLS: a new answer is accepted` shows each change. The WARN lines start with
`public TLS:` and come once, not on every pass. None of them stops mail.
`./nuntius tls status` on control shows what each edge reports.

| Message | What to do |
| --- | --- |
| `control gives no answer; the last one stays` | Normal while control is down. If it stays, look at control's log |
| `control's answer is refused; the last one stays` | Control and agent have different releases, or the answer was changed on the way. Update both |
| `control's answer is older than the accepted one or contradicts it (control_rollback); the last one stays` | Control's database was restored: see [Restore a backup](tls.md#restore-a-backup). If nobody restored it, find out which control answers |
| `the accepted answer cannot be stored; the last one stays` | The journal volume is full or read-only |
| `control names a certificate that has expired by this server's clock; the one in use stays` | Control's database was restored, or the clock is wrong. Correct the clock and then restart the agent, because it does not look at the same answer again; or renew or import a certificate |
| `the certificate has expired by this server's clock`, `the certificate is not valid yet by this server's clock` | It is served all the same. Correct the clock, or see [Public mail certificate](tls.md) for why there is no new one |
| `the challenge has expired by this server's clock` | If it comes right after a new challenge, correct the clock |
| `the challenge is refused` | The responder could not use it. Control makes a new one; if it recurs, report it |
| `the responder's volume is missing or unsafe`, `the responder's volume cannot be written; every pass tries again` | Check that the agent mounts `edge-acme` read-write, that it belongs to 65532:65532 with mode 0700, and that only the agent writes to it |
| `a challenge waits, and no responder answers` | Start `edge-front` (the Compose profile `acme`), and mount its status volume for the agent |
| `the responder's status cannot be true` | Restart `edge-front`. If it recurs, treat the container as compromised |

The first certificate is loaded at once: without one nobody can log in from
outside. If sessions from before the last reload are still open then, the agent ends
those (need `no public certificate is loaded and one waits`).

A new certificate does not end open sessions. Edge Dovecot can take it only when no
session from before its last reload is open, so it can wait for days: INFO
`dovecot: a new public certificate waits for old sessions`. That is normal.
In the last 72 hours of the certificate in use, the agent ends those old
sessions: WARN `the loaded set must be replaced` with the need `the loaded public
certificate ends within 72 h and a newer one waits`. If it cannot tell which
ones are old, it ends all sessions on this server once (ERROR `forced close`).
Clients reconnect. To load a waiting certificate at once, restart edge Dovecot:
that ends every session, and the next pass of the agent loads the certificate.

## Mail status messages

The agent of an edge or a filter tells control once a minute how mail goes, for `./nuntius status`
([Mail](mail.md#mail-that-waits)). Mail does not depend on this report. Each cause is logged once:

| Message | What to do |
|---|---|
| WARN ``mail status: control does not take the report, so `nuntius status` shows old figures`` | Normal while control is down. If it stays, look at control's log, and see whether control and this server have the same release |
| WARN `mail status: the figures of Postfix cannot be right: it needs the release of this agent` | `edge-postfix` has another release than the agent, or `queue.json` in the volume `edge-queue` was changed. Run `docker compose up -d --no-build` on this server |
| WARN `mail status: the figures of filter-rspamd or filter-clamd cannot be right: they need the release of this agent` | The same for these two services, and `status.json` in the volumes `filter-rspamd-status` and `filter-clamd-status` |
| INFO `mail status: control has the figures again` | Nothing |

## Revocation messages

When a password, the state, a protocol, the domain or the store of a mailbox
changes, or the mailbox is renamed or deleted, the agent on the edge ends that
user's open mail sessions (pklnx/nuntius#42): once `nuntius-edge` has the change,
and again after 65 s for a login that was still on its way. The second time can
also end a session with the new password; the client reconnects. Other users'
sessions stay open. This is about IMAP and POP3. An open SMTP session ends without
the agent, at its next recipient or mail
([mail](mail.md#when-you-disable-a-mailbox-or-change-a-password)).

- INFO `revocation: kicked the sessions of users whose access changed` (with
  `users`, `calls` and `kicked`): the normal case. Nothing to do.
- ERROR `revocation: the kicks could not be confirmed` (with a `cause`): sessions
  of these users may still be open. The edge is unhealthy until a later pass
  succeeds; the agent goes on trying.

| `cause` | What to do |
| --- | --- |
| `the doveadm API refuses the agent's key: revoked sessions stay open` | Restart edge Dovecot: it loads the agent's current key |
| `forced close refused: stop not allowed` | Put `stop` into edge Dovecot's `doveadm_allowed_commands` and restart it |
| `the forced close for revoked sessions is not proven`, `the forced close had no effect: old sessions may still be open` | See the messages on the forced close under "Dovecot apply messages" |
| ends in `forced closes are limited to one per hour, next at …` | See "Repeated forced closes" below |
| `no greeting with the Nuntius marker for 5 minutes: the kicks are not confirmed` | Edge Dovecot runs without the agent's `nuntius.conf`, or its LMTP service does not answer. Restart it |
| anything else | The agent is about to close edge Dovecot, or waits for an open change of its set. If it stays, restart edge Dovecot: that ends every session |

The role `edge` also gets the cause `revoked sessions could not be ended for 5
minutes` when edge Dovecot or its API gives no answer that long. Restart edge
Dovecot; no old session survives that.

If the agent cannot tell whether the kicks worked, it stops edge Dovecot and
Docker starts it again: ERROR `forced close: every session of the edge ends and
its Dovecot restarts`. Every client reconnects after about 1–2 s. The agent can
list at most 1024 sessions, which is also what edge Dovecot accepts. Only while
it reloads can there be more for a moment; the next such change then closes them
all once.

**Repeated forced closes.** If the cause stays, every further change of a user's
access needs a forced close. The first three come at least a minute apart, after
that there is at most one per hour, so that the other users can work. Until the
next one, a session of a user who lost access can stay open: about an hour at
most, or 5 minutes more if edge Dovecot does not greet. If `stop` is refused
or has no effect, or the API refuses the agent's key, it stays open until you
restart edge Dovecot. Fix the cause (it stands before the note on the
limit), then restart edge Dovecot. The restart ends every session at once and
starts the count again, unless it follows a `stop` that has not ended Dovecot
yet: that restart still counts as the close's.

These lines are ERROR too. Every session ends once after them:

- `revocation baseline lost: ending every proxied session once`: the replica
  volume was wiped, changed or restored from a copy, or its file cannot be read.
  The agent cannot tell whose access changed.
- `revocation kick set lost: ending every proxied session once`:
  `revocation-kicks.set` in the journal volume is missing or was changed.
- `too many revoked users at once: ending every proxied session instead` (with
  `group` and `limit`): more than 20,000 users wait to be disconnected.

There is nothing to repair. If you did not
restore or replace a volume, find out what did: only the agent may have the
replica and journal volumes writable. Restore a journal volume only as a whole.

## Dovecot apply messages

The agent logs these on stderr with `volume=edge-dovecot` or
`volume=store-dovecot` (pklnx/nuntius#40). Mail data (users, master
passwords, the replica) never waits for them; only that role's Dovecot set
waits.

- WARN `the session state is unknown; the normal reload waits` (with a
  cause): a session row without an IP, a name outside the address grammar, a
  `who` answer too large or malformed. The new set applies on a later pass
  once the state is known. Nothing to do unless it persists.
- Status `deferred`, cause `an old-generation session is still open` (in
  the agent's status, not logged): a session from before the last reload is
  still connected; the new set applies once it ends.
- WARN `the loaded set must be replaced; its next reload does not wait for old
  sessions` (with `need`): the certificate edge Dovecot has loaded is revoked
  or ends within 72 h, a trust anchor changed, or the public certificate ends within
  72 h and a newer one waits. The agent kicks the sessions
  from before the last reload (INFO `kicked old sessions`) and reloads at
  once; those clients reconnect. Sessions opened since the last reload stay
  and go on using the replaced certificate. The store gate ends that: for a
  revoked certificate once it has the new revocation list, otherwise when the
  certificate expires. Nothing to do.
- WARN `a kick failed` or `the kicks did not finish in time`: the reload goes
  on, and the agent checks for left-over sessions afterwards.
- Status `pending`, cause `doveadm API unreachable: the check after the reload
  is open`: the new set is loaded, but the agent could not check for left-over
  sessions. It checks again on every pass; if it persists, read edge Dovecot's
  log.
- ERROR `sessions of an old generation are left after the reload`, `remnants
  of an old generation could not be checked` or `the remnant kick was
  refused`: old sessions may still use the replaced certificate until they
  end. Restart edge Dovecot to end them now. If the cause of the second one
  names the refused `stop`, a forced close was due: fix the allowlist too.
- ERROR `forced close: every session of the edge ends and its Dovecot
  restarts` (with a cause): such a reload was needed, or users lost their access
  ("Revocation messages"), but the agent could not tell or kick the sessions. It stops edge Dovecot; Docker starts it again
  with the new set. Clients reconnect after about 1–2 s, and Postfix retries
  deliveries. WARN `the forced close is done: every session from before it has
  ended` follows. If it recurs, look at the cause: it points at an anvil crash,
  a wrong allowlist or a compromised login process.
- ERROR `forced closes are limited to one per hour`: the third close in a row
  was sent. See "Repeated forced closes" under "Revocation messages".
- ERROR `forced close refused: stop not allowed`: `stop` is missing in edge
  Dovecot's `doveadm_allowed_commands`. The agent put the previous
  `nuntius.conf` back and does not reload. **A revoked or expiring certificate
  then stays loaded until you fix the allowlist** and restart edge Dovecot
  (without a restart the agent tries again after an hour).
- ERROR `the forced close had no effect: old sessions may still be open`: edge
  Dovecot kept running. The agent tries again after a minute, from the fourth
  close on after an hour. Restart edge Dovecot to end the old sessions now.
- Cause `the greeting does not carry the Nuntius marker: restart edge Dovecot`:
  edge Dovecot runs without the agent's `nuntius.conf`, or its LMTP service does
  not answer. The agent neither reloads nor stops it for a new set. Restart it.
- ERROR `edge Dovecot did not return after the forced close: check the restart
  policy`: `edge-dovecot` needs `restart: unless-stopped` or `always`
  (`on-failure` does not start it again, because it ended normally). Otherwise
  read the container's log: `nuntius-dovecot-start` names a refused check.
  Start the container; the agent goes on by itself.
- WARN `the greeting does not carry the Nuntius marker; no reload is
  decided`: after a set was once applied, edge Dovecot greets without the
  agent's marker, so it runs without the agent's `nuntius.conf`. The role is
  unhealthy and the agent decides nothing until the marker is back; restart
  edge Dovecot.
- ERROR `anvil restarted: restart edge Dovecot to restore kicks`: edge
  Dovecot's anvil process has a new pid under the same Dovecot start, so it
  lost its session table and kicks would miss sessions. Normal reloads wait
  until edge Dovecot is restarted; a needed one is a forced close (above).
  If this appears during a needed reload, the agent closes right away, also
  when the new set was loaded already: the cause of the forced close then
  ends in `(seen after the reload)`.
- WARN `the session state is unknown; the next pass probes again` (with
  `cause`): the check after a start of edge Dovecot got no usable answer. The
  agent repeats it on every pass. If it persists, read edge Dovecot's log.
- ERROR `who refused by the doveadm API …`, `process status refused …` or
  `reload refused by the doveadm API …`: the allowlist lacks a command the
  agent needs, or (`the key is not loaded`) Dovecot has not loaded the
  agent's key, typically after `nuntius.conf` was lost while the agent was
  down. Fix the allowlist or restart that Dovecot; the role stays unhealthy
  until Dovecot's next start (a new start clears the cause until it is seen
  again). A refused reload leaves the previous `nuntius.conf` in place.
- WARN `report: the role is not healthy` with the cause `Dovecot does not show the
  set on the volume`, and it stays: typically `nuntius.conf` was lost and that Dovecot
  restarted without it. The agent has written the file again: restart that Dovecot
  once more.
- ERROR `the new set was refused; the previous configuration stays`: Dovecot
  did not load the new set; the agent restored `nuntius.conf` byte for byte
  without a reload and retries only with a new G or after its own restart.
  Dovecot's log names the reason (`Failed to read configuration`).
- WARN `late acceptance of the rolled-back set`: a delayed reload loaded the
  set the agent had rolled back; the agent moved `nuntius.conf` forward to it.
  Nothing to do.
- ERROR `the first set was not loaded`: the first set on a new volume did not
  load; check Dovecot's log. If only the mounted `dovecot.conf` changed in an update,
  Compose does not recreate that Dovecot: `docker compose restart store-dovecot` (or
  `edge-dovecot`) loads it. The agent does not reload it again until G
  changes or the agent restarts; a Dovecot restart that loads it is seen. A
  new G writes and reloads its own set.
- ERROR `a configuration the agent did not write is loaded`, `an unknown
  configuration stays loaded after a reload` or `a restart loaded the
  rolled-back set while the pointer names another`, followed by `agent
  journal recovery required`: something other than the agent wrote into the
  Dovecot volume or its configuration, or something other than Dovecot's
  configuration answered the agent's greeting probe on the private LMTP
  listener. `a restart loaded the rolled-back set while the
  pointer names another` can also follow a Dovecot restart in the instant
  between a delayed load of a refused set and the agent's rollback. Preserve
  the volume and the journal as for every recovery error.

# Development

This repository was `keepia/mail` until it moved on 2026-12-22; older commits
and issues cite that name.

The [agent publication primitives](agent-primitives.md) document the private gate
status socket, durable counter reservations and journal/file recovery contract.

The [agent command](agent.md) and [operator provisioning guide](../operations/agent.md)
describe private bootstrap, role publication and how a store becomes active.

The [stock Dovecot reload measurement](dovecot-reload.md) records how a
`doveadm reload` behaves within the container limits (#37).

This page grows with the code. It describes the setup, the tests, the
database migrations, the `./nuntius` wrapper and the checks that run on every pull
request.

## Setup

- Go: the version in [`go.mod`](../../go.mod) (`toolchain`); with
  `GOTOOLCHAIN=auto` (the default) an older Go downloads it.
- PostgreSQL 18 with a role that may create databases (`CREATEDB`), for the
  database tests. For example:

  ```sh
  docker run -d --rm --name nuntius-test-pg -p 127.0.0.1:5432:5432 \
    -e POSTGRES_USER=nuntius -e POSTGRES_PASSWORD=nuntius -e POSTGRES_DB=nuntius \
    mirror.gcr.io/library/postgres:18
  ```

```sh
make build   # bin/nuntius
```

`nuntius` reads its configuration from the environment:

| Variable | Default | Used by |
|---|---|---|
| `NUNTIUS_DATABASE_URL` | none (required) | `serve`, `migrate`, the [operator CLI](#operator-cli); holds the password and is never logged. URL form only: it must start with exactly `postgres://` or `postgresql://`, without spaces around it (the keyword/value form `host=… password=…` is rejected). Percent-encode `@`, `/`, `?` and `#` in the user or password and `@` in a query value (`%40`, `%2F`, `%3F`, `%23`); a URL that breaks these rules is rejected without showing any part of it |
| `NUNTIUS_LISTEN` | `127.0.0.1:8080` | `serve` and `healthcheck`; flag `--listen` |
| `NUNTIUS_LOG_LEVEL` | `info` | `serve` (`debug`, `info`, `warn`, `error`) |
| `NUNTIUS_KEK_FILE` | `/var/lib/nuntius/kek/kek` | `serve`, `server`, `secrets`: the key-encryption key ([Control secrets](#control-secrets)); its `kek.new` lives next to it |
| `NUNTIUS_ACME_RESOLVER` | none (ACME is off) | `serve`, `tls`: IP address of the validating resolver that knows the ACME issuer. The template sets it to `control-unbound`. Without it no worker starts and no command reaches the issuer ([Public mail TLS](public-tls.md#the-way-out)) |
| `NUNTIUS_MAIL_NAME` | none | `serve`: the mail server's name in DNS, for the MX record and for forwarded mail. `serve` stores it at its start. If it is empty or not a valid name, the stored one stays and the log says so |
| `NUNTIUS_WEB_SOCKET_DIR` | none (no API) | `serve`: directory for the two sockets of [the web pages' API](#the-api-of-the-web-pages) |
| `NUNTIUS_CONTROL_GATE_DIR` | `/var/lib/nuntius/control-gate` | `serve`: the control gate's material ([The control gate's bundle](#the-control-gates-bundle)) |

Commands: `serve` (migrate, create or load the [control
secrets](#control-secrets), write the [control gate's
bundle](#the-control-gates-bundle), then answer `GET /healthz`),
`migrate`, `migrate status`, [`server add`, `server roles`, `server configure`, `server
token`, `server remove`, `server list`](#servers-and-join-tokens), [`secrets export`,
`secrets restore`, `secrets status`](#export-restore-and-status),
`healthcheck`, `--version`, and the [operator CLI](#operator-cli)
(`group`, `domain`, `alias-domain`, `mailbox`, `alias`, `send-as`, `dkim`,
`sending-limit`, `trusted-sender`, `srs`, `ban`, `quarantine`).

### The API of the web pages

`serve` offers the API of the two web pages (pklnx/nuntius#219, `internal/webapi`) on two Unix
sockets, `admin.sock` and `user.sock`, in `NUNTIUS_WEB_SOCKET_DIR`. The template does not set it
yet: without `nuntius-web` nobody would use it. Who sets it must also give the container `nuntius` the
96 MiB for a second Argon2id. While the secrets are locked there is no API.

- **Only `nuntius-web` may reach the sockets** (mode 0600). It chooses the socket by the name of the
  page, passes on `Origin`, `Sec-Fetch-Site`, `Content-Type` and `Cookie`, and sets
  `Nuntius-Client` to the address of the browser's connection, after it has dropped every such header
  that the browser sent. Without exactly one address each call is refused.
- **Routes** are in one list, `webapi.Routes`, and each names its access: `Public`, `Session` or
  `RecentLogin` (a login of the last 5 minutes, administrators only). With a route that names none
  `serve` does not start.
- **A call that changes something** needs JSON, and an `Origin` or a `Sec-Fetch-Site` that fits the stored
  name of the page. If both are there, both must fit.
- **Errors** are `{"error":"<code>"}`. The pages have the texts.

| Call | Body | Answer |
|---|---|---|
| admin `POST /api/setup/totp` | `link` | `setup`, `name`, and the new TOTP secret as `secret`, `uri` and `qr` (rows of 0 and 1). Changes nothing |
| admin `POST /api/setup/password` | `link`, `setup`, `password`, `code` | A session. Uses the link up |
| admin `POST /api/login` | `name`, `password`, `code` | A session |
| user `POST /api/login` | `address`, `password` | A session |
| both `GET /api/session` | | `name`, for an administrator also `recent_login` if it is so |
| both `POST /api/logout` | `{}` | `{}` |

| Code | Status | Meaning |
|---|---|---|
| `login_failed` | 401 | Name, password or code wrong, or the code was used before: never which |
| `no_session` | 401 | No session that counts |
| `recent_login_needed` | 403 | Log in again |
| `wrong_origin`, `not_json`, `bad_request`, `not_found` | 403, 415, 400, 404 | The call is not as the page makes it, or the page has no name |
| `link_invalid` | 403 | The link is wrong, used or over |
| `setup_outdated` | 409 | Begin again: the set-up was begun anew, or `serve` restarted |
| `code_wrong`, `password_too_short`, `password_too_long`, `password_not_allowed` | 422 | Set-up only |
| `too_many_attempts` | 429 | A limit or a ban; `Retry-After` says how long |
| `busy`, `unavailable` | 503 | Try again; `unavailable` is also in the log |

- **Login.** Name, password and code go in one call, so no answer tells a password without a second factor.
  A wrong name costs the same Argon2id. A login always makes a new session and ends the one that
  the browser had; so a recent login is a new one.
- **Limits**, counted in memory and apart for the two pages, for wrong logins in 10 minutes. A *guess* is a
  password for an account that this address (IPv6: a /64) has not tried in the last 24 hours. Every other wrong
  login is a *repeat*. The code does not matter for that: else a ban would show that only the code was wrong.
  What is remembered is 8 bytes of an HMAC with a key of this process.
  - **A ban: 10 guesses of an address**, or 30 if it had a good login at this page in the last 24 hours. It holds
    for both pages and on every edge, for 1, then 4, then 24 hours. As at the [edges](edge-service.md#bans), repeats
    do not count, and a good login does not clear the count.
  - **Shared limits: 10 guesses for an account**, whether it exists or not, and **50 (administrators) or 200 (users) in
    all**. Repeats do not count. When the limit in all stops a login, the log has a WARN, at most once an hour.
  - **Limits of one address alone, without a ban: 30 wrong logins, 10 of them for one account, repeats included, and
    5 guesses for one account.** Above them only this address waits. They also hold for a network that is never banned.
  - **No address can hold others back alone.** That is why one address has only 5 of the 10 guesses for an
    account. Who changes one of the numbers must keep this (`TestOneAddressHoldsNobodyBack`). Several addresses together
    still can, for up to 10 minutes each time.
  - **10 wrong codes with the right password in 24 hours** stop that administrator's password login, repeats
    included. The log says so, the answer does not. The count belongs to the TOTP secret: after
    `admin reset` and a new set-up it starts from zero.
- **Argon2id** has one place for both pages, beside the hash lock: a flood of logins does not hold up a command.
  Eight logins of each page can wait for it, 4 from one address, for 5 seconds. Administrators go first.
- An old hash of a mailbox becomes Argon2id at the first right login. That is a change of the hash, so the
  open mail sessions of this mailbox end once, and its programs log in again.

## Tests

This is the test command the implementer and reviewer agents run:

```sh
make test       # all tests, -race -shuffle=on -count=1, with TEST_DATABASE_URL
make test-unit  # the tests that need no database; the database tests skip
make lint       # golangci-lint (.golangci.yml), version pinned in the Makefile
make vuln       # govulncheck, version pinned in the Makefile
make sqlc       # regenerate internal/store/db (sqlc, version pinned in the Makefile)
make sqlc-check # fail if internal/store/db differs from what sqlc generates
```

`make test` uses `TEST_DATABASE_URL` (default
`postgres://nuntius:nuntius@localhost:5432/nuntius?sslmode=disable`). Every
database test creates a database of its own, `nuntius_test_<hex>`, and drops
it when it ends (`internal/store/storetest`). Without `TEST_DATABASE_URL`
the database tests skip, except in CI (`CI` set): there they fail, so CI
never passes with them skipped. The tests of `internal/agent` that write a
Dovecot volume need group 61143 and follow the same rule: without it they
skip, in CI they fail. The CI job `test` adds the group with `setpriv`; in a
container use `--group-add 61143`. It also puts the tests' temporary files on
a 2 GiB tmpfs (`TMPDIR`), because the agent tests fsync a lot, and Go's build
files on the disk (`GOTMPDIR`; the test binaries run without it, because
`t.TempDir` prefers it to `TMPDIR`). So a test must not need a real disk under
`TMPDIR`. Test rules: `.claude/rules/go-tests.md`.

CI runs the jobs `test` (against a `postgres:18` service), `lint` and
`vulncheck` on every pull request and every push to `main`.

The shared edge replica, lookup and password-verifier contracts, including the
focused native benchmarks and pinned-Dovecot interoperability harness, are in
[Edge contracts](edge-contracts.md). They select no production rehash
write-back protocol. The local edge service, `nuntius edge`, with its
Dovecot authentication over the Lua passdb, socketmaps, status socket, the
real-Dovecot and real-Postfix tests and the login throughput measurement,
is in [Edge service](edge-service.md).

The source publication and operator-addressing foundation is described in
[Desired-state publication](desired-state-publication.md). Its acceptance is still
in progress; HTTP and agent integration are separate implementation parts.

## Database migrations

Migrations are SQL files for [goose](https://github.com/pressly/goose) in
`internal/store/migrations/`, embedded in the binary. `00001_baseline.sql`
is a no-op; `00003_control_secrets.sql` holds the control secrets (#96).
`00004_data_model.sql` holds the data model (#95; numbered after 00003,
which merged first, so 00002 stays unused): customer groups,
domains, alias domains, servers, stores, mailboxes, aliases with their
targets, send-as grants and the audit log, with the triggers that keep
groups apart and addresses unique. `00005_pki.sql` holds the issued
certificates, the newest revocation list of each anchor and the join
tokens (#96 part 2), with foreign keys to `servers`. `00010_sending.sql` holds
the data for sending to the internet (pklnx/nuntius#159). Its Down refuses while
a DKIM or SRS key, an outside target, a trusted sender or a valid certificate of
a filter gate exists, because 0.2.0 cannot hold them: then only the backup of
the database leads back. `00011_bans.sql` holds the bans of all edges and the networks
that are never banned (pklnx/nuntius#161); its Down drops both. `00012_edge_gate_bundle.sql`
allows version 3 of the stored source (pklnx/nuntius#160); its Down makes control publish
again. `00013_refused_mail.sql` holds the mail that the filter refused, sealed, and for how
many days it is kept (pklnx/nuntius#164); its Down deletes all of it.
`00017_admins.sql` holds the names of the two web pages, the administrators with their
passkeys, one-time links and sessions, the sessions of users, and bans without an edge,
which come from the pages (pklnx/nuntius#219); its Down drops all of it, and with it the
administrators.

- The queries are in `internal/store/queries/`; sqlc (version pinned in the
  Makefile) generates typed Go from them into `internal/store/db/`, reading
  the schema from the migrations' Up sections. `make sqlc` regenerates the
  code after a change to a query or a migration; `make sqlc-check` fails
  when the generated code differs, and CI's `lint` job runs it. Never edit
  `internal/store/db/` by hand.
- Every write of the store API runs in one READ COMMITTED transaction with
  a lock timeout and adds one `audit_log` row; the triggers refuse other
  isolation levels. The advisory lock classes and the global lock order
  are in `internal/store/locks.go`.
- goose orders migrations by number, but refuses a lower version that
  arrives after a higher one is applied, so the pull request that merges
  second renumbers its migration above main's highest (#95, cross-plan
  decision CD-C1).
- The Compose `postgres` service runs with `log_error_verbosity=terse`, so
  its log has no DETAIL, which for a refused `mailboxes` row would quote the
  password hash. For an investigation an operator can temporarily run
  `ALTER DATABASE nuntius SET log_error_verbosity = 'default'`, which overrides
  the flag for new connections, and must reset it afterwards
  (`ALTER DATABASE nuntius RESET log_error_verbosity`): while it is set, the
  log may contain row contents, password hashes included. `nuntius`
  refuses a `default_query_exec_mode` other than `cache_statement` in the
  database URL, so values reach PostgreSQL as bound parameters, never as
  statement text that it would log.

- `nuntius migrate` applies the pending migrations; `nuntius migrate
  status` lists them.
- `nuntius serve` applies them first and opens its listener only
  afterwards, so a healthy `/healthz` also means the schema is current.
- Two instances starting at once apply each version once: goose takes the
  PostgreSQL advisory lock `4097083626` (goose's default lock id). It polls
  every 5 s for up to 5 minutes; after that `serve` and `migrate` exit 1
  with an error naming the lock, and `serve` never listens.
- Never edit a migration that is on `main`; add a new one. `Down` must work
  and is tested. Rules: `.claude/rules/migrations.md`.

## Public mail TLS

[Public mail TLS state](public-tls.md) describes the state, the ACME worker and what
control answers each edge; [the operator page](../operations/tls.md) describes the
`tls` commands. The [front on port 443](public-tls.md#the-front-on-port-443) (`edge-front`)
is in the template and waits for challenges, which
[the agent](agent.md#public-tls-pklnxnuntius100) fetches from control. The worker
waits until an operator configures ACME, and there is no public mail listener.

## Control secrets

`serve` creates the control secrets at its first start and loads them at
every later one, after the migrations and before it listens (#96 part 1;
`internal/secrets`, `internal/pki`):

- **The key-encryption key (KEK)** is the file `NUNTIUS_KEK_FILE`
  (`/var/lib/nuntius/kek/kek`) on the named volume `nuntius-kek`, which only
  `nuntius` mounts. The file is one line, `nuntius-kek-v1 <base64url of 32
  random bytes>`, mode 0400, owner 65532, in a 0700 directory that the
  image ships with that owner and mode (Docker copies them into a new,
  empty volume). It is never in the database or in `.env`. `serve` opens
  it with `O_NOFOLLOW|O_NONBLOCK` and checks type, mode and owner on the
  opened file: a link, a FIFO, a directory, group or other permission
  bits, another owner than the process, or any other content is refused,
  and the error never quotes the file.
- **The secrets** are six rows of `control_secrets` (the keys of the four
  anchors `store-client`, `groupware-client`, `agent` and `service`, the
  store master password, and the global mail_crypt key pair) and one
  `secret_keyring` row with the KEK id and a random deployment id. Each
  value is sealed with AES-256-GCM (random nonce) under a key derived from
  the KEK with HKDF-SHA256; the additional data binds it to its name,
  version, KEK id and public part, so a row copied to another name or
  paired with another certificate does not open. The database holds only
  ciphertext: a dump without the KEK reveals no secret.
- **Keys for sending** (`internal/secrets/mailkeys.go`) are further rows, sealed
  the same way: each DKIM key is `dkim/<id>` in version 1 with its public part,
  the SRS key is `srs` with at most two versions. `serve` does not open them at
  its start, so a broken one does not lock control; `secrets export` checks
  every row and names a broken one. No command prints a private part.
- **Losing the KEK loses all mail** (the mail_crypt key is sealed under it)
  and every certificate, and it is not in a database dump. Run `./nuntius
  secrets export` ([below](#export-restore-and-status)) and keep the export
  and its passphrase apart from the server. At the first start `serve`
  logs, at WARN, `control secrets created: the key-encryption key is
  /var/lib/nuntius/kek/kek on the volume nuntius-kek. … Run ./nuntius secrets
  export now and keep the export and its passphrase apart from this
  server.`; while the secrets have never been exported, every later start
  logs the same text as `control secrets never exported: …`, and every
  `server` and `secrets` command prints it to stderr.
- **The first start** writes `kek.new` (`O_EXCL`, fsync), commits the
  keyring and the six secrets in one transaction, then links `kek.new` to
  `kek` (never over an existing file), removes `kek.new` and syncs the
  directory. It holds the bootstrap lock, a session-level advisory lock
  (`internal/store/locks.go`, class 9601, key 0) on a connection of its
  own, from before it reads anything until the link is synced. Commands
  that read the secrets take the same lock shared, for at most 30 s.

**Locked.** `serve` never generates over existing secrets. When the files
and the database do not fit together, it logs one ERROR `control secrets
locked: …`, keeps running and answers `/healthz` with 503 `secrets
unavailable` (so `nuntius` shows unhealthy, but `docker compose exec` still
works, and so does `./nuntius secrets restore`). Fix the cause, then start it
again (`docker compose restart nuntius`). There is no shell in the image: to
look at or change the volume, stop `nuntius` and use a one-shot container of
the pinned `postgres` image of `docker-compose.yml`, which is present
wherever `nuntius` runs, with the volume mounted and no network:

```sh
docker compose stop nuntius
PG_IMAGE=$(docker compose config --images postgres)
docker run --rm --pull never --network none --user 65532:65532 \
  -v nuntius_nuntius-kek:/kek --entrypoint ls "$PG_IMAGE" -la /kek
docker compose up -d --no-build --pull never nuntius
```

Each locked state, its message and its recovery (C14; "one-shot" is the
container above, with the `--entrypoint` and arguments given):

| State | Message starts with | Recovery |
|---|---|---|
| No `kek`, secrets in the database | `KEK missing` | With an export: `cat <passphrase-file> <export-file> \| ./nuntius secrets restore`, then restart `nuntius` ([below](#export-restore-and-status)). Otherwise restore `kek` from a backup of the volume `nuntius-kek`, or restore the database that belongs to the lost KEK. |
| No `kek`, a `kek.new` that is not the database's KEK (or does not load) | `stray kek.new` | It is kept. If it is not a KEK you need (a partial write), remove it: one-shot `--entrypoint rm … /kek/kek.new`. Then recover as for `KEK missing` (restore refuses while a `kek.new` is in the way). |
| `kek` present, no secrets in the database | `KEK without secrets` | Restore the database that matches this KEK. Only for a fresh install, where no mail and no database were ever there, remove the volume `nuntius-kek` with `nuntius` stopped (`docker volume rm nuntius_nuntius-kek`): without this key, or an export of it, stored mail cannot be read. |
| `kek` of another deployment (ids differ) | `wrong KEK`, naming both ids | Restore the database that belongs to this `kek`, or remove the wrong `kek` (one-shot `--entrypoint rm … /kek/kek`, after you have a copy or know it is not needed) and recover as for `KEK missing`. |
| `kek` matches, `kek.new` differs | `stray kek.new` | It is kept: remove it once you know it is not needed (one-shot `--entrypoint rm … /kek/kek.new`). |
| `kek` refused for its owner or mode | `KEK file refused` | Repair it as root: one-shot with `--user 0 --entrypoint chown … 65532:65532 /kek/kek`, then `--user 0 --entrypoint chmod … 0400 /kek/kek`. |
| `kek` refused for its form (a link, not one KEK line) | `KEK file refused` | Remove it (one-shot `--entrypoint rm … /kek/kek`) and recover as for `KEK missing`. |
| A sealed row does not open, or a secret is missing | `sealed secret does not open` or `control secrets incomplete` | The database was changed or mixed with another one: restore it from a backup that matches the KEK. |
| (commands only) `kek.new` matches the database, `kek` missing | `bootstrap in progress` | Start `nuntius`: `serve` finishes the link at its start. |

A `kek.new` is removed only when the keyring is empty and there is no
`kek` (an interrupted first start, which then starts over), or when it is
identical to `kek`. A `kek.new` that matches the database while `kek` is
missing (a crash between the commit and the link) is linked into place at
the next start; a command that meets this state reports `bootstrap in
progress`.

### Export, restore and status

#96 part 2 (`internal/secrets/export.go`). Every command reads the secrets
under the bootstrap lock (shared; `restore` exclusive) and refuses in any
locked state above.

- **`./nuntius secrets export < <passphrase-file> > <export-file>`** writes one
  PEM block `NUNTIUS SECRETS EXPORT` with the headers `Version: 1`,
  `KDF: argon2id`, `KDF-Params: m=65536,t=3,p=4`, `Salt` (16 random bytes,
  base64), `KEK-Id` and `Created`, in that order. The body is AES-256-GCM
  under Argon2id(passphrase, salt) with the header text as additional
  data, so a changed header does not open; it holds the KEK, the deployment
  id and every `control_secrets` row as stored. The export plus its
  passphrase hold every secret. It then sets `last_export_at`, which ends
  the warning.
- **The passphrase** is the first line of stdin, without its newline, 16
  characters to 1024 bytes. It is never taken from an argument or the
  environment (which `ps` and `docker inspect` show), and stdin from a
  terminal or any other device is refused, because it would echo. Through
  `./nuntius` stdin is a pipe or a file.
- **`cat <passphrase-file> <export-file> | ./nuntius secrets restore`** writes
  only the KEK file, and only when it is missing, no `kek.new` is in the
  way, and the database's keyring has the export's KEK id. It recomputes
  the KEK id from the exported KEK and opens the database's sealed secrets
  under it before it writes anything, so a forged header is refused. It
  writes through the bootstrap's own path (`kek.new` with `O_EXCL`, fsync,
  link, directory fsync), never replaces a KEK and never writes a database
  row. Then restart `nuntius`. A lost database as well (full restore) comes
  with 0.6.0; the export already carries the sealed rows for it. An older
  export also opens keys that were made after it, as long as the database is
  there: they are sealed under the same KEK.
- **Argon2id** (64 MiB) runs inside the hash lock (`store.WithHashLock`,
  class 950204), taken after the bootstrap lock, so at most one Argon2id
  runs at a time across every `nuntius` process (#95 CD-C4). After 60 s
  the command exits 1 with `another nuntius command is hashing a
  password; try again`.
- **`./nuntius secrets status`** prints the KEK id, the deployment id, when the
  secrets were created, the last export (or `never`), each anchor's SPKI
  SHA-256 and expiry, the SHA-256 of the mail_crypt public key, and whether
  the store master credential is present. It prints no secret value.

### Servers and join tokens

#96 part 2 (`internal/join`, `cmd/nuntius/server.go`):

- **`./nuntius server add <name> --roles <role,…> [--ttl <duration>]`** adds a
  server (a lowercase DNS label of 1–63 characters; roles `control`,
  `edge`, `store`, `filter`, `groupware`, at least one, each once) that has
  not joined, and prints its join token once on stdout. The token is
  `nuntius-join-v1.` and base64url (no padding) of a 16-byte id, a 32-byte
  secret and the SHA-256 of the service anchor's SubjectPublicKeyInfo (the
  pin). Control stores only the id and the SHA-256 of the secret, and never
  logs the token. `--ttl` is 1 h by default, from 5 min to 24 h.
- **`./nuntius server token <name> [--ttl]`** prints a new token for a server
  that has not joined and was not removed; its older unused tokens stop
  working. With `--rejoin` (pklnx/nuntius#12) it does so for a server that has
  joined, and prints on stderr that the present agent of that server is locked
  out as soon as the token is used. The token has no mark of its own: without
  the flag a joined server gets none, and a redeem refuses a token from before
  `joined_at`. So `--rejoin` refuses while the clock is before `joined_at`.
- **A redeem** (N4's join handler calls `join.Redeem`) locks the server row,
  then the token row (the order of `server remove`, so the two never
  deadlock), checks that the token is unused, valid and unexpired and the
  server not removed, compares the secret in constant time,
  and only then marks the token used, issues the agent certificate (URI
  `nuntius:agent:<server-id>`) and sets `joined_at`. A wrong secret does not
  consume the token. It returns the agent certificate, the service anchor
  and the service list.
- **A redeem for a server that has joined** (a rejoin) also takes the CRL lock,
  between the server row and the token row. In the same transaction it revokes
  every unrevoked certificate of the server (`superseded`), reissues all four
  lists, and deletes the server's rows in `agent_status`, because the new agent
  counts its reports from 1 again. `joined_at` stays. Control logs a WARN with
  the server, the new serial and the number of revoked certificates; the audit
  row has them too. For a read of the old agent that waits for the server row
  meanwhile, the second check of the lists in `authorize` is the only
  protection (`TestReadDuringRejoinIsRefused`). Store gate certificates are
  revoked too, by an [exception of the maintainer](architecture.md#accepted-risks-of-m1).
- **The agent's side** (`join.Join`, for N4's agent): it checks that the
  join listener's leaf chains to the pinned anchor with the name
  `control.nuntius.internal`, fetches the lists without sending anything,
  accepts the service list only if the pinned anchor signed it
  (`join.VerifyFetchedLists`), checks the leaf against it, and only then
  sends the token and its CSR.
- **`./nuntius server roles <name> --add filter`** gives a server the role
  `filter` without a new token: it keeps its name, id and certificate.
  `--remove filter` takes the role away, deletes the addresses of the filter
  gate and revokes the filter's certificates, and no others. No other role changes after a server has joined. At most 8 servers that
  are not removed have the role; `server add` counts them too.
- **`./nuntius server configure <name>`** sets the server's gate addresses. It may
  also correct the address of an active store
  ([Operator configuration](desired-state-publication.md#operator-configuration)).
  `--filter-gate-ipv4` and `--filter-gate-ipv6` need the role `filter`, an address
  inside the mesh, and one that no other gate has. An address that is not given
  stays; `server remove` frees both.
- **`./nuntius server remove <name>`** revokes every certificate of the server
  (`cessationOfOperation`), invalidates its tokens, sets `removed_at` and
  reissues all four lists, in one READ COMMITTED transaction that locks the
  server row first, then the CRL lock, then counts the mailboxes on the
  server's stores. It refuses the control server and a store server whose
  stores hold mailboxes (moves come in 1.1.0). A mailbox insert reads the
  server row `FOR SHARE` (T7), so it either commits first and is counted,
  or waits and is then refused. The row is kept, for the lists.
  If the new lists would be too large to publish, it fails and changes nothing;
  `--force` commits all the same and fails afterwards
  ([Revocation lists too large](../operations/agent.md#revocation-lists-too-large)).
- **`./nuntius server list`** shows name, roles, the state of the store
  (`joining`, `active`, or `-` without a store and for a removed server), the release
  that its agent last named (`0.2.0 (needs the update)` if control does not serve it), joined,
  removed, the expiry of the agent certificate and the ID that `tls configure --edge`
  takes, and no secret.

### Certificates and revocation lists

#96 part 2 (`internal/pki/issuer.go`, `crlissuer.go`). Every issued leaf is
recorded in `certificates`. `pki.IssueForServer` issues only what the
server's roles allow (CD13): `edge-dovecot` to an edge, a store gate's
server certificate to a store, an agent certificate to any server; never
the control gate's name. The newest list of each anchor is in
`anchor_crls`, valid for 7 days. All four are reissued at every generation
(N4), at once after a removal, and when the oldest is at least 23 h old
(`serve` checks at its start and every hour). A reissue takes the CRL lock
(class 9602) before it reads a number or the revoked set, signs number +
1, stores it and sends `NOTIFY nuntius_crl` in the same transaction, so no
number has two contents and a listener hears only of committed lists.

### The control gate's bundle

#96 part 2, CD34 and CD35 (`internal/gatebundle`, `internal/controlgate`).
`serve` issues the control gate's server certificate itself (service
anchor, serverAuth, the one DNS name `control.nuntius.internal`, recorded
with purpose `control-gate` and no server) and writes it with its key, the
agent and service anchors and their current lists into
`NUNTIUS_CONTROL_GATE_DIR`, the volume `control-gate-pki`. Only `nuntius`
mounts it, read-write; the control gate (#97 part 2) mounts it read-only.

- **Files:** `bundle.pem` (mode 0400) holds, as PEM, the leaf, the service
  anchor as presented, the leaf's key (PKCS#8), then each anchor's
  certificate and its list with the header `Nuntius-Anchor`. `generation`
  (mode 0444) holds a decimal number. Both are owned by 65532 in a 0700
  directory.
- **The writer** is one goroutine of `serve`. Before changing published
  files or cleaning temporaries, it creates the empty writer-private
  `publication.pending` marker (0400, `O_EXCL|O_NOFOLLOW`) and syncs the
  directory. A retry retains an existing marker. It then removes leftover
  `bundle.pem.tmp` and `generation.tmp` (unlink), writes `bundle.pem.tmp`
  with `O_EXCL|O_NOFOLLOW`, syncs and renames it, then does the same for
  `generation`. After syncing the directory, it unlinks the marker and
  syncs the directory again. A crash therefore leaves either evidence of
  an unfinished write or a durably published bundle and generation. The
  generation is the file's value + 1 (1 on a new volume); when `generation`
  is missing or invalid
  next to a bundle, it continues at the current Unix time. A reader sees
  the old complete bundle or the new one, never a mix.
- **When it writes:** at every start before `serve` listens (the first
  start included, so before any server joins), at every hourly tick, after
  every (re)connect of its own LISTEN connection, and at every `NOTIFY
  nuntius_crl` (also from a `server remove` in a CLI process). It rewrites
  when the bundle is missing or invalid, when its leaf is due for renewal
  (10 days after NotBefore: a new key and leaf), or when its anchors or
  lists differ from the stored ones. It also completes interrupted
  publication when the marker or a temporary remains, or the generation
  is missing or invalid, keeping a current bundle's leaf and key. An
  unchanged, complete publication causes no writes. A failure to write
  at the start stops `serve` before it listens, except when the lists are too large
  for the file: then the old bundle stays, and control logs an ERROR.
- **Readers** (`gatebundle.Read`, `gatebundle.ReadGeneration`) open both
  files with `O_NOFOLLOW|O_NONBLOCK`, check by `fstat` that they are
  regular files, read at most 64 KiB and 32 bytes, and never quote a
  refused file. `generation` must match `^(0|[1-9][0-9]{0,18})\n?$`; a
  reader applies any valid value that differs from the one it holds.
  `Read` checks that the key belongs to the leaf, that the leaf chains to
  the bundle's service anchor with serverAuth and exactly one DNS name (any
  name: callers check it), and that each list is signed by its anchor. It
  does not refuse a bundle because a list has passed its nextUpdate: each
  holder verifies the lists itself with `pki.VerifyCRL` against the list
  it holds. N4's agent writes the store gates' bundles in the same format.


## Gates

`nuntius gate` runs the role's compiled listener table. It takes
`--role control|store|edge|filter`, `--private` (comma-separated fixed IP literals),
`--dir` (absolute material directory), and optional `--max-conns`. Control,
store and filter also require `--mesh` and `--target`. Store, edge and filter require
`--control` and `--mesh-net`; edge refuses `--mesh` and `--target`, and
control refuses `--control`. Host names and wildcard addresses are refused.
The Compose file supplies these flags; gates never resolve DNS.

The four gates run as 65532 with no capabilities, a read-only root,
32 MiB memory (the edge gate 224 MiB, the store gate 128 MiB, the filter gate 96 MiB), 64 pids, `GOMEMLIMIT=24MiB` and `GOMAXPROCS=2`. Connection caps
are control 128, store 256, edge 512 and filter 128. The edge gate has 72 more for the filter. On the control gate the join port gets 16 of
them and leaves the others to the agents; the agent port leaves those 16 free. One server
gets four connections on the agent port. Because several servers can share one address,
an address is bounded only while it has shown no certificate: half of the join port's
places, and a quarter of all for handshakes on the agent port. A connection of either
port ends after 30 seconds, on every gate that has it. Raising a cap requires remeasuring
traffic and stalled-reader cgroup memory against the limit; Go heap
or RSS is insufficient because the sockets' memory in the kernel counts.

`control-gate-pki` is writable only by nuntius and read-only in control-gate.
`store-gate-pki` and `edge-gate-pki` are read-only in their own gate; the
agent provisions them. The edge contains only `egress.json` and
`generation`, never a private key. Store routes use four-port blocks: P
IMAP, P+1 POP3, P+2 LMTP, P+3 reserved. Writers publish material before a
strictly increasing generation; readers apply any valid differing value,
while CRL-number checks prevent rollback.

`healthy (waiting for material)` means **not provisioned**. No ingress
listens in that state; static control egress still allows joining. The gate
logs `waiting for material in <dir>: no generation file` at WARN on startup
and hourly. Inspect `docker compose logs store-gate edge-gate` if it persists.
A successful swap logs `applied generation N`; a refused generation logs
its reason and is retried while the last valid material keeps serving.
Expired material is unhealthy and closes its ingress and open sessions.
Control's join listener remains available with a valid leaf even when
lists have expired. `/healthz` is loopback-only at 127.0.0.1:8080.

The agent API `:8081` accepts only the control gate's two control-private
source addresses and requires one valid PROXYv2 header with the leaf TLV.
There is no headerless fallback. No control-private container has NET_RAW
or NET_ADMIN. The receiver re-verifies the leaf and server row; the gate
provides proof of possession, not authority to bypass those checks.

Compose tests 18–21 check mounts, every listener from every network, TLS
identities, cgroup memory under traffic, read-only reload and the native
Dovecot CRL matrix. The test-only `tools/gate-probe` binary generates its
PKI at runtime and never enters a production image. Both native CI
architectures run the unchanged template with verified images. The Dovecot
CRL matrix in architecture section4 records corrected native measurements
with atomic verified publication: all four cases accept with both store
sessions. Earlier B–D results reused A and are invalid. The accepted-risk
restrictions remain. Both
native resource matrices passed under 32 MiB at 256 store (192 until
pklnx/nuntius#5) and 512 edge connections;
architecture section 9 records exact cgroup peaks, CPU work and measurement
limits. A configuration check alone is not a mail-flow result.

Compose test 25 (`scripts/compose-store-test.sh`, pklnx/nuntius#5) checks the
store's Dovecot: its session limits against the gate's cap and `pids_limit`,
a full mailbox (452, never a bounce, and the move to the trash), the limit per
user and address, POP3 over the master user, compressed
mail from another writer, another mail key, that no text of a mail is in plain
text in the store's files, and the memory held while test 19
opens every session.

## Operator CLI

`nuntius` manages the data model (#95 part 2): customer groups,
domains, alias domains, mailboxes, aliases and send-as grants, each with
`add`, `list` and `set`. In the template they run through the
[wrapper](#wrapper), for example `./nuntius mailbox list`. They read
`NUNTIUS_DATABASE_URL` as `migrate` does. Every write is one transaction of
the store API with an `audit_log` row (the 30-day purge runs with each
write), and the hash never appears in an audit row, an output or an error.

| Command | Flags | Output |
|---|---|---|
| `group add <name>` | | `group <name> added` |
| `group list` | | `GROUP  DOMAINS` |
| `group set <name>` | `--name <new>` | `group <new> updated` |
| `domain add <domain>` | `--group <g>` (required) | `domain <domain> added to group <g>` |
| `domain list` | `--group` | `DOMAIN  GROUP  ACTIVE  SENDING` (`on` or `off`) |
| `domain set <domain>` | `--active=<bool>` (the group never changes) | `domain <domain> updated` |
| `alias-domain add <name>` | `--domain <d>` (required) | `alias domain <name> added for <d>` |
| `alias-domain list` | `--domain`, `--group` | `ALIAS DOMAIN  DOMAIN  GROUP  ACTIVE` |
| `alias-domain set <name>` | `--domain <d>` (same group), `--active=<bool>` | `alias domain <name> updated` |
| `mailbox add <addr>` | `--quota` (required), `--store <gate-name>`, `--imap`, `--pop3`, `--smtp` (default true), `--password-stdin` or `--password-hash-stdin` | `mailbox <addr> added on store <gate-name>` |
| `mailbox list` | `--domain`, `--group`, `--store` | `ADDRESS  GROUP  STORE  QUOTA  IMAP  POP3  SMTP  STATE  SCHEME` (the scheme only, never the hash) |
| `mailbox set <addr>` | `--quota`, `--imap`, `--pop3`, `--smtp`, `--state active\|disabled`, `--limit-hour <n\|default>`, `--limit-day <n\|default>`, `--password-stdin` or `--password-hash-stdin`; no `--store` | `mailbox <addr> updated` |
| `alias add <alias-addr>` | `--target <addr>`, `--add-external <address>`, both repeatable, at least one | `alias <alias-addr> added (<n> targets)` |
| `alias list` | `--domain`, `--group` | `ALIAS  TARGETS  ACTIVE` (targets sorted, comma-separated, outside ones last) |
| `alias set <alias-addr>` | `--add-target`, `--remove-target`, `--add-external`, `--remove-external` (repeatable), `--active=<bool>` | `alias <alias-addr> updated` |
| `send-as add <addr> <addr-or-@domain>` | | `<addr> may send as <x>` |
| `send-as list` | `--mailbox`, `--group` | `MAILBOX  SEND AS  ACTIVE` |
| `send-as set <addr> <addr-or-@domain>` | `--active=<bool>` (revokes or restores) | `send-as <addr> <x> updated` |
| `dkim add <domain>` | `--selector` (default `n` and the date) | the DNS record of the new key and the next step |
| `dkim show <domain>` | | the keys, their state and DNS records |
| `dkim activate <domain>` | `--selector` (required) | what signs now, and what to do with the key before |
| `dkim retire <domain>` | `--selector` (required), `--now` | the key is deleted, and which DNS record can go |
| `domain sending <on\|off> <domain>` | | `sending is on for <domain>` |
| `domain dns <domain>` | | the DNS records as lines of a zone file |
| `status` | | for each server with the role edge or filter: how much mail waits and since when, whether the filter takes mail, the age of the edge's data; warnings on stderr, exit code 0 |
| `sending-limit show` | | the limits, and the mailboxes with limits of their own |
| `sending-limit set` | `--mailbox-hour`, `--mailbox-day`, `--edge-hour` | the limits that hold now |
| `trusted-sender add\|remove <domain> <network>` | | `<network> may now send mail as an address of <domain>` |
| `trusted-sender list [<domain>]` | | `DOMAIN  NETWORK` |
| `srs rotate` | `--now` | whether the key before still counts |
| `ban list` | `--all` | `NETWORK  STARTED  ENDS  PROTOCOL  GUESSES  EDGE` (with `--all` also `STATE`), and the networks that are never banned |
| `ban remove <address or network>` | | `the ban of <network> is removed; each edge follows with its next exchange, usually within 15 seconds` |
| `ban allow <network>` | `--remove` | `<network> is never banned from now on (bans ended: <n>)`, or `<network> can be banned again` |
| `quarantine list` | `--reason`, `--from`, `--to`, `--limit` (default 50) | `NUMBER  RECEIVED  SIZE  REASON  COPY  FROM  TO  SUBJECT`, then how much is used, how many mails have no copy, and which filters hand over none now |
| `quarantine show <number>` | | the data about the mail, to whom it was released and what became of it, and its header lines, never the text |
| `quarantine export <number>` | `--with-virus` | the mail, byte for byte; never to a terminal |
| `quarantine release <number>` | `--again`, `--with-virus` | who has the mail after at most 30 seconds, and what goes on by itself; exit 1 if nothing was ordered or a mailbox did not get it |
| `quarantine delete <number>...` | or `--reason`, `--before <day>` and `--yes` | `refused mail <numbers> deleted`, or `refused mails deleted: <n>`; without `--yes` it only counts |
| `quarantine retention [<days>]` | `--yes` | `refused mail is kept for <n> days` |
| `admin add <name>` | | `administrator <name> added`, and the link for the set-up of the login |
| `admin list` | | `NAME  PASSWORD  PASSKEYS  LINK` (never the link itself) |
| `admin reset <name>` | | `administrator <name> reset: the password, the passkeys and the sessions are gone`, and a new link |
| `admin remove <name>` | | `administrator <name> removed` |
| `web set` | `--admin-name`, `--user-name`, at least one; `--yes` | the names of both pages, and who needs `admin reset` |

- **Values.** Names are lowercased (ASCII only) and must match the
  schema's patterns: a group is one DNS label; a domain two or more, with
  IDNs as A-labels (`xn--…`); a local part is `a-z`, `0-9`, `.`, `_` and
  `-`, at most 64 characters, without `..`, `+` or `*`; an address is at
  most 254 characters. `<addr>` is `local@domain` on a domain, never on an
  alias domain; `<alias-addr>` may also be `@domain`, the domain's
  catch-all. Alias targets are mailboxes of the alias's own group, so
  aliases never chain; for addresses outside see the next point. `--quota` takes `unlimited` or `0`, a number of
  bytes, or a number with `KiB`, `MiB`, `GiB` or `TiB`; `list` shows the
  largest unit that divides it exactly. Boolean flags take `--flag=false`.
  A `set` needs at least one change flag. A disabled mailbox has no login
  and its mail is refused as for an unknown address (maintainer decision on
  #95 Q1; #99 implements it).
- **Sending to the internet** (pklnx/nuntius#159). These commands store the data.
  The filter signs with it ([who sends a mail](architecture.md#who-sends-a-mail)), and the edge
  sends only for a domain that is on ("Mail to other servers" in
  [section 3](architecture.md#3-lookups-go-service-local-to-each-edge)). In `dkim`, `domain sending` and
  `domain dns`, `<domain>` may also be an alias domain, which has keys and a
  switch of its own.
  - The way for a domain: `dkim add`, publish the record, `dkim activate`,
    `domain sending on`. No command asks DNS. A domain that sends always has an
    active key; the database refuses anything else.
  - A name has at most one new and one active key. The key that was replaced can
    be activated again until it is retired. It can be retired after 14 full days,
    or at once with `--now` if it was stolen.
  - **An alias leads outside** with `--add-external`, while sending is on for its domain.
    A catch-all cannot. The address may have capitals, which become small letters, and
    `+`, `=` and `'` before the `@`. It must not be in a domain, an alias domain or at
    the mail name of this installation. The first one makes the SRS key. Mail
    from outside goes there with a return address ([edge service](edge-service.md#forwarding)).
  - `srs rotate` keeps the key before and refuses another change within 22 days,
    because the addresses of forwarded mail count for 21 days. `--now` keeps only
    the new key.
  - Sending limits count recipients: 200 in an hour and 1,000 in a day for a
    mailbox, 2,000 in an hour for all mailboxes of one edge. One mailbox gets at
    most half of the edge's hour, rounded up, so a higher limit is stored, and a warning on
    stderr names the number that counts.
  - A trusted sender is a network that may send mail as an address of the domain:
    IPv4 from /16, IPv6 from /32, or one address.
- **Administrators and the names of the pages** (pklnx/nuntius#219). These commands store the
  data. `serve` has [an API for the pages](#the-api-of-the-web-pages); no page answers yet.
  - `web set` comes first: the link, the passkeys and the check of `Origin` need the name of
    the administrators' page. The two names differ, and neither is the mail name or a name in
    the mail certificate.
  - `admin add` and `admin reset` print a link that works once, for one hour. Its secret has 32
    random bytes and stands after `#`, so a browser does not send it. It is only in this
    output. The database has its SHA-256, the audit log nothing of it.
  - A name has `a-z`, `0-9`, `.`, `_` and `-`, at most 58 characters: with `admin:` in front it
    is the actor in the audit log. Only these commands make or reset an administrator.
  - A password is never there without a TOTP secret; the database refuses it. The secret
    is sealed under a key from the KEK and bound to its administrator (`internal/secrets/totp.go`).
  - Another `--admin-name` ends every passkey, open link and session of the administrators.
    If there are administrators, the command first says so and needs `--yes`.
  - A user's sessions end through a trigger when the password changes or the mailbox or its
    domain is locked.
  - An administrator's session from a passkey names it, and ends with it. `locks.go` says what
    a login checks again in the transaction that adds its session.
- **Refused mail** (pklnx/nuntius#164, `internal/quarantine`). A mail is stored in pieces of
  1 MiB, each sealed for its place in this mail. A look saves its audit row before the first
  output, without it there is none. `export` checks all pieces, then reads and checks each again
  while it writes, so a reader that stands still holds no transaction. All copies
  together have 2 GiB. If a mail without a virus finds no room, the oldest copies with a virus
  go in the same transaction, as many as it needs, but none of a mail that was ordered for
  release. The copy then has the state `full`, the data stay, and there is an audit row
  `quarantine.delete room`. A new mail with a virus pushes nothing out: a wave of them would
  only write and delete, and use up the space for the others. What is dead in the table stays on
  the disk until a `VACUUM`, so it counts too: for a copy with a virus in the 2 GiB, for the
  others up to 512 MiB on top. The clean-up in `serve` runs one every hour, and earlier above
  256 MiB. It needs no key, so it runs while the secrets are locked.
  The mails come in through [a port of the control gate](architecture.md#the-way-in-for-refused-mail).
  `release` finds the mailboxes with the same code as an edge
  (`internal/edgereplica/recipient.go`), at the time of the order. An edge
  [delivers it](agent.md#released-mail-pklnxnuntius167); the command only looks at the state.
- **Limits.** One installation has at most 20,000 mailboxes and 20,000
  aliases, disabled ones included, an alias at most 100 targets, and all
  records together at most 95,904 (fewer if they are large,
  [Larger server](../operations/larger-server.md#stay-below-these-numbers)): every
  group, domain, alias domain, mailbox, alias, alias target, send-as grant, server and store is one. A
  command that would exceed a limit changes nothing, names the limit and
  exits 1. For more people than one alias takes, use several aliases. A
  change that adds no record always works, also above a limit. Targets can be
  removed (`alias set --remove-target`); there is no command that deletes a
  mailbox, an alias or another record, so stop before the limit. There are at
  most 128 DKIM keys, 1,000 trusted senders and 1,000 outside targets of all aliases
  together, which also count as targets and records; these can be removed. The numbers
  are in `internal/store/limits.go`: the edges take 100,000 records, and
  4,096 of them are kept for revoked certificates.
- **Exit codes.** 0 success; 1 refused or failed (not found, a rule of the
  schema, a limit, no eligible store, a lock timeout, the database); 3 already
  exists (so an import can be re-run); 64 (`EX_USAGE`) a usage error: an
  unknown command or flag (`mailbox delete`, `mailbox set --store`,
  `--password`), a wrong number of arguments, or an invalid value. Usage
  errors are found before the database is contacted. Exit 2 is only ever
  the Go runtime's, for a panic. `serve`, `migrate` and `healthcheck` exit
  0 or 1, and 64 for a usage error.
- **Passwords never come from argv.**
  - `--password-stdin` reads stdin to its end (at most 4 KiB) and strips
    one trailing newline or CRLF: for pipes and files.
  - On a terminal, `mailbox add` without a password flag, and
    `--password-stdin`, prompt twice without echo on stderr instead; the
    two entries must match. Through `./nuntius` this needs the wrapper's
    stdin and stdout at a terminal ([Wrapper](#wrapper)).
  - A new password has 12 to 256 characters of valid UTF-8 without control
    characters. nuntius stores it as Argon2id with 64 MiB, 3 passes
    and one lane, a 16-byte salt and a 32-byte tag, in Dovecot's form:
    `{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`.
  - `--password-hash-stdin` imports a stored hash as given, after a check
    of its scheme and cost (`internal/password`): `{ARGON2ID}` (m ≤ 65536
    KiB, t ≤ 10, p ≤ 4), `{BLF-CRYPT}` (cost 04 to 13), `{SHA512-CRYPT}`
    and `{SHA256-CRYPT}` (1000 to 500000 rounds), `{SSHA}`, `{SSHA256}` and
    `{SSHA512}`. Anything else, `{PLAIN}` and `{MD5-CRYPT}` included, is
    refused. A hash from `doveadm pw -s ARGON2ID` with its default cost
    passes; `-r 3` asks libsodium for 256 MiB and is refused.
  - One Argon2id runs at a time across every nuntius process on the
    database (the hash lock, `internal/store/locks.go`; the
    [web pages](#the-api-of-the-web-pages) have one more), and its memory is
    handed back to the system before the next one starts, so concurrent
    commands queue instead of adding up in nuntius's 256 MiB. A command that
    waits more than 60 s exits 1: "another nuntius command is hashing
    a password; try again".
- **Placement.** `mailbox add` puts the mailbox on an eligible store (state
  active, on a server that is not removed) with the lowest sum of
  placement weights, then the fewest mailboxes, then the lowest gate name
  in byte order. A mailbox weighs its quota; an unlimited one weighs a
  fixed 10 GiB (`store.UnlimitedPlacementWeight`, the migration's
  `nuntius_placement_weight`). Disabled mailboxes count. `--store` names an
  eligible store instead. The choice runs under one advisory lock, so two
  concurrent adds never choose from the same sums. Before it hashes, the
  command checks that the domain exists and a store is eligible; a store
  whose server is removed between the choice and the insert makes it exit
  1 ("the store's server was removed; try again") without adding the
  mailbox. A mailbox never moves in 0.2.0; servers and stores are added by
  `server add` and `server configure`; a store becomes active after its first
  healthy report ([Store activation](agent-api.md#store-activation)).


## Wrapper

`./nuntius` runs `nuntius` commands through Docker Compose, for example
`./nuntius migrate`. The local flow is:

```sh
make images         # build the images, the only local build path
./nuntius migrate   # then run nuntius commands
```

The wrapper is a tracked shell script. The binary `make build` writes is
`bin/nuntius`; never build it into the repository's root, where it would
replace the wrapper (a plain `go build ./cmd/nuntius` there refuses to
overwrite the script).

`./nuntius` never builds (#56), so a CI job can run it without a second,
unchecked build path. The only images it pulls are upstream images pinned by digest,
and it pulls them by that digest. In order:

1. If no Docker daemon is reachable, it stops with docker's own error.
2. It lists the images of the Compose services `postgres` and `nuntius` and
   of every service they depend on (`docker compose config --images
   postgres nuntius`). It checks that each image is in the local Docker
   store. Nothing has been started yet. For a missing image:
   - an upstream image pinned by digest (`…@sha256:…`) is pulled by that
     digest (`docker pull -q -- <image>`), which is content-addressed. If
     the pull fails, the wrapper exits non-zero with docker's error and the
     image;
   - for any other image, the wrapper exits non-zero and names the image and
     `make images`.
3. It starts `postgres` (`docker compose up -d --wait --no-build --pull
   never postgres`) and `nuntius` (`docker compose up -d --no-build --pull
   never nuntius`). Every image, including those of all dependencies, is in
   the local store by now, so neither call builds or pulls.
4. It runs the command in the running container (`docker compose exec -T
   nuntius nuntius …`). Its exit status is the command's. Only when
   the wrapper's own stdin **and** stdout are terminals does it leave out
   `-T`, so that nuntius gets a terminal for its no-echo password prompt
   ([Operator CLI](#operator-cli)). Piped or in CI it keeps `-T`: that
   exec line is the wrapper's last line, unchanged, because
   `scripts/nuntius-failure-cause.sh` matches its trace. With stdin at a
   terminal but stdout piped, the wrapper keeps `-T` and the host terminal
   echoes what is typed: use `--password-stdin` there.

That is the contract the Compose template of #5 meets; the image's health
probe is `nuntius healthcheck` (exit 0 when `/healthz` answers 200),
because the image has no curl. The tests use a fake `docker`
(`cmd/nuntius/wrapper_test.go`).

- **Image names:** `nuntius`'s `image:` in the Compose file must equal the
  tag `make images` gives it, `$(REGISTRY)/nuntius:$(VERSION)`. `VERSION`
  defaults to `git describe --tags --always --dirty`, so the Compose file
  needs a variable for the tag, or `make images VERSION=…` must match the
  Compose file's default. A service with only `build:` resolves to
  `<project>-nuntius` and never matches: `./nuntius` then reports it missing.
- **A crash-looping `nuntius`:** `exec` needs a running container. If
  `nuntius` keeps restarting (for example, `serve` exits on a failed
  migration), `./nuntius` fails, mostly with "Container … is restarting". When
  its exec meets a run of `nuntius` just as that run exits, the message
  comes from the runtime instead (for example "cannot exec in a stopped
  container", or exit 137 and none at all). Read `docker
  compose logs nuntius`, fix the cause, then start it again with `docker
  compose up -d --no-build --pull never nuntius`.

Architecture and resource budget: [architecture.md](architecture.md).

## Images

Every own image carries the repository's `LICENSE` and `NOTICE` in
`/usr/share/doc/nuntius/` (#16): root-owned, the directory `0755`, the
files `0644`. Nuntius's context is the repository root; the other five build
from `images/`, which cannot reach it, so `images/common/LICENSE` and
`NOTICE` are copies that `scripts/notice-copies-test.sh` keeps equal to the
originals. Write `COPY --chmod=u=rwX,go=rX` for them: `--chmod=0644` would
also make the directory the COPY creates `0644`, and the image's own user
could not read the files.

The own images are defined once in
[`docker-bake.hcl`](../../docker-bake.hcl), for CI, `make images` and the
release (#5):

| Image | Dockerfile | Runs as | Health probe |
|---|---|---|---|
| `ghcr.io/pklnx/nuntius` (Nuntius) | [`Dockerfile`](../../Dockerfile) | 65532, no capabilities | `nuntius healthcheck` (`/healthz` 200) |
| `ghcr.io/pklnx/nuntius-postfix` | [`images/postfix/Dockerfile`](../../images/postfix/Dockerfile) | root master with `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID`, `chroot = n` everywhere | SMTP `220 ` greeting |
| `ghcr.io/pklnx/nuntius-unbound` | [`images/unbound/Dockerfile`](../../images/unbound/Dockerfile) | 10053, no capabilities | `unbound-control status` |
| `ghcr.io/pklnx/nuntius-olefy` | [`images/olefy/Dockerfile`](../../images/olefy/Dockerfile) | 10055, no capabilities | olefy's `PING` answered by `PONG` |
| `ghcr.io/pklnx/nuntius-sogo` | [`images/sogo/Dockerfile`](../../images/sogo/Dockerfile) | 10060, no capabilities | `GET /SOGo/` answered by an HTTP status line |
| `ghcr.io/pklnx/nuntius-dovecot` (edge and store Dovecot, `edge-addresses`; pklnx/nuntius#38) | [`images/dovecot/Dockerfile`](../../images/dovecot/Dockerfile) | 61143:61143, no setuid or setgid file; edge Dovecot runs `nuntius-dovecot-start edge` as 0:0 with five capabilities (pklnx/nuntius#49) | IMAP `* OK ` and LMTP `220 ` greetings |

Each Debian-based image lists its installed packages in
`/usr/share/nuntius/packages.txt`; the Nuntius image has none, because it is
distroless static and installs no Debian packages.

olefy's source is one pinned commit of HeinleinSupport/olefy (the project
has no release tags), fetched as GitHub's commit archive with
`ADD --checksum`; the build checks that the archive holds exactly that
commit's tree ([`images/olefy/olefy-source.sha256`](../../images/olefy/olefy-source.sha256)).

SOGo is built from Alinto's release tags: SOPE and SOGo of the same
release, each fetched as GitHub's tag archive with `ADD --checksum`, then
compiled in a build stage with Debian's build dependencies. Their trees
have thousands of entries, so their manifests
([`images/sogo/sope-source.sha256`](../../images/sogo/sope-source.sha256),
[`images/sogo/sogo-source.sha256`](../../images/sogo/sogo-source.sha256))
pin the sha256 of the tree's listing instead of the listing itself.

[`images/common/check-source`](../../images/common/check-source) unpacks
the archive (umask 022, `--no-same-permissions`, so no setuid, setgid,
sticky or group- or world-writable entry lands) and compares its listing
with the manifest: every file with its mode and sha256, every directory
(also an empty one, such as a submodule's), and nothing else.
[`scripts/source-listing.sh`](../../scripts/source-listing.sh) writes the
same listing from a clone; `make image-scripts-test` tests both.

To move a pin, compute the archive's sha256 and the tree's listing offline
from a clone of the public repository, never from a download, and update
the Dockerfile and the manifest together. GitHub's archives are
`git archive` with GitHub's prefix, compressed by an external
`gzip -cn` (git's internal gzip gives other bytes). Run the commands in a
scratch directory outside the work tree, so the clone and the archive do
not land untracked in it; `<repo>` stands for the work tree's path. For
olefy at a new commit `<c>`:

```sh
cd "$(mktemp -d)"
git clone --bare https://github.com/HeinleinSupport/olefy.git olefy.git
git --git-dir=olefy.git -c tar.tar.gz.command="gzip -cn" archive --format=tar.gz \
  --prefix=olefy-<c>/ -o olefy.tar.gz <c>
sha256sum olefy.tar.gz                                   # the ADD --checksum
bash <repo>/scripts/source-listing.sh olefy.git <c>      # the manifest's lines, after its comments
```

The [Dovecot source build](dovecot-source.md) uses exact commit archives,
independent Git-tree manifests and a closed released auxiliary-data manifest.
Every Dovecot consumer runs it (pklnx/nuntius#38).

For SOPE and SOGo at a new release `<v>`, for each of `sope SOPE` and
`sogo SOGo` (shown for SOGo), also in a scratch directory:

```sh
cd "$(mktemp -d)"
git clone --bare https://github.com/Alinto/sogo.git sogo.git
git --git-dir=sogo.git -c tar.tar.gz.command="gzip -cn" archive --format=tar.gz \
  --prefix=sogo-SOGo-<v>/ -o sogo.tar.gz SOGo-<v>
sha256sum sogo.tar.gz                                    # the ADD --checksum
bash <repo>/scripts/source-listing.sh sogo.git SOGo-<v> >sogo-listing.txt
sha256sum sogo-listing.txt; wc -l <sogo-listing.txt      # the manifest's "listing <sha256> <count>"
```

`--git-dir` keeps `-o` relative to the current directory (`git -C` would
write the archive into the clone). The listing reads `git ls-tree -r -t -z`,
so any path name comes out unquoted. On a mismatch the build prints the
archive's listing (or, for olefy, a diff), so a `diff` against
`sogo-listing.txt` names the entry.

The upstream images (Dovecot, rspamd, ClamAV, Postgres, Valkey,
memcached) are used unchanged, pinned by digest in the Compose template
below.

```sh
make images                       # every image into the local Docker store, tag $(VERSION)
make image-test IMAGE=postfix     # smoke, health and reload tests of one built image
make image-pins-test image-pins   # the pin check: tests, then the repository
make image-scripts-test           # check-source, source-listing.sh, nuntius-sogod, edge guard, wrapper failure cause, LICENSE/NOTICE copies in images/common (no Docker, no network)
```

- **Pins.** Base images and the `# syntax=` frontend are pinned by tag and
  digest; downloads only by `ADD --checksum=sha256:`; Go modules by `go.sum`
  and `go mod verify`. Debian packages are not pinned (a superseded
  security version would leave the archive): each image records them in
  `/usr/share/nuntius/packages.txt`, which CI prints.
- **Behind a TLS-inspecting proxy** (such as the agents' sandbox), set
  `NUNTIUS_BUILD_CA` to a CA bundle file: `make images
  NUNTIUS_BUILD_CA=/path/to/ca-bundle.crt`. The bundle reaches the build
  only as the BuildKit secret `ca`, never a layer; apt then fetches from the
  same Debian archive over https, and the build runs on the host network so
  `HTTPS_PROXY` (a predefined build argument, kept out of the image
  history) is reachable. `make images` runs `go run ./tools/check-image-pins
  -bake-local` with the typed options `-ca`, `-host-network` and
  `-https-proxy`, and the tool adds the matching `--set` and `--allow`
  arguments itself.
- **Reload watcher.** Postfix and Unbound start under `tini` with
  [`images/common/nuntius-watch-reload`](../../images/common/nuntius-watch-reload):
  when `/run/nuntius/generation/` exists (the agent's read-only volume from
  0.2.0), it first watches the directory, reads `generation` and logs
  `watching … (generation at start: N|none)`, and only then starts the
  service. A `generation` file written there (write, then rename) runs the
  image's reload command (`postfix reload`, `unbound-control reload`); the
  first reload waits for the image's ready command
  (`nuntius-reload-ready`: the Postfix master handles SIGHUP;
  `unbound-control status`). The container exits when the service or the
  watcher stops, so a dead watcher cannot silently drop reloads
  (architecture section 5). Without the directory the service runs alone.
  Its stop signal goes to the service's process group. Postfix's master is not in that
  group, so [`images/postfix/nuntius-postfix-start`](../../images/postfix/nuntius-postfix-start)
  starts it and passes the signal on, after waiting up to 5 s for deliveries under way.
  The contract for the agent (#45; the full text is the watcher's header):
  - write every config file first, then `generation` last, by rename;
  - `generation` holds 1 to 19 decimal digits with no leading zero
    (except `0`) and at most one trailing newline, in a regular file that
    the service user can read (root for Postfix, uid 10053 for Unbound);
    a symlink, a FIFO, other content or an unreadable file is refused and
    logged without its content, with no reload;
  - values are never reused on a volume: the agent writes
    `max(file + 1, reserved + 1, control generation)`. The watcher reloads on any valid
    value that differs from the one it applied and ignores an equal one;
  - a failed reload is retried (1 s, doubling to 30 s) for as long as the
    container runs; several writes may collapse into one reload;
  - there is no acknowledgement: only the log shows
    `reload of generation N done`, so for Postfix and Unbound the agent can
    report only the generation it wrote.
- **Image tests** ([`scripts/image-test.sh`](../../scripts/image-test.sh)):
  the smoke command; user, capabilities and `NoNewPrivs`; the healthcheck
  green, then red with every process of the container stopped (and, for
  Postfix, red with Debian's `chroot = y`, while `postfix status` still says
  running); the reload watcher (#45, T1 to T12: a generation written
  before or during start-up, an equal value ignored and a lower one
  reloaded, a symlink, a FIFO and bad content refused without a leak or a
  hang, a failed reload retried, the ready gate only until its first
  success, a config broken from the start still reloaded, a stop during the
  set-up, no event pipe in the service, a watch that cannot be set up;
  killing `inotifywait` stops the container with status 1, also during a
  pending retry); the licence files (#16: `/usr/share/doc/nuntius/` and
  its parent root-owned `drwxr-xr-x`, `LICENSE` and `NOTICE` exactly
  `-rw-r--r--`, equal to the repository's, read by the image's own user
  where the image has a shell); and a clean `docker stop`. Every wait reads a Docker
  event or a log line, bounded by a timeout. For a local run,
  `IMAGE_TEST_CASES` limits the cases (`make image-test IMAGE=postfix
  IMAGE_TEST_CASES="t1 t2"`; the names are in the script's header).

### The Compose template

[`docker-compose.yml`](../../docker-compose.yml) holds every role, one
profile each (architecture section 7). `edge-front` has two of its own:
`acme`, for a server that gets its certificates from Let's Encrypt, and `front`, for one that will show
web pages ([the front](public-tls.md#the-front-on-port-443)). With
`COMPOSE_PROFILES=control,edge,acme,store,filter,groupware` it is the template
"all roles on one server": 22 containers, plus the one-shot
`edge-addresses`, which exits once it has checked the edge addresses. It
needs Docker Engine 28 or later (the gateway mode `isolated`): Engine 27
refuses to create the networks, and 26 or older creates them without the
isolation, silently. [Architecture section 7](architecture.md#7-docker)
has the check: the host must have no address in the internal subnets
(`edge-public`, which is not internal, keeps its gateway address on the
host). Its version line works at any time; the other two lines are
meaningful only while the template is running (its networks exist).
Before the first start and after `docker compose down` its last line
prints nothing on any Engine, which is no all-clear.

```sh
install -m 600 .env.example .env  # then set NUNTIUS_POSTGRES_PASSWORD and the edge addresses
                                  # (an existing file: chmod 600 .env)
make images VERSION=dev           # the own images, tagged as .env's NUNTIUS_VERSION
docker compose up -d --no-build --pull never
./nuntius migrate status
```

Then enrol the server: [The agent](../operations/agent.md#enrol-a-server). With
the edge profile, `up --wait` fails while `nuntius-edge` has no fresh replica,
because its health is readiness: before the enrolment, and again when the replica's
deadline has passed because the agent did not reach control for that long. Start
with `up -d` then, and expect every edge lookup to be temporary (`451 4.3.0`,
`NO [UNAVAILABLE]`). The tests' stand-in for the agent is described in
[edge service](edge-service.md), "Compose service".

| Role | Containers | Network (internal) |
|---|---|---|
| control | `nuntius`, `postgres`, `control-unbound` | `control-private`; `nuntius` and `control-unbound` also on `control-egress`, which has a way out and is not internal |
| edge | `edge-postfix`, `edge-dovecot`, `edge-unbound`, `nuntius-edge`, `edge-front` | `edge-private`; `edge-postfix`, `edge-dovecot` and `edge-unbound` also on `edge-public`, which has a way out; `edge-front` only on `edge-public`; `nuntius-edge` on none (Unix sockets only) |
| store | `store-dovecot` | `store-private` |
| filter | `filter-rspamd`, `filter-valkey`, `filter-clamd`, `filter-freshclam`, `filter-olefy`, `filter-unbound` | `filter-private`; `filter-olefy` (olefy has no authentication) holds only rspamd and olefy; `filter-freshclam` holds only freshclam and `filter-unbound`; `filter-unbound` and `filter-freshclam` also on `filter-egress`, which has a way out and is not internal; `filter-valkey` on none (a Unix socket only) |
| groupware | `groupware-sogo`, `groupware-memcached` | `groupware-private` |
| control, edge, store | `control-gate`, `edge-gate`, `store-gate` | the role's private network and `mesh` |
| control, edge, store | `agent`, one for all roles of the server | `control-private`, `edge-private` and `store-private`, whatever the profiles are |

- **Only the ports 25, 465, 587, 993, 995 and 443 are published**, to `EDGE_IPV4` and `EDGE_IPV6`:
  25, 465 and 587 by `edge-postfix`, 993 and 995 by `edge-dovecot`, 443 by
  `edge-front`, which listens there only while an ACME challenge is open, or always with the
  profile `front`. Without the profiles `acme` and `front`, no 443. Outbound
  mail is SNATed to them. A wildcard there (`0.0.0.0`, `::` or another
  spelling of them) is refused by
  [`deploy/edge/check-edge-addresses.sh`](../../deploy/edge/check-edge-addresses.sh),
  in two places. On `up`, the one-shot `edge-addresses` runs it, and
  the three start only after it exited 0, so a refused `up`
  publishes nothing; it leaves the containers Created with the wildcard
  in their port bindings. A start that skips that dependency (`docker
  compose restart`, `docker start`, `up --no-deps`) reaches the second
  place, the entrypoint of `edge-postfix` and `edge-dovecot`, which exits 1
  before the program runs. Docker publishes the port for that moment (and for each restart
  attempt): docker-proxy can briefly accept a TCP handshake, but nothing
  in the container listens and no data is handled (measured: 8 of 6468
  probes accepted, no `220` banner). After a refusal, fix `.env`, then
  run `up` again.
  `edge-front`'s image has no shell; its command makes the same check on the
  addresses in `--published` and exits 64. The check is in
  Compose and not in `./nuntius`, because `./nuntius` never starts the edge role.
- **Without IPv6** (pklnx/nuntius#212) `EDGE_IPV6` is empty. Compose cannot leave a line of `ports:`
  out, so the IPv6 line then says the same as the IPv4 line above it, and Compose takes the
  two as one. Postfix and `edge-unbound` ask and send over IPv4 only. The containers still have
  their private IPv6 addresses. Only an empty value means this. If the line is missing in `.env`, the
  first IPv6 line of `edge-postfix` becomes a sentence that says what to write. That is no address, so
  Compose refuses it while it reads the template, before it touches a container. `edge-addresses` refuses a
  missing one too, but `up` has stopped the edge by then. `${EDGE_IPV6?…}` would also stop the image
  builds, which read the template without `.env`. So the sentence comes only with `COMPOSE_PROFILES`, and a
  script that sets those also sets `EDGE_IPV6`.
- **Every service on `edge-public` names both edge addresses** in its own settings, also `edge-unbound`,
  which does not read them (pklnx/nuntius#215). They are options of that network: after a change `up`
  makes it again, and only a container whose own settings have changed too gets its fixed
  addresses and MAC address on it. Test 32 (`scripts/compose-addresses-test.sh`) shows both, and checks the
  rule for each service and each address.
- **The host cannot reach the internal networks:** their bridges use the
  gateway mode `isolated` and have no host address, so host processes
  cannot reach memcached, olefy, clamd or rspamd (no authentication), and
  containers cannot reach host services through a bridge. Debugging from
  the host therefore goes through `docker compose exec` or a helper
  container on the network. In 0.1.0 no traffic crosses roles (the gates
  come with 0.2.0), the
  edge Dovecot answers every lookup with a temporary failure.
- **Names of the internet** (pklnx/nuntius#158): `edge-unbound` and `filter-unbound` ask the name
  servers themselves, check DNSSEC and take private addresses out of every answer
  ([`deploy/resolver/unbound.conf`](../../deploy/resolver/unbound.conf)).
  `edge-unbound` answers only Postfix; `filter-unbound` only rspamd and freshclam. `control-unbound` knows only the ACME issuer's name.
  Any other container gets `REFUSED` from the first two. [`scripts/resolver-test.sh`](../../scripts/resolver-test.sh)
  tests both against test zones, without the internet.
- **Every container** drops all capabilities, runs with
  `no-new-privileges` and a fixed non-root uid. Two exceptions run a root
  master: Postfix, and edge Dovecot (pklnx/nuntius#49: root master with
  CHOWN KILL SETGID SETUID SYS_CHROOT, read-only root and mounts, login
  processes as their own uid in a chroot; [edge
  service](edge-service.md#privileges)). Each
  has its memory limit (architecture section 9), a process limit
  (`pids_limit`), a protocol healthcheck, and fixed addresses; it listens only on them or on loopback
  (R-BIND-PRIVATE). Programs that read their address from the
  environment or the command line (Nuntius, Postgres, Valkey, memcached,
  rspamd, olefy, SOGo, freshclam (which listens nowhere), and edge Dovecot through `import_environment`) keep
  a read-only root file system. Postfix, store Dovecot, ClamAV and Unbound
  read it only from their configuration, so a `configs:` entry with the
  address is mounted there, which Compose does not allow on a read-only
  root.
- **Static configuration** lives in [`deploy/`](../../deploy)
  (`deploy/<role>/<service>/`); the agent adds what differs per server.
- **Volumes** are named; every image `VOLUME` is covered, so Compose
  creates no anonymous volume. They are `nuntius-kek` (the
  key-encryption key, mounted only into `nuntius`; see [Control
  secrets](#control-secrets)), `control-gate-pki` (the control gate's
  material, written by `nuntius`; see [The control gate's
  bundle](#the-control-gates-bundle)), `postgres-data`,
  `postfix-spool`, `edge-vmail` (stays empty), `edge-lmtp-temp` (edge
  Dovecot's temporary files),
  `store-mail`, `store-index`, `store-dovecot` (what the agent writes
  for store Dovecot, read-only there), `rspamd-data`, `clamav-signatures` (what freshclam fetches,
  read-only in clamd), `clamav-kept` (the last signatures that loaded), `filter-valkey-data` (what the filter has learned) and `sogo-spool`, the
  agent's own `agent-identity`, `agent-journal`, `agent-staging` and
  `agent-token` (mounted nowhere else), and what it writes for one service each:
  `edge-replica`, `edge-gate-pki`, `edge-dovecot`, `postfix-config`,
  `store-gate-pki`, `filter-gate-pki` and `filter-data` (all read-only in that service). `edge-status`,
  `edge-gate-status`, `store-gate-status` and `edge-acme-status` hold status
  sockets, `edge-queue` Postfix's numbers of waiting mail, `filter-rspamd-status` and `filter-clamd-status` those of the filter (all three read-only in the agent), `edge-auth-http` and `edge-socketmaps` those of `nuntius-edge`, and
  `edge-acme` the challenge. A new volume gets its owner from the first
  container created with it, so the services whose own image does not have the
  mount point (both Dovecots, Postfix and rspamd) depend on `agent` with
  `service_started`; they never wait for its health. Each
  Dovecot also has a tmpfs volume for the agent's doveadm socket
  (`edge-dovecot-api`, `store-dovecot-api`). Mail is in `store-mail` at exactly `/srv/vmail`, the
  indexes in `store-index`.
- **Logs** go to journald (`NUNTIUS_LOG_DRIVER`, `local` on a host without
  it); the host keeps them 30 days.
- **Own image names:** `${NUNTIUS_<NAME>_IMAGE:-${NUNTIUS_REGISTRY}/nuntius-<name>:${NUNTIUS_VERSION}}`
  (`NUNTIUS_IMAGE` for Nuntius). The registry name is the tag `make images`
  gives; the variable in front replaces it with an image ID, which the
  `template` job of `compose.yml` uses. An own image is never pinned by digest here, or
  `./nuntius` would pull it. Each also names its `build:` definition (the same as
  `docker-bake.hcl`'s), but the template is only used with `--no-build`.
- **No IPv6 on the host** (such as the agents' sandbox): the networks and
  `edge-postfix`'s `main.cf` need IPv6 in the kernel, but no address. A local run without it needs an
  untracked override file (`COMPOSE_FILE=docker-compose.yml:<override>`)
  that drops the IPv6 subnets and addresses with `!reset`/`!override`.

[`scripts/compose-test.sh`](../../scripts/compose-test.sh) starts the
template (`up -d`, then test 12 and the test-only provisioning of
`nuntius-edge`, then `up -d --wait --no-build --pull never`) and checks it. First come a start
without IPv6 and a change of both edge addresses with `up` alone
([`scripts/compose-addresses-test.sh`](../../scripts/compose-addresses-test.sh), test 32). Then a
start with `EDGE_IPV4=0.0.0.0` and then `EDGE_IPV6=::` must fail in
`edge-addresses` without `edge-postfix` ever running, and a `docker
start` of the `edge-postfix` that the refusal left behind must exit 1 on
its own check, before Postfix (test 14). Then:
exactly the 22 planned containers, each with a healthcheck and healthy, the guard
exited 0, and an olefy scan (test 6); every listening socket either on
loopback or exactly one of the container's planned listeners (protocol,
address and port), each planned one present, none on 8080/9090 in Dovecot, read by a
helper container in the container's network namespace (test 8); the
networks, their gateway mode `isolated`, no host address in them, no host
reach to rspamd, clamd, olefy or memcached while a container on the
network reaches them, the fixed addresses and the only published ports,
and the subnet line of
[architecture section 7](architecture.md#7-docker), read from there
(accepted only in its one fixed form, otherwise a failure without running
it) and run with no active profile, lists exactly the internal subnets
(test 9); capabilities, `no-new-privileges`, `pids_limit` and uids, and
`edge-postfix`'s entrypoint and command equal to its image's with the
edge address check after `tini --` (test 10); a message over LMTP into
the named volume `store-mail`, an empty `edge-vmail` and no anonymous
volume (test 11); the edge's `451 4.3.0` and `NO [UNAVAILABLE]` (test
12, before `nuntius-edge` is provisioned); the edge SNAT and DNAT rules
(test 13); and `nuntius-edge`'s boundary: who mounts its four volumes and
how, its runtime, and its sockets as seen from inside each edge container
(test 22, [edge service](edge-service.md), "Compose service"); and the ACME
responder: closed without a challenge and after its deadline, the CA's
handshake answered and every other one refused (test 23,
[`scripts/compose-acme-test.sh`](../../scripts/compose-acme-test.sh)); and the ways
out of control, the edge and the filter: who is on them, that nobody else reaches the host, that nothing is asked
before an operator switches ACME on, that the three firewall files name the template's
bridges and addresses, and that at the end of the run the resolvers of the edge and the filter have asked nobody (test 26,
[`scripts/compose-egress-test.sh`](../../scripts/compose-egress-test.sh)). At its end it stops the
running `edge-postfix`, which must exit 0 and not be OOM-killed (test
14b); the other services keep running for test 7. It runs every test and
names each failure; every helper run is bounded by a timeout. It still
needs sudo for the NAT rules (test 13) and, in CI, to put the edge
addresses on loopback.

### The docker check

`ci.yml` has these jobs for the images. All run on every pull request; the
ruleset requires `docker`, `compose` and `compose (arm64)`.

- **`docker-build (<image>, <arch>)`**: one row per image and platform,
  amd64 on `ubuntu-24.04` and arm64 on `ubuntu-24.04-arm`, natively (no
  QEMU). It points dockerd and BuildKit at `mirror.gcr.io` with Docker Hub
  as the fallback (`scripts/ci-docker-mirror.sh`). The build's bake inputs
  are defined once, in the job's env (`BAKE_TARGET`, `PLATFORM`,
  `BAKE_SET`); the job env also sets `DOCKER_BUILD_RECORD_UPLOAD: "false"`,
  so `docker/bake-action` uploads no build record (`*.dockerbuild`) as a
  public artifact (#15). The step right before the build, `GOENV=off
  GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins -build
  "$BAKE_TARGET" -build-set "$BAKE_SET"`, resolves exactly those inputs in the build's
  environment and checks them (rule 5, build mode). The job then builds
  with `docker/bake-action` (`id: build`; it gives BuildKit the GitHub
  Actions cache: one scope per image and platform, written only by pushes
  to `main`). `go run ./tools/check-image-pins -verify-built` (`id:
  verify`) then compares each built image's local ID with the digest in
  the build's metadata and puts out the verified ID. The job runs
  `scripts/image-test.sh` on that ID, never on the tag. On both architectures, `go run
  ./tools/check-image-pins -verify-built -save "$RUNNER_TEMP/image.tar"`
  verifies again, saves the image and checks the saved tar (one
  `manifest.json` and one `index.json` entry per name, naming the same
  config, with that config's layers), and the job
  uploads that tar with the build's metadata for the compose jobs
  (artifact `image-<name>-<arch>`, files `image.tar` and `metadata.json`, kept 1
  day). CI never logs in to a registry and never pushes.
- **`docker`**: fails unless every `docker-build` row succeeded (a failed or
  cancelled row turns it red rather than skipped), then runs `make
  image-pins-test image-pins`.
- **`compose`** and **`compose (arm64)`**: small jobs that always run and
  fail unless their architecture's call of `compose.yml` ended as `success`
  (a failed, cancelled, skipped or missing result turns them red). The call
  is skipped, and so the check red, when a `docker-build` row failed.
- **`compose-tests-<arch> / <job>`** (`.github/workflows/compose.yml`,
  called once per architecture): eight jobs side by side, so the wall time is
  that of the longest one.
  - `reload`: the Dovecot reload measurement (about 17 minutes).
  - `edge`: the Postfix checks with its login ports, the edge Dovecot matrix, workload and
    soak, and the edge service's throughput and workload (about 17 minutes).
  - `native`: the password interoperability, the agent and ACME tests, the resolvers, the
    firewall files and the protection fixtures (about 12 minutes).
  - `template`: the Compose template and everything that needs it running, then the
    release bundle, the filter and a store server (about 20 minutes).
  - `two-stores`: one edge and two mail stores (test 29, about 7 minutes).
  - `tls`: public TLS on the whole template against Pebble (about 5 minutes), and refused
    mail through the control gate (`scripts/quarantine-test.sh`, about 3 minutes).
  - `filter`: the filter's rule with the real programs behind Postfix, and the same through
    the edge gate and the filter gate (`scripts/filter-test.sh`; about 20 minutes).
  - `filter-memory`: three more parts of it, what the filter remembers, the copies of refused
    mail and the block lists, and the virus signatures with a test server in place of ClamAV's
    (`scripts/signatures-test.sh`).

  A new test goes into the shortest job, unless it needs the state of
  another step; `TestComposeJobs` (`tools/check-image-pins`) lists which test
  runs where. No job there may have an `if` or `needs`: a call with a skipped
  job can still end as `success`.

  Each job downloads the artifacts of the images it needs for its native
  architecture and `docker load`s them: no second build. `native`, `template`,
  `two-stores`, `tls` and `filter` also pull the upstream images by digest
  (`scripts/ci-pull-images.sh`). For each
  image, `-verify-built`
  with that build's `metadata.json` checks the loaded image and puts out
  its ID; the later steps give Compose these IDs (`NUNTIUS_IMAGE`,
  `NUNTIUS_POSTFIX_IMAGE`, `NUNTIUS_UNBOUND_IMAGE`, `NUNTIUS_OLEFY_IMAGE`,
  `NUNTIUS_SOGO_IMAGE`, `NUNTIUS_DOVECOT_IMAGE`), so nothing after the
  verification goes by tag. The Dovecot tests take the verified
  `nuntius-dovecot` ID too (`NUNTIUS_DOVECOT_TEST_IMAGE`): the password
  interoperability (`scripts/edge-password-test.sh`), the Postfix SASL
  checks, the edge Dovecot matrix, workload and soak, the reload
  measurement (`scripts/dovecot-reload-test.sh`) and the agent's Dovecot
  apply primitives (`scripts/dovecot-primitives-test.sh`: sets and
  `nuntius.conf` through `doveconf -n`, the doveadm HTTP API on its Unix
  socket, marker and per-start token across reload and restart) and the
  agent's Dovecot apply (`scripts/dovecot-apply-test.sh`, pklnx/nuntius#40:
  migration, first apply, data-only G, mail_crypt, deferral, refused set,
  API key, anvil restart, need reload, SIGKILLs of the agent, forced close, a delivery from a real Postfix that it
  interrupts, all with the production `dovecot.conf` of both roles, and pklnx/nuntius#42: the
  kicks of revoked users with a real `nuntius-edge`; [agent](agent.md#native-dovecot-apply-fixture)) and the agent's
  Postfix writer and edge report (`scripts/agent-postfix-test.sh`,
  pklnx/nuntius#41: one reload per new value of the real watcher, crash,
  read-only and wiped volume; the report against a real `nuntius-edge` and
  Postfix; [agent](agent.md#postfix-writer-pklnxnuntius41)) and the ACME client
  (`scripts/acme-test.sh`, pklnx/nuntius#98: the verified Nuntius image against
  Pebble on an internal network, with a recording of every host and name it
  contacts; [public TLS](public-tls.md#the-acme-worker)), the resolvers of the edge and the
  filter (`scripts/resolver-test.sh`, pklnx/nuntius#158) and the firewall files of
  control, the edge and the filter (`scripts/egress-firewall-test.sh`, pklnx/nuntius#102, pklnx/nuntius#158,
  in a network namespace of its own; [public TLS](public-tls.md#the-way-out),
  [mail](../operations/mail.md#load-the-firewall-file)). Then
  `scripts/compose-test.sh` (tests 6 and 8–14), `./nuntius migrate` and `./nuntius
  migrate status` (test 7: version 1 applied), `scripts/nuntius-cli-test.sh`
  (test 7b: the [operator CLI](#operator-cli) through `./nuntius`, with a store
  added by psql, Dovecot verifying nuntius's Argon2id hash and
  nuntius importing Dovecot's, exit 64 for `mailbox set --store`, two
  password adds at once, and nuntius not OOM-killed with its cgroup's
  `memory.peak` under 192 MiB), `./nuntius` with a wrong database
  password (it must fail at its exec, and `scripts/nuntius-failure-cause.sh`
  names why: the exec found the recreated nuntius restarting, met a run of
  it as that run exited, or migrate's own login failed with SQLSTATE
  28P01; a failure before the exec, a crash of nuntius (exit 2, a
  Go panic or fatal error) or any other nuntius error fails the step.
  Any other failure at the exec counts as the restart loop, so an
  intermittent Docker or Compose exec failure would pass too; a
  systematic one fails the `./nuntius migrate` step before. That nuntius is
  still running or restarting, has restarted, and its log has SQLSTATE
  28P01), and `docker
  compose down --volumes`. The step
  summary lists each container's health, memory and CPU.

The `lint` job also runs `scripts/check-go-toolchain-test.sh`; the
Dockerfile runs `scripts/check-go-toolchain.sh`, so the golang tag cannot
drift from `go.mod`'s `toolchain`. It then runs `make image-scripts-test`,
the tests of `images/common/check-source`, `scripts/source-listing.sh`,
`images/sogo/nuntius-sogod`, the edge address guard,
`scripts/notice-copies-test.sh` (the `images/common` copies of `LICENSE` and
`NOTICE`) and `scripts/nuntius-failure-cause.sh` (test 7's counter-case), without Docker or
network.

`scripts/ci-docker-mirror.sh` and `scripts/check-go-toolchain.sh` (with its
test) are byte-identical copies of pklnx/archivum's; `scripts/ci-pull-images.sh`
is derived from pklnx/archivum's and differs from it in one comment only (the
name of the image variable). Change them there first. `ci-pull-images.sh` is
used by the jobs `native`, `template`, `two-stores`, `tls`, `filter` and `filter-memory` of `compose.yml`.

`scripts/next-version.sh` is byte-identical with pklnx/archivum's at
`a5f19db` (sha256 `e030c0ac6503f5fd60e55d611e273eff8452a5fadbf71e3030a870cdea3e02fe`,
unchanged since `6c11065`); change it there first. Its `last` reads
`.github/previous-release` while the repository has no `vX.Y.Z` tag; `base`
never does. The header's example (1.7.1) is pklnx/archivum's own value;
Nuntius's `.github/previous-release` holds 0.1.0, the last release
before this repository started with a fresh history (process.md,
"Releases"). pklnx/archivum's `next-version-test.sh` is not vendored: its
last sections test pklnx/archivum's own release-bundle and release-notes
scripts, so it cannot pass here. Instead `scripts/version-policy-test.sh`
(test 14) covers the `next`, `last`, `base`, `pr` and `summary` behaviour
Nuntius relies on, `.github/previous-release` included, besides the 0.x
rules of `scripts/version-policy.sh`.

**Release scripts** (#27; `make release-scripts-test` in the `lint` job,
no network, no daemon): `scripts/version-policy.sh LAST INPUT < prs.tsv`
(the 0.x rules over `next-version.sh`: a virtual last version `0.0.0` for
the first release, and `breaking` raises the minor version before 1.0),
`scripts/release-bundle.sh VERSION OUTDIR DIGESTS [SOURCES_MD]` (the bundle
`nuntius-VERSION.tar.gz`: Compose with every own image as
`${NUNTIUS_<NAME>_IMAGE:-ghcr.io/pklnx/nuntius-<name>:VERSION@sha256:…}` and no
`build:`) and `scripts/release-notes.sh VERSION LAST DIGESTS LICENCES` (it
refuses a 0.x version whose minor release has no text of its own).
`tools/release-sources` (test 21 in `go test`)
writes each row's SBOM and source list and the release's `sources.json`
and `SOURCES.md`. The `template` job of `compose.yml` starts the bundle with the verified
images in its own project and enrols it like an operator (test 15b,
`scripts/agent-enrol-test.sh`). `scripts/filter-way-test.sh` (test 30, pklnx/nuntius#160)
then sends mail to its ports 25, 465 and 587: good mail arrives and the test virus is refused.
It stops each of the five parts of the way to the filter, starts them in the wrong order, and
takes the role filter away and gives it back. Each time no port takes a mail, and what waited
at its sender arrives once afterwards. `scripts/sending-test.sh` (test 31, pklnx/nuntius#163)
sends mail to a server outside, a container behind an interface of its own on the host: its
address, the signature, notices only to confirmed senders, an alias that leads there
(pklnx/nuntius#166), and the warning of `nuntius status` about a server that refuses connections. Next to it, `scripts/store-only-test.sh` (test 28,
pklnx/nuntius#45) starts a server with the role store alone as a second Compose project
in the first one's mesh (`scripts/testdata/store-only`), delivers and logs in through the
first server's edge, stops and starts control, and lets the first server rejoin with the
commands of [Rejoin a server](../operations/agent.md#rejoin-a-server) (pklnx/nuntius#12). Each
of these commands must stand there word for word.

**One edge and two stores** (test 29, pklnx/nuntius#7): `scripts/two-stores-test.sh` starts
and enrols the same two servers from nothing in a job of its own, without the profiles
`acme` and `groupware`. It proves where new mailboxes and their mail go, that a
store takes mail only for its own mailboxes, that the text of a mail is in no file of either
store, that a store gate refuses the other server's real certificates, and, from every
network of both servers, that only the planned listeners (`scripts/compose-listeners.sh`)
answer. Its last step is the counter-proof of
[architecture section 5a](architecture.md#listener-test): a store Dovecot on an ordinary
network that listens on every address must be found.

Then `scripts/two-stores-mail.sh` sends mail from outside through the published port 25: to
mailboxes, `name+word`, an alias, an alias domain and a catch-all on both stores; to unknown
and disabled names; to a full mailbox; while one store is off or hangs; while `nuntius-edge` is
off; and while the addresses of the two stores are exchanged in control. Each mail must end up
once in the right mailbox and nowhere else, only the expected names may get a final refusal,
and no mail may be returned to its sender.

`scripts/two-stores-login.sh` then uses the published login ports 465, 587, 993 and 995 like a
mail program: users of the two stores send to each other and read their own mail; a wrong
password, the sender address of somebody else and a recipient at another server are refused;
the POP3 switch of a mailbox works; and no volume of the edge holds the text of a delivered
mail. At the end 50 users with 200 IMAP sessions wait for mail and then read one, all at once.
The memory of each container is printed
([architecture section 9](architecture.md#9-resource-budget)), but not judged: the test fails if a
session is lost, a limit is reached, or a container runs out of memory or restarts.

`scripts/two-stores-release.sh` releases refused mail: to an alias that also leads outside, with the
agent killed after three of five pieces, and to two mailboxes of which one is full.

Last, `scripts/two-stores-slow.sh` opens 20 slow IMAP connections of one user and reads what
their sockets hold in edge Dovecot (`sock` in `memory.stat`): 46 such connections must fit
into its `mem_limit`, and one may hold at most what the maxima of its two sockets allow, and
10 %. A kernel that does not count sockets (OrbStack) gets a note instead.

The test leaves out:

- a network between two hosts: both servers share one Docker host;
- control's rules, which certificates a server gets and for whom a publication is: only unit
  tests cover them (`TestStoreServerGetsNothingOfOthers` in `internal/agentapi`, `TestIssueRefused`
  in `internal/pki`, `TestPublishedStoreUsersAreIsolatedIncludingEmptyAndDisabled` in
  `internal/desiredstate`);
- a store that stops after it has the whole mail but before its answer: Postfix then sends the
  mail again, and it can arrive twice, as LMTP works;
- how long a store that hangs delays the mail for the others;
- a wall between the stores by encryption: both hold the same `mail_crypt` key by design, so
  the check shows only that the text is not stored in the clear.

**The update from 0.3.0 and the way back** (pklnx/nuntius#160, #217): `scripts/update-test.sh` starts
the released 0.3.0 with stored mail and runs the commands of
[The steps of the update](../operations/next-update.md#the-steps-of-the-update) and then those of
[Back to 0.3.0](../operations/next-update.md#back-to-030), which must stand there word for word. All the
time another server brings a mail every 2 s and keeps what is not taken; at the end each has
arrived once. A mail program logs in and sends before the update, after it and after the way back, and gets
the same certificate; a mail that waited, a second domain, an alias, an alias domain, a send-as
right, a network that is never banned and the copy of a refused virus of 0.3.0 are still there
(pklnx/nuntius#168). It fails if a firewall file changes or a container or a volume is left over, and
the steps do not say what to do then. The server has no IPv6: after the update it switches to an
empty `EDGE_IPV6=`, and on the way back it does what 0.3.0 needs. Port 443 goes from `edge-acme` to `edge-front`
and back (pklnx/nuntius#220). With `half` the way back starts from
an update that stopped after control. It is a workflow of its own, "Update test" (`.github/workflows/update.yml`), started by hand
with the number of a green CI run of the same commit, because 0.3.0 does not
change. Run it before a release and after a change of these steps. Until 0.3.0 was released it started
from 0.2.0; those steps stay in the guide as they were tested.

**Public TLS on the whole template** (pklnx/nuntius#103): `scripts/tls-acceptance-test.sh`
starts and enrols a server in a job of its own and gets its first certificate and a renewal
from Pebble. What it shows, where its Internet stands and how it keeps every packet away from
the real Let's Encrypt: [public TLS](public-tls.md#the-acceptance-on-the-whole-template).

**R1, no network in RUN.** Every row also checks its Dockerfile: every
RUN of an image Dockerfile carries `--network=none`, except two forms.
One is the `nuntius-apt-install` form:
`RUN --mount=type=bind,source=common/nuntius-apt-install,target=/tmp/nuntius-apt-install [--mount=type=secret,id=ca,…] sh /tmp/nuntius-apt-install <package>...`.
The other is the root Dockerfile's single `go mod download` RUN in its Go
build stage, whose modules `go.sum` pins and `go mod verify` checks; the
`go build` after it has `--network=none` as well (#66). That RUN's text is
the constant `goModDownload` in `tools/release-sources/main.go`, so an
edit to the RUN updates the constant in the same PR: the test of the real
Dockerfile in `go test ./tools/release-sources/` fails otherwise.

Every SBOM package that is neither a Debian package nor a Go module
(syft's `python` and `npm` packages, #73) must be part of a component of
its row, or the row fails. Such a package needs at least one location, each
an absolute path; then the first rule that holds covers it:

1. a Debian package of the SBOM owns it: syft's `ownership-by-file-overlap`
   relationship from that deb, and every location in the deb's file list
   (by path, not content: nothing but `nuntius-apt-install` writes under
   `/usr/lib/python3`);
2. it is a pinned wheel: name (PEP 503) and version of a PyPI-wheel `ADD`,
   installed from that file (`direct_url.json` is a `file:///` URL with
   the `ADD`'s file name);
3. the vendored path table (`vendored` in `tools/release-sources/main.go`,
   reviewed like `addLicences`) names it: today SOGo's npm packages under
   `/usr/lib/<triplet>/GNUstep/SOGo/WebServerResources/`, part of the SOGo
   archive. A new `COPY` or `RUN` that writes under a table prefix needs
   the table's evidence checked again (the installed tree is identical to
   the archive's), and so does a move of the SOGo pin, together with the
   CKEditor paragraph of `SOURCES.md`.

`sources.json` and `SOURCES.md` list these packages with the component they
are part of. The rules read syft's `locations`, deb file lists,
`artifactRelationships` and `directUrlOrigin` at the pinned v1.57.1, and
fail closed if one disappears: a syft bump re-runs all rows locally first.
The fixtures in `tools/release-sources/testdata` are real syft output of
the olefy and sogo images, trimmed with the jq filter quoted in
`fixture_test.go`. They are regenerated the same way (build,
`-verify-built -save`, syft, the filter) on a syft bump, and also when one
of olefy's pinned wheels or the SOGo pin moves, because the packages,
versions and paths they hold change with it (#51).

### The image pin check

[`tools/check-image-pins`](../../tools/check-image-pins/main.go) walks the
repository and fails closed on any form it cannot read. The walk skips only
these root paths: `.git`, `bin`, `prototypes` (C10) and the checks' own
fixtures (`scripts/testdata`, `tools/*/testdata`). A directory with one of
those names elsewhere is walked. A Dockerfile that a bake target or a
Compose build names is always checked, whatever its name and wherever it
lives, also under a skipped path.

1. a Dockerfile's `# syntax=` is `name:X.Y.Z@sha256:<64 hex>`;
2. every `FROM`, `COPY --from=` and `RUN --mount=…,from=` names an earlier
   stage or `name:tag@sha256:<64 hex>`; `--mount` is read as one CSV record,
   as BuildKit does (so `"from=…"` counts); only `FROM --platform` may
   carry a variable (`$BUILDPLATFORM`, `$TARGETPLATFORM`); a `FROM` on
   several lines and a `--flag` on a continuation line are reported;
3. every `ADD` from `http(s)://` has `--checksum=sha256:<64 hex>`, one URL
   per `ADD`; `ADD` of a git URL (`git@`, `git://`, `ssh://`, `.git`, a
   `#ref`) and any `ADD` source with a variable (`$SRC`, `${SRC}`) are
   reported, because BuildKit expands variables in `ADD` sources;
4. a Compose file: a service without `build:` has `image:
   name:tag@sha256:<64 hex>`; a service with `build:` names its image
   exactly `${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/nuntius[-<name>]`, with an
   optional tag that is literal or `${NUNTIUS_VERSION:-<tag>}` (the whole
   name is matched, so `${NUNTIUS_REGISTRY:-docker.io/…}` or
   `${NUNTIUS_REGISTRYX:-…}` fails, #61), or as
   `${NUNTIUS_<NAME>_IMAGE:-<that name>}` (a variable that replaces the
   whole name, in CI with the verified image ID), and builds from a
   relative local context.
   `build` may use only `context`, `dockerfile`, `args`, `target` and
   `labels` (so `x-bake`, `additional_contexts`, `dockerfile_inline`,
   `cache_from` and any new key are reported), and `args` may not set
   `BUILDKIT_SYNTAX`; a URL context, `extends` and `include` are reported.
   So is a service's `pull_policy`, whatever its value (#66 item 9b): the
   template is started only with `--pull never`, but a plain `up` without
   it would honour the key, and `always` would pull an own image by tag
   over the verified one. Dovecot runs only from the source-built
   `nuntius-dovecot` (pklnx/nuntius#38): `edge-addresses`, `edge-dovecot` and
   `store-dovecot` must name `${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/nuntius-dovecot`
   (or `${NUNTIUS_DOVECOT_IMAGE:-<that name>}`), and any other image that
   names Dovecot, such as the vendor `dovecot/dovecot` pinned by digest,
   is reported;
5. the bake definition **exactly as each build resolves it**, never its HCL
   lines. In every resolved target:
   - only these keys may appear: `context`, `dockerfile`, `args`,
     `labels`, `tags`, `platforms`, `target`, and, as the mode allows,
     `cache-from`/`cache-to`, `secret`, `network` and `entitlements`.
     `output`, `ssh`, `call`, `attest` and any new key are reported;
   - `context` must be a relative path inside the repository;
   - named `contexts`, `dockerfile-inline` and a `BUILDKIT_SYNTAX`
     argument are reported;
   - every target's Dockerfile is read with rules 1–3;
   - a target of the bake files resolves to exactly the same definition with
     and without the root's Compose files (pklnx/nuntius#84). Bake reads both
     and merges a service into the target of the same name, today `nuntius`,
     so an `args`, `target` or `labels` line of that service would enter the
     released image. The check resolves the targets a second time from the
     bake files alone, with the same `--set` lines and environment, and
     reports every key that differs. A target only Compose defines cannot be
     built in local or build mode. Not seen: a Compose value that reads an
     `INPUT_*` variable, which GitHub sets only inside the action's process.

   The check is part of every build invocation.
   - **Local mode** (`-bake-local`, the only local build path; `make
     images`):
     - The tool builds the bake argument list itself: the root's default
       files with `--file`, and `--set` lines only from its typed options.
       `-ca` gives the secret `id=ca` and `--allow fs.read`;
       `-host-network` gives `network=host` and `--allow network.host`;
       `-https-proxy` gives `args.HTTPS_PROXY`.
     - It uses a cleaned environment plus `VERSION`, `REGISTRY` and
       `PLATFORM` from `-version`, `-registry` and `-platform`.
     - It resolves `--print` with exactly that, checks it, and then runs
       `docker buildx bake --load` with the same arguments and environment.
       It looks the docker CLI up in `PATH` once and runs that absolute
       path for both. No cache is allowed. `-dry-run` prints the command
       instead of building.
   - **Build mode** (`-build`, CI): resolves the build step's targets, `--set`
     lines and environment, as described below. The cache may only be
     `type=gha` with this row's scope (`<target>-<arch>`, from `PLATFORM`)
     and no other key: a foreign cache would stand in for build steps by
     their cache keys.
   - **Verify mode** (`-verify-built`, CI): the images a job tests and saves
     are the checked build's output.
     - It reads bake-action's metadata output (`BAKE_METADATA`) and
       compares every image name's local ID with the digest the build
       reported: `containerimage.digest` for Docker's containerd store, or
       `containerimage.config.digest` for the classic store.
     - Any other build, `docker tag` or `docker load` in between fails it.
     - It only proves the store's state while it runs, so nothing after it
       goes by tag. In GitHub Actions it puts out the verified image ID as
       the step output `image`, and the test runs that ID. `-save FILE`
       saves the verified names itself, then checks the tar: every blob's
       content matches its digest, and each name's config is the build's
       config, or its index entry is the build's digest and names that
       config. Only then is the tar renamed to `FILE`.
   - **Repository mode** (`make image-pins`):
     - The tool passes every one of buildx's default files present at the
       root to `docker buildx bake` with `--file`, in buildx's order:
       `compose.yaml`, `compose.yml`, `docker-compose.yml`,
       `docker-compose.yaml`, `docker-bake.json`, `docker-bake.hcl`,
       `docker-bake.override.json`, `docker-bake.override.hcl`. A Compose
       file alone counts too.
     - It runs bake in a cleaned environment: only `PATH`, `HOME`,
       `DOCKER_CONFIG`, `DOCKER_HOST` and `DOCKER_CONTEXT` (what the CLI
       needs to find its plugin and daemon), so no `BUILDX_*` and no bake
       variable from the caller. Local mode uses the same environment.
     - Target names come only from `--list` and are passed after `--`.
       Hidden targets are checked through the targets that inherit them.
     - It then resolves again with every declared variable at a sentinel
       value. A target whose `context`, `contexts`, `dockerfile`,
       `dockerfile-inline` or `BUILDKIT_SYNTAX` moves is reported, because
       a build's environment could move it. Known variables have sentinels
       that still resolve (`PLATFORM` must be a platform). If the definition
       does not resolve with the sentinels, the check fails.
     - This mode is best effort. One sentinel value per variable cannot
       show a condition on another value, and a `timestamp()` condition
       fires only on its day. The local and build modes are authoritative,
       because they check what is actually built.
   - **Build mode in CI**: the exact targets (`BAKE_TARGET`), `--set` lines
     (`BAKE_SET`) and environment of the build step that follows it, with
     buildx's own file lookup.
   - **Every build input is visible to the check.**
     - In workflows, a job builds images only through one
       `docker/bake-action` step:
       - inputs only `source: .`, `targets: ${{ env.BAKE_TARGET }}`,
         `set: ${{ env.BAKE_SET }}`, `load`, `push`, `no-cache` and `pull`
         (no `files`, `workdir` or `vars`, and no `sbom` or `provenance`:
         their values become attestations that build mode never resolves,
         such as an unpinned SBOM generator image), and `id: build`;
       - no step env, and job and workflow env only `BAKE_TARGET`,
         `BAKE_SET` and `PLATFORM` (besides the switch below), whose expressions may read only
         `matrix.*` and `github.event_name`;
       - the job env sets `DOCKER_BUILD_RECORD_UPLOAD` to exactly the
         literal string `"false"` (required; not in the workflow env or on
         the step, no expression), so the action uploads no build record
         (#15);
       - `BAKE_SET` lines may set only `cache-from` and `cache-to`, and a
         literal cache value must be `type=gha`;
       - the step right before is exactly `run: GOENV=off
         GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins
         -build "$BAKE_TARGET" -build-set "$BAKE_SET"`, with no env, `if`
         or `continue-on-error`. The verify step is `run: GOENV=off
         GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins
         -verify-built`, optionally with `-save "$RUNNER_TEMP/<name>.tar"`.
         The prefix builds the tool from the module and the checked module
         cache alone: an empty `GOFLAGS` alone would fall back to the go
         env file, and without `-mod=readonly` a `vendor/` directory an
         earlier step creates would replace its dependencies;
       - every step of the job runs only what the check can read. It
         follows a step's scripts by their repository path, also written
         as `$GITHUB_WORKSPACE/…` or `${{ github.workspace }}/…`, under
         `working-directory:` or after `cd` (a relative path is followed
         in every directory it may run in), as `$(dirname "$0")/…`
         inside a script, and as `$GITHUB_ACTION_PATH/…` or `${{
         github.action_path }}/…` in a composite action; `make <target>`
         (the target's recipe and prerequisites, with the Makefile's
         variables and literal includes, plus the whole Makefile and its
         includes as text); local actions, nested ones included; and the
         `script` of `actions/github-script`. A script run by `python`,
         `node` and other non-shell interpreters is read only for image
         commands, and a file that is not text is not read. A step that
         runs a script path it cannot resolve this way (a variable, a
         command word that is a variable such as `"$SAVE"` or the body of
         `sh -c "$CMD"`, an absolute path outside `/usr`, `/bin` and
         `/sbin`, a missing file or a binary, a make target without an
         explicit rule, a prerequisite with neither rule nor file, or a
         Makefile that uses a conditional, `define`, `.DEFAULT_GOAL`,
         `$(eval)` or `$(call)`), or that names more than 200 files, is
         reported. An exception may skip a word, never a whole command: a
         variable the script sets only to plain command names (`SUDO=sudo`)
         is replaced by its value and the command read again; `"$@"` or
         `"$N"` as a command is skipped only inside a function body, where
         the arguments are words of the same text. At a script's top level
         it forwards the caller's arguments as a command, which the check
         does not model (`shift`, `set --`, forwarding through more
         scripts): it is reported, and the fix is to call the command
         directly. A call at the top level that passes its arguments
         (`"$@"`, `"$*"`, `"$N"`, also with any operator such as
         `${1+"$@"}` or `"${1?msg}"`), or any other variable or command
         substitution (`"${args[@]}"`, `$cmd`), to a function whose body
         runs its positional parameters as a command word is reported in
         the same way (#67):
         the `main` idiom `main() { for i in 1 2 3; do "$@" && return 0;
         done; return 1; }; main "$@"`, also with a `while` loop, `shift`
         before the call or in the body, a prefix such as `exec` or
         `sudo`, or a function that passes them on to such a function
         (defined inside it or not, through any number of functions),
         also as a copy made in a body: an array expansion
         (`local args=("$@"); retry "${args[@]}"`) or a variable some
         function body assigns from `$@`/`$*` (`local c="$*"; run $c`,
         `read -r -a a <<< "$*"`). A plain data variable passed on in a
         body (`"$c"` with `c=$1`) does not count. When the reported
         argument is not a positional parameter, the finding says the
         call passes it to a function that runs its arguments as a
         command;
       - no step of the job writes `GITHUB_ENV` or `GITHUB_PATH` (in what it
         runs, as above, or with `core.exportVariable`/`core.addPath` in a
         github-script), except the commit time (`SOURCE_DATE_EPOCH`) and
         the anonymous `DOCKER_CONFIG` of `scripts/ci-docker-mirror.sh`;
       - the step right before every step after the build that runs
         `image-test`, `docker save`, `push` or `tag`, Compose push,
         `buildx imagetools create`, crane or skopeo (also in what it runs)
         is a verify step with the same `if`;
       - a step that runs `image-test` tests the verified ID: env
         `VERIFIED_IMAGE: ${{ steps.<id of that verify step>.outputs.image
         }}`, and every call is `scripts/image-test.sh <name>
         "$VERIFIED_IMAGE"`, the argument the script tests (`make
         image-test` tests the Makefile's tag);
       - no `docker save` after the build: the save is verify's own
         `-save`;
       - after the build, an image leaves the runner only as `docker tag
         "$VERIFIED_IMAGE" <name>` and `docker push <name>` in the same
         step (with the same env); Compose push, `buildx imagetools
         create`, crane and skopeo are reported.
     - **Other build paths are reported** (defence in depth; verify mode is
       the real guarantee):
       - `docker`, `podman` and `nerdctl` `build`, `image build` and
         `builder build`; `buildx build`/`bake`/`b`; Compose builds
         (`compose build`, `compose watch`, any `compose` subcommand with
         `--build` or `--build=…`, `up` and `create` without
         `--no-build`, which build every service that has `build:` and no
         image yet, and every `run`: Compose's `run` has no `--no-build`,
         so start services with `up -d --no-build` and use `exec`; also
         `docker-compose`, `podman-compose`); `buildctl`;
         and `buildah build`. They are matched word by word after quotes
         and backslashes are removed (`ba""ke` matches), with global
         options before a subcommand skipped (`docker --context x build`,
         `docker buildx --builder b build`), and words also end at `,`,
         `[` and `]`, so a list in Python or another language
         (`["docker", "build", "."]`) matches too, also when it is split
         over lines inside `(` or `[`, as black and gofmt write it;
       - in workflow `run:` steps, `actions/github-script` scripts,
         composite actions under `.github/actions/`, `*.sh` files, and any
         file a workflow, action or Makefile names in a command (`sh
         scripts/build`);
       - any build action in `uses:` (`docker/build-push-action`, other
         `docker/*` actions except the setup, login and metadata ones,
         `bake-action` outside the allowed step);
       - a job that calls a remote reusable workflow.
     - **Makefile rules: a fast filter, not a proof** (see "Known limits
       of the Makefile rules" under the threat model). In a Makefile
       (`Makefile`, `makefile` or `GNUmakefile` in any directory; the
       check matches these names in any letter case) or `*.mk` file the
       check reports `buildx` and `BUILDX_` anywhere
       (after quotes are removed) and any other build command; setting
       or exporting `PATH` or `HOME`, and naming `DOCKER_CONFIG`,
       `DOCKER_HOST` or `DOCKER_CONTEXT` (local mode passes these to
       docker, and make passes its own value of an environment variable
       to a recipe even without `export`); setting `SHELL` or
       `.SHELLFLAGS`; setting or exporting `GOFLAGS`, `GOENV` or
       `GOWORK`; an include of anything but a relative path of letters,
       digits, `.`, `_`, `-` and `/` ending in `.mk`, not under `../`
       and not in a skipped directory (an allowlist on the line as
       written, before quote removal, not a model of how make reads the
       path: see "Known limits of the Makefile rules" below; the check
       does not verify that the file exists or that the walk read it;
       generated includes are a known limit); and a variable name it
       sees as computed (`export
       PA$(E)TH`, or a name built by a function call such as
       `$(eval $(firstword GO) := …)`).

       `GO` may be set only on a line that is exactly `GO ?= go`,
       `GO := go`, `GO = go`, `override GO := go` or `export GO := go`
       (`make images` runs `$(GO) run ./tools/check-image-pins`; blanks
       around the operator may vary; no comment; the line before may not
       end in `\`). For `GO` the check reads the raw file text, before
       any quoting, comment or continuation handling, and does not model
       make's syntax (#51; three review rounds found holes in a parser):
       any other text that assigns or defines `GO`, that is `GO` before
       `=`, `:=`, `::=`, `:::=`, `?=`, `+=` or `!=` (also across a `\`
       continuation) or `define GO`, is reported wherever it stands, in
       a recipe, a `$(eval …)`, a target-specific variable, `MAKEFLAGS`,
       a comment, or an allowlisted line with a comment (under
       `.RECIPEPREFIX` such a line is a recipe, and make expands
       `GO = go # $(eval GO := ./evil)`). It over-reports on purpose: a
       recipe's `GO=go $(MAKE) x` and a comment that quotes `GO = go` are
       reported too, and are written differently.
   - Any `*.hcl` other than the root's `docker-bake.hcl` and
     `docker-bake.override.hcl` is reported, unless it is on the tool's
     `hclAllowlist`, which is empty. A JSON bake file is reported;
6. no workflow except `.github/workflows/release.yml` (exactly that path,
   in that case: a `release.yaml` or `Release.yml` is a workflow like any
   other) grants `packages: write`, at workflow or
   job level; `permissions: write-all`, a job that calls a reusable
   workflow without its own `permissions`, and a job without permissions in
   a workflow without them are reported. In every workflow, `release.yml`
   included, each job's `container` and `services` image is
   `name:tag@sha256:<64 hex>`, and so is the BuildKit image of every
   `docker/setup-buildx-action` step (`driver-opts: image=…`, the
   docker-container driver only, and no input but `driver-opts`,
   `buildkitd-config-inline` and `driver`, so no `append`, `endpoint` or
   `version`): without it the builder runs the floating
   `moby/buildkit:buildx-stable-1`, and in `push` that container holds the
   GHCR credentials (#71 review B, N6). Outside `release.yml` that step
   has exactly CI's inputs, the pinned image and the mirror (no other
   `driver-opts` entry such as `network=host`, no other
   `buildkitd-config-inline`, no explicit `driver`; #66 D3); rule 7 holds
   `release.yml`'s own. And in every workflow a job builds with the
   builder that step started (#66 D2): a step that runs `docker buildx
   create` or `use` (also `docker builder …`, buildx's alias, and the
   `docker-buildx` plugin binary) or `docker context create`, `import` or
   `use`, in its own text or `github-script`, and in a job that builds
   with bake also in a script, make target or local action it runs, is
   reported; so is `BUILDX_BUILDER`, `DOCKER_CONTEXT` or `DOCKER_HOST` in
   the workflow, job or step `env`, and outside `release.yml` an `env`
   that is not a literal mapping;
7. **the release surface** (#27,
   [`release.go`](../../tools/check-image-pins/release.go)): `release.yml`
   has exactly the planned shape, so the one workflow that can push cannot
   grow a second push path. The policy is data in the tool:
   - **P2, P6:** exactly the eleven jobs `version`, `build`,
     `push-rehearsal`, `push`, `push-arm64`, `index`, `bundle`, `attest`,
     `attest-assets`, `release` and `latest`, each with exactly its
     permissions, `needs` and `if` (top-level `permissions: {}`;
     `packages: write` only in `push`, `push-arm64`, `index` and
     `latest`, none of which runs in a dry run), and no job `uses:`;
   - **Principle A, the conditions (#77):** rule 7 reads every job's
     `needs` and `if` from the workflow and evaluates them under GitHub's
     rules: an `if` without a status function gets an implicit
     `success()`, and at job level `success()` is true only if every
     ancestor (the transitive `needs`) succeeded, so a skipped ancestor
     makes it false. In a real run `push-rehearsal` is always skipped, so
     on `1f29fb1` the bare `${{ !inputs.dry_run }}` of `attest`,
     `attest-assets`, `release` and `latest` skipped them in the real run
     43420238830, which still concluded "success". So:
     - **form:** a job with an ancestor that runs in one mode only has
       exactly the explicit condition `${{ !cancelled() && <mode> &&
       needs.<j>.result == 'success' && … }}`, one term per direct need
       in the policy's `needs` order (`bundle`, which runs in both
       modes, has the dry and the real needs each behind its mode term).
       The policy generates these conditions (`releaseCondFor`) and
       `TestReleasePolicyConds` pins them literally. `version` and
       `build` have no `if`; `push` and `push-rehearsal` keep the bare
       mode term;
     - **grammar:** exactly one `${{ }}` around the whole value (or
       none), with no whitespace around it, Unicode whitespace and a
       block scalar's (`if: |`) trailing newline included: GitHub reads
       such a value as a string, which is true, so it is refused, never
       trimmed, and the simulation counts it as always true;
       `!`, `&&`, `||`, parentheses, `inputs.dry_run`,
       `needs.<direct need>.result == 'success'`, `success()`,
       `failure()`, `cancelled()` and `always()`; anything else
       (`github.*`, `contains()`, `!=`, a reversed comparison, a need that
       is not direct, `!needs.<j>.result`) is a finding, never accepted;
     - **job sets:** every job is simulated in both modes, every job that
       runs passing. A real run runs exactly `version`, `build`, `push`,
       `push-arm64`, `index`, `bundle`, `attest`, `attest-assets`,
       `release` and `latest`; a dry run exactly `version`, `build`,
       `push-rehearsal` and `bundle`;
     - **failure injection:** in each mode, each job that runs is made to
       fail once; exactly the planned set minus its descendants must
       start (a missing result term, or `always()`, would run a job
       after a failed need);
     - a need that names no job and a cycle are findings.

     The model reproduces the two measured runs on `1f29fb1`
     (`TestReleaseModelMeasuredRuns`). It proves that the jobs start, not
     that their steps pass: `attest`, `attest-assets`, `release` and
     `latest` ran for the first time in the first real release;
   - **P3, P4, P5, P9:** in `push`, `push-arm64`, `push-rehearsal`,
     `index` and `latest`, every step is exactly the policy's step at
     its position (`push-arm64` has `push`'s steps): an
     action of the job's list (checkout, setup-go, setup-buildx with CI's
     inputs, the `tested-*`/`digest-*` artifacts, bake-action once in the
     push jobs) at the policy's own commit (`actionPins`, CI's pins), with
     exactly its inputs, or a run step whose trimmed text
     equals one fixed line (`SOURCE_DATE_EPOCH`, the GHCR login, `-build`,
     `-verify-pushed`, `-publish-index`, `-move-latest`) with exactly its
     env and no `if`, `shell`, `working-directory` or `continue-on-error`.
     Nothing is resolved, so these jobs run no repository script, make
     target or other `go run`, define no shell function and run no
     `eval`, `sh -c`, `source` or `xargs` (the findings name the form).
     `push-rehearsal` is `push` without the login, with the local registry
     service and a host-network builder (#75): it pushes by digest too,
     to `localhost:5000/pklnx/…` on the runner, so BuildKit's push path
     runs in every dry run. Its setup-buildx step adds `network=host` to
     `driver-opts`; every other job keeps CI's bridge builder.
     The bake jobs' `BAKE_SET` holds exactly the release cache line, and in
     the push jobs the target's tags (the bare repository:
     `ghcr.io/pklnx/nuntius[-<name>]` in `push`,
     `localhost:5000/pklnx/nuntius[-<name>]` in `push-rehearsal`), the two
     outputs (`type=image,push-by-digest=true,name-canonical=true,push=true`
     and `type=oci,dest=pushed.tar`) and `attest=type=provenance,mode=max`;
     build mode checks what they resolve to (the build job's tags
     `ghcr.io/pklnx/nuntius[-<name>]:VERSION`, a push job's tags one of the
     two bare repositories, `push=true` and `push-by-digest=true`), and
     `VERSION` as X.Y.Z, and refuses a `pushed.tar` that exists in any
     form. The tags are bare because BuildKit refuses push-by-digest of a
     tagged name (`can't push tagged ref … by digest`, run 43401448419).
     A bare name is safe only with `push-by-digest=true`: without it,
     BuildKit pushes the name as `:latest`. A script allowlisted for these
     jobs (none) may have no forwarding function;
   - **P9, principle B (#77): no two rows push to the same package at
     once.** `push` runs the build job's images on `amd64` only,
     `push-arm64` the same images on `arm64` only and needs `push`, so
     every arm64 row starts after every amd64 row has created its
     package; `push-rehearsal` runs the build job's whole strategy (each
     row pushes to its own runner's registry). In run 43420238830 two
     rows of one image pushed while GHCR created the package, and
     the arm64 row was refused with `denied`;
   - **`attest`, `attest-assets` and `release` have exact steps too**
     (#27 part 4b, #71 review B N2), the same way: the `dist` and `digest-*`
     artifacts, `sha256sum -c SHA256SUMS` in `dist`, `attest`'s subjects
     step (the index digests from `index`, the platform manifests from the
     push rows' digest files, each checked as `sha256:<64 hex>`), one
     `actions/attest` step per subject (the provenance of each image's
     index, the SBOM of each platform manifest, every release asset), and
     `release`'s tag, release and cleanup steps. The tag and cleanup
     steps list the releases through the REST API, which shows drafts to
     the job's `contents: write` token: the tag step refuses on any
     release of the tag and on a failed call; the cleanup deletes nothing
     on a failed call or a published release, else each draft of the tag
     by its id, then the tag (#66 D1: `gh release view` looked drafts up
     through GraphQL and failed open; `TestReleaseTagLines` runs both
     lines against a stub `gh`). Their `if` and
     `working-directory` are part of the step. So these jobs run no
     third-party action, no `curl | sh`, no `GITHUB_ENV` write and nothing
     from the bundle;
   - **P7:** no `continue-on-error`, job `container`, `services` (except
     `push-rehearsal`'s, exactly the pinned `registry` image on
     `127.0.0.1:5000` with no env, options, credentials, volumes or other
     port; the maintainer's OK 6850628924), `concurrency`, `defaults` or
     `env` (the bake jobs' `BAKE_TARGET`,
     `PLATFORM`, `VERSION`, `DOCKER_BUILD_RECORD_UPLOAD: "false"` (#15) and
     `BAKE_SET` aside, each exactly the policy's), no workflow `env`, and
     `release`, `attest` and `attest-assets` run no repository code (no
     checkout, local action, `shell:`, code path or runtime; step env only
     `GH_TOKEN`, `TAG`, `VERSION`, `BASE`, `INDEX_DIGESTS`; design-system's
     rule);
   - **P8:** `on:` is only `workflow_dispatch` with `dry_run` (boolean,
     default `true`) and `version` (string, default `""`); the
     workflow-level `concurrency` is exactly `{group: release,
     cancel-in-progress: false}` (it serialises the runs that move
     `latest`); no `${{ }}` in a `run:` text; every `VERSION` env is
     `${{ needs.version.outputs.version }}`; `SOURCE_DATE_EPOCH` is
     required before the check step in `build`, `push`, `push-arm64` and
     `push-rehearsal`; a command that runs syft (the command word `syft`,
     or a `go run` of a package under `anchore/syft`) is only `go run
     github.com/anchore/syft/cmd/syft@v1.57.1 …` with
     `SYFT_CHECK_FOR_APP_UPDATE: "false"`;
   - **Everywhere in `release.yml`:** every `env` is a literal mapping (an
     `env: ${{ fromJSON(…) }}` would set any variable, `BASH_ENV`
     included, past the rules above); `actions/setup-go` has `cache:
     false`, so no job restores a Go module or build cache that another
     job on `main` wrote (#71 review B: such a cache runs its code inside
     `check-image-pins`, after `docker login`); `-verify-pushed`,
     `-publish-index`, `-move-latest`, `docker login` and
     `docker/login-action` appear only in the exact jobs. A mode counts in
     any spelling: its name anywhere in the run text once quotes and
     backslashes are gone (`-move-latest=true`, `--publish-index`, inside a
     `bash -c '…'` text), and `docker login` wherever its words stand in a
     command, an `sh -c` text included (#71 delta reviews A N1, B D2).
     Action names are compared without case (`Actions/Setup-Go@…` is
     `actions/setup-go`); `actions/cache` (and its `restore` and `save`
     actions), a `docker://` step and any `anchore/` action are reported in
     every job; a container run (`docker`, `podman` or `nerdctl` `run`,
     `create`, `container run`) is reported unless the step is exactly the
     build row's package-list line of the verified image; and every
     `docker/setup-buildx-action` has exactly CI's mirror and the pinned
     BuildKit image (A N2, N3; B D1), plus `network=host` in
     `push-rehearsal` only (rule 6 holds every other workflow to exactly
     CI's inputs, #66 D3).

   With the cache off, the tool's modules come fresh from the module proxy
   and are checked against `go.sum`; nothing earlier in an exact job runs
   code that could change them, so no `go mod verify` line is needed.

   In other workflows a `release-` cache scope in `BAKE_SET` is reported,
   and so is a `tags`, `output` or `attest` line.
   Its tests are `TestReleaseWorkflow` (the repository's own `release.yml`
   is clean), `TestReleaseSurface` (the `fail-27-*`, `fail-75-*` and
   `fail-77-*` cases, each one change
   to the repository's `release.yml` in the tree
   `testdata/repos/pass-27-release`), `TestBuilderRules` (rule 6's
   `fail-66-d2-*` and `fail-66-d3-*` cases in the same tree, and no such
   finding on the repository's `ci.yml` and `release.yml`),
   `TestReleaseTagLines` (the tag and cleanup lines under `bash -eo
   pipefail` with a stub `gh` and the system `jq`; no network),
   `TestReleaseBuildMode`, `TestBuildRefusesPushedTar`, and principle
   A's unit tests in
   `release_graph_test.go` (the pinned conditions, the measured runs,
   GitHub's rules on small graphs, the grammar and its precedence).
   `make image-pins` checks the real `release.yml` in the repository.

**The release modes** run in `release.yml`'s write-token jobs, as the
fixed lines above, and take no argument and no tag name:
- `-verify-pushed` (`push`, `push-arm64`, `push-rehearsal`): `pushed.tar` is opened only
  as a regular file (Lstat, `O_NOFOLLOW`, fstat); every blob has its
  digest; `index.json` names the push step's `containerimage.digest`; that
  index holds one `linux/<arch>` image manifest and only attestations of
  it; its config is the tested config, the build row's
  `containerimage.config.digest` (`$RUNNER_TEMP/tested/metadata.json`;
  `-verify-built` requires it and `-save` holds exactly it). The push
  step's metadata must name exactly `<R>/nuntius[-<name>]:latest` (buildx's
  name for the bare repository), with `R` `ghcr.io/pklnx` or
  `localhost:5000/pklnx`. Then, once the tar has passed, it reads the row
  back from that registry, the same check `-publish-index` runs per row:
  the index has its digest and the tar's bytes, holds the tar's
  `linux/<arch>` manifest, and its config is the tested config (anonymous
  on `localhost` in `push-rehearsal`, with the login in `push` and
  `push-arm64`). A failed
  read gets its own finding, `the registry read failed: …`, apart from a
  mismatch (`the registry holds other content than pushed.tar …`); the
  runbook treats the two differently (process.md, "Releases", step 5).
  The success line names the registry. It writes
  `$RUNNER_TEMP/digest/<target>-<arch>.json`, whose `repository` is where
  the row was pushed: a rehearsal's `localhost:5000/pklnx/…` record is
  refused by `-publish-index` and by `attest`'s subjects step.
- `-publish-index` (`index`): checks every row's index and config in
  GHCR, then creates `<image>:X.Y.Z` with the version annotation; an
  existing `X.Y.Z` of the same content is a no-op and any other is never
  overwritten. It puts out `digests` (image to index digest).
- `-move-latest` (`latest`): first `git ls-remote --tags` of the constant
  `https://github.com/pklnx/nuntius` (an empty temp directory, no git config,
  no inherited `GIT_*`, a 2-minute timeout): the highest `vX.Y.Z`
  (numeric; an annotated tag through its `^{}` line) must be `v$VERSION`
  on `GITHUB_SHA`. Then `X.Y.Z` must be the index job's digest, and
  `latest` moves only forward (its annotation and both configs' version
  label, all equal), with a check afterwards.

Every mode checks all images before it creates anything.

**Threat model.**
- The check catches accidental unpinned references and fails closed on
  forms it cannot resolve. In a job that builds, that includes the
  scripts a step runs: the check does not model every shell form, but a
  script path it cannot resolve to a file in the repository is reported,
  not skipped.
- The local and build modes are authoritative, together with verify mode in
  CI: they check what is actually built, with the real environment.
- Repository mode is best effort for value-conditional HCL expressions.
  Its known limits are the single-value sentinel and `timestamp()`
  conditions.
- Verify mode proves the store's state only while it runs, so nothing
  after it goes by tag: the test runs the verified image ID, the save
  checks the tar it wrote, and a push pushes a name the same step tagged
  from the verified ID (a re-tag between those two commands is deliberate
  and for review). The saved tar is checked as both image stores load it:
  one `manifest.json` and one `index.json` entry per name, naming the same
  config, with that config's layers. The check and verify steps build the
  tool with `GOENV=off GOFLAGS=-mod=readonly GOWORK=off`, and the build
  job may not write `GITHUB_ENV` or `GITHUB_PATH` otherwise, so an earlier
  step cannot reroute the tool's own build. Locally the Makefile rules
  filter `SHELL`, `GO` and the Go variables the tool is built with; they
  are not a proof (known limits below).
- Known limits of following what a step runs (#51). They apply in every
  workflow except `release.yml`'s jobs with exact steps (today: `ci.yml`,
  and `release.yml`'s `version`, `build` and `bundle`). There a limit can
  change which image a test runs or hide a build path, but not what is
  pushed: only the exact jobs hold `packages: write` (rules 6 and 7), the
  push jobs rebuild through bake, and `-verify-pushed` compares the pushed
  config with the build job's tested config. A hidden build is refused at
  verify-built (the local ID is not the bake digest) or never tested,
  because the test runs the verified ID; workflow edits get
  `second-review`. Reviewers look for these forms.

  Not followed (fail open):
  - a command given as literal words to a function that runs its
    arguments (`retry make publish` with `retry() { "$@"; }`): the words
    are read only as words of the text;
  - a function is known only in the text that defines it and its inline
    commands (`eval`, `sh -c`), not in a file that sources it
    (`. lib.sh; run "$@"`);
  - a shell that reads its program from stdin (`bash <<< "$*"`,
    `bash <&3`) is not read;
  - `xargs` and other words on PATH that run their arguments as a
    command (`xargs make publish`, `stdbuf`) hide those arguments;
  - a program that runs commands itself: `go run ./tools/<x>`,
    `npm run <script>`, a `shell: python` step with `subprocess`. The check
    follows `run` text, github-script, local actions and the scripts and
    make targets they name, nothing else (51-1);
  - a build or push written in another program (a Go composite literal
    such as `[]string{"build"}`, a Rust builder), and `oras push` or
    `regctl image copy`, which rule 7 refuses in the push jobs (51-2);
  - a copy of the arguments run by a function that is called with no
    arguments, whether the copy is made at the top level
    (`args=("$@"); run() { main "${args[@]}"; }; run`) or in another
    function (`parse_args() { CMD=("$@"); }; parse_args "$@"; run`)
    (51-8);
  - a `for c in "$@"` (or `for c;`) loop variable passed to a forwarding
    function (51-9);
  - `printf -v c '%s ' "$@"`, scalar copy chains (`b=$a`,
    `b="${a[*]}"`), `${a[0]}` after `mapfile`, and a top-level
    `cmd="$*"` used in a function called with `"$@"` (51-10);
  - a test by tag through a wrapper (a Makefile target or script) whose
    name does not contain `image-test` (51-11). Rules 6 and 7 do not
    cover this one; only review does. A test by tag after verify still
    tests the verified image unless something re-tags in between.

  Over-reports (fail closed):
  - reading `make` takes in the whole Makefile and its includes: every
    recipe counts, whichever target runs, and file names in comments are
    followed (51-5; no job that bakes runs `make` today);
  - `&&` inside `[[ … ]]` splits the test, so
    `[[ $out == a && $out == b ]] || fail` is reported as running `$out`
    (51-7);
  - the contents of `$(( ))` are read as commands, and data-only
    arguments to a forwarding function (`quietly ls "$HOME"`) are
    reported (51-12).

  In `release.yml`'s jobs with `packages: write` these limits do not apply:
  rule 7 resolves nothing there and allows only its fixed lines.
- Known limits of the Makefile rules (#51, PR #91; maintainer decision
  6865260080). check-image-pins does not prove that a Makefile is safe:
  its Makefile rules are a fast filter that fails closed on the forms
  they know. Not caught, among others (`TestMakefileKnownLimits` pins these):
  - a variable name computed with `$` plus a blank, a tab or a
    backslash-newline (`$ ` is the empty one-character variable):
    `G$ O := ./evil`, `PA$ TH := …`, `SHE$ LL := …`. They get past the
    `GO`, `PATH` and `SHELL` rules alike;
  - a generated or remade include: `include gen.mk` with a rule that
    makes `gen.mk` from a file no rule reads. Make remakes it and then
    reads it;
  - a name quoted for a sub-make in a recipe:
    `$(MAKE) images G''O=./evil`, `MAKEFLAGS=G''O=./evil $(MAKE) …`.

  Review owns Makefile changes: `Makefile`, `makefile`, `GNUmakefile`
  (in any directory) and `*.mk` are in the `paths:` of
  `.claude/rules/docker.md`, so every change to them gets
  `second-review`. No CI or release image build goes through make: they
  build only through `docker/bake-action` after `-build`, and
  `make images` runs only on developers' machines.
- Rule 7 checks `release.yml` on pull requests. A `workflow_dispatch` on a
  branch runs that branch's `release.yml`, which the branch can change; that
  residual risk is for review (#27, N10).
- A pull request that edits the check itself, or deliberately disables or
  routes around it (for example a build command assembled at run time, or
  a process started earlier that changes the image store or a file
  later), is the reviewers' responsibility, not the tool's. The rule file
  `.claude/rules/docker.md` says so as well.

**Rule 5 needs Docker.** It runs the `docker` CLI with the buildx plugin
(no daemon needed; buildx resolves the file itself). Without it, `make
image-pins` reports "cannot resolve the bake definition" and fails: it
never passes a bake file unread. CI's `docker` job runs on a runner with
Docker.

Both tools use BuildKit v0.35.2's Dockerfile parser and shell lexer through
`tools/internal/dockerfile`. The AST supplies instruction boundaries, flags,
JSON arguments, heredocs and the escape token. Syntax pinning checks BuildKit's
complete directive command, including any extra text. R1 compares raw command
words with quotes and escapes retained, without host environment expansion or
shell execution; exec-form RUN is not a networked shell exception.

The parser understands here-documents, non-backslash escape directives and
`ONBUILD`, but repository policy rejects them in both tools. Pin and R1 checks
continue through later AST nodes. Parse errors fail the file/row; empty
continuation warnings are not a separate policy error. Shell ADD arguments
follow BuildKit's AST granularity and are decoded separately; variable sources
and malformed JSON-looking ADD forms are rejected.

The pin check's separate first-line layout check parses raw node prefixes until
the complete keyword appears and compares AST flag counts. A flag split within
one word need not have a second layout finding; its semantic checks still run.
In particular, `--network=none` glued inside a mount value is not a network flag.
Optional layout parsing admits at most 64 calls / 256 KiB cumulative input per
instruction and 256 calls / 1 MiB per file. Each attempt, including a failed
parse, consumes the allowance before parsing. Exhaustion reports
`layout analysis budget exceeded`; complete AST semantic checks continue.
These are formatting admission limits, not limits on the authoritative full
parse or a general shell/security proof.

The dependency is tool-only: it adds no deployed role CPU or resident memory.
Its module version is locked offline against the pinned BuildKit daemon image,
with replacements refused. The Dockerfile frontend image remains separately
pinned. Continued FROM and unsupported-escape fixtures now retain semantic
findings as well as their layout/escape refusal, instead of stopping early.

Downloads in `RUN` are a review rule (`.claude/rules/docker.md`), not a heuristic. Its
tests run it on the fixtures in `tools/check-image-pins/testdata/`:
single files per rule (a fail fixture names its expected lines in its last
line, `# want-lines: N`), and whole trees in `testdata/repos/` with the
expected findings in `WANT`. The trees with a bake file need buildx: they
skip locally without it and fail in CI (`CI` set).

## Releases

[`.github/workflows/release.yml`](../../.github/workflows/release.yml)
publishes a release from `main`, started by hand; the runbook is in
[process.md, "Releases"](process.md#releases). The default is a dry run.

| Job | Runs in | Does |
|---|---|---|
| `version` | both | started on main; the pull requests since the last release, the version (`scripts/version-policy.sh LAST INPUT < prs.tsv`); the tag and release do not exist yet; the images and their tags |
| `build` | both | each image × amd64/arm64, cold: CI's build row (check, bake, verify, image tests, the saved and checked tar), `packages.txt`, syft v1.57.1 on the tar, `tools/release-sources row`; writes the release cache (`mode=min` for SOGo/Dovecot, `max` for the other four) |
| `push-rehearsal` | dry run | `push` without the login: pushes by digest to its own `registry` service on `127.0.0.1:5000` (pinned, loopback only, host-network builder), so BuildKit's push path runs; nothing leaves the runner |
| `push` | real run | the amd64 rows: rebuilds from the release cache and pushes by digest under the bare repository `ghcr.io/pklnx/nuntius[-<name>]` (no tag); `-verify-pushed`: the pushed config is the tested config, read back from GHCR |
| `push-arm64` | real run | `push` for the arm64 rows, after every amd64 row, so the two architectures of a package never push at once (#77) |
| `index` | real run | `-publish-index`: `ghcr.io/pklnx/nuntius[-<name>]:X.Y.Z` with both platforms |
| `bundle` | both | `tools/release-sources release` (12 SBOMs, `sources.json`, `SOURCES.md`), the bundle, the notes head `notes.md`, and `SHA256SUMS`, which names exactly the other files; a dry run pins the placeholder digest `sha256:0…0`, a real run asserts that none is left |
| `attest` | real run | provenance of each image index, the SBOM of each platform manifest (`actions/attest`, GitHub's attestation API) |
| `attest-assets` | real run | provenance of every release asset |
| `release` | real run | refuses if any release of the tag exists (a draft too); the tag `vX.Y.Z` on the built commit and the GitHub release with every file of `dist` as an asset, so `sha256sum -c SHA256SUMS` passes on the downloads; removes its own tag and draft after a failure |
| `latest` | real run | `-move-latest`: `latest` to `X.Y.Z`, last and forward only |

**Tags.** `X.Y.Z` never changes. `latest` is the only tag that moves: it
follows every release, and **before 1.0 it follows every 0.x release, so
it can include breaking changes**. Pin `X.Y.Z` or a digest; the bundle
always pins every image by digest. No other tag exists.

**The provenance subject names `@latest`.** The push rows push by digest
under the bare repository (BuildKit refuses push-by-digest of a tagged
name, #75), so BuildKit's own provenance attestation of each platform
image (`attest=type=provenance,mode=max`) names its subject `pkg:docker/ghcr.io/pklnx/nuntius[-<name>]@latest?platform=linux%2F<arch>`:
BuildKit's name for a repository without a tag. It moves no tag (the
push writes none) and the subject's digest is the binding part; a reader
of an old release's provenance sees `latest` there, not `X.Y.Z`.

**Verify** an image's provenance and a platform image's SBOM:

```sh
gh attestation verify oci://ghcr.io/pklnx/nuntius-postfix:0.2.0 --owner pklnx
gh attestation verify oci://ghcr.io/pklnx/nuntius-postfix@<platform digest> --owner pklnx \
  --predicate-type https://spdx.dev/Document/v2.3
```

**Labels.** Each own image carries its own `org.opencontainers.image.licenses`
(`docker-bake.hcl`; `tools/release-sources` fails on a target without
one) and `io.github.pklnx.nuntius.sources`, the URL of the release's
`SOURCES.md`.

**Pinned by hand.** The actions of `release.yml` are pinned in the tool too
(`actionPins` in `tools/check-image-pins/release.go`): a Dependabot pull
request that bumps an action there fails `make image-pins` until the same
pull request bumps `actionPins` (one line per action). The BuildKit image
of every builder (`driver-opts: image=moby/buildkit:vX.Y.Z@sha256:…` in
`ci.yml` and `release.yml`, `buildkitImage` in the tool) is not seen by
Dependabot: bump those three and `github.com/moby/buildkit` in `go.mod`/
`go.sum` together by hand, repeating parser regressions and vulnerability
checks, to the release that
`moby/buildkit:buildx-stable-1` names. The same holds for
`push-rehearsal`'s registry service
(`mirror.gcr.io/library/registry:X.Y.Z@sha256:…` in `release.yml`,
`registryImage` in the tool): bump both together by hand.

**The release cache.** `build` writes `release-<image>-<arch>` scopes to
the 10 GB Actions cache, with `mode=min` for SOGo and Dovecot and
`mode=max` for the other four images; `push`, `push-arm64` and
`push-rehearsal` read them. Historical #27 part 4b measured SOGo's whole
build in CI's builder (`docker buildx du` after the build, the records a
`mode=max` export holds, uncompressed): **1.86 GB on amd64 and 1.88 GB on
arm64**, against a 302 MB (amd64) and 333 MB (arm64) final image. Those
measurements describe the former full-stage export, not the current
`mode=min` cache footprint. When the cache is full, GitHub evicts the
least recently used entries, CI's first; that costs CI cache hits only.
An evicted `release-` entry between `build` and `push` makes the push row's
rebuild differ, and `-verify-pushed` stops the release (process.md,
"Releases").

**The containerd image store.** `-verify-built` needs the build
metadata's `containerimage.config.digest` (the tested config the push is
compared with). A `--load` into a Docker daemon with the containerd image
store exports in OCI format, and that metadata has no config digest
(measured on Docker 29.9.2 in #71). The hosted runners use Docker 28 with
overlay2 today. If they move to the containerd store, `-verify-built`
fails closed in CI's `docker-build` and in the release's `build` rows,
and nothing is released until the check is reworked.

## Security checks

The required checks are `secret-scan`, `links`, `workflows`, `lint`,
`vulncheck`, `test`, `docker`, `compose` and `compose (arm64)` (ruleset
`main`). Each runs on every pull request and every push to `main`; no workflow
with a required job has a `paths` filter. This section covers the security
checks among them.

```sh
make secrets-test secrets     # secret scan: self-test, then the full history
make links-test links         # Markdown links: self-test, then the repository
make workflows-test workflows # pin check: tests; then actionlint, pins, labels.json
```

The tools are pinned in the [Makefile](../../Makefile) and built with the
project's toolchain into `bin/`, verified through the Go checksum database.

### Workflows and action pinning

The `workflows` check (`.github/workflows/ci.yml`) runs:

- [actionlint](https://github.com/rhysd/actionlint) (`ACTIONLINT_VERSION`)
  on all workflows, without shellcheck and pyflakes so the result does not
  depend on what is installed. It reports, among other things, untrusted
  input such as `${{ github.event.pull_request.title }}` used directly in a
  `run:` script;
- [`tools/check-action-pins`](../../tools/check-action-pins/main.go): every
  `uses` is pinned to a full 40-character commit SHA with a `# vX.Y.Z`
  comment (`owner/repo@<sha> # v1.2.3`); local actions (`./…`) are allowed,
  a `docker://` image needs an `@sha256:` digest. Its tests
  (`make workflows-test`) run it on the fixtures in
  `tools/check-action-pins/testdata/`;
- `jq empty .github/labels.json`: the label file is valid JSON.

**How the pin check reads the files.** It is a small Go tool that parses
YAML with `go.yaml.in/yaml/v3` and decides on the parsed node tree, not on
the text. It checks `.github/workflows/*.y*ml`, every `action.yml` and
`action.yaml` under `.github/actions` at any depth, and the action file of
every local action (`uses: ./path`) that a checked file names. Its rules:

- Every YAML document of a file is checked, not only the first. A file that
  does not parse is reported.
- Every mapping key that decodes to `uses` counts, wherever it sits: plain,
  quoted, escaped (`"u\x73es"`), explicit (`? uses`), inside an anchor that
  a merge key (`<<: *a`) or an alias uses, at job or step level. An anchored
  node is checked where its anchor defines it.
- An alias used as a mapping key (`- *k : …`) and a key with a tag other
  than `!!str` are reported, whatever they decode to. The tool does not
  resolve them; rejecting them fails closed.
- **Block style only.** A `uses` inside a flow mapping or flow sequence
  (`- {uses: …}`, `steps: [{uses: …}]`) is reported, also when it is pinned:
  in flow style the parser does not reliably attach the trailing comment to
  the value, so the version comment cannot be read there.
- The value must be a single-line string, plain or quoted. An alias
  (`uses: *x`), a block scalar (`>-`, `|`), another tag than `!!str`, an
  empty value, a mapping or a sequence is reported. The value may sit on
  the next line.
- The version comment is the value's own line comment: a real YAML comment
  after the value on its line. `# v7.0.1` inside a quoted value, on the key's
  line above the value, or on the next line does not count.

**What it does not check.** It does not check that the version comment
matches the SHA; that needs the network, and Dependabot keeps both in step.
A local action outside this repository, or a path that names no
`action.y*ml`, has nothing to scan. Known false positives, which fail
closed: any key named `uses` is checked, also one that is not an action
reference, such as a step input under `with:` or an env variable named
`uses`; rename it.

Workflows run with read-only permissions (`contents: read`) and
`persist-credentials: false` unless a job needs more. A new action is a new
external service and needs the maintainer's OK.

### Dependencies

- Dependabot opens weekly update pull requests for Go modules, GitHub
  Actions and the images' base images and frontend (`docker`, for the root
  `Dockerfile` and each `images/<name>/`) (`.github/dependabot.yml`). It
  waits 14 days after a release
  before it opens a version update (`cooldown`); security updates are
  exempt.
- Dependabot does not update tools that the Makefile installs with
  `go install pkg@version` (gitleaks, actionlint): bump them by hand in the
  Makefile.
- A Dependabot bump of an action that `release.yml` uses needs the same
  bump of `actionPins` in `tools/check-image-pins/release.go`, in the same
  pull request, and the BuildKit image is bumped by hand
  ([Releases](#releases), "Pinned by hand").

### Secret scanning

The `secret-scan` check (`.github/workflows/secrets.yml`) runs
[gitleaks](https://github.com/gitleaks/gitleaks) with its built-in rules and
the narrow allowlist in [`.gitleaks.toml`](../../.gitleaks.toml):

- on every pull request: the commits the pull request adds
  (`base..head`);
- on every push to `main`: the commits the push adds (`before..after`). A
  push without a previous commit, or whose previous commit is not in the
  clone, scans only its last commit and says so in the log.

The workflow has no `paths` filter, so the check runs on every pull request;
`secret-scan` is a required check. Secret values are redacted in the log. Pull
request runs cancel older runs of the same pull request; push runs are never
cancelled.

```sh
make secrets        # scan the full history of all local refs
make secrets-test   # self-test: the scan fails and passes where it should
```

gitleaks is pinned in the Makefile (`GITLEAKS_VERSION`) and verified through
the Go checksum database. Dependabot does not update it: bump it by hand,
then rescan the full history with `make secrets` on a clone with all
branches and tags.

**If the check finds a credential:**

1. Treat it as leaked: rotate or revoke it first. Removing the commit does
   not help, because the value stays in the history and in clones.
2. Never post the value on GitHub (issues, pull requests, comments). Report
   it to the maintainer privately.
3. Remove it from the branch. On a pull request branch, rewrite the branch
   so no commit contains the value. On `main` the history is not rewritten:
   after rotating, add the finding's fingerprint (`commit:file:rule:line`,
   printed by gitleaks) to `.gitleaksignore` with a comment.

**False positives** (a fake key in a test fixture) get a narrow entry in
`.gitleaks.toml`: one `[[allowlists]]` block with `condition = "AND"`, the
fixture's exact path and a regex for the fake value, and a comment saying why
it is safe. Global regexes and path globs are not allowed. Better still,
build fake credentials at runtime in tests, so nothing in the repository
matches a rule (see `scripts/secret-scan-test.sh`).

**Known fake finding.** The proof that the check fails a pull request with a
credential was a throwaway pull request, #12 (commit `fa639780b283a15081d58cc6fdeca130f46261d1`), closed
unmerged. Its only commit adds `proof/fake-token.txt` with the fake GitHub
token that `scripts/secret-scan-test.sh` builds at runtime (rule
`github-pat`); it is not a real credential. GitHub keeps that commit as
`refs/pull/12/head`, so a full-history rescan that includes `refs/pull/*`
(for example after a gitleaks bump) reports it. This finding is the known
fake: it gets no allowlist entry and no `.gitleaksignore` entry; rescans
leave out `refs/pull/*`.

### CodeQL

CodeQL runs as GitHub's default setup (a repository setting, no workflow
file): the default query suite on the languages GitHub detects, today the
workflows (`actions`), and Go once there is Go code. It is not a required
check. Alerts are never dismissed to make a check green; they are fixed.

### Links

The `links` check (`.github/workflows/ci.yml`) runs
[`scripts/check-links.sh`](../../scripts/check-links.sh): every relative
Markdown link in the repository's Markdown files must point to an existing
file or directory, resolved from the linking file's directory, and a
`#heading` anchor must match a heading of the target (GitHub's slug:
lowercase, punctuation dropped, spaces to hyphens). Links inside code spans
and fenced code blocks are ignored; external links are not fetched. Its
self-test is `scripts/check-links-test.sh` with the fixtures in
`scripts/testdata/check-links/`, which the check itself skips.

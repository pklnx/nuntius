# Public mail certificate

`nuntius` gets the certificate for mail TLS from Let's Encrypt and renews it, or
takes one that you import. How it works inside: [Public mail TLS
state](../development/public-tls.md).

ACME is off until you switch it on with the steps below. Until then `nuntius`
contacts neither Let's Encrypt nor a name server.

## Get a certificate

1. Point the names' A and AAAA records at your edges, and only there. Let's
   Encrypt asks one of these addresses on port 443. So each of these servers needs
   the profile `acme` in `COMPOSE_PROFILES`, port 443 open from the Internet, and
   an [enrolled agent](agent.md#enrol-a-server). Without the profile, or without
   the agent, no try is made that Let's Encrypt would count: the status shows
   `challenge_not_ready`, or an old `observed_at` when the agents have stopped.
2. Best before the first contact: [limit control's way out](#limit-controls-way-out).
   Then print the URL of the terms, and read them:

   ```sh
   nuntius tls terms
   ```

3. Agree with exactly this URL. `--edge` takes the column `ID` of
   `server list`:

   ```sh
   nuntius tls configure --dns-name mail.example.org --edge 1 --agree-terms <URL>
   ```

   `--contact-email` is optional. Let's Encrypt sends no expiry mail since June 2025,
   so set up the check below instead.
4. Watch `nuntius tls status`. The worker starts within a minute.
5. Publish the `caa_record` lines of the status in your DNS. Then no other
   account can get a certificate for these names, not even at Let's Encrypt. After
   a change of the account (`caa_record` shows another number) change them too.

## Limit control's way out

To reach Let's Encrypt, `nuntius` and its resolver `control-unbound` have a network
with a way out, `control-egress`. Docker keeps it apart from your other containers,
but it cannot limit where it leads. Someone who has taken over the control process
could also reach **this host and its local network** through it. The firewall file
`deploy/control/egress.nft` prevents that: only port 443 for `nuntius` and port 53
for `control-unbound` stay open, and only to public addresses. It is recommended,
also if you only import certificates: the network is there in any case. `nuntius`
cannot check whether it is loaded.

You need `nft` (package `nftables`), also when Docker itself uses iptables.

1. Copy the file, because an upgrade replaces the one in `deploy/`:

   ```sh
   sudo install -m 0644 deploy/control/egress.nft /etc/nuntius-egress.nft
   ```

2. Compare the `define` lines at its top with your `.env`. If you have changed
   `NUNTIUS_EGRESS_BRIDGE`, `NUNTIUS_SUBNET4` or `NUNTIUS_SUBNET6`, change them here
   too. With another bridge name the file limits **nothing**; with other addresses it
   blocks everything and no certificate comes.
3. If your local network has public addresses, add them to `blocked4` or `blocked6`
   in the file. The private ranges are in it already.
4. Load it at every start of the host, before Docker. Write
   `/etc/systemd/system/nuntius-egress.service`:

   ```ini
   [Unit]
   Description=Limit the way out of Nuntius's control role
   After=nftables.service
   PartOf=nftables.service
   ReloadPropagatedFrom=nftables.service
   Before=docker.service

   [Service]
   Type=oneshot
   RemainAfterExit=yes
   ExecStart=/usr/sbin/nft -f /etc/nuntius-egress.nft
   ExecReload=/usr/sbin/nft -f /etc/nuntius-egress.nft

   [Install]
   WantedBy=multi-user.target
   ```

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now nuntius-egress.service
   systemctl status nuntius-egress.service
   ```

   The status must say "active". If the unit fails, for example after a typing
   mistake in the file, **Docker starts all the same and nothing is limited**. So look
   at it after every edit.

5. The containers can go on running when you load it. Connections that the file
   forbids end at once, also those that were open before.

**Check that it works**, now and after every change of `.env` or of the file, with
the containers running. Apply a change of `.env` first: `docker compose down`, then
`docker compose up -d --no-build`. Mail pauses for that moment; an `up` alone can
fail when a network changes. The check loads the file again, which sets its counters
to 0, and then tries to reach the host from the network:

```sh
sudo systemctl restart nuntius-egress
net=$(sed -n 's/^NUNTIUS_SUBNET4=//p' .env)
docker compose exec control-unbound timeout 3 bash -c "</dev/tcp/${net:-172.29}.9.1/22"; echo "result $?"
sudo nft list table inet nuntius_egress | grep 'jump host'
```

It works only if **both** are true: after 3 seconds the third command prints
`result 124` and no other message, and the last one shows more than 0 packets.
Take anything else as **not protected**, also "Connection refused": then the host
has answered. Most likely the bridge name in the file is not the one in
`.env`.

If `./nuntius tls terms` gets no answer with the file and gets one without it
(`sudo nft delete table inet nuntius_egress`), the addresses differ.

The file is a table of its own for this one bridge. It does not touch mail, logins,
your access to the host or Docker's own rules, and you can load it as often as you
like. **Never use `nft flush ruleset`** while Docker runs: it also deletes
Docker's rules, and mail stops. On Debian, starting, restarting or reloading the
service `nftables` does the same, and `nuntius-egress` can still show "active".
Afterwards run
`sudo systemctl restart nuntius-egress docker`.

What it does not cover:

- **Any public address on these two ports.** A taken-over control process can still
  send data out.
- The network of the edge. Postfix must reach other mail servers, and `edge-acme`
  shares its network: connections that a taken-over `edge-acme` opens leave from the
  edge addresses that your SPF record names, so it could send mail that passes SPF.
- Rootless Docker and Docker Desktop: there the bridge is not in the host's network,
  and the file does nothing.

## Monitor it

`nuntius tls status --check` prints the status and exits 1 when no valid certificate
is active, less than a quarter of its lifetime is left, or an edge has seen a newer
state than this database ([Restore a backup](#restore-a-backup)). **Run it once a
day: it is the only check that warns before a certificate runs out in every mode.**
In the mode `acme`, `serve` also logs an ERROR when a try for a new certificate fails
while less than a quarter is left, at most once a day. Nothing renews an imported
certificate, and `serve` logs nothing about it.

`attention edge …` names an edge that refuses this control. After a restore, see
[Restore a backup](#restore-a-backup). Without a restore, an old copy of control is
running, or the report of that server is false: then `nuntius server remove` with its
name ends it. As long as such an edge is in `edges`, nuntius orders no certificate, and
an open order rests. It goes on within a minute after that.

`edge … waiting: certificate_version … is not in use yet in: …` says that Postfix or
Dovecot of this edge still has another certificate. That is normal for a few minutes
after a change, and for Dovecot as long as old sessions are open. `--check` does not
fail because of it.

An edge goes on with an expired certificate when it has no other. The agent logs one
WARN (`the certificate has expired by this server's clock`), and `edge-dovecot`
stays healthy: its health says that the certificate the edge holds is loaded, not
that it is still valid.

| `last_error` | Meaning, and what to do |
|---|---|
| `dns_unavailable`, `issuer_unavailable` | No answer from the resolver or Let's Encrypt. Nothing to do if it passes. If it stays: does the host reach the Internet on ports 53 (UDP and TCP) and 443, and do the addresses in the [firewall file](#limit-controls-way-out) fit? |
| `issuer_rate_limited` | Let's Encrypt asks for a pause; `retry_at` keeps it |
| `authorization_failed` | Let's Encrypt did not reach an edge for `last_error_name`: check the A, AAAA and CAA records and port 443 |
| `policy_refused` | Let's Encrypt refuses the names or the request: check the names |
| `challenge_not_ready` | `edges_not_ready` named edges that did not take the challenge. If the status begins with `attention edge`, see [Restore a backup](#restore-a-backup) first: until then `--drop-edge` has no effect. Otherwise check them, or take a dead edge out with `tls configure --drop-edge` |
| `terms_changed` | There are new terms. Read them and run `tls configure` with the new URL. Renewal goes on unless Let's Encrypt refuses it |
| `account_refused` | Let's Encrypt closed the account: run `tls configure` again, which makes a new one |
| `certificate_refused` | The issued certificate does not pass the check, or this server's clock is wrong; see `waiting_certificate` |

After you have repaired something, `nuntius tls renew` makes the next try due now.
It still keeps 56 hours between two certificates for the same names
(`no_new_order_before`), because Let's Encrypt allows only five in a week.

Two waits show no error:

- If this server's clock was ahead for a while, `retry_at` can lie far in the
  future. `--check` fails in time; after you have set the clock, `nuntius tls renew`
  ends the wait.
- `order processing` can stay for hours when Let's Encrypt is slow. nuntius asks
  once a minute, and starts again by itself when Let's Encrypt gives the order up.

## A leaked key

```sh
nuntius tls renew --new-key
```

This orders a certificate with a new key at once, without the 56 hours. Use it
only for this: after five certificates in a week Let's Encrypt refuses more. The old
certificate is served until the new one is ready. nuntius does not revoke it.
Dovecot on an edge takes the new one when its old sessions have ended
([agent](agent.md#public-tls-messages)). To have it at once, restart edge Dovecot.
An edge that you drop or remove can still have the key on its disk: use this
command if you do not trust that host any more.

## Import a certificate

You can use a certificate of your own instead. nuntius does **not** renew it.

1. Name the certificate's names and your edges. `--edge` takes the number in the
   last column, `ID`, of `./nuntius server list`. Repeat both options as needed:

   ```sh
   ./nuntius tls configure --mode imported --dns-name mail.example.org --edge 1
   ```

   The names must be exactly the names in the certificate, without a wildcard.
2. Import the chain (your certificate first, then the intermediate certificates) and
   its private key through a pipe:

   ```sh
   cat fullchain.pem privkey.pem | ./nuntius tls import --bundle-stdin
   ```

   On the way in, the key goes only into the memory of `nuntius`, which stores it
   encrypted. It is never an argument or a variable. The edges you named in step 1
   then get the key and keep it on their disk. Do not type the key on a command
   line.
3. Read the line that the import prints: the names, `expires`, the number of
   certificates and `certificate_version`. `./nuntius tls status` shows them later.

An import with a warning is done all the same:

- **`intermediate certificate missing`**: the file had only your own certificate, like
  `cert.pem` from certbot. Import `fullchain.pem` instead. If your clients trust the
  issuer of the certificate directly, ignore it.
- **`expires before the one it replaces`**: probably you took an old file. Import
  the newest one.
- **`was active already`**: the file has not changed since the last import. If you
  wanted to renew, get the new certificate first.

**Import again before it runs out**, with the command of step 2. Run
`./nuntius tls status --check` once a day: it exits 1 for example when less than a
quarter of the lifetime is left. Step 1 is needed again only when the names or the edges change.

If an import is refused, nothing changes, and for the usual mistakes the message says
what is wrong. The order in step 2 helps: with the key last, a pipe that ends too early is always
refused. With the key first it can lose an intermediate certificate at the end:
compare the number of certificates.

nuntius cannot see where a pipe comes from, so it does **not** check the owner and
the permissions of your files. Keep the key readable only for you or root
(`chmod 600`). If only root may read it, run the `cat` with `sudo`.

`--bundle-file <path>` instead of `--bundle-stdin` reads one private file, whose owner
and permissions it checks. In the template this does not work, because `nuntius`
runs in a container that does not see your files.

An import ends the mode `acme`. Go back with `tls configure --agree-terms`.

## Restore a backup

This is only about the certificate. If an agent's log says `control_rollback: agent
journal recovery required`, the accounts and routes of the restored database are
older too, and the edge does not take them: see [agent](agent.md). That can last for
weeks, because it ends only when control has published more often than before the
restore. The certificate does not have to wait for it, if you follow the steps below
within a week. A complete restore of control is planned for 0.6.0 and has no guide yet.

After an older database was restored, every edge that has seen newer answers refuses
those of control. It keeps its certificate, but takes no new one and no challenge, so
no renewal works. `./nuntius tls status` then begins with a line `attention edge …
refuses this control`, and `--check` exits 1. To end it:

1. Make sure that this control is the one you want. The refusal protects the edges
   from an old copy that was started by mistake. Such a copy orders no certificate as
   long as an edge is ahead. But a command on it, such as `tls configure`, `tls import`
   or step 5, can make the edges follow it: do not run one there.
2. A server that you removed since the backup is in the list again, and as an edge it
   would get the key. Remove it again now, with `./nuntius server
   remove` and its name.
3. Wait until `./nuntius tls status` shows a new `observed_at` for every edge that
   runs. An edge that is ahead shows `conflict control_rollback`; the others do not.
4. **Did you replace the certificate since the backup because its key had leaked?**
   The old key is back in the database, and step 5 gives it to the edges.
   - Imported certificate: import the new one again now, before step 5. The edges then
     never take the old one. Until step 5, Postfix and Dovecot keep the certificate
     they had before the restore.
   - Let's Encrypt: this cannot be avoided, because the edges take no challenge before
     step 5. Do steps 5 and 6 without a pause, then run `./nuntius tls renew --new-key`
     at once. The edges use the old key until the new certificate is there. If they
     must not, close the mail ports in the firewall before step 5, but not port 443,
     and open them again only when step 8 is done for every edge.

   **Has the key leaked that the edges use now?** Import a new certificate, or use
   `--new-key` after step 5, in the same way.
5. Let the edges follow this database:

   ```sh
   ./nuntius tls after-restore
   ```

   It says `tls_sequence raised` or, if no edge is ahead, `nothing changed`. The
   edges then take the certificate of this database, also if theirs is newer, unless
   it has expired and theirs has not.
6. Compare `mode`, `names`, `edges` and `dropped_edges` in the status with what you
   want, and correct them with `tls configure`. An edge that is `not_assigned` or
   shows `certificate_kept` keeps its certificate until you name it with `--edge` or
   `--drop-edge`. A `--drop-edge` before step 5 has no effect on an edge that is ahead.
7. With Let's Encrypt, a try that failed in the meantime can make the worker wait for
   up to a day (`retry_at`). `./nuntius tls renew` makes the next try due now.
8. Wait until `./nuntius tls status` shows no line `edge … waiting` for any edge. **Until
   then, the services named there still use another certificate and its key.** It takes
   a few minutes, because an agent that logs `control_rollback` restarts for every try.
   Dovecot also waits until its old sessions have ended, which can take days. To have
   it at once, restart edge Dovecot; that ends every session. If you closed the mail
   ports in step 4, open them only when the line is gone for **every** edge and
   `certificate_version` is that of the new certificate.

The numbers in `postfix_version` and `dovecot_version` count again from the backup.
As long as an edge shows a `conflict`, its numbers are those from before the restore,
and the same number can be another certificate.

After a leak, a new certificate protects your own servers only. Whoever has the old
key can still pretend to be your server elsewhere until the old certificate runs out,
unless its issuer revokes it. nuntius does not revoke it.

**Do this within a week.** While its agent logs `control_rollback`, an edge can ask
control only until its internal revocation lists run out, at most 7 days after the last
publication it took. After that no new certificate reaches it, also not after step 5,
until control has published more often than before the restore; `observed_at` in the
status then stays old. If the key on such an edge must not be used any more, stop
its Postfix and Dovecot.

If an edge was off in step 3, repeat step 5 when it is back.

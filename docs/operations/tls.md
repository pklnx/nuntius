# Public mail certificate

`nuntius` gets the certificate for mail TLS from Let's Encrypt and renews it, or
takes one that you import. How it works inside: [Public mail TLS
state](../development/public-tls.md).

ACME, the protocol of Let's Encrypt, is off until you switch it on with the steps below.
Until then `nuntius` contacts neither Let's Encrypt nor a name server.

The way to a certificate from Let's Encrypt, in this order: [prepare the
server](#before-the-first-certificate), [limit control's way
out](#limit-controls-way-out), [get the certificate](#get-a-certificate), [check it from
outside](#check-it-from-outside), and [look at it once a day](#monitor-it). If you have a
certificate of your own, [import it](#import-a-certificate) instead of getting one.

## Before the first certificate

**What users see without a certificate:** nobody can log in. 465, 993 and 995 close the
connection, and 587 offers no login and answers `454` to STARTTLS. Port 25 takes mail from
other servers all the same, unencrypted. So get the certificate before you give the server
to users.

1. **Enrol the server**: `./nuntius server list` shows a time under `JOINED`
   ([agent](agent.md#enrol-a-server)).
2. **Point the names at your edges.** Every name of the certificate needs an A record,
   an AAAA record or both, with the addresses `EDGE_IPV4` and `EDGE_IPV6` of an edge, **and
   no other address**: Let's Encrypt asks any one of them. Look also for an old AAAA
   record that leads elsewhere. A server without IPv6 gets only the A record and
   [needs one more step](mail.md#without-ipv6).

   **If your provider translates the IPv4 address**, `ip -br addr` on the server shows only
   a private one, such as `10.0.0.5`, and the public one stands in the provider's console.
   Then `EDGE_IPV4` is the private address, and the A record has the public one.
3. **Have the profile `acme`** in `COMPOSE_PROFILES` on each of these servers. If you add
   it now, run `docker compose up -d --no-build` afterwards.
4. **Open the ports in the firewall** of your provider, for IPv4 and IPv6:

   | Port | For |
   |---:|---|
   | 25 | mail from other servers |
   | 465, 587 | mail programs, sending |
   | 993, 995 | mail programs, reading |
   | 443 | the validation by Let's Encrypt, at each renewal too. Leave it open: it is closed on the server itself except during a validation |

   The host also needs ways out: port 443, and port 53 over UDP and TCP.

   Before that, [load the firewall file of the edge](mail.md#load-the-firewall-file) on each
   of these servers.

## Limit control's way out

To reach Let's Encrypt, `nuntius` and its resolver `control-unbound` have a network
with a way out, `control-egress`. Docker keeps it apart from your other containers,
but it cannot limit where it leads. Someone who has taken over the control process
could also reach **this host and its local network** through it. The firewall file
`deploy/control/egress.nft` prevents that: only port 443 for `nuntius` and port 53
for `control-unbound` stay open, and only to public addresses. It is recommended,
best before the first contact with Let's Encrypt, and also if you only import
certificates: the network is there in any case. `nuntius` cannot check whether it is
loaded.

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

The file is a table of its own for this one bridge. It does not touch mail, logins, the
file of the edge, your access to the host or Docker's own rules, and you can load it as
often as you like. **Never use `nft flush ruleset`** while Docker runs: it also deletes
Docker's rules, and mail stops. On Debian, starting, restarting or reloading the
service `nftables` does the same, and `nuntius-egress` can still show "active".
Afterwards run
`sudo systemctl restart nuntius-egress docker`, and name `nuntius-edge-firewall` and
`nuntius-filter-firewall` too if you load the files of the edge and the filter.

What it does not cover:

- **Any public address on these two ports.** A taken-over control process can still
  send data out.
- The networks of the edge and the filter. They have files of their own
  ([edge](mail.md#load-the-firewall-file), [filter](mail.md#the-firewall-file-of-the-filter)).
  Without the edge's, connections that a taken-over `edge-acme`, Postfix or edge Dovecot opens
  leave from the edge addresses that your SPF record names, so it could send mail that
  passes SPF.
- Rootless Docker and Docker Desktop: there the bridge is not in the host's network,
  and the file does nothing.

## Get a certificate

1. Print the URL of the terms, and read them. This is the first contact with Let's
   Encrypt:

   ```sh
   ./nuntius tls terms
   ```

2. Agree with exactly this URL. `--dns-name` is a name from your DNS, and `--edge` the number in
   the last column, `ID`, of `./nuntius server list`. Repeat both as needed, and name every
   edge that the names lead to:

   ```sh
   ./nuntius tls configure --dns-name mail.example.org --edge 1 --agree-terms <URL>
   ```

   `--contact-email` is optional. Let's Encrypt sends no expiry mail since June 2025,
   so set up the [daily check](#monitor-it) instead.
3. Watch the status. The worker starts within a minute, and the whole way takes a few
   minutes:

   ```sh
   ./nuntius tls status
   ```

   It is done when `certificate_version` shows a number and the line of **every** edge
   shows the same number twice:

   ```text
   certificate_version 1
   edge 1 assigned … postfix_version 1 dovecot_version 1 …
   ```

   If `last_error` appears, look into [the table below](#monitor-it). You need not start
   again. Find and correct the cause first, then `./nuntius tls renew` makes the next try
   due now: Let's Encrypt allows only five failed validations of a name per hour.
4. [Check it from outside](#check-it-from-outside).
5. Publish the `caa_record` lines of the status in your DNS. Then no other
   account can get a certificate for these names, not even at Let's Encrypt. After
   a change of the account (`caa_record` shows another number) change them too.
   Such a record also holds for every name **below** it without a CAA record of its own. If
   your mail name is the domain itself, `example.org`, it stops the certificates that other
   services get for `www.example.org`, so do not publish it there without a look at those.

**The renewal comes by itself**, when about a third of the lifetime is left (`next_due` in
the status). Users notice nothing: open connections stay, and new ones get the new
certificate. `postfix_version` follows within a minute. `dovecot_version` can stay behind for
days, because edge Dovecot takes a new certificate only when the connections from before its
last change have ended. That is normal, and the agent ends them in time, 72 hours before the
old certificate runs out ([agent](agent.md#public-tls-messages)). If you do not want
to wait, for example after a [leaked key](#a-leaked-key), run
`docker compose restart edge-dovecot`: that ends every open connection, and mail programs
connect again.

## Check it from outside

Run this on **another computer, outside of the server's network**, with your mail name.
It works with OpenSSL, and with the LibreSSL of macOS:

```sh
name=mail.example.org
check() {
  out=$(openssl s_client "$@" -servername "$name" -verify_return_error </dev/null 2>&1)
  names=$(printf '%s\n' "$out" | openssl x509 -noout -text 2>/dev/null | grep DNS: | tr -d ' ')
  if printf '%s\n' "$out" | grep -q 'Verify return code: 0 ' &&
    printf '%s\n' "$names," | grep -qF "DNS:$name,"; then
    echo "OK $*" $(printf '%s\n' "$out" | openssl x509 -noout -serial -enddate)
  else
    echo "FAILED $*"
    printf '%s\n' "$out" "names in the certificate: $names" |
      grep -iE 'error|errno|refused|timed out|no route|no peer|option|verify return code|names in'
  fi
}
for ip in -4 -6; do
  for port in 465 993 995; do check $ip -connect $name:$port; done
  for port in 25 587; do check $ip -connect $name:$port -starttls smtp; done
done
```

Each of the ten must say `OK`: then the chain and the name are right. `serial` and
`notAfter` must have the values of `serial` and `expires` in `./nuntius tls status`
(openssl writes the serial in capital letters, and perhaps with a 0 in front). Repeat it
for every name of the certificate.

After `FAILED` come the messages of openssl:

- **No connection**: a firewall, or the name leads elsewhere. Many home and
  office networks block port 25 on the way out: if only 25 fails, try from a server
  elsewhere. A computer without IPv6 fails all five with `-6`, and a name without an AAAA
  record too: then the way over IPv6 is not checked, and you need a computer that has it. Is your server
  [without IPv6](mail.md#without-ipv6)? Then that is right, and only the five with `-4` count.
- **`unable to get local issuer certificate`** (or `unable to verify the first
  certificate`): an imported certificate without its
  intermediate certificates ([import](#import-a-certificate)).
- **`Verify return code: 0`, but the name is not among the names in the certificate**: compare
  with `names` in the status.
- **`no peer certificate available` with `Verify return code: 0`**, and no
  `unable to get local issuer certificate`: the server has no certificate yet.
- **Another serial only on 993 and 995**: edge Dovecot still waits, see above.

## Monitor it

`./nuntius tls status --check` prints the status and exits 1 when no valid certificate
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

When no assigned edge has reported for 10 minutes, the worker waits without an error: then
`observed_at` in the status is old, and the agents of the edges need a look.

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
| `challenge_not_ready` | `edges_not_ready` named edges that did not take the challenge. If the status begins with `attention edge`, see [Restore a backup](#restore-a-backup) first: until then `--drop-edge` has no effect. Otherwise check them, or take a dead edge out with `./nuntius tls configure --drop-edge` |
| `terms_changed` | There are new terms. Read them and run `./nuntius tls configure` with the new URL. Renewal goes on unless Let's Encrypt refuses it |
| `account_refused` | Let's Encrypt closed the account: run `./nuntius tls configure` again, which makes a new one |
| `certificate_refused` | The issued certificate does not pass the check, or this server's clock is wrong; see `waiting_certificate` |

After you have repaired something, `./nuntius tls renew` makes the next try due now.
It still keeps 56 hours between two certificates for the same names
(`no_new_order_before`), because Let's Encrypt allows only five in a week.

Two waits show no error:

- If this server's clock was ahead for a while, `retry_at` can lie far in the
  future. `--check` fails in time; after you have set the clock, `./nuntius tls renew`
  ends the wait.
- `order processing` can stay for hours when Let's Encrypt is slow. nuntius asks
  once a minute, and starts again by itself when Let's Encrypt gives the order up.

## A leaked key

```sh
./nuntius tls renew --new-key
```

This orders a certificate with a new key at once, without the 56 hours. Use it
only for this: after five certificates in a week Let's Encrypt refuses more. The old
certificate is served until the new one is ready. nuntius does not revoke it.
Dovecot on an edge takes the new one when its old sessions have ended
([agent](agent.md#public-tls-messages)). To have it at once, run
`docker compose restart edge-dovecot` there.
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

An import ends the mode `acme`. Go back with `./nuntius tls configure --agree-terms`,
as in [Get a certificate](#get-a-certificate).

## Restore a backup

This is only about the certificate. If an agent's log says `control_rollback: agent
journal recovery required`, the accounts and routes of the restored database are
older too, and the edge does not take them: see [agent](agent.md). That can last for
weeks, because it ends only when control has published more often than before the
restore. The certificate does not have to wait for it, if you follow the steps below
within a week. A complete restore of control is planned for 0.6.0 and has no guide yet. The
only exception is the way [back to 0.2.0](agent.md#back-to-020), with a backup from right before the
update.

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

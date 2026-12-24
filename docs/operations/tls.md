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
   `challenge_not_ready`.
2. Best before the first contact: [limit control's way out](#limit-controls-way-out).
   Then print the URL of the terms, and read them:

   ```sh
   nuntius tls terms
   ```

3. Agree with exactly this URL. `--edge` takes the server IDs of `server list`:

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
is active or less than a quarter of its lifetime is left. **Run it once a day: it is
the only check that warns before a certificate runs out in every mode.** In the mode
`acme`, `serve` also logs an ERROR when a try for a new certificate fails in this
case, at most once a day. Nothing renews an imported certificate, and `serve` logs
nothing about it.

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
| `challenge_not_ready` | `edges_not_ready` named edges that did not take the challenge: check them, or take a dead edge out with `tls configure --drop-edge` |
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

```sh
nuntius tls import --bundle-file /private/mail-bundle.pem
```

This ends the mode `acme`: nuntius does not renew an imported certificate. Go back
with `tls configure --agree-terms`.

## Restore a backup

A restored database may not know the newest certificate. The edges keep the one
they have, and the worker orders again when the restored state says it is due.

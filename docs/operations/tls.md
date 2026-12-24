# Public mail certificate

`nuntius` gets the certificate for mail TLS from Let's Encrypt and renews it, or
takes one that you import. How it works inside: [Public mail TLS
state](../development/public-tls.md).

The template does not switch ACME on yet (pklnx/nuntius#102): without
`NUNTIUS_ACME_RESOLVER` no worker starts, and `tls terms` and `tls configure` in the
mode `acme` answer that the variable is not set. Import works.

## Get a certificate

1. Point the names' A and AAAA records at your edges, and only there. Let's
   Encrypt asks one of these addresses on port 443.
2. Print the URL of the terms, and read them:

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
| `dns_unavailable`, `issuer_unavailable` | No answer from the resolver or Let's Encrypt. Nothing to do if it passes |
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

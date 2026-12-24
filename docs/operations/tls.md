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
`./nuntius tls status --check` once a day: it exits 1 when less than a quarter of the
lifetime is left. Step 1 is needed again only when the names or the edges change.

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

A restored database may not know the newest certificate. The edges keep the one
they have, and the worker orders again when the restored state says it is due.

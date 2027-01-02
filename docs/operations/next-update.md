# The next update

What an operator of 0.3.0 must do, or will notice, at the update to the next release. That release is 0.7.0:
0.4.0 to 0.6.0 are steps in development and are not released. **Until then this page is a collection, not a guide.**

Each pull request that changes something for a running installation adds its lines here, in the part
where they belong: what to do, in the words of the operator, with the command; or what changes by
itself. Link to the guide for the rest. The notes and the update steps of the release are written from
this page, and then it starts again empty.

## To do before the update

- **Look whether `.env` has a line `EDGE_IPV6=`** (pklnx/nuntius#212), on every server, also without the role
  edge:

  ```sh
  grep '^EDGE_IPV6=' .env
  ```

  If it prints nothing, add one: `EDGE_IPV6=` and the server's own IPv6 address, or only `EDGE_IPV6=` if
  it has none. Without the line `docker compose pull`, `up` and `./nuntius` of the new release stop with
  `EDGE_IPV6 is missing in .env` and say what to write. Nothing that runs is stopped by that.

## To do after the update

- **A server without IPv6** (pklnx/nuntius#212). In 0.3.0 the edge needed the file
  `/etc/sysctl.d/91-nuntius.conf` and `EDGE_IPV6=2001:db8::10`. That still works. But now an empty
  `EDGE_IPV6=` in `.env` is enough, and the host needs no change. To switch, in this order:

  ```sh
  sed -i 's/^EDGE_IPV6=.*/EDGE_IPV6=/' .env
  docker compose up -d --no-build
  sudo rm /etc/sysctl.d/91-nuntius.conf
  sudo sysctl -w net.ipv6.ip_nonlocal_bind=0
  ```

## What changes by itself

- **An empty `EDGE_IPV6=` in `.env` now means "no IPv6"** (pklnx/nuntius#212). In 0.3.0 it meant the
  address `2001:db8::10` from `.env.example`.
- **After a change of `EDGE_IPV4` or `EDGE_IPV6`, `docker compose up -d --no-build` is enough**
  (pklnx/nuntius#215). In 0.3.0 the edge could lose its DNS by that, and mail to other servers waited. If that
  has happened to a server, the update repairs it.
- **A login in the moment of a change now works** (pklnx/nuntius#213). In 0.3.0 it could get the error
  `Temporary authentication failure` while control published any change, for example a new mailbox.
- **Edge Dovecot keeps its login helpers when nobody logs in** (pklnx/nuntius#211). Before, a login on an older
  connection could hang for three minutes if the edge got a new certificate after a quiet time. The container
  `edge-dovecot` then shows up to 16 processes more, and about 16 MiB.
- **`./nuntius domain list` has a new last column, `SENDING`:** `on` or `off` (pklnx/nuntius#213). A
  script that reads this list by the number of the column goes on working.
- **Migration 00017 adds tables for administrators** (pklnx/nuntius#219). There is none after the update, and
  nothing to do. Going back with `migrate down` removes them, and the bans that came from the web pages.

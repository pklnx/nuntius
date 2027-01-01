# The next update

What an operator of 0.3.0 must do, or will notice, at the update to the next release. That release is 0.7.0:
0.4.0 to 0.6.0 are steps in development and are not released. **Until then this page is a collection, not a guide.**

Each pull request that changes something for a running installation adds its lines here, in the part
where they belong: what to do, in the words of the operator, with the command; or what changes by
itself. Link to the guide for the rest. The notes and the update steps of the release are written from
this page, and then it starts again empty.

## To do before the update

Nothing so far.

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

- **An empty or missing `EDGE_IPV6` in `.env` now means "no IPv6"** (pklnx/nuntius#212). In 0.3.0 it meant the
  address `2001:db8::10` from `.env.example`.
- **After a change of `EDGE_IPV4` or `EDGE_IPV6`, `docker compose up -d --no-build` is enough**
  (pklnx/nuntius#215). In 0.3.0 the edge could lose its DNS by that, and mail to other servers waited. If that
  has happened to a server, the update repairs it.

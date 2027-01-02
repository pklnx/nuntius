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

## The steps of the update

For a server with all roles that runs 0.3.0. `scripts/update-test.sh` runs these commands, and those of
[Back to 0.3.0](#back-to-030), word for word. Run `./nuntius` only on the server with control. With
several servers, control comes first.

1. Do what [To do before the update](#to-do-before-the-update) says.
2. **Back up the database**, in the directory `nuntius`. Without this file there is no way back:

   ```sh
   (umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.3.0.dump)
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.3.0.dump
   ```

   The second command reads the whole file again. Both must print nothing.
3. Unpack the new release over the old one, and run `docker compose pull`. `.env` and the volumes stay.
4. **The firewall files** are the same as in 0.3.0: there is nothing to load. This shows only your own
   changes:

   ```sh
   diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft
   ```
5. Look at the mail that waits. It goes on waiting during the update:

   ```sh
   docker compose exec edge-postfix postqueue -p
   ```
6. **Update control.** This also starts the new control. The rest of the server still runs 0.3.0 and takes
   mail:

   ```sh
   ./nuntius migrate
   ```
7. **Update the rest.** Mail waits at the other servers until the filter is ready again; that can take some
   minutes:

   ```sh
   docker compose up -d --no-build --remove-orphans
   ```

   **Do not leave out `--remove-orphans`.** The container `edge-acme` is now called `edge-front`
   (pklnx/nuntius#220), and the old one would keep port 443: then `up` stops with an error, other containers can
   stay stopped too, so that mail waits, and the next certificate does not come. The same command with
   `--remove-orphans` repairs that. Before this step Compose can warn about the orphan container
   `nuntius-edge-acme-1`; that is normal. If you have added containers of your own to this Compose project,
   name their file with `-f` too, or they are removed as well.
8. When `docker compose ps` shows everything as healthy, try the waiting mail once:

   ```sh
   docker compose exec edge-postfix postqueue -f
   ```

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

  0.3.0 does not start its edge like this. If you go back, you have to undo the switch first:
  [Back to 0.3.0](#back-to-030) says when and how. So you can also wait with it until you are sure that you
  stay.

## Back to 0.3.0

An older release over the new one is not enough, also if the update stopped halfway: every server has to
join again. You need the backup from step 2. **What you changed on control since the backup is gone.**
What that means for passwords, new mailboxes and mail that waits is the same as in
[Back to 0.2.0](agent.md#back-to-020), which explains each step. Two things are different here:

- **Copies of refused mail** go back to the backup too: those from after it are gone, and one that you deleted
  since then is there again.
- **`.env` can need a change:** if you have emptied `EDGE_IPV6=` since the update, see step 4.

1. **On control, check the backup.** It must print nothing:

   ```sh
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.3.0.dump
   ```
2. **Stop control and save the newer database too.** With it you can undo step 3, as long as you
   have not begun step 4: run its commands again, the second with `nuntius-new.dump`.

   ```sh
   docker compose stop nuntius
   (umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-new.dump)
   docker compose exec -T postgres pg_restore -f /dev/null < nuntius-new.dump
   ```

   This starts control again after you have undone step 3:

   ```sh
   docker compose start nuntius
   ```
3. **Put the backup in the place of the database.** The second command must print nothing:

   ```sh
   docker compose exec -T postgres psql -U nuntius -d nuntius -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public'
   docker compose exec -T postgres pg_restore -U nuntius -d nuntius --exit-on-error < nuntius-0.3.0.dump
   ```
4. **On every server, control first**, remove the containers and the volumes of the gates. **Delete no other
   volume.** The last command must print nothing:

   ```sh
   docker compose down --remove-orphans
   docker volume rm nuntius_control-gate-pki nuntius_edge-gate-pki nuntius_store-gate-pki nuntius_filter-gate-pki
   docker volume ls --quiet --filter name=gate-pki
   ```

   **Only on a server whose `EDGE_IPV6=` in `.env` is empty**: 0.3.0 reads that as the address
   `2001:db8::10`, and without this setting of the host its edge does not start, so no mail comes in and
   nobody can log in. Before you start 0.3.0:

   ```sh
   sed -i 's/^EDGE_IPV6=.*/EDGE_IPV6=2001:db8::10/' .env
   echo 'net.ipv6.ip_nonlocal_bind=1' | sudo tee /etc/sysctl.d/91-nuntius.conf
   sudo sysctl -p /etc/sysctl.d/91-nuntius.conf
   ```

   Then unpack 0.3.0 over this release and start it:

   ```sh
   docker compose up -d --no-build
   ```
5. **Join every server again**, the edges first ([Rejoin a server](agent.md#rejoin-a-server)). On the
   server itself:

   ```sh
   docker compose rm --stop --force agent
   docker volume rm nuntius_agent-identity nuntius_agent-journal nuntius_agent-staging nuntius_agent-token
   docker compose up -d --no-build agent
   ```

   And with a new token from control:

   ```sh
   (umask 077; ./nuntius server token mail-one --rejoin > token)
   docker compose exec -T agent nuntius agent token < token && rm token
   ```

## What changes by itself

- **An empty `EDGE_IPV6=` in `.env` now means "no IPv6"** (pklnx/nuntius#212). In 0.3.0 it meant the
  address `2001:db8::10` from `.env.example`.
- **After a change of `EDGE_IPV4` or `EDGE_IPV6`, `docker compose up -d --no-build` is enough**
  (pklnx/nuntius#215). In 0.3.0 the edge could lose its DNS by that, and mail to other servers waited. If that
  has happened to a server, the update repairs it.
- **`edge-front` takes the place of `edge-acme`** (pklnx/nuntius#220). `COMPOSE_PROFILES` needs no change: with
  `acme`, port 443 is still open only while Let's Encrypt validates a name. The container may use 48 MiB, before 32 MiB.
- **A login in the moment of a change now works** (pklnx/nuntius#213). In 0.3.0 it could get the error
  `Temporary authentication failure` while control published any change, for example a new mailbox.
- **Edge Dovecot keeps its login helpers when nobody logs in** (pklnx/nuntius#211). Before, a login on an older
  connection could hang for three minutes if the edge got a new certificate after a quiet time. The container
  `edge-dovecot` then shows up to 16 processes more, and about 16 MiB.
- **`./nuntius domain list` has a new last column, `SENDING`:** `on` or `off` (pklnx/nuntius#213). A
  script that reads this list by the number of the column goes on working.
- **Migration 00017 adds tables for administrators** (pklnx/nuntius#219). There is none after the update, and
  nothing to do. Going back with `migrate down` removes them, and the bans that came from the web pages.

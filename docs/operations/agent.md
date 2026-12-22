# Provisioning an agent

`keepia-mail agent` joins a server and publishes its validated role files. It needs
neither a database URL nor a KEK. It reloads edge and store Dovecot through their
doveadm API sockets (pklnx/nuntius#40, "Dovecot apply messages" below) but does not
activate a store; `configuration_incomplete` is expected until the subsequent
integration is installed. See the [agent contract](../development/agent.md) for the exact files,
permissions and resource limits.

Prepare separate private identity, journal and staging volumes owned by uid65532,
mode0700. Give the agent only the role output volumes it manages. Dovecot output
directories must be0750, uid65532/group1000, with that supplemental group on the
agent; consumers mount these volumes read-only. The image creates the standard
mountpoints with these permissions. Never mount control's KEK or gate key into the
agent, or mount local agent keys into a gate or other consumer.

On control, create the server with `server add`, and use `server configure` to
install its actual role addresses. Put the one-time token into a private0600 file
inside a0700 directory on the target server. Do not put it in argv, an environment
variable, logs or a URL. An illustrative private-network invocation is:

```sh
keepia-mail agent --name mail-one --roles control,edge,store \
  --gates 172.29.2.20 \
  --private-net 172.29.1.0/24,172.29.2.0/24,172.29.4.0/24 \
  --mesh-net 172.29.8.0/24 --edge-gate-ipv4 172.29.2.20 \
  --token-file /var/lib/keepia/agent-token/token
```

Use the installation's actual private addresses. The agent connects through its
local gate, never directly to mesh or public endpoints. The default output roots
are `/var/lib/keepia/{store-gate,edge-gate,edge-replica,store-dovecot,edge-dovecot}`;
identity, journal and staging use `agent-identity`, `agent-journal` and
`agent-staging`. Each root has a corresponding `--<name>-dir` flag. Gate status
roots use `--store-gate-status-dir` and `--edge-gate-status-dir`.

An absent initial token leaves the process waiting. A valid existing identity
restarts without reading the token. The pinned server name, enabled roles, edge
private IP, deployment/server identity and accepted store identity cannot be
silently changed in place.

`join_outcome_unknown` means redemption may have consumed the token. Keep the
identity volume and its pending key/CSR; do not delete it, supply a new key, or
repeat an automatic rejoin. Recovery after key loss or an ambiguous join belongs
to a reviewed rejoin workflow for a lost agent key or certificate (planned,
not built yet).

`agent journal recovery required` means a durable identity/list/G/counter or file
invariant failed. Preserve both identity and journal and the role volumes. Do not
remove markers, reset counters, rewrite a lower control G as a higher value, or
restore only selected files to make the error disappear. A gate volume that had
a publication and lost its `generation` file counts as wiped; a gate whose first
write failed (for example a read-only volume) is not wiped and retries once it is
writable. A lower restored control
publication remains refused even after agent restart. Recovery of a simultaneous
control and agent disk rollback is not claimed.

**No image downgrade across the journal upgrade.** A release with journal
version 2 (pklnx/nuntius#39) upgrades a version 1 journal once when the agent
starts. An older agent image refuses the upgraded journal with `agent journal
recovery required`; going back to it is not supported. Keep the journal volume
and start the newer image again.

`control_rollback: agent journal recovery required` identifies a lower control G,
conflicting content at an accepted G, or a signed list that regresses or conflicts
with accepted history. The agent stops and records `control_rollback` locally in
its journal, preserving every accepted floor, counter and published file. If that
diagnostic cannot be written, the terminal error also says persistence failed;
publication remains refused and diagnostic durability is not claimed. This does not
depend on the restored controller accepting a status report at the held G.

After a long control outage, public-list recovery can restore strict agent TLS.
It does not refresh an already-published consumer replica: the edge continues to
enforce its original signed deadline independently of agent/control health.

## Dovecot apply messages

The agent logs these on stderr with `volume=edge-dovecot` or
`volume=store-dovecot` (pklnx/nuntius#40, part 4a). Mail data (users, master
passwords, the replica) never waits for them; only that role's Dovecot set
waits.

- WARN `the session state is unknown; the normal reload waits` (with a
  cause): a session row without an IP, a name outside the address grammar, a
  `who` answer too large or malformed. The new set applies on a later pass
  once the state is known. Nothing to do unless it persists.
- Status `deferred`, cause `an old-generation session is still open` (in
  the agent's status, not logged): a session from before the last reload is
  still connected; the new set applies once it ends. With this release an
  edge set can wait while any old session lives.
- ERROR `anvil restarted: restart edge Dovecot to restore kicks`: edge
  Dovecot's anvil process has a new pid under the same Dovecot start, so it
  lost its session table and kicks would miss sessions. Normal reloads wait
  until edge Dovecot is restarted.
- ERROR `who refused by the doveadm API …`, `process status refused …` or
  `reload refused by the doveadm API …`: the allowlist lacks a command the
  agent needs, or (`the key is not loaded`) Dovecot has not loaded the
  agent's key, typically after `keepia.conf` was lost while the agent was
  down. Fix the allowlist or restart that Dovecot; the role stays unhealthy
  until Dovecot's next start (a new start clears the cause until it is seen
  again). A refused reload leaves the previous `keepia.conf` in place.
- ERROR `the new set was refused; the previous configuration stays`: Dovecot
  did not load the new set; the agent restored `keepia.conf` byte for byte
  without a reload and retries only with a new G or after its own restart.
  Dovecot's log names the reason (`Failed to read configuration`).
- WARN `late acceptance of the rolled-back set`: a delayed reload loaded the
  set the agent had rolled back; the agent moved `keepia.conf` forward to it.
  Nothing to do.
- ERROR `the first set was not loaded`: the first set on a new volume did not
  load; check Dovecot's log. The agent does not reload it again until G
  changes or the agent restarts; a Dovecot restart that loads it is seen. A
  new G writes and reloads its own set.
- ERROR `a configuration the agent did not write is loaded`, `an unknown
  configuration stays loaded after a reload` or `a restart loaded the
  rolled-back set while the pointer names another`, followed by `agent
  journal recovery required`: something other than the agent wrote into the
  Dovecot volume or its configuration, or something other than Dovecot's
  configuration answered the agent's greeting probe on the private IMAP
  listener (on the edge, a compromised login process can; the greeting path
  is the login processes'). `a restart loaded the rolled-back set while the
  pointer names another` can also follow a Dovecot restart in the instant
  between a delayed load of a refused set and the agent's rollback. Preserve
  the volume and the journal as for every recovery error.

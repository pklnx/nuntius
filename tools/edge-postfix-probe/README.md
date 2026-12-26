# Real-Postfix edge map probe

`TestPostfixIntegration` runs real Postfix against the real edge service
(`nuntius edge`, built from the checkout under test) over the private map
socket (pklnx/nuntius#33), with nuntius-dovecot and the shipped `nuntius.lua`
as its SASL server over the edge auth socket (pklnx/nuntius#34). It is test tooling, never in a production image, and
never sends `DATA`, so no mail is accepted or delivered.

```sh
NUNTIUS_EDGE_TEST_IMAGE=sha256:<verified nuntius image ID> \
NUNTIUS_POSTFIX_TEST_IMAGE=sha256:<verified postfix image ID> \
NUNTIUS_DOVECOT_TEST_IMAGE=sha256:<verified nuntius-dovecot image ID> \
  sh scripts/edge-postfix-test.sh
```

The caller verifies all three image IDs first (`tools/check-image-pins
-verify-built`). The test uses them only with `--pull never`. Without the
variables the ordinary Go suite skips it. The Nuntius image is only the
runtime root: the test mounts statically built `nuntius`, this probe and
`tools/edge-probe`, so the service under test is always the current source.

Every container is `network=none`, read-only, without capabilities except
Postfix's five, with no-new-privileges and fixed memory and pid limits; SMTP
is loopback inside the Postfix container. The edge runs as 65532 with the
supplementary groups 2525 and 2526; Dovecot runs as 61143 with 2525 and 2526
and mounts the auth volume read-only and the SASL volume; Postfix runs as
10025 with 2525 and mounts the map and SASL volumes, read-only. The SASL
listener is 61143:2525 0660 (Dovecot's `/etc/group` gets the name
`nuntius-maps` for 2525 in the fixture). The replica, auth, map, status and
SASL volumes are uniquely named and removed afterwards.

The phases and their assertions are listed in
[Edge service](../../docs/development/edge-service.md), "Tests". The synthetic
configuration is `testdata/main.cf`, `testdata/master.cf` and
`testdata/dovecot.conf`: a loopback inbound `smtpd` without SASL
(`reject_unauth_destination`, `reject_unlisted_recipient`), a loopback
submission-style `smtpd` with Dovecot SASL,
`reject_authenticated_sender_login_mismatch` and relay only for
authenticated clients, and transports that only defer.

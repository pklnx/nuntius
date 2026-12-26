# Test zones of `scripts/acme-test.sh`, `scripts/resolver-test.sh` and `scripts/tls-acceptance-test.sh`

The signed zones say where the issuer's name leads in these tests: to a test front (`203.0.113.0/24`, `2001:db8:48::/64`: documentation addresses, because the resolver takes private ones out of every answer). They are not the real zones, and no real resolver believes them, because `root.key` is the anchor of this directory only.

- `mk.sh` made them. It signs with new keys and throws the keys away, so nothing here is secret. The signatures end on 2036-12-31.
- `authority.conf` serves the zones, `resolver.conf` is `control-unbound` with the shipped `deploy/control/unbound.conf`. Both run in the `nuntius-unbound` image.
- `example.net.zone` has no signatures. Its names from `loopback` on are for `scripts/resolver-test.sh`.
- `open-transport.go` is the counter-proof of the recorder: `internal/acmeclient/transport.go` without the host check. It is built only by the test, with `go build -overlay`.
- `acceptance.yml` is what `scripts/tls-acceptance-test.sh` changes in `docker-compose.yml`.

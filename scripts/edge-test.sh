#!/bin/sh
# The source-built Dovecot (mail-dovecot) with the shipped Lua passdb
# against the real edge service (keepia-mail edge), synthetic signed
# replicas only (pklnx/nuntius#34): the adapter and service matrices, the
# configuration and include hardening, the idle close order regression test,
# the login flood through the production dovecot.conf (#46 B1), the edge
# pair under load with Argon2id hashes, real IMAP connections and LMTP
# latency (TestDovecotWorkload, pklnx/nuntius#35), edge Dovecot's privilege
# split under the production runtime (TestEdgeDovecotPrivileges with the
# kick and forged-CONNECT checks, TestEdgeDovecotListeners; pklnx/nuntius#49)
# and the short soak (KEEPIA_EDGE_SOAK rounds, default 5; 0 skips it).
# Both images are used by their verified IDs; nothing is pulled.
set -eu
: "${KEEPIA_EDGE_TEST_IMAGE:?set the verified Keepia image ID}"
: "${KEEPIA_DOVECOT_TEST_IMAGE:?set the verified mail-dovecot image ID}"
KEEPIA_EDGE_SOAK=${KEEPIA_EDGE_SOAK:-5}
cd "$(dirname "$0")/.."
# The verified mail-dovecot image ID (sha256:<64 hex>), never a tag.
id_hex=${KEEPIA_DOVECOT_TEST_IMAGE#sha256:}
case "$KEEPIA_DOVECOT_TEST_IMAGE ${#id_hex}" in
  sha256:*' 64') ;;
  *) id_hex=x ;;
esac
case $id_hex in
  *[!0-9a-f]*) echo 'expected the verified mail-dovecot image ID (sha256:<64 hex>)' >&2; exit 1 ;;
esac
if [ "$KEEPIA_EDGE_SOAK" = 0 ]; then
  unset KEEPIA_EDGE_SOAK
fi
export KEEPIA_EDGE_TEST_IMAGE KEEPIA_DOVECOT_TEST_IMAGE ${KEEPIA_EDGE_SOAK+KEEPIA_EDGE_SOAK}
docker image inspect "$KEEPIA_EDGE_TEST_IMAGE" "$KEEPIA_DOVECOT_TEST_IMAGE" --format '{{.Architecture}} {{.Id}}'
out=$(mktemp)
trap 'rm -f "$out"' EXIT
GOMAXPROCS=2 go test -count=1 -v -timeout=20m -run '^Test(Edge)?Dovecot' ./tools/edge-probe | tee "$out"
# Every test ran; none skipped for a missing image.
for name in TestDovecotAdapter TestDovecotAdapterWithoutService TestDovecotService TestDovecotConfiguration TestDovecotIdleCloseOrder TestDovecotLoginFlood TestDovecotWorkload TestEdgeDovecotListeners TestEdgeDovecotPrivileges; do
  grep -q "^--- PASS: $name " "$out" || { echo "$name did not pass" >&2; exit 1; }
done
if [ -n "${KEEPIA_EDGE_SOAK+x}" ]; then
  grep -q '^--- PASS: TestDovecotSoak ' "$out" || { echo 'TestDovecotSoak did not pass' >&2; exit 1; }
fi

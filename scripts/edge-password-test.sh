#!/bin/sh
# Real verifier interoperability only; no listener, daemon or production fixture.
# The Dovecot image is the source-built nuntius-dovecot that Compose runs, given
# as the verified image ID (tools/check-image-pins -verify-built); nothing is
# pulled or built.
set -eu
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
cd "$(dirname "$0")/.."
# The verified nuntius-dovecot image ID (sha256:<64 hex>), never a tag.
id_hex=${NUNTIUS_DOVECOT_TEST_IMAGE#sha256:}
case "$NUNTIUS_DOVECOT_TEST_IMAGE ${#id_hex}" in
  sha256:*' 64') ;;
  *) id_hex=x ;;
esac
case $id_hex in
  *[!0-9a-f]*) echo 'expected the verified nuntius-dovecot image ID (sha256:<64 hex>)' >&2; exit 1 ;;
esac
export NUNTIUS_DOVECOT_TEST_IMAGE
# Refuse an absent image instead of implicitly fetching it during a test.
docker image inspect "$NUNTIUS_DOVECOT_TEST_IMAGE" --format '{{.Architecture}} {{.Id}}'
GOMAXPROCS=2 go test -count=1 -v -run '^TestDovecotInterop$' ./internal/password

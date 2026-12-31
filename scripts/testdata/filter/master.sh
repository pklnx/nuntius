#!/bin/bash
# Makes $FILTER_TEST_DIR/master.cf for compose.yml here (test-postfix): the real one, but port 25
# does not ask nuntius-edge, which is not in these tests. Run from the top of the repository.
set -euo pipefail
real=deploy/edge/postfix/master.cf
line='check_policy_service,unix:/run/nuntius-edge-maps/policy.sock,((reject_unauth_destination,)?reject_unlisted_recipient)$'
[ "$(grep -cE "$line" "$real")" = 2 ] || { echo "$real: not two times check_policy_service on port 25" >&2; exit 1; }
sed -E "s|$line|\1|" "$real" >"${FILTER_TEST_DIR:?}/master.cf"

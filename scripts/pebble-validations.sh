# shellcheck shell=bash
# Sourced by acme-test.sh and tls-acceptance-test.sh, which run Pebble with
# PEBBLE_AUTHZREUSE=0.
#
# With 0 Pebble still takes a name's valid authorization from an earlier order in
# 1 of 100 cases (wfe.go: a new one only if rand.Intn(100) > 0), and then does not
# validate that name again. No setting of 2.10.3 rules that out: the variable
# takes 0 to 100, and a valid authorization lives for a fixed hour.

# pebble_validated <names of an order> <orders> <Pebble's log>: Pebble has made an
# authorization for each name of the first order, and has validated every
# authorization it has made. It says how many a later order has reused.
pebble_validated() {
	local made valid
	made=$(sed -n 's/.*There are now \([0-9][0-9]*\) authorizations in the db.*/\1/p' <<<"$3" | tail -n 1)
	valid=$(grep -c 'authz .* set VALID by completed challenge' <<<"$3" || :)
	if [ "${made:-0}" -lt "$1" ] || [ "$made" -gt $(($1 * $2)) ] || [ "$valid" != "$made" ]; then
		echo "$valid validations, ${made:-no} authorizations, $2 orders of $1 names" >&2
		return 1
	fi
	[ "$made" = $(($1 * $2)) ] || echo "NOTE Pebble has reused $(($1 * $2 - made)) of $(($1 * $2)) authorizations and has validated the other $made"
}

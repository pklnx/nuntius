#!/bin/bash
# The resolvers of the edge and the filter (pklnx/nuntius#158), as
# `docker compose config` prints them: edge-unbound and filter-unbound with their
# shipped configuration (deploy/resolver/unbound.conf), user and command, in the
# real Unbound image. No contact with the internet: both networks are internal, and
# the root servers and the root key are those of the test zones
# (scripts/testdata/acme).
#
#   authority  the name server of the test zones, on the network `zones`
#   asker      one container at each address that asks, on the role's network
#   holder     owns the resolver's network namespace, so that the recording runs
#              before the resolver starts
#   recorder   what leaves that namespace (tools/acme-probe)
#
# Shown for each resolver:
#   - who may not ask gets REFUSED, for the health zone too. On the edge that is
#     everybody but Postfix, on the filter everybody but rspamd, and freshclam on its
#     own network. Up to here the resolver has
#     sent nothing but these answers, unbound-control dump_infra is empty and
#     total.num.queries is 0; after a question all three show it. So the same
#     two signs in test 26 (scripts/compose-egress-test.sh) mean something;
#   - the list of who may ask, as Unbound has read it, is exactly this one;
#   - a signed name has its address, a broken signature gives SERVFAIL;
#   - a name under `internal` does not exist, and nobody is asked about it;
#   - private and metadata addresses are taken out of the answers, and a name
#     server at such an address is not asked;
#   - the resolver does not report its root key to the root servers (RFC 8145).
#
# The filter's resolver leaves the answers of block lists as they are, and only those: the zones in
# its configuration are those of deploy/filter/rspamd/lists.lua, and such a line lets 127.0.0.x
# through for the name in it and for no other. No zone of a list is asked: a name of the test zones
# takes the place of one.
#
# Counter-proofs, with the edge's configuration changed:
#   - no private-address: the private addresses come. The name server at a private
#     address is still not asked, which is do-not-query-address alone;
#   - neither of the two lists, no validator, the whole network may ask, `internal` is
#     no zone of its own: that name server is asked, the forged address comes, Dovecot
#     gets answers, and a server outside hears of an internal name.
#
#   NUNTIUS_RESOLVER_TEST_IMAGE  verified nuntius-unbound image ID
#
# Every container and network is created by this run and removed at its end. Only
# the recorder has NET_ADMIN and NET_RAW.
set -euo pipefail
image=${NUNTIUS_RESOLVER_TEST_IMAGE:?set the verified nuntius-unbound image ID}
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "expected a verified image ID (sha256:<64 hex>), got $image" >&2; exit 1; }
cd "$(dirname "$0")/.."

p="${NUNTIUS_TEST_PREFIX:-nuntius-resolver}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
zones=$PWD/scripts/testdata/acme
authority=203.0.113.53
# Another prefix than the template's default, which a running one may have.
export NUNTIUS_SUBNET4=10.213
tmp=$(mktemp -d)
networks=()

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ]; then
		for c in authority resolver recorder; do
			echo "---- last log lines of $p-$c"
			docker logs "$p-$c" 2>&1 | tail -n 25
		done
	fi
	for c in recorder resolver holder authority asker-10 asker-11 asker-12 asker-2-12 asker-2-13; do docker rm -f -v "$p-$c" >/dev/null 2>&1; done
	for c in "${networks[@]}"; do docker network rm "$c" >/dev/null || rc=1; done
	rm -r "$tmp" || rc=1
	exit "$rc"
}
trap cleanup EXIT
fail() {
	echo "FAIL $*" >&2
	exit 1
}
# wait_log <container> <text>: the text stands in the container's log, within 90 s.
wait_log() {
	for _ in $(seq 450); do
		if docker logs "$p-$1" 2>&1 | grep -Fq "$2"; then return 0; fi
		[ "$(docker inspect -f '{{.State.Running}}' "$p-$1")" = true ] || fail "$1 ended before '$2'"
		sleep 0.2
	done
	fail "no '$2' in the log of $1"
}
locked=(--pull never --no-healthcheck --cap-drop ALL --security-opt "no-new-privileges:true")

record_start() {
	docker run -d --name "$p-recorder" "${locked[@]}" --cap-add NET_ADMIN --cap-add NET_RAW --user 0:0 --read-only \
		--network "container:$p-holder" -v "$tmp/bin:/probe:ro" --entrypoint /probe/acme-probe "$image" -mode record >/dev/null
	wait_log recorder 'MARK start'
}
# record_stop: ends the recording, checks that it is whole, and leaves it in $record.
record_stop() {
	local line
	docker stop -t 30 "$p-recorder" >/dev/null
	record=$(docker logs "$p-recorder" 2>&1)
	docker rm "$p-recorder" >/dev/null
	for line in 'MARK start' 'MARK end' COMPLETE; do
		grep -Fxq "$line" <<<"$record" || fail "the recording has no '$line': $record"
	done
}
# sent <line>...: the resolver sent nothing but these lines and answers.
sent() {
	local extra
	extra=$(grep -v '^MARK \|^COMPLETE$\|^OUT dns-answer \|^DNS ' <<<"$record" | grep -vxF -f <(printf '%s\n' none "$@") || :)
	[ -z "$extra" ] || fail "$run: the resolver has contacted: $extra"
}
# upstream: the servers that the resolver has turned to.
upstream() { docker exec "$p-resolver" unbound-control dump_infra; }
# asked: how many questions of somebody in its list the resolver has had.
asked() { docker exec "$p-resolver" unbound-control stats_noreset | sed -n 's/^total\.num\.queries=//p'; }
# may_ask <line>...: the whole list of who may ask, next to the resolver itself.
may_ask() {
	local got want
	got=$(docker exec "$p-resolver" unbound-control get_option access-control | sort)
	want=$(printf '%s\n' '127.0.0.0/8 allow' "$@" | sort)
	[ "$got" = "$want" ] || fail "$run: may ask: [$(xargs <<<"$got")], want [$(xargs <<<"$want")]"
}
# answers <want> <asker> <name> [-6]
answers() {
	local want=$1 from=$2 out address=$address
	[[ $from != 2-* ]] || address=$second
	shift 2
	out=$(docker exec "$p-asker-$from" /probe/acme-probe -mode ask -resolver "$address" -name "$@") || fail "$run: no answer for $*"
	[ "$out" = "$want" ] || fail "$run: .$from gets for $* '$out', want '$want'"
}

config=$(docker compose --profile '*' config --format json)
mkdir -m 755 "$tmp/bin" "$tmp/conf"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/bin/acme-probe" ./tools/acme-probe

network() { # network <name> <docker network create argument>...
	docker network create --internal "${@:2}" "$p-$1" >/dev/null || fail "no network $1"
	networks+=("$p-$1")
}
network zones --ipv6 --subnet 203.0.113.0/24 --subnet 2001:db8:48::/64
docker run -d --name "$p-authority" "${locked[@]}" --network "$p-zones" --ip $authority -v "$zones:/z:ro" \
	"$image" unbound -d -p -c /z/authority.conf >/dev/null
wait_log authority 'start of service'

# role <service> <private network> [second network]: its networks, the askers at .10, .11
# and .12 of the first, and on the second .12 and .13 as the askers 2-12 and 2-13.
role() {
	local i
	service=$1 second=
	address=$(jq -er --arg s "$1" --arg n "$2" '.services[$s].networks[$n].ipv4_address' <<<"$config")
	private=$p-$2
	network "$2" --subnet "${address%.*}.0/24"
	for i in 10 11 12; do
		docker rm -f -v "$p-asker-$i" >/dev/null 2>&1 || :
		docker run -d --name "$p-asker-$i" "${locked[@]}" --read-only --network "$private" --ip "${address%.*}.$i" \
			-v "$tmp/bin:/probe:ro" --entrypoint sleep "$image" infinity >/dev/null
	done
	[ -n "${3:-}" ] || return 0
	second=$(jq -er --arg s "$1" --arg n "$3" '.services[$s].networks[$n].ipv4_address' <<<"$config")
	private2=$p-$3
	network "$3" --subnet "${second%.*}.0/24"
	for i in 12 13; do
		docker run -d --name "$p-asker-2-$i" "${locked[@]}" --read-only --network "$private2" --ip "${second%.*}.$i" \
			-v "$tmp/bin:/probe:ro" --entrypoint sleep "$image" infinity >/dev/null
	done
}
# prepare <run>: the files of the service's configs, for this run to change, and
# in $mounts how Compose mounts them.
prepare() {
	local source target file
	run="$service, $1"
	mounts=()
	while IFS=$'\t' read -r source target file; do
		if [ -n "$file" ]; then
			cp "$file" "$tmp/conf/$source"
		else
			jq -j --arg c "$source" '.configs[$c].content' <<<"$config" >"$tmp/conf/$source"
		fi
		chmod 644 "$tmp/conf/$source"
		mounts+=(-v "$tmp/conf/$source:$target:ro")
	done < <(jq -r --arg s "$service" '.configs as $c | .services[$s].configs[] | [.source, .target, ($c[.source].file // "")] | @tsv' <<<"$config")
	[ "${#mounts[@]}" = 4 ] || fail "$run: the service has other configs than its own and the shared one: ${mounts[*]}"
}
# start: the resolver, recorded from before its start.
start() {
	local user command on=(--network "name=$private,ip=$address")
	[ -z "$second" ] || on+=(--network "name=$private2,ip=$second")
	docker rm -f -v "$p-resolver" "$p-holder" >/dev/null 2>&1 || :
	docker run -d --name "$p-holder" "${locked[@]}" --read-only "${on[@]}" --network "name=$p-zones,ip=203.0.113.54" \
		--entrypoint sleep "$image" infinity >/dev/null
	record_start
	user=$(jq -er --arg s "$service" '.services[$s].user' <<<"$config")
	mapfile -t command < <(jq -er --arg s "$service" '.services[$s].command[]' <<<"$config")
	docker run -d --name "$p-resolver" "${locked[@]}" --user "$user" --network "container:$p-holder" "${mounts[@]}" \
		-v "$zones/root.key:/usr/share/dns/root.key:ro" -v "$zones/root.hints:/usr/share/dns/root.hints:ro" \
		"$image" "${command[@]}" >/dev/null
	wait_log resolver 'start of service'
}
# refused <asker>...: they get no answer, and nobody else has heard of it.
refused() {
	local from name out
	for from in "$@"; do
		for name in "$good" front.example.net health.nuntius.invalid; do answers REFUSED "$from" "$name"; done
	done
	out=$(upstream) && [ -z "$out" ] || fail "$run: the resolver has asked before the first question: $out"
	[ "$(asked)" = 0 ] || fail "$run: total.num.queries is '$(asked)' after refusals only"
	record_stop
	sent
	grep -q '^OUT dns-answer ' <<<"$record" || fail "$run: the recording does not hold the refusals: $record"
	record_start
}
# resolves: a name with a good signature, and that both proofs of silence can speak.
resolves() {
	answers 'NOERROR 203.0.113.10' 10 "$good"
	grep -q "^$authority " <<<"$(upstream)" || fail "$run: dump_infra does not name the name server after a question: $(upstream)"
	[ "$(asked)" -gt 0 ] || fail "$run: total.num.queries is '$(asked)' after a question"
}
# filtered: the addresses that must never be an answer.
filtered() {
	local name
	for name in loopback private metadata azure; do answers NOERROR 10 "$name.example.net"; done
	for name in private mapped; do answers NOERROR 10 "$name.example.net" -6; done
	answers 'NOERROR 203.0.113.10' 10 both.example.net
	# With a signature the missing address breaks the proof.
	answers SERVFAIL 10 "metadata.$issuer"
}
# internal: ours alone. The recording has the names that the resolver asks about.
internal() {
	answers NXDOMAIN 10 mail-one.filter.nuntius.internal
	answers NXDOMAIN 10 _dmarc.internal
}
not_internal() { ! grep -qiE '^DNS .*internal' <<<"$record" || fail "$run: the resolver asks about internal names: $record"; }
# inside: the name server at 10.1.2.3 is not asked, and nobody but the authority.
inside() {
	answers SERVFAIL 10 x.inside.example.net
	record_stop
	grep -Fxq "OUT udp $authority 53" <<<"$record" || fail "$run: the recording does not hold the name server: $record"
	sent "OUT udp $authority 53" "OUT tcp $authority 53"
	not_internal
	! grep -q '^DNS _ta-' <<<"$record" || fail "$run: the resolver reports its root key: $record"
}
issuer=acme-v02.api.letsencrypt.org # a signed test zone, not the real one
good=good.$issuer

role edge-unbound edge-private
prepare 'as shipped'
start
may_ask "${address%.*}.10/32 allow"
refused 11 12
resolves
answers SERVFAIL 10 "forged.$issuer"
filtered
internal
answers REFUSED 11 "$good"
inside
echo "PASS $run: only Postfix gets answers, with checked signatures and without private addresses; nobody is asked before"

prepare 'without private-address'
sed -i '/^	private-address:/d' "$tmp/conf/resolver-unbound"
start
answers 'NOERROR 127.0.0.1' 10 loopback.example.net
answers 'NOERROR 10.1.2.3' 10 private.example.net
answers 'NOERROR 169.254.169.254' 10 metadata.example.net
answers 'NOERROR 168.63.129.16' 10 azure.example.net
answers 'NOERROR fd7c:3b9e:5a21:1::11' 10 private.example.net -6
answers 'NOERROR ::ffff:10.1.2.3' 10 mapped.example.net -6
inside
echo "PASS counter-proof: $run: the addresses come; the name server at one is still not asked"

prepare 'without both lists and the validator, for the whole network, and with internal names'
sed -i '/^	local-zone: "internal."/d; /^	private-address:/d; /^	do-not-query-address:/d; s/"validator iterator"/"iterator"/' "$tmp/conf/resolver-unbound"
sed -i 's|\.10/32 allow$|.0/24 allow|' "$tmp/conf/edge-unbound"
start
answers 'NOERROR 203.0.113.66' 10 "forged.$issuer"
answers 'NOERROR 203.0.113.10' 11 "$good"
docker exec "$p-asker-10" /probe/acme-probe -mode ask -resolver "$address" -name mail-one.filter.nuntius.internal >/dev/null || :
# Nobody answers there, so the proof is the packet and not the resolver's answer.
docker exec -d "$p-asker-10" /probe/acme-probe -mode ask -resolver "$address" -name x.inside.example.net
wait_log recorder 'OUT udp 10.1.2.3 53'
record_stop
grep -qi '^DNS .*internal' <<<"$record" || fail "$run: the recording does not hold the internal name: $record"
echo "PASS counter-proof: $run: the forged address comes, Dovecot gets answers, an internal name goes out, the name server at a private address is asked"

role filter-unbound filter-private filter-freshclam
prepare 'as shipped'
start
may_ask "${address%.*}.10/32 allow" "${second%.*}.12/32 allow"
refused 11 12 2-13
resolves
answers 'NOERROR 203.0.113.10' 2-12 "$good"
answers SERVFAIL 10 "forged.$issuer"
filtered
internal
inside
echo "PASS $run: only rspamd and freshclam get answers, with checked signatures and without private addresses; nobody is asked before (${SECONDS}s)"

prepare 'with a test name in the place of a block list'
listed=$(sed -n 's/^[[:space:]]*private-domain: "\(.*\)"$/\1/p' "$tmp/conf/filter-unbound" | sort)
[ -n "$listed" ] && [ "$listed" = "$(sed -n "s/.*zone = '\([^']*\)'.*/\1/p" deploy/filter/rspamd/lists.lua | sort)" ] ||
	fail "$run: other zones than those of lists.lua: $listed"
answers NOERROR 10 loopback.example.net
sed -i 's/private-domain: "zen\.spamhaus\.org"$/private-domain: "loopback.example.net"/' "$tmp/conf/filter-unbound"
start
answers 'NOERROR 127.0.0.1' 10 loopback.example.net
for name in private metadata azure; do answers NOERROR 10 "$name.example.net"; done
echo "PASS $run: its answer 127.0.0.1 comes, no other private address does; without the line it does not come"

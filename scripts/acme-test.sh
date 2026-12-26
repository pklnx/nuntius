#!/bin/bash
# The ACME client and worker against Pebble on an internal network
# (pklnx/nuntius#98; plan of #6, section 7 and proof 4 of section 3). The image
# under test is the unchanged production image. Only its surroundings differ:
#
#   database   the template's PostgreSQL image
#   authority  signed test zones (scripts/testdata/acme) in the Unbound image
#   resolver   control-unbound: its image and the shipped deploy/control/unbound.conf
#   pebble     the ACME test server (tools/acme-probe/docker-compose.yml)
#   front      ends TLS for the issuer's name in front of Pebble (acme-probe)
#   edge       takes and serves the challenge as agent and responder will
#   holder     owns the network namespace of nuntius, so that it is there before
#              nuntius starts and stays when nuntius is killed
#   recorder   one in the holder's network namespace, one in the resolver's
#
# Shown: `tls terms`, `configure`, `renew` and `status --check`; an order that
# survives a killed nuntius; one certificate for it; a second one only with
# --new-key; the resolver opens the issuer's name only, refuses a forged
# signature, and leads to no private address (proof 3); no contact with any host
# or name outside of a closed list, over all recordings, from before the first
# packet of nuntius on; before ACME is configured, no contact but the database. A
# recording counts only if it holds a marker packet from its start and from its
# end, and lost no packet.
#
# Counter-proofs: the same client without its host check, redirected to another
# name and to an address, is in the record; without the test's CA file the image
# refuses the front ("certificate signed by unknown authority").
#
#   NUNTIUS_ACME_TEST_IMAGE          verified Nuntius image ID
#   NUNTIUS_ACME_UNBOUND_TEST_IMAGE  verified nuntius-unbound image ID
#
# Every container, volume and network is created by this run and removed at its
# end. Only the recorders have NET_ADMIN and NET_RAW.
set -euo pipefail
: "${NUNTIUS_ACME_TEST_IMAGE:?set the verified Nuntius image ID}"
: "${NUNTIUS_ACME_UNBOUND_TEST_IMAGE:?set the verified nuntius-unbound image ID}"
cd "$(dirname "$0")/.."
. scripts/pebble-validations.sh
nimg=$NUNTIUS_ACME_TEST_IMAGE
uimg=$NUNTIUS_ACME_UNBOUND_TEST_IMAGE
for id in "$nimg" "$uimg"; do
	[[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "expected a verified image ID (sha256:<64 hex>), got $id" >&2; exit 1; }
done
images=$(sh scripts/ci-pull-images.sh --list)
pebble=$(sed -n 's/^  \(ghcr.io\/letsencrypt\/pebble:.*\)/\1/p' <<<"$images")
postgres=$(sed -n 's/^  \(.*postgres:.*\)/\1/p' <<<"$images")
[ -n "$pebble" ] && [ -n "$postgres" ] || { echo "no Pebble or PostgreSQL image found" >&2; exit 1; }

p="${NUNTIUS_TEST_PREFIX:-nuntius-acme}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
n4=203.0.113
n6=2001:db8:48:
issuer=acme-v02.api.letsencrypt.org
terms=https://terms.example.test/v1
zones=$PWD/scripts/testdata/acme
tmp=$(mktemp -d)
volumes=()
network=
SECONDS=0

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ]; then
		for c in nuntius edge front pebble resolver authority record-nuntius record-resolver last-nuntius last-resolver; do
			echo "---- last log lines of $p-$c"
			docker logs "$p-$c" 2>&1 | tail -n 25
		done
	fi
	for c in run record-nuntius record-resolver last-nuntius last-resolver nuntius holder edge front pebble resolver authority database; do docker rm -f -v "$p-$c" >/dev/null 2>&1; done
	for c in "${volumes[@]}"; do docker volume rm "$c" >/dev/null || rc=1; done
	[ -z "$network" ] || docker network rm "$network" >/dev/null || rc=1
	rm -r "$tmp" || rc=1
	exit "$rc"
}
trap cleanup EXIT
fail() {
	echo "FAIL $*" >&2
	exit 1
}
# wait_log <container> <text> [count]: the text stands on that many lines of the
# container's log, within 90 s.
wait_log() {
	local i
	for i in $(seq 450); do
		if [ "$(docker logs "$p-$1" 2>&1 | grep -Fc "$2")" -ge "${3:-1}" ]; then return 0; fi
		[ "$(docker inspect -f '{{.State.Running}}' "$p-$1")" = true ] || fail "$1 ended before '$2'"
		sleep 0.2
	done
	fail "no '$2' in the log of $1 after $i tries"
}
nuntius() { docker exec "$p-nuntius" /usr/local/bin/nuntius "$@"; }
# has <text> <line>: the output of a command holds exactly this line.
has() { grep -Fxq -- "$2" <<<"$1" || fail "no line '$2' in: $1"; }
# issued: how many certificates Pebble has made.
issued() { docker logs "$p-pebble" 2>&1 | grep -c 'Issued certificate serial' || :; }

# No healthcheck: that of a recorder would run in the namespace it records.
locked=(--pull never --no-healthcheck --cap-drop ALL --security-opt "no-new-privileges:true")
# record_start: both recorders run, in the namespaces of nuntius and the resolver.
record_start() {
	local c ns
	for c in nuntius resolver; do
		ns=$c
		[ "$c" != nuntius ] || ns=holder
		docker run -d --name "$p-record-$c" "${locked[@]}" --cap-add NET_ADMIN --cap-add NET_RAW --user 0:0 --read-only \
			--network "container:$p-$ns" -v "$p-bin:/probe:ro" --entrypoint /probe/acme-probe "$nimg" -mode record >/dev/null
	done
	for c in nuntius resolver; do wait_log "record-$c" 'MARK start'; done
}
# record_next <name>: as record_stop, but the next recording runs before this one
# ends, so nothing goes unrecorded in between.
record_next() {
	local c
	for c in nuntius resolver; do docker rename "$p-record-$c" "$p-last-$c"; done
	record_start
	record_stop "$1" last
}
# record_stop <name>: ends both recordings, checks that they are whole, and adds
# them to $tmp/<name>.<container>.
record_stop() {
	local c log which=${2:-record}
	for c in nuntius resolver; do
		docker stop -t 30 "$p-$which-$c" >/dev/null
		log=$(docker logs "$p-$which-$c" 2>&1)
		has "$log" 'MARK start'
		has "$log" 'MARK end'
		has "$log" 'COMPLETE'
		grep -v '^MARK \|^COMPLETE$' <<<"$log" >>"$tmp/$1.$c" || :
		docker rm "$p-$which-$c" >/dev/null
	done
}
# closed <file> <line>...: the record holds nothing but these lines.
closed() {
	local file=$1 extra
	shift
	extra=$(sort -u "$file" | grep -vxF -f <(printf '%s\n' "$@") || :)
	[ -z "$extra" ] || fail "outside of the closed list, in ${file##*/}: $extra"
}
front() {
	docker rm -f "$p-front" >/dev/null 2>&1 || :
	docker run -d --name "$p-front" "${locked[@]}" --network "$network" --ip $n4.10 --ip6 ${n6}:10 \
		-v "$p-bin:/probe:ro" -v "$tmp/w:/w:ro" --entrypoint /probe/acme-probe "$nimg" -mode front -pebble $n4.11:14000 "$@" >/dev/null
	wait_log front 'front ready'
}

# The image trusts what its base image trusts, byte by byte: the test's CA comes
# in only by the mount below.
base=$(sed -n 's/^  \(gcr.io\/distroless\/.*\)/\1/p' <<<"$images")
for c in "$nimg nuntius" "$base base"; do
	docker create --name "$p-run" "${locked[@]}" --network none --entrypoint /none "${c% *}" >/dev/null
	docker cp -qL "$p-run:/etc/ssl/certs/ca-certificates.crt" "$tmp/${c#* }.crt"
	docker rm "$p-run" >/dev/null
done
[ -s "$tmp/base.crt" ] && cmp "$tmp/nuntius.crt" "$tmp/base.crt" || fail "the image's CA file is not its base image's"
echo "PASS the CA file of the image is that of its base image"

mkdir -m 755 "$tmp/w" "$tmp/bin"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/bin/acme-probe" ./tools/acme-probe
# The counter-proof is the same source with one file replaced.
printf '{"Replace":{"%s":"%s"}}' "$PWD/internal/acmeclient/transport.go" "$zones/open-transport.go" >"$tmp/overlay.json"
CGO_ENABLED=0 GOOS=linux go build -trimpath -overlay "$tmp/overlay.json" -o "$tmp/bin/open-nuntius" ./cmd/nuntius
for v in bin kek gate; do
	docker volume create "$p-$v" >/dev/null
	volumes+=("$p-$v")
done
network=$p-net
docker network create --internal --ipv6 --subnet $n4.0/24 --subnet ${n6}:/64 "$network" >/dev/null || { network=; fail "no network"; }
docker create --name "$p-run" "${locked[@]}" --network none -v "$p-bin:/probe" "$nimg" >/dev/null
docker cp -q "$tmp/bin/." "$p-run:/probe/"
docker rm "$p-run" >/dev/null
docker run --rm --name "$p-run" "${locked[@]}" --network none --user "$(id -u):$(id -g)" -v "$p-bin:/probe:ro" -v "$tmp/w:/w" \
	--entrypoint /probe/acme-probe "$nimg" -mode certs

docker run -d --name "$p-database" --pull never --network "$network" --ip $n4.5 --tmpfs /var/lib/postgresql \
	-e POSTGRES_PASSWORD=acme-test-only "$postgres" >/dev/null
docker run -d --name "$p-authority" "${locked[@]}" --network "$network" --ip $n4.53 -v "$zones:/z:ro" \
	"$uimg" unbound -d -p -c /z/authority.conf >/dev/null
docker run -d --name "$p-resolver" "${locked[@]}" --network "$network" --ip $n4.54 \
	-v "$zones/resolver.conf:/etc/nuntius/unbound.conf:ro" -v "$PWD/deploy/control/unbound.conf:/etc/nuntius/control.conf:ro" \
	-v "$zones/root.key:/usr/share/dns/root.key:ro" -v "$zones/root.hints:/usr/share/dns/root.hints:ro" \
	"$uimg" unbound -d -p -c /etc/nuntius/unbound.conf >/dev/null
docker run -d --name "$p-pebble" "${locked[@]}" --network "$network" --ip $n4.11 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 \
	-v "$zones:/z:ro" -v "$tmp/w:/w:ro" "$pebble" -config /z/pebble.json -strict -dnsserver $n4.53:53 >/dev/null
front
wait_log database 'listening on IPv4 address'
wait_log pebble 'Listening on'
wait_log pebble 'authz reuse for each identifier 0% of the time'
for c in authority resolver; do wait_log "$c" 'start of service'; done

env=(-e "NUNTIUS_DATABASE_URL=postgres://postgres:acme-test-only@$n4.5:5432/postgres?sslmode=disable"
	-e NUNTIUS_KEK_FILE=/var/lib/nuntius/kek/kek)
acme=(-e "NUNTIUS_ACME_RESOLVER=$n4.54" -v "$tmp/w/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro")
docker run -d --name "$p-holder" "${locked[@]}" --read-only --network "$network" --ip $n4.60 --entrypoint sleep "$uimg" infinity >/dev/null
record_start
docker run -d --name "$p-nuntius" "${locked[@]}" --read-only --memory 256m --pids-limit 128 \
	--network "container:$p-holder" -e GOMEMLIMIT=128MiB "${env[@]}" "${acme[@]}" \
	-v "$p-kek:/var/lib/nuntius/kek" -v "$p-gate:/var/lib/nuntius/control-gate" "$nimg" >/dev/null
wait_log nuntius 'msg=listening'
wait_log nuntius 'ACME worker started'
docker exec "$p-database" psql -qU postgres -c "INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(1,'acme-edge','{edge}',now())"
record_next start
closed "$tmp/start.nuntius" "OUT tcp $n4.5 5432"
has "$(cat "$tmp/start.nuntius")" "OUT tcp $n4.5 5432"
closed "$tmp/start.resolver"
echo "PASS from its first packet on, nuntius contacts only its database until ACME is configured (${SECONDS}s)"

# ---- the resolver of the template ----
# upstream: the servers that the resolver has turned to. Without a question,
# none: the template contacts nobody until an operator switches ACME on.
upstream() { docker exec "$p-resolver" unbound-control dump_infra; }
out=$(upstream) && [ -z "$out" ] || fail "the resolver has asked before the first question: $out"
# ask <name> [-6]: the resolver's answer.
ask() {
	docker run --rm --name "$p-run" "${locked[@]}" --network "$network" -v "$p-bin:/probe:ro" --entrypoint /probe/acme-probe \
		"$nimg" -mode ask -resolver $n4.54 -name "$@"
}
# answers <want> <name> [-6]
answers() {
	local want=$1
	shift
	out=$(ask "$@") || fail "no answer for $*"
	[ "$out" = "$want" ] || fail "the resolver answers $* with '$out', want '$want'"
}
for name in other.example.net letsencrypt.org api.letsencrypt.org front.example.net; do answers REFUSED "$name"; done
out=$(upstream) && [ -z "$out" ] || fail "the resolver has asked for a refused name: $out"
answers "NOERROR $n4.10" "$issuer"
answers "NOERROR ${n6}:10" "$issuer" -6
answers "NOERROR $n4.10" "good.$issuer"
answers "NOERROR ${n6}:10" "good.$issuer" -6
answers SERVFAIL "forged.$issuer"
# The zone signs these addresses, but none of them may be an answer.
for name in private metadata "private -6" "mapped -6"; do
	# shellcheck disable=SC2086 # a name and its flag
	set -- $name
	out=$(ask "$1.$issuer" ${2:+"$2"}) || fail "no answer for $name"
	[[ $out =~ ^(NOERROR|SERVFAIL)$ ]] || fail "the resolver leads to a private address: $name is '$out'"
done
# Its only name server has a private address: nobody asks there.
answers SERVFAIL "x.inside.$issuer"
[ -n "$(upstream)" ] || fail "the list of asked servers stays empty after questions"
record_next names
closed "$tmp/names.nuntius" "OUT tcp $n4.5 5432"
out=$(grep '^OUT' "$tmp/names.resolver" | grep -v "^OUT udp $n4\.53 53\$\|^OUT dns-answer $n4\.\|^OUT icmp-error $n4\." || :)
[ -z "$out" ] || fail "the resolver has contacted: $out"
echo "PASS the resolver knows only the issuer's name, checks signatures and leads to no private address (${SECONDS}s)"

# ---- the first certificate, with a killed nuntius in the middle ----
# The record below must hold the question for the issuer, not a cached answer.
docker exec "$p-resolver" unbound-control flush_zone . >/dev/null
[ "$(nuntius tls terms)" = "$terms" ] || fail "tls terms does not print the issuer's terms"
configure=(tls configure --dns-name mail.example.org --edge 1 --contact-email postmaster@example.test)
if nuntius "${configure[@]}" >/dev/null 2>&1; then fail "configured without agreement to the terms"; fi
if nuntius "${configure[@]}" --agree-terms "$terms.old" >/dev/null 2>&1; then fail "configured with other terms"; fi
if nuntius tls status --check >/dev/null 2>&1; then fail "the check passes without a certificate"; fi
nuntius "${configure[@]}" --agree-terms "$terms"
for i in $(seq 150); do
	status=$(nuntius tls status)
	if grep -Fxq 'edges_not_ready [1]' <<<"$status"; then break; fi
	[ "$i" != 150 ] || fail "no challenge was delivered: $status"
	sleep 0.5
done
has "$status" 'order pending'
docker kill "$p-nuntius" >/dev/null
docker start "$p-nuntius" >/dev/null
wait_log nuntius 'ACME worker started' 2
docker run -d --name "$p-edge" "${locked[@]}" --read-only --network "$network" --ip $n4.20 "${env[@]}" \
	-v "$p-bin:/probe:ro" -v "$p-kek:/var/lib/nuntius/kek:ro" --entrypoint /probe/acme-probe "$nimg" -mode edge -server 1 >/dev/null
wait_log nuntius 'public certificate issued'
wait_log edge 'validation answered'
status=$(nuntius tls status --check) || fail "the check fails with a new certificate: $status"
has "$status" 'certificate_version 1'
has "$status" 'failures 0'
grep -q '^caa_record mail.example.org. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/' <<<"$status" || fail "no CAA record in: $status"
if grep -q 'postmaster\|PRIVATE' <<<"$status"; then fail "the status shows the contact or a key"; fi
[ "$(issued)" = 1 ] || fail "$(issued) certificates after one order"
[ "$(docker logs "$p-pebble" 2>&1 | grep -c 'Added order')" = 1 ] || fail "the restart made another order"
echo "PASS one order and one certificate across a killed nuntius (${SECONDS}s)"

# ---- the renewal ----
nuntius tls renew
grep -q '^no_new_order_before ' <<<"$(nuntius tls status)" || fail "the status does not show the issuance budget"
nuntius tls renew --new-key
wait_log nuntius 'public certificate issued' 2
has "$(nuntius tls status --check)" 'certificate_version 2'
[ "$(issued)" = 2 ] || fail "$(issued) certificates after --new-key"
pebble_validated 1 2 "$(docker logs "$p-pebble" 2>&1)" || fail "the renewal was not validated again"
echo "PASS --new-key orders at once (${SECONDS}s)"
# nuntius ends within the recording; what follows uses clients of its own.
docker stop "$p-nuntius" >/dev/null
record_stop main
# late: an answer that comes after its socket is closed gives an ICMP error, to
# the server that answered or, from the own kernel, to the own address.
late=("OUT icmp-error $n4.5" "OUT icmp-error $n4.54" "OUT icmp-error $n4.60" "OUT icmp-error $n4.10" "OUT icmp-error ${n6}:10")
# What nuntius may reach: its database, its resolver, the issuer.
allowed=("OUT tcp $n4.5 5432" "OUT udp $n4.54 53" "DNS $issuer." "OUT tcp $n4.10 443" "OUT tcp ${n6}:10 443"
	"${late[@]}")
closed "$tmp/main.nuntius" "${allowed[@]}"
for line in "${allowed[@]:0:3}"; do has "$(cat "$tmp/main.nuntius")" "$line"; done
grep -Fxq -e "${allowed[3]}" -e "${allowed[4]}" "$tmp/main.nuntius" || fail "the record does not hold the issuer"
# The resolver asks for the issuer's name, where its CNAME leads, the zones and
# their keys on the way, and reports its trust anchor (_ta-4e54, RFC 8145).
closed "$tmp/main.resolver" "OUT udp $n4.53 53" "OUT dns-answer $n4.60" "OUT icmp-error $n4.53" "OUT icmp-error $n4.54" "OUT icmp-error $n4.60" 'DNS .' 'DNS _ta-4e54.' 'DNS org.' 'DNS letsencrypt.org.' \
	'DNS api.letsencrypt.org.' "DNS $issuer." 'DNS net.' 'DNS example.net.' 'DNS ns.example.net.' 'DNS front.example.net.'
has "$(cat "$tmp/main.resolver")" "DNS $issuer."
echo "PASS the records of nuntius and its resolver hold nothing outside of the closed list"

# ---- redirects: the real client, then the one without the host check ----
redirect() { # redirect <record name> <target> <binary>
	front -redirect "$2"
	record_start
	if out=$(docker run --rm --name "$p-run" "${locked[@]}" --network "container:$p-holder" "${acme[@]}" \
		-v "$p-bin:/probe:ro" --entrypoint "$3" "$nimg" tls terms 2>&1); then fail "$3 followed a redirect to $2: $out"; fi
	record_stop "$1"
}
for target in https://other.example.test/x https://198.51.100.7/x; do
	redirect real "$target" /usr/local/bin/nuntius
	grep -Fq 'another host than the issuer refused' <<<"$out" || fail "another refusal than the host check: $out"
	redirect open "$target" /probe/open-nuntius
done
closed "$tmp/real.nuntius" "${allowed[@]}"
echo "PASS the client refuses redirects to another name and to an address"
has "$(cat "$tmp/open.nuntius")" 'DNS other.example.test.'
has "$(cat "$tmp/open.nuntius")" 'OUT tcp 198.51.100.7 443'
echo "PASS counter-proof: without the host check both are in the record"

# ---- the CA file is all that makes the front trusted ----
front
if out=$(docker run --rm --name "$p-run" "${locked[@]}" --network "$network" -e "NUNTIUS_ACME_RESOLVER=$n4.54" "$nimg" tls terms 2>&1); then
	fail "the image trusts the test CA by itself"
fi
grep -Fq 'certificate signed by unknown authority' <<<"$out" || fail "another refusal than the CA's: $out"
if out=$(docker run --rm --name "$p-run" "${locked[@]}" --network none "$nimg" tls terms 2>&1); then fail "terms without the resolver variable"; fi
grep -Fq 'NUNTIUS_ACME_RESOLVER is not set' <<<"$out" || fail "without the variable: $out"
echo "PASS without the test CA file and without the resolver variable: refused (${SECONDS}s)"

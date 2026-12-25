#!/bin/bash
# Dovecot apply primitives against the real nuntius-dovecot image
# (pklnx/nuntius#39, part 3 of #2; plan of #2, revision 2, part 3). The probe
# (tools/dovecot-primitives-probe, the agent's internal/dovecotset and
# internal/dovecotapi) writes material sets and nuntius.conf into the agent's
# volumes as uid 65532 with group 61143, and talks to the doveadm HTTP API on
# the agent-only Unix socket of an edge and a store Dovecot:
#
#   - doveconf -n with the agent's nuntius.conf adds no filter or other block
#     (the store's one crypt_global_private_key block aside), keeps the
#     passdb and userdb list, and adds only the closed key set;
#   - allowlist refusals, a wrong and a missing key (401 at once, also more
#     often than doveadm's process_limit), then the right key still answers;
#   - who and proxyKick parse on live sessions, the kick ends only the kicked
#     user's sessions; the store refuses proxyKick;
#   - the marker T of a new nuntius.conf appears after a reload with the same
#     per-start token S; after a container restart S changes.
#
#   NUNTIUS_DOVECOT_TEST_IMAGE  verified nuntius-dovecot image ID
#   NUNTIUS_GATE_TEST_IMAGE     verified Nuntius image ID (the probe runs in it
#                              as a static binary)
#
# Every container, network and volume is created by this run and removed at
# its end.
set -euo pipefail
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
: "${NUNTIUS_GATE_TEST_IMAGE:?set the verified Nuntius image ID}"
cd "$(dirname "$0")/.."
for id in "$NUNTIUS_DOVECOT_TEST_IMAGE" "$NUNTIUS_GATE_TEST_IMAGE"; do
	id_hex=${id#sha256:}
	case "$id ${#id_hex}" in
	sha256:*' 64') ;;
	*) id_hex=x ;;
	esac
	case $id_hex in
	*[!0-9a-f]*) echo "expected a verified image ID (sha256:<64 hex>), got $id" >&2; exit 1 ;;
	esac
done
dimg=$NUNTIUS_DOVECOT_TEST_IMAGE
gimg=$NUNTIUS_GATE_TEST_IMAGE
fixture=scripts/testdata/dovecot-primitives
p="${NUNTIUS_TEST_PREFIX:-nuntius-prim}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
failures=0
containers=()
volumes=()
networks=()
tmp=$(mktemp -d)

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; failures=$((failures + 1)); }

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ] || [ "$failures" != 0 ]; then
		for c in edge store; do
			echo "---- last log lines of $p-$c"
			timeout 10 docker logs --tail 40 "$p-$c" 2>&1 | head -c 8192
		done
	fi
	for c in "${containers[@]}"; do timeout 30 docker rm -f -v "$c" >/dev/null 2>&1; done
	for c in "${volumes[@]}"; do timeout 30 docker volume rm "$c" >/dev/null 2>&1 || rc=1; done
	for c in "${networks[@]}"; do timeout 30 docker network rm "$c" >/dev/null 2>&1 || rc=1; done
	[ ! -f "$tmp/dovecot-primitives-probe" ] || unlink "$tmp/dovecot-primitives-probe"
	rmdir "$tmp" || rc=1
	[ "$rc" = 0 ] && [ "$failures" = 0 ] || rc=1
	exit "$rc"
}
trap cleanup EXIT

helper() {
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
		--read-only --tmpfs /tmp:rw,size=16m "$@"
}
# put <volume> <file> <uid:gid> <mode>: stdin replaces the file.
put() {
	helper -i --user "$3" -v "$1:/v" --entrypoint sh "$dimg" -c \
		'umask 077; t="/v/$1.tmp"; cat >"$t" && chmod "$2" "$t" && mv -f "$t" "/v/$1"' _ "$2" "$4"
}
new_volume() {
	docker volume create "$p-$1" >/dev/null
	volumes+=("$p-$1")
}
# own <volume> <uid:gid> <mode>: the volume root's owner and mode.
own() {
	docker run --rm --pull never --network none --cap-drop ALL --cap-add CHOWN --cap-add FOWNER \
		--security-opt no-new-privileges:true --user 0:0 -v "$p-$1:/v" --entrypoint sh "$dimg" \
		-c 'chown "$1" /v && chmod "$2" /v' _ "$2" "$3"
}
# An internal network with an explicit random /24 (Docker Engine accepts
# --ip only on a user-configured subnet); an overlap is retried.
new_network() {
	local i a b err
	for i in $(seq 1 20); do
		a=$((64 + $(od -An -N1 -tu1 /dev/urandom) % 128))
		b=$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')
		if err=$(docker network create --internal --subnet "10.$a.$b.0/24" "$p-net" 2>&1 >/dev/null); then
			networks+=("$p-net")
			prefix=10.$a.$b
			return 0
		fi
		case $err in *overlap*) ;; *) echo "$err" >&2; return 1 ;; esac
	done
	echo "no free /24" >&2
	return 1
}

# probe <role> <args…>: the probe as the agent runs: uid 65532, group 61143
# added, no capabilities, read-only root; the role's material volume RW and
# its API socket volume RO.
probe() {
	local role=$1
	shift
	docker run --rm --pull never --network "$p-net" --user 65532:65532 --group-add 61143 --cap-drop ALL \
		--security-opt no-new-privileges:true --read-only -v "$p-bin:/probe:ro" \
		-v "$p-$role-dovecot:/var/lib/nuntius/$role-dovecot" -v "$p-$role-api:/run/nuntius/dovecot-api:ro" \
		--entrypoint /probe/dovecot-primitives-probe "$gimg" -role "$role" -dir "/var/lib/nuntius/$role-dovecot" "$@"
}

# dovecot_create <role> <ip>: uid 61143, no capabilities, read-only root,
# started through the fixture's nuntius-dovecot-start (per-start token).
dovecot_create() {
	local mail=()
	[ "$1" != store ] || mail=(--tmpfs /srv/vmail:uid=61143,gid=61143,mode=0750,size=16m)
	docker create --name "$p-$1" --pull never --network "$p-net" --ip "$2" --user 61143:61143 \
		--cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 256m --pids-limit 128 \
		--tmpfs /run/dovecot:uid=61143,gid=61143,mode=0700,size=32m --tmpfs /tmp:uid=61143,gid=61143,mode=0700,size=16m \
		${mail[@]+"${mail[@]}"} -v "$p-$1-static:/etc/dovecot:ro" -v "$p-$1-dovecot:/var/lib/nuntius/$1-dovecot:ro" \
		-v "$p-$1-api:/run/nuntius/dovecot-api" "$dimg" sh /etc/dovecot/nuntius-dovecot-start >/dev/null
	containers+=("$p-$1")
}

# top <file>: top-level setting names and block headers of doveconf -n.
top() { grep -E '^[a-z_]+( |$)' "$1" | sed -E 's/ = .*//; s/ \{$/ {/' | sort; }

# block <file> <header>: the setting names inside one top-level block.
block() { sed -n "/^$2 {\$/,/^}\$/p" "$1" | sed -E '1d;$d; s/^ +//; s/ = .*//' | sort | tr '\n' ' '; }

# effective <role> <T> <doveconf -n file>: the closed keys have the values
# nuntius.conf gives them in the effective configuration (doveconf -h). nuntius.conf
# is included first, so a later setting of the same name would override it
# and fail here. doveconf -h would print the API key, so only its presence is
# read, from doveconf -n, which prints it as hidden.
effective() {
	local dir=/var/lib/nuntius/$1-dovecot/sets/1 got want i
	local keys=(login_greeting) values=("Nuntius ready $2 %{env:NUNTIUS_START}")
	if [ "$1" = edge ]; then
		keys+=(ssl_client_cert_file ssl_client_key_file ssl_client_ca_file)
		values+=("$dir/client.pem" "$dir/client.pem" "$dir/trust.pem")
	else
		keys+=(crypt_global_public_key_file crypt_global_private_key/main/crypt_private_key_file)
		values+=("$dir/mail-crypt-public.pem" "$dir/mail-crypt-private.pem")
	fi
	for i in "${!keys[@]}"; do
		got=$(docker exec "$p-$1" doveconf -h "${keys[$i]}" 2>&1)
		want=${values[$i]}
		if [ "$got" != "$want" ]; then
			echo "${keys[$i]} = $got, want $want"
			return 1
		fi
	done
	if ! grep -Fxq 'doveadm_api_key = # hidden, use -P to show it' "$3"; then
		echo "doveadm_api_key not set"
		return 1
	fi
}

# doveconf_check <role> <T> <closed key set…>: the include adds exactly the
# closed keys with their effective values, no other block, and keeps the
# passdb/userdb list. doveconf
# prints the edge's ssl_client_cert_file, ssl_client_key_file and
# ssl_client_ca_file as one "ssl_client {" settings group, which must hold
# exactly those three; the store's crypt_global_private_key block exactly
# crypt_private_key_file.
doveconf_check() {
	local role=$1 marker=$2 missing
	shift 2
	docker exec "$p-$role" doveconf -n >"$tmp/with" 2>&1
	docker exec "$p-$role" doveconf -n -c /etc/dovecot/base.conf >"$tmp/base" 2>&1
	local added want
	added=$(comm -13 <(top "$tmp/base") <(top "$tmp/with") | tr '\n' ' ')
	want=$(printf '%s\n' "$@" | sort | tr '\n' ' ')
	if [ "$added" != "$want" ]; then
		fail "doveconf $role: nuntius.conf adds [$added], want [$want]"
	elif [ -n "$(comm -23 <(top "$tmp/base") <(top "$tmp/with"))" ]; then
		fail "doveconf $role: nuntius.conf removed top-level entries"
	elif ! diff <(grep -E '^(passdb|userdb) ' "$tmp/base") <(grep -E '^(passdb|userdb) ' "$tmp/with") >/dev/null; then
		fail "doveconf $role: passdb or userdb list changed"
	elif [ "$role" = edge ] && [ "$(block "$tmp/with" ssl_client)" != "ca_file cert_file key_file " ]; then
		fail "doveconf edge: ssl_client holds [$(block "$tmp/with" ssl_client)]"
	elif [ "$role" = store ] && [ "$(block "$tmp/with" 'crypt_global_private_key main')" != "crypt_private_key_file " ]; then
		fail "doveconf store: crypt_global_private_key main holds [$(block "$tmp/with" 'crypt_global_private_key main')]"
	elif ! missing=$(effective "$role" "$marker" "$tmp/with"); then
		fail "doveconf $role: effective configuration: $missing"
	elif grep -q 'doveadm_api_key = [0-9a-f]' "$tmp/with"; then
		fail "doveconf $role: the API key is printed"
	else
		pass "doveconf $role: nuntius.conf adds only [$added] with its values in effect, passdb/userdb list unchanged"
	fi
	unlink "$tmp/with"
	unlink "$tmp/base"
}

echo '---- setup'
docker image inspect "$dimg" "$gimg" --format '{{.Architecture}} {{.Id}}'
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/dovecot-primitives-probe" ./tools/dovecot-primitives-probe
new_network
edge_ip=$prefix.10 store_ip=$prefix.11
for v in bin edge-static store-static edge-dovecot store-dovecot edge-api store-api; do new_volume "$v"; done
own bin 0:0 0755
for r in edge store; do
	own "$r-static" 0:0 0755
	own "$r-dovecot" 65532:61143 0750
	own "$r-api" 61143:61143 0750
done
containers+=("$p-init")
docker create --name "$p-init" --pull never --network none -v "$p-bin:/probe" "$dimg" >/dev/null
docker cp -q "$tmp/dovecot-primitives-probe" "$p-init:/probe/dovecot-primitives-probe"
docker rm "$p-init" >/dev/null
unlink "$tmp/dovecot-primitives-probe"

password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
users="a@example.test b@example.test"
for u in $users; do printf '%s:{PLAIN}%s::::::proxy=y host=%s port=143\n' "$u" "$password" "$store_ip"; done |
	put "$p-edge-static" passdb 0:0 0444
for u in $users; do printf '%s:{PLAIN}%s::::::\n' "$u" "$password"; done | put "$p-store-static" passdb 0:0 0444
for r in edge store; do
	sed -e "s/@STORE@/$store_ip/g" "$fixture/$r.conf" | put "$p-$r-static" dovecot.conf 0:0 0444
	# The same configuration without the agent's include, for doveconf_check.
	sed -e "s/@STORE@/$store_ip/g" -e '/^!include_try /d' "$fixture/$r.conf" | put "$p-$r-static" base.conf 0:0 0444
	put "$p-$r-static" nuntius-dovecot-start 0:0 0555 <scripts/testdata/dovecot-reload/nuntius-dovecot-start
done

# Set 1 and the pointer, written before Dovecot starts (start gate, design 12).
edge_t=$(probe edge -mode write -set 1)
store_t=$(probe store -mode write -set 1)
dovecot_create store "$store_ip"
dovecot_create edge "$edge_ip"
docker start "$p-store" "$p-edge" >/dev/null
edge_s=$(probe edge -mode marker -lmtp "$edge_ip:24" -marker "$edge_t")
store_s=$(probe store -mode marker -lmtp "$store_ip:24" -marker "$store_t")
pass "markers seen: edge and store greet with their T and an S"

echo '---- doveconf'
doveconf_check edge "$edge_t" 'ssl_client {' doveadm_api_key login_greeting
doveconf_check store "$store_t" doveadm_api_key login_greeting crypt_global_public_key_file 'crypt_global_private_key main {'

echo '---- API'
for r in edge store; do
	if out=$(probe "$r" -mode api 2>&1); then echo "$out" | sed "s/^PASS /PASS $r: /"; else fail "$r api: $out"; fi
done
if out=$(probe store -mode sessions -imap "$store_ip:143" -users a@example.test,b@example.test -password "$password" 2>&1); then
	echo "$out" | sed 's/^PASS /PASS store: /'
else
	fail "store sessions: $out"
fi
if out=$(probe edge -mode sessions -imap "$edge_ip:143" -users a@example.test,b@example.test -password "$password" -dest "$store_ip" 2>&1); then
	echo "$out" | sed 's/^PASS /PASS edge: /'
else
	fail "edge sessions: $out"
fi

echo '---- marker and per-start token'
for r in edge store; do
	ip=$edge_ip t_old=$edge_t s_old=$edge_s
	[ "$r" = edge ] || ip=$store_ip t_old=$store_t s_old=$store_s
	t_new=$(probe "$r" -mode write -set 2)
	probe "$r" -mode reload
	s_new=$(probe "$r" -mode marker -lmtp "$ip:24" -marker "$t_new")
	if [ "$t_new" != "$t_old" ] && [ "$s_new" = "$s_old" ]; then
		pass "$r: reload shows the new marker with the same S"
	else
		fail "$r: after the reload T $t_old → $t_new, S $s_old → $s_new"
	fi
	docker restart "$p-$r" >/dev/null
	s_restart=$(probe "$r" -mode marker -lmtp "$ip:24" -marker "$t_new")
	if [ "$s_restart" != "$s_new" ]; then
		pass "$r: restart keeps T and changes S"
	else
		fail "$r: S unchanged across a restart ($s_new)"
	fi
done

echo "---- $failures failure(s)"

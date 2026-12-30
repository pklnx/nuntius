#!/usr/bin/env bash
# Test 29 (pklnx/nuntius#7): one edge and two mail stores. Starts two servers of
# its own from docker-compose.yml, enrols both and removes both at the end:
# mail-one with control, edge, store and filter, and store-two with the role store alone
# in mail-one's mesh (scripts/testdata/store-only). The numbers in brackets are the
# assertions of the plan of pklnx/nuntius#7.
#
#  1. Placement [1]: new mailboxes go to the store with the least quota placed on
#     it, or to the one --store names, and their mail lies there and nowhere else.
#  2. A store holds only its own mailboxes [7]: asked directly, it takes mail for
#     its own one and answers 451 for the other store's, which it does not write.
#  3. The text of a mail is in no file of either store [13], also after the
#     requests of a mail program. The same search finds the subject in the index of
#     the mailbox's store: the index is not encrypted.
#  4. One store cannot open the other [11]: the store gates refuse the other
#     server's real gate and agent certificates, sent from that server's mesh
#     address, and a client without a certificate. Edge Dovecot's is served.
#  5. Listeners [12]: from every network of both servers exactly the planned
#     listeners answer, on every address the containers have. Counter-proof
#     (architecture section 5a): a store Dovecot that is also on an ordinary network
#     and listens on every address is found.
#  6. Mail from outside [2, 3, 8, 10, 14]: scripts/two-stores-mail.sh, sourced here.
#  7. The login ports [4, 5], the edge's files [13] and the memory for each session
#     [16]: scripts/two-stores-login.sh, sourced by the file above.
#  8. One user with slow connections does not fill edge Dovecot (pklnx/nuntius#146):
#     scripts/two-stores-slow.sh, sourced here.
#
# A check that something is absent is made only once both servers run the current
# publication, and together with one that finds the same thing where it belongs.
#
# Usage: scripts/two-stores-test.sh, with the images, the database password and the
# edge addresses in the environment (compose.yml, job two-stores). In GitHub Actions
# the script puts the edge addresses on the runner's loopback. Only synthetic
# data; the certificate is for mail.example.org; no mail leaves the machine.
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=nuntius-two COMPOSE_PROFILES=control,edge,store,filter NUNTIUS_SERVER_NAME=mail-one
. scripts/compose-listeners.sh
# With the role filter both gates also have the way to it (pklnx/nuntius#160).
want_listen[edge-gate]+=" tcp:edge-private:7332 tcp:edge-private/6:7332"
want_listen[filter-gate]+=" tcp:mesh:7332 tcp:mesh/6:7332"
. scripts/testdata/store-only/lib.sh
store2() { store_server store-two 41 "$@"; }
stores=(mail-one store-two)

failed=0
pass() { echo "pass 29: $*"; }
fail() {
	echo "FAIL 29: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::test 29: ${*//$'\n'/ | }"
	failed=1
}
die() {
	fail "$*"
	exit 1
}
tmp=$(mktemp -d)
chmod 755 "$tmp"
cleanup() {
	local rc=$?
	set +e
	if [ "$rc" != 0 ]; then
		docker compose ps -a >&2
		store2 ps -a >&2
		docker compose logs --no-log-prefix --tail 40 nuntius agent nuntius-edge edge-postfix edge-dovecot edge-gate filter-gate filter-rspamd control-gate store-gate store-dovecot >&2
		store2 logs --no-log-prefix --tail 40 >&2
	fi
	docker rm -f "$COMPOSE_PROJECT_NAME-slow" >/dev/null 2>&1
	# store-two first: its gate must leave the mesh before mail-one can go. With
	# the counter-proof's file, so that its network goes too.
	store2 -f "$store_only_dir/ordinary.yml" down --volumes --timeout 10 >/dev/null 2>&1 || rc=1
	docker compose down --volumes --timeout 30 >/dev/null 2>&1 || rc=1
	rm -rf "$tmp"
	exit "$rc"
}

image_id='^sha256:[0-9a-f]{64}$'
if [ "${GITHUB_ACTIONS:-}" = true ]; then
	# The verified IDs of the loaded images, never a tag (.claude/rules/docker.md).
	for v in NUNTIUS_IMAGE NUNTIUS_POSTFIX_IMAGE NUNTIUS_UNBOUND_IMAGE NUNTIUS_OLEFY_IMAGE NUNTIUS_DOVECOT_IMAGE; do
		[[ ${!v:-} =~ $image_id ]] || die "$v is '${!v:-}', want a verified image ID"
	done
	sudo=
	[ "$(id -u)" = 0 ] || sudo=sudo
	for a in "${EDGE_IPV4:?}/32" "${EDGE_IPV6:?}/128"; do
		got=$(ip -o addr show dev lo) # not into grep -q, which may end before ip
		grep -qF " ${a%/*}/" <<<"$got" || $sudo ip addr add "$a" dev lo
	done
fi
trap cleanup EXIT

config=$(docker compose config --format json)
config2=$(store2 config --format json)
helper_image=$(docker compose --profile '*' config --format json | jq -r '.services["groupware-memcached"].image')
address() { jq -r --arg s "$2" --arg n "$3" '.services[$s].networks[$n].ipv4_address' <<<"$1"; }
edge=$(address "$config" edge-dovecot edge-private)
random() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
password=$(random)

# ---- signals ---------------------------------------------------------------

# until_ok <seconds> <what> <command...>: repeats the command until it is true.
until_ok() {
	local end=$((SECONDS + $1)) what=$2 from=$SECONDS
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || {
			fail "$what: not within the limit"
			return 1
		}
		sleep 1
	done
	pass "$what (after $((SECONDS - from)) s)"
}
# in_force: control has published every change, and all roles of both servers run
# that publication.
in_force() {
	[ "$(control_sql "SELECT h.published_revision = h.data_revision AND h.generation > 0 AND
			(SELECT count(DISTINCT server_id) FROM agent_status) = 2 AND
			(SELECT count(*) FROM agent_status WHERE role = 'filter') = 1 AND
			(SELECT bool_and(a.healthy AND a.successful_generation = h.generation) FROM agent_status a)
		FROM desired_state_head h" 2>/dev/null)" = t ]
}

# ---- mail --------------------------------------------------------------------

# client <network> <script> <arguments...>: bash in a container on that network;
# the password goes in over stdin, so that no argument holds it.
client() {
	local net=$1
	shift
	timeout 120 docker run --rm -i --pull never --network "$net" --cap-drop ALL --security-opt no-new-privileges:true \
		--user 65534:65534 --read-only --entrypoint bash "$helper_image" -c "$1" _ "${@:2}" <<<"$password" 2>&1 || true
}
# lmtp <network> <host> <mail> <mailbox...>: one LMTP transaction. Prints "RCPT
# <mailbox> <reply>" and, for those that were taken, "DATA <mailbox> <reply>".
# <mail> is a name: it makes the Message-ID, subject_<mail> and text_<mail>. A mail
# named marked-<n> has the mark for the folder Junk.
lmtp() {
	client "$1" 'exec 3<>"/dev/tcp/$1/24" || exit 0; mail=$2; shift 2
		cr=$(printf "\r")
		reply() { while IFS= read -r -t 60 l <&3; do [[ $l =~ ^[0-9]{3}\  ]] && { r=${l%"$cr"}; return; }; done; echo "no answer"; exit 0; }
		say() { printf "%s\r\n" "$1" >&3; reply; }
		reply; say "LHLO probe.example.test"; say "MAIL FROM:<sender@example.test>"
		taken=()
		for m; do say "RCPT TO:<$m@example.test>"; echo "RCPT $m $r"; [[ $r != 250\ * ]] || taken+=("$m"); done
		[ ${#taken[@]} -gt 0 ] || exit 0
		say DATA; [[ $r == 354\ * ]] || { echo "no DATA: $r"; exit 0; }
		[[ $mail != marked-* ]] || printf "X-Nuntius-Junk: yes\r\n" >&3
		printf "%s\r\n" "Message-ID: <$mail@probe.example.test>" "Subject: subject_$mail" "" "text_$mail is the text." . >&3
		for m in "${taken[@]}"; do reply; echo "DATA $m $r"; done' "${@:2}"
}
# deliver <mail> <mailbox>: through edge Dovecot. Tried again only while the
# mailbox itself is not taken (no answer yet, or a temporary refusal): after that
# the mail may be stored, whatever comes back.
deliver() {
	local got end=$((SECONDS + 120))
	while :; do
		got=$(lmtp "${COMPOSE_PROJECT_NAME}_edge-private" "$edge" "$1" "$2")
		! grep -q "^DATA $2 250 2\.0\.0 .*Saved" <<<"$got" || return 0
		if grep -Eq '^RCPT [^ ]+ [25]' <<<"$got" || [ "$SECONDS" -ge "$end" ]; then
			fail "mail $1 for $2: $got"
			return 1
		fi
		sleep 1
	done
}
# imap_once <mailbox> <command...>: a login through edge Dovecot, then the commands.
imap_once() {
	client "${COMPOSE_PROJECT_NAME}_edge-private" 'read -r pw; exec 3<>"/dev/tcp/$1/143" || exit 0; user=$2; shift 2
		cr=$(printf "\r"); n=0; read -r -t 60 l <&3
		for c in "LOGIN $user@example.test $pw" "$@" LOGOUT; do
			n=$((n + 1)); printf "a%s %s\r\n" "$n" "$c" >&3
			while IFS= read -r -t 60 l <&3; do echo "${l%"$cr"}"; [[ $l == "a$n "* ]] && break; done
		done' "$edge" "$@"
}
# imap: the same, but a login that is refused for a temporary reason is tried again.
imap() {
	local got end=$((SECONDS + 120))
	while :; do
		got=$(imap_once "$@")
		if grep -Eq '^a1 (OK|NO \[AUTH)' <<<"$got" || [ "$SECONDS" -ge "$end" ]; then break; fi
		sleep 1
	done
	echo "$got"
}
# on <server> <command...>: in the server's store Dovecot, as its user.
on() {
	local server=$1
	shift
	case $server in
	mail-one) docker compose exec -T -u 61143:61143 store-dovecot "$@" ;;
	store-two) store2 exec -T -u 61143:61143 store-dovecot "$@" ;;
	esac
}
# where <mail>: every "<server> <mailbox>" that holds a mail with that name.
where() {
	local s out
	for s in "${stores[@]}"; do
		out=$(on "$s" doveadm -f tab fetch -A 'user hdr.message-id' mailbox '*' header message-id "<$1@probe.example.test>") || {
			echo "$s: doveadm failed"
			continue
		}
		awk -F '\t' -v s="$s" 'NR > 1 { sub(/@example\.test$/, "", $1); print s, $1 }' <<<"$out"
	done | sort
}
# files: "<server> <mailbox>" per mail file, whether the store knows the mailbox or
# not: doveadm does not look into the directory of one it does not know.
files() {
	local s out
	for s in "${stores[@]}"; do
		out=$(on "$s" find /srv/vmail -type f -path '*/Maildir/*' '(' -path '*/new/*' -o -path '*/cur/*' -o -path '*/tmp/*' ')') || {
			echo "$s: find failed"
			continue
		}
		awk -F / -v s="$s" 'NF { print s, $5 }' <<<"$out"
	done | sort
}
# held <what> <mail> <"server mailbox"...>: the mail is once in each of these and
# nowhere else.
held() {
	local got want
	got=$(where "$2") want=$(printf '%s\n' "${@:3}" | sort)
	[ "$got" = "$want" ] && pass "$1: once and only in [${got//$'\n'/, }]" || fail "$1: in [${got//$'\n'/, }], want [${want//$'\n'/, }]"
}
# lies: the same, and no store holds a file but those of the mails so far.
all=()
lies() {
	local got want
	all+=("${@:3}")
	held "$@"
	got=$(files) want=$(printf '%s\n' "${all[@]}" | sort)
	[ "$got" = "$want" ] || fail "$1: the mail files are of [${got//$'\n'/, }], want [${want//$'\n'/, }]"
}

# ---- the two servers -----------------------------------------------------------

echo "---- 29: two servers"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/gate-probe" ./tools/gate-probe || die "gate-probe"
./nuntius migrate || die "nuntius migrate"
sh scripts/no-signature-update.sh || die "the check for new signatures is not put off"
docker compose up -d --no-build --pull never || die "mail-one does not start"
store2 up -d --no-build --pull never || die "store-two does not start"
# enrol <server> <roles> <address options...>: the operator's commands.
enrol() {
	local server=$1 roles=$2
	shift 2
	(umask 077 && ./nuntius server add "$server" --roles "$roles" >"$tmp/token") || die "server add $server"
	./nuntius server configure "$server" "$@" || die "server configure $server"
	if [ "$server" = mail-one ]; then docker compose exec -T agent nuntius agent token; else store2 exec -T agent nuntius agent token; fi \
		<"$tmp/token" || die "agent token $server"
	rm "$tmp/token"
}
enrol mail-one control,edge,store,filter --store-gate-ipv4 "$(address "$config" store-gate mesh)" --edge-gate-ipv4 "$(address "$config" edge-gate edge-private)" \
	--filter-gate-ipv4 "$(address "$config" filter-gate mesh)"
enrol store-two store --store-gate-ipv4 "$(store_server_gate 41)"
both_active() { [ "$(control_sql "SELECT count(*) FROM stores WHERE state = 'active'" 2>/dev/null)" = 2 ]; }
until_ok 300 "both stores are active" both_active || die "$(./nuntius server list 2>/dev/null)"
docker compose up -d --wait --wait-timeout 300 --no-build --pull never && store2 up -d --wait --wait-timeout 300 --no-build --pull never ||
	die "not every service is healthy"
until_ok 300 "both servers run the current publication" in_force || die "$(./nuntius server list 2>/dev/null)"
./nuntius server list 2>/dev/null
./nuntius group add ci && ./nuntius domain add example.test --group ci || die "group or domain"

echo "---- 29: placement [1]"
# add <mailbox> <quota> <server> <why> [options...]
add() {
	local got
	./nuntius mailbox add "$1@example.test" --quota "$2" "${@:5}" --password-stdin <<<"$password" >/dev/null || die "mailbox add $1"
	got=$(control_sql "SELECT s.gate_name FROM mailboxes m JOIN stores s ON s.id = m.store_id WHERE m.local_part = '$1'")
	[ "$got" = "$3.store.nuntius.internal" ] && pass "$1 with $2 is placed on $3: $4" || fail "$1 with $2 is placed on [$got], want $3: $4"
}
add alice 3GiB mail-one "both stores are empty, the first name"
add bob 1GiB store-two "it is empty"
# By number of mailboxes and by name this would be mail-one.
add carol 1GiB store-two "1 GiB there, 3 GiB on mail-one"
add dave 1GiB mail-one "--store, although store-two has less" --store mail-one.store.nuntius.internal
until_ok 300 "both servers run the publication with the mailboxes" in_force || die "$(./nuntius server list 2>/dev/null)"
for m in "alice mail-one" "bob store-two" "carol store-two" "dave mail-one"; do
	read -r user server <<<"$m"
	if deliver "placed-$user" "$user"; then lies "the mail for $user" "placed-$user" "$server $user"; fi
done

echo "---- 29: a store has only its own mailboxes [7]"
# own <server> <network> <host> <its mailbox> <the other store's>: one
# transaction for both, past the gate.
own() {
	local got mail=own-$1
	got=$(lmtp "$2" "$3" "$mail" "$4" "$5")
	if grep -q "^RCPT $4 250 " <<<"$got" && grep -q "^RCPT $5 451 " <<<"$got" && grep -q "^DATA $4 250 2\.0\.0 .*Saved" <<<"$got"; then
		pass "$1 takes the mail for its own $4 and answers $(grep "^RCPT $5 " <<<"$got")"
	else
		fail "$1, mail for its own $4 and the other store's $5: $got"
	fi
	lies "the mail given to $1 for $4 and $5" "$mail" "$1 $4"
}
own mail-one "${COMPOSE_PROJECT_NAME}_store-private" "$(address "$config" store-dovecot store-private)" alice bob
own store-two "${COMPOSE_PROJECT_NAME}-store-two_store-private" "$(address "$config2" store-dovecot store-private)" bob alice

echo "---- 29: the text of a mail is stored only encrypted [13]"
# holding <server> <word>: the files of that store that contain the word.
holding() {
	local out rc=0
	out=$(on "$1" grep -rlaF -- "$2" /srv/vmail /var/lib/dovecot) || rc=$?
	[ "$rc" -le 1 ] && echo "$out" || echo "grep failed: $out"
}
for m in "alice mail-one" "bob store-two"; do
	read -r user server <<<"$m"
	word=$(random)
	deliver "$word" "$user" || continue
	lies "the mail with a random word for $user" "$word" "$server $user"
	# What a mail program asks for, the preview for its list of mails included.
	got=$(imap "$user" "SELECT INBOX" "FETCH 1:* (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE)" "FETCH 1:* (PREVIEW)" \
		"SEARCH BODY text_$word" "SEARCH TEXT text_$word" "FETCH * BODY.PEEK[]")
	# The mail is the last of three, both searches read its text, and it comes back.
	if [ "$(grep -c '^\* SEARCH 3$' <<<"$got")" = 2 ] && grep -q "^text_$word is the text\.$" <<<"$got" &&
		grep -q "^\* 3 FETCH .*PREVIEW .*text_$word is the text\." <<<"$got"; then
		pass "$user lists, searches and reads the mail, with a preview of its text"
	else
		fail "$user lists, searches and reads the mail, with a preview: $got"
	fi
	for s in "${stores[@]}"; do
		got=$(holding "$s" "text_$word")
		[ -z "$got" ] && pass "$s has the text of the mail for $user in no file" || fail "$s has the text of the mail for $user in: $got"
		got=$(holding "$s" "subject_$word")
		if [ "$s" = "$server" ]; then
			[ -n "$got" ] && ! grep -qv "^/var/lib/dovecot/index/example\.test/$user/" <<<"$got" &&
				pass "the same search finds the subject, in the index: ${got//$'\n'/, }" || fail "$s has the subject in [$got], want the index of $user"
		else
			[ -z "$got" ] || fail "$s has the subject of a mail of the other store in: $got"
		fi
	done
done
for s in "${stores[@]}"; do
	got=$(on "$s" sh -c 'find /srv/vmail -path "*/Maildir/*" -type f \( -path "*/new/*" -o -path "*/cur/*" \) | {
		n=0 plain=0; while read -r f; do n=$((n + 1)); head -c 7 "$f" | grep -q CRYPTED || plain=$((plain + 1)); done; echo "$n $plain"; }')
	[[ $got =~ ^[1-9][0-9]*\ 0$ ]] && pass "each of the ${got% 0} mail files on $s has the encryption header" || fail "mail files on $s and those without the encryption header: $got"
done

echo "---- 29: one store cannot open the other [11]"
# probe <network> <identity volume or -> <gate-probe arguments...>
probe() {
	local net=$1 volume=() out rc=0
	[ "$2" = - ] || volume=(-v "$2:/identity:ro")
	shift 2
	out=$(timeout 300 docker run --rm --pull never --network "$net" --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 \
		--read-only --entrypoint /gate-probe -v "$tmp/gate-probe:/gate-probe:ro" -v "$tmp:/work:ro" "${volume[@]}" "$helper_image" "$@" 2>&1) || rc=$?
	echo "$out"
	return "$rc"
}
gate1=$(docker compose ps -q store-gate) gate2=$(store2 ps -q store-gate) edge_gate=$(docker compose ps -q edge-gate)
identity1=${COMPOSE_PROJECT_NAME}_agent-identity identity2=${COMPOSE_PROJECT_NAME}-store-two_agent-identity
# shut <server> <mesh address> <the other server> <its store gate> <its identity>: in
# the network namespace of the other server's gate, so from its mesh address.
shut() {
	local port kind out
	for port in 7143 7110 7024; do
		out=$(probe "container:$edge_gate" "$identity1" -mode peer -state /identity -server "$1.store.nuntius.internal" -address "$2:$port" -phase edge-dovecot) &&
			pass "$1's gate serves edge Dovecot: $out" || fail "$1's gate does not serve edge Dovecot: $out"
		for kind in none store-gate agent; do
			out=$(probe "container:$4" "$5" -mode peer -state /identity -server "$1.store.nuntius.internal" -address "$2:$port" -phase "$kind") &&
				pass "$1's gate refuses $3 with the certificate $kind: $out" || fail "$1's gate and $3 with the certificate $kind: $out"
		done
	done
}
shut mail-one "$(address "$config" store-gate mesh)" store-two "$gate2" "$identity2"
shut store-two "$(store_server_gate 41)" mail-one "$gate1" "$identity1"

echo "---- 29: listeners [12]"
want_json=$(for s in "${!want_listen[@]}"; do jq -n --arg s "$s" --arg l "${want_listen[$s]}" '{($s): ($l | split(" ") | map(select(. != "")))}'; done | jq -s add)
# rows <config> <container...>: each port of a service on each address its container
# really has. Network is the Docker network that may reach it, or "unplanned": two
# servers have networks of the same Compose name, so that one does not count here.
rows() {
	docker inspect "${@:2}" | jq --argjson want "$want_json" --argjson networks "$(jq .networks <<<"$1")" '
		($networks | with_entries({key: .value.name, value: .key})) as $names | [.[]
		| ($want[.Config.Labels["com.docker.compose.service"]] // []) as $planned
		| ([$planned[] | split(":") | [.[0], .[2]]] | unique) as $ports
		| .NetworkSettings.Networks | to_entries[] | .key as $net
		| ({a: .value.IPAddress, h: .value.IPAddress, f: ""}, {a: .value.GlobalIPv6Address, h: "[\(.value.GlobalIPv6Address)]", f: "/6"})
		| select((.a // "") != "") | . as $addr | $ports[] | "\(.[0]):\($names[$net])\($addr.f):\(.[1])" as $listener
		| {Network: (if any($planned[]; . == $listener) then $net else "unplanned" end),
			Protocol: .[0], Address: "\($addr.h):\(.[1])"}]'
}
# matrix_from <network...>: asks for every row from each of them. Prints a line for
# each answer that is not the planned one; false if there is one.
matrix_from() {
	local net out rc=0 n
	n=$(jq length "$tmp/matrix.json")
	for net; do
		out=$(probe "$net" - -mode matrix -network "$net" -matrix /work/matrix.json) || rc=1
		grep -v 'reachable=\([a-z]*\) want=\1$' <<<"$out" | grep '^network=' || true
		[ "$(grep -c '^network=' <<<"$out")" = "$n" ] || {
			echo "from $net the probe did not ask for all $n listeners: $out"
			rc=1
		}
	done
	return "$rc"
}
# measure: the rows and the networks of both servers' containers.
measure() {
	mapfile -t containers1 < <(docker compose ps -q)
	mapfile -t containers2 < <(store2 ps -q)
	jq -s add <(rows "$config" "${containers1[@]}") <(rows "$config2" "${containers2[@]}") >"$tmp/matrix.json"
	mapfile -t networks < <(docker inspect "${containers1[@]}" "${containers2[@]}" | jq -r '[.[].NetworkSettings.Networks | keys[]] | unique[] | select(. != "none")')
}
measure
want=$(jq -s --argjson want "$want_json" 'map(.services | keys[] | $want[.] // [] | length) | add' <<<"$config $config2")
got=$(jq 'map(select(.Network != "unplanned")) | length' "$tmp/matrix.json")
[ "$got" = "$want" ] && [ "$want" -gt 0 ] && pass "the containers have the addresses of all $want planned listeners" || fail "the containers have the addresses of $got planned listeners, want $want"
if got=$(matrix_from "${networks[@]}"); then
	pass "from ${#networks[@]} networks (${networks[*]}) exactly the planned listeners answer, $(jq length "$tmp/matrix.json") asked"
else
	fail "listeners: $got"
fi

echo "---- 29: counter-proof: store Dovecot on an ordinary network"
store2 -f "$store_only_dir/ordinary.yml" up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-dovecot || die "the counter-proof does not start"
measure
ordinary=${COMPOSE_PROJECT_NAME}-store-two_ordinary
host=$(docker inspect "$(store2 ps -q store-dovecot)" | jq -r --arg n "$ordinary" '.[0].NetworkSettings.Networks[$n].IPAddress')
want=$(for l in ${want_listen[store-dovecot]}; do echo "network=$ordinary listener=tcp/$host:${l##*:} owner=unplanned reachable=true want=false"; done | sort)
# The probe waits only a second for a listener that must not answer, so one lost
# packet hides it. Asked again until it is found: that cannot make it appear.
finds_it() { got=$(matrix_from "$ordinary" | sort) || true; [ "$got" = "$want" ]; }
[ -n "$want" ] || die "no listener of store-dovecot in the table"
until_ok 60 "the listener test finds it: ${want//$'\n'/, }" finds_it || fail "the listener test finds [$got], want [$want]"
store2 up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-dovecot || die "store Dovecot does not come back"

. scripts/two-stores-mail.sh
. scripts/two-stores-slow.sh

echo "---- 29: restarts"
got=$(docker inspect -f '{{.Name}} {{.RestartCount}} {{.State.OOMKilled}}' $(docker compose ps -aq) $(store2 ps -aq) | grep -v ' 0 false$' || true)
[ -z "$got" ] && pass "no container restarted by itself or ran out of memory" || fail "restarted or out of memory: $got"
[ "$failed" = 0 ] && echo "29 passed"
exit "$failed"

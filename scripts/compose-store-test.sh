#!/bin/bash
# Sourced by compose-test.sh: store Dovecot, test 25 (pklnx/nuntius#5), and its
# memory under test 19's load. It uses test 11's fixture (mail key, users,
# master) and compose-gate-test.sh's probe binary.

# The session limits (deploy/store/dovecot/dovecot.conf) and the store gate's
# cap (internal/gate, DefaultMaxConns), which test 19 fills.
gate_store_imap=200 gate_store_pop3=20 gate_store_lmtp=20 gate_store_cap=256

# store_probe <arguments>: gate-probe on store-private.
store_probe() {
	timeout 120 docker run --rm --pull never --network "${project}_store-private" --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65532:65532 --read-only -e STORE_MASTER_PASSWORD="$store_master" \
		--entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" "$helper_image" -mode store -address "$store_addr" "$@"
}

store_checks() {
	local c got want out
	echo '---- test 25: store Dovecot'
	c=$(container store-dovecot)

	# The numbers fit together: each session is one process; all of them and
	# some logins stay below the gate's cap, and the cap below pids_limit.
	got=$(docker exec "$c" sh -c 'for s in imap pop3 lmtp; do doveconf -h "service/$s/process_limit"; done' 2>&1 | xargs)
	want="$gate_store_imap $gate_store_pop3 $gate_store_lmtp"
	[ "$got" = "$want" ] && pass "test 25: process limits of imap, pop3 and lmtp: $got" || fail "test 25: process limits [$got], want [$want]"
	got=$(docker inspect -f '{{.HostConfig.PidsLimit}}' "$c")
	[ "$got" -ge $((gate_store_cap + 100)) ] || fail "test 25: pids_limit $got, want room for $gate_store_cap connections and Dovecot's own processes"

	# R-QUOTA-4XX: a full mailbox is a temporary failure, at RCPT if it is
	# already full. Mail can still be moved to the trash, and only there.
	out=$(store_probe -phase quota 2>&1) && pass "test 25: $out" || fail "test 25: quota: $out"

	# One user, logging in one after another, cannot take all sessions.
	out=$(store_probe -phase users 2>&1) && pass "test 25: $out" || fail "test 25: sessions of one user: $out"

	# The edge logs in as the master user on behalf of the mailbox.
	out=$(store_probe -phase pop3 2>&1) || true
	[[ $out == 'pop3: mails='*'test 11 plain text'* ]] && pass "test 25: POP3 over the master user: ${out:0:160}" ||
		fail "test 25: POP3 over the master user: ${out:0:400}"

	store_index "$c"
	store_packed "$c"
}

# store_index <container>: after everything mail programs ask for, no text of a
# mail is in a file of the store, neither in the index nor in the mail. The
# subject must be found in the index: it may be there, and it shows that this
# search finds what Dovecot caches. One of the two mails is in the folder Junk
# (pklnx/nuntius#162).
store_index() {
	local out want
	out=$(store_probe -phase index 2>&1) && pass "test 25: $out" || { fail "test 25: index: $out"; return; }
	out=$(docker exec "$1" sh -c 'for w in wordstart wordend wordattached wordfrom wordsubject wordfile; do
		echo "$w:$(grep -rlaF "$w" /srv/vmail/example.org/index /var/lib/dovecot 2>&1 | sed "s,.*/,," | sort -u | tr "\n" ",")"; done' 2>&1 | xargs) || true
	want='wordstart: wordend: wordattached: wordfrom:dovecot.index.cache, wordsubject:dovecot.index.cache, wordfile:dovecot.index.cache,'
	[ "$out" = "$want" ] && pass "test 25: in plain text on the store: [$out]" || fail "test 25: in plain text on the store: [$out], want [$want]"
}

# store_packed <container>: mail that another writer stored compressed,
# encrypted or not, reads back like the one stored as today, which is not
# compressed. Then the same mailbox under another key: reads fail, and no file
# changes, so the old key opens everything again.
store_packed() {
	local out want
	out=$(docker exec -i "$1" sh -s 2>&1 <<'SH'
set -u
u=packed@example.org box=/srv/vmail/example.org/packed/Maildir
mail() {
	printf 'Subject: %s\r\nFrom: sender@example.org\r\n\r\n' "$1"
	i=0
	while [ "$i" -lt 500 ]; do printf 'line %s compresses well\r\n' "$i"; i=$((i + 1)); done
}
for m in gz zstd lz4; do
	mail "crypt-$m" | doveadm -o "mail_compress_write_method=$m" save -u "$u" || echo "save crypt-$m failed"
	mail "plain-$m" | doveadm -o "mail_compress_write_method=$m" -o mail_plugins/mail_crypt=no save -u "$u" || echo "save plain-$m failed"
done
mail plain | doveadm -o mail_plugins/mail_crypt=no save -u "$u" || echo "save plain failed"
mail today | doveadm save -u "$u" || echo "save today failed"
size=$(mail today | wc -c)
small=0 full=0
for f in "$box"/*/*,S=*; do
	if [ "$(wc -c <"$f")" -lt $((size / 2)) ]; then small=$((small + 1)); else full=$((full + 1)); fi
done
echo "files compressed=$small uncompressed=$full"
# count <doveadm options>: how many of the 8 mails have the body.
want=$(mail x | sed '1,/^\r*$/d' | tr -d '\r' | md5sum)
count() {
	n=0
	for uid in 1 2 3 4 5 6 7 8; do
		got=$(doveadm "$@" fetch -u "$u" body uid "$uid" 2>/dev/null | sed '1s/^body: *//' | tr -d '\r' | sed '/^\f*$/d' | md5sum)
		[ "$got" != "$want" ] || n=$((n + 1))
	done
	echo "$n"
}
sums() { (cd "$box" && cat cur/* new/* 2>/dev/null | md5sum); }
echo "readable=$(count)"
echo "without mail_compress=$(count -o mail_plugins/mail_compress=no)"
before=$(sums)
umask 077
k=$(mktemp -d)
openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$k/other.pem"
echo "with another key=$(count -o crypt_global_private_key/main/crypt_private_key_file="$k/other.pem")"
rm "$k/other.pem"
rmdir "$k"
[ "$(sums)" = "$before" ] && echo "files unchanged" || echo "files changed"
echo "with the key again=$(count)"
SH
	) || true
	want='files compressed=6 uncompressed=2
readable=8
without mail_compress=2
with another key=4
files unchanged
with the key again=8'
	[ "$out" = "$want" ] && pass "test 25: compressed mail and another key: $(tr '\n' ';' <<<"$out")" ||
		fail "test 25: compressed mail and another key: [$(tr '\n' ';' <<<"$out" | cut -c1-900)], want [$(tr '\n' ';' <<<"$want")]"
}

# store_measure: store Dovecot's cgroup while test 19 holds every session it
# allows. memory.peak also has the page cache of the mail files; anon, kernel
# and sock cannot be reclaimed and must leave a quarter of the limit free.
store_measure() {
	local c cg limit held peak pids oom
	c=$(container store-dovecot)
	cg=/sys/fs/cgroup$(awk -F: '$1=="0"{print $3}' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
	limit=$(docker inspect -f '{{.HostConfig.Memory}}' "$c")
	peak=$($sudo cat "$cg/memory.peak") pids=$($sudo cat "$cg/pids.peak" 2>/dev/null || $sudo cat "$cg/pids.current")
	held=$($sudo awk '$1 ~ /^(anon|kernel|sock|shmem)$/ { n += $2; s = s $1 "=" $2 " " } END { print n, s }' "$cg/memory.stat")
	oom=$($sudo awk '$1 == "oom_kill" { print $2 }' "$cg/memory.events")
	echo "store measurement arch=$(uname -m) imap=$gate_store_imap pop3=$gate_store_pop3 lmtp=$gate_store_lmtp memory.peak=$peak held=$held pids.peak=$pids limit=$limit oom_kill=$oom"
	if [ "${held%% *}" -lt $((limit * 3 / 4)) ] && [ "$oom" = 0 ]; then
		pass "test 25: store Dovecot at its session limits holds $((${held%% *} / 1048576)) of $((limit / 1048576)) MiB, $pids pids, nothing killed"
	else
		fail "test 25: store Dovecot at its session limits holds [$held] of $limit bytes, oom_kill $oom, want less than three quarters and 0"
	fi
}

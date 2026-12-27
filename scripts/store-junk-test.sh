#!/bin/bash
# Sourced by image-test.sh (dovecot): the folder Junk and its Sieve script on the
# store, with the production configuration (pklnx/nuntius#162). What happens to a
# mail when a part of it is missing or broken: it goes to the inbox or waits, it is
# never refused for good, never lost, and never there twice.
#
# Uses fail, pass, created, repo_root, prefix and ref of image-test.sh. One store
# container runs all cases: root in it breaks one thing and puts it right again.

junk_box=/srv/vmail/example.org
junk_dir=/usr/share/dovecot/nuntius
junk_mark='X-Nuntius-Junk: yes'

# junk_store <container> <dovecot.conf>: a store with a mail key and users of its
# own, without an agent.
junk_store() {
	junk_c=$1 junk_seen=0
	created+=("$1")
	docker run -d --name "$1" --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --no-healthcheck --memory 256m --pids-limit 128 \
		--tmpfs /run/nuntius/dovecot-api:uid=61143,gid=61143,mode=0750 --tmpfs /var/lib/nuntius/store-dovecot:uid=61143,gid=61143,mode=0750 \
		--mount "type=bind,src=$2,dst=/etc/dovecot/dovecot.conf,readonly" --mount "type=bind,src=$junk_conf/listen.conf,dst=/etc/dovecot/nuntius-listen.conf,readonly" \
		"$ref" sh -c 'set -e
		cd /var/lib/nuntius/store-dovecot
		openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private.pem
		openssl pkey -in private.pem -pubout -out public.pem
		for user in one home link old; do echo "$user@example.org::61143:61143::::userdb_quota_storage_size=0"; done >users
		echo "full@example.org::61143:61143::::userdb_quota_storage_size=1048576" >>users
		: >master
		printf "crypt_global_public_key_file = %s\ncrypt_global_private_key main {\n  crypt_private_key_file = %s\n}\n" "$PWD/public.pem" "$PWD/private.pem" >nuntius.conf
		exec /usr/local/bin/nuntius-dovecot-start store' >/dev/null
	local i=0
	until docker exec "$1" perl -MIO::Socket::INET -e 'IO::Socket::INET->new("127.0.0.1:24") or exit 1' >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt 300 ] || fail "the store $1 does not start: $(docker logs "$1" 2>&1 | tail -5)"
		sleep 0.1
	done
	junk_log
}

# junk_mail <mailbox> <subject> [<header line>] [<bytes>] [<bytes of the header X-Long>]:
# one mail over LMTP. Prints the step that decided and its reply. \r\n in the
# header line is a line end.
junk_mail() {
	docker exec "$junk_c" perl -MIO::Socket::INET -e '
		my ($to, $subject, $header, $size, $long) = @ARGV;
		$header =~ s/\\r\\n/\r\n/g;
		my $s = IO::Socket::INET->new("127.0.0.1:24") or die "no LMTP\n";
		sub reply { while (my $l = <$s>) { $l =~ s/\r?\n//; return $l if $l =~ /^\d{3} /; } return "closed"; }
		sub say_ { print $s "$_[0]\r\n"; return reply(); }
		reply();
		say_("LHLO probe.example.org");
		say_("MAIL FROM:<sender\@example.org>");
		my $r = say_("RCPT TO:<$to\@example.org>");
		if ($r !~ /^250 /) { print "RCPT $r\n"; exit; }
		say_("DATA");
		print $s "Subject: $subject\r\n", ($header ? "$header\r\n" : "");
		print $s "X-Long: ", ("a" x 900) . "\r\n ", (("a" x 900) . "\r\n ") x int($long / 900), "a\r\n" if $long;
		print $s "\r\n", (("x" x 70) . "\r\n") x (1 + int($size / 72));
		print "DATA ", say_("."), "\n";' "$@"
}

# junk_where <mailbox> <subject>: how often the mail is in the inbox and in Junk.
junk_where() {
	docker exec "$junk_c" sh -c 'for box in INBOX Junk; do echo "$box $(doveadm search -u "$1@example.org" mailbox "$box" header subject "$2" 2>/dev/null | wc -l)"; done' _ "$1" "$2" | xargs
}

# junk_root <script>: breaks or repairs something as root, who owns the image's files.
junk_root() { docker exec -u 0:0 "$junk_c" sh -euc "$1"; }

# junk_log: puts the log since the last call into $junk_new. The LMTP process says at
# the end of each connection that it is over, after everything else about the mail.
junk_log() {
	local all i=0
	until all=$(docker logs "$junk_c" 2>&1) && tail -n +$((junk_seen + 1)) <<<"$all" | grep -q 'lmtp.* Disconnect from '; do
		i=$((i + 1))
		[ "$i" -lt 300 ] || fail "the log has no end of the LMTP connection"
		sleep 0.1
	done
	junk_new=$(tail -n +$((junk_seen + 1)) <<<"$all")
	junk_seen=$(wc -l <<<"$all")
}

# junk_case <name> <mailbox> <header> <reply> <where> [<text in the log>]: one mail.
# Without the last word the log must have no error and no warning. With junk_again=1
# it is the mail of the case before once more, as the edge tries it again.
junk_n=0 junk_again=0 junk_size=100 junk_long=0
junk_case() {
	local got where subject
	[ "$junk_again" = 1 ] || junk_n=$((junk_n + 1))
	subject=case-$junk_n
	got=$(junk_mail "$2" "$subject" "$3" "$junk_size" "$junk_long")
	[[ $got == "DATA $4"* ]] || fail "Junk, $1: the store answers [$got], want $4"
	where=$(junk_where "$2" "$subject")
	[ "$where" = "$5" ] || fail "Junk, $1: the mail is in [$where], want [$5]"
	junk_log
	if [ -n "${6:-}" ]; then
		grep -qF -- "$6" <<<"$junk_new" || fail "Junk, $1: the log has no [$6]: $junk_new"
	elif grep -iE 'error|warning|panic|fatal' <<<"$junk_new"; then
		fail "Junk, $1: the log has an error"
	fi
	pass "Junk, $1: ${got#DATA } [$where]"
}

# junk_list <mailbox>: the folders as a mail program sees them.
junk_list() {
	docker exec "$junk_c" sh -c 'printf "a LIST \"\" \"*\" RETURN (SPECIAL-USE SUBSCRIBED)\r\nb LOGOUT\r\n" | timeout 10 doveadm exec imap -u "$1@example.org"' _ "$1" 2>/dev/null |
		sed -n 's/^\* LIST //p' | tr -d '\r' | sort | paste -sd ';' -
}

junk_matrix() {
	local got want ext in='INBOX 1 Junk 0' junk='INBOX 0 Junk 1' none='INBOX 0 Junk 0'
	local ok='250 2.0.0 ' unsaved="junk.svbin: save: failed to create temporary file"
	junk_conf=$(mktemp -d)
	chmod 755 "$junk_conf"
	echo 'listen = 127.0.0.1' >"$junk_conf/listen.conf"
	chmod 644 "$junk_conf/listen.conf"
	junk_store "$prefix-junk" "$repo_root/deploy/store/dovecot/dovecot.conf"

	# The log stays empty of errors: Dovecot uses the compiled script of the image.
	junk_case 'a marked mail' one "$junk_mark" "$ok" "$junk"
	junk_case 'a mail without the mark' one '' "$ok" "$in"
	junk_case 'another value' one 'X-Nuntius-Junk: no' "$ok" "$in"
	junk_case 'the mark after a line with another value' one 'X-Nuntius-Junk: no\r\nx-nuntius-junk : YES' "$ok" "$junk"

	# The folder, in a new mailbox and in one from 0.2.0, which had no Junk.
	docker exec "$junk_c" sh -euc 'sed "/mailbox \"Junk\" {/,/}/d" /etc/dovecot/dovecot.conf >/run/dovecot/old.conf
		doveadm -c /run/dovecot/old.conf mailbox create -u old@example.org -s Work
		printf "Subject: before\r\n\r\ntext\r\n" | doveadm -c /run/dovecot/old.conf save -u old@example.org -m Work
		[ "$(doveadm -c /run/dovecot/old.conf mailbox list -u old@example.org | sort | xargs)" = "INBOX Work" ]' || fail 'the mailbox of 0.2.0'
	got=$(junk_list one) want='() "." INBOX;(\Subscribed \Junk) "." Junk'
	[ "$got" = "$want" ] || fail "folders of a new mailbox: [$got], want [$want]"
	pass "folders of a new mailbox: $got"
	got=$(junk_list old) want+=';(\Subscribed) "." Work'
	[ "$got" = "$want" ] || fail "folders of a mailbox from 0.2.0: [$got], want [$want]"
	[ "$(docker exec "$junk_c" doveadm search -u old@example.org mailbox Work header subject before | wc -l)" -eq 1 ] || fail 'the mail from 0.2.0 is gone'
	pass "folders of a mailbox from 0.2.0: $got"
	junk_case 'a marked mail to a mailbox from 0.2.0' old "$junk_mark" "$ok" "$junk"
	docker exec "$junk_c" doveadm mailbox delete -u one@example.org Junk
	junk_case 'the folder was deleted' one "$junk_mark" "$ok" "$junk"
	# Larger than the room above the limit (quota_storage_grace).
	junk_size=12000000
	junk_case 'a marked mail to a full mailbox' full "$junk_mark" '452 4.2.2 ' "$none" 'Quota exceeded'
	junk_size=100

	# Scripts in the home, as another server may have left them. The mails have no
	# mark: after fileinto a script of the user would not run anyway.
	docker exec "$junk_c" sh -euc 'cd "$1" && mkdir -p home link/sieve && echo "discard;" | tee home/.dovecot.sieve >link/sieve/user.sieve
		ln -s sieve/user.sieve link/.dovecot.sieve' _ "$junk_box"
	junk_case 'a script in the home' home '' "$ok" "$in"
	junk_case 'a script in the home, as a link into sieve/' link '' "$ok" "$in"
	for ext in vacation reject enotify include editheader vnd.dovecot.pipe; do
		got=$(docker exec "$junk_c" sh -c 'echo "require \"$1\";" >/tmp/x.sieve; sievec /tmp/x.sieve /tmp/x.svbin 2>&1' _ "$ext") && fail "a script with $ext compiles"
		[[ $got == *"unknown Sieve capability '$ext'"* ]] || fail "a script with $ext: $got"
	done
	pass 'a script can use nothing but fileinto'

	# One part broken after the other.
	junk_root "cp -p $junk_dir/junk.* /tmp/; rm $junk_dir/junk.sieve"
	junk_case 'no script' one "$junk_mark" "$ok" "$in"
	junk_root "echo 'if header' >$junk_dir/junk.sieve"
	junk_case 'an error in the script' one "$junk_mark" "$ok" "$in" 'Failed to compile script'
	# Not refused by the compiler, but when it runs.
	junk_root "echo 'redirect \"other@example.org\";' >$junk_dir/junk.sieve"
	junk_case 'a script with redirect' one "$junk_mark" "$ok" "$in" 'local policy prohibits the use of a redirect action'
	junk_root "p=\$(printf '%0800d' 0 | tr 0 a); { echo 'require \"fileinto\";'; yes \"if header :contains \\\"X-Long\\\" \\\"\${p}b\\\" { fileinto \\\"Junk\\\"; }\" | head -n 1000; } >$junk_dir/junk.sieve"
	junk_long=600000
	# Without the setting the default of 30 s ends the script too, only later.
	got=$(docker exec "$junk_c" doveconf -h sieve_max_cpu_time)
	[ "$got" = '5s' ] || fail "a script may run for [$got], want [5s]"
	junk_case 'a script that takes too long' one "$junk_mark" "$ok" "$in" 'execution exceeded CPU time limit'
	junk_long=0
	junk_root "cp -p /tmp/junk.sieve $junk_dir/; rm $junk_dir/junk.svbin"
	junk_case 'no compiled script' one "$junk_mark" "$ok" "$junk" "$unsaved"
	junk_root "head -c 60 /tmp/junk.svbin >$junk_dir/junk.svbin"
	junk_case 'a damaged compiled script' one "$junk_mark" "$ok" "$junk" 'binary is corrupt'
	junk_root "cp -p /tmp/junk.svbin $junk_dir/; touch $junk_dir/junk.sieve"
	junk_case 'a compiled script older than the script' one "$junk_mark" "$ok" "$junk" "$unsaved"
	junk_root "cp -p /tmp/junk.sieve $junk_dir/; chmod 600 $junk_dir/junk.sieve"
	junk_case 'only the compiled script is readable' one "$junk_mark" "$ok" "$junk"
	junk_root "chmod 600 $junk_dir/junk.svbin"
	junk_case 'neither is readable' one "$junk_mark" "$ok" "$in" 'Permission denied'
	junk_root "chmod 644 $junk_dir/junk.*; chmod 700 $junk_dir"
	junk_case 'the directory is not readable' one "$junk_mark" '451 4.2.0 ' "$none" 'Permission denied'
	junk_root "chmod 755 $junk_dir"
	junk_again=1
	junk_case 'the same mail after the repair' one "$junk_mark" "$ok" "$junk"
	junk_again=0
	docker exec "$junk_c" chmod 0 "$junk_box/one/Maildir/.Junk"
	junk_case 'the folder cannot be opened' one "$junk_mark" '451 4.2.0 ' "$none" "failed to store into mailbox 'Junk'"
	junk_case 'meanwhile a mail without the mark' one '' "$ok" "$in"
	docker exec "$junk_c" chmod 700 "$junk_box/one/Maildir/.Junk"
	junk_n=$((junk_n - 1)) junk_again=1
	junk_case 'the marked mail after the repair' one "$junk_mark" "$ok" "$junk"
	junk_again=0
	docker rm -f -v "$junk_c" >/dev/null
	rm -r "$junk_conf"
}

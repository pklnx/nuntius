#!/usr/bin/env bash
# Sourced by agent-enrol-test.sh, two-stores-test.sh and update-test.sh: a synthetic certificate for
# the mail name mail.example.org, and a mail program that comes from outside to the
# published ports 465, 587, 993 and 995, with TLS and the certificate checked. Needs
# $tmp (a folder), EDGE_IPV4 and die.

# The product refuses names under .test, so this one is under example.org.
cat >"$tmp/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:mail.example.org
EOF
# certificate <file> <subject> <section> [option...]: a new key and its certificate.
certificate() {
	local file=$tmp/$1 subject=$2 section=$3
	shift 3
	(umask 077 && openssl req -x509 -config "$tmp/openssl.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-days 90 -subj "/CN=$subject" -extensions "$section" -keyout "$file.key" -out "$file.pem" "$@") 2>"$tmp/openssl.log" ||
		die "openssl: $(<"$tmp/openssl.log")"
}
new_certificate() { # <file>
	certificate "$1" "synthetic mail" leaf -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key"
	cat "$tmp/ca.pem" >>"$tmp/$1.pem"
	grep -v -- ----- "$tmp/$1.key" >>"$tmp/key-lines"
}
# tls_to <port>: stdin and stdout over TLS to the published port, with the
# certificate checked.
tls_to() {
	local starttls=()
	[ "$1" != 587 ] || starttls=(-starttls smtp)
	timeout 60 openssl s_client -quiet -connect "${EDGE_IPV4:?}:$1" "${starttls[@]}" \
		-servername mail.example.org -verify_hostname mail.example.org -verify_return_error -CAfile "$tmp/ca.pem" || true
}
# program <port> <line...>: IMAP or POP3. All lines go out at once; the last one
# must end the session.
program() { printf '%s\r\n' "${@:2}" | tls_to "$1" 2>&1; }
# submit <port> <line...>: SMTP. Each line waits for the reply to the one before,
# because Postfix refuses a client that does not (554) and logs what it sent. So the
# messages of openssl must stay apart: one looks like a reply.
submit() {
	local port=$1 c l
	shift
	coproc TLS { tls_to "$port" 2>"$tmp/openssl.log"; }
	# openssl reads the greeting of 587 itself.
	[ "$port" = 587 ] || set -- "" "$@"
	for c in "$@"; do
		[ -z "$c" ] || printf '%s\r\n' "$c" >&"${TLS[1]}"
		while IFS= read -r l <&"${TLS[0]}"; do echo "${l%$'\r'}"; [[ $l =~ ^[0-9]{3}\  ]] && continue 2; done
		return 0
	done
}
plain() { printf '\0%s\0%s' "$1" "$2" | base64 | tr -d '\n'; } # <mailbox> <password>, for AUTH PLAIN

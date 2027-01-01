#!/bin/sh
# Test 15 (#27): scripts/release-bundle.sh with fixed fake digests. Needs
# docker compose (config only: no daemon, no network), jq, tar and
# sha256sum.
set -eu

for c in docker jq tar sha256sum; do
	command -v "$c" > /dev/null || {
		echo "release-bundle-test: $c is required" >&2
		exit 1
	}
done

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
bundle=$here/release-bundle.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0 passed=0
names="nuntius nuntius-postfix nuntius-unbound nuntius-olefy nuntius-sogo nuntius-dovecot"

fail() {
	echo "FAIL $1: $2"
	failed=$((failed + 1))
}
pass() { passed=$((passed + 1)); }

# digest NAME: a fixed fake digest per name.
digest() {
	case $1 in
	nuntius) d=1 ;; nuntius-postfix) d=2 ;; nuntius-unbound) d=3 ;; nuntius-olefy) d=4 ;; nuntius-sogo) d=5 ;; nuntius-dovecot) d=6 ;;
	esac
	printf 'sha256:%064d\n' "$d"
}
digests=$tmp/digests.txt
for n in $names; do
	echo "$n $(digest "$n")"
done > "$digests"
echo "# Sources of Nuntius 99.0.0" > "$tmp/SOURCES.md"

# compose_config DIR ARGS...: docker compose config of an extracted bundle,
# every profile on, no daemon needed.
compose_config() {
	d=$1
	shift
	COMPOSE_PROFILES=control,edge,acme,store,filter,groupware NUNTIUS_POSTGRES_PASSWORD=x \
		docker compose --project-directory "$d" -f "$d/docker-compose.yml" --env-file "$d/.env.example" config "$@"
}

# --- a bundle of 99.0.0 -----------------------------------------------------

out=$tmp/dist
# Input order is immaterial; images.txt uses the documented canonical order.
sort -r "$digests" > "$tmp/shuffled.txt"
if sh "$bundle" 99.0.0 "$out" "$tmp/shuffled.txt" "$tmp/SOURCES.md" > "$tmp/log" 2>&1; then
	pass
else
	fail "bundle 99.0.0" "$(cat "$tmp/log")"
fi
tarball=$out/nuntius-99.0.0.tar.gz
mkdir "$tmp/x"
tar -xzf "$tarball" -C "$tmp/x"
b=$tmp/x/nuntius

# Every own image by digest, every upstream image unchanged.
images=$(compose_config "$b" --images | sort -u)
for n in $names; do
	case $images in
	*"ghcr.io/pklnx/$n:99.0.0@$(digest "$n")"*) pass ;;
	*) fail "image $n" "not pinned: $images" ;;
	esac
done
upstream=$(COMPOSE_PROFILES=control,edge,acme,store,filter,groupware NUNTIUS_POSTGRES_PASSWORD=x \
	docker compose --project-directory "$repo" -f "$repo/docker-compose.yml" --env-file "$repo/.env.example" config --images | grep '@sha256:' | sort -u)
own=$(printf '%s\n' "$images" | grep -c '^ghcr.io/pklnx/nuntius')
if [ "$(printf '%s\n' "$images" | grep -v '^ghcr.io/pklnx/nuntius' | sort -u)" = "$upstream" ] && [ "$own" -eq 6 ]; then
	pass
else
	fail "upstream images" "bundle: $images; repository: $upstream"
fi
if [ "$(compose_config "$b" --format json | jq '[.services[] | select(has("build"))] | length')" = 0 ]; then
	pass
else
	fail "no build" "a service has build"
fi
# The override variable stays: a verified local ID replaces the default.
if NUNTIUS_POSTFIX_IMAGE=sha256:abc compose_config "$b" --images | grep -qx 'sha256:abc'; then
	pass
else
	fail "override" "NUNTIUS_POSTFIX_IMAGE does not replace the image"
fi

# All six artifacts are recorded, and the three Dovecot consumers run this
# release's nuntius-dovecot (pklnx/nuntius#38); no vendor Dovecot is left.
if cmp -s "$b/images.txt" "$digests"; then pass; else fail "artifact inventory" "images.txt differs from the six exact index digests"; fi
for service in edge-addresses edge-dovecot store-dovecot; do
	if [ "$(compose_config "$b" --format json | jq -r --arg s "$service" '.services[$s].image')" = "ghcr.io/pklnx/nuntius-dovecot:99.0.0@$(digest nuntius-dovecot)" ]; then pass; else fail "nuntius-dovecot $service" "not this release's nuntius-dovecot"; fi
done
if printf '%s\n' "$images" | grep -v '^ghcr.io/pklnx/' | grep -qi dovecot; then fail "vendor Dovecot" "$images"; else pass; fi
if NUNTIUS_DOVECOT_IMAGE=sha256:abc compose_config "$b" --images | grep -qx 'sha256:abc'; then
	pass
else
	fail "override" "NUNTIUS_DOVECOT_IMAGE does not replace the image"
fi

# The exact file list, owner 0/0, nuntius executable, SHA256SUMS.
want_files=$(
	cd "$repo"
	echo nuntius
	for f in .env.example LICENSE NOTICE README.txt SOURCES.md docker-compose.yml images.txt nuntius; do
		echo "nuntius/$f"
	done
	find deploy | sed 's|^|nuntius/|'
)
want_files=$(printf '%s\n' "$want_files" | sort)
got_files=$(tar -tzf "$tarball" | sed 's|/$||' | sort)
if [ "$got_files" = "$want_files" ]; then
	pass
else
	fail "file list" "got:
$got_files
want:
$want_files"
fi
if tar -tvzf "$tarball" | awk '{ print $2 }' | grep -vqx '0/0'; then
	fail "owner" "$(tar -tvzf "$tarball" | awk '{ print $2 }' | sort -u)"
else
	pass
fi
if [ -x "$b/deploy/filter/rspamd/nuntius-teach" ]; then pass; else fail "nuntius-teach" "not executable"; fi
if [ -x "$b/nuntius" ] && cmp -s "$b/nuntius" "$repo/nuntius"; then pass; else fail "nuntius" "not executable or changed"; fi
for f in LICENSE NOTICE; do
	if cmp -s "$b/$f" "$repo/$f"; then pass; else fail "$f" "missing or changed in the bundle"; fi
done
grep -q 'PolyForm Strict License 1.0.0' "$b/README.txt" && pass || fail "README" "no licence line"
if (cd "$out" && sha256sum -c SHA256SUMS > /dev/null); then pass; else fail "SHA256SUMS" "does not match"; fi
for f in .env.example docker-compose.yml; do
	if grep -q 'NUNTIUS_REGISTRY\|NUNTIUS_VERSION' "$b/$f"; then fail "$f" "names NUNTIUS_REGISTRY or NUNTIUS_VERSION"; else pass; fi
done
grep -q '^# Nuntius 99.0.0: https://github.com/pklnx/nuntius/releases/tag/v99.0.0$' "$b/docker-compose.yml" && pass || fail "header" "no version line"
grep -q 'nothing here builds or pulls them' "$b/docker-compose.yml" && fail "header" "still says nothing pulls" || pass
grep -q 'Docker Engine 28 or later' "$b/README.txt" && pass || fail "README" "no Docker Engine 28"
grep -q '^  (umask 077; ./nuntius secrets export < passphrase > nuntius-export)$' "$b/README.txt" && pass || fail "README" "no key export"
grep -q '^https://github.com/pklnx/nuntius/blob/v99.0.0/docs/operations/tls.md$' "$b/README.txt" && pass || fail "README" "no link to the certificate"
first=$(sed '/^Upgrade: /,$d' "$b/README.txt" | tr '\n' ' ')
case $first in
*"tls.md "*"/v99.0.0/docs/operations/mail.md#the-first-domain-and-mailbox "*"./nuntius ban allow <network>"*"/v99.0.0/docs/operations/mail.md#before-you-send "*) pass ;;
*) fail "README" "the first start does not end with the first mailbox, the allowed network and sending: $first" ;;
esac
grep -q '^  # https://github.com/pklnx/nuntius/blob/v99.0.0/docs/operations/mail.md#without-ipv6$' "$b/README.txt" && pass || fail "README" "no step for a server without IPv6"
# .env holds the database password: only its owner can read it.
grep -q '^  install -m 600 \.env\.example \.env ' "$b/README.txt" && grep -q '^  chmod 600 \.env ' "$b/README.txt" && pass || fail "README" ".env is not made readable for its owner only"
# An update that renames a network needs it.
grep -q '^  docker compose down ' "$b/README.txt" && pass || fail "README" "no docker compose down before the update's up"
# Before the update's up stand, in this order: the check of the new network, the
# look for own changes and at the waiting mail (what is older than 7 days is tried again,
# or the update deletes it), the new files, the pull, both firewall
# files, the role filter with its address (without that all mail waits), and the network
# that is never banned. After it: the filter is ready, and one try of all waiting mail.
upgrade=$(sed -n '/^Upgrade: /,$p' "$b/README.txt" | tr '\n' ' ')
case $upgrade in
*"networks 10 and 11"*"diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft"*"on an edge, look"*"postqueue -p"*"first remove the reason that stands under it"*"postqueue -f"*"Then extract"*"docker compose pull"*"deploy/edge/egress.nft"*"deploy/filter/egress.nft"*"./nuntius migrate"*"server roles mail-one --add filter"*"server configure mail-one --filter-gate-ipv4"*"./nuntius ban allow <network>"*"docker compose up -d --no-build"*"logs filter-gate edge-gate | grep -E 'listening listener=(milter|filter)'"*"on an edge: about a minute after"*"healthy"*"postqueue -f"*) pass ;;
*) fail "README" "the upgrade does not name the networks, both firewall files, the role filter, the allowed network and the waiting mail in order: $upgrade" ;;
esac
grep -q '^https://github.com/pklnx/nuntius/blob/v99.0.0/docs/operations/mail.md#update-from-020$' "$b/README.txt" && pass || fail "README" "no link to the update of the firewall files"
grep -q 'for trying out' "$b/README.txt" && fail "README" "99.0.0 is not 0.x" || pass
# GitHub links a bare #N in release texts to an unrelated issue.
grep -Eq '(^|[^&[:alnum:]_/])#[0-9]' "$b/README.txt" && fail "README" "has a bare issue number: $(grep -En '(^|[^&[:alnum:]_/])#[0-9]' "$b/README.txt")" || pass
# The placeholders stay documentation values.
grep -q '^EDGE_IPV4=192.0.2.10$' "$b/.env.example" && pass || fail ".env.example" "edge placeholder changed"

# A 0.x bundle carries the 0.x notes.
if sh "$bundle" 0.1.0 "$tmp/dist0" "$digests" > "$tmp/log" 2>&1; then
	r=$(tar -xzOf "$tmp/dist0/nuntius-0.1.0.tar.gz" nuntius/README.txt)
	case $r in
	*"does not replace a mail server"*) fail "0.x README" "has the sentence of 0.2.x" ;;
	*"\`latest\` follows every 0.x release"*"0.1.0 is for trying out. It can do the daily mail of a small company."*) pass ;;
	*) fail "0.x README" "$r" ;;
	esac
	tar -tzf "$tmp/dist0/nuntius-0.1.0.tar.gz" | grep -q SOURCES.md && fail "no SOURCES.md" "listed" || pass
else
	fail "bundle 0.1.0" "$(cat "$tmp/log")"
fi

# --- refused inputs -----------------------------------------------------------

# refused NAME ARGS...: the script exits 2 and writes no tarball.
refused() {
	name=$1
	shift
	rm -rf "$tmp/r"
	set +e
	sh "$bundle" "$@" > "$tmp/log" 2>&1
	rc=$?
	set -e
	if [ "$rc" -ne 2 ] || ls "$tmp/r"/*.tar.gz > /dev/null 2>&1; then
		fail "$name" "exit $rc, want 2: $(cat "$tmp/log")"
	else
		pass
	fi
}
grep -v '^nuntius-olefy ' "$digests" > "$tmp/missing.txt"
{ cat "$digests"; echo "nuntius-other $(digest nuntius)"; } > "$tmp/unknown.txt"
{ cat "$digests"; echo "nuntius $(digest nuntius-sogo)"; } > "$tmp/twice.txt"
sed 's/^nuntius-sogo .*/nuntius-sogo sha256:abc/' "$digests" > "$tmp/short.txt"
refused "missing digest" 99.0.0 "$tmp/r" "$tmp/missing.txt"
grep -v '^nuntius-dovecot ' "$digests" > "$tmp/missing-dovecot.txt"
refused "missing nuntius-dovecot digest" 99.0.0 "$tmp/r" "$tmp/missing-dovecot.txt"
refused "unknown name" 99.0.0 "$tmp/r" "$tmp/unknown.txt"
refused "a name twice" 99.0.0 "$tmp/r" "$tmp/twice.txt"
refused "malformed digest" 99.0.0 "$tmp/r" "$tmp/short.txt"
for v in 1.0 v1.0.0 01.0.0 1.0.0-rc1; do
	refused "version $v" "$v" "$tmp/r" "$digests"
done
refused "version with a newline" "1.0.0
x" "$tmp/r" "$digests"
refused "no digests file" 99.0.0 "$tmp/r" "$tmp/none.txt"
refused "usage" 99.0.0 "$tmp/r"

# --- counter-proofs: a leftover build or an own image without a digest ----

# source NAME: a copy of the repository's bundle inputs to change.
source_copy() {
	s=$tmp/src-$1
	mkdir -p "$s"
	cp -R "$repo/deploy" "$s/deploy"
	cp -p "$repo/nuntius" "$repo/.env.example" "$repo/docker-compose.yml" "$repo/LICENSE" "$repo/NOTICE" "$s/"
	echo "$s"
}
s=$(source_copy build)
# A build: deeper than a service's own keys is not a build section the
# rewrite drops; the final check must catch it.
printf '  extra:\n    image: postgres:18.6-trixie@sha256:%064d\n    x-nested:\n      build: { context: x }\n' 0 >> "$s/docker-compose.yml"
if NUNTIUS_BUNDLE_SOURCE=$s sh "$bundle" 99.0.0 "$tmp/c1" "$digests" > "$tmp/log" 2>&1; then
	fail "counter-proof: leftover build" "accepted"
else
	grep -q 'still has a build:' "$tmp/log" && pass || fail "counter-proof: leftover build" "$(cat "$tmp/log")"
fi
s=$(source_copy digest)
sed 's|\${NUNTIUS_OLEFY_IMAGE:-\${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/nuntius-olefy:\${NUNTIUS_VERSION:-dev}}|${NUNTIUS_OLEFY_IMAGE:-ghcr.io/pklnx/nuntius-olefy:latest}|' "$repo/docker-compose.yml" > "$s/docker-compose.yml"
if NUNTIUS_BUNDLE_SOURCE=$s sh "$bundle" 99.0.0 "$tmp/c2" "$digests" > "$tmp/log" 2>&1; then
	fail "counter-proof: own image without a digest" "accepted"
else
	grep -q 'has no pinned nuntius-olefy' "$tmp/log" && pass || fail "counter-proof: own image without a digest" "$(cat "$tmp/log")"
fi

# Each Dovecot consumer must run this release's nuntius-dovecot: a vendor
# image (pinned by digest, so the other checks pass it) or an unpinned
# nuntius-dovecot in any one of them is refused, as is a vendor Dovecot in
# another service. Alter the real input, without a Docker runtime.
vendor=dovecot/dovecot:2.4.5@sha256:43c14def08a57f25107593cbcf64a0a6fbae84a7b9de7aa038513c9b21e91914
for service in edge-addresses edge-dovecot store-dovecot; do
	for image in "$vendor" '${NUNTIUS_DOVECOT_IMAGE:-ghcr.io/pklnx/nuntius-dovecot:latest}'; do
		s=$(source_copy "$service")
		awk -v service="$service" -v image="$image" '
			$0 == "  " service ":" { change = 1 }
			change && /^    image:/ { $0 = "    image: " image; change = 0 }
			change && /^    build:/ { skip = 1; next }
			skip && /^      / { next }
			{ skip = 0; print }
		' "$repo/docker-compose.yml" > "$s/docker-compose.yml"
		if NUNTIUS_BUNDLE_SOURCE=$s sh "$bundle" 99.0.0 "$tmp/guard-$service" "$digests" > "$tmp/log" 2>&1; then
			fail "nuntius-dovecot guard $service" "accepted $image"
		else
			grep -q "must run this release's nuntius-dovecot" "$tmp/log" && pass || fail "nuntius-dovecot guard $service" "$(cat "$tmp/log")"
		fi
	done
done
s=$(source_copy other)
printf '  extra:\n    image: %s\n' "$vendor" >> "$s/docker-compose.yml"
if NUNTIUS_BUNDLE_SOURCE=$s sh "$bundle" 99.0.0 "$tmp/guard-other" "$digests" > "$tmp/log" 2>&1; then
	fail "nuntius-dovecot guard: vendor in another service" "accepted"
else
	grep -q "must run this release's nuntius-dovecot" "$tmp/log" && pass || fail "nuntius-dovecot guard: vendor in another service" "$(cat "$tmp/log")"
fi

# --- release-notes.sh (also test 15) ---------------------------------------

notes=$here/release-notes.sh
lic=$tmp/licences.txt
for n in $names; do
	echo "$n LicenseRef-PolyForm-Strict-1.0.0 AND GPL-2.0-or-later"
done > "$lic"
# NUNTIUS_PREVIOUS_RELEASE_FILE: no .github/previous-release, as in a
# repository with a release tag.
none=$tmp/no-previous-release
if out=$(NUNTIUS_PREVIOUS_RELEASE_FILE=$none sh "$notes" 0.2.0 0.1.0 "$digests" "$lic" 2>&1); then
	contains() {
		case $out in
		*"$2"*) pass ;;
		*) fail "notes: $1" "'$2' missing" ;;
		esac
	}
	contains "nuntius-dovecot image row" "| \`ghcr.io/pklnx/nuntius-dovecot\` | \`0.2.0\`, \`latest\` | \`$(digest nuntius-dovecot)\` | linux/amd64, linux/arm64 |"
	contains "Dovecot from source" "built from source"
	contains "image row" "| \`ghcr.io/pklnx/nuntius-postfix\` | \`0.2.0\`, \`latest\` | \`$(digest nuntius-postfix)\` | linux/amd64, linux/arm64 |"
	contains "0.2.x text" "**Nuntius 0.2.0 is for trying out. It does not replace a mail server yet.**"
	contains "no outbound mail" "**It sends no mail to the Internet** (planned for 0.3.0)"
	contains "no filter" "**It has no spam or virus filter**"
	contains "index in plain text" "The index of the stored mail (senders, recipients, subjects, names of attachments) and"
	contains "queue in plain text" "mail that waits for delivery (its whole text, for up to 30 days) are in plain text"
	contains "lost after 30 days" "a sender elsewhere is not told when a mail that arrived here cannot be put into a mailbox and is deleted after 30 days"
	contains "key export" "**Export the keys** with \`./nuntius secrets export\`"
	contains "certificate" "Without one no mail program can log in."
	contains "no deletion" "It cannot delete a mailbox or an alias."
	contains "link to this version's docs" "(https://github.com/pklnx/nuntius/blob/v0.2.0/docs/operations/mail.md#what-is-encrypted-and-what-is-not)"
	contains "latest before 1.0" "can include breaking changes**: pin \`0.2.0\` or a digest"
	contains "Docker 28" "Docker Engine 28 or later"
	contains "upgrade" "Upgrade from 0.1.0"
	contains "private .env" "\`install -m 600 .env.example .env\`, fill it in"
	contains "provenance" "gh attestation verify oci://ghcr.io/pklnx/nuntius-postfix:0.2.0 --owner pklnx"
	contains "SBOM" "--predicate-type https://spdx.dev/Document/v2.3"
	contains "licences" "| \`ghcr.io/pklnx/nuntius-sogo\` | \`LicenseRef-PolyForm-Strict-1.0.0 AND GPL-2.0-or-later\` |"
	contains "SOURCES.md" "(https://github.com/pklnx/nuntius/releases/download/v0.2.0/SOURCES.md)"
	contains "attribution" "Mechanical snail from Nov 18th 2013 https://stackoverflow.com/a/20260030/4405656"
	if printf '%s\n' "$out" | grep -Eq '(^|[^&[:alnum:]_/])#[0-9]'; then
		fail "notes: issue number" "$(printf '%s\n' "$out" | grep -En '(^|[^&[:alnum:]_/])#[0-9]')"
	else
		pass
	fi
else
	fail "notes 0.2.0" "$out"
fi

# 0.3.x: what it can do now, and nothing that was true only for 0.2.x.
if out=$(NUNTIUS_PREVIOUS_RELEASE_FILE=$none sh "$notes" 0.3.0 0.2.0 "$digests" "$lic" 2>&1); then
	contains "0.3.x text" "**Nuntius 0.3.0 is for trying out.** It can now do the daily mail of a small company."
	contains "sending" "**sends mail to other servers**"
	contains "sending is off" "off for each domain until you [switch it on](https://github.com/pklnx/nuntius/blob/v0.3.0/docs/operations/mail.md#before-you-send)"
	contains "learning" "Until it knows about 200 spam mails and 200 normal mails"
	contains "block lists" "**It asks no block list** until you"
	contains "refused mail" "for up to 30 days, if the mail has at most 25 MiB and there is room"
	contains "forwarding" "lead to an address at another server"
	contains "plain text" "(its whole text, for up to 7 days) are in plain text, and the mail key and the private DKIM keys are on the same server"
	contains "breaking changes" "Read the breaking changes and database migrations below first."
	contains "Junk without a login" "its mail now goes to the folder Junk, unless SPF or DKIM confirms it"
	contains "sending limits" "at most 200 recipients in an hour and 1,000 in a day"
	contains "port 53 for receiving" "Where the server cannot reach other name servers on port 53, it also gets no mail from outside"
	contains "port 53 at the update" "The server must reach other name servers on port 53, over UDP and TCP"
	contains "several servers" "Then follow [their order](https://github.com/pklnx/nuntius/blob/v0.3.0/docs/operations/agent.md#update-of-several-servers) instead"
	for old in "sends no mail to the Internet" "no spam or virus filter" "does not ban" "does not replace a mail server" "up to 30 days) are in plain text" "planned for 0.3.0" "same installation"; do
		case $out in
		*"$old"*) fail "notes 0.3.0" "still says '$old'" ;;
		*) pass ;;
		esac
	done
	# The update in the order of the guide: what changes, then the steps.
	case $(printf '%s\n' "$out" | tr '\n' ' ') in
	*"back up first, and follow"*"Every mail now goes through a filter"*"is now banned"*"waits 7 days, not 30"*"networks 10 and 11"*"\`nuntius-filter\`"*"diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft"*"Back up the database and check the backup"*"Then extract"*"Load the new firewall files"*"postqueue -p"*"older than 7 days?"*"remove the reason that stands under it"*"postqueue -f"*"look again"*"./nuntius migrate"*"\`COMPOSE_PROFILES\` in \`.env\` names \`filter\`"*"server roles <name> --add filter"*"--filter-gate-ipv4 <address>"*"./nuntius ban allow <network>"*"\`<address>\` is \`172.29.8.50\`"*"docker compose up -d --no-build --remove-orphans"*"nuntius_valkey-data"*"logs filter-gate edge-gate | grep -E 'listening listener=(milter|filter)'"*"postqueue -f"*"back to 0.2.0"*) pass ;;
	*) fail "notes 0.3.0" "the steps of the update are not all there in order" ;;
	esac
	# Every link into the docs leads to a page and a heading of this tree.
	printf '%s\n' "$out" | grep -o 'blob/v0\.3\.0/[^)]*' | sed 's|blob/v0\.3\.0/||' | sort -u > "$tmp/links"
	bad=
	while IFS= read -r l; do
		page=$repo/${l%%#*}
		[ -f "$page" ] || bad="$bad $l"
		case $l in *'#'*) sed -n 's/^#\{2,6\} //p' "$page" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9 -]//g; s/ /-/g' | grep -qxF -- "${l#*#}" || bad="$bad $l" ;; esac
	done < "$tmp/links"
	if [ -s "$tmp/links" ] && [ -z "$bad" ]; then pass; else fail "notes 0.3.0" "links that lead nowhere:$bad"; fi
	if printf '%s\n' "$out" | grep -Eq '(^|[^&[:alnum:]_/])#[0-9]'; then fail "notes 0.3.0" "has a bare issue number"; else pass; fi
else
	fail "notes 0.3.0" "$out"
fi
out=$(NUNTIUS_PREVIOUS_RELEASE_FILE=$none sh "$notes" 1.0.0 "" "$digests" "$lic")
case $out in
*"for trying out"* | *"Upgrade from"* | *"public repository"*) fail "notes 1.0.0" "has the 0.x, upgrade or public-repository text" ;;
*"This is the first release"*) pass ;;
*) fail "notes 1.0.0" "no first-release line" ;;
esac

# Only the update from 0.2.x needs the filter first.
for v in "0.3.0 0.2.0 yes" "1.0.0 0.2.1 yes" "0.3.1 0.3.0 no" "0.2.1 0.2.0 no" "1.0.1 1.0.0 no"; do
	set -- $v
	case $(NUNTIUS_PREVIOUS_RELEASE_FILE=$none sh "$notes" "$1" "$2" "$digests" "$lic") in
	*"without one all mail waits"*) got=yes ;;
	*) got=no ;;
	esac
	if [ "$got" = "$3" ]; then pass; else fail "notes $1 from $2" "the filter's paragraph: $got, want $3"; fi
done

# The 0.2.x text is only for 0.2.x: a patch release has it. A 0.x version without
# a text of its own is refused before anything is printed.
case $(sh "$notes" 0.2.1 0.2.0 "$digests" "$lic" 2>&1) in
*"**Nuntius 0.2.1 is for trying out. It does not replace a mail server yet.**"*) pass ;;
*) fail "notes 0.2.1" "no 0.2.x text" ;;
esac
case $(sh "$notes" 0.3.1 0.3.0 "$digests" "$lic" 2>&1) in
*"**Nuntius 0.3.1 is for trying out.** It can now do"*"**Upgrade from 0.3.0:** back up, extract"*) pass ;;
*) fail "notes 0.3.1" "no 0.3.x text, or not the short sentence about the update" ;;
esac
# The update from 0.2.x ends mail that is older than 7 days: only its notes say so.
for v in "0.3.0 0.2.1 yes" "1.0.0 0.2.0 yes" "1.0.0 0.3.0 no" "0.2.1 0.2.0 no"; do
	set -- $v
	case $(NUNTIUS_PREVIOUS_RELEASE_FILE=$none sh "$notes" "$1" "$2" "$digests" "$lic" 2>&1) in
	*"/v$1/docs/operations/mail.md#update-from-020"*"now waits 7 days, not 30"*) got=yes ;;
	*) got=no ;;
	esac
	if [ "$got" = "$3" ]; then pass; else fail "notes $1 from $2" "text about waiting mail: $got, want $3"; fi
done
for v in 0.1.1 0.4.0 0.20.0 0.30.0; do
	if o=$(sh "$notes" "$v" 0.1.0 "$digests" "$lic" 2> "$tmp/log"); then
		fail "notes $v" "accepted without a text of its own"
	elif [ -n "$o" ] || ! grep -q "no text for $v:" "$tmp/log"; then
		fail "notes $v" "$o$(cat "$tmp/log")"
	else
		pass
	fi
done

# The first release from the public repository: .github/previous-release
# holds LAST (the release job checks out without tags; LAST comes from the
# file while no vX.Y.Z tag exists).
public="First release from the public repository pklnx/nuntius, which starts with a fresh history after 0.1.0. This and later versions are licensed under the PolyForm Strict License 1.0.0 (\`LICENSE\`, \`NOTICE\`). The images of 0.1.0 are no longer available, so there is nothing to upgrade from: install as described above."
# notes_case NAME FILE_CONTENT LAST WANT: WANT is public, upgrade or first;
# FILE_CONTENT "-" means no file.
notes_case() {
	name=$1 content=$2 l=$3 want=$4
	f=$tmp/previous-release-case
	rm -f "$f"
	[ "$content" = - ] || printf '%s\n' "$content" > "$f"
	if ! o=$(NUNTIUS_PREVIOUS_RELEASE_FILE=$f sh "$notes" 0.2.0 "$l" "$digests" "$lic" 2>&1); then
		fail "notes: $name" "$o"
		return
	fi
	case $want in
	public)
		case $o in
		*"Upgrade from"* | *"This is the first release"*) fail "notes: $name" "has an upgrade or first-release line" ;;
		*"$public"*) pass ;;
		*) fail "notes: $name" "no public-repository paragraph" ;;
		esac
		;;
	upgrade)
		case $o in
		*"public repository"*) fail "notes: $name" "has the public-repository paragraph" ;;
		*"Upgrade from $l:"*) pass ;;
		*) fail "notes: $name" "no upgrade line" ;;
		esac
		;;
	first)
		case $o in
		*"public repository"* | *"Upgrade from"*) fail "notes: $name" "has the public-repository or upgrade text" ;;
		*"This is the first release"*) pass ;;
		*) fail "notes: $name" "no first-release line" ;;
		esac
		;;
	esac
}
notes_case "file holds LAST" 0.1.0 0.1.0 public
notes_case "file holds another version" 0.1.0 0.1.1 upgrade
notes_case "no file" - 0.1.0 upgrade
notes_case "file, LAST empty" 0.1.0 "" first
notes_case "empty file, LAST empty" "" "" first
# Where the paragraph stands: after New installation, before Verify.
printf '0.1.0\n' > "$tmp/previous-release-case"
o=$(NUNTIUS_PREVIOUS_RELEASE_FILE=$tmp/previous-release-case sh "$notes" 0.2.0 0.1.0 "$digests" "$lic")
case $o in
*"**New installation:**"*"$public"*"**Verify**"*) pass ;;
*) fail "notes: paragraph place" "not between New installation and Verify" ;;
esac
# The repository's own file: the release job's default path, with LAST 0.1.0.
if [ "$(cat "$repo/.github/previous-release")" = 0.1.0 ]; then pass; else fail "previous-release" "the repository's file does not hold 0.1.0"; fi
case $(sh "$notes" 0.2.0 0.1.0 "$digests" "$lic") in
*"$public"*) pass ;;
*) fail "notes: repository file" "no public-repository paragraph with the repository's .github/previous-release" ;;
esac
for args in "v0.2.0 0.1.0" "0.2.0 v0.1.0"; do
	set -- $args
	if sh "$notes" "$1" "$2" "$digests" "$lic" > /dev/null 2>&1; then fail "notes: $args" "accepted"; else pass; fi
done
if sh "$notes" 0.2.0 0.1.0 "$tmp/missing.txt" "$lic" > /dev/null 2>&1; then fail "notes: missing digest" "accepted"; else pass; fi

if sh "$notes" 0.2.0 0.1.0 "$tmp/missing-dovecot.txt" "$lic" > /dev/null 2>&1; then fail "notes: missing nuntius-dovecot digest" "accepted"; else pass; fi

echo "release-bundle-test: $passed passed, $failed failed"
[ "$failed" -eq 0 ]

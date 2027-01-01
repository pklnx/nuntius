#!/bin/sh
# Builds the release bundle of Nuntius (#27 plan section 4):
# nuntius/ in OUTDIR/nuntius-VERSION.tar.gz (owner 0/0), plus
# OUTDIR/SHA256SUMS. The bundle holds:
#   - docker-compose.yml with every own image pinned by digest:
#     ${NUNTIUS_<NAME>_IMAGE:-ghcr.io/pklnx/nuntius-<name>:VERSION@sha256:<index>}
#     (the override variable stays, so a verified local image ID still
#     works), and no build: section;
#   - .env.example without NUNTIUS_REGISTRY and NUNTIUS_VERSION;
#   - deploy/, nuntius (mode 0755, unchanged), LICENSE, NOTICE, README.txt and,
#     when given, SOURCES.md;
#   - images.txt: canonical rows "<name> sha256:<index>", all six artifacts.
# It fails unless all six artifacts have digests, all six own images were
# rewritten, the image: lines of the three Dovecot consumers
# (edge-addresses, edge-dovecot, store-dovecot; pklnx/nuntius#38) name this
# release's nuntius-dovecot and no other service's image: line names Dovecot,
# and no build:, NUNTIUS_REGISTRY or NUNTIUS_VERSION is left.
#
# Usage: scripts/release-bundle.sh VERSION OUTDIR DIGESTS [SOURCES_MD]
#   VERSION     X.Y.Z
#   DIGESTS     a file of lines "<name> sha256:<64 hex>", exactly one for
#               each of nuntius, nuntius-postfix, nuntius-unbound, nuntius-olefy,
#               nuntius-sogo and nuntius-dovecot (the index digests -publish-index put out)
#   SOURCES_MD  the release's SOURCES.md (tools/release-sources)
#
# NUNTIUS_BUNDLE_SOURCE (tests only): the directory to read
# docker-compose.yml, .env.example, nuntius, LICENSE, NOTICE and deploy/ from;
# default the repository.
set -eu

usage="usage: release-bundle.sh VERSION OUTDIR DIGESTS [SOURCES_MD]"
if [ $# -lt 3 ] || [ $# -gt 4 ]; then
	echo "$usage" >&2
	exit 2
fi
version=$1 out=$2 digests=$3 sources=${4:-}
# The case rejects newlines, which grep would treat as separate lines.
case $version in
'' | *[!0-9.]*) bad=1 ;;
*) bad= ;;
esac
if [ -n "$bad" ] || ! printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
	echo "release-bundle: not a release version (X.Y.Z): $version" >&2
	exit 2
fi
if [ ! -f "$digests" ]; then
	echo "release-bundle: no digests file $digests" >&2
	exit 2
fi
if [ -n "$sources" ] && [ ! -f "$sources" ]; then
	echo "release-bundle: no SOURCES.md at $sources" >&2
	exit 2
fi

names="nuntius nuntius-postfix nuntius-unbound nuntius-olefy nuntius-sogo nuntius-dovecot"
# The digest of each artifact, checked: exactly the six names, once each.
for n in $names; do
	eval "digest_$(echo "$n" | tr - _)="
done
while IFS= read -r line || [ -n "$line" ]; do
	[ -n "$line" ] || continue
	name=${line%% *} d=${line#* }
	case " $names " in
	*" $name "*) ;;
	*)
		echo "release-bundle: unknown image name in $digests: $name" >&2
		exit 2
		;;
	esac
	if ! printf '%s\n' "$d" | grep -Eq '^sha256:[0-9a-f]{64}$' || [ "$name $d" != "$line" ]; then
		echo "release-bundle: not \"<name> sha256:<64 hex>\": $line" >&2
		exit 2
	fi
	var=digest_$(echo "$name" | tr - _)
	if [ -n "$(eval "echo \"\$$var\"")" ]; then
		echo "release-bundle: $name is named twice in $digests" >&2
		exit 2
	fi
	eval "$var=$d"
done < "$digests"
for n in $names; do
	var=digest_$(echo "$n" | tr - _)
	if [ -z "$(eval "echo \"\$$var\"")" ]; then
		echo "release-bundle: no digest for $n in $digests" >&2
		exit 2
	fi
done

src=${NUNTIUS_BUNDLE_SOURCE:-$(cd "$(dirname "$0")/.." && pwd)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
dir=$stage/nuntius
mkdir "$dir"

# Canonical artifact inventory: the six own images.
for n in $names; do
	var=digest_$(echo "$n" | tr - _)
	printf '%s %s\n' "$n" "$(eval "echo \"\$$var\"")"
done > "$dir/images.txt"

# docker-compose.yml: the own images by digest; no build sections (a
# "build:" line and the lines indented deeper, and the comment before a
# `build: .`); the header names the pull instead of `make images`.
sed_args=
for n in $names; do
	var=digest_$(echo "$n" | tr - _)
	d=$(eval "echo \"\$$var\"")
	sed_args="$sed_args -e s|\${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/$n:\${NUNTIUS_VERSION:-dev}}|ghcr.io/pklnx/$n:$version@$d}|"
done
{
	echo "# Nuntius $version: https://github.com/pklnx/nuntius/releases/tag/v$version"
	echo "#"
	awk '
		/^# Copy \.env\.example to \.env and fill it in first\. The own images$/ {
			print "# Copy .env.example to .env and fill it in first. The own images"
			print "# (ghcr.io/pklnx/nuntius*) are pinned by digest: `docker compose pull`"
			print "# fetches them, then start with `docker compose up -d --no-build` and"
			print "# run commands with ./nuntius."
			header = 1
			next
		}
		header && /^# mutable tag\)\. / { sub(/^# mutable tag\)\. /, "# "); header = 0; print; next }
		header { next }
		/^    # The definition `make images` builds/ { next }
		/^    # only ever used with --no-build\.$/ { next }
		/^    build:/ { skip = 1; next }
		skip && /^      / { next }
		{ skip = 0 }
		{ print }
	' "$src/docker-compose.yml" | sed $sed_args
} > "$dir/docker-compose.yml"
for n in $names; do
	var=digest_$(echo "$n" | tr - _)
	if ! grep -qF "ghcr.io/pklnx/$n:$version@$(eval "echo \"\$$var\"")}" "$dir/docker-compose.yml"; then
		echo "release-bundle: docker-compose.yml has no pinned $n" >&2
		exit 1
	fi
done
if grep -Eq '^[[:space:]]+build:|NUNTIUS_REGISTRY|NUNTIUS_VERSION|nothing here builds or pulls them' "$dir/docker-compose.yml"; then
	echo "release-bundle: docker-compose.yml still has a build:, NUNTIUS_REGISTRY or NUNTIUS_VERSION:" >&2
	grep -En '^[[:space:]]+build:|NUNTIUS_REGISTRY|NUNTIUS_VERSION|nothing here builds or pulls them' "$dir/docker-compose.yml" >&2
	exit 1
fi

# The image: lines of the three Dovecot consumers name exactly this
# release's nuntius-dovecot (pklnx/nuntius#38), and no other service's image:
# line names Dovecot (a vendor image would bypass the source build and its
# checks). The guard reads lines, not YAML: an image given as a folded
# scalar or through a merge key is not seen here. tools/check-image-pins
# (rule 4) parses the Compose file and reports those forms; it runs on
# every pull request and on main, from which a release is built.
dovecot_image="    image: \${NUNTIUS_DOVECOT_IMAGE:-ghcr.io/pklnx/nuntius-dovecot:$version@$digest_nuntius_dovecot}"
if ! awk -v want="$dovecot_image" '
	/^  [a-z][a-z0-9-]*:/ { service = $1; sub(/:$/, "", service) }
	/^    image:/ {
		consumer = service == "edge-addresses" || service == "edge-dovecot" || service == "store-dovecot"
		if (consumer) { if ($0 != want) exit 1; seen[service]++ }
		else if (tolower($0) ~ /dovecot/) exit 1
	}
	END { if (seen["edge-addresses"] != 1 || seen["edge-dovecot"] != 1 || seen["store-dovecot"] != 1) exit 1 }
' "$dir/docker-compose.yml"; then
	echo "release-bundle: edge-addresses, edge-dovecot and store-dovecot must run this release's nuntius-dovecot, and no other service a Dovecot image" >&2
	exit 1
fi

# .env.example: no registry and version; the overrides instead.
awk '
	/^# The own images: \$\{NUNTIUS_REGISTRY\}/ {
		print "# The own images are pinned by digest in docker-compose.yml. To run"
		print "# another build of one, set NUNTIUS_IMAGE, NUNTIUS_POSTFIX_IMAGE,"
		print "# NUNTIUS_UNBOUND_IMAGE, NUNTIUS_OLEFY_IMAGE, NUNTIUS_SOGO_IMAGE or"
		print "# NUNTIUS_DOVECOT_IMAGE to its image name or ID."
		skip = 1
		next
	}
	skip && /^NUNTIUS_VERSION=/ { skip = 0; next }
	skip { next }
	{ print }
' "$src/.env.example" > "$dir/.env.example"
if grep -q 'NUNTIUS_REGISTRY\|NUNTIUS_VERSION' "$dir/.env.example"; then
	echo "release-bundle: .env.example still has NUNTIUS_REGISTRY or NUNTIUS_VERSION" >&2
	exit 1
fi

cp -R "$src/deploy" "$dir/deploy"
cp -p "$src/nuntius" "$dir/nuntius"
if [ ! -x "$dir/nuntius" ]; then
	echo "release-bundle: nuntius is not executable" >&2
	exit 1
fi
cp "$src/LICENSE" "$src/NOTICE" "$dir/"
if [ -n "$sources" ]; then
	cp "$sources" "$dir/SOURCES.md"
fi

{
	cat << EOF
Nuntius $version

Images:  ghcr.io/pklnx/nuntius, nuntius-postfix, nuntius-unbound, nuntius-olefy,
         nuntius-sogo and nuntius-dovecot, $version (linux/amd64, linux/arm64),
         pinned by digest in docker-compose.yml; images.txt lists their
         index digests
Release: https://github.com/pklnx/nuntius/releases/tag/v$version
Licence: the PolyForm Strict License 1.0.0 (LICENSE); third-party files
         and their licences: NOTICE.

Needs Docker Engine 28 or later: the internal networks use the gateway
mode isolated, which Engine 27 refuses and 26 or older ignores silently.
After the first start, check that the host has no address in the internal
subnets, as section 7 of
https://github.com/pklnx/nuntius/blob/v$version/docs/development/architecture.md
shows.

First start:
  install -m 600 .env.example .env    # only you can read it; fill it in
                                      # (NUNTIUS_SERVER_NAME, edge addresses,
                                      # NUNTIUS_POSTGRES_PASSWORD)
  # No IPv6 on this host? Then the edge needs one more step to start:
  # https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#without-ipv6
  # Check that its networks are free on this host, and load the firewall files:
  # https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#load-the-firewall-file
  docker compose pull
  ./nuntius migrate
  docker compose up -d --no-build
Then enrol the server, here with the name mail-one and all roles; until then
its agent waits and no mail is accepted:
  (umask 077; ./nuntius server add mail-one --roles control,edge,store,filter > token)
  ./nuntius server configure mail-one --store-gate-ipv4 172.29.8.40 --edge-gate-ipv4 172.29.2.20 --filter-gate-ipv4 172.29.8.50
  docker compose exec -T agent nuntius agent token < token && rm token
  ./nuntius server list           # STORE becomes active within some minutes
https://github.com/pklnx/nuntius/blob/v$version/docs/operations/agent.md
explains each step.

Before the first mail, export the keys. Without the mail key nobody can read
the stored mail:
  (umask 077; openssl rand -base64 32 > passphrase)
  (umask 077; ./nuntius secrets export < passphrase > nuntius-export)
Move both files away from this server, each to another place.

Then get the certificate. Without one no mail program can log in:
https://github.com/pklnx/nuntius/blob/v$version/docs/operations/tls.md

Then:
  - make the first domain and mailbox:
    https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#the-first-domain-and-mailbox
  - allow the network of your office, so that devices with an old password
    never get it banned:  ./nuntius ban allow <network>
  - mail to other servers is off for each domain until you switch it on:
    https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#before-you-send

Upgrade: back up first. From 0.2.0 also do these, which
https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#update-from-020
explains:
  - look at COMPOSE_PROFILES in .env: one server must have the role filter.
    Every mail goes through it now, and without one all mail waits;
  - with the role filter, check that networks 10 and 11 and the bridge name
    nuntius-filter are free on this host. If not, stop: "up" could cut off
    another network of the host;
  - find your own changes in the firewall file of the edge, before you
    extract:  diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft
  - on an edge, look at the mail that waits:
      docker compose exec edge-postfix postqueue -p
    From 0.3.0 on it waits 7 days, not 30. Older mail is deleted when its next
    try fails. So if you see some, first remove the reason that stands under it
    (a full mailbox, a store that is away), then try it again and look again:
      docker compose exec edge-postfix postqueue -f
Then extract the newer nuntius-X.Y.Z.tar.gz in the directory above this one,
so that it replaces these files and keeps .env and the volumes:
  chmod 600 .env                  # it holds the password of the database
  docker compose pull
  # Put the firewall files in place and load them, before "up", as the page
  # above says: deploy/edge/egress.nft (the old one lets no mail out) and,
  # with the role filter, deploy/filter/egress.nft.
  docker compose down --remove-orphans   # only from a version before 0.2.0:
                                  # "up" alone would fail and leave mail down
  ./nuntius migrate               # this also starts the new control
  # From 0.2.0, before "up": give this server the role filter. Without the second
  # command all mail waits for good.
  ./nuntius server roles mail-one --add filter
  ./nuntius server configure mail-one --filter-gate-ipv4 172.29.8.50
  # From 0.2.0, also before "up": allow the network of your office. Otherwise
  # devices with old passwords can get it banned for an hour or longer.
  ./nuntius ban allow <network>
  docker compose up -d --no-build --remove-orphans   # also removes the
                                  # container "valkey" of 0.2.0
  # From 0.2.0: mail waits at the other servers for some minutes, until this
  # prints two lines; one can come some minutes after the other:
  docker compose logs filter-gate edge-gate | grep -E 'listening listener=(milter|filter)'
  # From 0.2.0, on an edge: about a minute after "docker compose ps" shows
  # everything as healthy, and before you switch on sending, try all waiting
  # mail once.
  docker compose exec edge-postfix postqueue -f

Tags: X.Y.Z never changes. The bundle pins every image by digest.
EOF
	if [ "${version%%.*}" = 0 ]; then
		cat << EOF
Before 1.0, \`latest\` follows every 0.x release and can include breaking
changes: pin X.Y.Z or a digest.

$version is for trying out. It can do the daily mail of a small company. What a
server that you depend on also needs is still missing: a complete way to
restore a backup, webmail, and a web page for administration. The release
page above says what it does and what it does not do.
EOF
	fi
} > "$dir/README.txt"

file=nuntius-$version.tar.gz
# Numeric owner 0/0, not the build machine's user.
tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "$out/$file" nuntius
(cd "$out" && sha256sum "$file" > SHA256SUMS)
echo "$out/$file"

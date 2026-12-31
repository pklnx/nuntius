#!/bin/sh
# Prints the head of a release's notes, in Markdown (#27 plan sections 1
# and 3, revision 4): the images with their tags, digests and platforms;
# for 0.x what `latest` means before 1.0, and what the release does and does
# not do; Docker Engine 28; new installation and upgrade from
# the bundle; how to verify the attestations; and "Licences and sources".
# The release job passes it to `gh release create --notes-file`, which
# appends the notes generated from the pull requests (.github/release.yml).
#
# Usage: scripts/release-notes.sh VERSION LAST DIGESTS LICENCES
#   VERSION   X.Y.Z
#   LAST      the last release X.Y.Z; empty for the first release
#   DIGESTS   lines "<name> sha256:<64 hex>" (as for release-bundle.sh)
#   LICENCES  lines "<name> <licence expression>" (tools/release-sources)
#
# The first release from the public repository, which starts with a fresh
# history and no vX.Y.Z tag, has LAST from .github/previous-release
# (scripts/next-version.sh last). Exactly when that file exists and holds
# LAST, the notes say so instead of the upgrade sentence: the release job
# checks out without tags, but once a release from that repository has its
# tag, LAST is that tag's version and the paragraph goes away.
#
# What a 0.x release does and does not do is written for one minor release
# (about, below). Another 0.x version is refused, so the dry run of the next
# minor release fails until it has a text of its own. From 1.0.0 on there is
# no such text.
#
# NUNTIUS_PREVIOUS_RELEASE_FILE (tests only): the file to read instead of
# the repository's .github/previous-release.
set -eu

if [ $# -ne 4 ]; then
	echo "usage: release-notes.sh VERSION LAST DIGESTS LICENCES" >&2
	exit 2
fi
version=$1 last=$2 digests=$3 licences=$4
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
for v in "$version" ${last:+"$last"}; do
	case $v in
	'' | *[!0-9.]*) bad=1 ;;
	*) bad= ;;
	esac
	if [ -n "$bad" ] || ! printf '%s\n' "$v" | grep -Eq "$semver"; then
		echo "release-notes: not X.Y.Z: $v" >&2
		exit 2
	fi
done

# about: what this 0.x release does and does not do. Check every sentence
# against docs/operations before a minor release gets its text; replace the
# old text, do not add its version to the pattern.
about() {
	docs=https://github.com/pklnx/nuntius/blob/v$version/docs/operations
	case $version in
	0.2.*)
		cat << EOF
**Nuntius $version is for trying out. It does not replace a mail server yet.**

What it does:

- It receives mail from the Internet for your domains and stores it encrypted.
- It delivers mail between its own mailboxes.
- Mail programs read mail over IMAP and POP3, and send to mailboxes of the same installation.
- It gets its public certificate from Let's Encrypt and renews it by itself, once you have [switched that on]($docs/tls.md). You can also import a certificate of your own.
- One control can manage several mail servers. The Compose template in this release sets up one server with all roles; for [a mail store on another server]($docs/agent.md#a-store-on-another-server) you have to change the template and the network yourself.

What it does not do yet:

- **It sends no mail to the Internet** (planned for 0.3.0). A mail program that tries gets an error. For the same reason, a sender elsewhere is not told when a mail that arrived here cannot be put into a mailbox and is deleted after 30 days.
- **It has no spam or virus filter**, and it does not ban addresses that guess passwords (both planned for 0.3.0). The filter containers start, but no mail goes through them.
- It has no webmail (planned for 0.5.0) and no web page for administration (planned for 0.4.0); you manage it with the command \`./nuntius\`. The SOGo container starts, but nobody can use it.
- It cannot delete a mailbox or an alias. You can only disable them. Deleting mailboxes is planned for 0.6.0.
- It has no complete way to restore a backup (planned for 0.6.0).

Before you use it:

- **Does a test version from before 0.2.0 run on this server?** Copy the mail you need with a mail program first, while that version still runs. $version [cannot use its volumes]($docs/agent.md#volumes-that-belong-to-1000).
- **Not everything is encrypted.** The index of the stored mail (senders, recipients, subjects, names of attachments) and mail that waits for delivery (its whole text, for up to 30 days) are in plain text, and the mail key is on the same server. So [encrypt the server's disk]($docs/mail.md#what-is-encrypted-and-what-is-not).
- **Export the keys** with \`./nuntius secrets export\` and keep the export apart from the server. Without the mail key nobody can read the stored mail.
- **Get the certificate** ([how]($docs/tls.md)). Without one no mail program can log in.
- Read the [known limits]($docs/mail.md#known-limits) for mail programs.
EOF
		;;
	0.*)
		echo "release-notes: no text for $version: write in about() what this minor release does and does not do" >&2
		return 2
		;;
	esac
}
about=$(about)

names="nuntius nuntius-postfix nuntius-unbound nuntius-olefy nuntius-sogo nuntius-dovecot"
for n in $names; do
	if [ "$(grep -c "^$n sha256:[0-9a-f]\{64\}\$" "$digests")" != 1 ]; then
		echo "release-notes: $digests has no single digest line for $n" >&2
		exit 2
	fi
	if [ "$(grep -c "^$n [^ ]" "$licences")" != 1 ]; then
		echo "release-notes: $licences has no single licence line for $n" >&2
		exit 2
	fi
done

base=https://github.com/pklnx/nuntius/releases/download/v$version
echo "## Images"
echo
echo "| Image | Tags | Index digest | Platforms |"
echo "|---|---|---|---|"
for n in $names; do
	d=$(grep "^$n " "$digests" | cut -d' ' -f2)
	echo "| \`ghcr.io/pklnx/$n\` | \`$version\`, \`latest\` | \`$d\` | linux/amd64, linux/arm64 |"
done
echo
echo "\`$version\` never changes. The bundle records all six index digests in \`images.txt\`."
echo "Edge and store Dovecot run \`nuntius-dovecot\`, Dovecot 2.4.5 built from source in this release; no vendor Dovecot image is used."
if [ "${version%%.*}" = 0 ]; then
	cat << EOF
Before 1.0, \`latest\` follows every 0.x release and **can include breaking changes**: pin \`$version\` or a digest.

$about
EOF
fi
cat << EOF

Needs **Docker Engine 28 or later**: the internal networks use the gateway mode \`isolated\`, which Engine 27 refuses and 26 or older ignores silently.

**New installation:** download \`nuntius-$version.tar.gz\` below, extract it and follow \`README.txt\`: \`install -m 600 .env.example .env\`, fill it in, then \`docker compose pull\`, \`./nuntius migrate\` and \`docker compose up -d --no-build\` (the images are pinned by digest). Then enrol the server, export the keys and get the certificate, as \`README.txt\` shows.

EOF
prev_file=${NUNTIUS_PREVIOUS_RELEASE_FILE:-$(cd "$(dirname "$0")/.." && pwd)/.github/previous-release}
if [ -n "$last" ] && [ -f "$prev_file" ] && [ "$(cat "$prev_file")" = "$last" ]; then
	echo "First release from the public repository pklnx/nuntius, which starts with a fresh history after $last. This and later versions are licensed under the PolyForm Strict License 1.0.0 (\`LICENSE\`, \`NOTICE\`). The images of $last are no longer available, so there is nothing to upgrade from: install as described above."
elif [ -n "$last" ]; then
	echo "**Upgrade from $last:** back up, extract \`nuntius-$version.tar.gz\` in the directory above your \`nuntius/\` directory (it keeps \`.env\` and the volumes), run \`chmod 600 .env\` (it holds the password of the database), then \`docker compose pull\`, \`./nuntius migrate\` and \`docker compose up -d --no-build --remove-orphans\` (read the breaking changes and database migrations below first)."
	case "$last $version" in
	"0.2."*" 0.2."*) ;;
	"0.2."*)
		echo
		echo "**Every mail now goes through a virus filter, and without one all mail waits.** So one server needs the role filter, and control must know the address of its gate *before* \`docker compose up\`: \`./nuntius server roles <name> --add filter\`, then \`./nuntius server configure <name> --filter-gate-ipv4 <address>\`. [All steps of the update](https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#update-from-020). During the update mail waits for some minutes at the servers that send it."
		echo
		echo "**Mail that waits on an edge now waits 7 days, not 30.** Mail that is older is deleted when its next try fails, and a sender at another server is not told. [Look at it before the update, and try all of it once after it](https://github.com/pklnx/nuntius/blob/v$version/docs/operations/mail.md#update-from-020). The update also deletes the failure notices to other servers that $last could not send."
		;;
	esac
else
	echo "This is the first release: there is nothing to upgrade from."
fi
cat << EOF

**Verify** the provenance of an image and the SBOM of a platform image:

\`\`\`
gh attestation verify oci://ghcr.io/pklnx/nuntius-postfix:$version --owner pklnx
gh attestation verify oci://ghcr.io/pklnx/nuntius-postfix@<platform digest> --owner pklnx --predicate-type https://spdx.dev/Document/v2.3
\`\`\`

## Licences and sources

| Image | Licences (\`org.opencontainers.image.licenses\`) |
|---|---|
EOF
for n in $names; do
	l=$(grep "^$n " "$licences" | cut -d' ' -f2-)
	echo "| \`ghcr.io/pklnx/$n\` | \`$l\` |"
done
cat << EOF

Every source of every image is listed in [SOURCES.md]($base/SOURCES.md) and \`sources.json\`, and per image and architecture in the SBOMs \`sbom-<image>-<arch>.spdx.json\` (SPDX 2.3), also as attestations. The GPL-3.0-only parts of \`nuntius-olefy\` (pcodedmp, and xxxswf in oletools) ship with their Python sources and licence files in the image and are listed with their wheels' sha256.

CC-BY-SA-3.0 attribution: \`IterStream\` in oletools' \`ppt_record_parser.py\` (in \`nuntius-olefy\`) is, as its docstring says, "Copied from stackoverflow answer by Mechanical snail from Nov 18th 2013 https://stackoverflow.com/a/20260030/4405656 and extended."
EOF

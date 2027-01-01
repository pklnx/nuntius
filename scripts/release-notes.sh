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
# against docs/operations before a minor release gets its text: a new text of its
# own. Do not add a version to the pattern of an older text.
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
	0.3.*)
		cat << EOF
**Nuntius $version is for trying out.** It can now do the daily mail of a small company. What a server that you depend on also needs is still missing: a complete way to restore a backup, webmail, and a web page for administration.

What it does:

- It receives mail from the Internet for your domains and stores it encrypted.
- It delivers mail between its own mailboxes, and **sends mail to other servers**, signed with DKIM. That is off for each domain until you [switch it on]($docs/mail.md#before-you-send).
- Mail programs read mail over IMAP and POP3, and send over SMTP.
- **It checks every mail for viruses, and mail from outside also for spam.** Mail with a virus and clear spam are refused. Doubtful mail goes to [the folder Junk]($docs/mail.md#the-folder-junk), which POP3 programs do not show, or comes some minutes later.
- **The filter has to learn first.** Until it knows about 200 spam mails and 200 normal mails, much spam still arrives. Spam it learns [only from you]($docs/mail.md#teach-the-filter); normal mail it learns from what your users send to other servers.
- **It asks no block list** until you [switch one on]($docs/mail.md#block-lists). The provider of a list then learns something about your mail, and not everybody may use each list free of charge: check the terms first.
- It keeps an encrypted copy of refused mail from outside for up to 30 days, if the mail has at most 25 MiB and there is room. You can [look at it and deliver it after all]($docs/mail.md#refused-mail).
- An alias can [lead to an address at another server]($docs/mail.md#mail-that-is-forwarded-to-other-servers).
- It [bans addresses]($docs/mail.md#when-an-address-is-banned) that guess passwords, and limits [how much one mailbox can send]($docs/mail.md#how-much-one-mailbox-can-send).
- It gets its public certificate from Let's Encrypt and renews it by itself, once you have [switched that on]($docs/tls.md). You can also import a certificate of your own.
- One control can manage several mail servers. The Compose template in this release sets up one server with all roles; for [a mail store on another server]($docs/agent.md#a-store-on-another-server) you have to change the template and the network yourself.

What it does not do yet:

- **Where your provider blocks port 25 for outgoing mail, it cannot send to other servers.** There is no way to send through the server of another provider.
- **Where the server cannot reach other name servers on port 53, it also gets no mail from outside:** the filter looks up each sender there. Some providers allow only their own name server.
- **A sender at another server is not always told when a mail could not be delivered:** not while sending is off for all your domains, and not if neither SPF nor DKIM confirms the sender.
- It has no webmail (planned for 0.5.0) and no web page for administration (planned for 0.4.0); you manage it with the command \`./nuntius\`. The SOGo container starts, but nobody can use it.
- Users get no message about refused mail. They cannot set up rules or a reply for their holidays (planned for 0.4.0).
- It cannot delete a mailbox or an alias. You can only disable them. Deleting mailboxes is planned for 0.6.0.
- It has no complete way to restore a backup (planned for 0.6.0).

Before you use it:

- **Does a test version from before 0.2.0 run on this server?** Copy the mail you need with a mail program first, while that version still runs. $version [cannot use its volumes]($docs/agent.md#volumes-that-belong-to-1000).
- **Not everything is encrypted.** The index of the stored mail (senders, recipients, subjects, names of attachments) and mail that waits for delivery (its whole text, for up to 7 days) are in plain text, and the mail key and the private DKIM keys are on the same server. So [encrypt the server's disk]($docs/mail.md#what-is-encrypted-and-what-is-not).
- **Export the keys** with \`./nuntius secrets export\`, as \`README.txt\` shows, and keep the export apart from the server. Without the mail key nobody can read the stored mail.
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
	from02=
	case "$last $version" in
	"0.2."*" 0.2."*) ;;
	"0.2."*) from02=1 ;;
	esac
	if [ -z "$from02" ]; then
		echo "**Upgrade from $last:** back up, extract \`nuntius-$version.tar.gz\` in the directory above your \`nuntius/\` directory (it keeps \`.env\` and the volumes), run \`chmod 600 .env\` (it holds the password of the database), then \`docker compose pull\`, \`./nuntius migrate\` and \`docker compose up -d --no-build --remove-orphans\` (read the breaking changes and database migrations below first)."
	else
		docs=https://github.com/pklnx/nuntius/blob/v$version/docs/operations
		cat << EOF
**Upgrade from $last: back up first, and follow [all steps of the guide]($docs/mail.md#update-from-020) in their order.** Read the breaking changes and database migrations below first.

What changes for you:

- **Every mail now goes through a filter, and without one all mail waits.** So one server needs the role filter. During the update mail waits for some minutes at the servers that send it.
- **An address is now banned after many wrong logins,** for an hour or longer. Devices with old passwords can get a whole office banned: allow its network, step 6 below.
- **Mail that waits on an edge now waits 7 days, not 30.** Older mail is deleted when its next try fails, and a sender at another server is not told. The update also deletes the failure notices to other servers that $last could not send.
- **A device or shop that sends with one of your addresses and without a login:** its mail now goes to the folder Junk, unless SPF or DKIM confirms it. Give it a login, or enter it with \`./nuntius trusted-sender add\` ([how]($docs/mail.md#devices-and-services-that-send-as-you)).
- **A program that logs in with a mailbox** and writes an address of another domain into \`From\` is now refused (\`554\`). Before the update, give it an address of the domain that it sends as.
- **One mailbox can now send to at most 200 recipients in an hour and 1,000 in a day,** those on this server included. Does a shop or a script need more? [Change the limits]($docs/mail.md#how-much-one-mailbox-can-send) after the update.
- **The server must reach other name servers on port 53, over UDP and TCP.** $last could receive mail without that; now mail from outside waits.

The most important steps for **one server**, in this order. Do you have several? Then follow [their order]($docs/agent.md#update-of-several-servers) instead.

1. **Check that networks 10 and 11 and the name \`nuntius-filter\` are free on this server** ([how]($docs/mail.md#check-the-networks-first)). If not, stop: the start of the new release could cut off another network of the server, perhaps your own access to it.
2. **Before you extract the new release,** run \`diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft\` in your \`nuntius/\` directory. It shows your own changes to the firewall file. You put them into the new file later.
3. **Back up the database and check the backup.** Without it there is no way back to $last. Then extract \`nuntius-$version.tar.gz\` in the directory above \`nuntius/\` (it keeps \`.env\` and the volumes), and run \`chmod 600 .env\` and \`docker compose pull\`.
4. **Load the new firewall files,** the one of the edge and the one of the filter. With the old one no mail gets out.
5. **Look at the mail that waits:** \`docker compose exec edge-postfix postqueue -p\`. **Is some older than 7 days? The update deletes it, unless you act now:** remove the reason that stands under it (make room in the full mailbox, or bring the store back), run \`docker compose exec edge-postfix postqueue -f\`, wait a minute and look again. Then run \`./nuntius migrate\`.
6. **Before you start the new release,** check that \`COMPOSE_PROFILES\` in \`.env\` names \`filter\`: without it no filter starts. The role needs about 5 GiB of memory. Then give the server the role and the address of its gate, and allow the network of your office:
   \`./nuntius server roles <name> --add filter\`,
   \`./nuntius server configure <name> --filter-gate-ipv4 <address>\`,
   \`./nuntius ban allow <network>\`.
   \`<address>\` is \`172.29.8.50\`, unless you changed \`NUNTIUS_SUBNET4\` in \`.env\`.
7. **\`docker compose up -d --no-build --remove-orphans\`.** Valkey now belongs to the filter: this removes the old container \`valkey\`. Its volume \`nuntius_valkey-data\` stays, but nothing uses it any more. You can delete it.
8. **Wait until \`docker compose logs filter-gate edge-gate | grep -E 'listening listener=(milter|filter)'\` prints two lines,** one up to a minute after the other: from then on mail arrives. When everything is healthy, try all waiting mail once: \`docker compose exec edge-postfix postqueue -f\`.

**The way [back to $last]($docs/agent.md#back-to-020)** needs the backup from step 3. What you changed after it is then gone.
EOF
	fi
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

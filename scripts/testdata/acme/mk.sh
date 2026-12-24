#!/bin/sh
# Makes the signed zones of this directory again. Run it in a container with
# bind9-utils and this directory on /z:
#
#   docker run --rm -v "$PWD:/z" debian:trixie-slim sh -c \
#     'apt-get update && apt-get install -y bind9-utils && sh /z/mk.sh'
set -eu
work=$(mktemp -d)
cd "$work"
soa() { printf '$TTL 300\n$ORIGIN %s\n@ SOA ns.example.net. hostmaster.example.net. 1 3600 600 86400 300\n@ NS ns.example.net.\n' "$1"; }
sign() {
	dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$1" >/dev/null
	dnssec-keygen -q -a ECDSAP256SHA256 "$1" >/dev/null
	dnssec-signzone -q -S -e 20361231000000 -o "$1" -f "$2" "$3" >/dev/null
}
{
	soa example.net.
	echo 'ns A 10.254.98.53'
	echo 'front A 10.254.98.10'
	echo 'front AAAA fd98:acde:48::10'
} >net
{
	soa letsencrypt.org.
	echo 'acme-v02.api CNAME front.example.net.'
} >le
sign letsencrypt.org. letsencrypt.org.zone le
{
	soa org.
	echo 'letsencrypt NS ns.example.net.'
	echo 'mail.example A 10.254.98.20'
	cat dsset-letsencrypt.org.
} >org
sign org. org.zone org
{
	soa net.
	echo 'example NS ns.example.net.'
	echo 'ns.example A 10.254.98.53'
} >netzone
sign net. net.zone netzone
{
	soa .
	echo 'org. NS ns.example.net.'
	echo 'net. NS ns.example.net.'
	echo 'ns.example.net. A 10.254.98.53'
	cat dsset-org. dsset-net.
} >root
sign . root.zone root
cp net /z/example.net.zone
cp letsencrypt.org.zone org.zone net.zone root.zone /z/
grep -h 'DNSKEY 257' K.+*.key >/z/root.key
printf '. 3600000 NS ns.example.net.\nns.example.net. 3600000 A 10.254.98.53\n' >/z/root.hints
rm -r "$work"

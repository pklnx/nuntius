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
	echo 'ns A 203.0.113.53'
	echo 'front A 203.0.113.10'
	echo 'front AAAA 2001:db8:48::10'
	# For scripts/resolver-test.sh, without signatures: addresses that must never be
	# an answer, and a name server at such an address.
	echo 'loopback A 127.0.0.1'
	echo 'private A 10.1.2.3'
	echo 'private AAAA fd7c:3b9e:5a21:1::11'
	echo 'mapped AAAA ::ffff:10.1.2.3'
	echo 'metadata A 169.254.169.254'
	echo 'azure A 168.63.129.16'
	echo 'both A 203.0.113.10'
	echo 'both A 10.1.2.3'
	echo 'inside NS ns.inside'
	echo 'ns.inside A 10.1.2.3'
} >net
{
	soa letsencrypt.org.
	echo 'acme-v02.api CNAME front.example.net.'
	# Names below the issuer's, which the resolver opens too: a good one, one
	# whose signature is not its own (below), addresses that must never be an
	# answer, and a name server at such an address.
	echo '$ORIGIN acme-v02.api.letsencrypt.org.'
	echo 'good A 203.0.113.10'
	echo 'good AAAA 2001:db8:48::10'
	echo 'forged A 203.0.113.10'
	echo 'private A 172.29.1.11'
	echo 'private AAAA fd7c:3b9e:5a21:1::11'
	echo 'mapped AAAA ::ffff:172.29.1.11'
	echo 'metadata A 169.254.169.254'
	echo 'inside NS ns.inside'
	echo 'ns.inside A 172.29.1.11'
} >le
sign letsencrypt.org. letsencrypt.org.zone le
sed -i '/^forged\./s/203\.0\.113\.10$/203.0.113.66/' letsencrypt.org.zone
grep -q '^forged\..*203\.0\.113\.66$' letsencrypt.org.zone
{
	soa org.
	echo 'letsencrypt NS ns.example.net.'
	echo 'mail.example A 203.0.113.20'
	cat dsset-letsencrypt.org.
} >org
sign org. org.zone org
{
	soa net.
	echo 'example NS ns.example.net.'
	echo 'ns.example A 203.0.113.53'
} >netzone
sign net. net.zone netzone
{
	soa .
	echo 'org. NS ns.example.net.'
	echo 'net. NS ns.example.net.'
	echo 'ns.example.net. A 203.0.113.53'
	cat dsset-org. dsset-net.
} >root
sign . root.zone root
cp net /z/example.net.zone
cp letsencrypt.org.zone org.zone net.zone root.zone /z/
grep -h 'DNSKEY 257' K.+*.key >/z/root.key
printf '. 3600000 NS ns.example.net.\nns.example.net. 3600000 A 203.0.113.53\n' >/z/root.hints
rm -r "$work"

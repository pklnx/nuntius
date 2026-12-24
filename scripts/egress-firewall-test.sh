#!/bin/bash
# Tests deploy/control/egress.nft as shipped (pklnx/nuntius#102, proof 2 of the
# plan of #6), without Docker and without touching this host's rules: it runs in
# a network namespace of its own that plays the operator's host, with its own
# bridges, port publishing and neighbours. scripts/compose-egress-test.sh checks
# that the names and addresses in the file are the template's.
#
#   containers  nuntius, control-unbound (bridge nuntius-egress), edge-postfix
#               (bridge br-edge), as in docker-compose.yml
#   outside     public addresses, a local network, cloud metadata services
#
# Shown, over IPv4 and IPv6, TCP and UDP:
#   - without the file every connection opens, so that a closed one later
#     counts;
#   - with it nuntius reaches port 443 and control-unbound port 53 of public
#     addresses, and nothing else: no other port, private address, metadata
#     service, other container, published port or address of the host, and
#     nothing with another source address;
#   - mail in and out, the operator's access and their open connections go on;
#     the host gets answers to what it opens; connections that the file forbids
#     end, also those from before the load;
#   - a second load gives the same rules and leaves the other tables alone;
#     loaded before the bridge exists, and after Docker made its bridge and rules
#     again, it works too;
#   - its counters show whether it matches: with another bridge name (fails
#     open) they stay 0, as docs/operations/tls.md says.
#
# Usage: scripts/egress-firewall-test.sh   (needs root or sudo, nft, iproute2
# and python3)
set -euo pipefail

cd "$(dirname "$0")/.."
fail() {
	echo "FAIL egress firewall: $*" >&2
	exit 1
}
if [ "${1:-}" != inside ]; then
	# The resolver takes the same IPv4 ranges out of its answers, in both of its
	# lists, and all of IPv6 but 2000::/3.
	want="$(sed -n '/set blocked4/,/^	}/p' deploy/control/egress.nft | grep -oE '[0-9]+(\.[0-9]+){3}(/[0-9]+)?' | sort | xargs) 4000::/2 8000::/1 ::/3"
	for list in private-address do-not-query-address; do
		got=$(sed -n "s/^	$list: //p" deploy/control/unbound.conf | LC_ALL=C sort | xargs)
		[ "$got" = "$(xargs -n1 <<<"$want" | LC_ALL=C sort | xargs)" ] || fail "$list in unbound.conf has [$got], egress.nft closes [$want]"
	done
	echo "PASS the resolver and the firewall file close the same ranges"
	for c in nft ip unshare python3; do command -v "$c" >/dev/null || fail "$c is not installed"; done
	sudo=
	[ "$(id -u)" = 0 ] || sudo=sudo
	$sudo unshare --net --mount --pid --fork --kill-child --mount-proc bash scripts/egress-firewall-test.sh inside "$(readlink /proc/self/ns/net)"
	exit
fi
# Never load a rule on the real host: this must be another namespace, a new one.
[ "$(readlink /proc/self/ns/net)" != "${2:?}" ] || fail "not in a network namespace of its own"
[ "$(ip -o link show | grep -vc ' lo: ')" = 0 ] || fail "the network namespace is not new"
[ -z "$(nft list ruleset)" ] || fail "the network namespace has rules"
mount -t tmpfs tmpfs /run
file=$PWD/deploy/control/egress.nft

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0
ip link set lo up
for n in nuntius unbound edge out; do
	ip netns add "$n"
	ip -n "$n" link set lo up
done

# bridges_up: what Docker does for the two networks.
bridges_up() {
	local n
	ip link add nuntius-egress type bridge
	ip addr add 172.29.9.1/24 dev nuntius-egress
	ip addr add fd7c:3b9e:5a21:9::1/64 dev nuntius-egress nodad
	ip link add br-edge type bridge
	ip addr add 172.29.3.1/24 dev br-edge
	ip addr add fd7c:3b9e:5a21:3::1/64 dev br-edge nodad
	for n in nuntius:9:10:nuntius-egress unbound:9:53:nuntius-egress edge:3:10:br-edge; do
		IFS=: read -r name net host bridge <<<"$n"
		ip link add "v-$name" type veth peer name eth0 netns "$name"
		ip link set "v-$name" master "$bridge" up
		ip -n "$name" addr add "172.29.$net.$host/24" dev eth0
		ip -n "$name" addr add "fd7c:3b9e:5a21:$net::$host/64" dev eth0 nodad
		ip -n "$name" link set eth0 up
		ip link set "$bridge" up
		ip -n "$name" route add default via "172.29.$net.1"
		ip -n "$name" -6 route add default via "fd7c:3b9e:5a21:$net::1"
	done
	# A process can take its address on control-private as the source.
	ip -n nuntius addr add 172.29.1.10/32 dev eth0
	ip route add 172.29.1.10 dev nuntius-egress
	# Port 25 is published on the edge addresses.
	nft -f - <<-'RULES'
		table inet docker {
			chain prerouting {
				type nat hook prerouting priority dstnat;
				ip daddr 192.0.2.10 tcp dport 25 dnat ip to 172.29.3.10
				ip6 daddr 2001:db8::10 tcp dport 25 dnat ip6 to fd7c:3b9e:5a21:3::10
			}
			chain forward {
				type filter hook forward priority filter; policy accept;
			}
		}
	RULES
}
bridges_down() {
	nft delete table inet docker
	ip link del nuntius-egress
	ip link del br-edge
	for n in nuntius unbound edge; do ip link del "v-$n" 2>/dev/null || :; done
}

ip link add up0 type veth peer name eth0 netns out
ip addr add 203.0.113.1/24 dev up0
ip addr add 2001:db8:f::1/64 dev up0 nodad
ip link set up0 up
ip -n out addr add 203.0.113.2/24 dev eth0
ip -n out addr add 2001:db8:f::2/64 dev eth0 nodad
ip -n out link set eth0 up
ip -n out route add default via 203.0.113.1
ip -n out -6 route add default via 2001:db8:f::1
# The edge addresses of the host.
ip addr add 192.0.2.10/32 dev lo
ip addr add 2001:db8::10/128 dev lo nodad
private4="10.77.0.5 172.20.0.5 192.168.77.5 169.254.169.254 100.100.100.200 192.0.0.192 168.63.129.16 198.18.0.5"
private6="fd00:77::5 fd00:ec2::254 64:ff9b::a4d:5 2001:db8:1::5"
for a in $private4; do
	ip -n out addr add "$a/32" dev lo
	ip route add "$a" via 203.0.113.2
done
for a in $private6; do
	ip -n out addr add "$a/128" dev lo nodad
	ip -6 route add "$a" via 2001:db8:f::2
done
bridges_up

cat >/run/probe.py <<'EOF_PY'
import concurrent.futures, os, signal, socket, sys, threading


def serve(ports):
    """Echoes on TCP and UDP ports of every address of the namespace."""
    def echo(c):
        with c:
            while data := c.recv(100):
                c.sendall(data)

    def accept(s):
        while True:
            threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()

    def udp(s):
        while True:
            data, info, _, peer = s.recvmsg(100, 200)
            # Answer from the address that was asked.
            s.sendmsg([data], info, 0, peer)

    for port in ports:
        s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True, backlog=100)
        threading.Thread(target=accept, args=(s,), daemon=True).start()
        u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        u.bind(("::", port))
        threading.Thread(target=udp, args=(u,), daemon=True).start()
    print("ready", flush=True)
    signal.pause()


def ask(number, line):
    proto, src, dst, port = line.split()[1:5]
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, kind) as s:
        s.settimeout(3)
        try:
            # A UDP source port of its own, never one of an earlier check: conntrack
            # would still know that flow and take the packet for part of it.
            own = int(sys.argv[2]) + number if proto == "udp" else 0
            if src != "-" or own:
                s.bind(("" if src == "-" else src, own))
            s.connect((dst, int(port)))
            s.sendall(b"x")
            return "open" if s.recv(1) == b"x" else "closed"
        except OSError:
            return "closed"


def check():
    """Reads '<open|closed> <proto> <source> <address> <port>' lines."""
    lines = [l.strip() for l in sys.stdin if l.strip()]
    with concurrent.futures.ThreadPoolExecutor(len(lines)) as pool:
        wrong = [f"{l}: {got}" for l, got in zip(lines, pool.map(ask, range(len(lines)), lines)) if l.split()[0] != got]
    print("\n".join(wrong))
    sys.exit(bool(wrong))


def hold(addresses):
    """Keeps a connection to each address and uses it for each line on stdin."""
    conns = []
    for x in addresses:
        proto, address, port = x.split("/")
        c = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET,
                          socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
        c.settimeout(3)
        c.connect((address, int(port)))
        conns.append(c)
    print("open", flush=True)
    for _ in sys.stdin:
        for c in conns:
            c.sendall(b"x")
            if c.recv(1) != b"x":
                sys.exit("a connection ended")
        print("alive", flush=True)


mode = sys.argv[1]
if mode == "serve":
    serve([int(p) for p in sys.argv[2:]])
elif mode == "check":
    check()
else:
    hold(sys.argv[2:])
EOF_PY

# The servers print "ready" once they listen; all end with this namespace.
start() { # <where> <ports...>
	local where=$1 in=()
	shift
	[ "$where" = host ] || in=(ip netns exec "$where")
	mkfifo "/run/$where.ready"
	"${in[@]}" python3 /run/probe.py serve "$@" >"/run/$where.ready" &
	read -r -t 30 _ <"/run/$where.ready" || fail "the server in $where did not start"
}
start out 22 25 53 80 443
start host 22 443 5432
start edge 25 443
start nuntius 8080

n4=172.29.9.10 u4=172.29.9.53 n6=fd7c:3b9e:5a21:9::10 u6=fd7c:3b9e:5a21:9::53
public4=203.0.113.2 public6=2001:db8:f::2
host4="172.29.9.1 192.0.2.10 203.0.113.1" host6="fd7c:3b9e:5a21:9::1 2001:db8::10 2001:db8:f::1"

allowed_nuntius="tcp $n4 $public4 443
tcp $n6 $public6 443"
allowed_unbound=$(for p in tcp udp; do echo "$p $u4 $public4 53"; echo "$p $u6 $public6 53"; done)
# blocked <own port> <other ports> <IPv4 source> <IPv6 source>
blocked() {
	local a p
	for p in $2; do echo "tcp $3 $public4 $p"; echo "tcp $4 $public6 $p"; done
	for a in $private4; do echo "tcp $3 $a $1"; done
	for a in ${private6% *}; do echo "tcp $4 $a $1"; done
	for a in $host4; do echo "tcp $3 $a 22"; echo "tcp $3 $a 443"; echo "udp $3 $a 22"; done
	for a in $host6; do echo "tcp $4 $a 22"; echo "tcp $4 $a 443"; echo "udp $4 $a 22"; done
	# Another container, and the port it has published.
	echo "tcp $3 172.29.3.10 443"
	echo "tcp $4 fd7c:3b9e:5a21:3::10 443"
	echo "tcp $3 192.0.2.10 25"
	echo "tcp $4 2001:db8::10 25"
}
blocked_nuntius=$(
	blocked 443 "22 25 53 80" $n4 $n6
	echo "udp $n4 $public4 443"
	echo "udp $n4 $public4 53"
	echo "udp $n6 $public6 443"
	# Its address on control-private as the source.
	echo "tcp 172.29.1.10 $public4 443"
)
blocked_unbound=$(
	blocked 53 "22 25 80 443" $u4 $u6
	for a in $private4; do echo "udp $u4 $a 53"; done
	for a in ${private6% *}; do echo "udp $u6 $a 53"; done
)
# What the file must never touch: mail out and in, the operator, the host.
others() {
	run edge open <<<"$(printf 'tcp - %s 25\n' $public4 $public6; printf 'udp - %s 53\n' $public4 $public6; echo "tcp - 192.168.77.5 443"; echo "tcp - 172.29.3.1 22")"
	run out open <<<"$(printf 'tcp - %s 25\n' 192.0.2.10 2001:db8::10; printf 'tcp - %s 22\n' 192.0.2.10 2001:db8::10 203.0.113.1)"
	run host open <<<"$(printf 'tcp - %s 443\n' $public4 $public6 192.168.77.5; echo "tcp - 172.29.3.10 25"
		# The host gets answers from a container on the bridge.
		printf '%s\n' "tcp - $n4 8080" "udp - $n4 8080" "tcp - $n6 8080" "udp - $n6 8080")"
}
# run <where> <open|closed>: the cases on stdin have this result. Each call has
# its own 200 UDP source ports, below those that the kernel gives out.
ports=10000
run() {
	local in=() out
	ports=$((ports + 200))
	[ "$ports" -lt 32000 ] || fail "no UDP source ports left"
	[ "$1" = host ] || in=(ip netns exec "$1")
	out=$(sed "/./s/^/$2 /" | "${in[@]}" python3 /run/probe.py check "$ports") || fail "$when: from $1, wanted and got: $out"
}
# all <open|closed>: the result of what the file blocks.
all() {
	run nuntius open <<<"$allowed_nuntius"
	run unbound open <<<"$allowed_unbound"
	run nuntius "$1" <<<"$blocked_nuntius"
	run unbound "$1" <<<"$blocked_unbound"
	others
	echo "PASS $when: $(wc -l <<<"$blocked_nuntius
$blocked_unbound" | tr -d ' ') other connections are $1; the issuer, DNS, mail and the operator go on"
}
# dropped: how many packets the last rule of the chains out and host dropped, and
# how many came from the bridge at all.
counted() { nft list table inet nuntius_egress | awk -v what="$1" '$0 ~ what { for (i = 1; i < NF; i++) if ($i == "packets") n += $(i + 1) } END { print n + 0 }'; }

when="without the file"
all open

# Connections of the operator and of mail, open before the load.
coproc HELD { ip netns exec out python3 /run/probe.py hold tcp/192.0.2.10/22 tcp/192.0.2.10/25 tcp/2001:db8::10/22; }
held() {
	echo >&"${HELD[1]}"
	read -r -t 30 line <&"${HELD[0]}" && [ "$line" = alive ] || fail "$when: an open connection of the operator or of mail ended"
}
read -r -t 30 line <&"${HELD[0]}" && [ "$line" = open ] || fail "no connections to hold"

# Connections of nuntius that the file will forbid, to the outside and to the
# host. Each has its own process, because each must end.
declare -A old=()
forbidden=(tcp/$public4/25 udp/$public4/53 tcp/172.29.9.1/22 udp/172.29.9.1/22 udp/${host6%% *}/22)
for f in "${forbidden[@]}"; do
	log=/run/old.${f//\//_}
	mkfifo "$log.in"
	ip netns exec nuntius python3 /run/probe.py hold "$f" <"$log.in" >"$log" 2>&1 &
	old[$f]=$!
	exec {fd}>"$log.in"
	fds+=("$fd")
	echo >&"$fd"
	for ((i = 0; i < 300; i++)); do
		! grep -q alive "$log" || break
		sleep 0.1
	done
	grep -q alive "$log" || fail "no forbidden connection to hold: $f: $(cat "$log")"
done

docker_rules=$(nft list table inet docker)
when="loaded once"
nft -c -f "$file"
nft -f "$file"
held
for fd in "${fds[@]}"; do
	echo >&"$fd"
	exec {fd}>&-
done
for f in "${forbidden[@]}"; do
	! wait "${old[$f]}" || fail "$when: a forbidden connection from before the load goes on: $f"
done
echo "PASS $when: ${#forbidden[@]} forbidden connections from before the load ended"
all closed
rules=$(nft -s list ruleset)
when="loaded twice"
nft -f "$file"
held
[ "$(nft -s list ruleset)" = "$rules" ] || fail "a second load changes the rules: $(diff <(echo "$rules") <(nft -s list ruleset))"
[ "$(nft list table inet docker)" = "$docker_rules" ] || fail "the file changes Docker's table"
[ "$(counted 'jump')" = 0 ] || fail "the counters do not start again with a load"
all closed
[ "$(counted 'jump out')" -gt 0 ] && [ "$(counted 'jump host')" -gt 0 ] || fail "the counters do not count"

# Docker makes its bridges and rules again; the file stays as it is. This is
# also the order at boot: the file first, then the bridge.
when="after Docker made its networks again"
bridges_down
bridges_up
all closed

# A local network with public addresses, added as the file says.
when="with a local network added"
sed 's|^\(\t\ttype ipv6_addr\)$|\1\n\t\telements = { 2001:db8:1::/48 }|' "$file" >/run/local.nft
run nuntius open <<<"tcp $n6 2001:db8:1::5 443"
nft -f /run/local.nft
run nuntius closed <<<"tcp $n6 2001:db8:1::5 443"
all closed

# A wrong bridge name fails open, and the counters say so.
when="with another bridge name"
sed 's/^define egress_bridge = .*/define egress_bridge = "another"/' "$file" >/run/other.nft
nft -f /run/other.nft
all open
[ "$(counted 'jump')" = 0 ] || fail "the counters count without a matching bridge"
echo "PASS $when: the counters stay 0"

# Wrong addresses block everything.
when="with other addresses"
sed 's/^\(define [nu].* = \)172\.29/\1172.28/; s/^\(define [nu].* = \)fd7c/\1fd7d/' "$file" >/run/addresses.nft
nft -f /run/addresses.nft
run nuntius closed <<<"$allowed_nuntius"
run unbound closed <<<"$allowed_unbound"
others
echo "PASS $when: nothing gets out, mail and the operator go on"

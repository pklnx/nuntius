#!/bin/bash
# Tests deploy/control/egress.nft (pklnx/nuntius#102, proof 2 of the plan of #6)
# and deploy/edge/egress.nft as shipped, without Docker and without touching this host's rules: it runs in
# a network namespace of its own that plays the operator's host, with its own
# bridges, port publishing and neighbours. scripts/compose-egress-test.sh checks
# that the names and addresses in the files are the template's.
#
#   containers  nuntius, control-unbound (bridge nuntius-egress), edge-postfix
#               (bridge nuntius-edge), as in docker-compose.yml
#   outside     public addresses, a local network, cloud metadata services
#
# Shown for control's file, over IPv4 and IPv6, TCP, UDP, ping and a protocol that
# is none of these:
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
# Then for the edge's file, next to control's:
#   - the edge opens no connection, wherever to, also none that it had open before
#     the load, and sends no ping and no other protocol; it answers clients and the host, also when no neighbour is known;
#   - one client, an IPv4 address or an IPv6 /64, gets as many connections to each
#     mail port as the file says, and further ones are refused at once; others get
#     in; connections from before the load go on, however many;
#   - a client without connections is forgotten, and a full list limits nobody
#     else; without the right bridge name nothing is limited.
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
	# The resolvers take the same IPv4 ranges out of their answers, in both of their
	# lists, and all of IPv6 but 2000::/3.
	want="$(sed -n '/set blocked4/,/^	}/p' deploy/control/egress.nft | grep -oE '[0-9]+(\.[0-9]+){3}(/[0-9]+)?' | sort | xargs) 4000::/2 8000::/1 ::/3"
	for conf in deploy/control/unbound.conf deploy/resolver/unbound.conf; do
		for list in private-address do-not-query-address; do
			got=$(sed -n "s/^	$list: //p" "$conf" | LC_ALL=C sort | xargs)
			[ "$got" = "$(xargs -n1 <<<"$want" | LC_ALL=C sort | xargs)" ] || fail "$list in $conf has [$got], egress.nft closes [$want]"
		done
	done
	echo "PASS the resolvers and the firewall file close the same ranges"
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
	ip link add nuntius-edge type bridge
	ip addr add 172.29.3.1/24 dev nuntius-edge
	ip addr add fd7c:3b9e:5a21:3::1/64 dev nuntius-edge nodad
	for n in nuntius:9:10:nuntius-egress unbound:9:53:nuntius-egress edge:3:10:nuntius-edge; do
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
	# The mail ports are published on the edge addresses.
	nft -f - <<-'RULES'
		table inet docker {
			chain prerouting {
				type nat hook prerouting priority dstnat;
				ip daddr 192.0.2.10 tcp dport { 25, 465, 587, 993, 995 } dnat ip to 172.29.3.10
				ip6 daddr 2001:db8::10 tcp dport { 25, 465, 587, 993, 995 } dnat ip6 to fd7c:3b9e:5a21:3::10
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
	ip link del nuntius-edge
	for n in nuntius unbound edge; do ip link del "v-$n" 2>/dev/null || :; done
}

ip link add up0 type veth peer name eth0 netns out
ip addr add 203.0.113.1/24 dev up0
ip addr add 2001:db8:f::1/64 dev up0 nodad
ip link set up0 up
ip -n out addr add 203.0.113.2/24 dev eth0
ip -n out addr add 2001:db8:f::2/64 dev eth0 nodad
# A second client, and for IPv6 one in the same /64, which differs in its first bit
# after the 64, and one in the /64 next to it.
ip -n out addr add 203.0.113.3/24 dev eth0
ip -n out addr add 2001:db8:f:0:8000::3/64 dev eth0 nodad
ip -n out addr add 2001:db8:f:1::2/128 dev lo nodad
ip -6 route add 2001:db8:f:1::/64 via 2001:db8:f::2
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
import concurrent.futures, os, signal, socket, sys, threading, time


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
    for family in (socket.AF_INET, socket.AF_INET6):
        threading.Thread(target=other, args=(family,), daemon=True).start()
    print("ready", flush=True)
    signal.pause()


OTHER = 253  # a protocol number for experiments (RFC 3692)


def other(family):
    """Answers a question in this protocol, from the address that was asked."""
    s = socket.socket(family, socket.SOCK_RAW, OTHER)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    while True:
        data, info, _, peer = s.recvmsg(100, 200)
        if family == socket.AF_INET:
            own, data = socket.inet_ntoa(data[16:20]), data[20:]
        else:
            own = socket.inet_ntop(family, info[0][2][:16])
        if data == b"ask":
            with socket.socket(family, socket.SOCK_RAW, OTHER) as a:
                a.bind((own, 0))
                a.sendto(b"answer", (peer[0], 0))


def raw(proto, number, src, dst):
    """One ping, or one question in the other protocol."""
    v6 = ":" in dst
    kind = OTHER if proto == "other" else socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    ask = b"ask"
    if proto == "ping":
        ask = bytes([128 if v6 else 8, 0, 0, 0]) + number.to_bytes(2, "big") + b"\0\1"
        if not v6:  # the kernel sums only ICMPv6
            total = 0x0800 + number + 1
            ask = ask[:2] + (0xFFFF - (total & 0xFFFF) - (total >> 16)).to_bytes(2, "big") + ask[4:]
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW, kind) as s:
        s.settimeout(3)
        s.bind((src, 0))
        s.connect((dst, 0))
        s.send(ask)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            got = s.recv(100)[0 if v6 else 20:]
            if got == b"answer" or proto == "ping" and got[0] == (129 if v6 else 0) and got[4:6] == ask[4:6]:
                return "open"
    return "closed"


def ask(number, line):
    proto, src, dst, port = line.split()[1:5]
    if proto in ("ping", "other"):
        try:
            return raw(proto, int(sys.argv[2]) + number, src, dst)
        except OSError:
            return "closed"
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
        except ConnectionRefusedError:
            return "refused" if proto == "udp" else "closed"
        except OSError:
            return "closed"


def check():
    """Reads '<open|closed|refused> <proto> <source> <address> <port>' lines."""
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
    for line in sys.stdin:
        if line == "end\n":
            break
        use(conns)
        print("alive", flush=True)


def fill(number, src, dst, port):
    """Opens this many connections one after another and keeps them, as hold."""
    conns, refused = [], 0
    for _ in range(int(number)):
        c = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET)
        c.settimeout(3)
        c.bind((src, 0))
        try:
            c.connect((dst, int(port)))
        except ConnectionRefusedError:
            refused += 1
            continue
        conns.append(c)
    use(conns)
    print(f"open {len(conns)} refused {refused}", flush=True)
    for line in sys.stdin:
        if line == "end\n":
            break
        use(conns)
        print("alive", flush=True)


def use(conns):
    for c in conns:
        c.sendall(b"x")
        if c.recv(1) != b"x":
            sys.exit("a connection ended")


mode = sys.argv[1]
if mode == "serve":
    serve([int(p) for p in sys.argv[2:]])
elif mode == "check":
    check()
elif mode == "fill":
    fill(*sys.argv[2:])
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
start edge 25 443 465 587 993 995 8080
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
	for p in ping other; do
		for a in $public4 169.254.169.254 $host4; do echo "$p $3 $a -"; done
		for a in $public6 fd00:ec2::254 $host6; do echo "$p $4 $a -"; done
	done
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
edge_opens=open # closed once the edge's file is loaded
others() {
	run edge "$edge_opens" <<<"$(printf 'tcp - %s 25\n' $public4 $public6; printf 'udp - %s 53\n' $public4 $public6; echo "tcp - 192.168.77.5 443"; echo "tcp - 172.29.3.1 22")"
	run out open <<<"$(printf 'tcp - %s 25\n' 192.0.2.10 2001:db8::10; printf 'tcp - %s 22\n' 192.0.2.10 2001:db8::10 203.0.113.1)"
	run host open <<<"$(printf 'tcp - %s 443\n' $public4 $public6 192.168.77.5; echo "tcp - 172.29.3.10 25"
		# The host gets answers from a container on the bridge.
		printf '%s\n' "tcp - $n4 8080" "udp - $n4 8080" "tcp - $n6 8080" "udp - $n6 8080")"
}
# run <where> <open|closed>: the cases on stdin have this result. Each call has
# its own 150 UDP source ports, below those that the kernel gives out.
ports=10000
run() {
	local in=() out
	ports=$((ports + 150))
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
# counted <rule> [table]: how many packets the rules with this text have seen.
counted() { nft list table inet "${2:-nuntius_egress}" | awk -v what="$1" '$0 ~ what { for (i = 1; i < NF; i++) if ($i == "packets") n += $(i + 1) } END { print n + 0 }'; }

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

# ---- the edge's file, next to control's ----

edge_file=deploy/edge/egress.nft
nft -f "$file"
edge4=172.29.3.10 edge6=fd7c:3b9e:5a21:3::10
blocked_edge=$(
	for p in 22 25 53 80 443; do echo "tcp $edge4 $public4 $p"; echo "tcp $edge6 $public6 $p"; done
	for p in 25 53 443; do echo "udp $edge4 $public4 $p"; echo "udp $edge6 $public6 $p"; done
	for a in $private4; do echo "tcp $edge4 $a 443"; echo "udp $edge4 $a 53"; done
	for a in $private6; do echo "tcp $edge6 $a 443"; echo "udp $edge6 $a 53"; done
	for a in ${host4/172.29.9.1/172.29.3.1}; do echo "tcp $edge4 $a 22"; echo "tcp $edge4 $a 443"; echo "udp $edge4 $a 22"; done
	for a in ${host6/5a21:9::1/5a21:3::1}; do echo "tcp $edge6 $a 22"; echo "tcp $edge6 $a 443"; echo "udp $edge6 $a 22"; done
	for p in ping other; do
		for a in $public4 $private4 ${host4/172.29.9.1/172.29.3.1}; do echo "$p $edge4 $a -"; done
		for a in $public6 $private6 ${host6/5a21:9::1/5a21:3::1}; do echo "$p $edge6 $a -"; done
	done
)
# all_edge <open|closed>: what the edge opens. Clients and the host reach it, also
# when neither knows the other's hardware address.
all_edge() {
	edge_opens=$1
	run edge "$1" <<<"$blocked_edge"
	ip neigh flush dev nuntius-edge
	ip -n edge neigh flush dev eth0
	run out open <<<"$(for p in 25 465 587 993 995; do printf "tcp - %s $p\n" 192.0.2.10 2001:db8::10; done)"
	ip neigh flush dev nuntius-edge
	run host open <<<"$(printf '%s 8080\n' "tcp - $edge4" "udp - $edge4" "tcp - $edge6" "udp - $edge6")"
	# An error about a client's packet or the host's is an answer too.
	run out refused <<<"$(printf 'udp - %s 9999\n' $edge4 $edge6)"
	run host refused <<<"$(printf 'udp - %s 9999\n' $edge4 $edge6)"
	all closed # control's file does its work next to it
	echo "PASS $when: $(wc -l <<<"$blocked_edge" | tr -d ' ') connections of the edge are $1; clients and the host reach it"
}

# keep <name> <where> <probe arguments...>: a probe that keeps connections until
# drop; its first line goes to $kept. alive: they all go on.
declare -A keeper=() keep_in=() keep_out=()
keep() {
	local name=$1 where=$2 in out
	shift 2
	mkfifo "/run/keep.$name.in" "/run/keep.$name.out"
	ip netns exec "$where" python3 /run/probe.py "$@" <"/run/keep.$name.in" >"/run/keep.$name.out" 2>/dev/null &
	keeper[$name]=$!
	exec {in}>"/run/keep.$name.in" {out}<"/run/keep.$name.out"
	rm "/run/keep.$name.in" "/run/keep.$name.out"
	keep_in[$name]=$in keep_out[$name]=$out
	read -r -t 60 kept <&"$out" || fail "$when: no connections for $name"
}
alive() {
	local line
	echo >&"${keep_in[$1]}"
	read -r -t 30 line <&"${keep_out[$1]}" && [ "$line" = alive ]
}
drop() {
	local in=${keep_in[$1]} out=${keep_out[$1]}
	# In a subshell, because the probe may have ended. Later probes have a copy of
	# its input, so closing that is no end.
	(echo end >&"$in") 2>/dev/null || :
	exec {in}>&-
	wait "${keeper[$1]}" || :
	exec {out}<&-
	unset "keeper[$1]" "keep_in[$1]" "keep_out[$1]"
}
# forgotten: the file remembers no client.
forgotten() {
	local i got
	for ((i = 0; i < 1200; i++)); do
		got=$(nft list table inet nuntius_edge)
		[[ $got == *'elements = '* ]] || return 0
		sleep 0.1
	done
	fail "$when: clients without connections are still in the lists: $got"
}

when="without the edge's file"
all_edge open
# limit <ports>: the number in the file, the same for IPv4 and IPv6.
limit() { sed -n "s/^\t\ttcp dport $1 add @clients[46] .* ct count over \([0-9]*\) }.*/\1/p" "$edge_file" | uniq; }
imap=$(limit 993) pop3=$(limit 995) smtp=$(limit '{ 25, 465, 587 }')
[[ "$imap $pop3 $smtp" =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]] || fail "limits in $edge_file: 993 [$imap], 995 [$pop3], SMTP [$smtp]"
# From before the load: more connections of one client than the file permits, and
# what the edge has opened itself.
keep before4 out fill $((imap + 5)) $public4 192.0.2.10 993
[ "$kept" = "open $((imap + 5)) refused 0" ] || fail "$when: one client got: $kept"
keep before6 out fill $((smtp + 5)) $public6 2001:db8::10 465
[ "$kept" = "open $((smtp + 5)) refused 0" ] || fail "$when: one client got: $kept"
keep opened4 edge hold tcp/$public4/25
keep opened6 edge hold udp/$public6/53
keep openedhost edge hold tcp/172.29.3.1/22

when="with the edge's file"
nft -c -f "$edge_file"
nft -f "$edge_file"
for k in before4 before6; do
	alive "$k" || fail "$when: a client's connection from before the load ended ($k)"
	drop "$k"
done
for k in opened4 opened6 openedhost; do
	! alive "$k" || fail "$when: what the edge opened before the load goes on ($k)"
	drop "$k"
done
echo "PASS $when: clients' connections from before the load go on, those that the edge opened end"
all_edge closed
[ "$(counted 'jump out' nuntius_edge)" -gt 0 ] && [ "$(counted 'jump host' nuntius_edge)" -gt 0 ] && [ "$(counted 'jump clients' nuntius_edge)" -gt 0 ] ||
	fail "$when: its counters do not count"
forgotten

# limits: every port at the same time, each full with one client.
limits() {
	local p n
	for p in 993:$imap 995:$pop3 25:$smtp 465:$smtp 587:$smtp; do
		n=${p#*:} p=${p%:*}
		keep "4-$p" out fill $((n + 5)) $public4 192.0.2.10 "$p"
		[ "$kept" = "open $n refused 5" ] || fail "$when: port $p, IPv4, one address, want $n connections, got: $kept"
		keep "6-$p" out fill $((n + 5)) $public6 2001:db8::10 "$p"
		[ "$kept" = "open $n refused 5" ] || fail "$when: port $p, IPv6, one address, want $n connections, got: $kept"
		run out closed <<<"tcp 2001:db8:f:0:8000::3 2001:db8::10 $p"
		run out open <<<"tcp 203.0.113.3 192.0.2.10 $p
tcp 2001:db8:f:1::2 2001:db8::10 $p"
	done
	for p in "${!keeper[@]}"; do
		alive "$p" || fail "$when: a permitted connection ended ($p)"
		drop "$p"
	done
	forgotten
}
limits
echo "PASS $when: one client gets $imap connections on 993, $pop3 on 995 and $smtp each on 25, 465 and 587; others get in, and nobody without a connection is remembered"

when="with the edge's file loaded twice"
rules=$(nft -s list ruleset)
nft -f "$edge_file"
[ "$(nft -s list ruleset)" = "$rules" ] || fail "$when: the rules differ: $(diff <(echo "$rules") <(nft -s list ruleset))"
when="with the edge's file, after Docker made its networks again"
bridges_down
bridges_up
all_edge closed
forgotten
limits
echo "PASS $when: the limits hold"

# A full list, here with one place, limits nobody else and keeps nobody out.
when="with a full list of clients"
sed 's/^\(\t\tsize\) 65535$/\1 1/' "$edge_file" >/run/full.nft
nft -f /run/full.nft
keep one out fill $((smtp + 5)) $public4 192.0.2.10 465
[ "$kept" = "open $smtp refused 5" ] || fail "$when: the client in the list got: $kept"
keep two out fill $((smtp + 5)) 203.0.113.3 192.0.2.10 465
[ "$kept" = "open $((smtp + 5)) refused 0" ] || fail "$when: a further client got: $kept"
drop one
drop two
echo "PASS $when: further clients get in, without a limit"

when="with another name for the edge's bridge"
sed 's/^define edge_bridge = .*/define edge_bridge = "another"/' "$edge_file" >/run/other-edge.nft
nft -f /run/other-edge.nft
all_edge open
keep any out fill $((smtp + 5)) $public4 192.0.2.10 465
[ "$kept" = "open $((smtp + 5)) refused 0" ] || fail "$when: one client got: $kept"
drop any
[ "$(counted 'jump' nuntius_edge)" = 0 ] || fail "$when: the counters count"
echo "PASS $when: nothing is limited, and the counters stay 0"

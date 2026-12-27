#!/bin/bash
# Tests deploy/control/egress.nft (pklnx/nuntius#102, proof 2 of the plan of #6),
# deploy/edge/egress.nft and deploy/filter/egress.nft (pklnx/nuntius#158) as shipped,
# without Docker and without touching this host's rules: it runs in
# a network namespace of its own that plays the operator's host, with its own
# bridges, port publishing and neighbours. scripts/compose-egress-test.sh checks
# that the names and addresses in the files are the template's.
#
#   containers  nuntius, control-unbound (bridge nuntius-egress), edge-postfix,
#               edge-dovecot, edge-acme, edge-unbound (bridge nuntius-edge),
#               filter-unbound and the later freshclam (bridge nuntius-filter),
#               as in docker-compose.yml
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
#   - Postfix reaches port 25 and edge-unbound port 53 of public addresses, and
#     nothing else; Dovecot and the ACME responder reach nothing. What the file
#     forbids ends, also from before the load; all answer clients and the host,
#     also when no neighbour is known;
#   - no container gets a packet out with the address of Postfix or edge-unbound,
#     without capabilities as in the template, and also not as root, whom the
#     kernel lets forge IPv4 addresses too. Counted are packets, not connections:
#     each was seen on the bridge, and none outside. Without the MAC addresses in
#     the rules they arrive, and without any address Dovecot reaches port 25;
#   - over the file of 0.2.0 (scripts/testdata/firewall), which lets nothing out,
#     the new one opens the two ways, and clients keep their connections;
#   - one client, an IPv4 address or an IPv6 /64, gets as many connections to each
#     mail port as the file says, and further ones are refused at once; others get
#     in; connections from before the load go on, however many;
#   - a client without connections is forgotten, and a full list limits nobody
#     else; without the right bridge name nothing is limited; with other IP or MAC
#     addresses nothing gets out and clients still get in.
#
# And for the filter's file, next to both: filter-unbound reaches port 53 and
# freshclam port 443 of public addresses, and nothing else.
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
	# The three firewall files close the same IPv4 ranges. The resolvers take them out
	# of their answers, in both of their lists, and all of IPv6 but 2000::/3.
	ranges() { sed -n '/set blocked4/,/^	}/p' "$1" | grep -oE '[0-9]+(\.[0-9]+){3}(/[0-9]+)?' | sort | xargs; }
	want=$(ranges deploy/control/egress.nft)
	for conf in deploy/edge/egress.nft deploy/filter/egress.nft; do
		got=$(ranges "$conf")
		[ "$got" = "$want" ] || fail "blocked4 in $conf has [$got], deploy/control/egress.nft has [$want]"
	done
	want+=" 4000::/2 8000::/1 ::/3"
	for conf in deploy/control/unbound.conf deploy/resolver/unbound.conf; do
		for list in private-address do-not-query-address; do
			got=$(sed -n "s/^	$list: //p" "$conf" | LC_ALL=C sort | xargs)
			[ "$got" = "$(xargs -n1 <<<"$want" | LC_ALL=C sort | xargs)" ] || fail "$list in $conf has [$got], egress.nft closes [$want]"
		done
	done
	echo "PASS the resolvers and the firewall files close the same ranges"
	for c in nft ip unshare setpriv python3; do command -v "$c" >/dev/null || fail "$c is not installed"; done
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
edge_file=deploy/edge/egress.nft
filter_file=deploy/filter/egress.nft

# <name>:<network>:<host>:<bridge>, and a MAC address where the template fixes one.
mac() { sed -n "s/^define $1_mac = //p" "$edge_file"; }
containers="nuntius:9:10:nuntius-egress:
unbound:9:53:nuntius-egress:
edge:3:10:nuntius-edge:$(mac postfix)
dovecot:3:11:nuntius-edge:
acme:3:20:nuntius-edge:
edge-unbound:3:53:nuntius-edge:$(mac unbound)
flt-unbound:10:53:nuntius-filter:
freshclam:10:12:nuntius-filter:"

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0
# The kernel limits how many ICMP errors a namespace sends. It then drops one without
# a word, and a refused UDP packet looks like a lost one. Two at the same moment are
# enough, when the allowance is empty, as it is in a new namespace. So no type counts
# towards these limits here. The second value is a list, and type 0 is never sent.
no_icmp_limits="net.ipv4.icmp_ratemask=0 net.ipv6.icmp.ratemask=0"
sysctl -qw $no_icmp_limits
ip link set lo up
for n in out $(cut -d: -f1 <<<"$containers"); do
	ip netns add "$n"
	ip netns exec "$n" sysctl -qw $no_icmp_limits
	ip -n "$n" link set lo up
done

# bridges_up: what Docker does for the three networks.
bridges_up() {
	local n name net host bridge mac
	for n in nuntius-egress:9 nuntius-edge:3 nuntius-filter:10; do
		ip link add "${n%:*}" type bridge
		ip addr add "172.29.${n#*:}.1/24" dev "${n%:*}"
		ip addr add "fd7c:3b9e:5a21:${n#*:}::1/64" dev "${n%:*}" nodad
	done
	while IFS=: read -r name net host bridge mac; do
		ip link add "v-$name" type veth peer name eth0 netns "$name"
		[ -z "$mac" ] || ip -n "$name" link set eth0 address "$mac"
		ip link set "v-$name" master "$bridge" up
		ip -n "$name" addr add "172.29.$net.$host/24" dev eth0
		ip -n "$name" addr add "fd7c:3b9e:5a21:$net::$host/64" dev eth0 nodad
		ip -n "$name" link set eth0 up
		ip link set "$bridge" up
		ip -n "$name" route add default via "172.29.$net.1"
		ip -n "$name" -6 route add default via "fd7c:3b9e:5a21:$net::1"
	done <<<"$containers"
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
			# So that a neighbour of Postfix can use a published port too.
			chain postrouting {
				type nat hook postrouting priority srcnat;
				ip saddr 172.29.3.0/24 oifname "nuntius-edge" ct status dnat masquerade
				ip6 saddr fd7c:3b9e:5a21:3::/64 oifname "nuntius-edge" ct status dnat masquerade
			}
			chain forward {
				type filter hook forward priority filter; policy accept;
			}
		}
	RULES
}
bridges_down() {
	nft delete table inet docker
	for n in nuntius-egress nuntius-edge nuntius-filter; do ip link del "$n"; done
	for n in $(cut -d: -f1 <<<"$containers"); do ip link del "v-$n" 2>/dev/null || :; done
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
import concurrent.futures, os, signal, socket, struct, sys, threading, time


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


def forge(first):
    """Sends one packet for each line '<proto> <source> <address> <port>', from a port
    of its own, and says whether the kernel really sent it. The source need not
    be an address of this container."""
    conns = []
    for number, line in enumerate(sys.stdin):
        proto, src, dst, port = line.split()
        v6, own = ":" in dst, int(first) + number
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                          socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
        conns.append(s)
        s.setblocking(False)
        try:
            # IP_TRANSPARENT for root, IP_FREEBIND for everybody.
            option = (75, 78)[os.getuid() != 0] if v6 else (19, 15)[os.getuid() != 0]
            s.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, option, 1)
            s.bind((src, own))
            if proto == "udp":
                s.sendto(b"x", (dst, int(port)))
            else:
                try:
                    s.connect((dst, int(port)))
                except BlockingIOError:
                    pass  # the opening packet is on its way
            print("sent", proto, src, own, dst, port)
        except OSError:
            print("refused", proto, src, own, dst, port)


def record(interface):
    """Prints each TCP and UDP packet that comes in on the interface."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    s.bind((interface, 3))
    print("ready", flush=True)
    while True:
        data, info = s.recvfrom(4000)
        if info[2] == socket.PACKET_OUTGOING:
            continue
        if info[1] == 0x86DD:
            proto, own, to, rest = data[6], data[8:24], data[24:40], data[40:]
            own, to = (socket.inet_ntop(socket.AF_INET6, a) for a in (own, to))
        elif info[1] == 0x0800:
            proto, own, to, rest = data[9], data[12:16], data[16:20], data[(data[0] & 15) * 4:]
            own, to = socket.inet_ntoa(own), socket.inet_ntoa(to)
        else:
            continue
        if proto in (6, 17):
            ports = struct.unpack("!HH", rest[:4])
            print("tcp" if proto == 6 else "udp", own, ports[0], to, ports[1], flush=True)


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
elif mode == "forge":
    forge(sys.argv[2])
elif mode == "record":
    record(sys.argv[2])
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
# Ports that no rule names, so that a further port in an accept rule shows.
other_ports="587 853 8443 40000"
start out 22 25 53 80 443 $other_ports
start host 22 25 53 443 5432
start edge 25 443 465 587 993 995 8080
start nuntius 8080
start flt-unbound 8080

n4=172.29.9.10 u4=172.29.9.53 n6=fd7c:3b9e:5a21:9::10 u6=fd7c:3b9e:5a21:9::53
public4=203.0.113.2 public6=2001:db8:f::2
# The first packets over the new way out can get lost. The kernel asks for the
# neighbour again only after a second, and of the many packets of a check just some
# wait for that. So the checks begin when the outside has answered the host.
for ((i = 0; i < 30; i++)); do
	! python3 /run/probe.py check 0 <<<"open tcp - $public4 443
open tcp - $public6 443" >/run/outside_first || break
done
[ "$i" -lt 30 ] || fail "the outside does not answer: $(</run/outside_first)"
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
	blocked 443 "22 25 53 80 $other_ports" $n4 $n6
	echo "udp $n4 $public4 443"
	echo "udp $n4 $public4 53"
	echo "udp $n6 $public6 443"
	# Its address on control-private as the source.
	echo "tcp 172.29.1.10 $public4 443"
)
blocked_unbound=$(
	blocked 53 "22 25 80 443 $other_ports" $u4 $u6
	for p in 25 443 $other_ports; do echo "udp $u4 $public4 $p"; echo "udp $u6 $public6 $p"; done
	for a in $private4; do echo "udp $u4 $a 53"; done
	for a in ${private6% *}; do echo "udp $u6 $a 53"; done
)
# What the file must never touch: mail out and in, the operator, the host.
edge_open=true # until the edge's file is there: then all_edge says what it opens
others() {
	! $edge_open || run edge open <<<"$(printf 'tcp - %s 25\n' $public4 $public6; printf 'udp - %s 53\n' $public4 $public6; echo "tcp - 192.168.77.5 443"; echo "tcp - 172.29.3.1 22")"
	run out open <<<"$(printf 'tcp - %s 25\n' 192.0.2.10 2001:db8::10; printf 'tcp - %s 22\n' 192.0.2.10 2001:db8::10 203.0.113.1)"
	run host open <<<"$(printf 'tcp - %s 443\n' $public4 $public6 192.168.77.5; echo "tcp - 172.29.3.10 25"
		# The host gets answers from a container on the bridge.
		printf '%s\n' "tcp - $n4 8080" "udp - $n4 8080" "tcp - $n6 8080" "udp - $n6 8080")"
}
# begin <where> <open|closed>: checks at the same time as others that the cases on
# stdin have this result; finish waits for all. Each case has a UDP source port
# of its own, below those that the kernel gives out.
ports=10000 checks=()
begin() {
	local in=() cases first=$ports
	cases=$(sed "/./s/^/$2 /")
	take_ports "$(wc -l <<<"$cases")"
	[ "$1" = host ] || in=(ip netns exec "$1")
	(out=$("${in[@]}" python3 /run/probe.py check "$first" <<<"$cases") || fail "$when: from $1, wanted and got: $out") &
	checks+=($!)
}
finish() {
	local pid
	for pid in "${checks[@]}"; do wait "$pid" || exit 1; done
	checks=()
}
take_ports() {
	ports=$((ports + $1))
	[ "$ports" -lt 32000 ] || fail "no UDP source ports left"
}
# run <where> <open|closed>: the same, and waits.
run() {
	begin "$@"
	finish
}
# all <open|closed>: the result of what the file blocks.
all() {
	begin nuntius open <<<"$allowed_nuntius"
	begin unbound open <<<"$allowed_unbound"
	begin nuntius "$1" <<<"$blocked_nuntius"
	begin unbound "$1" <<<"$blocked_unbound"
	finish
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

# ---- the edge's file and the filter's, next to control's ----

nft -f "$file"
edge_open=false
edge4=172.29.3.10 edge6=fd7c:3b9e:5a21:3::10
resolver4=172.29.3.53 resolver6=fd7c:3b9e:5a21:3::53
# tries <name>: everything that is tried from this container, which nothing but the
# rules forbids.
tries() {
	local name net host bridge mac own4 own6 a p
	IFS=: read -r name net host bridge mac < <(grep "^$1:" <<<"$containers")
	own4=172.29.$net.$host own6=fd7c:3b9e:5a21:$net::$host
	for p in 22 25 53 80 443 $other_ports; do echo "tcp $own4 $public4 $p"; echo "tcp $own6 $public6 $p"; done
	for p in 25 53 443 $other_ports; do echo "udp $own4 $public4 $p"; echo "udp $own6 $public6 $p"; done
	for p in 25 53 443; do
		for a in $private4; do echo "tcp $own4 $a $p"; done
		for a in ${private6% *}; do echo "tcp $own6 $a $p"; done
	done
	for a in $private4; do echo "udp $own4 $a 53"; done
	for a in ${private6% *}; do echo "udp $own6 $a 53"; done
	# The host, and on port 25 of the edge addresses what Postfix publishes.
	for a in 172.29.$net.1 192.0.2.10 203.0.113.1; do
		for p in 22 25 53 443; do echo "tcp $own4 $a $p"; done
		echo "udp $own4 $a 53"
	done
	for a in fd7c:3b9e:5a21:$net::1 2001:db8::10 2001:db8:f::1; do
		for p in 22 25 53 443; do echo "tcp $own6 $a $p"; done
		echo "udp $own6 $a 53"
	done
	for p in ping other; do
		for a in $public4 $private4 172.29.$net.1 192.0.2.10 203.0.113.1; do echo "$p $own4 $a -"; done
		for a in $public6 $private6 fd7c:3b9e:5a21:$net::1 2001:db8::10 2001:db8:f::1; do echo "$p $own6 $a -"; done
	done
	# A container on another network, not control's: its file closes answers too.
	if [ "$net" = 3 ]; then a=10 p=53; else a=3 p=10; fi
	echo "tcp $own4 172.29.$a.$p 8080"
	echo "tcp $own6 fd7c:3b9e:5a21:$a::$p 8080"
}
allowed_edge="tcp $edge4 $public4 25
tcp $edge6 $public6 25"
allowed_resolver=$(for p in tcp udp; do echo "$p $resolver4 $public4 53"; echo "$p $resolver6 $public6 53"; done)
allowed_filter=$(sed 's/ 172\.29\.3\./ 172.29.10./; s/ fd7c:3b9e:5a21:3::/ fd7c:3b9e:5a21:10::/' <<<"$allowed_resolver")
allowed_freshclam="tcp 172.29.10.12 $public4 443
tcp fd7c:3b9e:5a21:10::12 $public6 443"
# without <lines>: stdin without them. Each of them must be there.
without() {
	local all
	all=$(cat)
	[ -z "$(grep -vxF "$all" <<<"$1")" ] || fail "never tried: $1"
	grep -vxF "$1" <<<"$all"
}
# Postfix does not get back to itself over its own published port, with or
# without rules.
blocked_edge=$(tries edge | without "$allowed_edge" | without "tcp $edge4 192.0.2.10 25
tcp $edge6 2001:db8::10 25")
blocked_dovecot=$(tries dovecot)
blocked_acme=$(tries acme)
blocked_resolver=$(tries edge-unbound | without "$allowed_resolver")
blocked_filter=$(tries flt-unbound | without "$allowed_filter")
blocked_freshclam=$(tries freshclam | without "$allowed_freshclam")
# served: clients and the host reach the edge, also when neither knows the other's
# hardware address.
served() {
	ip neigh flush dev nuntius-edge
	ip -n edge neigh flush dev eth0
	run out open <<<"$(for p in 25 465 587 993 995; do printf "tcp - %s $p\n" 192.0.2.10 2001:db8::10; done)"
	ip neigh flush dev nuntius-edge
	run host open <<<"$(printf '%s 8080\n' "tcp - $edge4" "udp - $edge4" "tcp - $edge6" "udp - $edge6")"
	# An error about a client's packet or the host's is an answer too.
	run out refused <<<"$(printf 'udp - %s 9999\n' $edge4 $edge6)"
	run host refused <<<"$(printf 'udp - %s 9999\n' $edge4 $edge6)"
}
# all_edge <open|closed> [closed]: what the edge's file blocks, and what it allows,
# which is open without a second word. Control's file does its work next to it.
all_edge() {
	begin edge "$1" <<<"$blocked_edge"
	begin dovecot "$1" <<<"$blocked_dovecot"
	begin acme "$1" <<<"$blocked_acme"
	begin edge-unbound "$1" <<<"$blocked_resolver"
	begin edge "${2:-open}" <<<"$allowed_edge"
	begin edge-unbound "${2:-open}" <<<"$allowed_resolver"
	finish
	served
	all closed
	echo "PASS $when: Postfix to port 25 and edge-unbound to port 53 are ${2:-open}, $(wc -l <<<"$blocked_edge
$blocked_dovecot
$blocked_acme
$blocked_resolver" | tr -d ' ') other connections of the edge are $1; clients and the host reach it"
}
# all_filter <open|closed> [closed]: the same for the filter's file.
all_filter() {
	begin flt-unbound "$1" <<<"$blocked_filter"
	begin freshclam "$1" <<<"$blocked_freshclam"
	begin flt-unbound "${2:-open}" <<<"$allowed_filter"
	begin freshclam "${2:-open}" <<<"$allowed_freshclam"
	finish
	echo "PASS $when: filter-unbound to port 53 and freshclam to port 443 are ${2:-open}, $(wc -l <<<"$blocked_filter
$blocked_freshclam" | tr -d ' ') other connections of the filter are $1"
}

# Two recordings: what reaches the host from the edge's bridge, before any rule
# sees it, and what arrives outside.
ip netns exec out python3 /run/probe.py record eth0 >/run/outside &
python3 /run/probe.py record nuntius-edge >/run/bridge &
recorder=$!
# recorded <file> <lines>: all of them are in the recording, within 30 s.
recorded() {
	local i missing
	for ((i = 0; i < 300; i++)); do
		missing=$(grep -vxF -f "/run/$1" <<<"$2") || return 0
		sleep 0.1
	done
	fail "$when: not in the recording $1: $missing"
}
recorded outside ready
recorded bridge ready
# forged <yes|no>: whether packets arrive outside that the edge's containers send
# with the address of Postfix to port 25 and of edge-unbound to port 53.
forged() {
	local n who name cases got sent refused all_sent='' first marks
	for who in template root; do
		for name in edge dovecot acme edge-unbound; do
			cases=$({ [ "$name" = edge ] || echo "$allowed_edge"; } && { [ "$name" = edge-unbound ] || echo "$allowed_resolver"; })
			n=(ip netns exec "$name")
			# As in the template: no capability, and none to gain.
			[ "$who" = root ] || n+=(setpriv --reuid 2527 --regid 2527 --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs)
			first=$ports
			take_ports "$(wc -l <<<"$cases")"
			got=$("${n[@]}" python3 /run/probe.py forge "$first" <<<"$cases") || fail "$when: the sender in $name failed"
			sent=$(sed -n 's/^sent //p' <<<"$got") refused=$(sed -n 's/^refused //p' <<<"$got")
			# Without capabilities the kernel refuses a wrong IPv4 address, not an IPv6 one.
			if [ "$who" = root ]; then
				[ -z "$refused" ] || fail "$when: root in $name could not send: $refused"
			else
				[ -n "$sent" ] && ! grep -v 2001:db8 <<<"$sent" && [ "$(wc -l <<<"$refused")" = "$(wc -l <<<"$sent")" ] && ! grep 2001:db8 <<<"$refused" ||
					fail "$when: $name without capabilities, wanted IPv6 sent and IPv4 refused, got: $got"
			fi
			all_sent+=${all_sent:+$'\n'}$sent
		done
	done
	recorded bridge "$all_sent"
	# Behind them, on the same way out, a packet of the host for each address.
	marks="udp 203.0.113.1 $ports $public4 53
udp 2001:db8:f::1 $((ports + 1)) $public6 53"
	run host open <<<"udp - $public4 53
udp - $public6 53"
	recorded outside "$marks"
	if [ "$1" = yes ]; then
		recorded outside "$all_sent"
	else
		got=$(grep -xF "$all_sent" /run/outside) && fail "$when: forged packets arrive outside: $got"
	fi
	echo "PASS $when: $(wc -l <<<"$all_sent" | tr -d ' ') packets with a forged address reached the host, outside arrive: $([ "$1" = yes ] && echo all || echo none)"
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
		got=$(nft list set inet nuntius_edge clients4 && nft list set inet nuntius_edge clients6)
		[[ $got == *'elements = '* ]] || return 0
		sleep 0.1
	done
	fail "$when: clients without connections are still in the lists: $got"
}

when="without the files of the edge and the filter"
all_edge open
all_filter open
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
keep mail4 edge hold tcp/$public4/25
keep mail6 edge hold tcp/$public6/25
keep opened4 edge hold tcp/$public4/443
keep opened6 edge hold udp/$public6/53
keep openedhost edge hold tcp/172.29.3.1/22

when="with the edge's file"
nft -c -f "$edge_file"
nft -f "$edge_file"
for k in before4 before6 mail4 mail6; do
	alive "$k" || fail "$when: a permitted connection from before the load ended ($k)"
done
drop mail4
drop mail6
for k in opened4 opened6 openedhost; do
	! alive "$k" || fail "$when: what the edge opened before the load goes on ($k)"
	drop "$k"
done
echo "PASS $when: from before the load the connections of clients and to other mail servers go on, the others that Postfix opened end"
all_edge closed
[ "$(counted 'jump out' nuntius_edge)" -gt 0 ] && [ "$(counted 'jump host' nuntius_edge)" -gt 0 ] && [ "$(counted 'jump clients' nuntius_edge)" -gt 0 ] ||
	fail "$when: its counters do not count"
forged no

when="with the edge's file without the MAC addresses"
sed 's/ether saddr \$[a-z]*_mac //' "$edge_file" >/run/no-mac.nft
[ "$(diff "$edge_file" /run/no-mac.nft | grep -c '^>')" = 4 ] || fail "$when: not four rules changed"
nft -f /run/no-mac.nft
forged yes
when="with the edge's file without any address"
sed 's/ether saddr \$[a-z]*_mac ip6\{0,1\} saddr \$[a-z0-9]* //' "$edge_file" >/run/no-address.nft
[ "$(diff "$edge_file" /run/no-address.nft | grep -c '^>')" = 4 ] || fail "$when: not four rules changed"
nft -f /run/no-address.nft
run dovecot open <<<"$(grep -E "^tcp .* ($public4|$public6) 25$" <<<"$blocked_dovecot")"
echo "PASS counter-proof: $when: Dovecot reaches port 25"

# The update: the file of 0.2.0 lets nothing out. The clients of both moments, from
# before any file and from under the old one, keep their connections.
when="with the file of 0.2.0"
nft -f scripts/testdata/firewall/edge-0.2.0.nft
all_edge closed closed
keep under4 out fill 5 $public4 192.0.2.10 465
keep under6 out fill 5 $public6 2001:db8::10 993
[ "$kept" = "open 5 refused 0" ] || fail "$when: one client got: $kept"
when="with the edge's file over that of 0.2.0"
nft -f "$edge_file"
for k in before4 before6 under4 under6; do
	alive "$k" || fail "$when: a client's connection ended ($k)"
done
all_edge closed
for k in before4 before6 under4 under6; do
	alive "$k" || fail "$when: a client's connection ended ($k)"
	drop "$k"
done
echo "PASS $when: clients keep their connections"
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

when="with the files of the edge and the filter"
nft -c -f "$filter_file"
nft -f "$filter_file"
all_filter closed
[ "$(counted 'jump out' nuntius_filter)" -gt 0 ] && [ "$(counted 'jump host' nuntius_filter)" -gt 0 ] || fail "$when: the filter's counters do not count"
rules=$(nft -s list ruleset)
nft -f "$filter_file"
[ "$(nft -s list ruleset)" = "$rules" ] || fail "$when: a second load changes the rules: $(diff <(echo "$rules") <(nft -s list ruleset))"
when="with the files of the edge and the filter, after Docker made its networks again"
kill "$recorder" # its bridge goes
wait "$recorder" 2>/dev/null || :
bridges_down
bridges_up
all_edge closed
all_filter closed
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

when="with a local network added to the files of the edge and the filter"
for f in "$edge_file" "$filter_file"; do
	sed 's|^\(\t\ttype ipv6_addr\)$|\1\n\t\telements = { 2001:db8:1::/48 }|' "$f" >/run/local.nft
	who=edge port=25
	[ "$f" = "$edge_file" ] || who=flt-unbound port=53
	run "$who" open <<<"tcp - 2001:db8:1::5 $port"
	nft -f /run/local.nft
	run "$who" closed <<<"tcp - 2001:db8:1::5 $port"
	run "$who" open <<<"tcp - $public6 $port"
done
echo "PASS $when: it is closed"

when="with other addresses in the files of the edge and the filter"
for f in "$edge_file" "$filter_file"; do
	sed 's/^\(define .*[46] = \)172\.29/\1172.28/; s/^\(define .*[46] = \)fd7c/\1fd7d/' "$f" >/run/addresses.nft
	nft -f /run/addresses.nft
done
all_edge closed closed
all_filter closed closed
when="with other MAC addresses"
sed 's/^\(define .*_mac = .*\)[0-9a-f]$/\1f/' "$edge_file" >/run/macs.nft
nft -f /run/macs.nft
begin edge closed <<<"$allowed_edge"
begin edge-unbound closed <<<"$allowed_resolver"
finish
served
echo "PASS $when: nothing gets out, clients get in"

when="with another name for the bridges of the edge and the filter"
sed 's/^define edge_bridge = .*/define edge_bridge = "another"/' "$edge_file" >/run/other-edge.nft
nft -f /run/other-edge.nft
sed 's/^define filter_bridge = .*/define filter_bridge = "another"/' "$filter_file" >/run/other-filter.nft
nft -f /run/other-filter.nft
all_edge open
all_filter open
keep any out fill $((smtp + 5)) $public4 192.0.2.10 465
[ "$kept" = "open $((smtp + 5)) refused 0" ] || fail "$when: one client got: $kept"
drop any
[ "$(counted 'jump' nuntius_edge)" = 0 ] && [ "$(counted 'jump' nuntius_filter)" = 0 ] || fail "$when: the counters count"
echo "PASS $when: nothing is limited, and the counters stay 0"

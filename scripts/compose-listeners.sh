#!/bin/bash
# Sourced by compose-test.sh and two-stores-test.sh: the planned listeners of
# docker-compose.yml.
# shellcheck disable=SC2034 # used by the scripts that source it

# The listeners each container has besides loopback (test 8):
# <tcp|udp>:<network>:<port>, where <network> is the container's IPv4
# address on that network and <network>/6 its IPv6 address. Exactly these,
# so a listener on another of the container's own addresses (rspamd on
# filter-olefy), a UDP socket on a TCP port (memcached without -U 0), or
# an Unbound that lost TCP 53 fails.
declare -A want_listen=(
	[agent]="" # its health on loopback
	[nuntius-edge]=""
	[edge-front]="" # nothing without a challenge; test 23 has one, and the profile front
	[edge-gate]="tcp:edge-private:7400 tcp:edge-private/6:7400 tcp:edge-private:7401 tcp:edge-private/6:7401 tcp:edge-private:20000 tcp:edge-private/6:20000 tcp:edge-private:20001 tcp:edge-private/6:20001 tcp:edge-private:20002 tcp:edge-private/6:20002 tcp:edge-private:20004 tcp:edge-private/6:20004"
	[store-gate]="tcp:mesh:7143 tcp:mesh/6:7143 tcp:mesh:7110 tcp:mesh/6:7110 tcp:mesh:7024 tcp:mesh/6:7024 tcp:store-private:7400 tcp:store-private/6:7400 tcp:store-private:7401 tcp:store-private/6:7401"
	[filter-gate]="tcp:filter-private:7400 tcp:filter-private/6:7400 tcp:filter-private:7401 tcp:filter-private/6:7401" # without certificates from the agent no 7332 and no 7402; scripts/filter-way-test.sh has one
	[control-gate]="tcp:control-private:7400 tcp:control-private/6:7400 tcp:control-private:7401 tcp:control-private/6:7401 tcp:mesh:7400 tcp:mesh/6:7400 tcp:mesh:7401 tcp:mesh/6:7401 tcp:mesh:7402 tcp:mesh/6:7402"
	[nuntius]="tcp:control-private:8080 tcp:control-private:8081 tcp:control-private/6:8081 tcp:control-private:8082 tcp:control-private/6:8082 tcp:control-private:8083 tcp:control-private/6:8083"
	[postgres]="tcp:control-private:5432"
	[control-unbound]="tcp:control-private:53 udp:control-private:53"
	[edge-postfix]="tcp:edge-private:25 tcp:edge-public:25 tcp:edge-public/6:25 tcp:edge-private:465 tcp:edge-public:465 tcp:edge-public/6:465 tcp:edge-private:587 tcp:edge-public:587 tcp:edge-public/6:587"
	[edge-dovecot]="tcp:edge-private:24 tcp:edge-private:143 tcp:edge-public:993 tcp:edge-public/6:993 tcp:edge-public:995 tcp:edge-public/6:995"
	[edge-unbound]="tcp:edge-private:53 udp:edge-private:53"
	[store-dovecot]="tcp:store-private:24 tcp:store-private:110 tcp:store-private:143"
	[filter-rspamd]="tcp:filter-private:11332"
	[filter-valkey]="" # only a socket in a volume
	[filter-clamd]="tcp:filter-private:3310"
	[filter-freshclam]=""
	[filter-olefy]="tcp:filter-olefy:10050"
	[filter-unbound]="tcp:filter-private:53 udp:filter-private:53 tcp:filter-freshclam:53 udp:filter-freshclam:53"
	[groupware-sogo]="tcp:groupware-private:20000"
	[groupware-memcached]="tcp:groupware-private:11211"
)

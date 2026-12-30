#!/bin/bash
# Test-only provisioning of nuntius-edge (pklnx/nuntius#35). Until the agent
# is enrolled and writes the edge's identity and replica, nuntius-edge in a
# started template waits: status `waiting`, health 503, so Docker shows it
# unhealthy and `up --wait` fails. This writes a synthetic signed replica
# (tools/edge-probe init-local; all records synthetic) into the project's
# edge-replica volume with the agent's access (uid 65532, edge-replica
# read-write, edge-status read-only) and waits for `ready`. It is never
# shipped in the release bundle, and it refuses an enrolled server. A real
# server is enrolled instead (docs/operations/agent.md).
#
# Sourced by scripts/compose-edge-test.sh, or run from a template directory with
# synthetic data only, which it then starts:
#
#   bash <checkout>/scripts/edge-bootstrap-test.sh <compose project>
#
# Needs go (to build the probe from the checkout), docker and jq; the
# Nuntius image is the one the project's configuration names (a verified ID
# in CI); nothing is built into an image or pulled.
set -euo pipefail

# edge_bootstrap_prepare <checkout> <project>: the project's Nuntius image and
# nuntius-edge's --edge-gate-ip, and the probe built from the checkout.
edge_bootstrap_prepare() {
	local config
	edge_project=$2
	config=$(docker compose -p "$edge_project" --profile '*' config --format json)
	edge_image=$(jq -r '.services["nuntius-edge"].image' <<<"$config")
	edge_gate_ip=$(jq -r '.services["nuntius-edge"].command | index("--edge-gate-ip") as $i | .[$i + 1]' <<<"$config")
	edge_tmp=$(mktemp -d)
	chmod 755 "$edge_tmp"
	CGO_ENABLED=0 GOOS=linux go -C "$1" build -trimpath -o "$edge_tmp/edge-probe" ./tools/edge-probe
	chmod 555 "$edge_tmp/edge-probe"
}

# edge_bootstrap_cleanup removes only what edge_bootstrap_prepare and its
# callers wrote into the owned temporary directory.
edge_bootstrap_cleanup() {
	local f
	[ -n "${edge_tmp:-}" ] && [ -d "$edge_tmp" ] || return 0
	for f in edge-probe probe.json; do
		[ ! -f "$edge_tmp/$f" ] || unlink "$edge_tmp/$f"
	done
	rmdir "$edge_tmp"
	edge_tmp=
}

# edge_agent [-i] <probe arguments...>: the probe in a disposable container
# with the agent's access to nuntius-edge's volumes, no network, no
# capability; -i passes stdin (the counters mode).
edge_agent() {
	local stdin=()
	if [ "$1" = -i ]; then
		stdin=(-i)
		shift
	fi
	timeout 60 docker run ${stdin[@]+"${stdin[@]}"} --rm --pull never --network none --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65532:65532 --read-only \
		--memory 64m --pids-limit 32 --entrypoint /edge-probe \
		-v "$edge_tmp/edge-probe:/edge-probe:ro" \
		-v "${edge_project}_edge-replica:/var/lib/nuntius-edge" \
		-v "${edge_project}_edge-status:/run/nuntius-edge-status:ro" \
		"$edge_image" "$@"
}

# edge_unjoined: fails if the project's agent has sent a join. The probe reads
# only that from agent-identity, mounted read-only.
edge_unjoined() {
	timeout 60 docker run --rm --pull never --network none --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65532:65532 --read-only \
		--memory 64m --pids-limit 32 --entrypoint /edge-probe \
		-v "$edge_tmp/edge-probe:/edge-probe:ro" \
		--mount "type=volume,src=${edge_project}_agent-identity,dst=/identity,readonly,volume-nocopy" \
		"$edge_image" -mode unjoined -dir /identity
}

# edge_provision <generation> [-stale]: writes the synthetic identity and
# signed replica of that generation.
edge_provision() {
	edge_agent -mode init-local -dir /var/lib/nuntius-edge -edge-gate-ip "$edge_gate_ip" -generation "$@"
}

# edge_status <waiting|ready|expired> <generation>: waits (at most 20 s)
# for that state on nuntius-edge's status socket.
edge_status() {
	edge_agent -mode status -phase "$1" -generation "$2"
}

# edge_healthy <container>: waits (at most 150 s) until Docker reports the
# container healthy. nuntius-edge's check runs every second in its 60 s
# start period, then every 60 s: provisioned after the start period, it
# turns healthy at the next check, and `up --wait` refuses an unhealthy
# container instead of waiting for it.
edge_healthy() {
	local i state
	for i in $(seq 150); do
		state=$(docker inspect -f '{{.State.Health.Status}}' "$1")
		[ "$state" = healthy ] && return 0
		sleep 1
	done
	echo "$1 is $state, not healthy" >&2
	return 1
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	: "${1:?the Compose project}"
	trap 'rc=$?; edge_bootstrap_cleanup; exit "$rc"' EXIT
	edge_bootstrap_prepare "$(cd "$(dirname "$0")/.." && pwd)" "$1"
	[ -n "$(docker compose -p "$1" ps -aq filter-freshclam)" ] || COMPOSE_PROJECT_NAME=$1 sh "$(dirname "$0")/no-signature-update.sh"
	docker compose -p "$1" up -d --no-build --pull never
	edge_unjoined
	edge_status waiting 0
	edge_provision 1
	edge_status ready 1
	edge_healthy "$(docker compose -p "$1" ps -q nuntius-edge)"
	docker compose -p "$1" up -d --wait --wait-timeout 300 --no-build --pull never
fi

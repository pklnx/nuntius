#!/bin/bash
# Actual Compose listeners/gate, two families, only disposable synthetic servers.
set -euo pipefail
: "${AGENT_API_IMAGE:?verified Nuntius image ID required}"
: "${AGENT_API_PROJECT:?existing Compose project required}"

api_tmp=$(mktemp -d)
api_names=()
cleanup_api() {
 local api_cleanup_status=$? name
 for name in "${api_names[@]}"; do
  docker compose exec -T nuntius /usr/local/bin/nuntius server remove "$name" >/dev/null || api_cleanup_status=1
 done
 for name in agent-api-probe anchor.pem; do
  [ ! -f "$api_tmp/$name" ] || unlink "$api_tmp/$name"
 done
 rmdir "$api_tmp" || api_cleanup_status=1
 exit "$api_cleanup_status"
}
trap cleanup_api EXIT
chmod 755 "$api_tmp"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$api_tmp/agent-api-probe" ./tools/agent-api-probe
chmod 555 "$api_tmp/agent-api-probe"
api_config=$(docker compose config --format json)
# Extract only the public service anchor. Client probes never mount control's
# private gate material, KEK, database credentials or another client's key.
timeout 30 docker run --rm --pull never --network none --user 65532:65532 \
 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
 --memory 128m --pids-limit 32 --entrypoint /agent-api-probe \
 -v "$api_tmp/agent-api-probe:/agent-api-probe:ro" \
 -v "${AGENT_API_PROJECT}_control-gate-pki:/control:ro" \
 "$AGENT_API_IMAGE" -mode anchor > "$api_tmp/anchor.pem"
chmod 444 "$api_tmp/anchor.pem"

api_probe() {
 local network=$1; shift
 timeout 90 docker run --rm -i --pull never --network "$network" \
  --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 128m --cpus 2 --pids-limit 32 --env GOMAXPROCS=2 \
  --entrypoint /agent-api-probe -v "$api_tmp/agent-api-probe:/agent-api-probe:ro" \
  -v "$api_tmp/anchor.pem:/anchor.pem:ro" "$AGENT_API_IMAGE" "$@"
}

# The probes join with the role groupware: control has no bundle for it.
api_gate_container=$(docker compose ps -q control-gate)
[ -n "$api_gate_container" ]
for family in ipv4_address ipv6_address; do
 api_gate=$(jq -er --arg f "$family" '.services["control-gate"].networks.mesh[$f]' <<<"$api_config")
 api_control=$(jq -er --arg f "$family" '.services.nuntius.networks["control-private"][$f]' <<<"$api_config")
 api_name="api-boundary-${family//_/-}"
 api_token=$(docker compose exec -T nuntius /usr/local/bin/nuntius server add "$api_name" --roles groupware)
 api_names+=("$api_name")
 api_probe "${AGENT_API_PROJECT}_mesh" -mode check -address "$api_gate" <<<"$api_token"
 unset api_token
 if [ "$family" = ipv6_address ]; then api_control="[$api_control]"; fi
 # The real gate uses one fixed IPv4 target. Also exercise the IPv6 API bind
 # from the actual gate namespace with a valid verified-leaf PROXY header.
 api_name="api-backend-${family//_/-}"
 api_token=$(docker compose exec -T nuntius /usr/local/bin/nuntius server add "$api_name" --roles groupware)
 api_names+=("$api_name")
 api_probe "container:$api_gate_container" -mode check -address "$api_gate" -backend "$api_control:8081" <<<"$api_token"
 unset api_token
 # The listener exists, but a neighboring container is not the trusted gate.
 for port in 8081 8082 8083; do
  api_probe "${AGENT_API_PROJECT}_control-private" -mode direct -address "$api_control:$port" </dev/null
 done
 # A trusted source without the mandatory PROXY leaf still cannot use 8081 or 8083.
 api_probe "container:$api_gate_container" -mode direct -address "$api_control:8081" </dev/null
 api_probe "container:$api_gate_container" -mode direct -address "$api_control:8083" </dev/null
done
echo 'ok agent API native boundary: IPv4/IPv6 verified one-use bootstrap, mTLS gate forwarding, exact role/digest/conditional/compatibility checks and direct-source/PROXY refusals'

#!/bin/bash
# Sourced (pklnx/nuntius#45): a store server of its own as a second Compose
# project next to a running first one. The current directory holds the template,
# COMPOSE_PROJECT_NAME is the first project, and compose.yml beside this file
# joins its mesh. scripts/store-only-test.sh shows the whole order.

store_only_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# store_server <name> <host> <compose arguments...>: docker compose for the
# store server <name>, in the project <first project>-<name>. <host> is its
# store gate's host part in the first project's mesh (41 to 99) and gives it
# subnets of its own: 41 is 10.41 and fd7c:3b9e:5b41.
store_server() {
	local name=$1 host=$2
	shift 2
	NUNTIUS_TEST_MESH=${COMPOSE_PROJECT_NAME}_mesh NUNTIUS_TEST_MESH4=${NUNTIUS_SUBNET4:-172.29} \
		NUNTIUS_TEST_MESH6=${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21} NUNTIUS_TEST_MESH_HOST=$host \
		COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME-$name COMPOSE_PROFILES=store NUNTIUS_SERVER_NAME=$name \
		NUNTIUS_SUBNET4=10.$host NUNTIUS_SUBNET6=fd7c:3b9e:5b$host \
		docker compose -f docker-compose.yml -f "$store_only_dir/compose.yml" "$@"
}

# store_server_gate <host>: the address for `server configure --store-gate-ipv4`.
store_server_gate() { echo "${NUNTIUS_SUBNET4:-172.29}.8.$1"; }

# control_sql <query>: one value from the first project's database, read-only.
control_sql() {
	docker compose exec -T postgres sh -c \
		'PGPASSWORD=$POSTGRES_PASSWORD PGOPTIONS="-c default_transaction_read_only=on" psql -h /var/run/postgresql -U nuntius -d nuntius -Atqc "$1"' _ "$1"
}

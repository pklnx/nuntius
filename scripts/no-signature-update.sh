#!/bin/sh
# For tests that start the whole filter: puts off the first check for new virus
# signatures by a day, so that no test asks ClamAV's server. Run it before the template
# starts for the first time, in the same directory and environment. The time stands in
# the volume of filter-freshclam (deploy/filter/clamav/nuntius-freshclam).
#
# Compose only creates the container of filter-freshclam and its volume here; nothing in
# it runs. The time is written by another container, which has the same volume and no
# network. So nothing that has a way out runs before the time is there.
set -eu
service=filter-freshclam
out=$(docker compose up --no-start --no-build --pull never --no-deps "$service" 2>&1) || {
	echo "$out" >&2
	exit 1
}
container=$(docker compose ps -aq "$service")
state=$(docker inspect -f '{{.State.Status}}' "$container")
[ "$state" = created ] || {
	echo "no-signature-update: $service is $state: it may have asked already" >&2
	exit 1
}
docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
	--user "$(docker inspect -f '{{.Config.User}}' "$container")" --volumes-from "$container" \
	--entrypoint touch "$(docker inspect -f '{{.Config.Image}}' "$container")" -d "1 day" /var/lib/clamav/.next-check

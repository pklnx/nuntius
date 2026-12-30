#!/bin/sh
# For tests that start the whole filter: puts off the first check for new virus
# signatures by a day, so that no test asks ClamAV's server. Run it before the first
# `docker compose up`, in the same directory and environment. The time stands in the
# volume of filter-freshclam (deploy/filter/clamav/nuntius-freshclam).
set -eu
out=$(docker compose run --rm -T --no-deps --pull never --entrypoint touch filter-freshclam -d "1 day" /var/lib/clamav/.next-check 2>&1) || {
	echo "$out" >&2
	exit 1
}

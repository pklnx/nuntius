# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# #156 source build; edge and store Dovecot run it (pklnx/nuntius#38). This ABI
# is NOT #157's lifetime-v1 ABI or an activation capability.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS core-source
ADD --checksum=sha256:86b505af09f05134213165016e11fabb169da8ab290460a90bc475dcfc19b3d6 https://api.github.com/repos/dovecot/core/tarball/0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6 /tmp/core.tar.gz
RUN --network=none --mount=type=bind,source=common/check-source,target=/tmp/check-source --mount=type=bind,source=dovecot/core-source.sha256,target=/tmp/core-source.sha256 \
    sh /tmp/check-source /tmp/core.tar.gz /tmp/core-source.sha256 /src/core

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS json-source
ADD --checksum=sha256:6c8d8163d0410fe1ad4a167730cacb5b8f02766543dbfd5ce9316dccf220247d https://api.github.com/repos/rxi/json.lua/tarball/d1e3b0f5d0f3d3493c7dadd0bb54135507fcebd7 /tmp/json.tar.gz
RUN --network=none --mount=type=bind,source=common/check-source,target=/tmp/check-source --mount=type=bind,source=dovecot/json-source.sha256,target=/tmp/json-source.sha256 \
    sh /tmp/check-source /tmp/json.tar.gz /tmp/json-source.sha256 /src/json

# Pigeonhole: Sieve for the store (pklnx/nuntius#162), of the same release as
# the core. Raise both together (docs/development/dovecot-source.md).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS pigeonhole-source
ADD --checksum=sha256:b1b3e0d4fb61d62c43fc3dfdd4f3acdf96380540c361bbadb1753fd971753855 https://api.github.com/repos/dovecot/pigeonhole/tarball/742bb8923b5aab398f8d962e827fcde7ad4a3f73 /tmp/pigeonhole.tar.gz
RUN --network=none --mount=type=bind,source=common/check-source,target=/tmp/check-source --mount=type=bind,source=dovecot/pigeonhole-source.sha256,target=/tmp/pigeonhole-source.sha256 \
    sh /tmp/check-source /tmp/pigeonhole.tar.gz /tmp/pigeonhole-source.sha256 /src/pigeonhole

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build
ARG SOURCE_DATE_EPOCH
RUN --mount=type=bind,source=common/nuntius-apt-install,target=/tmp/nuntius-apt-install --mount=type=secret,id=ca,required=false,mode=0444 \
    sh /tmp/nuntius-apt-install build-essential autoconf automake libtool gettext pkgconf flex bison perl python3 patch ca-certificates libssl-dev libsodium-dev liblua5.4-dev zlib1g-dev liblz4-dev libzstd-dev libcap-dev libcrypt-dev libicu-dev libpcre2-dev
ADD --checksum=sha256:868c2686a61b5f8e00a3e4721789b1ab46e6528fd773a5fbed07a6ecba7731e6 https://dovecot.org/releases/2.4/dovecot-2.4.5.tar.gz /tmp/auxiliary.tar.gz
COPY --from=core-source /src/core /src/core
COPY --from=json-source /src/json /src/json
COPY --from=pigeonhole-source /src/pigeonhole /src/pigeonhole
COPY dovecot /recipe
WORKDIR /src/core
RUN --network=none python3 /recipe/prepare-source.py /tmp/auxiliary.tar.gz /recipe/auxiliary.json /recipe/patches /src/core /evidence \
 && sh /recipe/build.sh

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN --mount=type=bind,source=common/nuntius-apt-install,target=/tmp/nuntius-apt-install --mount=type=secret,id=ca,required=false,mode=0444 \
    sh /tmp/nuntius-apt-install ca-certificates tini netcat-traditional libssl3t64 libsodium23 liblua5.4-0 zlib1g liblz4-1 libzstd1 libcap2 libcrypt1 libicu76 libpcre2-32-0 libgcc-s1 libstdc++6 tzdata
COPY --from=build /out/ /
# Nuntius's own licence and the notices of what it contains (#16). The build
# context is images/, so images/common/ holds the copies of the repository's
# LICENSE and NOTICE (scripts/notice-copies-test.sh keeps them equal).
COPY --chmod=u=rwX,go=rX common/LICENSE common/NOTICE /usr/share/doc/nuntius/
COPY --chmod=0755 dovecot/nuntius-health /usr/local/bin/nuntius-health
COPY --chmod=0644 dovecot/loader.conf /etc/ld.so.conf.d/nuntius-dovecot.conf
# The edge's start check (pklnx/nuntius#49): refuses a wrong runtime, then
# runs the root master (edge-service.md, "Privileges").
COPY --chmod=0755 dovecot/nuntius-dovecot-start /usr/local/bin/nuntius-dovecot-start
# The store's Sieve script (pklnx/nuntius#162). Dovecot uses the compiled file
# only if it is newer than the script and was made for the same path; else it
# compiles the script for every mail and logs an error each time. So the script
# gets an old date, and sievec runs here, at the final place. sievec needs a
# configuration, and the image has none.
COPY --chmod=0644 dovecot/junk.sieve /usr/share/dovecot/nuntius/junk.sieve
RUN --network=none printf 'dovecot_config_version = 2.4.3\ndovecot_storage_version = 2.4.0\nsieve_extensions = fileinto\nsieve_max_redirects = 0\n' >/tmp/sievec.conf \
 && ldconfig \
 && touch -d @1 /usr/share/dovecot/nuntius/junk.sieve \
 && sievec -c /tmp/sievec.conf /usr/share/dovecot/nuntius/junk.sieve \
 && rm /tmp/sievec.conf
# Identities (pklnx/nuntius#49, design 1): vmail 61143 runs the store and the
# edge's auth, auth worker, stats, anvil, log and LMTP proxy; dovenull 2527
# (no home, no shell, no supplementary group) runs the edge's chrooted login
# processes; nuntius-edge-auth 2526 is the auth socket's group, held only by
# the edge's auth workers; nuntius-dovecot-api 2528 is the group of the
# agent-only doveadm socket (pklnx/nuntius#44). /var/lib/nuntius-lmtp-temp gives
# a new volume edge-lmtp-temp its owner and mode (pklnx/nuntius#5). /run/dovecot is 0755 for the
# store, so Dovecot does not fix its mode at every start. The image's
# setuid and setgid bits are stripped: the edge master runs as root
# (defence in depth beside no-new-privileges; check-install scans for them).
RUN --network=none groupadd --system --gid 61143 vmail \
 && useradd --system --uid 61143 --gid vmail --home-dir /srv/vmail --no-create-home --shell /usr/sbin/nologin vmail \
 && groupadd --system --gid 2525 nuntius-auth \
 && groupadd --system --gid 2526 nuntius-edge-auth \
 && groupadd --system --gid 2527 dovenull \
 && useradd --system --uid 2527 --gid dovenull --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin dovenull \
 && groupadd --system --gid 2528 nuntius-dovecot-api \
 && install -d -o 61143 -g 61143 -m 0750 /srv/vmail /var/lib/dovecot \
 && install -d -o 61143 -g 61143 -m 0755 /run/dovecot \
 && install -d -o 61143 -g 61143 -m 0700 /var/lib/nuntius-lmtp-temp \
 && find / -xdev -type f -perm /6000 -exec chmod ug-s {} + \
 && ldconfig \
 && sh /usr/share/dovecot/nuntius/check-install
USER 61143:61143
VOLUME ["/srv/vmail"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/sbin/dovecot", "-F", "-c", "/etc/dovecot/dovecot.conf"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --start-interval=1s --retries=2 \
  CMD ["/usr/local/bin/nuntius-health"]

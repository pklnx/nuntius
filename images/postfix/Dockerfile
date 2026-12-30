# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Postfix for the edge role: ghcr.io/pklnx/nuntius-postfix (#5 plan,
# "Per-image decisions"). Build context: images/ (docker-bake.hcl), so the
# shared files in images/common are in reach without named contexts.
#
# The master runs as root, which Postfix needs; Compose gives the container
# exactly CHOWN, DAC_OVERRIDE, FOWNER, SETUID and SETGID with
# no-new-privileges (coordinator decision C14). Without SYS_CHROOT no
# service can chroot, so every master.cf service runs with chroot = n; the
# container is the boundary instead. Every RUN that needs no download runs
# with --network=none (#59, as #55 did for olefy and SOGo).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Fixed ids, created before the package would pick its own (Debian picked
# uid 100; coordinator decision C7): postfix 10025, postdrop 10026, and
# 2525 (named nuntius-auth for history), the group of nuntius-edge's map
# and SASL sockets, which only Postfix gets (pklnx/nuntius#35, #5). Edge
# Dovecot's auth socket has its own group 2526 (nuntius-edge-auth, held there
# only by the auth workers, pklnx/nuntius#49).
RUN --network=none groupadd --system --gid 2525 nuntius-auth \
 && groupadd --system --gid 10025 postfix \
 && groupadd --system --gid 10026 postdrop \
 && useradd --system --uid 10025 --gid postfix --groups nuntius-auth \
      --home-dir /var/spool/postfix --no-create-home --shell /usr/sbin/nologin postfix

RUN --mount=type=bind,source=common/nuntius-apt-install,target=/tmp/nuntius-apt-install --mount=type=secret,id=ca,required=false,mode=0444 \
    sh /tmp/nuntius-apt-install postfix tini inotify-tools

# chroot = n for every service (C14; Debian ships chroot = y, which fails
# without SYS_CHROOT while `postfix status` still says running). Logs go
# to stdout through postlogd. The hostname is a placeholder that the
# Compose configuration replaces. Postfix listens on loopback only unless
# the configuration names addresses: a fail-safe default, because Debian's
# is every interface (R-BIND-PRIVATE; the Compose template's main.cf sets
# the container's own addresses, #26).
RUN --network=none postconf -F '*/*/chroot = n' \
 && postconf -e 'inet_interfaces = loopback-only' \
 && postconf -e 'maillog_file = /dev/stdout' \
 && postconf -e 'myhostname = localhost.invalid' \
 && postconf -e 'mydestination = localhost' \
 && postfix check \
 && test -z "$(postconf -F '*/*/chroot' | grep -v ' = n$')"

# Nuntius's own licence and the notices of what it contains (#16). The build
# context is images/, so images/common/ holds the copies of the repository's
# LICENSE and NOTICE (scripts/notice-copies-test.sh keeps them equal).
COPY --chmod=u=rwX,go=rX common/LICENSE common/NOTICE /usr/share/doc/nuntius/
COPY --chmod=0755 common/nuntius-watch-reload /usr/local/bin/nuntius-watch-reload
COPY --chmod=0755 postfix/nuntius-health /usr/local/bin/nuntius-health
COPY --chmod=0755 postfix/nuntius-reload-ready /usr/local/bin/nuntius-reload-ready
COPY --chmod=0755 postfix/nuntius-queue /usr/local/bin/nuntius-queue
COPY --chmod=0755 postfix/nuntius-queue-start /usr/local/bin/nuntius-queue-start
COPY --chmod=0755 postfix/nuntius-postfix-start /usr/local/bin/nuntius-postfix-start

# The reload watcher (C15): a new generation file runs `postfix reload`,
# the first time only once the master handles SIGHUP (#45).
ENV NUNTIUS_RELOAD_COMMAND="postfix reload"
ENV NUNTIUS_READY_COMMAND=/usr/local/bin/nuntius-reload-ready
EXPOSE 25
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/nuntius-watch-reload"]
CMD ["nuntius-queue-start", "nuntius-postfix-start"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --start-interval=1s --retries=2 \
  CMD ["/usr/local/bin/nuntius-health"]

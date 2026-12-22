# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Postfix for the edge role: ghcr.io/keepia/mail-postfix (#5 plan,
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
# 2525 (named keepia-auth for history), the group of keepia-edge's map
# socket, which only Postfix gets (pklnx/nuntius#35). Edge Dovecot's auth
# socket has its own group 2526 (keepia-edge-auth, held there only by the
# auth workers, pklnx/nuntius#49); a socket between Dovecot and Postfix
# (pklnx/nuntius#5) must not reuse 2525, or edge Dovecot would reach the maps.
RUN --network=none groupadd --system --gid 2525 keepia-auth \
 && groupadd --system --gid 10025 postfix \
 && groupadd --system --gid 10026 postdrop \
 && useradd --system --uid 10025 --gid postfix --groups keepia-auth \
      --home-dir /var/spool/postfix --no-create-home --shell /usr/sbin/nologin postfix

RUN --mount=type=bind,source=common/keepia-apt-install,target=/tmp/keepia-apt-install --mount=type=secret,id=ca,required=false,mode=0444 \
    sh /tmp/keepia-apt-install postfix tini inotify-tools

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

# Keepia's own licence and the notices of what it contains (#16). The build
# context is images/, so images/common/ holds the copies of the repository's
# LICENSE and NOTICE (scripts/notice-copies-test.sh keeps them equal).
COPY --chmod=u=rwX,go=rX common/LICENSE common/NOTICE /usr/share/doc/keepia-mail/
COPY --chmod=0755 common/keepia-reload-watch /usr/local/bin/keepia-reload-watch
COPY --chmod=0755 postfix/keepia-health /usr/local/bin/keepia-health
COPY --chmod=0755 postfix/keepia-reload-ready /usr/local/bin/keepia-reload-ready

# The reload watcher (C15): a new generation file runs `postfix reload`,
# the first time only once the master handles SIGHUP (#45).
ENV KEEPIA_RELOAD_COMMAND="postfix reload"
ENV KEEPIA_READY_COMMAND=/usr/local/bin/keepia-reload-ready
EXPOSE 25
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/keepia-reload-watch"]
CMD ["postfix", "start-fg"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --start-interval=1s --retries=2 \
  CMD ["/usr/local/bin/keepia-health"]

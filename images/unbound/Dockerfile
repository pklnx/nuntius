# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Unbound for the edge, filter and control roles:
# ghcr.io/pklnx/nuntius-unbound (#5 plan, "Per-image decisions"). Build
# context: images/ (docker-bake.hcl).
#
# It runs as the fixed uid 10053 with no capabilities: Docker sets
# net.ipv4.ip_unprivileged_port_start to 0 in the container, so port 53
# needs none (#5 plan, M4). Every RUN that needs no download runs with
# --network=none (#59, as #55 did for olefy and SOGo).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# The fixed id before the package would pick its own (coordinator
# decision C7).
RUN --network=none groupadd --system --gid 10053 unbound \
 && useradd --system --uid 10053 --gid unbound \
      --home-dir /var/lib/unbound --no-create-home --shell /usr/sbin/nologin unbound

RUN --mount=type=bind,source=common/nuntius-apt-install,target=/tmp/nuntius-apt-install --mount=type=secret,id=ca,required=false,mode=0444 \
    sh /tmp/nuntius-apt-install unbound dns-root-data tini inotify-tools

# Nuntius's own licence and the notices of what it contains (#16). The build
# context is images/, so images/common/ holds the copies of the repository's
# LICENSE and NOTICE (scripts/notice-copies-test.sh keeps them equal).
COPY --chmod=u=rwX,go=rX common/LICENSE common/NOTICE /usr/share/doc/nuntius/
COPY --chmod=0644 unbound/unbound.conf /etc/unbound/unbound.conf
COPY --chmod=0755 common/nuntius-watch-reload /usr/local/bin/nuntius-watch-reload

# The directory of the control socket belongs to the service user.
RUN --network=none install -d -o unbound -g unbound -m 0750 /run/unbound \
 && unbound-checkconf /etc/unbound/unbound.conf

# The reload watcher (C15): a new generation file runs
# `unbound-control reload`, the first time only once the control socket
# answers (#45).
ENV NUNTIUS_RELOAD_COMMAND="unbound-control reload"
ENV NUNTIUS_READY_COMMAND="unbound-control status"
USER 10053:10053
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/nuntius-watch-reload"]
CMD ["unbound", "-d", "-p", "-c", "/etc/unbound/unbound.conf"]
# A protocol reply over the control socket: `unbound-control status`
# times out when Unbound is stopped (#5 plan, M15).
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --start-interval=1s --retries=2 \
  CMD ["unbound-control", "status"]

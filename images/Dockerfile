# hadolint global ignore=DL4006
# Every stage inherits the Ubuntu Bash pipefail shell.
ARG UBUNTU_IMAGE
ARG GRAFANA_IMAGE=docker.io/grafana/grafana@sha256:e16e6da7851b63e727028df41daec1cff5d0c644c188f1418058341c00817d7b
FROM ${UBUNTU_IMAGE} AS ubuntu
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG APT_SNAPSHOT
ARG APT_NOBLE_SHA256
ARG APT_UPDATES_SHA256
ARG APT_SECURITY_SHA256
COPY apt-snapshot.sh /usr/local/sbin/isp-apt-snapshot
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 0755 /usr/sbin/policy-rc.d

FROM ubuntu AS build-tools
ARG BUILD_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${BUILD_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot

FROM build-tools AS accel-source
ARG ACCEL_SHA256
ARG ACCEL_BUILD_PACKAGES
COPY accel-ppp.tar.gz /tmp/accel-ppp.tar.gz
COPY accel-radius-reply.patch /tmp/accel-radius-reply.patch
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${ACCEL_BUILD_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
RUN printf '%s  /tmp/accel-ppp.tar.gz\n' "${ACCEL_SHA256:?}" | sha256sum --check - \
    && mkdir /src \
    && tar -xzf /tmp/accel-ppp.tar.gz -C /src --strip-components=1 \
    && patch --batch --fuzz=0 -d /src -p1 < /tmp/accel-radius-reply.patch \
    && grep -Fx 'ADD_SUBDIRECTORY(pppoe)' /src/accel-pppd/ctrl/CMakeLists.txt \
    && printf 'ADD_SUBDIRECTORY(pppoe)\n' > /src/accel-pppd/ctrl/CMakeLists.txt \
    && cmake -S /src -B /build -DCMAKE_INSTALL_PREFIX=/opt/accel-ppp -DLIB_SUFFIX= \
       -DBUILD_IPOE_DRIVER=OFF -DBUILD_VLAN_MON_DRIVER=OFF -DBUILD_PPPOSEQ_DRIVER=OFF \
       -DBUILD_TESTING=OFF -DRADIUS=ON -DSHAPER=ON \
    && cmake --build /build --parallel 2 \
    && cmake --install /build \
    && test -x /opt/accel-ppp/sbin/accel-pppd \
    && test -f /opt/accel-ppp/lib/accel-ppp/libpppoe.so \
    && test -f /opt/accel-ppp/share/accel-ppp/radius/dictionary

FROM build-tools AS odhcp-source
ARG ODHCP_SHA256
COPY odhcp6c.tar.gz /tmp/odhcp6c.tar.gz
COPY odhcp6c-server-duid.patch /tmp/odhcp6c-server-duid.patch
RUN printf '%s  /tmp/odhcp6c.tar.gz\n' "${ODHCP_SHA256:?}" | sha256sum --check - \
    && mkdir /src \
    && tar -xzf /tmp/odhcp6c.tar.gz -C /src --strip-components=1 \
    && patch --batch --fuzz=0 -d /src -p1 < /tmp/odhcp6c-server-duid.patch \
    && cmake -S /src -B /build -DUSE_LIBUBOX=OFF -DCMAKE_INSTALL_PREFIX=/opt/odhcp6c \
    && cmake --build /build --parallel 2 \
    && cmake --install /build \
    && test -x /opt/odhcp6c/sbin/odhcp6c

FROM ubuntu AS base
ARG COMMON_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${COMMON_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
COPY entrypoint.sh /usr/local/bin/isp-lifecycle
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/isp-lifecycle"]

FROM base AS bng
USER 0:0
ARG ACCEL_RUNTIME_PACKAGES
ARG NAS_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${ACCEL_RUNTIME_PACKAGES:?} ${NAS_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
COPY --from=accel-source /opt/accel-ppp /opt/accel-ppp
COPY pppoe/supervise /usr/local/lib/isp-pppoe/supervise
RUN set -eu; \
    for module in pppoe auth_chap_md5 auth_pap radius shaper ippool log_file \
        ipv6pool ipv6_nd ipv6_dhcp; do \
      test -f "/opt/accel-ppp/lib/accel-ppp/lib$module.so"; \
    done; \
    for file in /opt/accel-ppp/sbin/accel-pppd /opt/accel-ppp/bin/accel-cmd \
      /opt/accel-ppp/lib/accel-ppp/*.so; do \
      ldd "$file" > /tmp/accel-links; \
      if grep -F 'not found' /tmp/accel-links; then exit 1; fi; \
    done; rm /tmp/accel-links
USER 65534:65534

FROM base AS cpe
USER 0:0
ARG CPE_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${CPE_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
COPY --from=odhcp-source /opt/odhcp6c/sbin/odhcp6c /usr/local/sbin/odhcp6c
COPY pppoe/ /usr/local/lib/isp-pppoe/
COPY ipv6/pd-event.sh /usr/local/lib/isp-ipv6/pd-event.sh
COPY ipv6-python/ /usr/local/lib/isp-ipv6/automation/
RUN command -v radvd && command -v dnsmasq && command -v python3
RUN set -eu; \
    version="$(pppd --version 2>&1 | awk '/^pppd version / {print $3}')"; \
    test -n "$version"; \
    plugin="$(dpkg -L ppp | grep -E "/$version/(pppoe|rp-pppoe)\.so$" | head -n 1)"; \
    test -n "$plugin" && test -f "$plugin"; \
    plugin="$(readlink -f "$plugin")"; \
    tr '\000' '\n' < "$plugin" | grep -aFx "$version"; \
    ldd "$plugin" > /tmp/pppd-plugin.log; \
    if grep -F 'not found' /tmp/pppd-plugin.log; then exit 1; fi; \
    printf '%s\n' "$plugin" > /usr/local/share/isp-pppoe-plugin; \
    ln -s "$plugin" /usr/local/lib/isp-pppoe/pppoe.so; \
    rm /tmp/pppd-plugin.log
USER 65534:65534

FROM base AS switch

FROM base AS cgnat
USER 0:0
ARG CGNAT_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${CGNAT_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
COPY nat_events.py /usr/local/lib/isp-cgnat/nat_events.py
USER 65534:65534

FROM base AS router
USER 0:0
ARG ROUTER_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${ROUTER_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
RUN test -x /usr/lib/frr/zebra && test -x /usr/lib/frr/bgpd \
    && test -x /usr/bin/vtysh && getent passwd frr && getent group frrvty
USER 65534:65534

FROM base AS endpoint
USER 0:0
ARG ENDPOINT_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${ENDPOINT_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
COPY internet_service.py /usr/local/lib/isp-cgnat/internet_service.py
COPY ipv6_dns.py /usr/local/lib/isp-cgnat/ipv6_dns.py
USER 65534:65534

FROM base AS lifecycle

FROM base AS aaa
USER 0:0
ARG AAA_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${AAA_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
RUN command -v freeradius && command -v radclient && command -v radtest \
    && getent passwd freerad && test -f /usr/lib/freeradius/rlm_sql_postgresql.so \
    && test -f /usr/lib/freeradius/rlm_chap.so
USER 65534:65534

FROM base AS database
USER 0:0
ARG DATABASE_PACKAGES
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${DATABASE_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
RUN test -x /usr/lib/postgresql/16/bin/postgres && command -v psql \
    && command -v pg_isready && command -v pg_dump && getent passwd postgres
USER 65534:65534

FROM ${GRAFANA_IMAGE} AS grafana-source

FROM base AS monitoring
USER 0:0
ARG MONITORING_PACKAGES
ARG PROMETHEUS_SHA256
ARG PROMETHEUS_VERSION
ARG GRAFANA_VERSION
RUN --mount=type=secret,id=apt_ca,required=true \
    printf '%s\n' "${MONITORING_PACKAGES:?}" \
    | APT_CA=/run/secrets/apt_ca xargs -r /usr/local/sbin/isp-apt-snapshot
RUN --mount=type=bind,source=prometheus.tar.gz,target=/tmp/prometheus.tar.gz \
    printf '%s  /tmp/prometheus.tar.gz\n' "${PROMETHEUS_SHA256:?}" | sha256sum --check - \
    && tar -xzf /tmp/prometheus.tar.gz --strip-components=1 -C /usr/local/bin \
       "prometheus-${PROMETHEUS_VERSION:?}.linux-amd64/prometheus" \
       "prometheus-${PROMETHEUS_VERSION:?}.linux-amd64/promtool" \
    && /usr/local/bin/prometheus --version 2>&1 | grep -F "version ${PROMETHEUS_VERSION} " \
    && /usr/local/bin/promtool --version 2>&1 | grep -F "version ${PROMETHEUS_VERSION} "
COPY --from=grafana-source /usr/share/grafana /opt/grafana
COPY monitoring-runtime /opt/isp-monitoring/monitoring/exporters
RUN /opt/grafana/bin/grafana --version | grep -Fx "grafana version ${GRAFANA_VERSION:?}"
ENV PYTHONPATH=/opt/isp-monitoring
USER 65534:65534

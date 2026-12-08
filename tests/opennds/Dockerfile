# Disposable host lab only. Build pinned upstream, no service starts at build time.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential libmicrohttpd-dev libsqlite3-dev libjson-c-dev libssl-dev curl ca-certificates nftables iproute2 iputils-ping util-linux procps dnsmasq isc-dhcp-client python3 gawk busybox coreutils iptables git && rm -rf /var/lib/apt/lists/*
COPY scripts/fetch_opennds.sh /fetch_opennds.sh
RUN sh /fetch_opennds.sh /build/opennds && make -C /build/opennds -j2 && make -C /build/opennds install && rm -rf /build /fetch_opennds.sh
# Generic upstream installs ndscfg under lib; upstream scripts call it by PATH.
# Match the OpenWrt package's executable location with the exact installed helper.
RUN test -x /usr/lib/opennds/ndscfg && ln -s /usr/lib/opennds/ndscfg /usr/bin/ndscfg && test -x /usr/bin/ndscfg
WORKDIR /lab
COPY src /lab/src
COPY db /lab/db
COPY integration/openwrt /lab/integration/openwrt
COPY tests/opennds/run.sh /lab/run.sh
COPY ui/portal /lab/portal
ENTRYPOINT ["/bin/sh","/lab/run.sh"]

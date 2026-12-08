# Test actual OpenWrt user-space binaries, not an x86 firmware for distribution.
# Build network is for fetching packages only; runtime is --network none.
FROM mcr.microsoft.com/playwright:v1.51.1-noble
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential libsqlite3-dev libjson-c-dev libssl-dev curl ca-certificates iproute2 iputils-ping nftables util-linux python3 openssl procps && rm -rf /var/lib/apt/lists/*
RUN mkdir /owrt && curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-targz-rootfs.tar.gz -o /tmp/owrt.tar.gz && echo 'd09cb68dd78a7f7b1c4ed788ad42162e07ec094b20f66b382cd4f91c9443970f  /tmp/owrt.tar.gz' | sha256sum -c - && tar -xzf /tmp/owrt.tar.gz -C /owrt && rm /tmp/owrt.tar.gz
WORKDIR /lab
COPY src src
COPY db db
COPY ui ui
COPY packaging/openwrt packaging/openwrt
COPY integration/openwrt integration/openwrt
COPY tests/native-openwrt/stage-audit-regressions.sh tests/native-openwrt/run.sh tests/native-openwrt/browser.cjs tests/native-openwrt/business-browser.cjs tests/native-openwrt/uci_transaction.c ./
RUN npm install --prefix /lab/browser --no-audit --no-fund playwright@1.51.1
# NetFlow compiled static glibc on the host for this x86 integration only;
# native ARM64 musl SDK is a separate gate.
RUN make -f packaging/openwrt/native.mk CPPFLAGS='-DNF_NATIVE_UCI_LAB=1' CFLAGS='-Os -Wall -Wextra -Werror' LDFLAGS='-static' LDLIBS='-lm -ldl -pthread' && test -x /owrt/usr/sbin/uhttpd && test -x /owrt/sbin/fw4
RUN cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -static -DNF_NATIVE_UCI_LAB=1 -Isrc src/tx_watchdog.c src/config_journal.c -lsqlite3 -lm -ldl -pthread -o /lab/uci-transaction && cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -static -Isrc src/tx_watchdog.c src/config_journal.c -lsqlite3 -lm -ldl -pthread -o /lab/tx-watchdog
ENTRYPOINT ["/bin/sh","/lab/run.sh"]

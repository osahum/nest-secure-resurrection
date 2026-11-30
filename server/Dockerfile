# Multi-stage reproducible build for Nest Secure Resurrection (OpenWeave v2 owner service)
# Built on Ubuntu 22.04 (glibc 2.35) so extracted host binaries (`weave`, `_WeaveDeviceMgr.so`)
# stay forward-compatible across Ubuntu 22.04/24.04, Debian 12, Raspberry Pi OS, and Fedora.
# Does NOT modify Nest Guard or Nest Detect firmware.

FROM ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    git build-essential autoconf automake libtool pkg-config \
    libsqlite3-dev libssl-dev python3 python3-dev \
    perl curl wget ca-certificates patch \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# 1. Clone pinned upstream OpenWeave core + submodules + repos.conf dependencies
RUN git clone --recursive https://github.com/openweave/openweave-core.git openweave-src \
    && cd openweave-src \
    && git checkout e3c8ca3d416a2e1687d6f5b7cec0b7d0bf1e590e \
    && git submodule update --init --recursive \
    && for dep in nlassert nlfaultinjection nlio nlunit-test; do \
         mkdir -p "third_party/${dep}"; \
         git clone --depth 1 "https://github.com/nestlabs/${dep}.git" "third_party/${dep}/repo"; \
       done

# 2. Apply OpenWeave patches & owner-service sources
COPY patches/openweave-core.patch /build/
COPY patches/GuardEnrollment.h patches/GuardEnrollment.cpp patches/MockTunnelServer.cpp /build/openweave-src/src/test-apps/
COPY owner-service/wyse_owner_service_v2.cpp owner-service/wyse_owner_service_v2.mk /build/owner-service/

RUN cd /build/openweave-src \
    && git apply /build/openweave-core.patch \
    && ./bootstrap

# 3. Configure and build third-party libs (vendored OpenSSL), OpenWeave, weave CLI, Python WeaveDeviceMgr, and owner-service-v2
RUN mkdir -p /build/openweave-build \
    && cd /build/openweave-build \
    && /build/openweave-src/configure \
        --with-target-network=sockets \
        --with-crypto=openssl \
        --with-bluez=no \
        --disable-java \
        --disable-docs \
        --disable-warnings-as-errors \
        'CFLAGS=-g -O2 -Wno-error' \
        'CXXFLAGS=-g -O2 -Wno-error' \
        LIBS=-lsqlite3 \
    && make -j"$(nproc)" -C third_party \
    && make -j"$(nproc)" -C src/lib \
    && make -j"$(nproc)" -C src/tools/weave \
    && make -j"$(nproc)" -C src/device-manager \
    && make -j"$(nproc)" -C src/test-apps mock_device-MockTunnelServer.o mock_device-MockPairingServer.o mock_device-GuardEnrollment.o \
    && make -C src/test-apps -f Makefile -f /build/owner-service/wyse_owner_service_v2.mk CHECK_DIR=/build/owner-service owner-service-v2

# 4. Lean runtime image
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libstdc++6 libsqlite3-0 iproute2 python3 openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/owner-service/owner-service-v2 /usr/local/bin/owner-service-v2
COPY --from=builder /build/openweave-build/src/tools/weave/weave /usr/local/bin/weave
COPY --from=builder /build/openweave-src/src/device-manager/python/openweave /opt/openweave-python/openweave
COPY --from=builder /build/openweave-build/src/device-manager/python/.libs/_WeaveDeviceMgr.so /opt/openweave-python/openweave/_WeaveDeviceMgr.so

ENTRYPOINT ["/usr/local/bin/owner-service-v2"]

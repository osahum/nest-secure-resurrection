# Multi-stage reproducible build for Nest Secure Resurrection (OpenWeave v2 owner service)
# Builds directly from upstream openweave/openweave-core + local enrollment & tunnel patches.
# Does NOT modify Nest Guard or Nest Detect firmware.

FROM fedora:41 AS builder

RUN dnf -y install \
    git gcc gcc-c++ make autoconf automake libtool pkgconfig \
    openssl-devel sqlite-devel python3 python3-devel which findutils patch \
    && dnf clean all

WORKDIR /build

# 1. Clone pinned upstream OpenWeave core + submodules
RUN git clone --recursive https://github.com/openweave/openweave-core.git openweave-src \
    && cd openweave-src \
    && git checkout e3c8ca3d416a2e1687d6f5b7cec0b7d0bf1e590e \
    && git submodule update --init --recursive

# 2. Apply OpenWeave patches & owner-service sources
COPY patches/openweave-core.patch /build/
COPY patches/GuardEnrollment.h patches/GuardEnrollment.cpp patches/MockTunnelServer.cpp /build/openweave-src/src/test-apps/
COPY owner-service/wyse_owner_service_v2.cpp owner-service/wyse_owner_service_v2.mk /build/owner-service/

RUN cd /build/openweave-src \
    && git apply /build/openweave-core.patch \
    && ./bootstrap

# 3. Configure and build OpenWeave libraries, weave CLI tool, Python WeaveDeviceMgr, and owner-service-v2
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
    && make -j"$(nproc)" -C src/lib \
    && make -j"$(nproc)" -C src/tools/weave \
    && make -j"$(nproc)" -C src/device-manager \
    && make -j"$(nproc)" -C src/test-apps mock_device-MockTunnelServer.o mock_device-MockPairingServer.o mock_device-GuardEnrollment.o \
    && make -C src/test-apps -f Makefile -f /build/owner-service/wyse_owner_service_v2.mk CHECK_DIR=/build/owner-service owner-service-v2

# 4. Lean runtime image
FROM fedora:41

RUN dnf -y install libstdc++ openssl-libs sqlite-libs iproute python3 && dnf clean all

COPY --from=builder /build/owner-service/owner-service-v2 /usr/local/bin/owner-service-v2
COPY --from=builder /build/openweave-build/src/tools/weave/weave /usr/local/bin/weave
COPY --from=builder /build/openweave-src/src/device-manager/python/openweave /opt/openweave-python/openweave
COPY --from=builder /build/openweave-build/src/device-manager/python/.libs/_WeaveDeviceMgr.so /opt/openweave-python/openweave/_WeaveDeviceMgr.so

ENTRYPOINT ["/usr/local/bin/owner-service-v2"]

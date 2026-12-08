# Multi-stage reproducible build for Nest Secure Resurrection (OpenWeave v2 owner service)
# Built on Ubuntu 22.04 (glibc 2.35) so extracted host binaries (`weave`, `_WeaveDeviceMgr.so`)
# stay forward-compatible across Ubuntu 22.04/24.04, Debian 12, Raspberry Pi OS, and Fedora.
# Does NOT modify Nest Guard or Nest Detect firmware.

FROM ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    git build-essential autoconf automake libtool pkg-config \
    libsqlite3-dev libssl-dev python3 python3-dev python-is-python3 \
    perl libtext-template-perl curl wget ca-certificates patch \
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
    && python3 -c 'from pathlib import Path; p = Path("src/test-apps/Makefile.am"); s = p.read_text(); assert "GuardEnrollment.cpp" in s; p.write_text(s.replace("GuardEnrollment.cpp", "MockTunnelServer.cpp " + chr(92) + chr(10) + "                                           GuardEnrollment.cpp", 1))' \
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
    && make .local-version \
    && make -j"$(nproc)" -C third_party \
    && make -j"$(nproc)" -C src/lib/support \
    && make -C src/include \
    && make -j"$(nproc)" -C src/warm \
    && make -j"$(nproc)" -C src/ble \
    && make -j"$(nproc)" -C src/system \
    && make -j"$(nproc)" -C src/inet \
    && make -j"$(nproc)" -C src/lib \
    && make -j"$(nproc)" -C src/tools/weave \
    && make -j"$(nproc)" -C src/device-manager/python \
    && make -j"$(nproc)" -C src/test-apps \
        libWeaveTestCommon.a \
        libMockBlePlatformDelegate.a \
        libMockBleApplicationDelegate.a \
        mock_device-MockTunnelServer.o \
        mock_device-MockPairingServer.o \
        mock_device-GuardEnrollment.o \
    && make -C src/test-apps -f Makefile -f /build/owner-service/wyse_owner_service_v2.mk CHECK_DIR=/build/owner-service owner-service-v2

# 4. Lean runtime image
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libstdc++6 libsqlite3-0 libpcsclite1 iproute2 python3 python3-six python3-pyscard python3-pip openssl tzdata ca-certificates \
    && pip3 install --no-cache-dir --prefer-binary 'HAP-python[QRCode]' \
    && apt-get purge -y --auto-remove python3-pip \
    && rm -rf /var/lib/apt/lists/* /root/.cache \
    && python3 -c "import six, smartcard.System, pyhap.accessory_driver, pyhap.accessory, zeroconf, pyqrcode"

COPY --from=builder /build/owner-service/owner-service-v2 /usr/local/bin/owner-service-v2
COPY --from=builder /build/openweave-build/src/tools/weave/weave /usr/local/bin/weave
COPY --from=builder /build/openweave-src/src/device-manager/python/openweave /opt/openweave-python/openweave
COPY --from=builder /build/openweave-build/src/device-manager/python/.libs/_WeaveDeviceMgr.so /opt/openweave-python/openweave/_WeaveDeviceMgr.so

# 5. Server scripts for the Docker Compose install (docker-compose.yml), laid out exactly as
#    setup.sh installs them on a host so every script's default paths work unchanged.
#    Copied last so editing a script never invalidates the OpenWeave build layers above.
COPY enrollment/*.py /opt/nest-guard-enrollment/
COPY owner-service/*.py /opt/nest-guard-enrollment/owner-service-v2/
RUN ln -s /usr/local/bin/owner-service-v2 /opt/nest-guard-enrollment/owner-service-v2/owner-service-v2 \
    && ln -s /opt/openweave-python/openweave /opt/nest-guard-enrollment/openweave \
    && echo "/opt/openweave-python" > /usr/lib/python3/dist-packages/openweave.pth \
    && python3 -c "import ctypes, os; from openweave import WeaveDeviceMgr, WeaveTLV, WdmClient; assert any(hasattr(c.cell_contents, 'ConnectDirectWithAccessToken') for c in (WeaveDeviceMgr.WeaveDeviceManager.__closure__ or ())); lib = ctypes.CDLL(os.path.join(os.path.dirname(WeaveDeviceMgr.__file__), '_WeaveDeviceMgr.so')); assert hasattr(lib, 'nl_Weave_DeviceManager_ConnectDirect_AccessToken')"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Classic install (setup.sh) runs the service binary directly; Compose overrides this with nsr_role_runner.py.
ENTRYPOINT ["/usr/local/bin/owner-service-v2"]

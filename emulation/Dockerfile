# Stage 1: Cross-compile LD_PRELOAD stub libraries for all architectures
FROM debian:bookworm-slim AS stub-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc-mipsel-linux-gnu \
    gcc-mips-linux-gnu \
    gcc-arm-linux-gnueabi \
    gcc-aarch64-linux-gnu \
    && rm -rf /var/lib/apt/lists/*

COPY stubs/ /src/stubs/

# Common compiler flags: no libc, position-independent, sysv hash for compat
# -nostdlib: no libc dependency (works in any firmware environment)
# -fPIC -shared: build as position-independent shared library
# -Wl,--hash-style=sysv: compatible with older/embedded linkers
RUN mkdir -p /out/stubs && \
    # Legacy fake_mtd (backward compat) \
    mipsel-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/fake_mtd_mipsel.so /src/stubs/fake_mtd.c && \
    mips-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/fake_mtd_mips.so /src/stubs/fake_mtd.c && \
    arm-linux-gnueabi-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/fake_mtd_arm.so /src/stubs/fake_mtd.c && \
    aarch64-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/fake_mtd_aarch64.so /src/stubs/fake_mtd.c && \
    # stubs_generic: MTD flash + wireless ioctl + /proc tracing \
    mipsel-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_generic_mipsel.so /src/stubs/stubs_generic.c && \
    mips-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_generic_mips.so /src/stubs/stubs_generic.c && \
    arm-linux-gnueabi-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_generic_arm.so /src/stubs/stubs_generic.c && \
    aarch64-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_generic_aarch64.so /src/stubs/stubs_generic.c && \
    # stubs_tenda: Tenda-specific function stubs \
    mipsel-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_tenda_mipsel.so /src/stubs/stubs_tenda.c && \
    mips-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_tenda_mips.so /src/stubs/stubs_tenda.c && \
    arm-linux-gnueabi-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_tenda_arm.so /src/stubs/stubs_tenda.c && \
    aarch64-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv \
        -o /out/stubs/stubs_tenda_aarch64.so /src/stubs/stubs_tenda.c

# Stage 2: Runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-user-static \
    qemu-system-arm \
    qemu-system-mips \
    qemu-system-x86 \
    busybox-static \
    socat \
    iproute2 \
    bridge-utils \
    e2fsprogs \
    kpartx \
    xxd \
    xz-utils \
    procps \
    gdb-multiarch \
    && rm -rf /var/lib/apt/lists/*

# Copy pre-compiled stub libraries from builder stage
COPY --from=stub-builder /out/stubs/ /opt/stubs/

# Copy helper scripts
COPY scripts/ /opt/scripts/
RUN sed -i 's/\r$//' /opt/scripts/*.sh && chmod +x /opt/scripts/*.sh

# Create non-root user for emulation (prefer UID 1000 to align with backend firmware_data ownership)
RUN useradd -m -u 1000 -s /bin/bash emulator 2>/dev/null || useradd -m -s /bin/bash emulator

# Working and firmware staging directories owned by emulator for non-root system-mode execution
RUN mkdir -p /opt/kernels /data/firmware /firmware \
    && chown -R emulator:emulator /firmware

# Default working directory
WORKDIR /opt

USER emulator

# Keep container alive — managed by Docker SDK from the backend
CMD ["sleep", "infinity"]

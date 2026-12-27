# =============================================================================
# AFL++ Fuzzing Container for FirmwareGuard
#
# Multi-stage build:
#   Stage 1 — Build AFL++ from source with QEMU mode for ARM, MIPS, MIPSel
#   Stage 2 — Lean runtime image with AFL++ binaries + crash triage tools
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Build AFL++ with QEMU mode for cross-architecture firmware fuzzing
# ---------------------------------------------------------------------------
FROM debian:bookworm AS builder

RUN apt-get update && apt-get install -y \
    git make gcc g++ python3 python3-dev python3-venv \
    gcc-12-plugin-dev \
    libtool libtool-bin automake bison flex \
    libglib2.0-dev libpixman-1-dev \
    ninja-build meson pkg-config wget ca-certificates \
    gcc-mipsel-linux-gnu gcc-mips-linux-gnu \
    gcc-arm-linux-gnueabi gcc-aarch64-linux-gnu \
    gcc-i686-linux-gnu \
    && rm -rf /var/lib/apt/lists/*

# Clone pinned AFL++ release tag
ARG AFLPP_VERSION=v4.21c
RUN git clone --depth 1 --branch "${AFLPP_VERSION}" https://github.com/AFLplusplus/AFLplusplus.git /aflpp

WORKDIR /aflpp

# Build core AFL++ tools (source-only = no LLVM/clang dependency)
RUN make -j$(nproc) source-only && make install

# Build QEMU mode for each target architecture needed for firmware fuzzing.
# Each invocation downloads QEMU source (cached after first), patches it,
# and produces an afl-qemu-trace binary for that guest architecture.

# ARM (32-bit) — most common embedded firmware arch
RUN cd qemu_mode && CPU_TARGET=arm ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-arm

# MIPS big-endian
RUN cd qemu_mode && CPU_TARGET=mips ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-mips

# MIPS little-endian (MIPSel) — very common in consumer routers
RUN cd qemu_mode && CPU_TARGET=mipsel ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-mipsel

# AArch64 (ARM 64-bit)
RUN cd qemu_mode && CPU_TARGET=aarch64 ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-aarch64

# x86 (32-bit)
RUN cd qemu_mode && CPU_TARGET=i386 ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-i386

# x86_64 (64-bit)
RUN cd qemu_mode && CPU_TARGET=x86_64 ./build_qemu_support.sh \
    && cp ../afl-qemu-trace /usr/local/bin/afl-qemu-trace-x86_64

# Cross-compile desock library for all target architectures.
# This LD_PRELOAD library intercepts socket calls and redirects network I/O
# to stdin/stdout, allowing AFL++ to fuzz network daemons directly.
COPY desock/ /desock/
RUN mkdir -p /opt/desock && \
    mipsel-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_mipsel.so /desock/desock.c && \
    mips-linux-gnu-gcc   -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_mips.so   /desock/desock.c && \
    arm-linux-gnueabi-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_arm.so   /desock/desock.c && \
    aarch64-linux-gnu-gcc -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_aarch64.so /desock/desock.c && \
    i686-linux-gnu-gcc   -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_i386.so   /desock/desock.c && \
    gcc                  -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o /opt/desock/desock_x86_64.so /desock/desock.c

# ---------------------------------------------------------------------------
# Stage 2: Lean runtime image
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

# Runtime dependencies for AFL++ QEMU mode and crash triage
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-user-static \
    gdb-multiarch \
    procps \
    xxd \
    file \
    binutils \
    libglib2.0-0 \
    libpixman-1-0 \
    && rm -rf /var/lib/apt/lists/*

# Copy AFL++ core tools from builder
COPY --from=builder /usr/local/bin/afl-fuzz /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-showmap /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-cmin /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-tmin /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-analyze /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-gotcpu /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-whatsup /usr/local/bin/

# Copy AFL++ runtime support files
COPY --from=builder /usr/local/lib/afl/ /usr/local/lib/afl/

# Copy architecture-specific afl-qemu-trace binaries
COPY --from=builder /usr/local/bin/afl-qemu-trace-arm /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-qemu-trace-mips /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-qemu-trace-mipsel /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-qemu-trace-aarch64 /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-qemu-trace-i386 /usr/local/bin/
COPY --from=builder /usr/local/bin/afl-qemu-trace-x86_64 /usr/local/bin/

# Copy cross-compiled desock libraries
COPY --from=builder /opt/desock/ /opt/desock/

# Create non-root user for fuzzing (prefer UID 1000 to align with firmware_data)
RUN useradd -m -u 1000 -s /bin/bash fuzzer 2>/dev/null || useradd -m -s /bin/bash fuzzer

# Create writable working directories owned by fuzzer
RUN mkdir -p /data/firmware /firmware /opt/fuzzing/bin /opt/fuzzing/input /opt/fuzzing/output /opt/dictionaries \
    && chown -R fuzzer:fuzzer /firmware /opt/fuzzing /opt/dictionaries

ENV AFL_PATH=/opt/fuzzing/bin
ENV PATH="/opt/fuzzing/bin:${PATH}"

USER fuzzer
WORKDIR /opt/fuzzing

# Keep container alive — managed by Docker SDK from the backend
CMD ["sleep", "infinity"]

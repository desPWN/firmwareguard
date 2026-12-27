# =============================================================================
# FirmwareGuard Backend — Multi-stage build
#   Stage 1 (builder): compile sasquatch, build Python extraction tools venv,
#                      download & SHA-256-verify Ghidra 11.3.1
#   Stage 2 (runtime): lean runtime image without build-essential / git / -dev
# =============================================================================

FROM python:3.12-slim-trixie AS builder

ARG GHIDRA_VERSION=11.3.1
ARG GHIDRA_DATE=20250219
ARG GHIDRA_SHA256=bcda0a9de8993444766cc255964c65c042b291ddaf6c50d654e316e442b441fa
ARG SQUASHFS_SHA256=0d605512437b1eb800b4736791559295ee5f60177e102e4d4ccd0ee241a5f3f6

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    git \
    zlib1g-dev \
    liblzma-dev \
    liblzo2-dev \
    wget \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Build Python-based firmware extraction tools (used by binwalk) into a standalone venv
RUN python3 -m venv /opt/extract-tools \
    && /opt/extract-tools/bin/pip install --no-cache-dir \
        jefferson \
        ubi_reader \
    && (/opt/extract-tools/bin/pip install --no-cache-dir \
        git+https://github.com/devttys0/yaffshiv.git \
        || echo "WARN: yaffshiv install failed — YAFFS extraction unavailable")

# Build sasquatch for vendor-modified SquashFS images (with SHA-256 verification)
RUN git clone --depth 1 https://github.com/devttys0/sasquatch.git /tmp/sasquatch \
    && cd /tmp/sasquatch \
    && sed -i 's/-Wall -Werror/-Wall -fcommon -Wno-error/g' patches/patch0.txt \
    && wget -q https://downloads.sourceforge.net/project/squashfs/squashfs/squashfs4.3/squashfs4.3.tar.gz \
    && echo "${SQUASHFS_SHA256}  squashfs4.3.tar.gz" | sha256sum -c - \
    && tar -xzf squashfs4.3.tar.gz \
    && cd squashfs4.3 \
    && patch -p0 < ../patches/patch0.txt \
    && cd squashfs-tools \
    && sed -i 's/^int verbose;/extern int verbose;/' error.h \
    && sed -i '1i int verbose = 0;' unsquashfs.c \
    && make \
    && cp sasquatch /usr/local/bin/sasquatch \
    && rm -rf /tmp/sasquatch \
    && test -x /usr/local/bin/sasquatch

# Download, SHA-256 verify, and extract Ghidra
RUN wget -q "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
        -O /tmp/ghidra.zip \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra \
    && rm -f /tmp/ghidra.zip


FROM python:3.12-slim-trixie AS runtime

# Install runtime dependencies only (single apt layer; no build-essential/git/-dev)
RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk \
    sleuthkit \
    squashfs-tools \
    cramfsswap \
    mtd-utils \
    e2fsprogs \
    cpio \
    p7zip-full \
    cabextract \
    lzop \
    srecord \
    file \
    libmagic1 \
    zlib1g \
    liblzma5 \
    liblzo2-2 \
    curl \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libffi8 \
    openjdk-21-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

# Copy built artifacts as root-owned read-only (avoids ~1GB CoW chown layer bloat)
COPY --from=builder /usr/local/bin/sasquatch /usr/local/bin/sasquatch
COPY --from=builder /opt/extract-tools /opt/extract-tools
COPY --from=builder /opt/ghidra /opt/ghidra

# Pin uv binary version
COPY --from=ghcr.io/astral-sh/uv:0.13.15 /uv /usr/local/bin/uv

# Create non-root user and optionally match host docker GID cleanly without GID collisions
ARG DOCKER_GID=999
RUN useradd -m -s /bin/bash firmwareguard \
    && if [ "${DOCKER_GID}" != "0" ]; then \
        if ! getent group "${DOCKER_GID}" >/dev/null; then \
            groupadd -g "${DOCKER_GID}" docker; \
        fi; \
        DOCKER_GRP="$(getent group "${DOCKER_GID}" | cut -d: -f1)"; \
        usermod -aG "${DOCKER_GRP}" firmwareguard; \
    fi

# Create writable runtime directories before dropping privileges
RUN mkdir -p /app /data/firmware /tmp/ghidra_projects /opt/kernels \
    && chown firmwareguard:firmwareguard /app /data /data/firmware /tmp/ghidra_projects /opt/kernels

WORKDIR /app

# Copy default emulation kernels (overlayed by docker-compose mount at runtime)
COPY --from=kernels --chown=firmwareguard:firmwareguard . /opt/kernels/

# Switch to non-root user before uv sync so .venv is owned cleanly with zero chown -R
USER firmwareguard

COPY --chown=firmwareguard:firmwareguard pyproject.toml uv.lock* ./
RUN uv sync --frozen --no-dev --no-install-project || uv sync --no-dev --no-install-project

COPY --chown=firmwareguard:firmwareguard . .
RUN uv sync --frozen --no-dev --no-editable || uv sync --no-dev --no-editable

ENV PATH="/app/.venv/bin:/opt/extract-tools/bin:$PATH"
ENV PYTHONPATH=/app
ENV GHIDRA_PATH=/opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health >/dev/null || exit 1

# Use exec so uvicorn is PID 1 and handles SIGTERM cleanly without 10s stop hangs
CMD ["sh", "-c", "python -m app.preflight_db && alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]

# Firmware Playground API. Build from the backend/ directory (compose does this).

# The Rust performance layer (spec section 30) is optional. It is built by default; build with
# --build-arg WITH_RUST=false to leave it out, and the API uses its Python implementations.
ARG WITH_RUST=true

# Builds the fp_native wheel from native/ with a pinned Rust toolchain and maturin.
FROM python:3.13-slim AS native-true
ARG RUST_TOOLCHAIN=1.97.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$RUST_TOOLCHAIN"
ENV PATH=/root/.cargo/bin:$PATH
COPY native/requirements-build.txt /src/native/requirements-build.txt
RUN pip install --no-cache-dir -r /src/native/requirements-build.txt
COPY native /src/native
RUN maturin build --release --locked --compatibility linux -m /src/native/Cargo.toml -o /wheels

# No Rust: an empty wheel directory.
FROM python:3.13-slim AS native-false
RUN mkdir /wheels

FROM native-${WITH_RUST} AS native

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FP_DATA_DIR=/data

WORKDIR /app

# Binwalk is optional (spec section 10). Build with --build-arg WITH_BINWALK=true to include
# Debian's Binwalk 2.x and the extractors it calls. Without it, discovery uses the built-in
# signature engine and native extractors only.
ARG WITH_BINWALK=false
RUN if [ "$WITH_BINWALK" = "true" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends binwalk squashfs-tools p7zip-full cpio \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# Ghidra is optional (spec section 16). Build with --build-arg WITH_GHIDRA=true and pass the
# release zip's URL and SHA-256 from https://github.com/NationalSecurityAgency/ghidra/releases
# (GHIDRA_URL, GHIDRA_SHA256). It installs a headless JDK 21 and unpacks Ghidra in /opt/ghidra,
# where the API finds it. Without it, decompiled code is unavailable and everything else works.
ARG WITH_GHIDRA=false
ARG GHIDRA_URL=
ARG GHIDRA_SHA256=
RUN if [ "$WITH_GHIDRA" = "true" ]; then \
        if [ -z "$GHIDRA_URL" ] || [ -z "$GHIDRA_SHA256" ]; then \
            echo "WITH_GHIDRA=true needs GHIDRA_URL and GHIDRA_SHA256" >&2; exit 1; \
        fi \
        && apt-get update \
        && apt-get install -y --no-install-recommends openjdk-21-jdk-headless curl unzip \
        && curl -fsSL -o /tmp/ghidra.zip "$GHIDRA_URL" \
        && echo "$GHIDRA_SHA256  /tmp/ghidra.zip" | sha256sum -c - \
        && unzip -q /tmp/ghidra.zip -d /opt \
        && mv /opt/ghidra_* /opt/ghidra \
        && rm /tmp/ghidra.zip \
        && apt-get purge -y curl unzip && apt-get autoremove -y \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# Runtime dependencies are pinned in requirements.txt. The application runs from /app,
# so migrations (alembic.ini, migrations/) are found next to the code.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# The Rust extension, when it was built. /api/tools reports whether it loaded.
COPY --from=native /wheels /tmp/wheels
RUN if ls /tmp/wheels/*.whl >/dev/null 2>&1; then pip install --no-cache-dir /tmp/wheels/*.whl; fi \
    && rm -rf /tmp/wheels

COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app

RUN useradd --system --uid 10001 --home /app app \
    && mkdir -p /data \
    && chown app /data
USER app

VOLUME ["/data"]
EXPOSE 8080

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]

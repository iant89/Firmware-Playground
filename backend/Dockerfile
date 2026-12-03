# Firmware Playground API. Build from the backend/ directory (compose does this).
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

# DejaVu fonts let the PDF report print any Unicode text from the firmware. Without them the
# PDF falls back to a built-in font and replaces characters outside Latin-1.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Runtime dependencies are pinned in requirements.txt. The application runs from /app,
# so migrations (alembic.ini, migrations/) are found next to the code.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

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

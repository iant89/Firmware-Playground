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

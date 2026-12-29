FROM python:3.12-slim-bookworm

WORKDIR /app

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    SIDECAR_HOST=0.0.0.0 \
    SIDECAR_PORT=9100 \
    SIDECAR_HEADLESS=true

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libatomic1 \
    fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && \
    mkdir -p /ms-playwright && \
    playwright install --with-deps chromium && \
    chmod -R a+rX /ms-playwright

COPY qr_sidecar.py ./

RUN useradd --system --uid 10002 --create-home --shell /usr/sbin/nologin sidecar && \
    chown -R sidecar:sidecar /app

USER sidecar

EXPOSE 9100

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9100/healthz || exit 1

CMD ["python", "qr_sidecar.py"]

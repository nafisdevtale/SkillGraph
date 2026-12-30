FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SKILLGRAPH_ENV=production \
    SKILLGRAPH_ENABLE_DEMO=false \
    SKILLGRAPH_SEED_DEMO=false \
    SKILLGRAPH_COOKIE_SECURE=true \
    SKILLGRAPH_EXPOSE_DOCS=false \
    SKILLGRAPH_ALLOW_SELF_REGISTRATION=false \
    SKILLGRAPH_DB=/data/skillgraph.db \
    SKILLGRAPH_UPLOAD_DIR=/data/uploads

WORKDIR /app

COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock \
    && useradd --create-home --uid 10001 skillgraph \
    && mkdir -p /data/uploads \
    && chmod 700 /data /data/uploads \
    && chown -R skillgraph:skillgraph /data /app

COPY app /app/app
COPY web /app/web
COPY scripts /app/scripts

USER skillgraph
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1", "--timeout-graceful-shutdown", "15"]

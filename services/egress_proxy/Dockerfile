FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY services/egress_proxy /app/services/egress_proxy

RUN useradd -m -u 10001 egress && \
    mkdir -p /app/data/evidence && \
    chown -R egress:egress /app

USER 10001

EXPOSE 3128 3129

HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3129/healthz')"]

CMD ["python", "-m", "services.egress_proxy.proxy"]

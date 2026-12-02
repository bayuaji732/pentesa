# Digest-pinned minimal Python 3.12 runtime (ADR-011 C6).
# Update note: refresh digest via `docker pull python:3.12-slim-bookworm && docker image inspect --format '{{index .RepoDigests 0}}' python:3.12-slim-bookworm` on security patches.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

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

# Build context: the repository root.
#   docker build -f services/emitter/Dockerfile .
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BENCH_DIR=/bench

WORKDIR /srv
COPY services/emitter/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY bench/sizes.yaml /bench/sizes.yaml
COPY bench/profiles /bench/profiles
COPY services/emitter/emitter ./emitter

# Unprivileged user; TLS material is mounted by the Compose stack.
USER 65534:65534
EXPOSE 8443
CMD ["python", "-m", "emitter"]

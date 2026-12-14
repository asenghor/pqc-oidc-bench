# Build context: the repository root.
#   docker build -f services/harness/Dockerfile .
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MATRIX_FILE=/bench/matrix.yaml

WORKDIR /srv
COPY services/harness/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY bench/matrix.yaml /bench/matrix.yaml
COPY services/harness/harness ./harness

USER 65534:65534
ENTRYPOINT ["python", "-m", "harness"]
CMD ["smoke"]

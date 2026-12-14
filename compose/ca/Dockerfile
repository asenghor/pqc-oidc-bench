# One-shot container that fills the shared volume with the ephemeral TLS
# material of the local stack. Build context: the repository root.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv
COPY compose/ca/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY compose/ca/generate.py ./generate.py

CMD ["python", "generate.py"]

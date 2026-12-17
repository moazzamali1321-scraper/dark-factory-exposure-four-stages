# Exposure, stage 2. Standard library only: nothing to fetch at run time.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

RUN useradd --system --uid 10001 --no-create-home exposure \
    && mkdir -p /data && chown exposure /data

WORKDIR /srv
COPY app ./app

USER exposure
# State lives here; it is kept across a restart of the container (spec §2).
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "-m", "app"]

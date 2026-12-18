# Exposure, stage 4. Standard library only: nothing to fetch at run time.
# Python 3.14 (stages 1-3 use 3.12): this code runs about 1.5x faster on it, which keeps the
# stage-4 burst of 50 requests in flight inside the spec's 1 s.
FROM python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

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

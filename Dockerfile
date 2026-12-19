# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBAEGIS_HOME=/data/demo/.webaegis
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
 && useradd --create-home --uid 10001 aegis \
 && mkdir -p /data && chown aegis /data
COPY fixtures ./fixtures
COPY webaegis-policy.json ./
COPY scripts/docker-entrypoint.sh /usr/local/bin/webaegis-entrypoint
USER aegis
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/v1/health')"
ENTRYPOINT ["webaegis-entrypoint"]
CMD ["serve"]

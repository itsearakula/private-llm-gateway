FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY config.example.yaml ./config.yaml

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 plg \
    && mkdir -p /app/data \
    && chown -R plg:plg /app

USER plg

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)" || exit 1

ENTRYPOINT ["plg"]
CMD ["--config", "/app/config.yaml", "serve"]

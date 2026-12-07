FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LLM_SHIELD_HOST=0.0.0.0 \
    PORT=8080

WORKDIR /app

# Install package metadata and source (zero external dependencies)
COPY pyproject.toml README.md LICENSE ./
COPY llm_shield/ ./llm_shield/

RUN pip install --no-cache-dir --no-deps . \
    && useradd --create-home --shell /bin/sh shield \
    && mkdir -p /app/logs \
    && chown -R shield:shield /app

USER shield

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health', timeout=3)" || exit 1

CMD ["python", "-m", "llm_shield", "serve"]

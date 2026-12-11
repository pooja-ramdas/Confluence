FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get purge -y --auto-remove python3-setuptools \
    && rm -rf /var/lib/apt/lists/*

COPY shared/requirements.txt /app/shared/requirements.txt
COPY shared/requirements-cloud.txt /app/shared/requirements-cloud.txt
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r /app/shared/requirements.txt \
    && python -m pip install --no-cache-dir -r /app/shared/requirements-cloud.txt \
    && python -m pip install --no-cache-dir --upgrade 'setuptools>=78.1.1' 'wheel>=0.46.2'

COPY shared /app/shared
COPY project2-netwatch /app/project2-netwatch
COPY project3-devsecops /app/project3-devsecops
COPY demo/security_fixtures /app/demo/security_fixtures
ENV PYTHONPATH=/app

VOLUME ["/data", "/app/traces"]

EXPOSE 8000

CMD ["sh", "-c", "python -m uvicorn shared.api.app:app --host 0.0.0.0 --port ${PORT:-${API_PORT:-8000}}"]

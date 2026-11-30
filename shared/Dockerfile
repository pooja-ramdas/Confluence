FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    sqlite3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY shared/requirements.txt /app/shared/requirements.txt
RUN pip install --no-cache-dir -r /app/shared/requirements.txt

COPY shared /app/shared
ENV PYTHONPATH=/app

VOLUME ["/data", "/app/traces"]

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "shared.api.app:app", "--host", "0.0.0.0", "--port", "8000"]

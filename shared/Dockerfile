FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get purge -y --auto-remove python3-setuptools \
    && rm -rf /var/lib/apt/lists/*

COPY shared/requirements.txt /app/shared/requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r /app/shared/requirements.txt \
    && python -m pip install --no-cache-dir --upgrade 'setuptools>=78.1.1' 'wheel>=0.46.2'

COPY shared /app/shared
ENV PYTHONPATH=/app

VOLUME ["/data", "/app/traces"]

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "shared.api.app:app", "--host", "0.0.0.0", "--port", "8000"]

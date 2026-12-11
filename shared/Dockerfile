FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates curl gcc git \
    && apt-get purge -y --auto-remove python3-setuptools \
    && rm -rf /var/lib/apt/lists/*

COPY shared/requirements.txt /app/shared/requirements.txt
COPY shared/requirements-cloud.txt /app/shared/requirements-cloud.txt
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r /app/shared/requirements.txt \
    && python -m pip install --no-cache-dir -r /app/shared/requirements-cloud.txt \
    && python -m pip install --no-cache-dir 'semgrep==1.187.0' 'pip-audit==2.10.1' \
    && python -m pip install --no-cache-dir --upgrade 'setuptools>=78.1.1' 'wheel>=0.46.2'

RUN set -eux; \
    mkdir -p /usr/local/bin /tmp/secureops-scanners; \
    curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz -o /tmp/gitleaks_8.30.1_linux_x64.tar.gz; \
    curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt -o /tmp/gitleaks.sha256; \
    (cd /tmp && grep 'gitleaks_8.30.1_linux_x64.tar.gz$' gitleaks.sha256 | sha256sum -c -); \
    tar -xzf /tmp/gitleaks_8.30.1_linux_x64.tar.gz -C /tmp/secureops-scanners gitleaks; \
    curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz -o /tmp/trivy_0.76.2_Linux-64bit.tar.gz; \
    curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt -o /tmp/trivy.sha256; \
    (cd /tmp && grep 'trivy_0.76.2_Linux-64bit.tar.gz$' trivy.sha256 | sha256sum -c -); \
    tar -xzf /tmp/trivy_0.76.2_Linux-64bit.tar.gz -C /tmp/secureops-scanners trivy; \
    install /tmp/secureops-scanners/gitleaks /usr/local/bin/gitleaks; \
    install /tmp/secureops-scanners/trivy /usr/local/bin/trivy; \
    rm -rf /tmp/gitleaks_8.30.1_linux_x64.tar.gz /tmp/gitleaks.sha256 /tmp/trivy_0.76.2_Linux-64bit.tar.gz /tmp/trivy.sha256 /tmp/secureops-scanners; \
    semgrep --version; gitleaks version; trivy --version

COPY shared /app/shared
COPY project2-netwatch /app/project2-netwatch
COPY project3-devsecops /app/project3-devsecops
COPY demo/security_fixtures /app/demo/security_fixtures
ENV PYTHONPATH=/app

# Remediation proposals are applied only in isolated Git worktrees in this
# disposable container snapshot. No remote is configured, so no implicit push.
RUN git init -q /app \
    && git -C /app config user.name "Confluence SecureOps" \
    && git -C /app config user.email "secureops@confluence.invalid" \
    && git -C /app add shared project2-netwatch project3-devsecops demo/security_fixtures \
    && git -C /app -c commit.gpgsign=false commit -qm "SecureOps runtime baseline"

VOLUME ["/data", "/app/traces"]

EXPOSE 8000

CMD ["sh", "-c", "python -m uvicorn shared.api.app:app --host 0.0.0.0 --port ${PORT:-${API_PORT:-8000}}"]

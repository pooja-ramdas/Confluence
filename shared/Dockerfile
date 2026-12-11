FROM golang:1.27.3-bookworm AS gitleaks-builder
ARG GITLEAKS_VERSION=8.30.1
RUN git clone --depth 1 --branch "v${GITLEAKS_VERSION}" https://github.com/gitleaks/gitleaks.git /src
WORKDIR /src
# The upstream release is pinned, but its go.mod contains modules with known
# fixes available. Build the same release with patched modules and toolchain.
RUN go get github.com/klauspost/compress@v1.20.2 golang.org/x/crypto@v0.55.0 golang.org/x/text@v0.41.0 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -tags gore2regex -trimpath \
       -ldflags "-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" \
       -o /out/gitleaks .

FROM golang:1.27.3-bookworm AS trivy-builder
ARG TRIVY_VERSION=0.77.0
RUN git clone --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy.git /src
WORKDIR /src
# Trivy v0.77.0 still pins a vulnerable compression module; raise it to the
# fixed release before compiling the pinned scanner.
RUN go get github.com/klauspost/compress@v1.20.2 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /out/trivy ./cmd/trivy

FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates gcc git \
    && apt-get purge -y --auto-remove python3-setuptools \
    && rm -rf /var/lib/apt/lists/*

COPY shared/requirements.txt /app/shared/requirements.txt
COPY shared/requirements-cloud.txt /app/shared/requirements-cloud.txt
# Semgrep uses MCP only in its optional server command; SecureOps invokes the scanner CLI only.
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r /app/shared/requirements.txt \
    && python -m pip install --no-cache-dir -r /app/shared/requirements-cloud.txt \
    && python -m pip install --no-cache-dir 'pip-audit==2.10.1' \
    && python -m pip install --no-cache-dir --upgrade 'setuptools>=78.1.1' 'wheel>=0.46.2' 'jaraco.context>=6.1.0' \
    && python -m pip check

# Isolate Semgrep's CLI dependencies from the API environment; its optional MCP
# server dependency is security-updated while scanner CLI behavior is validated in CI.
RUN python -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir 'semgrep==1.187.0' \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir 'mcp==1.30.0' \
    && /opt/semgrep-venv/bin/python -c "from importlib.metadata import distribution; from pathlib import Path; p=Path(distribution('semgrep')._path)/'METADATA'; s=p.read_text(encoding='utf-8'); old='Requires-Dist: mcp==1.29.0'; assert s.count(old)==1; p.write_text(s.replace(old, 'Requires-Dist: mcp==1.30.0'), encoding='utf-8')" \
    && /opt/semgrep-venv/bin/pip check \
    && ln -s /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep

COPY --from=gitleaks-builder /out/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy-builder /out/trivy /usr/local/bin/trivy
RUN semgrep --version && gitleaks version && trivy --version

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

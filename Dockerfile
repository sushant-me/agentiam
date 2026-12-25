# syntax=docker/dockerfile:1.7
# Pinned multi-arch digests keep builds reproducible. Dependabot updates them.
ARG PYTHON_IMAGE=python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.12.11@sha256:79c6f4776b851471cc73b7d21d0cc834bb94383c292e83640d27eff512864df7

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS builder
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PIP_DISABLE_PIP_VERSION_CHECK=1
COPY --from=uv /uv /uvx /bin/
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE CITATION.cff ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"
RUN groupadd --system --gid 10001 agentiam \
    && useradd --system --uid 10001 --gid agentiam --home-dir /nonexistent --shell /usr/sbin/nologin agentiam \
    && mkdir -p /etc/agentiam /var/lib/agentiam/keys /var/lib/agentiam/state /var/lib/agentiam/audit \
    && chown -R 10001:10001 /var/lib/agentiam \
    && chmod 700 /var/lib/agentiam/keys /var/lib/agentiam/state /var/lib/agentiam/audit
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY docker/broker.yaml docker/scopes.yaml /etc/agentiam/
RUN chown root:root /etc/agentiam/broker.yaml /etc/agentiam/scopes.yaml \
    && chmod 644 /etc/agentiam/broker.yaml /etc/agentiam/scopes.yaml
LABEL org.opencontainers.image.title="agentiam" \
      org.opencontainers.image.description="Deterministic cryptographic workload identity, monotone delegation, and zero-standing-privilege broker for AI agents" \
      org.opencontainers.image.source="https://github.com/sushant-me/agentiam" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="2.1.0"
USER 10001:10001
EXPOSE 8443
VOLUME ["/var/lib/agentiam"]
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=2)"]
ENTRYPOINT ["agentiam"]
CMD ["serve", "--config", "/etc/agentiam/broker.yaml", "--allow-public-bind"]

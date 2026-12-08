# Aegis broker image: CPU only, no network needed at runtime, all config via AEGIS_* env vars.
# When the Sentinel Sandbox kit is available, align the base/entrypoint with its Dockerfile.broker.
FROM python:3.12-slim AS base
COPY --from=ghcr.io/astral-sh/uv:0.12.18 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

ARG WITH_ML=0
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN if [ "$WITH_ML" = "1" ]; then EXTRA="--extra ml"; fi; \
    uv sync --frozen --no-dev --no-install-project $EXTRA
COPY src ./src
COPY policies ./policies
RUN if [ "$WITH_ML" = "1" ]; then EXTRA="--extra ml"; fi; uv sync --frozen --no-dev $EXTRA
# Optional: bake an int8 ONNX prompt-injection model in at build time (never downloaded at runtime)
COPY model[s] ./models

RUN useradd --system --uid 10001 aegis && mkdir -p /data && chown aegis /data
USER aegis
ENV PATH="/app/.venv/bin:$PATH" \
    AEGIS_HOST=0.0.0.0 AEGIS_PORT=8080 \
    AEGIS_POLICY_PATH=/app/policies/example.yaml \
    AEGIS_AUDIT_PATH=/data/aegis-audit.jsonl \
    AEGIS_AUDIT_PUBLIC_KEY_PATH=/data/audit-public.pem
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
ENTRYPOINT ["aegis"]
CMD ["serve"]

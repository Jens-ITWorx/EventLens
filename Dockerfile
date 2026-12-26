FROM node:22-alpine@sha256:c610fcdfb1d5b4740dd70c284ed3cb16bb857e0f7166196e36a5501df7a3aa32 AS frontend
WORKDIR /src/frontend
COPY VERSION /src/VERSION
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --include=dev
COPY frontend/ ./
RUN npm run build

# Native normalizer (backend/native): a Rust/PyO3 wheel built from the locked
# Cargo.lock.  maturin bundles libgcc_s (absent from the runtime image) into the
# wheel with patchelf; the runtime only receives the wheel, not the toolchain.
FROM python:3.12-alpine@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a AS native
WORKDIR /build/native
RUN apk add --no-cache 'rust=1.96.1-r0' 'cargo=1.96.1-r0' 'patchelf=0.18.0-r3' musl-dev \
    && python -m pip install --no-cache-dir maturin==1.9.6
COPY backend/native/Cargo.toml backend/native/Cargo.lock backend/native/pyproject.toml ./
COPY backend/native/src/ ./src/
RUN maturin build --release --locked --out /wheels

FROM python:3.12-alpine@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a AS python-deps
WORKDIR /build/backend
COPY backend/pyproject.toml backend/uv.lock ./
ENV UV_PROJECT_ENVIRONMENT=/opt/venv
COPY --from=native /wheels/ /wheels/
RUN python -m pip install --no-cache-dir uv==0.10.0 \
    && uv sync --locked --no-dev --no-install-project \
    && uv pip install --python /opt/venv/bin/python --no-deps --no-index /wheels/eventlens_native-*.whl

FROM python:3.12-alpine@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a AS runtime
ARG EVENTLENS_REVISION=local
WORKDIR /app
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
ENV EVENTLENS_REVISION=${EVENTLENS_REVISION}
LABEL org.opencontainers.image.revision="${EVENTLENS_REVISION}"

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV EVENTLENS_FRONTEND_DIR=/app/frontend-dist
ENV TMPDIR=/tmp

RUN apk upgrade --no-cache \
    && apk add --no-cache 'libuuid=2.42.3-r1' \
    && addgroup -S -g 10001 eventlens \
    && adduser -S -D -H -u 10001 -G eventlens -s /sbin/nologin eventlens

COPY --from=python-deps --chown=eventlens:eventlens /opt/venv /opt/venv
COPY --chown=eventlens:eventlens VERSION /app/VERSION
COPY --chown=eventlens:eventlens backend/app/ /app/backend/app/
COPY --chown=eventlens:eventlens samples/ /app/samples/
COPY --from=frontend --chown=eventlens:eventlens /src/frontend/dist/ /app/frontend-dist/

USER eventlens
EXPOSE 8000

# Busybox wget: the base image ships no compiled standard library, so a Python check recompiles urllib every time.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -q -T 3 -O /dev/null http://127.0.0.1:8000/health || exit 1

CMD ["uvicorn", "app.main:app", "--app-dir", "/app/backend", "--host", "0.0.0.0", "--port", "8000"]

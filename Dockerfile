# PivotScope — created by @qyyur (https://t.me/qyyur)
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="PivotScope" \
      org.opencontainers.image.description="Passive, keyless OSINT recon with auto-pivoting and a correlation graph" \
      org.opencontainers.image.source="https://github.com/iliyaghobady403-ops/pivotscope" \
      org.opencontainers.image.authors="@qyyur (https://t.me/qyyur)" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /dist/*.whl /tmp/
COPY requirements-runtime.lock /tmp/requirements-runtime.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements-runtime.lock \
 && pip install --no-cache-dir --no-deps /tmp/*.whl && rm -f /tmp/*.whl /tmp/requirements-runtime.lock \
 && useradd -m -u 10001 osint
USER osint
WORKDIR /work
ENV XDG_CACHE_HOME=/home/osint/.cache PYTHONUNBUFFERED=1
ENTRYPOINT ["pivotscope"]
CMD ["--help"]

# Multi-stage unprivileged build for Kanak Network Security Scanner
FROM python:3.12-alpine AS builder

WORKDIR /build

COPY pyproject.toml .
COPY kns_scanner.py .
COPY README.md .

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-deps -w /dist .

FROM python:3.12-alpine AS runner

WORKDIR /app

# Install package from builder wheel
COPY --from=builder /dist/*.whl /dist/
RUN pip install --no-cache-dir /dist/*.whl && rm -rf /dist

# Non-root unprivileged execution
RUN adduser -D -u 10001 kns && chown -R kns:kns /app
USER kns

ENTRYPOINT ["kns-scanner"]
CMD ["--help"]

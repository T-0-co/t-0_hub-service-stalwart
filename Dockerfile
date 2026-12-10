# Multi-arch image (linux/amd64 + linux/arm64), built by .github/workflows/ci.yml.
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
# README and LICENSE are package metadata (pyproject readme/license-files); the build fails without them.
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim
# The base image lags behind Debian's security fixes. pip is not needed at runtime (the venv comes from
# the build stage), and the packages it bundles carry advisories that a rebuild cannot fix.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
  && python -m pip uninstall -y pip --root-user-action=ignore
# No fixed UID: 1000 is taken on some hosts this runs on.
RUN useradd --create-home --shell /usr/sbin/nologin stalwart
WORKDIR /app
COPY --from=build /app /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PORT=8000
USER stalwart
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=5)"
CMD ["python", "-m", "stalwart_mcp"]

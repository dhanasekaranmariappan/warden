# One image for warden-core, tool-runner and the migration job; compose picks the command.
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /bin/uv

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
WORKDIR /app

# Dependencies first (cached), then the code.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY alembic.ini ./
COPY libs ./libs
COPY services ./services
COPY sample-data ./sample-data
RUN uv sync --frozen --no-dev

# Run as an unprivileged user.
RUN useradd --system --uid 10001 warden
USER 10001

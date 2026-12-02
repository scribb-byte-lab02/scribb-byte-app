FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so this layer is cached when only the code changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY demo_app ./demo_app

# Shown on every page; set it to the git SHA at build time:
#   docker build --build-arg APP_VERSION=$(git rev-parse --short HEAD) .
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

# Run as an unprivileged user (numeric, so Kubernetes runAsNonRoot can verify it).
USER 10001
EXPOSE 8080

CMD ["uvicorn", "--factory", "demo_app.main:create_app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header"]

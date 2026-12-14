FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS console
RUN --mount=type=tmpfs,target=/var/cache/apt/archives \
    apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends --no-remove upgrade \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /console
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS application
COPY --from=ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 /uv /usr/local/bin/uv
RUN --mount=type=tmpfs,target=/var/cache/apt/archives \
    --mount=type=bind,source=deploy/check-bookworm-security.sh,target=/tmp/check-bookworm-security.sh \
    apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends --no-remove install git openssh-client ca-certificates \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends --no-remove upgrade \
    && sh /tmp/check-bookworm-security.sh \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=tmpfs,target=/tmp uv export --frozen --no-dev --no-emit-project --format requirements-txt --output-file /tmp/requirements.txt && uv pip install --system --no-cache --require-hashes -r /tmp/requirements.txt
COPY src/ ./src/
RUN --mount=type=tmpfs,target=/tmp uv pip install --system --no-cache --no-deps . && python -c "from mcp_hub.cli import main; from mcp_hub.app import create_app; assert callable(main) and callable(create_app)" && groupadd --gid 10001 hub && useradd --uid 10001 --gid hub --no-create-home hub
COPY --from=console /console/dist /app/console
ENV FRONTEND_DIR=/app/console PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
LABEL io.smartdataengines.mcp-hub=controller
USER 10001:10001
EXPOSE 8000 8001
CMD ["mcp-hub", "serve"]

FROM application AS upstream
CMD ["python", "-m", "mcp_hub.runner"]

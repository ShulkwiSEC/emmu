FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
# - gcc, curl, wget, unzip: general tools
# - libgbm1, libasound2, etc: required for playwright browsers
# - nodejs, npm: for npx-based MCPs
RUN apt-get update && apt-get install -y \
    gcc \
    curl \
    wget \
    unzip \
    libgbm1 \
    libasound2 \
    libnss3 \
    libxss1 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxrandr2 \
    libpango-1.0-0 \
    libcairo2 \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# Docker CLI only (no daemon) - lets the app talk to the host's Docker daemon
# over a bind-mounted socket (see the opt-in `ctf-sandbox` compose profile).
ARG DOCKER_CLI_VERSION=29.7.0
RUN curl -fsSL "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz" -o /tmp/docker-cli.tgz \
    && tar -xzf /tmp/docker-cli.tgz -C /tmp \
    && mv /tmp/docker/docker /usr/local/bin/docker \
    && rm -rf /tmp/docker-cli.tgz /tmp/docker

# uv: single, reproducible dependency manager for both the root app and the
# vendored cai/ framework (replaces pip + requirements.txt).
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# Set Go environment variables (needed for the installer and runtime)
ENV GOPATH=/root/go
ENV PATH=$PATH:/usr/local/go/bin:/usr/lib/go/bin:$GOPATH/bin:/app/.venv/bin

# ---- Dependency layer: only invalidated when dependency manifests or the
# vendored cai/ package change, not on every application code change.
COPY pyproject.toml uv.lock .python-version ./
COPY cai/ ./cai/
RUN uv sync --frozen --no-dev

# Install Playwright's Chromium + its OS-level dependencies
RUN uv run playwright install --with-deps chromium

# Install security tools (Subfinder, Katana, JADX, Gospider, etc. - pinned versions)
COPY scripts/emmu_tools_installer.sh ./scripts/emmu_tools_installer.sh
RUN chmod +x scripts/emmu_tools_installer.sh && \
    ./scripts/emmu_tools_installer.sh

# ---- Application layer: copy the rest of the source last so code-only
# changes don't invalidate the dependency/tool layers above.
COPY . .

# Create necessary directories for emmu
RUN mkdir -p workspace attachments emmu_logs unit_tests data output Tools

EXPOSE 8765 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://localhost:5000/login >/dev/null || exit 1

# Start emmu with the web UI enabled
CMD ["uv", "run", "python", "run.py", "--web"]

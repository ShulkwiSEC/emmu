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

# Set Go environment variables (needed for the installer and runtime)
ENV GOPATH=/root/go
ENV PATH=$PATH:/usr/local/go/bin:/usr/lib/go/bin:$GOPATH/bin

# Copy the entire application code
COPY . .

# Install python dependencies - consolidated and explicit
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install -e ./cai

# Install Playwright browsers and system dependencies for them
RUN playwright install chromium
RUN playwright install-deps chromium
RUN pip install playwright

# Create necessary directories for emmu
RUN mkdir -p workspace attachments emmu_logs unit_tests data output Tools

# Auto-patch paths for Cloud deployment (convert WSL/Windows paths to container paths)
RUN if [ -f mcp.json ]; then \
        sed -i 's|/mnt/d/Tools|/app/Tools|g' mcp.json; \
        sed -i 's|D:\\\\Tools|/app/Tools|g' mcp.json; \
        sed -i 's|D:\\Tools|/app/Tools|g' mcp.json; \
        sed -i 's|\\\\|/|g' mcp.json; \
    fi && \
    # Fix Windows line endings in scripts
    sed -i 's/\r$//' scripts/*.sh

# Install security tools (Subfinder, Katana, JADX, Gospider, etc.)
RUN chmod +x scripts/emmu_tools_installer.sh && \
    ./scripts/emmu_tools_installer.sh

# Expose bridge port and web UI port
EXPOSE 8765 5000

# Start emmu with the web UI enabled
CMD ["python", "run.py", "--web"]


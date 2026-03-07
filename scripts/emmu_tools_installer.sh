#!/bin/bash
set -e

echo "Installing required emmu tools..."

# ---- Install dependencies
apt-get update && apt-get install -y \
    golang-go \
    git \
    python3-pip \
    wget \
    unzip \
    default-jre-headless \
    libpcap-dev \
    maven \
    && rm -rf /var/lib/apt/lists/*

# ---- Ensure Go environment is correct
# Debian's golang-go installs to /usr/bin/go
export GOPATH=/root/go
export PATH=$PATH:/usr/local/go/bin:/usr/lib/go/bin:$GOPATH/bin

# Persist PATH for future shells
echo 'export GOPATH=/root/go' >> /etc/profile.d/go.sh
echo 'export PATH=$PATH:/usr/local/go/bin:/usr/lib/go/bin:/root/go/bin' >> /etc/profile.d/go.sh

# ---- Install Go tools
echo "Installing Go-based security tools..."
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/lc/subjs@latest
go install github.com/Brosck/mantra@latest


# warp httpx to httpx-toolkit
ln -s $(go env GOPATH)/bin/httpx $(go env GOPATH)/bin/httpx-toolkit

# ---- JADX (for Mobile Pentesting)
echo "Installing JADX..."
JADX_VERSION="1.5.0"
wget -q "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -O /tmp/jadx.zip
mkdir -p /opt/jadx
unzip -q /tmp/jadx.zip -d /opt/jadx
ln -s /opt/jadx/bin/jadx /usr/bin/jadx
rm /tmp/jadx.zip

# ---- Cloud Enum
echo "Installing cloud_enum..."
if [ ! -d "/opt/cloud_enum" ]; then
    git clone https://github.com/initstring/cloud_enum.git /opt/cloud_enum
fi
# cloud_enum's requirements might not be in main requirements.txt, keep its own install
pip3 install --no-cache-dir -r /opt/cloud_enum/requirements.txt || pip3 install --no-cache-dir -r /opt/cloud_enum/requirements.txt

# ---- Setup Tools directory (BAKED INTO IMAGE)
mkdir -p /opt/tools
cd /opt/tools

# ---- BugBounty MCP Server
if [ ! -d "bugbounty-mcp-server" ]; then
    echo "Cloning bugbounty-mcp-server..."
    git clone https://github.com/gokulapap/bugbounty-mcp-server.git
fi
cd bugbounty-mcp-server
# Patch for AttributeError: 'Server' object has no attribute 'list_tools'
# It seems to be using list_tools as a decorator, which is incorrect. Should be 'tool'
sed -i 's|@self.server.list_tools()|@self.server.tool()|g' bugbounty_mcp_server/server.py

# Install bugbounty-mcp-server in editable mode for its entrypoint
pip3 install -e . || pip3 install -e .
cd ..

# ---- HexStrike AI
if [ ! -d "hexstrike-ai" ]; then
    echo "Cloning hexstrike-ai..."
    git clone https://github.com/0x4m4/hexstrike-ai.git
fi
cd hexstrike-ai
# HexStrike's requirements might not be in main requirements.txt, keep its own install
pip3 install --no-cache-dir -r requirements.txt || pip3 install --no-cache-dir -r requirements.txt
cd ..

# ---- Intigriti MCP Server
if [ ! -d "mcp-intigriti-server" ]; then
    echo "Cloning mcp-intigriti-server..."
    git clone https://github.com/jdc94/mcp-intigriti-server.git
fi
cd mcp-intigriti-server
# mcp httpx pydantic are installed globally, intigriti server has no specific requirements.txt
cd ..

# ---- Ghidra & Ghidra MCP
GHIDRA_VERSION="12.0.3"
GHIDRA_DATE="20260210"
GHIDRA_ZIP="ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip"
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/${GHIDRA_ZIP}"

if [ ! -d "./ghidra" ]; then
    echo "Downloading Ghidra ${GHIDRA_VERSION}..."
    if wget -q "$GHIDRA_URL" -O "$GHIDRA_ZIP"; then
        echo "Unzipping Ghidra..."
        mkdir -p ./ghidra_tmp
        unzip -q "$GHIDRA_ZIP" -d ./ghidra_tmp
        mkdir -p ./ghidra
        # Handle nesting: move contents of the internal folder to ./ghidra
        cp -r ./ghidra_tmp/*/* ./ghidra/ 2>/dev/null || cp -r ./ghidra_tmp/* ./ghidra/
        rm -rf ./ghidra_tmp "$GHIDRA_ZIP"
        echo "Ghidra ${GHIDRA_VERSION} installed successfully."
    else
        echo "⚠️ Ghidra download failed. Please check the URL or network connectivity."
    fi
fi

if [ ! -d "ghidra-mcp" ]; then
    echo "Cloning ghidra-mcp..."
    git clone https://github.com/bethington/ghidra-mcp.git ghidra-mcp
fi
cd ghidra-mcp
# ghidra-mcp's requirements might not be in main requirements.txt, keep its own install
pip3 install --no-cache-dir -r requirements.txt || pip3 install --no-cache-dir -r requirements.txt
cd ..

echo "Done."

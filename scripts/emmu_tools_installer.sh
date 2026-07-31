#!/bin/bash
set -e

echo "Installing required emmu tools..."

# ---- Pinned tool versions (bump deliberately; keeps builds reproducible) ----
SUBFINDER_VERSION="v2.14.0"
KATANA_VERSION="v1.6.1"
NAABU_VERSION="v2.6.1"
NUCLEI_VERSION="v3.11.0"
HTTPX_VERSION="v1.10.0"
GOSPIDER_VERSION="v1.1.6"
SUBJS_VERSION="v1.0.1"
# mantra's git tags aren't valid Go semver (e.g. "v3.1"), so pin by commit instead.
MANTRA_REF="51d3be3ecbf0fae95789a011c0e515e064b6c043"

BUGBOUNTY_MCP_SERVER_REF="a244b66b099f02d736b449444f8b57be793be4a0"
HEXSTRIKE_AI_REF="9b8c780f324ce5145a322bfa23c98886f8424ba3"
MCP_INTIGRITI_SERVER_REF="d556bf518e6f9b53e323556f114f7aa51c3d797d"
GHIDRA_MCP_REF="8cd2078e10b9ba28b188cb84ce5b9051a904b995"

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

# ---- Install Go tools (pinned versions)
echo "Installing Go-based security tools..."
go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}"
go install "github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION}"
go install "github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION}"
go install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}"
go install "github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}"
go install "github.com/jaeles-project/gospider@${GOSPIDER_VERSION}"
go install "github.com/lc/subjs@${SUBJS_VERSION}"
go install "github.com/Brosck/mantra@${MANTRA_REF}"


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
# Upstream ships either a requirements.txt or a pyproject.toml depending on version; support both.
# uv's resolver instead of pip's: dramatically faster on loosely-pinned requirement sets.
if [ -f "/opt/cloud_enum/requirements.txt" ]; then
    uv pip install --system --no-cache -r /opt/cloud_enum/requirements.txt
else
    uv pip install --system --no-cache /opt/cloud_enum
fi

# ---- Setup Tools directory (BAKED INTO IMAGE)
mkdir -p /opt/tools
cd /opt/tools

# ---- BugBounty MCP Server
if [ ! -d "bugbounty-mcp-server" ]; then
    echo "Cloning bugbounty-mcp-server..."
    git clone https://github.com/gokulapap/bugbounty-mcp-server.git
fi
cd bugbounty-mcp-server
git checkout "${BUGBOUNTY_MCP_SERVER_REF}"
# Patch for AttributeError: 'Server' object has no attribute 'list_tools'
# It seems to be using list_tools as a decorator, which is incorrect. Should be 'tool'
sed -i 's|@self.server.list_tools()|@self.server.tool()|g' bugbounty_mcp_server/server.py

# Install bugbounty-mcp-server in editable mode for its entrypoint
uv pip install --system --no-cache -e .
cd ..

# ---- HexStrike AI
if [ ! -d "hexstrike-ai" ]; then
    echo "Cloning hexstrike-ai..."
    git clone https://github.com/0x4m4/hexstrike-ai.git
fi
cd hexstrike-ai
git checkout "${HEXSTRIKE_AI_REF}"
# HexStrike's requirements might not be in main requirements.txt, keep its own install.
# uv's resolver instead of pip's: ~35x faster on this angr/pwntools-heavy requirement set.
uv pip install --system --no-cache -r requirements.txt
cd ..

# ---- Intigriti MCP Server
if [ ! -d "mcp-intigriti-server" ]; then
    echo "Cloning mcp-intigriti-server..."
    git clone https://github.com/jdc94/mcp-intigriti-server.git
fi
cd mcp-intigriti-server
git checkout "${MCP_INTIGRITI_SERVER_REF}"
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
git checkout "${GHIDRA_MCP_REF}"
# Upstream ships either a requirements.txt or a pyproject.toml depending on version; support both.
if [ -f "requirements.txt" ]; then
    uv pip install --system --no-cache -r requirements.txt
else
    uv pip install --system --no-cache .
fi
cd ..

echo "Done."

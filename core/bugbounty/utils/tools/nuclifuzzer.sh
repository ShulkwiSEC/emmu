#!/usr/bin/env bash


# Log function
log() {
    local level="$1"
    local message="$2"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message" >> "$LOG_FILE"
    if [ "$VERBOSE" = true ] || [ "$level" = "ERROR" ]; then
        echo -e "${YELLOW}[$level]${RESET} $message"
    fi
}

# Check prerequisites
check_prerequisite() {
    local tool="$1"
    local install_command="$2"
    if ! command -v "$tool" &> /dev/null; then
        log "INFO" "Installing $tool..."
        if ! eval "$install_command"; then
            log "ERROR" "Failed to install $tool. Exiting."
            exit 1
        fi
        if [ "$tool" = "uro" ] && [ -f "$HOME/.local/bin/uro" ]; then
            export PATH="$HOME/.local/bin:$PATH"
            log "INFO" "Added $HOME/.local/bin to PATH."
        fi
    fi
}

clone_repo() {
    local repo_url="$1"
    local target_dir="$2"
    if [ ! -d "$target_dir" ]; then
        log "INFO" "Cloning $repo_url to $target_dir..."
        if ! git clone "$repo_url" "$target_dir"; then
            log "ERROR" "Failed to clone $repo_url. Exiting."
            exit 1
        fi
    fi
}

# Check Python module
check_python_module() {
    local module="$1"
    if ! python3 -c "import $module" &>/dev/null; then
        log "INFO" "Installing Python module: $module"
        pip3 install --break-system-packages "$module" || log "ERROR" "Failed to install $module"
    fi
}

check_prerequisite "python3" "sudo apt install -y python3"
check_prerequisite "pip3" "sudo apt install -y python3-pip"
check_python_module "requests"
check_python_module "urllib3"
check_prerequisite "nuclei" "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
check_prerequisite "httpx" "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
check_prerequisite "katana" "go install -v github.com/projectdiscovery/katana/cmd/katana@latest"
check_prerequisite "waybackurls" "go install github.com/tomnomnom/waybackurls@latest"
check_prerequisite "gauplus" "go install github.com/bp0lr/gauplus@latest"
check_prerequisite "hakrawler" "go install github.com/hakluke/hakrawler@latest"
clone_repo "https://github.com/projectdiscovery/nuclei-templates.git" "$HOME_DIR/nuclei-templates"


set -euo pipefail

OUTPUT="${OUTPUT:-output}"
RATE="${RATE:-100}"
TEMPLATES="${TEMPLATES:-$HOME/nuclei-templates}"

mkdir -p "$OUTPUT"

usage() {
 echo "Usage:"
 echo "  $0 -d domain.com"
 echo "  $0 -f domains.txt"
 exit 1
}

while [[ $# -gt 0 ]]; do
 case $1 in
  -d|--domain) DOMAIN="$2"; shift 2 ;;
  -f|--file) FILE="$2"; shift 2 ;;
  -o|--output) OUTPUT="$2"; shift 2 ;;
  -r|--rate) RATE="$2"; shift 2 ;;
  *) usage ;;
 esac
done

[[ -z "${DOMAIN:-}" && -z "${FILE:-}" ]] && usage

RAW="$OUTPUT/urls_raw.txt"
URLS="$OUTPUT/urls.txt"
ALIVE="$OUTPUT/alive.txt"
RESULT="$OUTPUT/nuclei.txt"

> "$RAW"

collect() {
 target="$1"

 echo "[*] crawling $target"

 (
  echo "$target" | waybackurls
  echo "$target" | gauplus -subs
  echo "$target" | hakrawler -d 3 -subs -u
  echo "$target" | katana -d 3 -silent
 ) >> "$RAW"
}

if [[ -n "${DOMAIN:-}" ]]; then
 collect "$DOMAIN"
else
 while read -r d; do
  collect "$d"
 done < "$FILE"
fi

echo "[*] filtering urls"

cat "$RAW" \
 | grep -Eo 'https?://[^ ]+' \
 | sed 's/#.*//' \
 | sort -u \
 | grep -Ev '\.(png|jpg|jpeg|gif|css|svg|woff|woff2|ttf|eot|mp4|webp|pdf|txt)$' \
 > "$URLS"

echo "[*] probing alive"

httpx -silent -l "$URLS" \
 -mc 200,204,301,302,401,403,405,500,502,503 \
 > "$ALIVE"

echo "[*] running nuclei"

nuclei \
 -l "$ALIVE" \
 -t "$TEMPLATES" \
 -dast \
 -rl "$RATE" \
 -o "$RESULT"

echo "[✓] done -> $RESULT"
#!/usr/bin/env bash
# SENTINEL cross-device installer (macOS / Linux)
# Configures the host `sentinel` -> 127.0.0.1 entry and starts Docker Compose.

set -euo pipefail

HOSTS_ONLY=0
SKIP_HOSTS=0
for arg in "$@"; do
  case "$arg" in
    --hosts-only) HOSTS_ONLY=1 ;;
    --skip-hosts) SKIP_HOSTS=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/install.sh [options]
  --hosts-only   Only register 'sentinel' in /etc/hosts without starting Docker
  --skip-hosts   Skip modifying /etc/hosts (use http://sentinel.localhost:8501)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

export PATH="/Applications/Docker.app/Contents/Resources/bin:/opt/homebrew/bin:/usr/local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$ROOT_DIR"

ensure_docker_daemon() {
  if docker info >/dev/null 2>&1; then
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ] && [ -d "/Applications/Docker.app" ]; then
    echo "[*] Starting Docker Desktop..."
    open -a Docker || true
    for _ in $(seq 1 45); do
      if docker info >/dev/null 2>&1; then
        return 0
      fi
      sleep 2
    done
  fi
  echo "[!] Docker daemon is not running. Start Docker Desktop / Docker Engine and re-run." >&2
  exit 1
}

configure_hosts() {
  if grep -qE '^[[:space:]]*(127\.0\.0\.1|::1)[[:space:]].*\bsentinel\b' /etc/hosts; then
    echo "[✓] Hostname 'sentinel' is already registered in /etc/hosts"
    return 0
  fi

  echo "[*] Registering 'sentinel' -> 127.0.0.1 / ::1 in /etc/hosts (requires sudo)..."
  ENTRY=$'127.0.0.1\tsentinel\n::1\tsentinel'
  if [ "$(id -u)" -eq 0 ]; then
    printf '\n%s\n' "$ENTRY" >> /etc/hosts
  else
    printf '\n%s\n' "$ENTRY" | sudo tee -a /etc/hosts >/dev/null
  fi

  if [ "$(uname -s)" = "Darwin" ]; then
    sudo dscacheutil -flushcache || true
    sudo killall -HUP mDNSResponder || true
  elif command -v systemd-resolve >/dev/null 2>&1; then
    sudo systemd-resolve --flush-caches || true
  elif command -v resolvectl >/dev/null 2>&1; then
    sudo resolvectl flush-caches || true
  fi
  echo "[✓] Added 'sentinel' hostname mapping and flushed local DNS cache"
}

if [ "$SKIP_HOSTS" -eq 0 ]; then
  configure_hosts
fi

if [ "$HOSTS_ONLY" -eq 1 ]; then
  exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker CLI not found. Install Docker Desktop / Engine, or use http://sentinel.localhost:8501 with local uvicorn." >&2
  exit 1
fi

ensure_docker_daemon
echo "[*] Building and starting SENTINEL containers..."
docker compose up -d --build

echo ""
echo "SENTINEL is running:"
if [ "$SKIP_HOSTS" -eq 0 ]; then
  echo "  -> Web Console : http://sentinel:8501"
fi
echo "  -> Zero-Config : http://sentinel.localhost:8501"
echo "  -> API Swagger : http://sentinel:8000/docs"

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${ROOT_DIR}/venv"
STREAMLIT_LOCAL_CACHE_DIR="${ROOT_DIR}/.streamlit/cache"
STREAMLIT_USER_CACHE_DIR="${HOME}/.streamlit/cache"
STREAMLIT_ADDRESS="${STREAMLIT_ADDRESS:-localhost}"
STREAMLIT_BROWSER_ADDRESS="${STREAMLIT_BROWSER_ADDRESS:-localhost}"
STREAMLIT_PORT="${PORT:-8506}"

log() {
  printf '[start] %s\n' "$1" >&2
}

pick_python() {
  for cmd in python3.13 python3.12 python3.11 python3 python; do
    if command -v "$cmd" >/dev/null 2>&1; then
      printf '%s' "$cmd"
      return 0
    fi
  done

  log "ERROR: No Python interpreter found."
  return 1
}

kill_port() {
  local port="$1"
  local pids=""

  if ! command -v lsof >/dev/null 2>&1; then
    return 0
  fi

  pids="$(lsof -ti TCP:"${port}" -sTCP:LISTEN 2>/dev/null || true)"
  if [[ -n "${pids}" ]]; then
    log "Killing process on port ${port}"
    # shellcheck disable=SC2086
    kill -9 ${pids} >/dev/null 2>&1 || true
    sleep 0.5
  fi
}

clean_python_cache() {
  log "Cleaning Python caches"
  find "${ROOT_DIR}" \
    -type d \
    \( -name "__pycache__" -o -name ".pytest_cache" \) \
    -prune \
    -exec rm -rf {} + 2>/dev/null || true
}

clean_streamlit_cache() {
  log "Cleaning Streamlit caches"
  rm -rf "${STREAMLIT_LOCAL_CACHE_DIR}" "${STREAMLIT_USER_CACHE_DIR}"
  python -m streamlit cache clear >/dev/null 2>&1 || true
}

cd "${ROOT_DIR}"

PYTHON_BIN="${PYTHON_BIN:-$(pick_python)}"
kill_port "${STREAMLIT_PORT}"

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  log "Creating virtual environment with ${PYTHON_BIN}"
  "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

if [[ "${SKIP_PIP_INSTALL:-0}" != "1" ]]; then
  log "Installing / verifying dependencies"
  python -m pip install -r requirements.txt -q
fi

clean_python_cache
clean_streamlit_cache

log "Starting Streamlit on http://${STREAMLIT_BROWSER_ADDRESS}:${STREAMLIT_PORT}"
exec python -m streamlit run "${ROOT_DIR}/ui.py" \
  --server.address="${STREAMLIT_ADDRESS}" \
  --browser.serverAddress="${STREAMLIT_BROWSER_ADDRESS}" \
  --server.port="${STREAMLIT_PORT}"

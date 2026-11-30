#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

PYTHON="$PROJECT_DIR/venv/bin/python"
UVICORN="$PROJECT_DIR/venv/bin/uvicorn"
STREAMLIT="$PROJECT_DIR/venv/bin/streamlit"

BACKEND_URL="http://127.0.0.1:8000"
FRONTEND_URL="http://127.0.0.1:8502"

if [[ ! -x "$PYTHON" || ! -x "$UVICORN" || ! -x "$STREAMLIT" ]]; then
    echo "[ERROR] SHADOW virtual environment is incomplete."
    exit 1
fi

echo "=========================================="
echo "       SHADOW WORKSTATION STARTUP"
echo "=========================================="

backend_ok() {
    curl -fsS --max-time 3 "$BACKEND_URL/health" >/dev/null 2>&1 &&
    curl -fsS --max-time 5 "$BACKEND_URL/api/dashboard" 2>/dev/null |
        grep -q '"entities"'
}

echo ""
echo "[1/2] CHECKING BACKEND..."

if backend_ok; then
    echo "[READY] Backend and database API are working."
else
    echo "[REPAIR] Backend unavailable or database API failing."

    pkill -TERM -f '[u]vicorn backend.main:app' 2>/dev/null || true
    sleep 2

    nohup "$UVICORN" backend.main:app \
        --host 127.0.0.1 \
        --port 8000 \
        > "$PROJECT_DIR/backend.log" 2>&1 < /dev/null &

    BACKEND_READY=false

    for attempt in {1..30}; do
        if backend_ok; then
            BACKEND_READY=true
            break
        fi
        sleep 1
    done

    if [[ "$BACKEND_READY" != true ]]; then
        echo "[ERROR] Backend failed. Check backend.log"
        exit 1
    fi

    echo "[READY] Backend and database API restored."
fi

echo ""
echo "[2/2] CHECKING FRONTEND..."

frontend_ok() {
    curl -fsS --max-time 3 "$FRONTEND_URL/" >/dev/null 2>&1
}

if pgrep -f '[s]treamlit run app_final.py' >/dev/null 2>&1 &&
   frontend_ok; then
    echo "[READY] Frontend already running."
else
    echo "[REPAIR] Starting SHADOW frontend..."

    pkill -TERM -f '[s]treamlit run app_final.py' 2>/dev/null || true
    sleep 2

    nohup "$STREAMLIT" run "$PROJECT_DIR/app_final.py" \
        --server.address 127.0.0.1 \
        --server.port 8502 \
        --server.headless true \
        > "$PROJECT_DIR/frontend.log" 2>&1 < /dev/null &

    FRONTEND_READY=false

    for attempt in {1..30}; do
        if frontend_ok; then
            FRONTEND_READY=true
            break
        fi
        sleep 1
    done

    if [[ "$FRONTEND_READY" != true ]]; then
        echo "[ERROR] Frontend failed. Check frontend.log"
        exit 1
    fi

    echo "[READY] Frontend online."
fi

echo ""
echo "=========================================="
echo "SHADOW WORKSTATION IS READY"
echo "URL: $FRONTEND_URL"
echo "=========================================="

if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$FRONTEND_URL" >/dev/null 2>&1 || true
fi

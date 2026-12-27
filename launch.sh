#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
FRONTEND_DIR="$SCRIPT_DIR/frontend"

cleanup() {
    echo ""
    echo "Shutting down..."
    if [ -n "${FRONTEND_PID:-}" ]; then
        kill "$FRONTEND_PID" 2>/dev/null || true
    fi
    exit 0
}
trap cleanup INT TERM

# Create .env from .env.example if missing
if [ ! -f "$SCRIPT_DIR/.env" ]; then
    if [ -f "$SCRIPT_DIR/.env.example" ]; then
        cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
        echo "Created .env from .env.example — set AUTH_PASSWORD before exposing beyond localhost."
    else
        echo "Warning: .env.example not found; please create .env manually."
    fi
fi

# Start containers
echo "Starting PostgreSQL and Redis..."
docker compose -f "$SCRIPT_DIR/docker-compose.yml" up -d postgres redis

# Wait for postgres
echo "Waiting for PostgreSQL..."
until docker compose -f "$SCRIPT_DIR/docker-compose.yml" exec -T postgres pg_isready -U "${POSTGRES_USER:-firmwareguard}" &>/dev/null; do
    sleep 1
done

# Install deps + migrate
echo "Installing dependencies..."
cd "$BACKEND_DIR"
uv sync --quiet

echo "Running migrations..."
uv run alembic upgrade head

# Install frontend deps if needed
if [ ! -d "$FRONTEND_DIR/node_modules" ]; then
    echo "Installing frontend dependencies..."
    cd "$FRONTEND_DIR"
    npm install --silent
fi

# Start frontend dev server in background
echo "Starting frontend on http://localhost:5173"
cd "$FRONTEND_DIR"
npm run dev &
FRONTEND_PID=$!

# Start backend on loopback for local development
cd "$BACKEND_DIR"
echo ""
echo "Backend:  http://127.0.0.1:8000  (API docs: /docs)"
echo "Frontend: http://localhost:5173"
echo "Press Ctrl+C to stop"
echo ""
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

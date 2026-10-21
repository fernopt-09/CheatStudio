#!/usr/bin/env bash
set -euo pipefail

# CheatStudio Deployment Script
# Deploys CheatStudio in Dual-Daemon mode:
# - Builds/syncs Python virtual environment
# - Installs Polkit policy for cheatstudio-engine
# - Symlinks executables to ~/.local/bin (system PATH)
# - Configures MCP client configuration (Antigravity, Cursor, Claude, Zed)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "=== CheatStudio Deployment ==="
echo "Project directory: $PROJECT_DIR"

if command -v uv >/dev/null 2>&1; then
    echo "Syncing dependencies with uv..."
    (cd "$PROJECT_DIR" && uv sync)
    DEPLOY_CMD="uv run python -m cheatstudio.deploy"
elif [ -x "$PROJECT_DIR/.venv/bin/python" ]; then
    DEPLOY_CMD="$PROJECT_DIR/.venv/bin/python -m cheatstudio.deploy"
else
    echo "Error: Neither 'uv' nor local virtualenv found. Please install uv or create .venv." >&2
    exit 1
fi

echo "Running CheatStudio deployment..."
(cd "$PROJECT_DIR" && $DEPLOY_CMD --symlinks --polkit --clients --check)

echo ""
echo "=== Deployment Complete ==="
echo "CheatStudio is ready in Dual-Daemon mode!"
echo "Daemon 1 (MCP Frontend): Runs unprivileged as regular user."
echo "Daemon 2 (Privileged Engine): Starts on-demand via Polkit and terminates after 1 hour idle."

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-9100}"
HOST="${HOST:-127.0.0.1}"
SESSION="${SESSION:-double-ratchet-demo}"
LOG_FILE="/tmp/double-ratchet-broker-${PORT}.log"

# Detect python3
if command -v python3 >/dev/null 2>&1; then
    PYTHON="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON="python"
else
    echo "[ERR] python3 not found." >&2
    exit 1
fi

# Verify pycryptodome is installed
if ! "$PYTHON" -c "import Crypto" >/dev/null 2>&1; then
    echo "[ERR] pycryptodome is not installed for $PYTHON." >&2
    echo "      Run: $PYTHON -m pip install -r \"$ROOT_DIR/requirements.txt\"" >&2
    exit 1
fi

# Clean up any old session / broker on exit
BROKER_PID=""
cleanup() {
    if [[ -n "$BROKER_PID" ]] && kill -0 "$BROKER_PID" >/dev/null 2>&1; then
        kill "$BROKER_PID" >/dev/null 2>&1 || true
        wait "$BROKER_PID" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

# Start broker in background
: > "$LOG_FILE"
"$PYTHON" "$ROOT_DIR/demo/broker.py" --host "$HOST" --port "$PORT" --log-file "$LOG_FILE" &
BROKER_PID=$!

# Wait for broker port to listen
READY=0
for _ in $(seq 1 30); do
    if ! kill -0 "$BROKER_PID" >/dev/null 2>&1; then
        echo "[ERR] Broker exited unexpectedly. Log:" >&2
        cat "$LOG_FILE" >&2 || true
        exit 1
    fi
    if "$PYTHON" - "$HOST" "$PORT" <<'PY' >/dev/null 2>&1
import socket, sys
s = socket.socket()
s.settimeout(0.2)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
    then
        READY=1
        break
    fi
    sleep 0.1
done

if [[ "$READY" -ne 1 ]]; then
    echo "[ERR] Broker failed to start on ${HOST}:${PORT}. Log:" >&2
    cat "$LOG_FILE" >&2 || true
    exit 1
fi

echo "[OK] Broker running on ${HOST}:${PORT} (log: ${LOG_FILE})"

# Prefer tmux for a 2x2 4-terminal layout
if command -v tmux >/dev/null 2>&1; then
    tmux kill-session -t "$SESSION" >/dev/null 2>&1 || true
    PANE_ALICE="$(tmux new-session -d -P -F '#{pane_id}' -s "$SESSION" -n "demo" \
        "$PYTHON '$ROOT_DIR/demo/alice_bob.py' --role alice --host $HOST --port $PORT")"
    tmux select-pane -t "$PANE_ALICE" -T "ALICE"

    PANE_BOB="$(tmux split-window -h -P -F '#{pane_id}' -t "$PANE_ALICE" \
        "$PYTHON '$ROOT_DIR/demo/alice_bob.py' --role bob --host $HOST --port $PORT")"
    tmux select-pane -t "$PANE_BOB" -T "BOB"

    PANE_ADV="$(tmux split-window -v -P -F '#{pane_id}' -t "$PANE_ALICE" \
        "$PYTHON '$ROOT_DIR/demo/adversary.py' --host $HOST --port $PORT")"
    tmux select-pane -t "$PANE_ADV" -T "ADVERSARY (Mallory)"

    PANE_GOV="$(tmux split-window -v -P -F '#{pane_id}' -t "$PANE_BOB" \
        "$PYTHON '$ROOT_DIR/demo/government.py' --host $HOST --port $PORT")"
    tmux select-pane -t "$PANE_GOV" -T "GOVERNMENT (Escrow)"

    tmux set-option -t "$SESSION" mouse on >/dev/null
    tmux set-option -t "$SESSION" pane-border-status top >/dev/null
    tmux set-option -t "$SESSION" pane-border-format " #[bold]#{pane_title} " >/dev/null
    tmux set-option -t "$SESSION" status-right " Click pane or Ctrl-b + Arrows to switch | Ctrl-b d detach " >/dev/null
    tmux set-option -t "$SESSION" status-right-length 70 >/dev/null
    tmux select-layout -t "$SESSION:0" tiled >/dev/null
    tmux select-pane -t "$PANE_ALICE"

    echo "[OK] Attaching tmux 2x2 session '$SESSION' (Click pane or Ctrl-b + Arrows to switch)..."
    exec tmux attach-session -t "$SESSION"
fi

# Fallback: Windows Terminal (wt.exe) 2x2 panes if available in WSL
if command -v wt.exe >/dev/null 2>&1; then
    echo "[OK] Opening 4 panes in Windows Terminal..."
    wt.exe -w new \
        --title "ALICE" wsl bash -lc "cd '$ROOT_DIR' && $PYTHON demo/alice_bob.py --role alice --host $HOST --port $PORT" \; \
        split-pane -V --title "BOB" wsl bash -lc "cd '$ROOT_DIR' && $PYTHON demo/alice_bob.py --role bob --host $HOST --port $PORT" \; \
        move-focus left \; \
        split-pane -H --title "ADVERSARY" wsl bash -lc "cd '$ROOT_DIR' && $PYTHON demo/adversary.py --host $HOST --port $PORT" \; \
        move-focus right \; \
        split-pane -H --title "GOVERNMENT" wsl bash -lc "cd '$ROOT_DIR' && $PYTHON demo/government.py --host $HOST --port $PORT"
    echo "[OK] Broker staying alive in this terminal. Press Ctrl-C to stop."
    wait "$BROKER_PID"
    exit 0
fi

# Manual fallback
echo "[WARN] Neither 'tmux' nor 'wt.exe' found. Install tmux with: sudo apt install tmux"
echo "       Or run each actor in its own WSL terminal:"
echo "         $PYTHON \"$ROOT_DIR/demo/alice_bob.py\" --role alice --host $HOST --port $PORT"
echo "         $PYTHON \"$ROOT_DIR/demo/alice_bob.py\" --role bob --host $HOST --port $PORT"
echo "         $PYTHON \"$ROOT_DIR/demo/adversary.py\" --host $HOST --port $PORT"
echo "         $PYTHON \"$ROOT_DIR/demo/government.py\" --host $HOST --port $PORT"
echo "[OK] Broker staying alive in this terminal. Press Ctrl-C to stop."
wait "$BROKER_PID"

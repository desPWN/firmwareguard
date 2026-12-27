#!/bin/bash
# serial-exec.sh — Execute a command via QEMU serial console and capture output
#
# Usage: serial-exec.sh <command> [timeout_seconds]
#
# Connects to the QEMU serial console Unix socket, sends the command wrapped
# in unique markers, captures output between markers, and prints the result.
# Exit code reflects the guest command's exit code (or 124 for timeout).

set -u

if [ $# -lt 1 ]; then
    echo "Usage: serial-exec.sh <command> [timeout_seconds]" >&2
    exit 1
fi

CMD="$1"
TIMEOUT="${2:-30}"
SOCK="/tmp/qemu-serial.sock"

if ! [[ "$TIMEOUT" =~ ^[0-9]+$ ]] || [ "$TIMEOUT" -lt 1 ]; then
    TIMEOUT=30
fi

if [ ! -S "$SOCK" ]; then
    echo "Serial socket not found: $SOCK" >&2
    exit 1
fi

# Unique marker for this execution (alphanumeric only for shell safety)
MK="FGE${$}$(date +%s)"
START_MK="FIRMWAREGUARD_START_${MK}"
END_MK="FIRMWAREGUARD_END_${MK}_"

RAW="/tmp/_sout_$$"
FIFO="/tmp/_sfin_$$"
SOCAT_PID=""
FEED_PID=""

cleanup() {
    if [ -n "$FEED_PID" ]; then
        kill "$FEED_PID" 2>/dev/null || true
        wait "$FEED_PID" 2>/dev/null || true
    fi
    if [ -n "$SOCAT_PID" ]; then
        kill "$SOCAT_PID" 2>/dev/null || true
        wait "$SOCAT_PID" 2>/dev/null || true
    fi
    rm -f "$RAW" "$FIFO"
}
trap cleanup EXIT

rm -f "$RAW" "$FIFO"
mkfifo "$FIFO"

# For very long commands (>512 chars), base64-encode to avoid serial line buffer
# truncation. Most normal commands stay direct so minimal BusyBox guests without
# a base64 applet work reliably.
if [ ${#CMD} -gt 512 ]; then
    B64=$(printf '%s' "$CMD" | base64 -w 0)
    INNER_CMD="echo ${B64}|base64 -d|sh"
else
    INNER_CMD="$CMD"
fi

# Split markers with empty quotes in the transmitted command so the serial TTY's
# command-line echo (containing literal `""`) never matches the real output lines.
# Separate INNER_CMD from the end marker with a newline so a trailing `# comment`
# in INNER_CMD can never swallow the end marker echo.
START_SEND="FIRMWAREGUARD_START_\"\"${MK}"
END_SEND="FIRMWAREGUARD_END_\"\"${MK}_"
WRAPPED=$(printf 'echo %s\n%s\necho %s$?' "$START_SEND" "$INNER_CMD" "$END_SEND")

# Launch socat reading from the FIFO with all inherited FDs redirected so no
# orphaned subprocess can keep docker exec's stdout/stderr pipes open.
timeout "$((TIMEOUT + 3))" socat -T"$((TIMEOUT + 2))" - "UNIX-CONNECT:$SOCK" < "$FIFO" > "$RAW" 2>/dev/null &
SOCAT_PID=$!

# Feed the command into the FIFO and keep the write end open until killed or timeout.
# Track the child sleep PID so SIGTERM kills it immediately instead of leaking.
(
    SLEEP_PID=""
    trap '[ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" 2>/dev/null || true; exit 0' TERM INT
    sleep 0.3          # wait for socat connection to establish
    printf '\x03'      # Ctrl-C to kill any stuck foreground process
    sleep 0.3
    printf '\n'        # get a fresh prompt
    sleep 0.3
    printf '%s\n' "$WRAPPED"
    sleep "$TIMEOUT" &
    SLEEP_PID=$!
    wait "$SLEEP_PID" 2>/dev/null || true
) > "$FIFO" 2>/dev/null &
FEED_PID=$!

# Monitor for the real end marker + numeric exit code (never matches echoed command)
DEADLINE=$((SECONDS + TIMEOUT + 1))
FOUND=0
while [ $SECONDS -lt $DEADLINE ]; do
    if [ -f "$RAW" ] && grep -qE "${END_MK}[0-9]+" "$RAW" 2>/dev/null; then
        FOUND=1
        sleep 0.2  # let final bytes flush
        break
    fi
    sleep 0.2
done

# Immediately terminate both feeder (and its child sleep) and socat
kill "$FEED_PID" "$SOCAT_PID" 2>/dev/null || true
wait "$FEED_PID" 2>/dev/null || true
wait "$SOCAT_PID" 2>/dev/null || true
FEED_PID=""
SOCAT_PID=""

if [ "$FOUND" -eq 0 ]; then
    # Timed out — print whatever we got and exit 124
    echo "FIRMWAREGUARD_SERIAL_TIMEOUT"
    cat "$RAW" 2>/dev/null || true
    exit 124
fi

# Extract output strictly between the real START and END marker lines.
OUTPUT=$(awk "/${START_MK}/{found=1; next} /${END_MK}[0-9]+/{exit} found{print}" "$RAW")

# Strip ANSI escape sequences, OSC sequences, and carriage returns from output
OUTPUT=$(printf '%s' "$OUTPUT" | sed 's/\x1b\[[0-9;]*[a-zA-Z]//g; s/\x1b\][^\x07]*\x07//g; s/\r//g')

# Extract exit code from the end marker line: FIRMWAREGUARD_END_<marker>_<exitcode>
EXIT_CODE=$(grep -oE "${END_MK}[0-9]+" "$RAW" 2>/dev/null | tail -1 | sed "s/${END_MK}//")
EXIT_CODE="${EXIT_CODE:-1}"

# Print captured output
printf '%s\n' "$OUTPUT"
exit "$EXIT_CODE"

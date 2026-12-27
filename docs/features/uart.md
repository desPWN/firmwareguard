# UART Console

FirmwareGuard supports connecting to physical devices via UART serial console through a host-side bridge.

## Architecture

USB serial adapters can't easily pass through to Docker containers, so UART access uses a two-part architecture:

```
Physical Device <--UART--> USB Adapter <--USB--> Host Machine
                                                      |
                                            firmwareguard-uart-bridge.py
                                              (TCP port 9999)
                                                      |
                                              Docker Backend
                                            (uart_service.py)
```

## Setting Up the Bridge

### 1. Install pyserial

On the host machine (not inside Docker):

```bash
pip install pyserial
```

### 2. Configure Shared Token Authentication (Recommended)

Before exposing the UART bridge beyond `127.0.0.1`, set a shared secret in `.env`:

```env
UART_BRIDGE_HOST=host.docker.internal
UART_BRIDGE_PORT=9999
UART_BRIDGE_TOKEN=choose-a-strong-random-token
```

Both the backend container and `scripts/firmwareguard-uart-bridge.py` automatically load `UART_BRIDGE_TOKEN` from `.env` (or `--token <secret>` on the CLI).

### 3. Start the Bridge

```bash
# Bind to Docker bridge IP (Linux) or 0.0.0.0 with UART_BRIDGE_TOKEN set:
python3 scripts/firmwareguard-uart-bridge.py --bind 0.0.0.0 --port 9999
```

The bridge is a TCP server — it does **not** take a serial device path or baud rate on the command line. Those are specified when connecting via the web UI or `uart_connect`.

### 4. Allow Docker Traffic (Linux)

On Linux, restrict firewall access strictly to the Docker bridge interface (`docker0` or your Compose bridge interface) rather than exposing TCP `9999` to your LAN:

```bash
sudo iptables -I INPUT -i docker0 -p tcp --dport 9999 -j ACCEPT
```

> **Note:** This rule is not persisted across reboots. Re-run it after restarting (or persist with `iptables-persistent` / `ufw`).

### 5. Restart Backend After Changing `.env`

`UART_BRIDGE_HOST` must be `host.docker.internal`, **not** `localhost` — inside the Docker container, `localhost` refers to the container itself.

After updating `.env`, recreate/restart the backend so it picks up the new environment:

```bash
docker compose up -d backend
```

### Reference

Supported serial device paths:

| OS | Device Path |
|----|-------------|
| Linux | `/dev/ttyUSB0`, `/dev/ttyACM0`, `/dev/ttyS0`, `/dev/ttyAMA0`, `/dev/serial/by-id/...`, `/dev/pts/N` |
| macOS | `/dev/tty.usbserial-*`, `/dev/cu.usbserial-*` |
| Windows | `COM3`, `\\.\COM10` (for COM ports >= 10) |

Common baud rates: 115200 (most common), 9600, 57600, 38400.

## Using the Console

Once the bridge is running, connect through the MCP tools or web UI:

1. **Connect** — Specify device path, baud rate, data bits, parity, and stop bits
2. **Send commands** — Execute shell commands and wait for the prompt
3. **Read output** — Capture boot logs, async output, or continuous data
4. **Send break** — Interrupt U-Boot autoboot or trigger debug consoles
5. **Disconnect** — Close the serial connection

## U-Boot Interaction

To interact with U-Boot:

1. Connect before powering on the device
2. Send a serial BREAK during the autoboot countdown
3. Use `uart_send_command` with `prompt='=> '` for U-Boot commands

## MCP Tools

| Tool | Description |
|------|-------------|
| `uart_connect` | Connect to serial device |
| `uart_send_command` | Send command and wait for prompt |
| `uart_read` | Read from receive buffer |
| `uart_send_break` | Send serial BREAK signal |
| `uart_send_raw` | Send raw bytes |
| `uart_disconnect` | Close connection |
| `uart_status` | Check connection status |
| `uart_get_transcript` | Get session transcript |

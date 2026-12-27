"""UART serial console MCP tools for live device interaction.

Tools for connecting to physical devices via UART serial console through
the host-side firmwareguard-uart-bridge, sending commands, reading output,
U-Boot interaction, and transcript retrieval.
"""

import asyncio
import re

from app.ai.tool_registry import ToolContext, ToolRegistry
from app.services.uart_service import UARTService

_SERIAL_DEVICE_RE = re.compile(
    r"^(/dev/(tty(USB|ACM|S|AMA|O|MXC)\d+|cu\.[^\s/]+)|COM\d{1,3})$"
)


def _validate_device_path(device_path: str) -> str | None:
    """Validate serial device path against strict allowlist. Returns error or None."""
    cleaned = device_path.strip()
    if not cleaned:
        return "Error: device_path is required."
    if ".." in cleaned or "\x00" in cleaned:
        return "Error: invalid device_path."
    if not _SERIAL_DEVICE_RE.match(cleaned):
        return (
            f"Error: invalid serial device_path '{cleaned}'. "
            "Expected a serial device like /dev/ttyUSB0, /dev/ttyACM0, "
            "/dev/ttyS0, /dev/cu.usbserial-*, or COM3."
        )
    return None


def register_uart_tools(registry: ToolRegistry) -> None:
    """Register all UART tools with the given registry."""

    registry.register(
        name="uart_connect",
        description=(
            "Connect to a live device's UART serial console via the host-side bridge. "
            "Only one connection per project at a time.\n\n"
            "PREREQUISITE: The firmwareguard-uart-bridge must be running on the host machine "
            "(NOT inside Docker). The bridge is a TCP server that proxies serial I/O. "
            "The device_path and baudrate are specified HERE (not on the bridge command line).\n\n"
            "Setup workflow:\n"
            "1. Set UART_BRIDGE_TOKEN in .env (auto-loaded by the bridge, or pass --token)\n"
            "2. User starts the bridge bound to localhost (Windows/macOS Docker Desktop) or the "
            "docker0 interface IP (Linux) rather than 0.0.0.0:\n"
            "   python3 scripts/firmwareguard-uart-bridge.py --bind 127.0.0.1 --port 9999\n"
            "3. The bridge listens on TCP 9999 and waits for authenticated connection commands\n"
            "4. You call uart_connect with the device_path (e.g. /dev/ttyUSB0) and baudrate\n"
            "5. The backend container connects to the bridge via host.docker.internal:9999\n\n"
            "Troubleshooting 'Bridge unreachable' errors:\n"
            "- Verify the bridge is running on the host (user should see 'UART bridge listening on ...')\n"
            "- Check UART_BRIDGE_HOST in .env is set to 'host.docker.internal' (NOT 'localhost')\n"
            "- Verify UART_BRIDGE_TOKEN matches between .env and the bridge\n"
            "- On Linux, an iptables rule restricted to docker0 may be needed to allow Docker→host traffic:\n"
            "  sudo iptables -I INPUT -i docker0 -p tcp --dport 9999 -j ACCEPT\n"
            "- After changing .env, the backend container must be restarted:\n"
            "  docker compose restart backend\n"
            "- After restarting the backend, the MCP connection must be re-established\n\n"
            "Common baud rates: 115200 (most common), 9600, 57600, 38400.\n"
            "Common devices: /dev/ttyUSB0, /dev/ttyACM0, /dev/cu.usbserial-*, COM3"
        ),
        input_schema={
            "type": "object",
            "properties": {
                "device_path": {
                    "type": "string",
                    "description": "Serial device path (e.g., /dev/ttyUSB0, /dev/cu.usbserial-*, COM3)",
                },
                "baudrate": {
                    "type": "integer",
                    "minimum": 300,
                    "maximum": 4000000,
                    "description": "Baud rate (300-4000000, default: 115200)",
                    "default": 115200,
                },
                "data_bits": {
                    "type": "integer",
                    "enum": [5, 6, 7, 8],
                    "description": "Data bits: 5, 6, 7, or 8 (default: 8)",
                    "default": 8,
                },
                "parity": {
                    "type": "string",
                    "enum": ["N", "E", "O"],
                    "description": "Parity: N=none, E=even, O=odd (default: N)",
                    "default": "N",
                },
                "stop_bits": {
                    "type": "integer",
                    "enum": [1, 2],
                    "description": "Stop bits: 1 or 2 (default: 1)",
                    "default": 1,
                },
            },
            "required": ["device_path"],
        },
        handler=_handle_uart_connect,
    )

    registry.register(
        name="uart_send_command",
        description=(
            "Send a command to the device's UART console and wait for the shell prompt. "
            "Returns the command output. Pass an empty string '' to send a bare Enter "
            "(useful for waking a console or activating BusyBox askfirst prompts). "
            "The prompt parameter controls when to stop reading — set it to match your "
            "device's shell prompt (e.g., '# ' for root, '$ ' for user, '=> ' for U-Boot). "
            "If the prompt starts and ends with '/', it is treated as a regex pattern.\n\n"
            "Tips:\n"
            "- Use short timeout for quick commands, longer for slow operations\n"
            "- If output is truncated, the command may still be running\n"
            "- For commands that produce no output, the tool waits until timeout"
        ),
        input_schema={
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The command to send (newline is appended automatically; '' sends bare Enter)",
                },
                "timeout": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "description": "Max seconds to wait for prompt (1-300, default: 30)",
                    "default": 30,
                },
                "prompt": {
                    "type": "string",
                    "description": (
                        "Shell prompt to wait for (default: '# '). "
                        "Use '=> ' for U-Boot. Wrap in / for regex: '/\\w+@\\w+[#$] /'"
                    ),
                    "default": "# ",
                },
            },
            "required": ["command"],
        },
        handler=_handle_uart_send_command,
    )

    registry.register(
        name="uart_read",
        description=(
            "Read whatever is currently in the UART receive buffer. Use this for:\n"
            "- Capturing boot logs (connect before power-on, then read)\n"
            "- Reading async output that wasn't captured by send_command\n"
            "- Checking what's currently on the console\n"
            "- Reading continuous output from a device booting up\n\n"
            "The tool waits up to 'timeout' seconds for data to arrive, then returns "
            "everything in the buffer."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "timeout": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 120,
                    "description": "Max seconds to wait for data (1-120, default: 2)",
                    "default": 2,
                },
            },
        },
        handler=_handle_uart_read,
    )

    registry.register(
        name="uart_send_break",
        description=(
            "Send a serial BREAK signal on the UART line. Common uses:\n"
            "- Interrupt U-Boot autoboot countdown to get U-Boot shell\n"
            "- Trigger debug console on some devices\n"
            "- Send attention signal to the device\n\n"
            "After sending break, use uart_read to check the device's response, "
            "then uart_send_command with prompt='=> ' for U-Boot interaction."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_uart_send_break,
    )

    registry.register(
        name="uart_send_raw",
        description=(
            "Send raw bytes to the UART without waiting for a response. Use for:\n"
            "- Sending space/ESC key during U-Boot boot window to interrupt autoboot\n"
            "- Sending binary protocol data\n"
            "- Sending control characters (Ctrl+C = hex '03')\n"
            "- Non-shell interaction where you don't want a newline appended\n\n"
            "Set hex=true to send hex-encoded bytes (e.g., '03' for Ctrl+C, "
            "'1b' for ESC, '20' for space)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "data": {
                    "type": "string",
                    "description": "Data to send (string or hex-encoded bytes)",
                },
                "hex": {
                    "type": "boolean",
                    "description": "If true, interpret data as hex bytes (default: false)",
                    "default": False,
                },
            },
            "required": ["data"],
        },
        handler=_handle_uart_send_raw,
    )

    registry.register(
        name="uart_disconnect",
        description=(
            "Close the UART serial connection and end the session. "
            "Always disconnect when done to release the serial port for other use."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_uart_disconnect,
    )

    registry.register(
        name="uart_status",
        description=(
            "Check the current UART connection status. Returns whether connected, "
            "device path, baud rate, buffer size, and transcript file location."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_uart_status,
    )

    registry.register(
        name="uart_get_transcript",
        description=(
            "Get recent UART transcript entries. The transcript logs all data sent "
            "and received with timestamps. Useful for:\n"
            "- Reviewing boot logs captured earlier in the session\n"
            "- Getting a record of all commands and responses\n"
            "- Debugging communication issues\n"
            "- Documenting device interaction for findings"
        ),
        input_schema={
            "type": "object",
            "properties": {
                "tail_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "Number of recent transcript entries to return (1-1000, default: 100)",
                    "default": 100,
                },
            },
        },
        handler=_handle_uart_get_transcript,
    )


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------


async def _handle_uart_connect(input: dict, context: ToolContext) -> str:
    """Connect to a UART serial device."""
    device_path = (input.get("device_path") or "").strip()
    err = _validate_device_path(device_path)
    if err:
        return err

    baudrate = int(input.get("baudrate", 115200))
    if not (300 <= baudrate <= 4_000_000):
        return "Error: baudrate must be between 300 and 4000000."

    data_bits = int(input.get("data_bits", 8))
    if data_bits not in (5, 6, 7, 8):
        return "Error: data_bits must be one of 5, 6, 7, 8."

    parity = input.get("parity", "N")
    if parity not in ("N", "E", "O"):
        return "Error: parity must be one of 'N', 'E', 'O'."

    stop_bits = int(input.get("stop_bits", 1))
    if stop_bits not in (1, 2):
        return "Error: stop_bits must be 1 or 2."

    svc = UARTService(context.db)
    try:
        session = await svc.connect(
            project_id=context.project_id,
            firmware_id=context.firmware_id,
            device_path=device_path,
            baudrate=baudrate,
            data_bits=data_bits,
            parity=parity,
            stop_bits=stop_bits,
        )
        await context.db.commit()
    except asyncio.TimeoutError:
        return "Error: Timed out connecting to UART bridge."
    except ConnectionError as exc:
        return f"Error: {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    lines = [
        "UART connected successfully.",
        f"  Session ID: {session.id}",
        f"  Device: {session.device_path}",
        f"  Baud rate: {session.baudrate}",
        f"  Status: {session.status}",
        "",
        "Use uart_send_command to send commands (prompt defaults to '# ').",
        "Use uart_read to read the receive buffer (e.g., for boot logs).",
        "Use uart_send_break to interrupt U-Boot autoboot.",
        "Use uart_disconnect when done.",
    ]
    return "\n".join(lines)


async def _handle_uart_send_command(input: dict, context: ToolContext) -> str:
    """Send a command and return output."""
    if "command" not in input or input["command"] is None:
        return "Error: command is required."
    command = str(input["command"])
    timeout = max(1, min(int(input.get("timeout", 30)), 300))

    svc = UARTService(context.db)
    try:
        result = await svc.send_command(
            project_id=context.project_id,
            command=command,
            timeout=timeout,
            prompt=input.get("prompt", "# "),
        )
    except asyncio.TimeoutError:
        return f"Error: UART bridge request timed out after {timeout}s."
    except ConnectionError as exc:
        return f"Error: Bridge unreachable — {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    output = result.get("output", "")
    if not output.strip():
        return "(no output — command may have produced no output or prompt was not detected before timeout)"
    return output


async def _handle_uart_read(input: dict, context: ToolContext) -> str:
    """Read receive buffer contents."""
    timeout = max(1, min(int(input.get("timeout", 2)), 120))
    svc = UARTService(context.db)
    try:
        result = await svc.read_buffer(
            project_id=context.project_id,
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        return f"Error: UART bridge read timed out after {timeout}s."
    except ConnectionError as exc:
        return f"Error: Bridge unreachable — {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    output = result.get("output", "")
    byte_count = result.get("bytes", len(output))
    if not output.strip():
        return "(buffer empty — no data received)"
    return f"[{byte_count} bytes]\n{output}"


async def _handle_uart_send_break(input: dict, context: ToolContext) -> str:
    """Send serial BREAK signal."""
    svc = UARTService(context.db)
    try:
        await svc.send_break(project_id=context.project_id)
    except asyncio.TimeoutError:
        return "Error: UART bridge request timed out."
    except ConnectionError as exc:
        return f"Error: Bridge unreachable — {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    return (
        "BREAK signal sent.\n"
        "Use uart_read to check the device response.\n"
        "For U-Boot, set prompt to '=> ' when sending commands."
    )


async def _handle_uart_send_raw(input: dict, context: ToolContext) -> str:
    """Send raw bytes."""
    data = input.get("data", "")
    if not data:
        return "Error: data is required."

    hex_mode = input.get("hex", False)

    svc = UARTService(context.db)
    try:
        result = await svc.send_raw(
            project_id=context.project_id,
            data=data,
            hex_mode=hex_mode,
        )
    except asyncio.TimeoutError:
        return "Error: UART bridge request timed out."
    except ConnectionError as exc:
        return f"Error: Bridge unreachable — {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    bytes_sent = result.get("bytes_sent", 0)
    return f"Sent {bytes_sent} bytes. Use uart_read to check the response."


async def _handle_uart_disconnect(input: dict, context: ToolContext) -> str:
    """Disconnect UART session."""
    svc = UARTService(context.db)
    try:
        session = await svc.disconnect(project_id=context.project_id)
        await context.db.commit()
    except asyncio.TimeoutError:
        return "Error: UART bridge disconnect timed out."
    except ConnectionError as exc:
        return f"Error: {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    return (
        f"UART disconnected.\n"
        f"  Session ID: {session.id}\n"
        f"  Device: {session.device_path}\n"
        f"  Duration: {session.connected_at} → {session.closed_at}"
    )


async def _handle_uart_status(input: dict, context: ToolContext) -> str:
    """Check UART connection status."""
    svc = UARTService(context.db)
    try:
        result = await svc.get_status(project_id=context.project_id)
    except asyncio.TimeoutError:
        return "Error: UART bridge status request timed out."

    connected = result.get("connected", False)
    lines = [f"UART Status: {'Connected' if connected else 'Not connected'}"]

    if connected:
        lines.append(f"  Device: {result.get('device', 'unknown')}")
        lines.append(f"  Baud rate: {result.get('baudrate', 0)}")
        lines.append(f"  Buffer: {result.get('buffer_bytes', 0)} bytes")

    if result.get("transcript_path"):
        lines.append(f"  Transcript: {result['transcript_path']}")

    session_info = result.get("session")
    if session_info:
        lines.append(f"  Session ID: {session_info.get('id')}")
        lines.append(f"  DB status: {session_info.get('status')}")

    if result.get("bridge_error"):
        lines.append(f"  Bridge error: {result['bridge_error']}")

    return "\n".join(lines)


async def _handle_uart_get_transcript(input: dict, context: ToolContext) -> str:
    """Get recent transcript entries."""
    tail_lines = max(1, min(int(input.get("tail_lines", 100)), 1000))
    svc = UARTService(context.db)
    try:
        result = await svc.get_transcript(
            project_id=context.project_id,
            tail_lines=tail_lines,
        )
    except asyncio.TimeoutError:
        return "Error: UART bridge transcript request timed out."
    except ConnectionError as exc:
        return f"Error: Bridge unreachable — {exc}"
    except ValueError as exc:
        return f"Error: {exc}"

    entries = result.get("entries", [])
    count = result.get("count", len(entries))

    if not entries:
        return "No transcript entries found."

    lines = [f"UART Transcript ({count} entries):"]
    for entry in entries:
        ts = entry.get("ts", "")
        direction = entry.get("dir", "?")
        data = entry.get("data", "")

        # Format timestamp to just time for readability
        if "T" in ts:
            ts = ts.split("T")[1][:12]

        if direction == "cmd":
            cmd = entry.get("command", data)
            prompt = entry.get("prompt", "")
            lines.append(f"  [{ts}] CMD: {cmd} (prompt: {prompt!r})")
        elif direction == "tx":
            # Truncate long TX data
            display = data[:200] + "..." if len(data) > 200 else data
            lines.append(f"  [{ts}] TX: {display!r}")
        elif direction == "rx":
            display = data[:200] + "..." if len(data) > 200 else data
            lines.append(f"  [{ts}] RX: {display!r}")
        else:
            lines.append(f"  [{ts}] {direction}: {data}")

    return "\n".join(lines)

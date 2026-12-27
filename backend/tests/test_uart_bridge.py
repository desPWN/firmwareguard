"""Unit tests for UARTService, UART schemas, and standalone firmwareguard-uart-bridge."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.uart import UARTConnectRequest, validate_serial_device_path
from app.services.uart_service import UART_STREAM_LIMIT, UARTService

# Load host UART bridge module when available (skipped inside backend container if pyserial/scripts absent)
_UART_BRIDGE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "firmwareguard-uart-bridge.py"
_uart_bridge_mod = None
if _UART_BRIDGE_PATH.is_file():
    try:
        _spec = importlib.util.spec_from_file_location("uart_bridge", _UART_BRIDGE_PATH)
        assert _spec and _spec.loader
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules[_spec.name] = _mod
        _spec.loader.exec_module(_mod)
        _uart_bridge_mod = _mod
    except SystemExit:
        _uart_bridge_mod = None


def test_uart_device_path_allowlist():
    for good in (
        "/dev/ttyUSB0",
        "/dev/ttyACM0",
        "/dev/ttyS0",
        "/dev/ttyAMA0",
        "/dev/ttyMXC0",
        "/dev/pts/3",
        "/dev/tty.usbserial-0001",
        "/dev/cu.SLAB_USBtoUART",
        "/dev/serial/by-id/usb-FTDI_FT232R-if00-port0",
        "COM3",
        r"\\.\COM10",
    ):
        assert validate_serial_device_path(good) == good

    for bad in (
        "",
        "/etc/passwd",
        "/dev/sda",
        "/dev/ttyUSB0/../../etc/shadow",
        "COM0",
        "COM9999",
        "/dev/ttyUSB0;id",
    ):
        with pytest.raises(ValueError):
            validate_serial_device_path(bad)
        with pytest.raises(ValueError):
            UARTConnectRequest(device_path=bad)


@pytest.mark.asyncio
async def test_uart_service_status_is_project_scoped():
    """Project without an active session must NOT see another project's device/transcript."""
    db = AsyncMock()
    svc = UARTService(db)
    other_project_bridge_resp = {
        "ok": True,
        "result": {
            "connected": True,
            "device": "/dev/ttyUSB0",
            "baudrate": 115200,
            "buffer_bytes": 512,
            "transcript_path": "/home/user/.firmwareguard/secret.jsonl",
        },
    }
    with (
        patch.object(svc, "_get_active_session", return_value=None),
        patch.object(svc, "_bridge_request", return_value=other_project_bridge_resp),
    ):
        status = await svc.get_status(uuid.uuid4())

    assert status["connected"] is False
    assert status["device"] is None
    assert status["transcript_path"] is None
    assert "session" not in status


@pytest.mark.asyncio
async def test_uart_service_dynamic_timeout_and_large_payload():
    """Verify >64 KiB response lines and >60s dynamic command timeout work cleanly."""
    payload_text = "A" * (96 * 1024)  # > 64 KiB default StreamReader limit
    received_req: dict = {}

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        line = await reader.readline()
        received_req.update(json.loads(line.decode("utf-8")))
        resp = {"ok": True, "result": {"output": payload_text}}
        writer.write((json.dumps(resp) + "\n").encode("utf-8"))
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0, limit=UART_STREAM_LIMIT)
    port = server.sockets[0].getsockname()[1]

    fake_settings = MagicMock()
    fake_settings.uart_bridge_host = "127.0.0.1"
    fake_settings.uart_bridge_port = port
    fake_settings.uart_bridge_token = "uart-secret-tok"
    fake_settings.uart_command_timeout = 30

    db = AsyncMock()
    svc = UARTService(db)
    fake_session = MagicMock()

    try:
        with (
            patch("app.services.uart_service.get_settings", return_value=fake_settings),
            patch.object(svc, "_get_active_session", return_value=fake_session),
        ):
            res = await svc.send_command(uuid.uuid4(), "dmesg", timeout=120)

        assert res["output"] == payload_text
        assert received_req["token"] == "uart-secret-tok"
        assert received_req["params"]["timeout"] == 120
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_uart_service_readline_timeout_raises_connection_error():
    async def stall_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        await reader.readline()
        await asyncio.sleep(5)
        writer.close()

    server = await asyncio.start_server(stall_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    fake_settings = MagicMock()
    fake_settings.uart_bridge_host = "127.0.0.1"
    fake_settings.uart_bridge_port = port
    fake_settings.uart_bridge_token = ""

    svc = UARTService(AsyncMock())
    try:
        with patch("app.services.uart_service.get_settings", return_value=fake_settings):
            with pytest.raises(ConnectionError, match="timed out"):
                await svc._bridge_request({"method": "status", "params": {}}, read_timeout=0.1)
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.skipif(_uart_bridge_mod is None, reason="Host UART bridge or pyserial not installed")
@pytest.mark.asyncio
async def test_uart_bridge_token_auth_filename_sanitization_and_transcript_tail():
    # Windows \\.\COM10 filename sanitization must contain no backslashes, colons, or traversal
    safe = _uart_bridge_mod.sanitize_device_filename(r"\\.\COM10")
    assert "\\" not in safe and ":" not in safe and ".." not in safe
    assert safe == "COM10"

    with tempfile.TemporaryDirectory() as tmpdir:
        mgr = _uart_bridge_mod.SerialManager(Path(tmpdir))
        # Seed a transcript file with 5 entries and verify tail_lines=0 does NOT dump all 5
        tpath = Path(tmpdir) / "sample.jsonl"
        tpath.write_text(
            "\n".join(json.dumps({"dir": "rx", "data": f"line-{i}"}) for i in range(5)) + "\n",
            encoding="utf-8",
        )
        mgr._transcript_path = str(tpath)
        assert len(mgr.get_transcript(tail_lines=0)) == 1
        assert len(mgr.get_transcript(tail_lines=2)) == 2

        # Token enforcement on BridgeServer
        srv = _uart_bridge_mod.BridgeServer(mgr, bind="127.0.0.1", port=0, token="secret-uart")
        assert srv._check_token({"token": "secret-uart"}) is True
        assert srv._check_token({"token": "wrong"}) is False
        assert srv._check_token({}) is False

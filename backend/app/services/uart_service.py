"""Service for UART serial console access via the firmwareguard-uart-bridge.

Manages UART sessions in the database and proxies commands to the
host-side bridge process over TCP using a JSON-over-newline protocol.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.uart_session import UARTSession
from app.schemas.uart import validate_serial_device_path

logger = logging.getLogger(__name__)

# Generous StreamReader line limit (4 MiB) so 1 MiB ring buffers & large transcripts don't crash readline()
UART_STREAM_LIMIT = 4 * 1024 * 1024

# Per-project locks to prevent concurrent connect/disconnect DB races
_PROJECT_LOCKS: dict[UUID, asyncio.Lock] = {}


def _get_project_lock(project_id: UUID) -> asyncio.Lock:
    lock = _PROJECT_LOCKS.get(project_id)
    if lock is None:
        lock = asyncio.Lock()
        _PROJECT_LOCKS[project_id] = lock
    return lock


def _session_to_dict(session: UARTSession) -> dict:
    return {
        "id": str(session.id),
        "project_id": str(session.project_id),
        "firmware_id": str(session.firmware_id),
        "device_path": session.device_path,
        "baudrate": session.baudrate,
        "status": session.status,
        "error_message": session.error_message,
        "transcript_path": session.transcript_path,
        "connected_at": session.connected_at.isoformat() if session.connected_at else None,
        "closed_at": session.closed_at.isoformat() if session.closed_at else None,
        "created_at": session.created_at.isoformat() if session.created_at else None,
    }


class UARTService:
    """Manages UART sessions and communicates with the host-side bridge."""

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    # ── Public API ──

    async def connect(
        self,
        project_id: UUID,
        firmware_id: UUID,
        device_path: str,
        baudrate: int = 115200,
        data_bits: int = 8,
        parity: str = "N",
        stop_bits: int = 1,
    ) -> UARTSession:
        """Open a UART connection via the bridge and create a DB session record."""
        validated_device = validate_serial_device_path(device_path)

        async with _get_project_lock(project_id):
            # Check for existing active session for this project
            active = await self._get_active_session(project_id)
            if active:
                raise ValueError(
                    f"Project already has an active UART session ({active.id}) "
                    f"to {active.device_path}. Disconnect first."
                )

            # Send connect to bridge
            result = await self._bridge_request({
                "method": "connect",
                "params": {
                    "device": validated_device,
                    "baudrate": baudrate,
                    "data_bits": data_bits,
                    "parity": parity,
                    "stop_bits": stop_bits,
                },
            })

            transcript_path = result.get("result", {}).get("transcript_path")

            # Create DB record
            session = UARTSession(
                project_id=project_id,
                firmware_id=firmware_id,
                device_path=validated_device,
                baudrate=baudrate,
                status="connected",
                transcript_path=transcript_path,
                connected_at=datetime.now(timezone.utc),
            )
            self._db.add(session)
            await self._db.flush()
            return session

    async def send_command(
        self,
        project_id: UUID,
        command: str,
        timeout: int = 30,
        prompt: str = "# ",
    ) -> dict:
        """Send a command to the UART console and wait for the prompt."""
        session = await self._get_active_session(project_id)
        if not session:
            raise ValueError("No active UART session for this project. Connect first.")

        settings = get_settings()
        if timeout <= 0:
            timeout = settings.uart_command_timeout
        timeout = min(timeout, 300)

        result = await self._bridge_request(
            {
                "method": "send_command",
                "params": {
                    "command": command,
                    "prompt": prompt,
                    "timeout": timeout,
                },
            },
            read_timeout=float(timeout) + 10.0,
        )
        return result.get("result", {})

    async def read_buffer(self, project_id: UUID, timeout: int = 2) -> dict:
        """Read the current receive buffer contents."""
        session = await self._get_active_session(project_id)
        if not session:
            raise ValueError("No active UART session for this project. Connect first.")

        clamped_timeout = max(1, min(timeout, 60))
        result = await self._bridge_request(
            {
                "method": "read",
                "params": {"timeout": clamped_timeout},
            },
            read_timeout=float(clamped_timeout) + 10.0,
        )
        return result.get("result", {})

    async def send_break(self, project_id: UUID) -> dict:
        """Send a serial BREAK signal."""
        session = await self._get_active_session(project_id)
        if not session:
            raise ValueError("No active UART session for this project. Connect first.")

        result = await self._bridge_request({"method": "send_break", "params": {}})
        return result.get("result", {})

    async def send_raw(self, project_id: UUID, data: str, hex_mode: bool = False) -> dict:
        """Send raw bytes to the serial port."""
        session = await self._get_active_session(project_id)
        if not session:
            raise ValueError("No active UART session for this project. Connect first.")

        result = await self._bridge_request({
            "method": "send_raw",
            "params": {"data": data, "hex": hex_mode},
        })
        return result.get("result", {})

    async def get_status(self, project_id: UUID) -> dict:
        """Get project-scoped UART connection status, handling unreachability gracefully."""
        session = await self._get_active_session(project_id)

        try:
            result = await self._bridge_request({"method": "status", "params": {}}, read_timeout=10.0)
            raw_status = result.get("result", {})
        except ConnectionError:
            raw_status = {
                "connected": False,
                "device": None,
                "baudrate": 0,
                "buffer_bytes": 0,
                "transcript_path": None,
                "bridge_error": "Bridge unreachable",
            }

        if session:
            bridge_status = {
                "connected": bool(raw_status.get("connected", False)),
                "device": raw_status.get("device"),
                "baudrate": int(raw_status.get("baudrate") or 0),
                "buffer_bytes": int(raw_status.get("buffer_bytes") or 0),
                "transcript_path": raw_status.get("transcript_path"),
                "session": _session_to_dict(session),
            }
            if raw_status.get("bridge_error"):
                bridge_status["bridge_error"] = raw_status["bridge_error"]
            return bridge_status

        # Do not leak another project's active serial device or transcript path
        scoped_status: dict = {
            "connected": False,
            "device": None,
            "baudrate": 0,
            "buffer_bytes": 0,
            "transcript_path": None,
        }
        if raw_status.get("bridge_error"):
            scoped_status["bridge_error"] = raw_status["bridge_error"]
        return scoped_status

    async def disconnect(self, project_id: UUID) -> UARTSession:
        """Disconnect the UART session and update DB."""
        async with _get_project_lock(project_id):
            session = await self._get_active_session(project_id)
            if not session:
                raise ValueError("No active UART session for this project.")

            # Try to tell the bridge to disconnect — but don't fail if bridge is unreachable
            try:
                await self._bridge_request({"method": "disconnect", "params": {}}, read_timeout=10.0)
            except ConnectionError:
                logger.warning("Bridge unreachable during disconnect — marking session closed anyway")

            session.status = "closed"
            session.closed_at = datetime.now(timezone.utc)
            await self._db.flush()
            return session

    async def get_transcript(self, project_id: UUID, tail_lines: int = 100) -> dict:
        """Get recent transcript entries from the bridge."""
        session = await self._get_active_session(project_id)
        if not session:
            raise ValueError("No active UART session for this project. Connect first.")

        clamped_lines = max(1, min(int(tail_lines), 10000))
        result = await self._bridge_request({
            "method": "get_transcript",
            "params": {"tail_lines": clamped_lines},
        })
        return result.get("result", {})

    async def list_sessions(self, project_id: UUID) -> list[UARTSession]:
        """List all UART sessions for a project."""
        result = await self._db.execute(
            select(UARTSession)
            .where(UARTSession.project_id == project_id)
            .order_by(UARTSession.created_at.desc())
        )
        return list(result.scalars().all())

    # ── Internal helpers ──

    async def _get_active_session(self, project_id: UUID) -> UARTSession | None:
        """Find the most recent active (connected) UART session for a project."""
        result = await self._db.execute(
            select(UARTSession)
            .where(
                UARTSession.project_id == project_id,
                UARTSession.status == "connected",
            )
            .order_by(UARTSession.created_at.desc())
            .limit(1)
        )
        return result.scalars().first()

    async def _bridge_request(self, request: dict, read_timeout: float = 60.0) -> dict:
        """Send a JSON request to the bridge and return the response.

        Opens a fresh TCP connection per call with an elevated StreamReader buffer
        and optional shared-token authentication.
        """
        settings = get_settings()
        host = settings.uart_bridge_host
        port = settings.uart_bridge_port
        token = str(getattr(settings, "uart_bridge_token", "") or "")

        outbound = dict(request)
        if token:
            outbound["token"] = token

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, limit=UART_STREAM_LIMIT),
                timeout=5,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise ConnectionError(
                f"Cannot reach UART bridge at {host}:{port}. "
                f"Is firmwareguard-uart-bridge running on the host? Error: {exc}"
            ) from exc

        try:
            # Send request
            payload = json.dumps(outbound) + "\n"
            writer.write(payload.encode("utf-8"))
            await writer.drain()

            # Read response with dynamic timeout matching command duration
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=read_timeout)
            except asyncio.TimeoutError as exc:
                raise ConnectionError(
                    f"UART bridge at {host}:{port} timed out after {read_timeout:.0f}s waiting for response"
                ) from exc
            except ValueError as exc:
                raise ConnectionError(
                    f"UART bridge response exceeded stream buffer limit ({UART_STREAM_LIMIT} bytes): {exc}"
                ) from exc

            if not line:
                raise ConnectionError("Bridge closed connection without response")

            try:
                response = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ConnectionError(f"Malformed response from UART bridge: {exc}") from exc

            if not response.get("ok"):
                raise ValueError(response.get("error", "Unknown bridge error"))

            return response
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

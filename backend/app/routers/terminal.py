import asyncio
import fcntl
import logging
import os
import pty
import signal
import struct
import termios
import uuid

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from app.config import get_settings
from app.database import async_session_factory
from app.models.project import Project
from app.routers.auth import is_authenticated
from app.services.firmware_service import FirmwareService

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/projects/{project_id}/terminal",
    tags=["terminal"],
)


def _clamp_terminal_dim(value: object, default: int, min_val: int = 1, max_val: int = 500) -> int:
    try:
        parsed = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, parsed))


@router.websocket("/ws")
async def websocket_terminal(
    websocket: WebSocket,
    project_id: uuid.UUID,
):
    if not is_authenticated(
        websocket.cookies, websocket.headers, websocket.query_params, allow_query_token=True
    ):
        await websocket.close(code=4401)
        return

    await websocket.accept()

    if not get_settings().enable_host_terminal:
        await websocket.send_json(
            {
                "type": "error",
                "data": (
                    "Host container terminal is disabled for security. "
                    "Use Emulation for an isolated shell, or set ENABLE_HOST_TERMINAL=true "
                    "in .env for trusted local environments."
                ),
            }
        )
        await websocket.close(code=4003)
        return

    # Look up project and latest unpacked firmware
    async with async_session_factory() as db:
        result = await db.execute(select(Project).where(Project.id == project_id))
        project = result.scalar_one_or_none()
        if not project:
            await websocket.send_json({"type": "error", "data": "Project not found"})
            await websocket.close(code=4004)
            return

        firmware = await FirmwareService(db).get_by_project(project_id)
        if not firmware or not firmware.extracted_path:
            await websocket.send_json(
                {"type": "error", "data": "No unpacked firmware found"}
            )
            await websocket.close(code=4004)
            return

        extracted_path = firmware.extracted_path

    if not os.path.isdir(extracted_path):
        await websocket.send_json(
            {"type": "error", "data": "Extracted firmware directory not found on disk"}
        )
        await websocket.close(code=4004)
        return

    real_root = os.path.realpath(extracted_path)
    env = {
        "TERM": "xterm-256color",
        "HOME": real_root,
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "PS1": r"firmwareguard:\w\$ ",
        "LANG": "C.UTF-8",
    }

    # Spawn bash attached to a dedicated PTY without calling raw os.fork() in a multithreaded process
    master_fd, slave_fd = pty.openpty()
    proc: asyncio.subprocess.Process | None = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "/bin/bash",
            "--norc",
            "--noprofile",
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=real_root,
            env=env,
            start_new_session=True,
            close_fds=True,
        )
    except Exception as exc:
        os.close(slave_fd)
        os.close(master_fd)
        logger.exception("Failed to spawn host terminal for project %s", project_id)
        await websocket.send_json({"type": "error", "data": f"Failed to start terminal: {exc}"})
        await websocket.close(code=4500)
        return
    finally:
        if proc is not None:
            try:
                os.close(slave_fd)
            except OSError:
                pass

    # Configure master PTY as non-blocking and drive reads via the event loop (no threadpool FD race)
    os.set_blocking(master_fd, False)
    loop = asyncio.get_running_loop()
    output_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)
    reader_registered = False

    def _on_pty_readable() -> None:
        try:
            data = os.read(master_fd, 4096)
        except BlockingIOError:
            return
        except OSError:
            data = b""

        if not data:
            if reader_registered:
                try:
                    loop.remove_reader(master_fd)
                except Exception:
                    pass
            try:
                output_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass
            return

        try:
            output_queue.put_nowait(data)
        except asyncio.QueueFull:
            pass

    loop.add_reader(master_fd, _on_pty_readable)
    reader_registered = True

    banner = f"\r\n  Firmware root: {extracted_path}\r\n\r\n"
    await websocket.send_json({"type": "output", "data": banner})

    async def read_pty():
        """Forward queued PTY output chunks to WebSocket."""
        try:
            while True:
                data = await output_queue.get()
                if data is None:
                    break
                await websocket.send_json(
                    {"type": "output", "data": data.decode("utf-8", errors="replace")}
                )
        except Exception:
            logger.debug("PTY reader stopped")

    async def write_pty():
        """Read from WebSocket and write to PTY master."""
        try:
            while True:
                msg = await websocket.receive_json()
                if not isinstance(msg, dict):
                    continue
                msg_type = msg.get("type")

                if msg_type == "input":
                    input_data = msg.get("data", "")
                    if isinstance(input_data, str) and input_data:
                        payload = input_data.encode("utf-8")
                        view = memoryview(payload)
                        while view:
                            try:
                                written = os.write(master_fd, view)
                                view = view[written:]
                            except BlockingIOError:
                                await asyncio.sleep(0.01)

                elif msg_type == "resize":
                    cols = _clamp_terminal_dim(msg.get("cols"), 80)
                    rows = _clamp_terminal_dim(msg.get("rows"), 24)
                    winsize = struct.pack("HHHH", rows, cols, 0, 0)
                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
        except WebSocketDisconnect:
            pass
        except Exception:
            logger.debug("PTY writer stopped")

    try:
        reader_task = asyncio.create_task(read_pty())
        writer_task = asyncio.create_task(write_pty())
        _done, pending = await asyncio.wait(
            [reader_task, writer_task], return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        if reader_registered:
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass

        # Terminate entire session process group and reap cleanly to avoid zombies/orphans
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass

            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass

        try:
            os.close(master_fd)
        except OSError:
            pass

        logger.info("Terminal session ended: project=%s", project_id)

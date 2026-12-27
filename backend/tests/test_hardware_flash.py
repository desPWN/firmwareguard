"""Unit tests for Hardware Flash Bridge helpers, security guards, and HardwareFlashService."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.config import Settings
from app.services.hardware_service import (
    PROGRAMMER_PRESETS,
    HardwareFlashService,
    _resolve_bridge_target,
    resolve_bridge_url,
)

# Load standalone host bridge script as a module for direct unit testing
_BRIDGE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "firmwareguard-flash-bridge.py"
if not _BRIDGE_PATH.is_file():
    # Inside Docker container /app/tests -> scripts isn't mounted; handle cleanly
    _bridge_mod = None
else:
    _spec = importlib.util.spec_from_file_location("flash_bridge", _BRIDGE_PATH)
    assert _spec and _spec.loader
    _bridge_mod = importlib.util.module_from_spec(_spec)
    sys.modules[_spec.name] = _bridge_mod
    _spec.loader.exec_module(_bridge_mod)


def test_programmer_presets_cover_major_kits():
    ids = {p.id for p in PROGRAMMER_PRESETS}
    for expected in (
        "ch341b",
        "ch341a_spi",
        "xgecu_t48",
        "xgecu_tl866",
        "rpi_spi",
        "ft2232_spi",
        "ch347_spi",
        "buspirate_spi",
        "serprog",
        "dediprog",
        "stlinkv3_spi",
        "custom_flashrom",
    ):
        assert expected in ids


def test_resolve_bridge_url_allows_lan_and_tailscale():
    assert resolve_bridge_url(None).startswith("http://")
    assert resolve_bridge_url("192.168.1.50:9998") == "http://192.168.1.50:9998"
    assert resolve_bridge_url("http://192.168.1.50:9998/") == "http://192.168.1.50:9998"
    # Tailscale CGNAT (100.64.0.0/10) and MagicDNS (*.ts.net)
    assert resolve_bridge_url("http://100.101.102.103:9998") == "http://100.101.102.103:9998"
    assert resolve_bridge_url("http://lab-pi.tail1234.ts.net:9998") == "http://lab-pi.tail1234.ts.net:9998"


def test_resolve_bridge_url_blocks_ssrf_and_exfiltration():
    for bad in (
        "ftp://bad-host",
        "http://169.254.169.254:80",
        "http://169.254.169.254/latest/meta-data",
        "http://postgres:5432",
        "http://redis:6379",
        "http://backend:8000",
        "http://metadata.google.internal",
        "http://8.8.8.8:9998",
        "http://evil.example.com:9998",
        "http://192.168.1.50:9998/admin",
        "http://192.168.1.50:9998?x=1",
        "http://192.168.1.50:9998#fragment",
        "http://user:pass@192.168.1.50:9998",
    ):
        with pytest.raises(ValueError):
            resolve_bridge_url(bad)


def test_resolve_bridge_target_token_scoping():
    fake_settings = MagicMock()
    fake_settings.flash_bridge_host = "host.docker.internal"
    fake_settings.flash_bridge_port = 9998
    fake_settings.flash_bridge_token = "super-secret"
    fake_settings.flash_bridge_allowed_hosts = "100.64.0.0/10,pi.ts.net"

    with patch("app.services.hardware_service.get_settings", return_value=fake_settings):
        # Default bridge gets token
        url, send_tok = _resolve_bridge_target(None)
        assert url == "http://host.docker.internal:9998"
        assert send_tok is True

        # Explicitly allowlisted Tailscale CIDR / host gets token
        _, send_tok = _resolve_bridge_target("http://100.88.1.2:9998")
        assert send_tok is True
        _, send_tok = _resolve_bridge_target("http://pi.ts.net:9998")
        assert send_tok is True

        # Unlisted LAN override is reachable for status/probe, but does NOT receive X-Bridge-Token
        _, send_tok = _resolve_bridge_target("http://192.168.1.50:9998")
        assert send_tok is False

        # Arbitrary local port on 127.0.0.1 does NOT receive X-Bridge-Token
        _, send_tok = _resolve_bridge_target("http://127.0.0.1:19998")
        assert send_tok is False


@pytest.mark.skipif(_bridge_mod is None, reason="Host bridge script not present in container")
def test_bridge_jedec_decoding_and_flashrom_args():
    winbond = _bridge_mod.decode_jedec_id(bytes([0xEF, 0x40, 0x18]))
    assert winbond["manufacturer"] == "Winbond"
    assert winbond["chip_name"] == "W25Q128"
    assert winbond["size_bytes"] == 16 * 1024 * 1024
    assert "W25Q128JV" in winbond["candidates"]

    spansion = _bridge_mod.decode_jedec_id(bytes([0x01, 0x02, 0x15]))
    assert spansion["manufacturer"] == "Spansion / Infineon"
    assert spansion["chip_name"] == "S25FL032P"
    assert spansion["size_bytes"] == 4 * 1024 * 1024
    assert spansion["candidates"] == ["S25FL032P", "S25FL032A"]

    # Unlisted 512 Mbit (0x20) must map to 64 MiB, NOT 4 GiB (1 << 0x20)
    unlisted_512m = _bridge_mod.decode_jedec_id(bytes([0xC2, 0x20, 0x20]))
    assert unlisted_512m["size_bytes"] == 64 * 1024 * 1024
    unlisted_1g = _bridge_mod.decode_jedec_id(bytes([0xC2, 0x20, 0x21]))
    assert unlisted_1g["size_bytes"] == 128 * 1024 * 1024

    generic = _bridge_mod.decode_jedec_id(bytes([0x99, 0x11, 0x17]))
    assert generic["size_bytes"] == 8 * 1024 * 1024
    assert generic["candidates"] == [generic["chip_name"]]

    with pytest.raises(RuntimeError, match="No SPI flash chip responded"):
        _bridge_mod.decode_jedec_id(bytes([0xFF, 0xFF, 0xFF]))

    assert _bridge_mod.build_flashrom_programmer_arg("ch341b", {}) == "ch341a_spi"
    assert (
        _bridge_mod.build_flashrom_programmer_arg(
            "rpi_spi", {"spi_device": "/dev/spidev0.0", "spi_speed_khz": 4000}
        )
        == "linux_spi:dev=/dev/spidev0.0,spispeed=4000"
    )
    assert (
        _bridge_mod.build_flashrom_programmer_arg("ft2232_spi", {"ftdi_type": "tigard", "ftdi_port": "B"})
        == "ft2232_spi:type=tigard,port=B"
    )
    assert (
        _bridge_mod.build_flashrom_programmer_arg(
            "custom_flashrom", {"custom_programmer": "dirtyjtag_spi"}
        )
        == "dirtyjtag_spi"
    )

    # Blocked dangerous programmers & path injection
    for bad_prog, bad_opts in (
        ("rpi_spi", {"spi_device": "/dev/spidev0.0;rm -rf /"}),
        ("rpi_spi", {"spi_device": "/dev/spidev0.0", "spi_speed_khz": -1}),
        ("custom_flashrom", {"custom_programmer": "dummy:emulate=W25Q128JV,image=/etc/passwd"}),
        ("custom_flashrom", {"custom_programmer": "internal"}),
        ("custom_flashrom", {"custom_programmer": "linux_mtd:dev=/dev/mtd0"}),
        ("buspirate_spi", {"serial_port": "/etc/passwd"}),
        ("serprog", {"serial_port": "../../etc/shadow", "baudrate": 115200}),
        ("serprog", {"serial_port": "/dev/ttyACM0", "baudrate": 0}),
    ):
        with pytest.raises(ValueError):
            _bridge_mod.build_flashrom_programmer_arg(bad_prog, bad_opts)

    # Chip name blocks leading '-' and traversal
    with pytest.raises(ValueError):
        _bridge_mod._validate_chip_name("-w")
    with pytest.raises(ValueError):
        _bridge_mod._validate_chip_name("../etc/passwd")

    parsed = _bridge_mod._parse_flashrom_probe(
        'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch341a_spi.\n'
        'Found Winbond flash chip "W25Q128.W" (16384 kB, SPI) on ch341a_spi.'
    )
    assert parsed["detected"] is True
    assert parsed["chip_name"] == "W25Q128.V"
    assert parsed["size_bytes"] == 16384 * 1024
    assert len(parsed["candidates"]) == 2


@pytest.mark.skipif(_bridge_mod is None, reason="Host bridge script not present in container")
def test_bridge_security_helpers_and_protocol_launch():
    # Boolean parsing handles string "false" accurately
    assert _bridge_mod._parse_bool("false") is False
    assert _bridge_mod._parse_bool("0") is False
    assert _bridge_mod._parse_bool("true") is True
    assert _bridge_mod._parse_bool(False) is False

    # Protocol launch strict validation blocks %1 quote-breakout argument injection
    assert _bridge_mod.parse_protocol_launch_argv(["bridge.py", "--protocol-launch", "firmwareguard-bridge://start"]) == "start"
    assert _bridge_mod.parse_protocol_launch_argv(["bridge.py", "--protocol-launch", "firmwareguard-bridge://stop/"]) == "stop"
    with pytest.raises(ValueError):
        _bridge_mod.parse_protocol_launch_argv(
            ["bridge.py", "--protocol-launch", "firmwareguard-bridge://start", "--log-file", "C:\\pwn.bat"]
        )
    with pytest.raises(ValueError):
        _bridge_mod.parse_protocol_launch_argv(["bridge.py", "--protocol-launch", "firmwareguard-bridge://evil"])

    # Host header DNS rebinding & Origin CSRF guards
    assert _bridge_mod._is_allowed_host_header("127.0.0.1:9998") is True
    assert _bridge_mod._is_allowed_host_header("host.docker.internal:9998") is True
    assert _bridge_mod._is_allowed_host_header("100.100.10.2:9998") is True
    assert _bridge_mod._is_allowed_host_header("lab.tailnet.ts.net:9998") is True
    assert _bridge_mod._is_allowed_host_header("rebind.attacker.example:9998") is False

    assert _bridge_mod._is_allowed_origin("") is True
    assert _bridge_mod._is_allowed_origin("http://localhost:3000") is True
    assert _bridge_mod._is_allowed_origin("https://evil.example.com") is False

    # Blank uniform 0xFF / 0x00 detection
    with tempfile.TemporaryDirectory() as tmpdir:
        ff_path = os.path.join(tmpdir, "blank.bin")
        real_path = os.path.join(tmpdir, "real.bin")
        Path(ff_path).write_bytes(b"\xff" * 4096)
        Path(real_path).write_bytes(b"hsqs" + b"\xff" * 4092)
        _, u1 = _bridge_mod._file_sha256_and_uniform(ff_path)
        _, u2 = _bridge_mod._file_sha256_and_uniform(real_path)
        assert u1 == 0xFF
        assert u2 is None


@pytest.mark.skipif(_bridge_mod is None, reason="Host bridge script not present in container")
def test_bridge_http_csrf_token_and_host_enforcement():
    with tempfile.TemporaryDirectory() as tmpdir:
        mgr = _bridge_mod.FlashBridgeManager(Path(tmpdir))
        server = _bridge_mod.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            _bridge_mod.make_handler(mgr, token="tok123", bind_addr="127.0.0.1"),
        )
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # Missing token -> 401
            req = urllib.request.Request(f"http://127.0.0.1:{port}/health")
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(req, timeout=3)
            assert exc.value.code == 401

            # Cross-origin POST -> 403
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/probe",
                data=b"{}",
                headers={
                    "X-Bridge-Token": "tok123",
                    "Origin": "https://evil.example.com",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(req, timeout=3)
            assert exc.value.code == 403

            # Non-JSON Content-Type on POST -> 415
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/probe",
                data=b"{}",
                headers={"X-Bridge-Token": "tok123", "Content-Type": "text/plain"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(req, timeout=3)
            assert exc.value.code == 415

            # Valid token -> 200
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/health",
                headers={"X-Bridge-Token": "tok123"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                assert resp.status == 200
        finally:
            server.shutdown()
            server.server_close()


@pytest.mark.asyncio
async def test_hardware_service_offline_status_returns_presets():
    svc = HardwareFlashService()
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("refused")):
        status = await svc.get_status("http://127.0.0.1:19998")
    assert status.online is False
    assert len(status.programmers) == len(PROGRAMMER_PRESETS)
    assert status.error is not None


@pytest.mark.asyncio
async def test_hardware_service_import_dump_verifies_sha256():
    payload = b"hsqs" + (b"\x55" * 4092)
    digest = hashlib.sha256(payload).hexdigest()

    with tempfile.TemporaryDirectory() as tmpdir:
        db = AsyncMock()
        db.add = MagicMock()
        svc = HardwareFlashService(db)
        svc.settings = Settings(storage_root=tmpdir, max_upload_size_mb=50)

        fake_job = MagicMock()
        fake_job.status = "completed"
        fake_job.chip = "W25Q128"
        fake_job.programmer = "ch341b"
        fake_job.sha256 = digest

        class _FakeStreamResp:
            status_code = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def aiter_bytes(self, chunk_size=65536):
                yield payload[:1024]
                yield payload[1024:]

        with (
            patch.object(svc, "get_job", return_value=fake_job),
            patch("httpx.AsyncClient.stream", return_value=_FakeStreamResp()),
        ):
            fw = await svc.import_job_dump(uuid.uuid4(), "abc123def456")

        assert fw.sha256 == digest
        assert fw.file_size == len(payload)
        assert fw.original_filename == "W25Q128_dump.bin"
        assert os.path.isfile(fw.storage_path)
        assert open(fw.storage_path, "rb").read() == payload

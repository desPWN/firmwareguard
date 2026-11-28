"""Unit tests for Hardware Flash Bridge helpers and HardwareFlashService."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.config import Settings
from app.services.hardware_service import (
    PROGRAMMER_PRESETS,
    HardwareFlashService,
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


def test_resolve_bridge_url():
    assert resolve_bridge_url(None).startswith("http://")
    assert resolve_bridge_url("192.168.1.50:9998") == "http://192.168.1.50:9998"
    assert resolve_bridge_url("http://192.168.1.50:9998/") == "http://192.168.1.50:9998"
    with pytest.raises(ValueError):
        resolve_bridge_url("ftp://bad-host")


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

    with pytest.raises(ValueError):
        _bridge_mod.build_flashrom_programmer_arg("rpi_spi", {"spi_device": "/dev/spidev0.0;rm -rf /"})

    parsed = _bridge_mod._parse_flashrom_probe(
        'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch341a_spi.\n'
        'Found Winbond flash chip "W25Q128.W" (16384 kB, SPI) on ch341a_spi.'
    )
    assert parsed["detected"] is True
    assert parsed["chip_name"] == "W25Q128.V"
    assert parsed["size_bytes"] == 16384 * 1024
    assert len(parsed["candidates"]) == 2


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

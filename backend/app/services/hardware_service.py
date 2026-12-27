"""Hardware Flash extraction service — communicates with host/remote Flash Bridge and imports dumps."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import shutil
import uuid
from typing import Any
from urllib.parse import urlparse

import aiofiles
import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.firmware import Firmware
from app.schemas.hardware import (
    BridgeToolsInfo,
    ChipProbeResponse,
    FlashDumpJobResponse,
    HardwareBridgeStatusResponse,
    ProgrammerOptionSpec,
    ProgrammerPresetResponse,
    UsbDeviceInfo,
)
from app.services.firmware_service import _sanitize_filename

logger = logging.getLogger(__name__)

# Complete catalog of supported hardware programmer kits
PROGRAMMER_PRESETS: list[ProgrammerPresetResponse] = [
    ProgrammerPresetResponse(
        id="ch341b",
        name="CH341B (SPI Programmer)",
        vendor_group="WCH CH341",
        backend="ch341_native | flashrom",
        interfaces=["SPI NOR (25xx)", "I2C EEPROM (24xx)"],
        chip_required=False,
        voltage_note="CH341B uses 3.3V logic natively (safer than older black CH341A boards). Always verify target flash is 3.3V — use a 1.8V adapter for 1.8V chips (e.g. W25Q64FW).",
        pinout_hint="Set jumper to Programmer/SPI mode (pins 1-2, NOT UART). SOIC-8 clip red wire = Pin 1 (CS). Place clip on the 25xx slot toward the lever.",
        setup_hint="Works via flashrom OR built-in native CH341 driver (WCH CH341PAR driver or Zadig WinUSB + pip install pyusb libusb-package).",
        options=[
            ProgrammerOptionSpec(
                key="prefer_native",
                label="Use built-in Python CH341 driver (skip flashrom)",
                default="false",
                type="boolean",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="ch341a_spi",
        name="CH341A (Black / Green PCB)",
        vendor_group="WCH CH341",
        backend="ch341_native | flashrom",
        interfaces=["SPI NOR (25xx)", "I2C EEPROM (24xx)"],
        chip_required=False,
        voltage_note="WARNING: Unmodified black CH341A boards output 5V on SPI data pins while powering VCC at 3.3V. Perform the 3.3V mod or use a 1.8V/3.3V level adapter.",
        pinout_hint="Jumper on pins 1-2 (SPI mode). Align Pin 1 dot on the SOIC-8 clip with Pin 1 on the 25xx ZIF socket.",
        setup_hint="Works with flashrom (ch341a_spi) or built-in native Python CH341 driver.",
        options=[
            ProgrammerOptionSpec(
                key="prefer_native",
                label="Use built-in Python CH341 driver (skip flashrom)",
                default="false",
                type="boolean",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="xgecu_t48",
        name="XGecu T48 (TL866-3G)",
        vendor_group="XGecu",
        backend="minipro",
        interfaces=["SPI NOR", "SPI NAND", "Parallel NOR", "eMMC", "EEPROM", "MCU"],
        chip_required=True,
        voltage_note="T48 auto-regulates 1.8V–25V VCC/VPP safely based on the selected chip profile.",
        pinout_hint="Seat chip or SOIC-8 adapter at the top of the 40-pin ZIF socket with Pin 1 toward the lever (matches Xgpro/minipro diagram).",
        setup_hint="Install minipro CLI on the host (Linux/macOS/MSYS2/WSL) with T48 support enabled.",
        options=[
            ProgrammerOptionSpec(
                key="ignore_id",
                label="Ignore chip ID mismatch (-y)",
                default="false",
                type="boolean",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="xgecu_tl866",
        name="XGecu TL866II+ / TL866A / T56",
        vendor_group="XGecu",
        backend="minipro",
        interfaces=["SPI NOR", "Parallel NOR", "EEPROM", "MCU"],
        chip_required=True,
        voltage_note="Supports 1.8V SPI flash directly on TL866II+ / T56 without external voltage adapters.",
        pinout_hint="Place chip Pin 1 toward the ZIF lever and specify exact part + package (e.g. W25Q64BV@SOIC8).",
        setup_hint="Install minipro CLI on the host machine and add it to PATH.",
        options=[
            ProgrammerOptionSpec(
                key="ignore_id",
                label="Ignore chip ID mismatch (-y)",
                default="false",
                type="boolean",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="rpi_spi",
        name="Raspberry Pi / Linux SBC GPIO SPI",
        vendor_group="Single-Board Computer",
        backend="flashrom",
        interfaces=["SPI NOR (3.3V GPIO)"],
        chip_required=False,
        voltage_note="Raspberry Pi GPIO is strictly 3.3V. Power target board off before clipping, or hold target SoC in reset if reading in-circuit.",
        pinout_hint="Pin 24 (CE0)→CS, Pin 19 (MOSI)→DI, Pin 21 (MISO)→DO, Pin 23 (SCLK)→CLK, Pin 17 (3.3V)→VCC/WP/HOLD, Pin 25→GND.",
        setup_hint="Run 'sudo raspi-config' → Enable SPI, 'sudo apt install flashrom', then run firmwareguard-flash-bridge.py on the Pi and point Bridge URL to http://<pi-ip>:9998.",
        options=[
            ProgrammerOptionSpec(
                key="spi_device",
                label="Linux SPI Device",
                placeholder="/dev/spidev0.0",
                default="/dev/spidev0.0",
            ),
            ProgrammerOptionSpec(
                key="spi_speed_khz",
                label="SPI Clock (kHz)",
                placeholder="8000",
                default="8000",
                type="number",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="ft2232_spi",
        name="FTDI FT2232H / FT232H / Tigard",
        vendor_group="FTDI MPSSE",
        backend="flashrom",
        interfaces=["SPI NOR (High-Speed MPSSE)"],
        chip_required=False,
        voltage_note="Set Tigard / FT2232H VTGT switch to match target flash voltage (1.8V or 3.3V).",
        pinout_hint="ADBUS0=SCK, ADBUS1=MOSI(DI), ADBUS2=MISO(DO), ADBUS3=CS. Tie WP & HOLD to VCC.",
        setup_hint="Uses flashrom ft2232_spi backend (type=2232H, 4232H, 232H, or tigard).",
        options=[
            ProgrammerOptionSpec(
                key="ftdi_type",
                label="FTDI Model",
                placeholder="2232H (or 232H, tigard)",
                default="2232H",
            ),
            ProgrammerOptionSpec(
                key="ftdi_port",
                label="Channel Port",
                placeholder="A or B",
                default="A",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="ch347_spi",
        name="WCH CH347 (High-Speed SPI)",
        vendor_group="WCH CH347",
        backend="flashrom",
        interfaces=["SPI NOR (up to 60 MHz)"],
        chip_required=False,
        voltage_note="Native 3.3V logic — significantly faster than CH341A/B for 16–64 MB chips.",
        pinout_hint="Connect CS0, SCK, MOSI, MISO, 3V3, GND to the SPI flash pins.",
        setup_hint="Requires flashrom 1.4+ with ch347_spi support.",
    ),
    ProgrammerPresetResponse(
        id="buspirate_spi",
        name="Bus Pirate (v3 / v4 / v5)",
        vendor_group="Serial / Multi-Protocol",
        backend="flashrom",
        interfaces=["SPI NOR (3.3V)"],
        chip_required=False,
        voltage_note="Use 3.3V pull-ups / VCC. Lower SPI speed to 1M if clip wires are long.",
        pinout_hint="CS→Pin1, MISO→Pin2, GND→Pin4, MOSI→Pin5, CLK→Pin6, 3V3→Pin8/WP/HOLD.",
        setup_hint="Uses flashrom buspirate_spi over serial COM/ttyUSB port.",
        options=[
            ProgrammerOptionSpec(
                key="serial_port",
                label="Serial Device / COM Port",
                placeholder="COM4 or /dev/ttyUSB0",
                default="/dev/ttyUSB0",
            ),
            ProgrammerOptionSpec(
                key="spi_speed",
                label="SPI Speed",
                placeholder="2M (30k, 125k, 250k, 1M, 2M, 4M, 8M)",
                default="2M",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="serprog",
        name="Arduino / Raspberry Pi Pico (Serprog)",
        vendor_group="DIY / Open Source",
        backend="flashrom",
        interfaces=["SPI NOR"],
        chip_required=False,
        voltage_note="RP2040 (Pico) is native 3.3V; 5V Arduino Uno/Nano requires a level shifter!",
        pinout_hint="Flash pico-serprog UF2 onto a Raspberry Pi Pico and connect GP2(SCK), GP3(MOSI), GP4(MISO), GP5(CS).",
        setup_hint="Uses flashrom serprog:dev=<port>:<baud>.",
        options=[
            ProgrammerOptionSpec(
                key="serial_port",
                label="Serial Device / COM Port",
                placeholder="COM5 or /dev/ttyACM0",
                default="/dev/ttyACM0",
            ),
            ProgrammerOptionSpec(
                key="baudrate",
                label="Baud Rate",
                placeholder="2000000",
                default="2000000",
                type="number",
            ),
        ],
    ),
    ProgrammerPresetResponse(
        id="dediprog",
        name="Dediprog SF100 / SF600",
        vendor_group="Professional",
        backend="flashrom",
        interfaces=["SPI NOR (1.8V / 3.3V)"],
        chip_required=False,
        voltage_note="Supports 1.8V and 3.3V SPI flash cleanly with fast USB throughput.",
        pinout_hint="Use the 8-pin ISP header or SOIC-8 test clip cable.",
        setup_hint="Uses flashrom -p dediprog.",
    ),
    ProgrammerPresetResponse(
        id="stlinkv3_spi",
        name="ST-Link V3 (SPI Bridge)",
        vendor_group="STMicroelectronics",
        backend="flashrom",
        interfaces=["SPI NOR"],
        chip_required=False,
        voltage_note="Connect T_VCC to target 3.3V reference so ST-Link matches target I/O voltage.",
        pinout_hint="Use CN9 bridge header SPI_SCK, SPI_MOSI, SPI_MISO, SPI_NSS.",
        setup_hint="Uses flashrom -p stlinkv3_spi.",
    ),
    ProgrammerPresetResponse(
        id="custom_flashrom",
        name="Custom flashrom Programmer",
        vendor_group="Custom",
        backend="flashrom",
        interfaces=["Any flashrom -p target"],
        chip_required=False,
        voltage_note="Verify target voltage compatibility for your custom programmer.",
        pinout_hint="Pass any valid flashrom -p string (e.g. pickit2_spi, pony_spi, dirtyjtag_spi, jlink_spi).",
        setup_hint="Runs flashrom -p <custom_programmer> on the bridge host.",
        options=[
            ProgrammerOptionSpec(
                key="custom_programmer",
                label="flashrom -p argument",
                placeholder="dirtyjtag_spi or linux_spi:dev=/dev/spidev1.0,spispeed=4000",
                default="",
            ),
        ],
    ),
]


_BLOCKED_INTERNAL_HOSTS: frozenset[str] = frozenset({
    "postgres",
    "redis",
    "backend",
    "frontend",
    "firmwareguard-postgres",
    "firmwareguard-redis",
    "firmwareguard-backend-1",
    "firmwareguard-frontend",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
})

_TAILSCALE_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_IPV6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_IPV4_LINK_LOCAL = ipaddress.ip_network("169.254.0.0/16")


def _parse_allowed_bridge_hosts(raw: str) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Parse comma-separated FLASH_BRIDGE_ALLOWED_HOSTS into hostnames and IP/CIDR networks."""
    hosts: set[str] = set()
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in (raw or "").split(","):
        entry = item.strip().lower()
        if not entry:
            continue
        # Strip optional scheme/port if a user pasted a host:port
        if "://" in entry:
            parsed = urlparse(entry)
            entry = (parsed.hostname or "").lower()
        elif ":" in entry and "/" not in entry and entry.count(":") == 1:
            entry = entry.split(":", 1)[0]
        if not entry:
            continue
        try:
            if "/" in entry:
                nets.append(ipaddress.ip_network(entry, strict=False))
            else:
                ip = ipaddress.ip_address(entry)
                nets.append(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False))
        except ValueError:
            hosts.add(entry)
    return hosts, nets


def _host_in_allowlist(
    host: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    allowed_hosts: set[str],
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if host in allowed_hosts:
        return True
    for pattern in allowed_hosts:
        if pattern.startswith("*.") and host.endswith(pattern[1:]) and len(host) > len(pattern) - 1:
            return True
    if ip_obj is not None:
        return any(ip_obj in net for net in allowed_nets)
    return False


def _resolve_bridge_target(override_url: str | None = None) -> tuple[str, bool]:
    """Resolve and strictly validate a Flash Bridge base URL and whether to send X-Bridge-Token.

    Returns ``(base_url, send_token)``.
    Allows default configured bridge, ``host.docker.internal``, loopback, RFC 1918 LAN,
    Tailscale CGNAT (100.64.0.0/10, fd7a:115c:a1e0::/48, *.ts.net), and entries in
    ``FLASH_BRIDGE_ALLOWED_HOSTS``. Blocks cloud metadata (169.254.0.0/16), internal Docker
    service names, non-empty URL paths/queries/fragments/userinfo, and arbitrary public hosts.
    Only transmits ``X-Bridge-Token`` to the configured default bridge or hosts explicitly
    listed in ``FLASH_BRIDGE_ALLOWED_HOSTS``.
    """
    settings = get_settings()
    default_host = (settings.flash_bridge_host or "host.docker.internal").strip().lower()
    default_port = int(settings.flash_bridge_port)
    default_url = f"http://{default_host}:{default_port}"

    if not override_url or not override_url.strip():
        return default_url, True

    candidate = override_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parsed = urlparse(candidate)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid bridge URL — expected http://<host>:<port>")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid bridge URL — userinfo credentials are not permitted")
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Invalid bridge URL — paths, query parameters, and fragments are not permitted")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid bridge URL — port must be between 1 and 65535") from exc

    host = parsed.hostname.lower().rstrip(".")
    effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)

    allowed_hosts, allowed_nets = _parse_allowed_bridge_hosts(
        str(getattr(settings, "flash_bridge_allowed_hosts", "") or "")
    )

    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    explicitly_allowed = _host_in_allowlist(host, ip_obj, allowed_hosts, allowed_nets)
    matches_default_host = host == default_host
    matches_default = matches_default_host and effective_port == default_port

    if not explicitly_allowed and not matches_default_host:
        if host in _BLOCKED_INTERNAL_HOSTS:
            raise ValueError(f"Bridge URL host '{host}' is blocked (internal service)")

        if ip_obj is not None:
            if (
                ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
                or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _IPV4_LINK_LOCAL)
            ):
                raise ValueError(f"Bridge URL IP '{host}' is blocked (link-local/metadata/special range)")

            is_tailscale = (
                (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _TAILSCALE_IPV4_NET)
                or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _TAILSCALE_IPV6_NET)
            )
            is_private_or_loopback = ip_obj.is_private or ip_obj.is_loopback
            if not (is_private_or_loopback or is_tailscale):
                raise ValueError(
                    f"Bridge URL IP '{host}' is not allowed. Use a local/LAN/Tailscale IP or "
                    "add it to FLASH_BRIDGE_ALLOWED_HOSTS."
                )
        else:
            is_local_or_tailscale_name = (
                host in ("localhost", "host.docker.internal")
                or host.endswith(".ts.net")
                or host.endswith(".local")
                or host.endswith(".lan")
                or host.endswith(".home.arpa")
            )
            if not is_local_or_tailscale_name:
                raise ValueError(
                    f"Bridge URL host '{host}' is not allowed. Use host.docker.internal, "
                    "a LAN/Tailscale host, or add it to FLASH_BRIDGE_ALLOWED_HOSTS."
                )

    formatted_host = f"[{host}]" if (ip_obj is not None and ip_obj.version == 6) else host
    canonical = f"{parsed.scheme}://{formatted_host}:{port}" if port is not None else f"{parsed.scheme}://{formatted_host}"
    send_token = matches_default or explicitly_allowed
    return canonical, send_token


def resolve_bridge_url(override_url: str | None = None) -> str:
    """Resolve and validate the target Hardware Flash Bridge base URL."""
    url, _ = _resolve_bridge_target(override_url)
    return url


def _bridge_headers(*, send_token: bool = True) -> dict[str, str]:
    if not send_token:
        return {}
    token = get_settings().flash_bridge_token
    return {"X-Bridge-Token": token} if token else {}


class HardwareFlashService:
    """Async client for FirmwareGuard Hardware Flash Bridge + firmware importer."""

    def __init__(self, db: AsyncSession | None = None) -> None:
        self.db = db
        self.settings = get_settings()

    async def get_status(self, bridge_url: str | None = None) -> HardwareBridgeStatusResponse:
        url, send_token = _resolve_bridge_target(bridge_url)
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.get(f"{url}/health", headers=_bridge_headers(send_token=send_token))
                resp.raise_for_status()
                data = resp.json()
            tools_raw = data.get("tools") or {}
            return HardwareBridgeStatusResponse(
                online=True,
                bridge_url=url,
                version=data.get("version"),
                os=data.get("os"),
                arch=data.get("arch"),
                hostname=data.get("hostname"),
                tools=BridgeToolsInfo(
                    flashrom=tools_raw.get("flashrom"),
                    minipro=tools_raw.get("minipro"),
                    ch341_dll=tools_raw.get("ch341_dll"),
                    pyusb=bool(tools_raw.get("pyusb", False)),
                ),
                usb_devices=[
                    UsbDeviceInfo(
                        name=d.get("name", ""),
                        hint=d.get("hint", ""),
                        status=d.get("status", ""),
                        instance_id=d.get("instance_id", ""),
                    )
                    for d in (data.get("usb_devices") or [])
                ],
                programmers=PROGRAMMER_PRESETS,
            )
        except Exception as exc:
            return HardwareBridgeStatusResponse(
                online=False,
                bridge_url=url,
                error=f"Cannot reach Hardware Flash Bridge at {url}: {exc}",
                programmers=PROGRAMMER_PRESETS,
            )

    async def stop_bridge(self, bridge_url: str | None = None) -> dict[str, bool]:
        url, send_token = _resolve_bridge_target(bridge_url)
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.post(
                    f"{url}/shutdown", json={}, headers=_bridge_headers(send_token=send_token)
                )
        except httpx.RequestError as exc:
            raise ConnectionError(f"Hardware Flash Bridge unreachable at {url}: {exc}") from exc
        if resp.status_code >= 400:
            raise ValueError(self._extract_error(resp))
        return {"stopping": True}

    async def probe_chip(
        self,
        programmer: str,
        chip: str = "",
        options: dict[str, Any] | None = None,
        bridge_url: str | None = None,
    ) -> ChipProbeResponse:
        url, send_token = _resolve_bridge_target(bridge_url)
        try:
            async with httpx.AsyncClient(timeout=50.0, follow_redirects=False) as client:
                resp = await client.post(
                    f"{url}/probe",
                    json={"programmer": programmer, "chip": chip, "options": options or {}},
                    headers=_bridge_headers(send_token=send_token),
                )
        except httpx.RequestError as exc:
            raise ConnectionError(f"Hardware Flash Bridge unreachable at {url}: {exc}") from exc

        if resp.status_code >= 400:
            detail = self._extract_error(resp)
            raise ValueError(detail)

        data = resp.json()
        return ChipProbeResponse(
            detected=bool(data.get("detected", False)),
            chip_name=data.get("chip_name"),
            manufacturer=data.get("manufacturer"),
            jedec_id=data.get("jedec_id"),
            size_bytes=int(data.get("size_bytes") or 0),
            backend_used=str(data.get("backend_used") or ""),
            candidates=list(data.get("candidates") or []),
            raw_output=str(data.get("raw_output") or ""),
        )

    async def start_dump(
        self,
        programmer: str,
        chip: str = "",
        verify_double_read: bool = True,
        options: dict[str, Any] | None = None,
        bridge_url: str | None = None,
    ) -> FlashDumpJobResponse:
        url, send_token = _resolve_bridge_target(bridge_url)
        try:
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
                resp = await client.post(
                    f"{url}/dump",
                    json={
                        "programmer": programmer,
                        "chip": chip,
                        "verify_double_read": verify_double_read,
                        "options": options or {},
                    },
                    headers=_bridge_headers(send_token=send_token),
                )
        except httpx.RequestError as exc:
            raise ConnectionError(f"Hardware Flash Bridge unreachable at {url}: {exc}") from exc

        if resp.status_code >= 400:
            raise ValueError(self._extract_error(resp))

        return FlashDumpJobResponse.model_validate(resp.json())

    async def get_job(self, job_id: str, bridge_url: str | None = None) -> FlashDumpJobResponse:
        url, send_token = _resolve_bridge_target(bridge_url)
        if not re.match(r"^[a-f0-9]+$", job_id):
            raise ValueError("Invalid job ID")
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.get(
                    f"{url}/jobs/{job_id}", headers=_bridge_headers(send_token=send_token)
                )
        except httpx.RequestError as exc:
            raise ConnectionError(f"Hardware Flash Bridge unreachable at {url}: {exc}") from exc

        if resp.status_code == 404:
            raise LookupError("Hardware dump job not found on bridge")
        if resp.status_code >= 400:
            raise ValueError(self._extract_error(resp))
        return FlashDumpJobResponse.model_validate(resp.json())

    async def cancel_job(self, job_id: str, bridge_url: str | None = None) -> FlashDumpJobResponse:
        url, send_token = _resolve_bridge_target(bridge_url)
        if not re.match(r"^[a-f0-9]+$", job_id):
            raise ValueError("Invalid job ID")
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.post(
                    f"{url}/jobs/{job_id}/cancel",
                    json={},
                    headers=_bridge_headers(send_token=send_token),
                )
        except httpx.RequestError as exc:
            raise ConnectionError(f"Hardware Flash Bridge unreachable at {url}: {exc}") from exc
        if resp.status_code >= 400:
            raise ValueError(self._extract_error(resp))
        return FlashDumpJobResponse.model_validate(resp.json())

    async def delete_job(self, job_id: str, bridge_url: str | None = None) -> bool:
        """Best-effort cleanup of a completed/imported dump job on the bridge."""
        url, send_token = _resolve_bridge_target(bridge_url)
        if not re.match(r"^[a-f0-9]+$", job_id):
            return False
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.delete(
                    f"{url}/jobs/{job_id}", headers=_bridge_headers(send_token=send_token)
                )
                return resp.status_code < 400
        except Exception as exc:
            logger.debug("Best-effort cleanup of bridge job %s failed: %s", job_id, exc)
            return False

    async def import_job_dump(
        self,
        project_id: uuid.UUID,
        job_id: str,
        *,
        bridge_url: str | None = None,
        filename: str | None = None,
        version_label: str | None = None,
    ) -> Firmware:
        """Stream a completed hardware flash dump from the bridge into FirmwareGuard storage & DB."""
        if self.db is None:
            raise RuntimeError("Database session required for firmware import")

        job = await self.get_job(job_id, bridge_url=bridge_url)
        if job.status != "completed":
            raise ValueError(f"Dump job is not completed yet (status: {job.status})")

        url, send_token = _resolve_bridge_target(bridge_url)
        firmware_id = uuid.uuid4()
        firmware_dir = os.path.join(
            self.settings.storage_root,
            "projects",
            str(project_id),
            "firmware",
            str(firmware_id),
        )
        os.makedirs(firmware_dir, exist_ok=True)

        chip_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", job.chip or job.programmer).strip("_") or "flash"
        raw_filename = filename or f"{chip_slug}_dump.bin"
        if not raw_filename.endswith(".bin"):
            raw_filename = f"{raw_filename}.bin"
        safe_filename = _sanitize_filename(raw_filename)
        storage_path = os.path.join(firmware_dir, safe_filename)

        max_bytes = self.settings.max_upload_size_mb * 1024 * 1024
        hasher = hashlib.sha256()
        file_size = 0

        try:
            async with httpx.AsyncClient(timeout=300.0, follow_redirects=False) as client:
                async with client.stream(
                    "GET",
                    f"{url}/jobs/{job_id}/download",
                    headers=_bridge_headers(send_token=send_token),
                ) as resp:
                    if resp.status_code >= 400:
                        raise ValueError(f"Bridge download failed ({resp.status_code})")
                    async with aiofiles.open(storage_path, "wb") as out_file:
                        async for chunk in resp.aiter_bytes(65536):
                            file_size += len(chunk)
                            if file_size > max_bytes:
                                raise ValueError(
                                    f"Dump exceeds max upload limit of {self.settings.max_upload_size_mb} MB"
                                )
                            hasher.update(chunk)
                            await out_file.write(chunk)
        except Exception:
            shutil.rmtree(firmware_dir, ignore_errors=True)
            raise

        digest = hasher.hexdigest()
        if job.sha256 and digest != job.sha256:
            shutil.rmtree(firmware_dir, ignore_errors=True)
            raise ValueError(
                f"Transfer SHA-256 mismatch (bridge={job.sha256[:12]} vs received={digest[:12]})"
            )

        firmware = Firmware(
            id=firmware_id,
            project_id=project_id,
            original_filename=safe_filename,
            sha256=digest,
            file_size=file_size,
            storage_path=storage_path,
            version_label=version_label or f"{job.programmer}:{job.chip or 'dump'}",
        )
        self.db.add(firmware)
        await self.db.flush()
        return firmware

    @staticmethod
    def _extract_error(resp: httpx.Response) -> str:
        try:
            body = resp.json()
            if isinstance(body, dict) and body.get("detail"):
                return str(body["detail"])
        except Exception:
            pass
        return resp.text.strip() or f"Bridge error (HTTP {resp.status_code})"

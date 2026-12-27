#!/usr/bin/env python3
"""FirmwareGuard Hardware Flash Bridge — universal host-side flash extraction server.

Bridges USB/GPIO flash programmers attached to a Windows/Linux/macOS PC or Raspberry Pi
to the FirmwareGuard Docker backend over HTTP+JSON.

Supported hardware backends:
  1. flashrom      — CH341A/CH341B, Raspberry Pi GPIO SPI (linux_spi), FTDI FT2232H/Tigard,
                     Bus Pirate, CH347, Dediprog SF100/600, ST-Link V3, Serprog, Pickit2, etc.
  2. minipro       — XGecu T48, TL866II+, TL866A/CS, T56 (SPI NOR, parallel NOR, EEPROM, MCU)
  3. ch341_native  — Built-in pure-Python SPI NOR reader for CH341A & CH341B (VID 1A86:5512)
                     via Windows WCH CH341DLL (zero Zadig needed) OR pyusb/libusb (WinUSB/Linux)

Usage:
    python scripts/firmwareguard-flash-bridge.py --bind 0.0.0.0 --port 9998
    # On a Raspberry Pi:
    python3 firmwareguard-flash-bridge.py --bind 0.0.0.0 --port 9998
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

VERSION = "1.2.0"

MAX_JSON_BODY_BYTES = 64 * 1024  # 64 KiB cap on HTTP JSON request bodies
MAX_FLASH_SIZE_BYTES = 256 * 1024 * 1024  # 256 MiB cap on user-supplied size_bytes
JOB_TTL_SECONDS = 1800.0  # 30 minutes retention for finished jobs
MAX_RETAINED_JOBS = 20

# Explicitly allowlisted external SPI/flashrom programmer prefixes for custom_flashrom.
# Blocks 'dummy' (arbitrary host file read/write via image=...) and 'internal' (host BIOS/UEFI SPI).
SAFE_CUSTOM_FLASHROM_PROGRAMMERS: frozenset[str] = frozenset({
    "ch341a_spi",
    "ch347_spi",
    "linux_spi",
    "ft2232_spi",
    "buspirate_spi",
    "serprog",
    "dediprog",
    "stlinkv3_spi",
    "pickit2_spi",
    "pony_spi",
    "dirtyjtag_spi",
    "jlink_spi",
    "raiden_debug_spi",
    "usbblaster_spi",
    "digilent_spi",
    "developerbox_spi",
    "ni845x_spi",
    "spidriver",
})

_SERIAL_PORT_RE = re.compile(
    r"^(?:"
    r"/dev/(?:tty(?:USB|ACM|S|AMA|O|THS)\d+|(?:cu|tty)\.[A-Za-z0-9._-]+|serial/by-(?:id|path)/[A-Za-z0-9._:@+-]+)"
    r"|(?:\\\\\.\\)?COM(?:[1-9]\d{0,2})"
    r")$",
    re.IGNORECASE,
)

_TAILSCALE_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_IPV6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")

_JEDEC_EXTENDED_CAPACITIES: dict[int, int] = {
    0x20: 64 * 1024 * 1024,   # 512 Mbit (e.g. W25Q512, MX25L51245G, GD25Q512, N25Q512A)
    0x21: 128 * 1024 * 1024,  # 1 Gbit
    0x22: 256 * 1024 * 1024,  # 2 Gbit
}


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def _load_env_token(var_name: str = "FLASH_BRIDGE_TOKEN") -> str:
    """Load bridge token from environment or project root ../.env if present."""
    env_val = os.environ.get(var_name, "").strip()
    if env_val:
        return env_val
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.is_file():
        return ""
    try:
        for raw_line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == var_name:
                val = v.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                return val.strip()
    except OSError:
        pass
    return ""

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("firmwareguard.flash_bridge")

# ── JEDEC SPI NOR Flash Lookup Tables ────────────────────────────────────────

JEDEC_MANUFACTURERS: dict[int, str] = {
    0xEF: "Winbond",
    0xC2: "Macronix",
    0xC8: "GigaDevice",
    0x01: "Spansion / Infineon",
    0x20: "Micron / ST / XMC",
    0xBF: "Microchip / SST",
    0x1C: "EON",
    0x9D: "ISSI",
    0x1F: "Atmel / Adesto",
    0x37: "AMIC",
    0x8C: "ESMT",
    0x68: "BoyaMicro",
    0x5E: "ZBit",
    0x85: "Puya",
    0xE0: "BergMicro",
    0xA1: "Fudan Micro",
    0x0B: "XTX",
}

JEDEC_KNOWN_CHIPS: dict[tuple[int, int, int], tuple[str, int]] = {
    # Winbond
    (0xEF, 0x40, 0x14): ("W25Q80", 1 * 1024 * 1024),
    (0xEF, 0x40, 0x15): ("W25Q16", 2 * 1024 * 1024),
    (0xEF, 0x40, 0x16): ("W25Q32", 4 * 1024 * 1024),
    (0xEF, 0x40, 0x17): ("W25Q64", 8 * 1024 * 1024),
    (0xEF, 0x40, 0x18): ("W25Q128", 16 * 1024 * 1024),
    (0xEF, 0x40, 0x19): ("W25Q256", 32 * 1024 * 1024),
    (0xEF, 0x40, 0x20): ("W25Q512", 64 * 1024 * 1024),
    (0xEF, 0x70, 0x17): ("W25Q64JV-IM", 8 * 1024 * 1024),
    (0xEF, 0x70, 0x18): ("W25Q128JV-IM", 16 * 1024 * 1024),
    (0xEF, 0x70, 0x19): ("W25Q256JV-IM", 32 * 1024 * 1024),
    (0xEF, 0x60, 0x17): ("W25Q64FW (1.8V)", 8 * 1024 * 1024),
    (0xEF, 0x60, 0x18): ("W25Q128FW (1.8V)", 16 * 1024 * 1024),
    # Macronix
    (0xC2, 0x20, 0x15): ("MX25L1606E", 2 * 1024 * 1024),
    (0xC2, 0x20, 0x16): ("MX25L3206E", 4 * 1024 * 1024),
    (0xC2, 0x20, 0x17): ("MX25L6406E", 8 * 1024 * 1024),
    (0xC2, 0x20, 0x18): ("MX25L12835F", 16 * 1024 * 1024),
    (0xC2, 0x20, 0x19): ("MX25L25635F", 32 * 1024 * 1024),
    (0xC2, 0x25, 0x37): ("MX25U6435F (1.8V)", 8 * 1024 * 1024),
    (0xC2, 0x25, 0x38): ("MX25U12835F (1.8V)", 16 * 1024 * 1024),
    # GigaDevice
    (0xC8, 0x40, 0x15): ("GD25Q16", 2 * 1024 * 1024),
    (0xC8, 0x40, 0x16): ("GD25Q32", 4 * 1024 * 1024),
    (0xC8, 0x40, 0x17): ("GD25Q64", 8 * 1024 * 1024),
    (0xC8, 0x40, 0x18): ("GD25Q128", 16 * 1024 * 1024),
    (0xC8, 0x40, 0x19): ("GD25Q256", 32 * 1024 * 1024),
    (0xC8, 0x60, 0x17): ("GD25LQ64 (1.8V)", 8 * 1024 * 1024),
    (0xC8, 0x60, 0x18): ("GD25LQ128 (1.8V)", 16 * 1024 * 1024),
    # Spansion / Infineon (note: S25FL0xx uses 0x15=4MB, 0x16=8MB)
    (0x01, 0x02, 0x12): ("S25FL004A", 512 * 1024),
    (0x01, 0x02, 0x13): ("S25FL008A", 1 * 1024 * 1024),
    (0x01, 0x02, 0x14): ("S25FL016A", 2 * 1024 * 1024),
    (0x01, 0x02, 0x15): ("S25FL032P", 4 * 1024 * 1024),
    (0x01, 0x02, 0x16): ("S25FL064P", 8 * 1024 * 1024),
    (0x01, 0x20, 0x18): ("S25FL128S", 16 * 1024 * 1024),
    (0x01, 0x02, 0x19): ("S25FL256S", 32 * 1024 * 1024),
    (0x01, 0x40, 0x15): ("S25FL216K", 2 * 1024 * 1024),
    (0x01, 0x40, 0x16): ("S25FL132K", 4 * 1024 * 1024),
    (0x01, 0x40, 0x17): ("S25FL164K", 8 * 1024 * 1024),
    # Micron / XMC
    (0x20, 0xBA, 0x17): ("N25Q064A", 8 * 1024 * 1024),
    (0x20, 0xBA, 0x18): ("N25Q128A", 16 * 1024 * 1024),
    (0x20, 0xBA, 0x19): ("N25Q256A", 32 * 1024 * 1024),
    (0x20, 0x70, 0x17): ("XM25QH64A", 8 * 1024 * 1024),
    (0x20, 0x70, 0x18): ("XM25QH128A", 16 * 1024 * 1024),
    # EON
    (0x1C, 0x30, 0x16): ("EN25Q32", 4 * 1024 * 1024),
    (0x1C, 0x30, 0x17): ("EN25Q64", 8 * 1024 * 1024),
    (0x1C, 0x70, 0x17): ("EN25QH64", 8 * 1024 * 1024),
    (0x1C, 0x70, 0x18): ("EN25QH128", 16 * 1024 * 1024),
    # Boya / ZBit
    (0x68, 0x40, 0x17): ("BY25Q64", 8 * 1024 * 1024),
    (0x68, 0x40, 0x18): ("BY25Q128", 16 * 1024 * 1024),
    (0x5E, 0x40, 0x17): ("ZB25VQ64", 8 * 1024 * 1024),
    (0x5E, 0x40, 0x18): ("ZB25VQ128", 16 * 1024 * 1024),
}

# Compatible chip variants sharing the same 3-byte JEDEC ID (shown as clickable choices in UI)
JEDEC_CANDIDATES: dict[tuple[int, int, int], list[str]] = {
    (0x01, 0x02, 0x15): ["S25FL032P", "S25FL032A"],
    (0x01, 0x02, 0x16): ["S25FL064P", "S25FL064A"],
    (0x01, 0x20, 0x18): ["S25FL128S", "S25FL128P"],
    (0xEF, 0x40, 0x16): ["W25Q32JV", "W25Q32FV", "W25Q32BV"],
    (0xEF, 0x40, 0x17): ["W25Q64JV", "W25Q64FV", "W25Q64BV"],
    (0xEF, 0x40, 0x18): ["W25Q128JV", "W25Q128FV", "W25Q128BV"],
    (0xC8, 0x40, 0x17): ["GD25Q64C", "GD25Q64B"],
    (0xC8, 0x40, 0x18): ["GD25Q128C", "GD25Q128B"],
}

# Bit-reversal lookup table required for CH341 SPI hardware (LSB-first USB shift register)
_BITREV = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))


def decode_jedec_id(jedec: bytes) -> dict[str, Any]:
    """Decode a 3-byte JEDEC RDID (0x9F) response into manufacturer, chip name, and capacity."""
    if len(jedec) < 3:
        raise ValueError("Incomplete JEDEC ID response")
    mfr, mem_type, cap = jedec[0], jedec[1], jedec[2]
    if (mfr, mem_type, cap) in ((0x00, 0x00, 0x00), (0xFF, 0xFF, 0xFF)):
        raise RuntimeError(
            f"No SPI flash chip responded (JEDEC ID 0x{mfr:02X}{mem_type:02X}{cap:02X}). "
            "Check SOIC-8 clip alignment, Pin 1 orientation, and 3.3V power."
        )

    manufacturer = JEDEC_MANUFACTURERS.get(mfr, f"Unknown (0x{mfr:02X})")
    if (mfr, mem_type, cap) in JEDEC_KNOWN_CHIPS:
        chip_name, size_bytes = JEDEC_KNOWN_CHIPS[(mfr, mem_type, cap)]
    else:
        # Standard JEDEC capacity encoding:
        #   0x10..0x19 -> 2^cap bytes (64KB .. 32MB)
        #   0x20..0x22 -> BCD-like 512Mb (64MB), 1Gb (128MB), 2Gb (256MB)
        if cap in _JEDEC_EXTENDED_CAPACITIES:
            size_bytes = _JEDEC_EXTENDED_CAPACITIES[cap]
        elif 0x10 <= cap <= 0x19:
            size_bytes = 1 << cap
        else:
            size_bytes = 0
        size_mb = f"{size_bytes // (1024 * 1024)}MB" if size_bytes >= 1024 * 1024 else f"{size_bytes // 1024}KB"
        chip_name = f"{manufacturer} SPI-NOR ({size_mb}, 0x{mfr:02X}{mem_type:02X}{cap:02X})"

    candidates = JEDEC_CANDIDATES.get((mfr, mem_type, cap), [chip_name])
    return {
        "jedec_id": f"0x{mfr:02X}{mem_type:02X}{cap:02X}",
        "manufacturer": manufacturer,
        "chip_name": chip_name,
        "size_bytes": size_bytes,
        "candidates": candidates,
    }


# ── Native CH341A / CH341B Driver (Windows WCH DLL or pyusb/libusb) ──────────

def _find_ch341_dll() -> str | None:
    if platform.system() != "Windows":
        return None
    is_64 = sys.maxsize > 2**32
    # Match DLL bitness strictly so a 32-bit DLL never shadows System32\CH341DLLA64.DLL.
    # Never search Path.cwd() to avoid DLL hijacking when launched from writable directories.
    if is_64:
        candidates = ["CH341DLLA64.DLL", "CH341DLL64.DLL"]
        sys_dirs = [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"]
    else:
        candidates = ["CH341DLL.DLL"]
        sys_dirs = [
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64",
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32",
        ]
    search_dirs = [Path(__file__).resolve().parent, *sys_dirs]
    for directory in search_dirs:
        for name in candidates:
            full = directory / name
            if not full.is_file():
                continue
            try:
                ctypes.WinDLL(str(full))
                return str(full)
            except OSError:
                continue
    return None


def _pyusb_available() -> bool:
    try:
        import usb.core  # noqa: F401
        return True
    except ImportError:
        return False


class CH341NativeDriver:
    """Pure-Python SPI NOR flash reader for CH341A & CH341B (VID 0x1A86, PID 0x5512).

    Automatically selects between:
      - Windows WCH official CH341DLL (zero Zadig driver replacement needed)
      - pyusb + libusb (WinUSB on Windows, native libusb on Linux/macOS)
    """

    VID = 0x1A86
    PID = 0x5512
    EP_OUT = 0x02
    EP_IN = 0x82
    CMD_UIO_STREAM = 0xAB
    CMD_SPI_STREAM = 0xA8
    CMD_UIO_STM_OUT = 0x80
    CMD_UIO_STM_DIR = 0x40
    CMD_UIO_STM_END = 0x20

    def __init__(self) -> None:
        self._mode: str | None = None
        self._dll: Any = None
        self._dev_index: int = 0
        self._usb_dev: Any = None

    def open(self) -> str:
        """Open CH341A/CH341B device. Returns active driver mode name."""
        dll_path = _find_ch341_dll()
        if dll_path:
            try:
                dll = ctypes.WinDLL(dll_path)
                dll.CH341OpenDevice.argtypes = [ctypes.c_ulong]
                dll.CH341OpenDevice.restype = ctypes.c_void_p
                dll.CH341CloseDevice.argtypes = [ctypes.c_ulong]
                dll.CH341SetStream.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
                dll.CH341SetStream.restype = ctypes.c_bool
                dll.CH341StreamSPI4.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
                dll.CH341StreamSPI4.restype = ctypes.c_bool

                handle = dll.CH341OpenDevice(self._dev_index)
                if handle and handle not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                    try:
                        # Mode 0x81: MSB-first (bit 7), single-bit SPI4, standard 100kHz clock
                        if not dll.CH341SetStream(self._dev_index, 0x81):
                            raise RuntimeError("CH341SetStream(0x81) failed")
                        # Prime CS0/SCK idle state & release chip from Deep Power-Down (0xAB).
                        # Without a priming transaction, the very first CH341StreamSPI4 call after
                        # CH341SetStream can return shifted zero bytes on WCH CH341DLLA64.DLL.
                        try:
                            prime = ctypes.create_string_buffer(bytes([0xAB, 0x00, 0x00, 0x00, 0x00]), 5)
                            dll.CH341StreamSPI4(self._dev_index, 0x80, 5, prime)
                        except Exception:
                            pass
                        self._dll = dll
                        self._mode = f"ch341_dll ({Path(dll_path).name})"
                        return self._mode
                    except Exception:
                        try:
                            dll.CH341CloseDevice(self._dev_index)
                        except Exception:
                            pass
                        raise
            except Exception as exc:
                logger.debug("CH341 DLL open failed: %s", exc)

        if _pyusb_available():
            import usb.core
            import usb.util

            backend = None
            try:
                import libusb_package
                backend = libusb_package.get_libusb1_backend()
            except ImportError:
                backend = None

            dev = usb.core.find(idVendor=self.VID, idProduct=self.PID, backend=backend)
            if dev is None:
                raise RuntimeError(
                    "CH341A / CH341B (USB 1A86:5512) not found. Make sure it is plugged in, "
                    "switched to Programmer/SPI mode (jumper on pins 1-2, not UART/Serial mode), "
                    "and has either the WCH CH341PAR driver or Zadig WinUSB installed."
                )
            try:
                if platform.system() != "Windows" and dev.is_kernel_driver_active(0):
                    dev.detach_kernel_driver(0)
            except Exception:
                pass
            dev.set_configuration()
            self._usb_dev = dev
            self._init_usb_pins()
            self._mode = "ch341_pyusb"
            return self._mode

        raise RuntimeError(
            "CH341A / CH341B native driver needs either: (1) flashrom on PATH, "
            "(2) Windows WCH CH341PAR driver (CH341DLLA64.DLL), or "
            "(3) 'pip install pyusb libusb-package' with Zadig WinUSB driver."
        )

    def close(self) -> None:
        if self._dll is not None:
            try:
                self._dll.CH341CloseDevice(self._dev_index)
            except Exception:
                pass
            self._dll = None
        if self._usb_dev is not None:
            try:
                import usb.util
                usb.util.dispose_resources(self._usb_dev)
            except Exception:
                pass
            self._usb_dev = None

    def _init_usb_pins(self) -> None:
        # Configure CH341 I2C/SPI stream speed (0xAA, 0x60 | 0x01 = 100kHz, 0x00)
        self._usb_dev.write(self.EP_OUT, bytes([0xAA, 0x61, 0x00]), timeout=2000)
        # Configure D0..D5 as outputs (CS0..2 high, DCK low, MOSI high)
        pkt = bytes([
            self.CMD_UIO_STREAM,
            self.CMD_UIO_STM_OUT | 0x37,
            self.CMD_UIO_STM_DIR | 0x3F,
            self.CMD_UIO_STM_END,
        ])
        self._usb_dev.write(self.EP_OUT, pkt, timeout=2000)

    def _set_cs(self, active: bool) -> None:
        val = 0x36 if active else 0x37  # D0 low = CS0 active
        pkt = bytes([self.CMD_UIO_STREAM, self.CMD_UIO_STM_OUT | val, self.CMD_UIO_STM_END])
        self._usb_dev.write(self.EP_OUT, pkt, timeout=2000)

    def spi_transfer(self, tx: bytes) -> bytes:
        """Perform full-duplex SPI transfer with CS0 asserted for the entire buffer."""
        if self._dll is not None:
            # On WCH CH341DLLA64.DLL + in-circuit SOIC-8 clips, even a ~1ms idle gap
            # (file I/O, OS scheduling, pass switch) can cause the next CH341StreamSPI4
            # call to clock out zeros. A 2-byte read-only RDSR (0x05) pulse immediately
            # before each transfer settles CS0/SCK with negligible (<0.2ms) overhead.
            wake = ctypes.create_string_buffer(bytes([0x05, 0x00]), 2)
            self._dll.CH341StreamSPI4(self._dev_index, 0x80, 2, wake)
            buf = ctypes.create_string_buffer(tx, len(tx))
            ok = self._dll.CH341StreamSPI4(self._dev_index, 0x80, len(tx), buf)
            if not ok:
                raise RuntimeError("CH341StreamSPI4 transfer failed")
            return buf.raw

        if self._usb_dev is not None:
            self._set_cs(True)
            out = bytearray()
            try:
                # CH341 bulk endpoint packet max 32 bytes => 1 cmd byte + up to 31 SPI bytes
                for i in range(0, len(tx), 31):
                    chunk = tx[i : i + 31]
                    rev = bytes(_BITREV[b] for b in chunk)
                    self._usb_dev.write(self.EP_OUT, bytes([self.CMD_SPI_STREAM]) + rev, timeout=2000)
                    rx = bytes(self._usb_dev.read(self.EP_IN, len(chunk), timeout=2000))
                    out.extend(_BITREV[b] for b in rx)
            finally:
                self._set_cs(False)
            return bytes(out)

        raise RuntimeError("CH341 device is not open")

    def read_jedec_id(self) -> dict[str, Any]:
        # Release from Deep Power-Down (0xAB) before querying JEDEC RDID (0x9F)
        try:
            self.spi_transfer(bytes([0xAB, 0x00, 0x00, 0x00, 0x00]))
        except Exception:
            pass
        resp = self.spi_transfer(bytes([0x9F, 0x00, 0x00, 0x00]))
        jedec = resp[1:4]
        # If WCH DLL returned all-zeros or all-FF at 100kHz (noisy clip), retry once at 20kHz
        if self._dll is not None and jedec in (b"\x00\x00\x00", b"\xff\xff\xff"):
            try:
                self._dll.CH341SetStream(self._dev_index, 0x80)
                self.spi_transfer(bytes([0xAB, 0x00, 0x00, 0x00, 0x00]))
                resp = self.spi_transfer(bytes([0x9F, 0x00, 0x00, 0x00]))
                jedec = resp[1:4]
            except Exception:
                pass
        return decode_jedec_id(jedec)

    def read_flash(
        self,
        total_bytes: int,
        out_path: str,
        progress_cb: Any = None,
        cancel_event: threading.Event | None = None,
    ) -> str:
        """Read entire SPI NOR chip to out_path and return SHA-256 hex digest."""
        use_4byte = total_bytes > 16 * 1024 * 1024
        use_en4b_mode = False
        if use_4byte:
            # Probe first 16 bytes with dedicated 4-byte READ (0x13); if uniform 0xFF/0x00,
            # fall back to EN4B (0xB7) + 4-byte 0x03 for older >16MB chips (e.g. W25Q256FV/N25Q256A).
            probe_13 = self.spi_transfer(bytes([0x13, 0, 0, 0, 0]) + (b"\x00" * 16))[5:21]
            if len(probe_13) == 16 and probe_13 in (b"\xff" * 16, b"\x00" * 16):
                self.spi_transfer(bytes([0xB7]))  # EN4B
                probe_03 = self.spi_transfer(bytes([0x03, 0, 0, 0, 0]) + (b"\x00" * 16))[5:21]
                if len(probe_03) == 16 and probe_03 not in (b"\xff" * 16, b"\x00" * 16):
                    use_en4b_mode = True
                else:
                    try:
                        self.spi_transfer(bytes([0xE9]))  # EX4B
                    except Exception:
                        pass

        # Keep total SPI transfer (cmd header + chunk) well under WCH CH341StreamSPI4 4096-byte buffer cap
        chunk_size = 2048
        hasher = hashlib.sha256()
        read_so_far = 0

        try:
            with open(out_path, "wb") as f:
                while read_so_far < total_bytes:
                    if cancel_event and cancel_event.is_set():
                        raise InterruptedError("Dump cancelled by user")
                    n = min(chunk_size, total_bytes - read_so_far)
                    if use_4byte:
                        opcode = 0x03 if use_en4b_mode else 0x13
                        cmd = bytes([
                            opcode,
                            (read_so_far >> 24) & 0xFF,
                            (read_so_far >> 16) & 0xFF,
                            (read_so_far >> 8) & 0xFF,
                            read_so_far & 0xFF,
                        ])
                        hdr_len = 5
                    else:
                        cmd = bytes([
                            0x03,
                            (read_so_far >> 16) & 0xFF,
                            (read_so_far >> 8) & 0xFF,
                            read_so_far & 0xFF,
                        ])
                        hdr_len = 4

                    rx = self.spi_transfer(cmd + (b"\x00" * n))
                    data = rx[hdr_len : hdr_len + n]
                    if len(data) != n:
                        raise RuntimeError(
                            f"Short SPI transfer at offset 0x{read_so_far:X}: expected {n} bytes, got {len(data)}"
                        )
                    f.write(data)
                    hasher.update(data)
                    read_so_far += len(data)
                    if progress_cb:
                        progress_cb(read_so_far, total_bytes)
        finally:
            if use_en4b_mode:
                try:
                    self.spi_transfer(bytes([0xE9]))  # EX4B: restore 3-byte address mode
                except Exception:
                    pass

        return hasher.hexdigest()


# ── Tool & USB Hardware Discovery ────────────────────────────────────────────

def detect_host_tools() -> dict[str, Any]:
    return {
        "flashrom": shutil.which("flashrom"),
        "minipro": shutil.which("minipro"),
        "ch341_dll": _find_ch341_dll(),
        "pyusb": _pyusb_available(),
    }


def _can_open_ch341_dll(dll_path: str | None = None) -> bool:
    """Return True if WCH CH341DLL is installed and can currently open device 0 (caller must hold hw_lock)."""
    if platform.system() != "Windows":
        return False
    path = dll_path or _find_ch341_dll()
    if not path:
        return False
    try:
        dll = ctypes.WinDLL(path)
        dll.CH341OpenDevice.argtypes = [ctypes.c_ulong]
        dll.CH341OpenDevice.restype = ctypes.c_void_p
        dll.CH341CloseDevice.argtypes = [ctypes.c_ulong]
        h = dll.CH341OpenDevice(0)
        if h and h not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            dll.CH341CloseDevice(0)
            return True
    except Exception:
        pass
    return False


def detect_usb_programmers(hw_lock: threading.Lock | None = None) -> list[dict[str, str]]:
    """Detect connected USB programmers or Linux /dev/spidev* devices."""
    devices: list[dict[str, str]] = []
    system = platform.system()

    # Fast path (<10ms): probe WCH CH341DLL directly if installed on Windows.
    # Guard with non-blocking hw_lock so GET /health NEVER calls CH341OpenDevice(0)/
    # CH341CloseDevice(0) while an active dump owns the in-process WCH DLL handle!
    if system == "Windows":
        dll_path = _find_ch341_dll()
        if dll_path:
            if hw_lock is not None and not hw_lock.acquire(blocking=False):
                devices.append({
                    "name": "CH341A / CH341B",
                    "hint": "CH341A / CH341B (WCH CH341PAR Driver — Busy / Active Operation)",
                    "status": "BUSY",
                    "instance_id": "USB\\VID_1A86&PID_5512",
                })
            else:
                try:
                    if _can_open_ch341_dll(dll_path):
                        devices.append({
                            "name": "CH341A / CH341B",
                            "hint": "CH341A / CH341B (WCH CH341PAR Driver — SPI Mode)",
                            "status": "OK",
                            "instance_id": "USB\\VID_1A86&PID_5512",
                        })
                finally:
                    if hw_lock is not None:
                        hw_lock.release()

    # Fast path (<10ms): use pyusb directly when available instead of spawning PowerShell
    if system == "Windows" and _pyusb_available():
        try:
            import usb.core

            backend = None
            try:
                import libusb_package
                backend = libusb_package.get_libusb1_backend()
            except ImportError:
                backend = None

            known_vids = {
                0x1A86: {
                    0x5512: ("CH341A / CH341B", "CH341A / CH341B (SPI Programmer Mode)"),
                    0x5523: ("CH341 UART", "CH341 in UART/Serial Mode (move jumper to SPI/Programmer mode!)"),
                    0x7523: ("CH340/341 UART", "CH341 in UART/Serial Mode (move jumper to SPI/Programmer mode!)"),
                    0x55DB: ("CH347 SPI", "CH347 High-Speed SPI Programmer"),
                    0x55DD: ("CH347 SPI", "CH347 High-Speed SPI Programmer"),
                },
                0xA466: {None: ("XGecu Programmer", "XGecu (T48 / TL866II+ / T56)")},
                0x0403: {None: ("FTDI USB", "FTDI (FT2232H / FT232H / Tigard / Bus Pirate)")},
                0x0483: {None: ("STMicroelectronics", "ST-Link / STM32 Programmer")},
                0x10C4: {None: ("Silicon Labs USB", "CP210x Serial / Serprog Bridge")},
                0x04D8: {None: ("Microchip USB", "PICkit2 / Microchip SPI Programmer")},
            }
            seen_ids = {d["instance_id"] for d in devices}
            for dev in usb.core.find(find_all=True, backend=backend) or []:
                vid = int(dev.idVendor)
                pid = int(dev.idProduct)
                if vid not in known_vids:
                    continue
                entry = known_vids[vid].get(pid) or known_vids[vid].get(None)
                if not entry:
                    continue
                inst_id = f"USB\\VID_{vid:04X}&PID_{pid:04X}"
                if inst_id in seen_ids:
                    continue
                name, hint = entry
                devices.append({
                    "name": name,
                    "hint": hint,
                    "status": "OK",
                    "instance_id": inst_id,
                })
                seen_ids.add(inst_id)
            if devices:
                return devices
        except Exception as exc:
            logger.debug("Fast pyusb scan failed, falling back to PowerShell: %s", exc)

    if system == "Windows":
        try:
            ps = (
                "Get-PnpDevice -PresentOnly | Where-Object { "
                "$_.InstanceId -match 'VID_1A86|VID_A466|VID_0403|VID_0483|VID_10C4|VID_04D8' "
                "} | Select-Object Status, Class, FriendlyName, InstanceId | ConvertTo-Json -Compress"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=6,
            )
            raw = res.stdout.strip()
            if raw:
                parsed = json.loads(raw)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    inst = str(item.get("InstanceId", ""))
                    name = str(item.get("FriendlyName") or "USB Programmer Device")
                    hint = "unknown"
                    inst_u = inst.upper()
                    if "VID_1A86&PID_5512" in inst_u:
                        hint = "CH341A / CH341B (SPI Programmer Mode)"
                    elif "VID_1A86&PID_5523" in inst_u or "VID_1A86&PID_7523" in inst_u:
                        hint = "CH341 in UART/Serial Mode (move jumper to SPI/Programmer mode!)"
                    elif "VID_1A86&PID_55DB" in inst_u or "VID_1A86&PID_55DD" in inst_u:
                        hint = "CH347 High-Speed SPI Programmer"
                    elif "VID_A466" in inst_u:
                        hint = "XGecu (T48 / TL866II+ / T56)"
                    elif "VID_0403" in inst_u:
                        hint = "FTDI (FT2232H / FT232H / Tigard / Bus Pirate)"
                    elif "VID_0483" in inst_u:
                        hint = "ST-Link / STM32 Programmer"
                    devices.append({
                        "name": name,
                        "hint": hint,
                        "status": str(item.get("Status", "")),
                        "instance_id": inst,
                    })
        except Exception as exc:
            logger.debug("Windows USB scan skipped: %s", exc)
    else:
        # Linux / Raspberry Pi: check /dev/spidev* and lsusb
        for spidev in sorted(Path("/dev").glob("spidev*")):
            devices.append({
                "name": str(spidev),
                "hint": "Raspberry Pi / Linux GPIO SPI Bus",
                "status": "OK",
                "instance_id": str(spidev),
            })
        if shutil.which("lsusb"):
            try:
                res = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5)
                for line in res.stdout.splitlines():
                    low = line.lower()
                    if any(v in low for v in ("1a86:5512", "1a86:55db", "a466:", "0403:6010", "0403:6014", "0483:")):
                        devices.append({
                            "name": line.strip(),
                            "hint": "USB Flash Programmer",
                            "status": "OK",
                            "instance_id": line.split()[5] if len(line.split()) >= 6 else line,
                        })
            except Exception:
                pass

    return devices


# ── Programmer Command Builder ───────────────────────────────────────────────

def _validate_serial_port(dev: str) -> str:
    cleaned = dev.strip()
    if not cleaned or ".." in cleaned or "\x00" in cleaned or not _SERIAL_PORT_RE.match(cleaned):
        raise ValueError(
            "Invalid serial port path (expected e.g. /dev/ttyUSB0, /dev/ttyACM0, COM4, or \\\\.\\COM10)"
        )
    return cleaned


def build_flashrom_programmer_arg(programmer: str, options: dict[str, Any]) -> str:
    """Translate a FirmwareGuard programmer preset ID into a safe flashrom -p argument."""
    if programmer in ("ch341a_spi", "ch341b"):
        return "ch341a_spi"
    if programmer == "rpi_spi":
        dev = str(options.get("spi_device") or "/dev/spidev0.0").strip()
        raw_speed = options.get("spi_speed_khz")
        speed = 8000 if raw_speed in (None, "") else int(raw_speed)
        if not re.match(r"^/dev/spidev\d+\.\d+$", dev):
            raise ValueError("Invalid Linux SPI device path (expected /dev/spidev0.0)")
        if not (1 <= speed <= 100000):
            raise ValueError("Invalid spi_speed_khz (must be between 1 and 100000)")
        return f"linux_spi:dev={dev},spispeed={speed}"
    if programmer == "ft2232_spi":
        model = str(options.get("ftdi_type") or "2232H").strip()
        port = str(options.get("ftdi_port") or "A").strip()
        if not re.match(r"^[A-Za-z0-9_-]+$", model) or not re.match(r"^[A-Da-d]$", port):
            raise ValueError("Invalid FTDI model or port")
        return f"ft2232_spi:type={model},port={port}"
    if programmer == "buspirate_spi":
        dev = _validate_serial_port(str(options.get("serial_port") or "/dev/ttyUSB0"))
        speed = str(options.get("spi_speed") or "2M").strip()
        if not re.match(r"^[1-9][0-9]*[kKmM]?$", speed):
            raise ValueError("Invalid Bus Pirate SPI speed")
        return f"buspirate_spi:dev={dev},spispeed={speed}"
    if programmer == "serprog":
        dev = _validate_serial_port(str(options.get("serial_port") or "/dev/ttyACM0"))
        raw_baud = options.get("baudrate")
        baud = 2000000 if raw_baud in (None, "") else int(raw_baud)
        if not (300 <= baud <= 12000000):
            raise ValueError("Invalid serprog baudrate (must be between 300 and 12000000)")
        return f"serprog:dev={dev}:{baud}"
    if programmer in ("dediprog", "stlinkv3_spi", "ch347_spi", "pickit2_spi"):
        return programmer
    if programmer == "custom_flashrom":
        custom = str(options.get("custom_programmer") or "").strip()
        if not custom or ".." in custom or not re.match(r"^[A-Za-z0-9_:=,./+-]+$", custom):
            raise ValueError("Invalid custom flashrom -p programmer argument")
        prog_name = custom.split(":", 1)[0].lower()
        if prog_name not in SAFE_CUSTOM_FLASHROM_PROGRAMMERS:
            raise ValueError(
                f"Programmer '{prog_name}' is not allowed in custom_flashrom "
                "(internal/dummy/host-bus programmers are blocked for host safety)."
            )
        # Validate dev= sub-option when linux_spi/buspirate_spi/serprog is used via custom_flashrom
        if ":" in custom:
            for part in custom.split(":", 1)[1].split(","):
                if part.lower().startswith("image="):
                    raise ValueError("'image=' option is not permitted in custom_flashrom")
                if part.lower().startswith("dev="):
                    dev_val = part.split("=", 1)[1]
                    if prog_name == "linux_spi":
                        if not re.match(r"^/dev/spidev\d+\.\d+$", dev_val):
                            raise ValueError("Invalid linux_spi dev= path (expected /dev/spidevX.Y)")
                    elif prog_name in ("buspirate_spi", "serprog"):
                        dev_only = dev_val.split(":", 1)[0]
                        _validate_serial_port(dev_only)
        return custom
    raise ValueError(f"Programmer '{programmer}' does not use flashrom")


def _validate_chip_name(chip: str) -> str:
    cleaned = chip.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("-") or cleaned.startswith("/") or ".." in cleaned or "\\" in cleaned:
        raise ValueError("Invalid chip name (leading '-'/'/' or path traversal is not allowed)")
    if not re.match(r"^[A-Za-z0-9_.@()+/\- ]+$", cleaned):
        raise ValueError("Invalid chip name characters")
    return cleaned


def _parse_flashrom_probe(output: str) -> dict[str, Any]:
    """Parse flashrom stdout for detected chip name and size."""
    chips: list[dict[str, Any]] = []
    # Example: Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch341a_spi.
    for m in re.finditer(
        r'Found\s+([^\n"]+?)flash chip\s+"([^"]+)"\s+\((\d+)\s*(kB|KB|MB|B)',
        output,
        re.IGNORECASE,
    ):
        vendor = m.group(1).strip()
        name = m.group(2).strip()
        num = int(m.group(3))
        unit = m.group(4).lower()
        mult = 1024 if unit == "kb" else (1024 * 1024 if unit == "mb" else 1)
        chips.append({"manufacturer": vendor, "chip_name": name, "size_bytes": num * mult})

    if not chips:
        return {"detected": False, "chip_name": None, "manufacturer": None, "size_bytes": 0, "candidates": []}

    primary = chips[0]
    return {
        "detected": True,
        "chip_name": primary["chip_name"],
        "manufacturer": primary["manufacturer"],
        "size_bytes": primary["size_bytes"],
        "candidates": [c["chip_name"] for c in chips],
    }


def _file_sha256_and_uniform(path: str) -> tuple[str, int | None]:
    """Compute SHA-256 hex digest and detect if the entire file is uniform 0x00 or 0xFF."""
    h = hashlib.sha256()
    first_byte: int | None = None
    uniform = True
    total = 0
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
            total += len(chunk)
            if uniform:
                if first_byte is None:
                    first_byte = chunk[0]
                if chunk.count(first_byte) != len(chunk):
                    uniform = False
    uniform_byte = first_byte if (uniform and total > 0 and first_byte in (0x00, 0xFF)) else None
    return h.hexdigest(), uniform_byte


def _file_sha256(path: str) -> str:
    digest, _ = _file_sha256_and_uniform(path)
    return digest


# ── Dump Job Manager ─────────────────────────────────────────────────────────

@dataclass
class DumpJob:
    job_id: str
    programmer: str
    chip: str
    backend: str
    status: str = "running"  # running | verifying | completed | error | cancelled
    phase: str = "Initializing programmer..."
    percent: float = 0.0
    bytes_read: int = 0
    total_bytes: int = 0
    sha256: str | None = None
    verified_match: bool | None = None
    output_path: str | None = None
    error: str | None = None
    logs: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    deleted: bool = False
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    active_proc: subprocess.Popen | None = field(default=None, repr=False)
    _log_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def log(self, msg: str) -> None:
        with self._log_lock:
            self.logs.append(msg)
            if len(self.logs) > 400:
                del self.logs[:-400]

    def to_dict(self) -> dict[str, Any]:
        with self._log_lock:
            logs_snapshot = "\n".join(self.logs)
        return {
            "job_id": self.job_id,
            "programmer": self.programmer,
            "chip": self.chip,
            "backend": self.backend,
            "status": self.status,
            "phase": self.phase,
            "percent": round(self.percent, 1),
            "bytes_read": self.bytes_read,
            "total_bytes": self.total_bytes,
            "sha256": self.sha256,
            "verified_match": self.verified_match,
            "output_size": os.path.getsize(self.output_path) if self.output_path and os.path.isfile(self.output_path) else 0,
            "error": self.error,
            "logs": logs_snapshot,
        }


class FlashBridgeManager:
    def __init__(self, work_dir: Path) -> None:
        self.work_dir = work_dir
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, DumpJob] = {}
        self._lock = threading.Lock()
        self._hw_lock = threading.Lock()

    def _prune_old_jobs(self) -> None:
        """Evict expired finished jobs and clean up their temporary directories."""
        now = time.time()
        to_remove: list[str] = []
        with self._lock:
            finished = [
                (jid, j)
                for jid, j in self._jobs.items()
                if j.status in ("completed", "error", "cancelled")
            ]
            for jid, j in finished:
                ref_ts = j.finished_at or j.created_at
                if (now - ref_ts) > JOB_TTL_SECONDS:
                    to_remove.append(jid)
            remaining_finished = [(jid, j) for jid, j in finished if jid not in to_remove]
            if len(remaining_finished) > MAX_RETAINED_JOBS:
                remaining_finished.sort(key=lambda item: item[1].finished_at or item[1].created_at)
                for jid, _ in remaining_finished[: len(remaining_finished) - MAX_RETAINED_JOBS]:
                    to_remove.append(jid)
            for jid in to_remove:
                self._jobs.pop(jid, None)

        for jid in to_remove:
            shutil.rmtree(self.work_dir / jid, ignore_errors=True)

    def _should_use_ch341_native(self, tools: dict[str, Any], opts: dict[str, Any]) -> bool:
        """Select ch341_native when requested, when flashrom is missing, or when WCH DLL actively owns device 0."""
        if _parse_bool(opts.get("prefer_native"), default=False):
            return True
        if not tools["flashrom"]:
            return True
        if tools["ch341_dll"] and _can_open_ch341_dll(tools["ch341_dll"]):
            return True
        return False

    def probe(self, programmer: str, chip: str = "", options: dict[str, Any] | None = None) -> dict[str, Any]:
        opts = options or {}
        chip = _validate_chip_name(chip)
        tools = detect_host_tools()

        with self._hw_lock:
            # XGecu T48 / TL866II+ / T56 -> minipro
            if programmer in ("xgecu_t48", "xgecu_tl866", "custom_minipro"):
                minipro = tools["minipro"]
                if not minipro:
                    raise RuntimeError(
                        "minipro CLI not found on PATH. Install minipro to use XGecu T48 / TL866II+ / T56."
                    )
                cmd = [minipro]
                if chip:
                    cmd += ["-p", chip, "-D"]
                else:
                    cmd += ["-a", "8"]  # Auto-detect 8-pin 25-series SPI flash
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                combined = (res.stdout + "\n" + res.stderr).strip()
                detected = res.returncode == 0
                found_chip = chip
                m = re.search(r"Chip ID:\s*(0x[0-9A-Fa-f]+)", combined)
                jedec = m.group(1) if m else None
                if not found_chip:
                    cm = re.search(r"Found\s+([A-Za-z0-9_@.-]+)", combined)
                    if cm:
                        found_chip = cm.group(1)
                return {
                    "detected": detected,
                    "chip_name": found_chip or None,
                    "manufacturer": "XGecu / minipro",
                    "jedec_id": jedec,
                    "size_bytes": 0,
                    "backend_used": "minipro",
                    "candidates": [found_chip] if found_chip else [],
                    "raw_output": combined,
                }

            # CH341A / CH341B: auto-select ch341_native when WCH CH341DLL actively opens device 0,
            # or when prefer_native is checked, or when flashrom isn't installed.
            if programmer in ("ch341b", "ch341a_spi") and self._should_use_ch341_native(tools, opts):
                driver = CH341NativeDriver()
                mode = driver.open()
                try:
                    info = driver.read_jedec_id()
                    candidates = info.get("candidates") or [info["chip_name"]]
                    return {
                        "detected": True,
                        "chip_name": info["chip_name"],
                        "manufacturer": info["manufacturer"],
                        "jedec_id": info["jedec_id"],
                        "size_bytes": info["size_bytes"],
                        "backend_used": mode,
                        "candidates": candidates,
                        "raw_output": (
                            f"[{mode}] JEDEC RDID: {info['jedec_id']}\n"
                            f"Manufacturer: {info['manufacturer']}\n"
                            f"Chip:         {info['chip_name']}\n"
                            f"Compatible:   {', '.join(candidates)}\n"
                            f"Capacity:     {info['size_bytes']:,} bytes"
                        ),
                    }
                finally:
                    driver.close()

            # Universal flashrom backend
            flashrom = tools["flashrom"]
            if not flashrom:
                raise RuntimeError(
                    f"flashrom not found on PATH for programmer '{programmer}'. "
                    "Install flashrom (Linux/Pi: 'sudo apt install flashrom'; Windows: download flashrom.exe and add to PATH)."
                )
            p_arg = build_flashrom_programmer_arg(programmer, opts)
            cmd = [flashrom, "-p", p_arg]
            if chip:
                cmd += ["-c", chip]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            combined = (res.stdout + "\n" + res.stderr).strip()
            parsed = _parse_flashrom_probe(combined)
            parsed["backend_used"] = "flashrom"
            parsed["jedec_id"] = None
            parsed["raw_output"] = combined
            return parsed

    def start_dump(
        self,
        programmer: str,
        chip: str = "",
        verify_double_read: bool = True,
        options: dict[str, Any] | None = None,
    ) -> DumpJob:
        self._prune_old_jobs()
        opts = options or {}
        chip = _validate_chip_name(chip)
        tools = detect_host_tools()

        if opts.get("size_bytes") is not None and str(opts.get("size_bytes")).strip() != "":
            req_size = int(opts["size_bytes"])
            if not (0 < req_size <= MAX_FLASH_SIZE_BYTES):
                raise ValueError(
                    f"Invalid size_bytes: must be between 1 and {MAX_FLASH_SIZE_BYTES} bytes (256 MiB)"
                )

        if programmer in ("xgecu_t48", "xgecu_tl866", "custom_minipro"):
            backend = "minipro"
            if not tools["minipro"]:
                raise RuntimeError("minipro CLI not found on PATH.")
            if not chip:
                raise ValueError("Specify exact chip model for XGecu / minipro (e.g. W25Q64BV@SOIC8)")
        elif programmer in ("ch341b", "ch341a_spi"):
            use_native = _parse_bool(opts.get("prefer_native"), default=False) or not tools["flashrom"]
            if not use_native and tools["ch341_dll"]:
                # Only probe WCH DLL if hardware lock is free; otherwise check inside dump thread
                if self._hw_lock.acquire(blocking=False):
                    try:
                        use_native = _can_open_ch341_dll(tools["ch341_dll"])
                    finally:
                        self._hw_lock.release()
                else:
                    use_native = True
            backend = "ch341_native" if use_native else "flashrom"
        else:
            backend = "flashrom"
            if not tools["flashrom"]:
                raise RuntimeError(f"flashrom not found on PATH for programmer '{programmer}'.")
            # Validate args eagerly before spawning thread
            build_flashrom_programmer_arg(programmer, opts)

        job_id = uuid.uuid4().hex[:12]
        job = DumpJob(job_id=job_id, programmer=programmer, chip=chip, backend=backend)
        with self._lock:
            self._jobs[job_id] = job

        thread = threading.Thread(
            target=self._run_dump_thread,
            args=(job, verify_double_read, opts),
            daemon=True,
        )
        thread.start()
        return job

    def _run_subprocess(self, job: DumpJob, cmd: list[str]) -> int:
        job.log(f"$ {' '.join(cmd)}")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        job.active_proc = proc
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                clean = line.rstrip()
                if clean:
                    job.log(clean)
                if job.cancel_event.is_set():
                    proc.terminate()
                    break
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                job.log("Subprocess did not exit after terminate/EOF; sending SIGKILL.")
                proc.kill()
                proc.wait(timeout=10)
            return proc.returncode
        finally:
            job.active_proc = None

    def _warn_if_uniform(self, job: DumpJob, uniform_byte: int | None) -> None:
        if uniform_byte is not None:
            job.log(
                f"WARNING: Entire flash dump consists solely of 0x{uniform_byte:02X} bytes! "
                "Even with matching Pass 1 & Pass 2 hashes, a uniform dump usually indicates a "
                "loose SOIC-8 clip, missing 3.3V power, or unpowered/erased chip."
            )

    def _run_dump_thread(self, job: DumpJob, verify_double_read: bool, opts: dict[str, Any]) -> None:
        job_dir = self.work_dir / job.job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        pass1_path = str(job_dir / "dump_pass1.bin")
        pass2_path = str(job_dir / "dump_pass2.bin")

        with self._hw_lock:
            try:
                if job.backend == "ch341_native":
                    driver = CH341NativeDriver()
                    mode = driver.open()
                    try:
                        job.log(f"[{mode}] Connected to CH341A/CH341B (1A86:5512)")
                        info = driver.read_jedec_id()
                        job.chip = job.chip or info["chip_name"]
                        total = int(opts.get("size_bytes") or info["size_bytes"] or 0)
                        if total <= 0:
                            raise RuntimeError(
                                f"Detected chip {info['chip_name']} ({info['jedec_id']}) but size is unknown; specify size_bytes."
                            )
                        if total > MAX_FLASH_SIZE_BYTES:
                            raise RuntimeError(
                                f"Chip/requested size ({total:,} bytes) exceeds safety limit ({MAX_FLASH_SIZE_BYTES:,} bytes)."
                            )
                        job.total_bytes = total
                        job.log(f"Detected {info['manufacturer']} {info['chip_name']} ({info['jedec_id']}, {total:,} bytes)")

                        def on_prog_p1(done: int, tot: int) -> None:
                            job.bytes_read = done
                            job.percent = (done / tot) * (50.0 if verify_double_read else 100.0)

                        job.phase = "Reading flash chip (Pass 1)..."
                        sha1 = driver.read_flash(total, pass1_path, progress_cb=on_prog_p1, cancel_event=job.cancel_event)
                        _, uniform_byte = _file_sha256_and_uniform(pass1_path)
                        job.log(f"Pass 1 complete — SHA256: {sha1}")

                        if verify_double_read:
                            job.status = "verifying"
                            job.phase = "Verifying clip integrity (Pass 2 read)..."

                            def on_prog_p2(done: int, tot: int) -> None:
                                job.bytes_read = done
                                job.percent = 50.0 + (done / tot) * 50.0

                            sha2 = driver.read_flash(total, pass2_path, progress_cb=on_prog_p2, cancel_event=job.cancel_event)
                            job.log(f"Pass 2 complete — SHA256: {sha2}")
                            job.verified_match = (sha1 == sha2)
                            if not job.verified_match:
                                raise RuntimeError(
                                    f"Verification mismatch! Pass 1 ({sha1[:12]}) != Pass 2 ({sha2[:12]}). "
                                    "Reseat your SOIC-8 clip, shorten jumper wires, or lower SPI speed."
                                )

                        self._warn_if_uniform(job, uniform_byte)
                        job.sha256 = sha1
                        job.output_path = pass1_path
                        job.percent = 100.0
                        job.phase = "Extraction complete"
                        job.status = "completed"
                    finally:
                        driver.close()

                elif job.backend == "flashrom":
                    flashrom = shutil.which("flashrom")
                    assert flashrom is not None
                    p_arg = build_flashrom_programmer_arg(job.programmer, opts)
                    base_cmd = [flashrom, "-p", p_arg]
                    if job.chip:
                        base_cmd += ["-c", job.chip]

                    job.phase = "Reading flash chip via flashrom (Pass 1)..."
                    job.percent = 15.0
                    rc = self._run_subprocess(job, base_cmd + ["-r", pass1_path])
                    if job.cancel_event.is_set():
                        job.status = "cancelled"
                        job.phase = "Cancelled"
                        return
                    if rc != 0 or not os.path.isfile(pass1_path):
                        raise RuntimeError(
                            f"flashrom exited with code {rc}. Check logs — if multiple chip definitions matched, select one in Chip Model."
                        )

                    sha1, uniform_byte = _file_sha256_and_uniform(pass1_path)
                    sz = os.path.getsize(pass1_path)
                    job.total_bytes = sz
                    job.bytes_read = sz
                    job.log(f"Pass 1 complete ({sz:,} bytes) — SHA256: {sha1}")

                    if verify_double_read:
                        job.status = "verifying"
                        job.phase = "Verifying dump integrity via flashrom (Pass 2)..."
                        job.percent = 60.0
                        rc2 = self._run_subprocess(job, base_cmd + ["-r", pass2_path])
                        if job.cancel_event.is_set():
                            job.status = "cancelled"
                            job.phase = "Cancelled"
                            return
                        if rc2 != 0 or not os.path.isfile(pass2_path):
                            raise RuntimeError(f"flashrom verification pass failed with code {rc2}")
                        sha2 = _file_sha256(pass2_path)
                        job.log(f"Pass 2 complete — SHA256: {sha2}")
                        job.verified_match = (sha1 == sha2)
                        if not job.verified_match:
                            raise RuntimeError(
                                f"Verification mismatch! Pass 1 ({sha1[:12]}) != Pass 2 ({sha2[:12]}). Reseat clip and retry."
                            )

                    self._warn_if_uniform(job, uniform_byte)
                    job.sha256 = sha1
                    job.output_path = pass1_path
                    job.percent = 100.0
                    job.phase = "Extraction complete"
                    job.status = "completed"

                elif job.backend == "minipro":
                    minipro = shutil.which("minipro")
                    assert minipro is not None
                    base_cmd = [minipro, "-p", job.chip]
                    if _parse_bool(opts.get("ignore_id"), default=False):
                        base_cmd.append("-y")

                    job.phase = f"Reading {job.chip} via XGecu / minipro (Pass 1)..."
                    job.percent = 15.0
                    rc = self._run_subprocess(job, base_cmd + ["-r", pass1_path])
                    if job.cancel_event.is_set():
                        job.status = "cancelled"
                        job.phase = "Cancelled"
                        return
                    if rc != 0 or not os.path.isfile(pass1_path):
                        raise RuntimeError(f"minipro exited with code {rc}. Verify chip orientation and model name.")

                    sha1, uniform_byte = _file_sha256_and_uniform(pass1_path)
                    sz = os.path.getsize(pass1_path)
                    job.total_bytes = sz
                    job.bytes_read = sz
                    job.log(f"Pass 1 complete ({sz:,} bytes) — SHA256: {sha1}")

                    if verify_double_read:
                        job.status = "verifying"
                        job.phase = "Verifying dump integrity via minipro (Pass 2)..."
                        job.percent = 60.0
                        rc2 = self._run_subprocess(job, base_cmd + ["-r", pass2_path])
                        if job.cancel_event.is_set():
                            job.status = "cancelled"
                            job.phase = "Cancelled"
                            return
                        if rc2 != 0 or not os.path.isfile(pass2_path):
                            raise RuntimeError(f"minipro verification pass failed with code {rc2}")
                        sha2 = _file_sha256(pass2_path)
                        job.log(f"Pass 2 complete — SHA256: {sha2}")
                        job.verified_match = (sha1 == sha2)
                        if not job.verified_match:
                            raise RuntimeError(
                                f"Verification mismatch! Pass 1 ({sha1[:12]}) != Pass 2 ({sha2[:12]})."
                            )

                    self._warn_if_uniform(job, uniform_byte)
                    job.sha256 = sha1
                    job.output_path = pass1_path
                    job.percent = 100.0
                    job.phase = "Extraction complete"
                    job.status = "completed"

            except InterruptedError:
                job.status = "cancelled"
                job.phase = "Cancelled"
                job.log("Extraction cancelled by user.")
            except Exception as exc:
                job.status = "error"
                job.phase = "Failed"
                job.error = str(exc)
                job.log(f"ERROR: {exc}")
            finally:
                job.finished_at = time.time()
                # Always remove pass2 temp file; remove entire job_dir on failure/cancel/deletion
                if os.path.isfile(pass2_path):
                    try:
                        os.remove(pass2_path)
                    except OSError:
                        pass
                if job.status != "completed" or job.deleted:
                    job.output_path = None
                    shutil.rmtree(job_dir, ignore_errors=True)

    def get_job(self, job_id: str) -> DumpJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> DumpJob | None:
        job = self.get_job(job_id)
        if not job:
            return None
        job.cancel_event.set()
        proc = job.active_proc
        if proc:
            try:
                proc.terminate()
            except Exception:
                pass
        return job

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.pop(job_id, None)
        if not job:
            return False
        job.deleted = True
        job.cancel_event.set()
        proc = job.active_proc
        if proc:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except Exception:
                pass
        # If the job has already finished, clean up immediately; otherwise _run_dump_thread's finally handles it.
        if job.finished_at is not None:
            job_dir = self.work_dir / job_id
            if job_dir.is_dir():
                shutil.rmtree(job_dir, ignore_errors=True)
        return True


# ── HTTP Server ──────────────────────────────────────────────────────────────

def _is_allowed_host_header(host_header: str, bind_addr: str = "") -> bool:
    """Validate HTTP Host header against DNS rebinding attacks.

    Allows loopback, host.docker.internal, local hostname, bound IP, RFC 1918 LAN,
    and Tailscale CGNAT (100.64.0.0/10, fd7a:115c:a1e0::/48, *.ts.net).
    """
    raw = (host_header or "").strip()
    if not raw:
        return True
    # Strip port (handling bracketed IPv6)
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[1:end].lower()
    else:
        hostname = raw.split(":", 1)[0].lower()
    hostname = hostname.rstrip(".")
    if not hostname:
        return False

    local_names = {"localhost", "host.docker.internal", socket.gethostname().lower()}
    if bind_addr and bind_addr not in ("0.0.0.0", "::"):
        local_names.add(bind_addr.lower())
    if hostname in local_names:
        return True
    if hostname.endswith((".ts.net", ".local", ".lan", ".home.arpa")):
        return True

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return False

    if ip_obj.is_loopback or ip_obj.is_private:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _TAILSCALE_IPV4_NET:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _TAILSCALE_IPV6_NET:
        return True
    return False


def _is_allowed_origin(origin_header: str, bind_addr: str = "") -> bool:
    """Reject cross-origin browser CSRF requests while permitting non-browser clients (no Origin)."""
    raw = (origin_header or "").strip()
    if not raw:
        return True
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return _is_allowed_host_header(parsed.hostname, bind_addr=bind_addr)


def make_handler(manager: FlashBridgeManager, token: str, shutdown_cb: Any = None, bind_addr: str = ""):
    class FlashBridgeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.info("%s - %s", self.address_string(), fmt % args)

        def _check_security(self, *, mutating: bool = False) -> bool:
            # 1. Anti-DNS-rebinding Host validation
            host_hdr = self.headers.get("Host", "")
            if host_hdr and not _is_allowed_host_header(host_hdr, bind_addr=bind_addr):
                self._send_json({"detail": "Forbidden Host header"}, HTTPStatus.FORBIDDEN)
                return False

            # 2. Anti-CSRF Origin validation (rejects browser requests from external websites)
            origin_hdr = self.headers.get("Origin", "")
            if origin_hdr and not _is_allowed_origin(origin_hdr, bind_addr=bind_addr):
                self._send_json({"detail": "Cross-origin request forbidden"}, HTTPStatus.FORBIDDEN)
                return False

            # 3. Constant-time shared-token auth when FLASH_BRIDGE_TOKEN is configured
            if token:
                hdr = self.headers.get("X-Bridge-Token", "")
                if not hmac.compare_digest(hdr.encode("utf-8"), token.encode("utf-8")):
                    self._send_json({"detail": "Invalid or missing bridge token"}, HTTPStatus.UNAUTHORIZED)
                    return False

            # 4. Require application/json Content-Type on mutating POST bodies to block simple-request CSRF
            if mutating:
                raw_len = self.headers.get("Content-Length", "0") or "0"
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json({"detail": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                    return False
                if length < 0:
                    self._send_json({"detail": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                    return False
                if length > MAX_JSON_BODY_BYTES:
                    self._send_json(
                        {"detail": f"Request body exceeds {MAX_JSON_BODY_BYTES} byte limit"},
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    )
                    return False
                ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if length > 0 and ct != "application/json":
                    self._send_json(
                        {"detail": "Content-Type must be application/json"},
                        HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    )
                    return False
            return True

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            if length > MAX_JSON_BODY_BYTES:
                raise OverflowError("Request body too large")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:
            if not self._check_security(mutating=False):
                return
            path = urlparse(self.path).path.rstrip("/")

            if path == "/health":
                self._send_json({
                    "status": "ok",
                    "version": VERSION,
                    "os": platform.system(),
                    "arch": platform.machine(),
                    "hostname": socket.gethostname(),
                    "tools": detect_host_tools(),
                    "usb_devices": detect_usb_programmers(hw_lock=manager._hw_lock),
                })
                return

            m_job = re.match(r"^/jobs/([a-f0-9]+)$", path)
            if m_job:
                job = manager.get_job(m_job.group(1))
                if not job:
                    self._send_json({"detail": "Job not found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(job.to_dict())
                return

            m_dl = re.match(r"^/jobs/([a-f0-9]+)/download$", path)
            if m_dl:
                job = manager.get_job(m_dl.group(1))
                if not job or job.status != "completed" or not job.output_path or not os.path.isfile(job.output_path):
                    self._send_json({"detail": "Dump file not ready"}, HTTPStatus.NOT_FOUND)
                    return
                size = os.path.getsize(job.output_path)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("X-Dump-SHA256", job.sha256 or "")
                self.end_headers()
                with open(job.output_path, "rb") as f:
                    while chunk := f.read(65536):
                        self.wfile.write(chunk)
                return

            self._send_json({"detail": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            if not self._check_security(mutating=True):
                return
            path = urlparse(self.path).path.rstrip("/")

            try:
                body = self._read_json()
            except OverflowError:
                self._send_json({"detail": "Request body too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            except Exception:
                self._send_json({"detail": "Invalid JSON body"}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/shutdown":
                self._send_json({"stopping": True})
                if shutdown_cb is not None:
                    threading.Thread(target=shutdown_cb, daemon=True).start()
                return

            if path == "/probe":
                try:
                    result = manager.probe(
                        programmer=str(body.get("programmer", "ch341b")),
                        chip=str(body.get("chip", "")),
                        options=body.get("options") or {},
                    )
                    self._send_json(result)
                except ValueError as exc:
                    self._send_json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
                except Exception as exc:
                    self._send_json({"detail": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/dump":
                try:
                    job = manager.start_dump(
                        programmer=str(body.get("programmer", "ch341b")),
                        chip=str(body.get("chip", "")),
                        verify_double_read=_parse_bool(body.get("verify_double_read"), default=True),
                        options=body.get("options") or {},
                    )
                    self._send_json(job.to_dict(), HTTPStatus.ACCEPTED)
                except ValueError as exc:
                    self._send_json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
                except Exception as exc:
                    self._send_json({"detail": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            m_cancel = re.match(r"^/jobs/([a-f0-9]+)/cancel$", path)
            if m_cancel:
                job = manager.cancel_job(m_cancel.group(1))
                if not job:
                    self._send_json({"detail": "Job not found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(job.to_dict())
                return

            self._send_json({"detail": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_DELETE(self) -> None:
            if not self._check_security(mutating=False):
                return
            path = urlparse(self.path).path.rstrip("/")
            m_job = re.match(r"^/jobs/([a-f0-9]+)$", path)
            if m_job:
                if manager.delete_job(m_job.group(1)):
                    self._send_json({"deleted": True})
                else:
                    self._send_json({"detail": "Job not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json({"detail": "Not found"}, HTTPStatus.NOT_FOUND)

    return FlashBridgeHandler


def _handle_stop_remote(port: int, token: str) -> None:
    """Send POST /shutdown to a running local bridge instance."""
    import urllib.request

    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/shutdown",
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            **({"X-Bridge-Token": token} if token else {}),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3):
            logger.info("Sent shutdown signal to bridge on port %d.", port)
    except urllib.error.HTTPError as exc:
        if exc.code == HTTPStatus.UNAUTHORIZED:
            logger.error(
                "Bridge on port %d rejected /shutdown (HTTP 401 Unauthorized) — check FLASH_BRIDGE_TOKEN.",
                port,
            )
        else:
            logger.error("Bridge on port %d returned HTTP %d on /shutdown.", port, exc.code)
    except Exception:
        logger.info("No active bridge found on port %d.", port)


def _is_port_in_use(bind: str, port: int) -> bool:
    probe_host = "127.0.0.1" if bind in ("", "0.0.0.0", "::") else bind
    family = socket.AF_INET6 if ":" in probe_host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((probe_host, port)) == 0


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    """Prevent duplicate bridge listeners stacking on the same port on Windows."""

    allow_reuse_address = platform.system() != "Windows"

    def server_bind(self) -> None:
        if platform.system() == "Windows" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


def parse_protocol_launch_argv(argv: list[str]) -> str:
    """Strictly validate `--protocol-launch <uri>` argv before argparse runs.

    Blocks Windows ShellExecuteEx `%1` quote-breakout attacks by requiring exactly
    3 argv tokens (`[script, '--protocol-launch', uri]`) and an allowlisted
    `firmwareguard-bridge://start` or `firmwareguard-bridge://stop` URI.
    """
    if len(argv) != 3:
        raise ValueError("Protocol launch rejected: unexpected extra arguments")
    raw_uri = argv[2].strip()
    m = re.fullmatch(r"firmwareguard-bridge://(start|stop)/?", raw_uri, re.IGNORECASE)
    if not m:
        raise ValueError("Protocol launch rejected: URI must be firmwareguard-bridge://start or stop")
    return m.group(1).lower()


def main() -> None:
    # Handle locked-down Windows URI protocol launches BEFORE argparse ever sees argv
    if len(sys.argv) >= 2 and sys.argv[1] == "--protocol-launch":
        try:
            action = parse_protocol_launch_argv(sys.argv)
        except ValueError as exc:
            logger.error("%s", exc)
            sys.exit(2)
        bind = "0.0.0.0"
        port = 9998
        token = _load_env_token("FLASH_BRIDGE_TOKEN")
        work_dir = os.path.join(tempfile.gettempdir(), "firmwareguard_flash_dumps")
        log_file = os.path.join(tempfile.gettempdir(), "firmwareguard_flash_bridge.log")
        uri_action = action
    else:
        parser = argparse.ArgumentParser(
            description="FirmwareGuard Hardware Flash Bridge (CH341A/B, XGecu T48/TL866, Raspberry Pi SPI, FTDI, Bus Pirate, flashrom/minipro)"
        )
        parser.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0 for Docker/Tailscale/LAN)")
        parser.add_argument("--port", type=int, default=9998, help="HTTP port (default: 9998)")
        parser.add_argument(
            "--token",
            default="",
            help="Shared secret header X-Bridge-Token (auto-loads FLASH_BRIDGE_TOKEN from env or ../.env if omitted)",
        )
        parser.add_argument("--work-dir", default=os.path.join(tempfile.gettempdir(), "firmwareguard_flash_dumps"), help="Temporary directory for flash dumps")
        parser.add_argument("--uri", default="", help="Optional custom protocol URI (firmwareguard-bridge://start or stop)")
        parser.add_argument("--log-file", default="", help="Optional log file path (used when launched silently via pythonw)")
        args = parser.parse_args()
        bind = args.bind
        port = args.port
        token = args.token.strip() or _load_env_token("FLASH_BRIDGE_TOKEN")
        work_dir = args.work_dir
        log_file = args.log_file
        uri_action = args.uri.strip().lower().removeprefix("firmwareguard-bridge://").strip("/")
        if uri_action not in ("", "start", "stop"):
            logger.error("Invalid --uri action '%s' (expected 'start' or 'stop').", uri_action)
            sys.exit(2)

    if log_file or (sys.stdout is None):
        log_path = log_file or os.path.join(tempfile.gettempdir(), "firmwareguard_flash_bridge.log")
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logging.getLogger().addHandler(fh)

    if uri_action == "stop":
        _handle_stop_remote(port, token)
        return

    if _is_port_in_use(bind, port):
        logger.info("Hardware Flash Bridge is already listening on port %d — reusing existing instance.", port)
        return

    if bind not in ("127.0.0.1", "::1", "localhost") and not token:
        logger.warning(
            "Flash Bridge is listening on %s:%d WITHOUT authentication! "
            "Set FLASH_BRIDGE_TOKEN in .env (or pass --token) to protect LAN/Tailscale access.",
            bind,
            port,
        )

    tools = detect_host_tools()
    logger.info(
        "FirmwareGuard Hardware Flash Bridge v%s starting on http://%s:%d (auth=%s)",
        VERSION,
        bind,
        port,
        "enabled" if token else "disabled",
    )
    logger.info(
        "Detected backends — flashrom: %s | minipro: %s | ch341_dll: %s | pyusb: %s",
        tools["flashrom"] or "not installed",
        tools["minipro"] or "not installed",
        tools["ch341_dll"] or "not found",
        "yes" if tools["pyusb"] else "no",
    )

    manager = FlashBridgeManager(Path(work_dir))
    server_holder: list[ThreadingHTTPServer] = []

    def _shutdown() -> None:
        logger.info("Received /shutdown request — stopping Hardware Flash Bridge.")
        if server_holder:
            server_holder[0].shutdown()

    server = _ExclusiveThreadingHTTPServer(
        (bind, port),
        make_handler(manager, token, shutdown_cb=_shutdown, bind_addr=bind),
    )
    server_holder.append(server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down Hardware Flash Bridge.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

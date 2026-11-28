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
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

VERSION = "1.1.0"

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
        # Standard JEDEC capacity encoding: 2^cap bytes (0x11=128KB .. 0x20=512MB)
        size_bytes = (1 << cap) if 0x10 <= cap <= 0x20 else 0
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
    candidates = (
        ["CH341DLLA64.DLL", "CH341DLL64.DLL", "CH341DLL.DLL"]
        if is_64
        else ["CH341DLL.DLL", "CH341DLLA64.DLL"]
    )
    search_dirs = [
        Path(__file__).resolve().parent,
        Path.cwd(),
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32",
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64",
    ]
    for directory in search_dirs:
        for name in candidates:
            full = directory / name
            if full.is_file():
                return str(full)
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

                handle = dll.CH341OpenDevice(0)
                if handle and handle not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                    # Mode 0x81: MSB-first (bit 7), single-bit SPI4, standard 100kHz clock
                    dll.CH341SetStream(0, 0x81)
                    self._dll = dll
                    # Prime CS0/SCK idle state & release chip from Deep Power-Down (0xAB).
                    # Without a priming transaction, the very first CH341StreamSPI4 call after
                    # CH341SetStream can return shifted zero bytes on WCH CH341DLLA64.DLL.
                    try:
                        prime = ctypes.create_string_buffer(bytes([0xAB, 0x00, 0x00, 0x00, 0x00]), 5)
                        dll.CH341StreamSPI4(self._dev_index, 0x80, 5, prime)
                    except Exception:
                        pass
                    self._mode = f"ch341_dll ({Path(dll_path).name})"
                    return self._mode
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
        # Keep total SPI transfer (cmd header + chunk) well under WCH CH341StreamSPI4 4096-byte buffer cap
        chunk_size = 2048
        hasher = hashlib.sha256()
        read_so_far = 0

        with open(out_path, "wb") as f:
            while read_so_far < total_bytes:
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("Dump cancelled by user")
                n = min(chunk_size, total_bytes - read_so_far)
                if use_4byte:
                    cmd = bytes([
                        0x13,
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
                f.write(data)
                hasher.update(data)
                read_so_far += len(data)
                if progress_cb:
                    progress_cb(read_so_far, total_bytes)

        return hasher.hexdigest()


# ── Tool & USB Hardware Discovery ────────────────────────────────────────────

def detect_host_tools() -> dict[str, Any]:
    return {
        "flashrom": shutil.which("flashrom"),
        "minipro": shutil.which("minipro"),
        "ch341_dll": _find_ch341_dll(),
        "pyusb": _pyusb_available(),
    }


def detect_usb_programmers() -> list[dict[str, str]]:
    """Detect connected USB programmers or Linux /dev/spidev* devices."""
    devices: list[dict[str, str]] = []
    system = platform.system()

    # Fast path (<10ms): probe WCH CH341DLL directly if installed on Windows
    if system == "Windows":
        dll_path = _find_ch341_dll()
        if dll_path:
            try:
                dll = ctypes.WinDLL(dll_path)
                dll.CH341OpenDevice.argtypes = [ctypes.c_ulong]
                dll.CH341OpenDevice.restype = ctypes.c_void_p
                dll.CH341CloseDevice.argtypes = [ctypes.c_ulong]
                h = dll.CH341OpenDevice(0)
                if h and h not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                    dll.CH341CloseDevice(0)
                    devices.append({
                        "name": "CH341A / CH341B",
                        "hint": "CH341A / CH341B (WCH CH341PAR Driver — SPI Mode)",
                        "status": "OK",
                        "instance_id": "USB\\VID_1A86&PID_5512",
                    })
            except Exception:
                pass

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
            }
            # Deduplicate with any WCH DLL detection above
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

def build_flashrom_programmer_arg(programmer: str, options: dict[str, Any]) -> str:
    """Translate a FirmwareGuard programmer preset ID into a flashrom -p argument."""
    if programmer in ("ch341a_spi", "ch341b"):
        return "ch341a_spi"
    if programmer == "rpi_spi":
        dev = str(options.get("spi_device") or "/dev/spidev0.0").strip()
        speed = int(options.get("spi_speed_khz") or 8000)
        if not re.match(r"^/dev/spidev\d+\.\d+$", dev):
            raise ValueError("Invalid Linux SPI device path (expected /dev/spidev0.0)")
        return f"linux_spi:dev={dev},spispeed={speed}"
    if programmer == "ft2232_spi":
        model = str(options.get("ftdi_type") or "2232H").strip()
        port = str(options.get("ftdi_port") or "A").strip()
        if not re.match(r"^[A-Za-z0-9_-]+$", model) or not re.match(r"^[A-Da-d]$", port):
            raise ValueError("Invalid FTDI model or port")
        return f"ft2232_spi:type={model},port={port}"
    if programmer == "buspirate_spi":
        dev = str(options.get("serial_port") or "/dev/ttyUSB0").strip()
        speed = str(options.get("spi_speed") or "2M").strip()
        if not re.match(r"^[A-Za-z0-9_./:-]+$", dev) or not re.match(r"^[0-9]+[kKmM]?$", speed):
            raise ValueError("Invalid Bus Pirate serial port or speed")
        return f"buspirate_spi:dev={dev},spispeed={speed}"
    if programmer == "serprog":
        dev = str(options.get("serial_port") or "/dev/ttyACM0").strip()
        baud = int(options.get("baudrate") or 2000000)
        if not re.match(r"^[A-Za-z0-9_./:-]+$", dev):
            raise ValueError("Invalid serprog serial port")
        return f"serprog:dev={dev}:{baud}"
    if programmer in ("dediprog", "stlinkv3_spi", "ch347_spi", "pickit2_spi"):
        return programmer
    if programmer == "custom_flashrom":
        custom = str(options.get("custom_programmer") or "").strip()
        if not custom or not re.match(r"^[A-Za-z0-9_:=,./+-]+$", custom):
            raise ValueError("Invalid custom flashrom -p programmer argument")
        return custom
    raise ValueError(f"Programmer '{programmer}' does not use flashrom")


def _validate_chip_name(chip: str) -> str:
    cleaned = chip.strip()
    if cleaned and not re.match(r"^[A-Za-z0-9_.@()+/\- ]+$", cleaned):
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


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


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
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    active_proc: subprocess.Popen | None = field(default=None, repr=False)

    def log(self, msg: str) -> None:
        self.logs.append(msg)
        if len(self.logs) > 400:
            self.logs = self.logs[-400:]

    def to_dict(self) -> dict[str, Any]:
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
            "logs": "\n".join(self.logs),
        }


class FlashBridgeManager:
    def __init__(self, work_dir: Path) -> None:
        self.work_dir = work_dir
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, DumpJob] = {}
        self._lock = threading.Lock()
        self._hw_lock = threading.Lock()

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

            # CH341A / CH341B: auto-select ch341_native when WCH CH341DLL is installed (since flashrom requires WinUSB),
            # or when prefer_native is checked, or when flashrom isn't installed.
            prefer_native = bool(opts.get("prefer_native", False))
            use_native_first = bool(tools["ch341_dll"]) or prefer_native or not tools["flashrom"]
            if programmer in ("ch341b", "ch341a_spi") and use_native_first:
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
        opts = options or {}
        chip = _validate_chip_name(chip)
        tools = detect_host_tools()

        if programmer in ("xgecu_t48", "xgecu_tl866", "custom_minipro"):
            backend = "minipro"
            if not tools["minipro"]:
                raise RuntimeError("minipro CLI not found on PATH.")
            if not chip:
                raise ValueError("Specify exact chip model for XGecu / minipro (e.g. W25Q64BV@SOIC8)")
        elif programmer in ("ch341b", "ch341a_spi") and (
            bool(tools["ch341_dll"]) or bool(opts.get("prefer_native", False)) or not tools["flashrom"]
        ):
            backend = "ch341_native"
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
            proc.wait(timeout=30)
            return proc.returncode
        finally:
            job.active_proc = None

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
                        job.total_bytes = total
                        job.log(f"Detected {info['manufacturer']} {info['chip_name']} ({info['jedec_id']}, {total:,} bytes)")

                        def on_prog_p1(done: int, tot: int) -> None:
                            job.bytes_read = done
                            job.percent = (done / tot) * (50.0 if verify_double_read else 100.0)

                        job.phase = "Reading flash chip (Pass 1)..."
                        sha1 = driver.read_flash(total, pass1_path, progress_cb=on_prog_p1, cancel_event=job.cancel_event)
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
                            try:
                                os.remove(pass2_path)
                            except OSError:
                                pass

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

                    sha1 = _file_sha256(pass1_path)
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
                        try:
                            os.remove(pass2_path)
                        except OSError:
                            pass
                        if not job.verified_match:
                            raise RuntimeError(
                                f"Verification mismatch! Pass 1 ({sha1[:12]}) != Pass 2 ({sha2[:12]}). Reseat clip and retry."
                            )

                    job.sha256 = sha1
                    job.output_path = pass1_path
                    job.percent = 100.0
                    job.phase = "Extraction complete"
                    job.status = "completed"

                elif job.backend == "minipro":
                    minipro = shutil.which("minipro")
                    assert minipro is not None
                    base_cmd = [minipro, "-p", job.chip]
                    if opts.get("ignore_id"):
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

                    sha1 = _file_sha256(pass1_path)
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
                        try:
                            os.remove(pass2_path)
                        except OSError:
                            pass
                        if not job.verified_match:
                            raise RuntimeError(
                                f"Verification mismatch! Pass 1 ({sha1[:12]}) != Pass 2 ({sha2[:12]})."
                            )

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

    def get_job(self, job_id: str) -> DumpJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> DumpJob | None:
        job = self.get_job(job_id)
        if not job:
            return None
        job.cancel_event.set()
        if job.active_proc:
            try:
                job.active_proc.terminate()
            except Exception:
                pass
        return job

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.pop(job_id, None)
        if not job:
            return False
        job.cancel_event.set()
        job_dir = self.work_dir / job_id
        if job_dir.is_dir():
            shutil.rmtree(job_dir, ignore_errors=True)
        return True


# ── HTTP Server ──────────────────────────────────────────────────────────────

def make_handler(manager: FlashBridgeManager, token: str, shutdown_cb: Any = None):
    class FlashBridgeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.info("%s - %s", self.address_string(), fmt % args)

        def _check_auth(self) -> bool:
            if not token:
                return True
            hdr = self.headers.get("X-Bridge-Token", "")
            if hdr != token:
                self._send_json({"detail": "Invalid or missing bridge token"}, HTTPStatus.UNAUTHORIZED)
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
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            if not self._check_auth():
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
                    "usb_devices": detect_usb_programmers(),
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
            if not self._check_auth():
                return
            path = urlparse(self.path).path.rstrip("/")

            try:
                body = self._read_json()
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
                        verify_double_read=bool(body.get("verify_double_read", True)),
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
            if not self._check_auth():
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
    except Exception:
        logger.info("No active bridge found on port %d.", port)


def _is_port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="FirmwareGuard Hardware Flash Bridge (CH341A/B, XGecu T48/TL866, Raspberry Pi SPI, FTDI, Bus Pirate, flashrom/minipro)"
    )
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0 for Docker/LAN)")
    parser.add_argument("--port", type=int, default=9998, help="HTTP port (default: 9998)")
    parser.add_argument("--token", default=os.environ.get("FLASH_BRIDGE_TOKEN", ""), help="Optional shared secret header X-Bridge-Token")
    parser.add_argument("--work-dir", default=os.path.join(tempfile.gettempdir(), "firmwareguard_flash_dumps"), help="Temporary directory for flash dumps")
    parser.add_argument("--uri", default="", help="Optional custom protocol URI (firmwareguard-bridge://start or stop)")
    parser.add_argument("--log-file", default="", help="Optional log file path (used when launched silently via pythonw)")
    args = parser.parse_args()

    if args.log_file or (sys.stdout is None):
        log_path = args.log_file or os.path.join(tempfile.gettempdir(), "firmwareguard_flash_bridge.log")
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logging.getLogger().addHandler(fh)

    uri_action = args.uri.strip().lower().removeprefix("firmwareguard-bridge://").strip("/")
    if uri_action == "stop":
        _handle_stop_remote(args.port, args.token)
        return

    if _is_port_in_use(args.port):
        logger.info("Hardware Flash Bridge is already listening on port %d — reusing existing instance.", args.port)
        return

    tools = detect_host_tools()
    logger.info("FirmwareGuard Hardware Flash Bridge v%s starting on http://%s:%d", VERSION, args.bind, args.port)
    logger.info(
        "Detected backends — flashrom: %s | minipro: %s | ch341_dll: %s | pyusb: %s",
        tools["flashrom"] or "not installed",
        tools["minipro"] or "not installed",
        tools["ch341_dll"] or "not found",
        "yes" if tools["pyusb"] else "no",
    )

    manager = FlashBridgeManager(Path(args.work_dir))
    server_holder: list[ThreadingHTTPServer] = []

    def _shutdown() -> None:
        logger.info("Received /shutdown request — stopping Hardware Flash Bridge.")
        if server_holder:
            server_holder[0].shutdown()

    server = _ExclusiveThreadingHTTPServer((args.bind, args.port), make_handler(manager, args.token, shutdown_cb=_shutdown))
    server_holder.append(server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down Hardware Flash Bridge.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

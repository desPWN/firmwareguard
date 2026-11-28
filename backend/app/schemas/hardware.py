"""Pydantic v2 schemas for Hardware Flash Programmer extraction."""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field


class ProgrammerOptionSpec(BaseModel):
    key: str
    label: str
    placeholder: str = ""
    default: str = ""
    type: str = "text"  # "text" | "number" | "boolean"


class ProgrammerPresetResponse(BaseModel):
    id: str
    name: str
    vendor_group: str
    backend: str  # "ch341_native | flashrom" | "flashrom" | "minipro"
    interfaces: list[str]
    chip_required: bool = False
    voltage_note: str
    pinout_hint: str
    setup_hint: str
    options: list[ProgrammerOptionSpec] = Field(default_factory=list)


class UsbDeviceInfo(BaseModel):
    name: str
    hint: str = ""
    status: str = ""
    instance_id: str = ""


class BridgeToolsInfo(BaseModel):
    flashrom: str | None = None
    minipro: str | None = None
    ch341_dll: str | None = None
    pyusb: bool = False


class HardwareBridgeStatusResponse(BaseModel):
    online: bool
    bridge_url: str
    version: str | None = None
    os: str | None = None
    arch: str | None = None
    hostname: str | None = None
    tools: BridgeToolsInfo = Field(default_factory=BridgeToolsInfo)
    usb_devices: list[UsbDeviceInfo] = Field(default_factory=list)
    error: str | None = None
    programmers: list[ProgrammerPresetResponse] = Field(default_factory=list)


class ChipProbeRequest(BaseModel):
    programmer: str = "ch341b"
    chip: str = ""
    options: dict[str, Any] = Field(default_factory=dict)
    bridge_url: str | None = None


class ChipProbeResponse(BaseModel):
    detected: bool
    chip_name: str | None = None
    manufacturer: str | None = None
    jedec_id: str | None = None
    size_bytes: int = 0
    backend_used: str = ""
    candidates: list[str] = Field(default_factory=list)
    raw_output: str = ""


class FlashDumpStartRequest(BaseModel):
    programmer: str = "ch341b"
    chip: str = ""
    verify_double_read: bool = True
    options: dict[str, Any] = Field(default_factory=dict)
    bridge_url: str | None = None
    auto_import: bool = True
    auto_unpack: bool = True
    version_label: str | None = None


class FlashDumpImportRequest(BaseModel):
    bridge_url: str | None = None
    filename: str | None = None
    version_label: str | None = None
    auto_unpack: bool = True


class FlashDumpJobResponse(BaseModel):
    job_id: str
    programmer: str
    chip: str = ""
    backend: str = ""
    status: str  # running | verifying | completed | error | cancelled
    phase: str = ""
    percent: float = 0.0
    bytes_read: int = 0
    total_bytes: int = 0
    output_size: int = 0
    sha256: str | None = None
    verified_match: bool | None = None
    error: str | None = None
    logs: str = ""
    imported_firmware_id: uuid.UUID | None = None
    unpack_started: bool = False

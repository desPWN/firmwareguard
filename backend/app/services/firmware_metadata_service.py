"""Service for extracting metadata from raw firmware images.

Parses partition layout (via binwalk scan), U-Boot headers and environment
variables, and MTD partition tables from firmware binary images.
"""

import asyncio
import os
import re
import struct
import uuid
from dataclasses import asdict, dataclass, field

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis_cache import AnalysisCache

_SCAN_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB chunked scanning window
_SCAN_OVERLAP_BYTES = 64 * 1024  # 64 KiB overlap for cross-boundary blocks


@dataclass
class FirmwareSection:
    """A section/partition identified in the firmware image."""

    offset: int
    size: int | None  # None if unknown (last section or binwalk can't determine)
    type: str  # e.g. "SquashFS filesystem", "LZMA compressed data"
    description: str


@dataclass
class UBootHeader:
    """Parsed U-Boot uImage header (64 bytes)."""

    magic: str
    header_crc: str
    timestamp: int
    data_size: int
    load_address: str
    entry_point: str
    data_crc: str
    os_type: str
    architecture: str
    image_type: str
    compression: str
    name: str


@dataclass
class MTDPartition:
    """A partition from an MTD partition table string."""

    name: str
    offset: int | None
    size: int


@dataclass
class FirmwareImageMetadata:
    """Complete metadata extracted from a firmware image."""

    file_size: int
    sections: list[FirmwareSection] = field(default_factory=list)
    uboot_header: UBootHeader | None = None
    uboot_env: dict[str, str] = field(default_factory=dict)
    mtd_partitions: list[MTDPartition] = field(default_factory=list)


# U-Boot uImage magic number
UBOOT_MAGIC = 0x27051956

# U-Boot OS type mapping
UBOOT_OS_TYPES = {
    0: "Invalid", 1: "OpenBSD", 2: "NetBSD", 3: "FreeBSD",
    4: "4.4BSD", 5: "Linux", 6: "SVR4", 7: "Esix",
    8: "Solaris", 9: "Irix", 10: "SCO", 11: "Dell",
    12: "NCR", 13: "LynxOS", 14: "VxWorks", 15: "pSOS",
    16: "QNX", 17: "U-Boot", 18: "RTEMS", 19: "ARTOS",
    20: "Unity", 21: "INTEGRITY",
}

# U-Boot architecture mapping
UBOOT_ARCH_TYPES = {
    0: "Invalid", 1: "Alpha", 2: "ARM", 3: "x86",
    4: "IA64", 5: "MIPS", 6: "MIPS64", 7: "PowerPC",
    8: "S390", 9: "SuperH", 10: "SPARC", 11: "SPARC64",
    12: "M68K", 13: "MicroBlaze", 14: "Nios-II", 15: "Blackfin",
    16: "AVR32", 17: "ST200", 18: "Sandbox", 19: "NDS32",
    20: "OpenRISC", 21: "ARM64", 22: "ARC", 23: "x86_64",
    24: "Xtensa", 25: "RISC-V",
}

# U-Boot image type mapping
UBOOT_IMAGE_TYPES = {
    0: "Invalid", 1: "Standalone", 2: "Kernel", 3: "RAMDisk",
    4: "Multi-File", 5: "Firmware", 6: "Script", 7: "Filesystem",
    8: "Flat DT Blob",
}

# U-Boot compression type mapping
UBOOT_COMPRESSION_TYPES = {
    0: "none", 1: "gzip", 2: "bzip2", 3: "lzma",
    4: "lzo", 5: "lz4", 6: "zstd",
}

# Common U-Boot env variable prefixes for detection
UBOOT_ENV_PATTERNS = [
    b"bootcmd=", b"bootargs=", b"bootdelay=", b"baudrate=",
    b"ethaddr=", b"ipaddr=", b"serverip=", b"netmask=",
    b"gatewayip=", b"stdin=", b"stdout=", b"stderr=",
    b"mtdparts=", b"partition=", b"loadaddr=",
]


class FirmwareMetadataService:
    """Extracts structural metadata from raw firmware images."""

    async def scan_firmware_image(
        self,
        firmware_storage_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
        firmware_sha256: str = "",
    ) -> FirmwareImageMetadata:
        """Orchestrate all firmware metadata parsing.

        Checks cache first. If not cached, runs binwalk scan, U-Boot header/env
        parsing, and MTD partition detection. Caches the result atomically.
        """
        cache_sha = firmware_sha256 or ""
        stmt = (
            select(AnalysisCache)
            .where(
                AnalysisCache.firmware_id == firmware_id,
                AnalysisCache.operation == "firmware_metadata",
            )
            .order_by(AnalysisCache.created_at.desc())
        )
        result = await db.execute(stmt)
        cached = result.scalars().first()
        if cached and cached.result:
            return self._from_cache(cached.result)

        if not os.path.isfile(firmware_storage_path):
            raise FileNotFoundError(f"Firmware file not found: {firmware_storage_path}")

        file_size = os.path.getsize(firmware_storage_path)
        sections = await self._run_binwalk_scan(firmware_storage_path)
        uboot_header, uboot_env, mtd_partitions = await asyncio.to_thread(
            self._scan_binary_metadata_sync, firmware_storage_path
        )

        metadata = FirmwareImageMetadata(
            file_size=file_size,
            sections=sections,
            uboot_header=uboot_header,
            uboot_env=uboot_env,
            mtd_partitions=mtd_partitions,
        )

        payload = self._to_cache(metadata)
        upsert_stmt = (
            pg_insert(AnalysisCache)
            .values(
                firmware_id=firmware_id,
                binary_path="IMAGE",
                binary_sha256=cache_sha,
                operation="firmware_metadata",
                result=payload,
            )
            .on_conflict_do_update(
                index_elements=["firmware_id", "binary_sha256", "operation"],
                set_={"result": payload, "binary_path": "IMAGE"},
            )
        )
        await db.execute(upsert_stmt)
        await db.flush()

        return metadata

    def _scan_binary_metadata_sync(
        self, path: str
    ) -> tuple[UBootHeader | None, dict[str, str], list[MTDPartition]]:
        return (
            self._detect_uboot_header(path),
            self._extract_uboot_env(path),
            self._parse_mtd_partitions(path),
        )

    async def _run_binwalk_scan(self, path: str) -> list[FirmwareSection]:
        """Run binwalk in scan-only CSV mode and parse the output."""
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "binwalk", "--csv", path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        except FileNotFoundError:
            return []
        except asyncio.TimeoutError:
            if proc is not None:
                proc.kill()
                await proc.wait()
            return []

        if proc.returncode != 0:
            return []

        output = stdout.decode("utf-8", errors="replace")
        sections: list[FirmwareSection] = []

        # binwalk --csv outputs lines like:
        # DECIMAL       HEXADECIMAL     DESCRIPTION
        # 0             0x0             uImage header...
        # Skip header lines and parse
        lines = output.strip().split("\n")
        csv_lines = []
        in_csv = False
        for line in lines:
            if line.startswith("DECIMAL"):
                in_csv = True
                continue
            if in_csv and line.strip():
                csv_lines.append(line)

        for line in csv_lines:
            # Parse: DECIMAL,HEXADECIMAL,DESCRIPTION
            parts = line.split(",", 2)
            if len(parts) < 3:
                # Fallback: try whitespace-separated
                parts = line.split(None, 2)
            if len(parts) < 3:
                continue
            try:
                offset = int(parts[0].strip())
            except ValueError:
                continue
            description = parts[2].strip() if len(parts) > 2 else parts[1].strip()

            # Extract type from description (first part before comma or details)
            section_type = description.split(",")[0].strip()

            sections.append(FirmwareSection(
                offset=offset,
                size=None,  # Will be computed below
                type=section_type,
                description=description,
            ))

        # Compute sizes from offsets (each section runs until the next one)
        file_size = os.path.getsize(path)
        for i, section in enumerate(sections):
            if i + 1 < len(sections):
                section.size = sections[i + 1].offset - section.offset
            else:
                section.size = file_size - section.offset

        return sections

    def _detect_uboot_header(self, path: str) -> UBootHeader | None:
        """Check for U-Boot uImage header at the start of the file."""
        try:
            with open(path, "rb") as f:
                header_bytes = f.read(64)
        except OSError:
            return None

        if len(header_bytes) < 64:
            return None

        # Check magic number (big-endian)
        magic = struct.unpack(">I", header_bytes[0:4])[0]
        if magic != UBOOT_MAGIC:
            # Also scan first 256KB for the magic (it might not be at offset 0)
            try:
                with open(path, "rb") as f:
                    data = f.read(256 * 1024)
                idx = data.find(struct.pack(">I", UBOOT_MAGIC))
                if idx < 0:
                    return None
                header_bytes = data[idx:idx + 64]
                if len(header_bytes) < 64:
                    return None
            except OSError:
                return None

        # Parse the 64-byte uImage header (all big-endian)
        (
            ih_magic, ih_hcrc, ih_time, ih_size,
            ih_load, ih_ep, ih_dcrc, ih_os,
            ih_arch, ih_type, ih_comp,
        ) = struct.unpack(">IIIIIIIBBBB", header_bytes[0:32])

        ih_name = header_bytes[32:64].split(b"\x00", 1)[0].decode("ascii", errors="replace")

        return UBootHeader(
            magic=f"0x{ih_magic:08X}",
            header_crc=f"0x{ih_hcrc:08X}",
            timestamp=ih_time,
            data_size=ih_size,
            load_address=f"0x{ih_load:08X}",
            entry_point=f"0x{ih_ep:08X}",
            data_crc=f"0x{ih_dcrc:08X}",
            os_type=UBOOT_OS_TYPES.get(ih_os, f"Unknown ({ih_os})"),
            architecture=UBOOT_ARCH_TYPES.get(ih_arch, f"Unknown ({ih_arch})"),
            image_type=UBOOT_IMAGE_TYPES.get(ih_type, f"Unknown ({ih_type})"),
            compression=UBOOT_COMPRESSION_TYPES.get(ih_comp, f"Unknown ({ih_comp})"),
            name=ih_name,
        )

    def _extract_uboot_env(self, path: str) -> dict[str, str]:
        """Scan firmware in bounded chunks for a U-Boot environment variable block.

        U-Boot env is typically a block of null-terminated key=value strings
        preceded by a 4-byte CRC and a 1-byte flags field (sometimes).
        """
        best_abs_offset = -1
        best_count = 0

        try:
            with open(path, "rb") as f:
                base_offset = 0
                prev_tail = b""
                while True:
                    chunk = f.read(_SCAN_CHUNK_BYTES)
                    if not chunk:
                        break
                    buf = prev_tail + chunk
                    buf_start = base_offset - len(prev_tail)

                    for pattern in UBOOT_ENV_PATTERNS:
                        idx = 0
                        hits = 0
                        while hits < 128:
                            idx = buf.find(pattern, idx)
                            if idx < 0:
                                break
                            hits += 1
                            win_start = max(0, idx - 512)
                            win_end = min(len(buf), idx + 4096)
                            count = sum(
                                1 for p2 in UBOOT_ENV_PATTERNS
                                if buf.find(p2, win_start, win_end) >= 0
                            )
                            if count > best_count:
                                best_count = count
                                best_abs_offset = buf_start + idx
                            idx += len(pattern)

                    base_offset += len(chunk)
                    prev_tail = buf[-_SCAN_OVERLAP_BYTES:] if len(buf) > _SCAN_OVERLAP_BYTES else buf

                if best_abs_offset < 0 or best_count < 3:
                    return {}

                # Read a bounded 68 KiB window around the best match
                read_start = max(0, best_abs_offset - 256)
                f.seek(read_start)
                window = f.read(65536 + 512)
        except OSError:
            return {}

        local_offset = best_abs_offset - read_start
        start = local_offset
        for offset in range(local_offset, max(0, local_offset - 256), -1):
            byte = window[offset]
            if byte == 0 or (byte < 0x20 and byte not in (0x0A, 0x0D)):
                start = offset + 1
                break

        env_vars: dict[str, str] = {}
        end = min(start + 65536, len(window))
        pos = start
        while pos < end:
            null_pos = window.find(b"\x00", pos, end)
            if null_pos < 0 or null_pos == pos:
                break

            entry = window[pos:null_pos]
            try:
                entry_str = entry.decode("ascii")
            except UnicodeDecodeError:
                pos = null_pos + 1
                continue

            if "=" in entry_str:
                key, _, value = entry_str.partition("=")
                if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", key):
                    env_vars[key] = value
            pos = null_pos + 1

        return env_vars

    def _parse_mtd_partitions(self, path: str) -> list[MTDPartition]:
        """Search firmware in bounded chunks for mtdparts= string and parse partitions.

        Format: mtdparts=<mtddef>[;<mtddef>...]
        mtddef: <mtd-id>:<partdef>[,<partdef>...]
        partdef: <size>[@<offset>](<name>)[ro]
        """
        mtdparts_raw: bytes | None = None
        try:
            with open(path, "rb") as f:
                prev_tail = b""
                while True:
                    chunk = f.read(_SCAN_CHUNK_BYTES)
                    if not chunk:
                        break
                    buf = prev_tail + chunk
                    idx = buf.find(b"mtdparts=")
                    if idx >= 0:
                        # Ensure we have up to 2048 bytes after the match
                        after = buf[idx + 9:]
                        if len(after) < 2048:
                            after += f.read(2048 - len(after))
                        mtdparts_raw = after[:2048]
                        break
                    prev_tail = buf[-32:] if len(buf) > 32 else buf
        except OSError:
            return []

        if mtdparts_raw is None:
            return []

        end = 0
        while end < len(mtdparts_raw):
            if mtdparts_raw[end] in (0, 0x0A, 0x0D):
                break
            end += 1

        try:
            mtdparts_str = mtdparts_raw[:end].decode("ascii", errors="replace")
        except Exception:
            return []

        partitions: list[MTDPartition] = []

        for mtddef in mtdparts_str.split(";"):
            if ":" in mtddef:
                _, _, partdefs = mtddef.partition(":")
            else:
                partdefs = mtddef

            for partdef in partdefs.split(","):
                partdef = partdef.strip()
                if not partdef:
                    continue

                m = re.match(
                    r"((?:0[xX][0-9a-fA-F]+|\d+)[kKmMgG]?)(?:@((?:0[xX][0-9a-fA-F]+|\d+)[kKmMgG]?))?\(([^)]+)\)",
                    partdef,
                )
                if not m:
                    m2 = re.match(r"-\(([^)]+)\)", partdef)
                    if m2:
                        partitions.append(MTDPartition(
                            name=m2.group(1),
                            offset=None,
                            size=0,
                        ))
                    continue

                size_str = m.group(1)
                offset_str = m.group(2)
                name = m.group(3)

                size = self._parse_size(size_str)
                offset = self._parse_size(offset_str) if offset_str else None
                if size is None:
                    continue

                partitions.append(MTDPartition(
                    name=name,
                    offset=offset,
                    size=size,
                ))

        return partitions

    @staticmethod
    def _parse_size(s: str) -> int | None:
        """Parse a size string like '0x40000', '256k', '4m' into bytes."""
        s = s.strip()
        if not s:
            return 0

        multiplier = 1
        if s[-1].lower() == "k":
            multiplier = 1024
            s = s[:-1]
        elif s[-1].lower() == "m":
            multiplier = 1024 * 1024
            s = s[:-1]
        elif s[-1].lower() == "g":
            multiplier = 1024 * 1024 * 1024
            s = s[:-1]

        try:
            if s.startswith(("0x", "0X")):
                return int(s, 16) * multiplier
            return int(s, 10) * multiplier
        except ValueError:
            return None

    def _to_cache(self, metadata: FirmwareImageMetadata) -> dict:
        """Serialize metadata to JSON-compatible dict for caching."""
        return {
            "file_size": metadata.file_size,
            "sections": [asdict(s) for s in metadata.sections],
            "uboot_header": asdict(metadata.uboot_header) if metadata.uboot_header else None,
            "uboot_env": metadata.uboot_env,
            "mtd_partitions": [asdict(p) for p in metadata.mtd_partitions],
        }

    def _from_cache(self, data: dict) -> FirmwareImageMetadata:
        """Deserialize cached metadata."""
        return FirmwareImageMetadata(
            file_size=data["file_size"],
            sections=[FirmwareSection(**s) for s in data.get("sections", [])],
            uboot_header=UBootHeader(**data["uboot_header"]) if data.get("uboot_header") else None,
            uboot_env=data.get("uboot_env", {}),
            mtd_partitions=[MTDPartition(**p) for p in data.get("mtd_partitions", [])],
        )

import asyncio
import hashlib
import logging
import os
import re
import shutil
import uuid

import aiofiles
from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.emulation_session import EmulationSession
from app.models.firmware import Firmware
from app.models.fuzzing import FuzzingCampaign
from app.models.project import Project

logger = logging.getLogger(__name__)


def _sanitize_filename(name: str) -> str:
    """Sanitize a user-supplied filename to prevent path traversal and OS issues.

    Strips directory components, replaces unsafe characters, and limits length.
    """
    # Take only the basename (strip any path components / traversal)
    name = os.path.basename(name.replace("\\", "/"))
    # Replace anything that isn't alphanumeric, dot, hyphen, or underscore
    name = re.sub(r"[^\w.\-]", "_", name)
    # Collapse consecutive underscores
    name = re.sub(r"__+", "_", name)
    # Strip leading dots (no hidden files / no "..") and leading underscores
    name = name.lstrip("._")
    # Limit to 200 chars to stay within filesystem limits
    name = name[:200]
    return name or "firmware.bin"


class UploadSizeLimitError(ValueError):
    """Raised when an uploaded firmware exceeds max_upload_size_mb."""


class FirmwareService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.settings = get_settings()

    async def upload(
        self,
        project_id: uuid.UUID,
        file: UploadFile,
        version_label: str | None = None,
    ) -> Firmware:
        # Verify project exists before writing up to max_upload_size_mb to disk
        proj_res = await self.db.execute(
            select(Project.id).where(Project.id == project_id)
        )
        if proj_res.scalar_one_or_none() is None:
            raise LookupError("Project not found")

        firmware_id = uuid.uuid4()
        firmware_dir = os.path.join(
            self.settings.storage_root,
            "projects",
            str(project_id),
            "firmware",
            str(firmware_id),
        )
        os.makedirs(firmware_dir, exist_ok=True)

        raw_filename = (file.filename or "firmware.bin").strip()
        bounded_original = os.path.basename(raw_filename.replace("\\", "/"))[:255] or "firmware.bin"
        filename = _sanitize_filename(raw_filename)
        storage_path = os.path.join(firmware_dir, filename)
        max_bytes = self.settings.max_upload_size_mb * 1024 * 1024
        sha256_hash = hashlib.sha256()
        file_size = 0

        try:
            async with aiofiles.open(storage_path, "wb") as out_file:
                while chunk := await file.read(65536):
                    file_size += len(chunk)
                    if file_size > max_bytes:
                        raise UploadSizeLimitError(
                            f"File exceeds maximum upload size of {self.settings.max_upload_size_mb} MB"
                        )
                    sha256_hash.update(chunk)
                    await out_file.write(chunk)

            firmware = Firmware(
                id=firmware_id,
                project_id=project_id,
                original_filename=bounded_original,
                sha256=sha256_hash.hexdigest(),
                file_size=file_size,
                storage_path=storage_path,
                version_label=version_label[:100] if version_label else None,
            )
            self.db.add(firmware)
            await self.db.flush()
            return firmware
        except Exception:
            shutil.rmtree(firmware_dir, ignore_errors=True)
            raise

    async def get_by_project(self, project_id: uuid.UUID) -> Firmware | None:
        """Get the active firmware for a project: latest unpacked, falling back to latest uploaded."""
        unpacked_result = await self.db.execute(
            select(Firmware)
            .where(
                Firmware.project_id == project_id,
                Firmware.extracted_path.isnot(None),
            )
            .order_by(Firmware.created_at.desc())
            .limit(1)
        )
        firmware = unpacked_result.scalar_one_or_none()
        if firmware is not None:
            return firmware

        latest_result = await self.db.execute(
            select(Firmware)
            .where(Firmware.project_id == project_id)
            .order_by(Firmware.created_at.desc())
            .limit(1)
        )
        return latest_result.scalar_one_or_none()

    async def get_by_id(self, firmware_id: uuid.UUID) -> Firmware | None:
        """Get a specific firmware by its ID."""
        result = await self.db.execute(
            select(Firmware).where(Firmware.id == firmware_id)
        )
        return result.scalar_one_or_none()

    async def list_by_project(self, project_id: uuid.UUID) -> list[Firmware]:
        """List all firmware for a project, ordered by creation time."""
        result = await self.db.execute(
            select(Firmware)
            .where(Firmware.project_id == project_id)
            .order_by(Firmware.created_at)
        )
        return list(result.scalars().all())

    async def delete(self, firmware: Firmware) -> None:
        """Stop active dynamic sessions, delete DB record, then remove files post-commit."""
        # Stop active emulation/fuzzing containers referencing this firmware
        try:
            from app.services.emulation_service import EmulationService

            emu_res = await self.db.execute(
                select(EmulationSession).where(
                    EmulationSession.firmware_id == firmware.id,
                    EmulationSession.status.in_(("starting", "running", "error")),
                )
            )
            emu_svc = EmulationService(self.db)
            for session in emu_res.scalars().all():
                try:
                    try:
                        await emu_svc.stop_session(session.id, project_id=firmware.project_id)
                    except TypeError:
                        await emu_svc.stop_session(session.id)
                except Exception:
                    logger.warning(
                        "Failed to stop emulation session %s during firmware delete",
                        session.id,
                        exc_info=True,
                    )
        except Exception:
            logger.warning("Emulation cleanup failed during firmware delete", exc_info=True)

        try:
            from app.services.fuzzing_service import FuzzingService

            fuzz_res = await self.db.execute(
                select(FuzzingCampaign).where(
                    FuzzingCampaign.firmware_id == firmware.id,
                    FuzzingCampaign.status.in_(("starting", "running", "error")),
                )
            )
            fuzz_svc = FuzzingService(self.db)
            for campaign in fuzz_res.scalars().all():
                try:
                    await fuzz_svc.stop_campaign(campaign.id, firmware.project_id)
                except Exception:
                    logger.warning(
                        "Failed to stop fuzzing campaign %s during firmware delete",
                        campaign.id,
                        exc_info=True,
                    )
        except Exception:
            logger.warning("Fuzzing cleanup failed during firmware delete", exc_info=True)

        target_dir: str | None = None
        if firmware.storage_path:
            target_dir = os.path.dirname(firmware.storage_path)
        elif firmware.extracted_path:
            target_dir = os.path.dirname(firmware.extracted_path)

        await self.db.delete(firmware)
        await self.db.commit()

        # Remove files from disk only after DB deletion commits
        if target_dir and os.path.isdir(target_dir):
            await asyncio.to_thread(shutil.rmtree, target_dir, True)

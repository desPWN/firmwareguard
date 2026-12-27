"""Project export and import endpoints."""

import os
import re
import tempfile
import uuid

import aiofiles
from fastapi import APIRouter, Depends, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from starlette.background import BackgroundTask

from app.config import get_settings
from app.database import get_db
from app.models.project import Project
from app.schemas.project import ProjectResponse
from app.services.export_service import ExportService
from app.services.import_service import ImportService

router = APIRouter(
    prefix="/api/v1/projects",
    tags=["export-import"],
)


def _safe_download_stem(name: str, fallback: str = "project") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (name or "").strip()).strip("._")[:100]
    return cleaned or fallback


def _cleanup_file(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


async def _get_project_or_404(project_id: uuid.UUID, db: AsyncSession) -> Project:
    result = await db.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    if not project:
        raise HTTPException(404, "Project not found")
    return project


@router.post("/{project_id}/export")
async def export_project(
    project_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    """Export a project as a .firmwareguard archive streamed from a temp file."""
    project = await _get_project_or_404(project_id, db)
    svc = ExportService(db)

    try:
        tmp_path = await svc.export_project_to_file(project_id)
    except ValueError as e:
        raise HTTPException(400, str(e))

    safe_name = _safe_download_stem(project.name)
    filename = f"{safe_name}.firmwareguard"

    return FileResponse(
        path=tmp_path,
        media_type="application/zip",
        filename=filename,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
        background=BackgroundTask(_cleanup_file, tmp_path),
    )


@router.post("/import", response_model=ProjectResponse)
async def import_project(
    file: UploadFile,
    db: AsyncSession = Depends(get_db),
):
    """Import a .firmwareguard archive as a new project (disk-spooled to avoid RAM OOM)."""
    if not file.filename or not (
        file.filename.endswith(".firmwareguard")
        or file.filename.endswith(".zip")
    ):
        raise HTTPException(
            400,
            "Invalid file type. Please upload a .firmwareguard archive.",
        )

    settings = get_settings()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    fd, tmp_path = tempfile.mkstemp(prefix="fg_import_", suffix=".firmwareguard")
    os.close(fd)

    try:
        total_bytes = 0
        async with aiofiles.open(tmp_path, "wb") as out_file:
            while chunk := await file.read(65536):
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise HTTPException(
                        413,
                        f"Archive exceeds maximum upload size of {settings.max_upload_size_mb} MB",
                    )
                await out_file.write(chunk)

        if total_bytes == 0:
            raise HTTPException(400, "Empty file")

        svc = ImportService(db)
        try:
            project = await svc.import_project(tmp_path)
        except ValueError as e:
            raise HTTPException(400, str(e))

        await db.flush()
        result = await db.execute(
            select(Project)
            .where(Project.id == project.id)
            .options(selectinload(Project.firmware))
        )
        return result.scalar_one()
    finally:
        _cleanup_file(tmp_path)

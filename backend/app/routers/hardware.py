"""REST endpoints for Hardware Flash Programmer extraction (CH341A/B, XGecu T48, Raspberry Pi SPI, etc.)."""

from __future__ import annotations

import asyncio
import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.project import Project
from app.routers.firmware import _run_unpack_background
from app.schemas.hardware import (
    ChipProbeRequest,
    ChipProbeResponse,
    FlashDumpImportRequest,
    FlashDumpJobResponse,
    FlashDumpStartRequest,
    HardwareBridgeStatusResponse,
)
from app.services.hardware_service import HardwareFlashService

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/projects/{project_id}/hardware",
    tags=["hardware"],
)

# In-memory tracker for auto-import / auto-unpack metadata per bridge job_id
_JOB_META: dict[str, dict] = {}


async def _ensure_project(project_id: uuid.UUID, db: AsyncSession) -> Project:
    res = await db.execute(select(Project).where(Project.id == project_id))
    project = res.scalar_one_or_none()
    if not project:
        raise HTTPException(404, "Project not found")
    return project


@router.get("/status", response_model=HardwareBridgeStatusResponse)
async def hardware_bridge_status(
    project_id: uuid.UUID,
    bridge_url: str | None = Query(None, description="Optional override URL (e.g. Raspberry Pi LAN IP)"),
    db: AsyncSession = Depends(get_db),
):
    """Check Hardware Flash Bridge connectivity, detected USB programmers, and available presets."""
    await _ensure_project(project_id, db)
    svc = HardwareFlashService(db)
    try:
        return await svc.get_status(bridge_url=bridge_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/stop")
async def hardware_stop_bridge(
    project_id: uuid.UUID,
    bridge_url: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Gracefully stop the running Hardware Flash Bridge server."""
    await _ensure_project(project_id, db)
    svc = HardwareFlashService(db)
    try:
        return await svc.stop_bridge(bridge_url=bridge_url)
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/probe", response_model=ChipProbeResponse)
async def hardware_probe_chip(
    project_id: uuid.UUID,
    body: ChipProbeRequest,
    db: AsyncSession = Depends(get_db),
):
    """Probe and identify the flash chip attached to the selected programmer."""
    await _ensure_project(project_id, db)
    svc = HardwareFlashService(db)
    try:
        return await svc.probe_chip(
            programmer=body.programmer,
            chip=body.chip,
            options=body.options,
            bridge_url=body.bridge_url,
        )
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/dump", response_model=FlashDumpJobResponse, status_code=202)
async def hardware_start_dump(
    project_id: uuid.UUID,
    body: FlashDumpStartRequest,
    db: AsyncSession = Depends(get_db),
):
    """Start an asynchronous flash extraction job on the Hardware Flash Bridge."""
    await _ensure_project(project_id, db)
    svc = HardwareFlashService(db)
    try:
        job = await svc.start_dump(
            programmer=body.programmer,
            chip=body.chip,
            verify_double_read=body.verify_double_read,
            options=body.options,
            bridge_url=body.bridge_url,
        )
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    _JOB_META[job.job_id] = {
        "project_id": project_id,
        "bridge_url": body.bridge_url,
        "auto_import": body.auto_import,
        "auto_unpack": body.auto_unpack,
        "version_label": body.version_label,
        "imported_firmware_id": None,
        "unpack_started": False,
    }
    return job


@router.get("/jobs/{job_id}", response_model=FlashDumpJobResponse)
async def hardware_get_job(
    project_id: uuid.UUID,
    job_id: str,
    bridge_url: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Poll hardware dump job progress; automatically imports & unpacks on completion if requested."""
    project = await _ensure_project(project_id, db)
    meta = _JOB_META.get(job_id)
    effective_url = bridge_url or (meta.get("bridge_url") if meta else None)

    svc = HardwareFlashService(db)
    try:
        job = await svc.get_job(job_id, bridge_url=effective_url)
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    if meta and meta.get("project_id") == project_id:
        if job.status == "completed" and meta.get("auto_import") and not meta.get("imported_firmware_id"):
            try:
                fw = await svc.import_job_dump(
                    project_id,
                    job_id,
                    bridge_url=effective_url,
                    version_label=meta.get("version_label"),
                )
                meta["imported_firmware_id"] = fw.id
                if meta.get("auto_unpack") and project.status != "unpacking":
                    project.status = "unpacking"
                    await db.commit()
                    asyncio.create_task(_run_unpack_background(project_id, fw.id, fw.storage_path))
                    meta["unpack_started"] = True
                else:
                    await db.commit()
            except Exception as exc:
                logger.exception("Auto-import failed for hardware dump job %s", job_id)
                job.error = f"Dump succeeded, but project import failed: {exc}"

        job.imported_firmware_id = meta.get("imported_firmware_id")
        job.unpack_started = bool(meta.get("unpack_started"))

    return job


@router.post("/jobs/{job_id}/cancel", response_model=FlashDumpJobResponse)
async def hardware_cancel_job(
    project_id: uuid.UUID,
    job_id: str,
    bridge_url: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Cancel an active flash dump job."""
    await _ensure_project(project_id, db)
    meta = _JOB_META.get(job_id)
    effective_url = bridge_url or (meta.get("bridge_url") if meta else None)
    svc = HardwareFlashService(db)
    try:
        return await svc.cancel_job(job_id, bridge_url=effective_url)
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/jobs/{job_id}/import", response_model=FlashDumpJobResponse)
async def hardware_import_dump(
    project_id: uuid.UUID,
    job_id: str,
    body: FlashDumpImportRequest,
    db: AsyncSession = Depends(get_db),
):
    """Import a completed hardware dump into the project as a Firmware image and optionally unpack it."""
    project = await _ensure_project(project_id, db)
    meta = _JOB_META.get(job_id) or {}
    effective_url = body.bridge_url or meta.get("bridge_url")

    svc = HardwareFlashService(db)
    try:
        fw = await svc.import_job_dump(
            project_id,
            job_id,
            bridge_url=effective_url,
            filename=body.filename,
            version_label=body.version_label,
        )
        job = await svc.get_job(job_id, bridge_url=effective_url)
    except ConnectionError as exc:
        raise HTTPException(503, str(exc))
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    unpack_started = False
    if body.auto_unpack and project.status != "unpacking":
        project.status = "unpacking"
        await db.commit()
        asyncio.create_task(_run_unpack_background(project_id, fw.id, fw.storage_path))
        unpack_started = True
    else:
        await db.commit()

    _JOB_META[job_id] = {
        "project_id": project_id,
        "bridge_url": effective_url,
        "auto_import": True,
        "auto_unpack": body.auto_unpack,
        "version_label": body.version_label,
        "imported_firmware_id": fw.id,
        "unpack_started": unpack_started,
    }
    job.imported_firmware_id = fw.id
    job.unpack_started = unpack_started
    return job

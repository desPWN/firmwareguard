"""Global REST endpoints for managing pre-built emulation kernels."""

import logging
import os
import tempfile

import aiofiles
from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import Response

from app.schemas.kernel import KernelListResponse, KernelResponse
from app.services.kernel_service import (
    SUPPORTED_ARCHITECTURES,
    KernelService,
    _validate_kernel_name,
)

logger = logging.getLogger(__name__)

MAX_KERNEL_SIZE = 100 * 1024 * 1024  # 100 MB
_STREAM_CHUNK_SIZE = 65536

router = APIRouter(
    prefix="/api/v1/kernels",
    tags=["kernels"],
)


async def _stream_upload_to_temp(
    upload: UploadFile,
    dest_dir: str,
    prefix: str,
    label: str,
    max_bytes: int = MAX_KERNEL_SIZE,
) -> str:
    """Stream an UploadFile to a temp file enforcing max_bytes (HTTP 413 on overflow)."""
    os.makedirs(dest_dir, exist_ok=True)
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=prefix, dir=dest_dir)
    os.close(tmp_fd)

    total = 0
    try:
        async with aiofiles.open(tmp_path, "wb") as out:
            while True:
                chunk = await upload.read(_STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        413,
                        f"{label} exceeds {max_bytes // (1024 * 1024)}MB limit",
                    )
                await out.write(chunk)

        if total == 0:
            raise HTTPException(400, f"{label} is empty")

        return tmp_path
    except BaseException:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


@router.get("", response_model=KernelListResponse)
async def list_kernels(architecture: str | None = None):
    """List available kernels, optionally filtered by architecture."""
    svc = KernelService()
    kernels = svc.list_kernels(architecture=architecture)
    return KernelListResponse(
        kernels=[KernelResponse(**k) for k in kernels],
        total=len(kernels),
    )


@router.post("", response_model=KernelResponse, status_code=201)
async def upload_kernel(
    file: UploadFile = File(...),
    name: str = Form(...),
    architecture: str = Form(...),
    description: str = Form(default=""),
):
    """Upload a pre-built Linux kernel for emulation (streamed with size cap)."""
    svc = KernelService()
    try:
        svc._validate_upload_preconditions(name, architecture)
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    tmp_path = await _stream_upload_to_temp(
        file, svc._kernel_dir, prefix=".kernel_up_", label="Kernel file"
    )
    try:
        info = await svc.install_kernel_from_file(
            tmp_path=tmp_path,
            name=name,
            architecture=architecture,
            description=description,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return KernelResponse(**info)


@router.post("/{kernel_name}/initrd", response_model=KernelResponse)
async def upload_initrd(
    kernel_name: str,
    file: UploadFile = File(...),
):
    """Upload an initrd/initramfs to pair with an existing kernel (streamed with size cap)."""
    svc = KernelService()
    try:
        _validate_kernel_name(kernel_name)
        if not os.path.isfile(svc._kernel_path(kernel_name)):
            raise ValueError(f"Kernel '{kernel_name}' not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    tmp_path = await _stream_upload_to_temp(
        file, svc._kernel_dir, prefix=".initrd_up_", label="Initrd file"
    )
    try:
        info = await svc.install_initrd_from_file(
            tmp_path=tmp_path,
            kernel_name=kernel_name,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return KernelResponse(**info)


@router.delete("/{kernel_name}", status_code=204)
async def delete_kernel(kernel_name: str):
    """Delete a kernel and its sidecar/companion files."""
    svc = KernelService()
    try:
        svc.delete_kernel(kernel_name)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return Response(status_code=204)

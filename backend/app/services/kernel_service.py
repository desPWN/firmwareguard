"""Service for managing pre-built Linux kernels for system-mode emulation.

Kernels are a global resource (not per-project). The filesystem is the source
of truth -- no database table needed. JSON sidecar files store metadata
alongside each kernel binary.
"""

import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import tempfile
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import aiofiles
import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)

SUPPORTED_ARCHITECTURES = {"arm", "aarch64", "mips", "mipsel", "x86", "x86_64"}
_RESERVED_KERNEL_SUFFIXES = (".json", ".initrd", ".dtb")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}

# Patterns for guessing architecture from filename (order matters: check
# more-specific names first to avoid "mips" matching "mipsel").
_ARCH_PATTERNS: list[tuple[str, str]] = [
    ("mipsel", "mipsel"),
    ("mips", "mips"),
    ("aarch64", "aarch64"),
    ("arm64", "aarch64"),
    ("arm", "arm"),
    ("x86_64", "x86_64"),
    ("x86", "x86"),
    ("i386", "x86"),
]


def _guess_arch(filename: str) -> str | None:
    """Heuristic: guess architecture from a kernel filename."""
    lower = filename.lower()
    for pattern, arch in _ARCH_PATTERNS:
        if pattern in lower:
            return arch
    return None


def _validate_companion_name(name: str, label: str = "filename") -> None:
    """Validate a flat filename inside the kernel directory (no path traversal)."""
    if not name or not name.strip():
        raise ValueError(f"{label} must not be empty")
    if name.startswith("."):
        raise ValueError(f"{label} must not start with '.'")
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(f"{label} must not contain '/', '\\', or '..'")
    if not re.match(r"^[a-zA-Z0-9._-]+$", name):
        raise ValueError(
            f"{label} may only contain alphanumeric characters, "
            "hyphens, underscores, and dots"
        )


def _validate_kernel_name(name: str) -> None:
    """Raise ValueError if kernel name is invalid or collides with sidecar/companion files."""
    _validate_companion_name(name, label="Kernel name")
    lower = name.lower()
    if any(lower.endswith(suffix) for suffix in _RESERVED_KERNEL_SUFFIXES):
        raise ValueError(
            "Kernel name must not end with reserved extensions (.json, .initrd, .dtb)"
        )


def _is_public_global_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable unicast public IP addresses."""
    ip = ipaddress.ip_address(ip_str)
    # Unwrap IPv6-mapped IPv4 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_reserved
        and not ip.is_multicast
        and not ip.is_unspecified
    )


def _parse_and_check_url_syntax(url: str) -> tuple[str, str, int, str]:
    """Validate URL scheme/host syntax and return (scheme, hostname, port, path_and_query)."""
    if len(url) > 2048:
        raise ValueError("URL too long (max 2048 characters)")

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}' — only http and https are allowed"
        )

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not allowed")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL has no hostname")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid URL port: {port}")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    return parsed.scheme, hostname, port, path


def _validate_download_url(url: str) -> list[str]:
    """Synchronous URL & DNS validation for safe downloading (SSRF prevention).

    Rejects private, loopback, link-local, CGNAT (100.64.0.0/10), multicast,
    unspecified, and reserved IPs, as well as non-HTTP(S) schemes.
    Returns the list of validated public IP strings.
    """
    _, hostname, port, _ = _parse_and_check_url_syntax(url)

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname '{hostname}': {exc}") from exc

    if not addr_infos:
        raise ValueError(f"Hostname '{hostname}' did not resolve to any address")

    resolved_ips: list[str] = []
    for _, _, _, _, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        if not _is_public_global_ip(ip_str):
            raise ValueError(
                f"URL resolves to non-public IP address ({ip_str}) — "
                "downloads from private/loopback/link-local/CGNAT/multicast networks are blocked"
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    return resolved_ips


async def _resolve_and_validate_url(url: str) -> tuple[str, str, int, str, str]:
    """Async DNS resolution + SSRF validation returning (scheme, host, port, path, pinned_ip)."""
    scheme, hostname, port, path = _parse_and_check_url_syntax(url)

    loop = asyncio.get_running_loop()
    try:
        addr_infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname '{hostname}': {exc}") from exc

    if not addr_infos:
        raise ValueError(f"Hostname '{hostname}' did not resolve to any address")

    validated_ips: list[str] = []
    for _, _, _, _, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        if not _is_public_global_ip(ip_str):
            raise ValueError(
                f"URL resolves to non-public IP address ({ip_str}) — "
                "downloads from private/loopback/link-local/CGNAT/multicast networks are blocked"
            )
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    return scheme, hostname, port, path, validated_ips[0]


def _format_pinned_url(scheme: str, pinned_ip: str, port: int, path: str) -> str:
    """Build a direct IP URL so httpx connects strictly to the validated IP (blocks DNS rebinding)."""
    host_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{host_literal}{path}"
    return f"{scheme}://{host_literal}:{port}{path}"


class KernelService:
    """Manages pre-built Linux kernels on the local filesystem."""

    def __init__(self) -> None:
        self._kernel_dir = get_settings().emulation_kernel_dir

    def _kernel_path(self, name: str) -> str:
        return os.path.join(self._kernel_dir, name)

    def _sidecar_path(self, name: str) -> str:
        return os.path.join(self._kernel_dir, f"{name}.json")

    def _safe_companion_path(self, filename: str) -> str | None:
        """Resolve a companion filename strictly inside self._kernel_dir."""
        try:
            _validate_companion_name(filename, label="Companion filename")
        except ValueError:
            logger.warning("Rejected unsafe companion filename in sidecar: %r", filename)
            return None

        real_dir = os.path.realpath(self._kernel_dir)
        candidate = os.path.realpath(os.path.join(real_dir, filename))
        if not candidate.startswith(real_dir + os.sep):
            logger.warning("Rejected escaping companion path in sidecar: %r", filename)
            return None
        return candidate if os.path.isfile(candidate) else None

    def _read_sidecar(self, name: str) -> dict | None:
        path = self._sidecar_path(name)
        if not os.path.isfile(path):
            return None
        try:
            with open(path) as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            logger.warning("Failed to read sidecar for kernel %s", name)
            return None

    def _initrd_path(self, kernel_name: str) -> str | None:
        """Return the path to a kernel's companion initrd, if it exists."""
        sidecar = self._read_sidecar(kernel_name)
        if sidecar and isinstance(sidecar.get("initrd"), str):
            safe = self._safe_companion_path(sidecar["initrd"])
            if safe:
                return safe

        return self._safe_companion_path(f"{kernel_name}.initrd")

    def _dtb_path(self, kernel_name: str) -> str | None:
        """Return the path to a kernel's companion dtb, if it exists."""
        sidecar = self._read_sidecar(kernel_name)
        if sidecar and isinstance(sidecar.get("dtb"), str):
            safe = self._safe_companion_path(sidecar["dtb"])
            if safe:
                return safe

        return self._safe_companion_path(f"{kernel_name}.dtb")

    def _kernel_info(self, name: str) -> dict:
        """Build kernel info dict for a single kernel."""
        kernel_path = self._kernel_path(name)
        sidecar = self._read_sidecar(name)

        try:
            stat = os.stat(kernel_path)
            file_size = stat.st_size
            mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        except OSError:
            file_size = 0
            mtime = datetime.now(timezone.utc).isoformat()

        if sidecar:
            architecture = sidecar.get("architecture", _guess_arch(name) or "unknown")
            description = sidecar.get("description", "")
            uploaded_at = sidecar.get("uploaded_at", mtime)
        else:
            architecture = _guess_arch(name) or "unknown"
            description = ""
            uploaded_at = mtime

        initrd_path = self._initrd_path(name)
        dtb_path = self._dtb_path(name)

        return {
            "name": name,
            "architecture": architecture,
            "description": description,
            "file_size": file_size,
            "uploaded_at": uploaded_at,
            "has_initrd": initrd_path is not None,
            "has_dtb": dtb_path is not None,
        }

    def list_kernels(self, architecture: str | None = None) -> list[dict]:
        """List all available kernels, optionally filtered by architecture."""
        if not os.path.isdir(self._kernel_dir):
            return []

        kernels = []
        for entry in os.scandir(self._kernel_dir):
            if entry.name.startswith("."):
                continue
            if any(entry.name.lower().endswith(s) for s in _RESERVED_KERNEL_SUFFIXES):
                continue
            if not entry.is_file():
                continue

            info = self._kernel_info(entry.name)

            if architecture and info["architecture"] != architecture:
                continue

            kernels.append(info)

        kernels.sort(key=lambda k: k["name"])
        return kernels

    def get_kernel(self, name: str) -> dict:
        """Get info for a single kernel by name."""
        _validate_kernel_name(name)
        kernel_path = self._kernel_path(name)
        if not os.path.isfile(kernel_path):
            raise ValueError(f"Kernel '{name}' not found")
        return self._kernel_info(name)

    def _validate_upload_preconditions(self, name: str, architecture: str) -> None:
        """Validate name, architecture, and non-collision before storing a kernel."""
        _validate_kernel_name(name)
        if architecture not in SUPPORTED_ARCHITECTURES:
            raise ValueError(
                f"Unsupported architecture '{architecture}'. "
                f"Supported: {', '.join(sorted(SUPPORTED_ARCHITECTURES))}"
            )
        if os.path.exists(self._kernel_path(name)):
            raise ValueError(f"Kernel '{name}' already exists")

    async def install_kernel_from_file(
        self,
        tmp_path: str,
        name: str,
        architecture: str,
        description: str,
        source_url: str | None = None,
    ) -> dict:
        """Validate kernel magic bytes on a staged temp file and atomically install it."""
        from app.services.emulation_service import _validate_kernel_file

        self._validate_upload_preconditions(name, architecture)

        is_valid, reason = await asyncio.to_thread(_validate_kernel_file, tmp_path)
        if not is_valid:
            raise ValueError(f"File is not a valid kernel image: {reason}")

        os.makedirs(self._kernel_dir, exist_ok=True)
        kernel_path = self._kernel_path(name)

        # Atomic move (falls back to shutil.move across filesystems)
        await asyncio.to_thread(shutil.move, tmp_path, kernel_path)

        sidecar: dict = {
            "architecture": architecture,
            "description": description,
            "uploaded_at": datetime.now(timezone.utc).isoformat(),
        }
        if source_url:
            sidecar["source_url"] = source_url

        async with aiofiles.open(self._sidecar_path(name), "w") as f:
            await f.write(json.dumps(sidecar, indent=2))

        return self._kernel_info(name)

    async def upload_kernel(
        self,
        name: str,
        architecture: str,
        description: str,
        file_data: bytes,
    ) -> dict:
        """Validate magic bytes and write a kernel binary + sidecar JSON."""
        self._validate_upload_preconditions(name, architecture)
        if not file_data:
            raise ValueError("Kernel file is empty")

        os.makedirs(self._kernel_dir, exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".kernel_up_", dir=self._kernel_dir)
        os.close(tmp_fd)
        try:
            async with aiofiles.open(tmp_path, "wb") as f:
                await f.write(file_data)
            return await self.install_kernel_from_file(
                tmp_path, name, architecture, description
            )
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def delete_kernel(self, name: str) -> None:
        """Delete a kernel binary, its sidecar, and companion initrd/dtb files."""
        _validate_kernel_name(name)
        kernel_path = self._kernel_path(name)
        if not os.path.isfile(kernel_path):
            raise ValueError(f"Kernel '{name}' not found")

        # Collect companion paths before deleting sidecar
        companions: set[str] = set()
        initrd = self._initrd_path(name)
        if initrd:
            companions.add(initrd)
        dtb = self._dtb_path(name)
        if dtb:
            companions.add(dtb)

        os.remove(kernel_path)

        sidecar_path = self._sidecar_path(name)
        if os.path.isfile(sidecar_path):
            os.remove(sidecar_path)

        for comp_path in companions:
            if os.path.isfile(comp_path):
                try:
                    os.remove(comp_path)
                except OSError:
                    logger.warning("Failed to delete companion file %s", comp_path)

    def find_kernel_for_arch(self, architecture: str) -> dict | None:
        """Return the first kernel matching the given architecture, or None."""
        kernels = self.list_kernels(architecture=architecture)
        return kernels[0] if kernels else None

    async def install_initrd_from_file(
        self,
        tmp_path: str,
        kernel_name: str,
    ) -> dict:
        """Atomically install a staged initrd file for an existing kernel."""
        _validate_kernel_name(kernel_name)
        kernel_path = self._kernel_path(kernel_name)
        if not os.path.isfile(kernel_path):
            raise ValueError(f"Kernel '{kernel_name}' not found")

        initrd_name = f"{kernel_name}.initrd"
        initrd_path = os.path.join(self._kernel_dir, initrd_name)
        size = os.path.getsize(tmp_path)
        await asyncio.to_thread(shutil.move, tmp_path, initrd_path)

        sidecar_path = self._sidecar_path(kernel_name)
        sidecar = self._read_sidecar(kernel_name) or {}
        sidecar["initrd"] = initrd_name
        async with aiofiles.open(sidecar_path, "w") as f:
            await f.write(json.dumps(sidecar, indent=2))

        logger.info(
            "Uploaded initrd %s for kernel %s (%d bytes)",
            initrd_name, kernel_name, size,
        )
        return self._kernel_info(kernel_name)

    async def upload_initrd(
        self,
        kernel_name: str,
        file_data: bytes,
    ) -> dict:
        """Upload an initrd/initramfs to pair with an existing kernel."""
        _validate_kernel_name(kernel_name)
        kernel_path = self._kernel_path(kernel_name)
        if not os.path.isfile(kernel_path):
            raise ValueError(f"Kernel '{kernel_name}' not found")
        if not file_data:
            raise ValueError("Initrd file is empty")

        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".initrd_up_", dir=self._kernel_dir)
        os.close(tmp_fd)
        try:
            async with aiofiles.open(tmp_path, "wb") as f:
                await f.write(file_data)
            return await self.install_initrd_from_file(tmp_path, kernel_name)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    async def download_kernel(
        self,
        url: str,
        name: str,
        architecture: str,
        description: str = "",
        max_size_bytes: int = 100 * 1024 * 1024,
        timeout_seconds: int = 120,
        max_redirects: int = 5,
    ) -> dict:
        """Download a kernel from a URL, validate it, and install it.

        Includes SSRF prevention: validates name/arch upfront, resolves DNS
        asynchronously, blocks private/loopback/link-local/CGNAT/multicast IPs,
        validates EVERY redirect hop manually, and pins the validated IP on each
        HTTP request (preserving Host header & TLS SNI) to prevent DNS rebinding.
        """
        # Validate target name, architecture, and collision BEFORE any network I/O
        self._validate_upload_preconditions(name, architecture)

        os.makedirs(self._kernel_dir, exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".kernel_dl_", dir=self._kernel_dir)
        os.close(tmp_fd)

        try:
            current_url = url
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(timeout_seconds, connect=30.0),
            ) as client:
                for hop in range(max_redirects + 1):
                    scheme, hostname, port, path, pinned_ip = await _resolve_and_validate_url(
                        current_url
                    )
                    pinned_url = _format_pinned_url(scheme, pinned_ip, port, path)
                    default_port = 443 if scheme == "https" else 80
                    host_header = hostname if port == default_port else f"{hostname}:{port}"
                    extensions = {"sni_hostname": hostname} if scheme == "https" else {}

                    async with client.stream(
                        "GET",
                        pinned_url,
                        headers={"Host": host_header},
                        extensions=extensions,
                    ) as response:
                        if response.status_code in _REDIRECT_STATUSES:
                            location = response.headers.get("location")
                            if not location:
                                raise ValueError(
                                    f"HTTP {response.status_code} redirect missing Location header"
                                )
                            if hop >= max_redirects:
                                raise ValueError(
                                    f"Too many redirects (max {max_redirects})"
                                )
                            current_url = urljoin(current_url, location)
                            continue

                        response.raise_for_status()
                        downloaded = 0
                        async with aiofiles.open(tmp_path, "wb") as f:
                            async for chunk in response.aiter_bytes(chunk_size=65536):
                                downloaded += len(chunk)
                                if downloaded > max_size_bytes:
                                    raise ValueError(
                                        f"Download exceeds maximum size "
                                        f"({max_size_bytes // (1024 * 1024)}MB)"
                                    )
                                await f.write(chunk)

                        if downloaded == 0:
                            raise ValueError("Downloaded file is empty")
                        break

            return await self.install_kernel_from_file(
                tmp_path,
                name=name,
                architecture=architecture,
                description=description,
                source_url=url,
            )

        except httpx.HTTPStatusError as exc:
            raise ValueError(
                f"HTTP {exc.response.status_code} downloading kernel from {url}"
            ) from exc
        except httpx.RequestError as exc:
            raise ValueError(f"Failed to download kernel: {exc}") from exc
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

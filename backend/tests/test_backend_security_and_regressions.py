"""Regression and security tests for core backend fixes."""

from __future__ import annotations

import io
import json
import os
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.database import Base
from app.models import AnalysisCache, UARTSession
from app.preflight_db import _parse_db_url
from app.routers.auth import (
    _LOGIN_FAILURES,
    _REVOKED_TOKENS,
    _check_login_rate_limit,
    _record_login_failure,
    create_session_token,
    is_authenticated,
    revoke_session_token,
    verify_session_token,
)
from app.routers.findings import _safe_download_stem
from app.schemas.emulation import PortForward
from app.schemas.firmware import FirmwareDecryptRequest
from app.schemas.project import ProjectCreate
from app.schemas.sbom import SbomComponentResponse
from app.services.document_service import DocumentService
from app.services.file_service import MAX_READ_SIZE, FileService
from app.services.firmware_metadata_service import FirmwareMetadataService
from app.services.import_service import ImportService
from app.services.report_service import generate_markdown_report
from app.services.sbom_service import SbomService
from app.services.secrets_service import _sha_crypt, audit_firmware_secrets, crack_hash
from app.services.vulnerability_service import _build_nvd_url
from app.utils.sandbox import safe_walk
from app.utils.truncation import truncate_output
from app.workers.unpack import detect_os_info


# ── Critical #1: ImportService symlink, permissions.json, kernel_path, zip bomb ──


def _make_base_archive(extra_entries: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"archive_version": 1}))
        zf.writestr(
            "project.json",
            json.dumps({"id": str(uuid.uuid4()), "name": "Imported", "status": "ready"}),
        )
        for name, data in extra_entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.asyncio
async def test_import_blocks_symlink_escape_write_and_chmod(tmp_path: Path):
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_victim = outside_dir / "victim.txt"
    outside_victim.write_text("original")
    os.chmod(outside_victim, 0o600)
    initial_mode = os.stat(outside_victim).st_mode & 0o777

    fw_id = str(uuid.uuid4())
    archive = _make_base_archive({
        f"firmware/{fw_id}/metadata.json": json.dumps({
            "id": fw_id,
            "original_filename": "fw.bin",
            "sha256": "a" * 64,
            "kernel_path": "/etc/passwd",
        }),
        # Escaping symlink marker sorted before sibling directory
        f"firmware/{fw_id}/extracted/escape.symlink": str(outside_dir),
        f"firmware/{fw_id}/extracted/escape/pwn.txt": b"pwned",
        f"firmware/{fw_id}/extracted/ok.txt": b"hello",
        f"firmware/{fw_id}/extracted/permissions.json": json.dumps([
            {"path": str(outside_victim), "type": "file", "mode": "0o777"},
            {"path": "../../outside/victim.txt", "type": "file", "mode": "0o777"},
            {"path": "ok.txt", "type": "file", "mode": "0o4755"},
        ]),
    })

    storage = tmp_path / "storage"
    db = AsyncMock()
    db.add = MagicMock()
    svc = ImportService(db)
    svc.settings = Settings(storage_root=str(storage))

    await svc.import_project(archive)

    # Outside directory must NOT be written to or chmod'd
    assert not (outside_dir / "pwn.txt").exists()
    assert (os.stat(outside_victim).st_mode & 0o777) == initial_mode

    # Untrusted kernel_path from metadata.json must NOT be persisted verbatim
    added_fw = [
        call.args[0]
        for call in db.add.call_args_list
        if call.args and call.args[0].__class__.__name__ == "Firmware"
    ]
    assert len(added_fw) == 1
    assert added_fw[0].kernel_path != "/etc/passwd"


@pytest.mark.asyncio
async def test_import_rejects_decompression_bomb_and_cleans_up(tmp_path: Path):
    fw_id = str(uuid.uuid4())
    # Highly compressible 2 MB of zeros; set max_upload_size_mb=0 so budget is forced tiny via monkeypatch
    archive = _make_base_archive({
        f"firmware/{fw_id}/metadata.json": json.dumps({"id": fw_id, "sha256": "b" * 64}),
        f"firmware/{fw_id}/extracted/big.bin": b"\x00" * (2 * 1024 * 1024),
    })

    storage = tmp_path / "storage"
    db = AsyncMock()
    db.add = MagicMock()
    svc = ImportService(db)
    svc.settings = Settings(storage_root=str(storage))
    svc._max_uncompressed_bytes = lambda: 64 * 1024  # 64 KiB cap

    with pytest.raises(ValueError, match="uncompressed extraction limit"):
        await svc.import_project(archive)

    projects_dir = storage / "projects"
    if projects_dir.exists():
        assert list(projects_dir.iterdir()) == []


# ── Critical #2: safe_walk, FileService, SbomService, unpack symlink containment ──


def test_safe_walk_blocks_escaping_dir_and_file_symlinks(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP_SECRET")

    root = tmp_path / "rootfs"
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "usr" / "bin" / "app").write_text("ok")
    # Legitimate internal symlink
    os.symlink("usr/bin", root / "bin")
    # Escaping directory & file symlinks
    os.symlink(str(outside), root / "esc_dir")
    os.symlink(str(outside / "secret.txt"), root / "esc_file")

    found_files: list[str] = []
    for dirpath, _dirs, files in safe_walk(str(root)):
        for f in files:
            found_files.append(os.path.relpath(os.path.join(dirpath, f), root))

    assert any(p.endswith("app") for p in found_files)
    assert not any("secret.txt" in p or "esc_file" in p for p in found_files)


def test_file_service_read_bounds_virtual_search_and_symlink_oracle(tmp_path: Path):
    outside = tmp_path / "host_secret.txt"
    outside.write_text("host-only")

    ext_dir = tmp_path / "extracted"
    rootfs = ext_dir / "squashfs-root"
    jffs2 = ext_dir / "jffs2-root"
    (rootfs / "etc").mkdir(parents=True)
    jffs2.mkdir(parents=True)
    (rootfs / "etc" / "app.conf").write_text("hello world")
    (jffs2 / "nvram.conf").write_text("k=v")
    os.symlink(str(outside), rootfs / "etc" / "escape_link")

    svc = FileService(str(rootfs), extraction_dir=str(ext_dir))

    # High #35: reject negative/zero length & negative offset
    with pytest.raises(ValueError):
        svc.read_file("/rootfs/etc/app.conf", length=-1)
    with pytest.raises(ValueError):
        svc.read_file("/rootfs/etc/app.conf", length=0)
    with pytest.raises(ValueError):
        svc.read_file("/rootfs/etc/app.conf", offset=-1)
    assert svc.read_file("/rootfs/etc/app.conf", length=MAX_READ_SIZE + 9999).content == "hello world"

    # Medium #44: virtual root search never emits '/rootfs/../...'
    matches, _ = svc.search_files("*.conf", "/")
    assert "/rootfs/etc/app.conf" in matches
    assert "/jffs2-root/nvram.conf" in matches
    assert all("/../" not in m for m in matches)

    # Medium #44: escaping symlink must report broken=True (no host existence oracle)
    entries, _ = svc.list_directory("/rootfs/etc")
    link_entry = next(e for e in entries if e.name == "escape_link")
    assert link_entry.broken is True


def test_sbom_and_unpack_ignore_escaping_symlinks(tmp_path: Path):
    outside = tmp_path / "outside_os_release"
    outside.write_text('ID=debian\nVERSION_ID="12"\n')

    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    os.symlink(str(outside), rootfs / "etc" / "os-release")

    assert detect_os_info(str(rootfs)) is None
    comps = SbomService(str(rootfs)).generate_sbom()
    assert not any(c["name"] == "debian" for c in comps)


# ── High #12 & #13: CORS, UTF-8 auth, WS-only query tokens, revocation, rate limit ──


def test_auth_utf8_revocation_query_policy_and_rate_limit():
    _REVOKED_TOKENS.clear()
    _LOGIN_FAILURES.clear()

    with patch("app.routers.auth.get_settings", return_value=Settings(auth_password="pässwörd-🔐")):
        # Non-ASCII password and headers must never raise TypeError
        assert is_authenticated({}, {"X-API-Password": "wrong-ü"}) is False
        assert is_authenticated({}, {"X-API-Password": "pässwörd-🔐"}) is True
        assert is_authenticated({}, {"Authorization": "Bearer pässwörd-🔐"}) is True

        tok = create_session_token("pässwörd-🔐")
        assert verify_session_token(tok, "pässwörd-🔐") is True

        # HTTP middleware policy: allow_query_token=False blocks ?token=
        assert is_authenticated({}, {}, {"token": tok}, allow_query_token=False) is False
        # WebSocket policy: allows signed session token, rejects raw password in ?token=
        assert is_authenticated({}, {}, {"token": tok}, allow_query_token=True) is True
        assert is_authenticated({}, {}, {"token": "pässwörd-🔐"}, allow_query_token=True) is False

        # Server-side logout revocation
        revoke_session_token(tok)
        assert verify_session_token(tok, "pässwörd-🔐") is False

    # Login rate limiter triggers HTTP 429 after 10 failures
    from fastapi import HTTPException

    for _ in range(10):
        _record_login_failure("10.0.0.99")
    with pytest.raises(HTTPException) as exc_info:
        _check_login_rate_limit("10.0.0.99")
    assert exc_info.value.status_code == 429
    _LOGIN_FAILURES.clear()


def test_cors_and_config_aliases():
    s = Settings(GHIDRA_INSTALL_DIR="/custom/ghidra")
    assert s.ghidra_path == "/custom/ghidra"
    assert hasattr(s, "flash_bridge_allowed_hosts")
    assert hasattr(s, "uart_bridge_token")
    assert "*" not in s.cors_origins


# ── High #23, #24, #25 & Medium #45, #46, #47, #48, #50 ──


def test_models_metadata_and_sbom_json_serialization():
    assert "uart_sessions" in Base.metadata.tables
    assert UARTSession.__tablename__ == "uart_sessions"

    cache_row = AnalysisCache(
        firmware_id=uuid.uuid4(),
        binary_sha256=None,
        operation="decompile:" + "A" * 180,
        result={},
    )
    assert cache_row.binary_sha256 == ""
    assert AnalysisCache.__table__.c.operation.type.length == 255

    dummy = SimpleNamespace(
        id=uuid.uuid4(),
        firmware_id=uuid.uuid4(),
        name="busybox",
        version="1.36.1",
        type="application",
        cpe=None,
        purl=None,
        supplier=None,
        detection_source="binary_strings",
        detection_confidence="high",
        file_paths=["/bin/busybox"],
        metadata_={"service_risk": "high"},
        created_at=datetime.now(timezone.utc),
    )
    resp = SbomComponentResponse.model_validate(dummy)
    dumped = json.loads(resp.model_dump_json(by_alias=True))
    assert "metadata" in dumped
    assert "metadata_" not in dumped
    assert dumped["metadata"] == {"service_risk": "high"}


def test_report_service_matches_real_secrets_service_output(tmp_path: Path):
    etc = tmp_path / "etc"
    etc.mkdir(parents=True)
    (etc / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (etc / "shadow").write_text("root::19000:0:99999:7:::\n")
    (etc / "nvram.default").write_text("http_passwd=admin123\n")
    (etc / "cloud.conf").write_text("aws_key=AKIAIOSFODNN7EXAMPLE\n")

    secrets_data = audit_firmware_secrets(tmp_path)
    project = SimpleNamespace(name="RealShape", description=None)
    md = generate_markdown_report(project, None, [], secrets=secrets_data)

    assert "| Router / Config Credentials | 1 |" in md
    assert "| Generic High-Entropy Secrets | 1 |" in md
    assert "### Highlighted High-Risk Accounts" in md
    assert "`root`" in md


def test_schema_bounds_download_stem_mtd_parse_nvd_url_truncation_and_preflight(tmp_path: Path):
    # Schema validation bounds
    with pytest.raises(ValidationError):
        ProjectCreate(name="")
    with pytest.raises(ValidationError):
        ProjectCreate(name="x" * 256)
    with pytest.raises(ValidationError):
        PortForward(host=0, guest=80)
    with pytest.raises(ValidationError):
        PortForward(host=80, guest=70000)
    with pytest.raises(ValidationError):
        FirmwareDecryptRequest(offset=-10)

    # ASCII Content-Disposition sanitization
    stem = _safe_download_stem('evil"\r\n/..\\name')
    assert '"' not in stem and "\r" not in stem and "\n" not in stem and "/" not in stem

    # FirmwareMetadataService _parse_size must not crash on invalid hex tokens
    assert FirmwareMetadataService._parse_size("deadbeef") is None
    assert FirmwareMetadataService._parse_size("0x1000") == 4096
    assert FirmwareMetadataService._parse_size("256k") == 256 * 1024

    # NVD URL encodes CPE safely
    url = _build_nvd_url("cpe:2.3:a:vendor:prod&x=1:1.0:*:*:*:*:*:*:*", 0)
    assert "prod%26x%3D1" in url
    assert "&isVulnerable&startIndex=0" in url

    # Truncation preserves header and avoids mid-UTF8 corruption
    out = truncate_output("é" * 5000, max_kb=1, header="HEADER\n")
    assert out.startswith("HEADER\n")
    assert "\ufffd" not in out

    # preflight_db unquotes percent-encoded credentials
    parsed = _parse_db_url("postgresql+asyncpg://user%401:p%40ss%23word@db:5432/my%20db")
    assert parsed["user"] == "user@1"
    assert parsed["password"] == "p@ss#word"
    assert parsed["database"] == "my db"


@pytest.mark.asyncio
async def test_document_service_protects_firmwareguard_md_and_enforces_size(tmp_path: Path):
    db = AsyncMock()
    svc = DocumentService(db)
    pid = uuid.uuid4()

    with pytest.raises(ValueError, match="protected"):
        await svc.create_document(pid, "FIRMWAREGUARD.md", "overwritten")

    with pytest.raises(ValueError, match="maximum size"):
        await svc.create_note(pid, "huge", "A" * (11 * 1024 * 1024))


def test_pure_python_sha256_and_sha512_crypt_without_deprecation():
    h256 = _sha_crypt("admin123", "$5$saltsalt$", alg="sha256")
    assert h256 is not None and h256.startswith("$5$saltsalt$")
    assert crack_hash(h256, "SHA-256", "saltsalt") == "admin123"

    h512 = _sha_crypt("root123", "$6$mysalt$", alg="sha512")
    assert h512 is not None and h512.startswith("$6$mysalt$")
    assert crack_hash(h512, "SHA-512", "mysalt") == "root123"

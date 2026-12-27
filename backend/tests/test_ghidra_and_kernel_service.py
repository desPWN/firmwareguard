"""Regression tests for GhidraService and KernelService security & reliability fixes."""

import asyncio
import base64
import json
import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.services.ghidra_service import (
    GhidraAnalysisCache,
    _build_analyze_command,
    _detect_os,
    _map_architecture,
    _write_script_args_file,
    make_cache_operation_key,
)
from app.services.kernel_service import (
    KernelService,
    _is_public_global_ip,
    _validate_kernel_name,
)


class TestGhidraSecurityAndCache:
    def test_build_command_never_places_script_args_on_cli(self, tmp_path):
        cmd = _build_analyze_command(
            binary_path="/tmp/bin",
            script_name="TaintAnalysis.java",
            project_dir=str(tmp_path),
            script_args=["-scriptPath", "/tmp/evil", "-postScript", "Evil.java"],
        )
        assert "-scriptPath" in cmd
        # Only the configured scripts_path should follow -scriptPath, NEVER user args
        assert "/tmp/evil" not in cmd
        assert "Evil.java" not in cmd

    def test_build_command_rejects_bad_script_name(self, tmp_path):
        with pytest.raises(ValueError, match="Invalid Ghidra script name"):
            _build_analyze_command("/tmp/bin", "../Evil.java", str(tmp_path))

    def test_write_script_args_file_encodes_flags_safely(self, tmp_path):
        path = _write_script_args_file(str(tmp_path), ["-scriptPath", "a\nb", "--flag"])
        lines = open(path, encoding="utf-8").read().splitlines()
        decoded = [base64.b64decode(line).decode("utf-8") for line in lines]
        assert decoded == ["-scriptPath", "a\nb", "--flag"]

        with pytest.raises(ValueError, match="Null byte"):
            _write_script_args_file(str(tmp_path), ["bad\x00arg"])

    def test_cache_operation_key_bounds_long_symbols(self):
        short_key = make_cache_operation_key("decompile", "main")
        assert short_key == "decompile:main"

        long_sym_a = "_ZNSt6vectorISt4pairISsSsESaIS1_EE13_M_insert_auxEN9__gnu_cxx17__normal_iteratorIPS1_S3_EERKS1_A"
        long_sym_b = "_ZNSt6vectorISt4pairISsSsESaIS1_EE13_M_insert_auxEN9__gnu_cxx17__normal_iteratorIPS1_S3_EERKS1_B"
        key_a = make_cache_operation_key("decompile", long_sym_a)
        key_b = make_cache_operation_key("decompile", long_sym_b)
        assert len(key_a) <= 95
        assert len(key_b) <= 95
        assert key_a != key_b

    def test_arch_and_os_mapping(self):
        assert _map_architecture("x86-64") == "x86_64"
        assert _map_architecture("x86") == "x86"
        assert _map_architecture("AARCH64") == "aarch64"
        assert _detect_os("Executable and Linking Format (ELF)") == "linux"
        assert _detect_os("Portable Executable (PE)") == "windows"
        assert _detect_os("Mach-O") == "macos"
        assert _detect_os("Raw Binary") == "unknown"

    @pytest.mark.asyncio
    async def test_ensure_analysis_propagates_error_to_waiters(self, tmp_path):
        binary = tmp_path / "target.elf"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 64)

        cache = GhidraAnalysisCache()
        fw_id = uuid4()

        db = MagicMock()
        db.commit = AsyncMock()

        async def slow_fail(*_args, **_kwargs):
            await asyncio.sleep(0.05)
            raise RuntimeError("Ghidra boom")

        with (
            patch.object(cache, "_is_analysis_complete", new=AsyncMock(return_value=False)),
            patch.object(cache, "_run_full_analysis", side_effect=slow_fail),
        ):
            results = await asyncio.gather(
                cache.ensure_analysis(str(binary), fw_id, db),
                cache.ensure_analysis(str(binary), fw_id, db),
                return_exceptions=True,
            )

        assert all(isinstance(r, RuntimeError) and "Ghidra boom" in str(r) for r in results)

    @pytest.mark.asyncio
    async def test_decompile_function_surfaces_indented_suggestions(self, tmp_path):
        binary = tmp_path / "target.elf"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 64)

        cache = GhidraAnalysisCache()
        db = MagicMock()
        fake_out = (
            "ERROR: Function 'missing_fn' not found\n"
            "Available functions (first 50):\n"
            "  main @ 00401000\n"
            "  helper @ 00401100\n"
        )
        with (
            patch.object(cache, "_get_cached", new=AsyncMock(return_value=None)),
            patch("app.services.ghidra_service.run_ghidra_subprocess", new=AsyncMock(return_value=fake_out)),
        ):
            res = await cache.decompile_function(str(binary), "missing_fn", uuid4(), db)

        assert "Available functions:" in res
        assert "main @ 00401000" in res
        assert "helper @ 00401100" in res


class TestKernelServiceSecurity:
    def test_public_ip_filter_blocks_private_cgnat_multicast_and_mapped(self):
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
        ]
        for ip in blocked:
            assert _is_public_global_ip(ip) is False, f"Expected {ip} to be blocked"

        assert _is_public_global_ip("93.184.216.34") is True
        assert _is_public_global_ip("1.1.1.1") is True

    def test_validate_kernel_name_rejects_reserved_suffixes(self):
        for bad in ("foo.json", "foo.initrd", "foo.dtb", "../evil", ".hidden", "a/b"):
            with pytest.raises(ValueError):
                _validate_kernel_name(bad)
        _validate_kernel_name("vmlinux-5.15-mipsel")

    def test_sidecar_companion_traversal_blocked(self, tmp_path):
        kdir = tmp_path / "kernels"
        kdir.mkdir()
        secret = tmp_path / "secret.txt"
        secret.write_text("top-secret")
        (kdir / "k1").write_bytes(b"k")
        (kdir / "k1.json").write_text(
            json.dumps({"architecture": "arm", "initrd": "../secret.txt", "dtb": "/etc/passwd"})
        )

        svc = KernelService()
        svc._kernel_dir = str(kdir)
        assert svc._initrd_path("k1") is None
        assert svc._dtb_path("k1") is None

    @pytest.mark.asyncio
    async def test_upload_validates_magic_and_delete_removes_companions(self, tmp_path):
        kdir = tmp_path / "kernels"
        svc = KernelService()
        svc._kernel_dir = str(kdir)

        with pytest.raises(ValueError, match="not a valid kernel"):
            await svc.upload_kernel("bad-k", "arm", "desc", b"not-a-kernel" * 100)

        valid_elf = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"\x02\x00" + b"\x00" * 46 + b"\x00" * 600_000
        info = await svc.upload_kernel("good-k", "arm", "desc", valid_elf)
        assert info["name"] == "good-k"

        await svc.upload_initrd("good-k", b"initrd-bytes")
        dtb_path = kdir / "good-k.dtb"
        dtb_path.write_bytes(b"dtb-bytes")
        assert (kdir / "good-k.initrd").is_file()
        assert dtb_path.is_file()

        svc.delete_kernel("good-k")
        assert not (kdir / "good-k").exists()
        assert not (kdir / "good-k.json").exists()
        assert not (kdir / "good-k.initrd").exists()
        assert not dtb_path.exists()

    @pytest.mark.asyncio
    async def test_download_kernel_validates_upfront_and_blocks_redirect_ssrf(self, tmp_path):
        svc = KernelService()
        svc._kernel_dir = str(tmp_path / "kernels")

        # Invalid name fails BEFORE any HTTP call
        with pytest.raises(ValueError, match="reserved extensions"):
            await svc.download_kernel("https://example.com/k", "evil.json", "arm")

        # Redirect from public host to 127.0.0.1 must be blocked on second hop
        fake_resp = MagicMock()
        fake_resp.status_code = 302
        fake_resp.headers = {"location": "http://127.0.0.1:8000/secret"}

        class _FakeStreamCtx:
            async def __aenter__(self):
                return fake_resp

            async def __aexit__(self, *args):
                return False

        class _FakeClient:
            def __init__(self, *args, **kwargs):
                assert kwargs.get("follow_redirects") is False

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            def stream(self, *_args, **_kwargs):
                return _FakeStreamCtx()

        async def fake_resolve(url: str):
            if "example.com" in url:
                return ("https", "example.com", 443, "/k", "93.184.216.34")
            raise ValueError("URL resolves to non-public IP address (127.0.0.1)")

        with (
            patch("app.services.kernel_service._resolve_and_validate_url", side_effect=fake_resolve),
            patch("app.services.kernel_service.httpx.AsyncClient", _FakeClient),
        ):
            with pytest.raises(ValueError, match="non-public IP"):
                await svc.download_kernel("https://example.com/k", "test-k", "arm")

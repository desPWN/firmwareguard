"""Regression tests for MCP server, ToolRegistry, and AI tool security/logic fixes."""

import os
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.ai import create_tool_registry
from app.ai.tool_registry import ToolContext, ToolRegistry
from app.ai.tools.documents import _handle_save_document
from app.ai.tools.emulation import _handle_run_gdb_command, _parse_proc_net_tcp
from app.ai.tools.fuzzing import _generate_cgi_harness
from app.ai.tools.security import _handle_analyze_certificate, _handle_check_known_cves
from app.mcp_server import _build_tool_registry


class TestToolRegistryAndMcpSchema:
    @pytest.mark.asyncio
    async def test_execute_with_status_validates_schema_and_flags_errors(self, tmp_path):
        reg = ToolRegistry()
        handler = AsyncMock(return_value="ok")
        reg.register(
            name="strict_tool",
            description="Requires count >= 1",
            input_schema={
                "type": "object",
                "properties": {"count": {"type": "integer", "minimum": 1}},
                "required": ["count"],
            },
            handler=handler,
        )
        ctx = ToolContext(
            project_id=uuid4(),
            firmware_id=uuid4(),
            extracted_path=str(tmp_path),
            db=MagicMock(),
        )

        # Missing required param
        out, is_err = await reg.execute_with_status("strict_tool", {}, ctx)
        assert is_err is True
        assert "validation" in out.lower() or "error" in out.lower()
        handler.assert_not_called()

        # Below minimum
        out, is_err = await reg.execute_with_status("strict_tool", {"count": -1}, ctx)
        assert is_err is True
        handler.assert_not_called()

        # Valid call
        out, is_err = await reg.execute_with_status("strict_tool", {"count": 3}, ctx)
        assert is_err is False
        assert out == "ok"

        # Handler exception sets is_err=True
        boom = AsyncMock(side_effect=RuntimeError("db failed"))
        reg.register("boom_tool", "desc", {"type": "object", "properties": {}}, boom)
        out, is_err = await reg.execute_with_status("boom_tool", None, ctx)
        assert is_err is True
        assert "db failed" in out

    def test_all_mcp_tools_register_cleanly(self):
        base = create_tool_registry()
        assert len(base._tools) == 87
        mcp_reg = _build_tool_registry()
        assert len(mcp_reg._tools) == 88
        assert "save_code_cleanup" in mcp_reg._tools


class TestMcpSecurityRegressions:
    @pytest.mark.asyncio
    async def test_analyze_certificate_blocks_path_traversal(self, tmp_path):
        fw_root = tmp_path / "fw"
        fw_root.mkdir()
        outside = tmp_path / "outside.pem"
        outside.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")

        ctx = ToolContext(
            project_id=uuid4(),
            firmware_id=uuid4(),
            extracted_path=str(fw_root),
            db=MagicMock(),
        )
        # Should raise PathTraversalError or return an error — NEVER read outside.pem
        try:
            res = await _handle_analyze_certificate({"path": "../outside.pem"}, ctx)
            assert "outside.pem" not in res
            assert "error" in res.lower() or "no certificate" in res.lower()
        except Exception as exc:
            assert "traversal" in str(exc).lower() or "invalid" in str(exc).lower()

    @pytest.mark.asyncio
    async def test_run_gdb_command_blocks_shell_and_python(self, tmp_path):
        sid = uuid4()
        pid = uuid4()
        session = MagicMock(
            id=sid,
            project_id=pid,
            status="running",
            mode="system",
            container_id="cid-gdb",
            architecture="arm",
        )
        db = MagicMock()
        res_mock = MagicMock()
        res_mock.scalar_one_or_none.return_value = session
        db.execute = AsyncMock(return_value=res_mock)

        ctx = ToolContext(
            project_id=pid,
            firmware_id=uuid4(),
            extracted_path=str(tmp_path),
            db=db,
        )

        for dangerous in ("shell id", "!id", "python import os", "source /etc/passwd"):
            out = await _handle_run_gdb_command(
                {"session_id": str(sid), "gdb_commands": dangerous}, ctx
            )
            assert "error" in out.lower() or "blocked" in out.lower() or "not allowed" in out.lower()

    @pytest.mark.asyncio
    async def test_save_document_blocks_firmwareguard_md_and_pdf(self, tmp_path):
        ctx = ToolContext(
            project_id=uuid4(),
            firmware_id=uuid4(),
            extracted_path=str(tmp_path),
            db=MagicMock(),
        )
        res_fg = await _handle_save_document(
            {"filename": "FIRMWAREGUARD.md", "content": "hijacked"}, ctx
        )
        assert "error" in res_fg.lower()

        res_pdf = await _handle_save_document(
            {"filename": "report.pdf", "content": "not a real pdf"}, ctx
        )
        assert "error" in res_pdf.lower()


class TestMcpToolLogicRegressions:
    def test_generate_cgi_harness_buffers_stdin_and_strips_rootfs(self):
        script = _generate_cgi_harness("/rootfs/usr/bin/my cgi")
        assert "/firmware/rootfs/" not in script
        assert "mktemp" in script
        # Must NOT drain /dev/stdin directly with wc -c < /dev/stdin
        assert "wc -c < /dev/stdin" not in script
        assert "'/firmware/usr/bin/my cgi'" in script

    def test_parse_proc_net_tcp_handles_big_and_little_endian(self):
        # 127.0.0.1 in little-endian hex is 0100007F; in big-endian hex is 7F000001
        le_proc = "  sl  local_address rem_address   st\n   0: 0100007F:0050 00000000:0000 0A\n"
        be_proc = "  sl  local_address rem_address   st\n   0: 7F000001:0050 00000000:0000 0A\n"

        le_res = _parse_proc_net_tcp(le_proc, big_endian=False)
        be_res = _parse_proc_net_tcp(be_proc, big_endian=True)
        assert le_res and le_res[0]["address"] == "127.0.0.1" and str(le_res[0]["port"]) == "80"
        assert be_res and be_res[0]["address"] == "127.0.0.1" and str(be_res[0]["port"]) == "80"

    @pytest.mark.asyncio
    async def test_check_known_cves_handles_letter_suffix_and_word_boundary(self, tmp_path):
        ctx = ToolContext(
            project_id=uuid4(),
            firmware_id=uuid4(),
            extracted_path=str(tmp_path),
            db=MagicMock(),
        )
        # selinux must NOT match linux kernel CVEs
        res_selinux = await _handle_check_known_cves(
            {"component": "selinux", "version": "2.9"}, ctx
        )
        assert "dirty cow" not in res_selinux.lower()
        assert "cve-2016-5195" not in res_selinux.lower()

        # OpenSSL 1.1.1k must match 1.1.1 CVEs (< 1.1.1w) without falsely firing OpenSSL 3.0 CVEs
        res_ossl = await _handle_check_known_cves(
            {"component": "openssl", "version": "1.1.1k"}, ctx
        )
        assert "1.1.1" in res_ossl
        # OpenSSL 1.1.1w (patched) should NOT trigger CVEs fixed in 1.1.1w
        res_ossl_w = await _handle_check_known_cves(
            {"component": "openssl", "version": "1.1.1w"}, ctx
        )
        assert res_ossl != res_ossl_w

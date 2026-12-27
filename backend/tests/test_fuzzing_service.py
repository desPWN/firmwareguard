"""Unit tests for FuzzingService helpers, launcher quoting, arch normalization, and crash triage."""

import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.services.fuzzing_service import DESOCK_LIB_MAP, FuzzingService


class TestNormalizeArch:
    def test_aliases(self):
        assert FuzzingService._normalize_arch("mipsbe") == "mips"
        assert FuzzingService._normalize_arch("MIPS") == "mips"
        assert FuzzingService._normalize_arch("MIPS-LE") == "mipsel"
        assert FuzzingService._normalize_arch("armhf") == "arm"
        assert FuzzingService._normalize_arch("arm64") == "aarch64"
        assert FuzzingService._normalize_arch("amd64") == "x86_64"
        assert FuzzingService._normalize_arch(None) == "arm"


class TestResolveTargetFile:
    def test_resolves_explorer_prefix_and_internal_symlink(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "bin").mkdir(parents=True)
        (root / "sbin").mkdir(parents=True)
        bb = root / "bin" / "busybox"
        bb.write_bytes(b"\x7fELF")
        os.symlink("/bin/busybox", root / "sbin" / "httpd")

        norm, host = FuzzingService._resolve_target_file(str(root), "/rootfs/sbin/httpd")
        assert norm == "/sbin/httpd"
        assert host == str(bb)

    def test_rejects_traversal(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "bin").mkdir(parents=True)
        with pytest.raises(ValueError):
            FuzzingService._resolve_target_file(str(root), "../../etc/passwd")


class TestBuildAflLauncherScript:
    def test_quotes_arguments_env_and_desock_safely(self):
        script = FuzzingService._build_afl_launcher_script(
            binary_path="/usr/bin/httpd",
            arch="mips",
            config={
                "timeout_per_exec": 2500,
                "desock": True,
                "arguments": "-c 'foo bar' @@",
                "environment": {
                    "REQUEST_METHOD": "POST",
                    "BAD;KEY": "ignored",
                    "QUERY_STRING": "a=1&b='2'",
                },
            },
            has_dictionary=True,
        )
        assert script.startswith("#!/bin/sh\n")
        assert "export AFL_PRELOAD=/opt/desock/desock_mips.so" in script
        assert "export REQUEST_METHOD=POST" in script
        assert "BAD;KEY" not in script
        assert "QUERY_STRING=" in script
        assert "-t 2500" in script
        assert "-x /opt/fuzzing/dictionary.dict" in script
        assert "exec afl-fuzz -Q" in script
        assert "-- /firmware/usr/bin/httpd -c 'foo bar' @@" in script

    def test_harness_script_target(self):
        script = FuzzingService._build_afl_launcher_script(
            binary_path="/usr/bin/cgi",
            arch="arm",
            config={"timeout_per_exec": 1000},
            harness_target="/opt/fuzzing/harness.sh",
        )
        assert "-- /firmware/bin/sh /opt/fuzzing/harness.sh" in script
        assert "AFL_PRELOAD" not in script


class TestClassifyCrash:
    def test_parses_explicit_exit_code_from_stdout(self):
        out = "=== QEMU reproduction ===\nEXIT_CODE=139\n"
        sig, exp = FuzzingService._classify_crash(out)
        assert sig == "SIGSEGV"
        assert exp == "probably_exploitable"

    def test_falls_back_to_afl_filename_signal(self):
        out = "=== QEMU reproduction ===\nEXIT_CODE=0\n"
        sig, exp = FuzzingService._classify_crash(
            out, "id:000001,sig:06,src:000000,time:42,execs:100,op:havoc,rep:4"
        )
        assert sig == "SIGABRT"
        assert exp == "exploitable"

    def test_detects_text_signals(self):
        sig, exp = FuzzingService._classify_crash("Program received signal SIGBUS, Bus error.")
        assert sig == "SIGBUS"
        assert exp == "probably_exploitable"


class TestFuzzingSecurityAndLifecycleRegressions:
    def test_desock_map_includes_x86_and_x86_64(self):
        assert DESOCK_LIB_MAP["x86"] == "/opt/desock/desock_i386.so"
        assert DESOCK_LIB_MAP["x86_64"] == "/opt/desock/desock_x86_64.so"

    def test_launcher_sets_writable_afl_path(self):
        script = FuzzingService._build_afl_launcher_script(
            binary_path="/bin/target",
            arch="x86_64",
            config={"timeout_per_exec": 1000, "desock": True},
        )
        assert "export AFL_PATH=/opt/fuzzing/bin" in script
        assert "export AFL_PRELOAD=/opt/desock/desock_x86_64.so" in script

    @pytest.mark.asyncio
    async def test_link_crash_finding_verifies_project_ownership(self):
        project_id = uuid4()
        campaign_id = uuid4()
        crash_id = uuid4()
        finding_id = uuid4()

        crash = MagicMock(id=crash_id, finding_id=None)
        db = MagicMock()
        db.flush = AsyncMock()
        # First execute returns finding (present in project)
        found_res = MagicMock()
        found_res.scalar_one_or_none.return_value = MagicMock(id=finding_id)
        db.execute = AsyncMock(return_value=found_res)

        svc = FuzzingService(db=db)
        with patch.object(svc, "get_crash_detail", new=AsyncMock(return_value=crash)):
            updated = await svc.link_crash_finding(campaign_id, crash_id, project_id, finding_id)
            assert updated.finding_id == finding_id

        # Missing / cross-project finding rejected
        missing_res = MagicMock()
        missing_res.scalar_one_or_none.return_value = None
        db.execute = AsyncMock(return_value=missing_res)
        with patch.object(svc, "get_crash_detail", new=AsyncMock(return_value=crash)):
            with pytest.raises(ValueError, match="Finding not found"):
                await svc.link_crash_finding(campaign_id, crash_id, project_id, uuid4())

    @pytest.mark.asyncio
    async def test_cleanup_orphaned_containers_reaps_stale_triage_and_stopped(self):
        stale_triage = MagicMock(
            id="cid-triage",
            labels={
                "firmwareguard.campaign_id": str(uuid4()),
                "firmwareguard.type": "fuzzing-triage",
            },
            status="exited",
            attrs={"Created": "2020-01-01T00:00:00Z"},
        )
        stopped_cid = uuid4()
        orphan_camp = MagicMock(
            id="cid-camp",
            labels={
                "firmwareguard.campaign_id": str(stopped_cid),
                "firmwareguard.type": "fuzzing",
            },
            status="running",
            attrs={"Created": "2026-01-01T00:00:00Z"},
        )
        fake_client = MagicMock()
        fake_client.containers.list.return_value = [stale_triage, orphan_camp]
        fake_client.containers.get.side_effect = lambda cid: (
            stale_triage if cid == "cid-triage" else orphan_camp
        )

        db_camp = MagicMock(id=stopped_cid, status="stopped", container_id="cid-camp")
        res_mock = MagicMock()
        res_mock.scalars.return_value.all.return_value = [db_camp]
        db = MagicMock()
        db.execute = AsyncMock(return_value=res_mock)
        db.flush = AsyncMock()

        svc = FuzzingService(db=db)
        with patch.object(svc, "_get_docker_client", return_value=fake_client):
            reaped = await svc.cleanup_orphaned_containers()

        assert reaped == 2
        stale_triage.remove.assert_called_once_with(force=True)
        orphan_camp.remove.assert_called_once_with(force=True)
        assert db_camp.container_id is None

    def test_write_file_and_seeds_set_fuzzer_uid_and_mode(self):
        import io
        import tarfile
        import base64

        captured: list[tuple[str, bytes]] = []
        fake_container = MagicMock()
        fake_container.put_archive.side_effect = lambda d, s: captured.append((d, s.read()))

        FuzzingService._write_file_to_container(
            fake_container, "/opt/fuzzing/run_afl.sh", b"#!/bin/sh\necho hi\n", mode=0o755
        )
        assert captured[0][0] == "/opt/fuzzing"
        with tarfile.open(fileobj=io.BytesIO(captured[0][1]), mode="r:") as tar:
            m = tar.getmember("run_afl.sh")
            assert m.mode == 0o755
            assert m.uid == 1000
            assert m.gid == 1000

        FuzzingService._write_seeds_to_container(
            fake_container, [base64.b64encode(b"AAAA").decode()]
        )
        assert captured[1][0] == "/opt/fuzzing/input"
        with tarfile.open(fileobj=io.BytesIO(captured[1][1]), mode="r:") as tar:
            m = tar.getmember("seed_0")
            assert m.mode == 0o644
            assert m.uid == 1000
            assert m.gid == 1000

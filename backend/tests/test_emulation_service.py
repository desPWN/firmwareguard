"""Unit tests for EmulationService helpers, Bourne/msh init wrapper, and validation."""

import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.services.emulation_service import (
    EmulationService,
    _validate_kernel_file,
)


class TestNormalizeBinaryPath:
    def test_standard_and_relative_paths(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "bin").mkdir(parents=True)
        (root / "bin" / "busybox").write_bytes(b"\x7fELF")

        assert EmulationService._normalize_binary_path(str(root), "/bin/busybox") == "/bin/busybox"
        assert EmulationService._normalize_binary_path(str(root), "bin/busybox") == "/bin/busybox"

    def test_strips_explorer_rootfs_and_dir_prefix(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "usr" / "bin").mkdir(parents=True)
        (root / "usr" / "bin" / "httpd").write_bytes(b"\x7fELF")

        assert (
            EmulationService._normalize_binary_path(str(root), "/rootfs/usr/bin/httpd")
            == "/usr/bin/httpd"
        )
        assert (
            EmulationService._normalize_binary_path(str(root), "/squashfs-root/usr/bin/httpd")
            == "/usr/bin/httpd"
        )

    def test_allows_firmware_internal_absolute_symlink(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "sbin").mkdir(parents=True)
        link = root / "sbin" / "reboot"
        # Absolute symlink pointing to /bin/busybox (target does not exist on host)
        os.symlink("/bin/busybox", link)

        assert EmulationService._normalize_binary_path(str(root), "/sbin/reboot") == "/sbin/reboot"

    def test_rejects_traversal_and_directory_and_missing(self, tmp_path):
        root = tmp_path / "squashfs-root"
        (root / "bin").mkdir(parents=True)

        with pytest.raises(ValueError, match="not found|traversal"):
            EmulationService._normalize_binary_path(str(root), "../../etc/passwd")

        with pytest.raises(ValueError, match="directory"):
            EmulationService._normalize_binary_path(str(root), "/bin")

        with pytest.raises(ValueError, match="Binary not found"):
            EmulationService._normalize_binary_path(str(root), "/bin/does_not_exist")


class TestGenerateInitWrapper:
    def test_bourne_msh_compatibility(self):
        script = EmulationService._generate_init_wrapper(
            original_init=None,
            pre_init_script="echo pre",
            stub_profile="generic",
            stub_paths="/opt/stubs/stubs_generic_mips.so",
        )
        assert script.startswith("#!/bin/sh\n")
        # BusyBox v1.01 msh crashes with syntax error on $() and ${var%pat}
        assert "$(" not in script
        assert "${" not in script
        # Stripped router firmware often lacks command, sed, mkdir, sleep
        assert "command -v" not in script
        assert "sed -i" not in script
        assert "mkdir -p" not in script
        assert 'LD_PRELOAD="/opt/stubs/stubs_generic_mips.so"\nexport LD_PRELOAD' in script
        assert "/sbin/ifconfig eth0 10.0.2.15" in script
        assert ". /firmwareguard_pre_init.sh" in script
        assert "for candidate in /sbin/init" in script

    def test_explicit_original_init(self):
        script = EmulationService._generate_init_wrapper(original_init="/bin/sh")
        assert script.rstrip().endswith("exec /bin/sh")
        assert "LD_PRELOAD" not in script


class TestBuildUserShellCmd:
    def test_basic_and_with_log(self):
        assert EmulationService.build_user_shell_cmd("mips") == [
            "chroot",
            "/firmware",
            "/qemu-mips-static",
            "/bin/sh",
        ]
        cmd_with_log = EmulationService.build_user_shell_cmd("mips", show_log=True)
        assert cmd_with_log[:2] == ["sh", "-c"]
        assert "/tmp/qemu-user.log" in cmd_with_log[2]
        assert "exec chroot /firmware /qemu-mips-static /bin/sh" in cmd_with_log[2]


class TestValidateKernelFile:
    def test_valid_elf_exec(self, tmp_path):
        k = tmp_path / "vmlinux"
        # Big-endian MIPS ELF ET_EXEC (ei_data=2, e_type=0x0002)
        header = b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x02" + b"\x00" * 46
        k.write_bytes(header + b"\x00" * 600_000)
        ok, reason = _validate_kernel_file(str(k))
        assert ok is True
        assert "ELF executable" in reason

    def test_rejects_7z_archive_and_shared_lib(self, tmp_path):
        archive = tmp_path / "3B00.7z"
        archive.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 600_000)
        ok, _ = _validate_kernel_file(str(archive))
        assert ok is False

        so = tmp_path / "lib.so"
        header = b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x03" + b"\x00" * 46
        so.write_bytes(header + b"\x00" * 600_000)
        ok, _ = _validate_kernel_file(str(so))
        assert ok is False


class TestFindKernelPriority:
    def test_prefers_prebuilt_qemu_kernel_over_firmware_kernel(self, tmp_path):
        kdir = tmp_path / "kernels"
        kdir.mkdir()
        prebuilt = kdir / "debian-mips-kernel"
        prebuilt.write_bytes(b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x02" + b"\x00" * 600_000)
        fw_k = tmp_path / "fw_vmlinux"
        fw_k.write_bytes(b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x02" + b"\x00" * 600_000)

        svc = EmulationService(db=MagicMock())
        svc._settings = MagicMock(emulation_kernel_dir=str(kdir))

        with patch("app.services.kernel_service.KernelService.find_kernel_for_arch") as mock_find:
            mock_find.return_value = {"name": "debian-mips-kernel", "architecture": "mips"}
            chosen = svc._find_kernel("mips", firmware_kernel_path=str(fw_k))
            assert chosen == str(prebuilt)


class TestSecurityAndHardeningRegressions:
    def test_init_wrapper_rejects_shell_injection(self):
        with pytest.raises(ValueError, match="Invalid init_path"):
            EmulationService._generate_init_wrapper(original_init="/bin/sh; id")

    @pytest.mark.asyncio
    async def test_start_container_hardened_system_mode(self, tmp_path):
        root = tmp_path / "rootfs"
        root.mkdir()
        kpath = tmp_path / "vmlinux"
        kpath.write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"\x02\x00" + b"\x00" * 46 + b"\x00" * 600_000)

        fake_container = MagicMock()
        fake_container.id = "cid-system-123"
        fake_container.exec_run.return_value = MagicMock(exit_code=0, output=b"")

        fake_client = MagicMock()
        fake_client.containers.run.return_value = fake_container

        svc = EmulationService(db=MagicMock())
        session = MagicMock(
            id=uuid4(),
            project_id=uuid4(),
            mode="system",
            architecture="arm",
            port_forwards=[{"host": 80, "guest": 80}, {"host": 8080, "guest": 8080}],
            binary_path=None,
            arguments=None,
        )

        with (
            patch.object(svc, "_get_docker_client", return_value=fake_client),
            patch.object(svc, "_resolve_host_path", return_value=str(root)),
            patch.object(svc, "_find_kernel", return_value=str(kpath)),
            patch.object(svc, "_find_initrd", return_value=None),
            patch.object(svc, "_find_dtb", return_value=None),
            patch.object(svc, "_copy_file_to_container"),
            patch.object(svc, "_prepare_system_rootfs", return_value=""),
            patch.object(svc, "_inject_init_wrapper", return_value="/firmwareguard_init.sh"),
            patch.object(svc, "_fix_firmware_permissions"),
            patch.object(svc, "_inject_stub_libraries"),
            patch.object(svc, "_await_system_startup", new=AsyncMock()),
        ):
            cid = await svc._start_container(session=session, extracted_path=str(root))
            assert cid == "cid-system-123"

        kwargs = fake_client.containers.run.call_args.kwargs
        assert kwargs["privileged"] is False
        assert kwargs["cap_drop"] == ["ALL"]
        assert "SYS_ADMIN" not in (kwargs.get("cap_add") or [])
        assert kwargs["security_opt"] == ["no-new-privileges:true"]
        assert kwargs["pids_limit"] > 0
        assert kwargs["user"] == "emulator"
        assert kwargs["network"] == svc._settings.emulation_network
        assert "network_mode" not in kwargs
        # Port 80 remapped to unprivileged container port 20080 and bound strictly to 127.0.0.1
        assert kwargs["ports"]["20080/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": "80"}]
        assert kwargs["ports"]["8080/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": "8080"}]
        fake_client.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_exec_command_uses_msh_env_and_enforces_project_id(self):
        session_id = uuid4()
        project_id = uuid4()
        fake_session = MagicMock(
            id=session_id,
            project_id=project_id,
            status="running",
            mode="system",
            container_id="cid-1",
            architecture="mips",
        )
        fake_container = MagicMock()
        fake_container.exec_run.return_value = MagicMock(exit_code=0, output=(b"ok\n", b""))
        fake_client = MagicMock()
        fake_client.containers.get.return_value = fake_container

        db = MagicMock()
        res_mock = MagicMock()
        res_mock.scalar_one_or_none.return_value = fake_session
        db.execute = AsyncMock(return_value=res_mock)
        db.flush = AsyncMock()

        svc = EmulationService(db=db)
        with patch.object(svc, "_get_docker_client", return_value=fake_client):
            out = await svc.exec_command(
                session_id=session_id,
                command="id",
                environment={"FOO": "bar baz"},
                project_id=project_id,
            )
            assert out["stdout"] == "ok\n"
            exec_cmd = fake_container.exec_run.call_args.args[0]
            assert "FOO='bar baz'; export FOO; id" in exec_cmd[1]
            assert "export FOO=" not in exec_cmd[1]

            with pytest.raises(ValueError, match="Invalid environment variable"):
                await svc.exec_command(
                    session_id=session_id,
                    command="id",
                    environment={"BAD;KEY": "1"},
                    project_id=project_id,
                )

    @pytest.mark.asyncio
    async def test_cross_project_session_lookup_rejected(self):
        db = MagicMock()
        res_mock = MagicMock()
        res_mock.scalar_one_or_none.return_value = None
        db.execute = AsyncMock(return_value=res_mock)

        svc = EmulationService(db=db)
        with pytest.raises(ValueError, match="Session not found"):
            await svc.get_status(uuid4(), project_id=uuid4())

    @pytest.mark.asyncio
    async def test_cleanup_orphaned_containers_reaps_stopped_and_missing(self):
        orphan_missing = MagicMock(
            id="cid-missing",
            labels={"firmwareguard.session_id": str(uuid4())},
            status="running",
        )
        stopped_sid = uuid4()
        orphan_stopped = MagicMock(
            id="cid-stopped",
            labels={"firmwareguard.session_id": str(stopped_sid)},
            status="running",
        )
        fake_client = MagicMock()
        fake_client.containers.list.return_value = [orphan_missing, orphan_stopped]
        fake_client.containers.get.side_effect = lambda cid: (
            orphan_missing if cid == "cid-missing" else orphan_stopped
        )

        db_sess = MagicMock(id=stopped_sid, status="error", container_id="cid-stopped")
        res_mock = MagicMock()
        res_mock.scalars.return_value.all.return_value = [db_sess]
        db = MagicMock()
        db.execute = AsyncMock(return_value=res_mock)
        db.flush = AsyncMock()

        svc = EmulationService(db=db)
        with patch.object(svc, "_get_docker_client", return_value=fake_client):
            reaped = await svc.cleanup_orphaned_containers()

        assert reaped == 2
        orphan_missing.remove.assert_called_once_with(force=True)
        orphan_stopped.remove.assert_called_once_with(force=True)
        assert db_sess.container_id is None

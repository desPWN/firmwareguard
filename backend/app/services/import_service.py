"""Project import service — restores a .firmwareguard ZIP archive into a new project."""

import asyncio
import base64
import io
import json
import os
import re
import shutil
import uuid
import zipfile
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.analysis_cache import AnalysisCache
from app.models.document import Document
from app.models.emulation_preset import EmulationPreset
from app.models.finding import Finding
from app.models.firmware import Firmware
from app.models.fuzzing import FuzzingCampaign, FuzzingCrash
from app.models.project import Project
from app.models.sbom import SbomComponent, SbomVulnerability
from app.services.export_service import ARCHIVE_VERSION
from app.utils.sandbox import PathTraversalError, is_within_root, validate_path
from app.workers.unpack import detect_kernel

MAX_ARCHIVE_MEMBERS = 50_000
MAX_JSON_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MB


def _parse_dt(val) -> datetime | None:
    """Parse an ISO datetime string or return None."""
    if val is None:
        return None
    if isinstance(val, datetime):
        return val
    try:
        dt = datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (TypeError, ValueError):
        return None


def _safe_filename(name: str, fallback: str = "file") -> str:
    base = os.path.basename(name or "")
    cleaned = re.sub(r"[^\w.\-]", "_", base).lstrip("._")[:180]
    return cleaned or fallback


def _is_safe_member_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return False
    if "\\" in name or "\x00" in name:
        return False
    parts = name.split("/")
    if any(p == ".." for p in parts):
        return False
    # Reject Windows drive prefixes like C:
    if parts and ":" in parts[0]:
        return False
    return True


def _has_symlink_ancestor(root_real: str, target_path: str) -> bool:
    """Return True if any directory component between root_real and target_path is a symlink."""
    rel = os.path.relpath(os.path.abspath(target_path), root_real)
    if rel.startswith("..") or os.path.isabs(rel):
        return True
    cur = root_real
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return True
    return False


class _ExtractionBudget:
    def __init__(self, max_bytes: int):
        self.max_bytes = max_bytes
        self.used_bytes = 0

    def consume(self, n: int) -> None:
        self.used_bytes += n
        if self.used_bytes > self.max_bytes:
            raise ValueError(
                f"Archive exceeds maximum uncompressed extraction limit "
                f"({self.max_bytes // (1024 * 1024)} MB)"
            )


class ImportService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.settings = get_settings()

    def _max_uncompressed_bytes(self) -> int:
        return max(self.settings.max_upload_size_mb * 4, 2048) * 1024 * 1024

    @staticmethod
    def _read_json_member(zf: zipfile.ZipFile, member: str):
        info = zf.getinfo(member)
        if info.file_size > MAX_JSON_MEMBER_BYTES:
            raise ValueError(f"Archive metadata entry '{member}' exceeds size limit")
        raw = zf.read(info)
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON in archive entry '{member}': {exc}") from exc

    async def import_project(
        self,
        archive_source: bytes | str | os.PathLike,
    ) -> Project:
        """Import a .firmwareguard archive from bytes or a disk path.

        Creates a new project with remapped UUIDs. Cleans up any extracted files
        on disk if validation or DB persistence fails.
        """
        new_project_id = uuid.uuid4()
        project_dir = os.path.join(
            self.settings.storage_root, "projects", str(new_project_id)
        )

        # Stage 1: validate and extract archive safely on a worker thread
        try:
            parsed = await asyncio.to_thread(
                self._extract_archive_sync,
                archive_source,
                new_project_id,
                project_dir,
            )
        except Exception:
            shutil.rmtree(project_dir, ignore_errors=True)
            raise

        # Stage 2: persist DB entities atomically
        try:
            project_data = parsed["project"]
            old_project_id = str(project_data.get("id", ""))
            id_map: dict[str, uuid.UUID] = {}
            if old_project_id:
                id_map[old_project_id] = new_project_id

            project_name = str(project_data.get("name") or "").strip()[:255]
            if not project_name:
                raise ValueError("Invalid archive: missing project name")

            project = Project(
                id=new_project_id,
                name=project_name,
                description=project_data.get("description"),
                status=str(project_data.get("status") or "created")[:50],
            )
            self.db.add(project)
            await self.db.flush()

            # Firmware records
            for fw_entry in parsed["firmware"]:
                old_fw_id = fw_entry["old_id"]
                new_fw_id = fw_entry["new_id"]
                fw_data = fw_entry["data"]
                id_map[old_fw_id] = new_fw_id

                firmware = Firmware(
                    id=new_fw_id,
                    project_id=new_project_id,
                    original_filename=(
                        str(fw_data["original_filename"])[:255]
                        if fw_data.get("original_filename") is not None
                        else None
                    ),
                    sha256=str(fw_data.get("sha256") or "")[:64],
                    file_size=fw_data.get("file_size"),
                    storage_path=fw_entry["storage_path"],
                    extracted_path=fw_entry["extracted_path"],
                    extraction_dir=fw_entry["extraction_dir"],
                    architecture=fw_data.get("architecture"),
                    endianness=fw_data.get("endianness"),
                    os_info=fw_data.get("os_info"),
                    kernel_path=fw_entry["kernel_path"],
                    version_label=(
                        str(fw_data["version_label"])[:100]
                        if fw_data.get("version_label") is not None
                        else None
                    ),
                    unpack_log=fw_data.get("unpack_log"),
                )
                self.db.add(firmware)
            await self.db.flush()

            # Findings (defer component_id link until SBOM components are remapped)
            imported_findings: list[tuple[Finding, str | None]] = []
            for f in parsed["findings"]:
                if not isinstance(f, dict) or "title" not in f or "severity" not in f:
                    raise ValueError("Invalid archive: malformed finding entry")
                old_id = str(f.get("id") or "")
                new_id = uuid.uuid4()
                if old_id:
                    id_map[old_id] = new_id

                finding = Finding(
                    id=new_id,
                    project_id=new_project_id,
                    title=str(f["title"])[:255],
                    severity=str(f["severity"])[:20],
                    description=f.get("description"),
                    evidence=f.get("evidence"),
                    file_path=(
                        str(f["file_path"])[:512]
                        if f.get("file_path") is not None
                        else None
                    ),
                    line_number=f.get("line_number"),
                    cve_ids=f.get("cve_ids"),
                    cwe_ids=f.get("cwe_ids"),
                    status=str(f.get("status") or "open")[:20],
                    source=str(f.get("source") or "manual")[:50],
                )
                self.db.add(finding)
                imported_findings.append((finding, f.get("component_id")))

            # Documents
            for d_entry in parsed["documents"]:
                d = d_entry["data"]
                old_id = str(d.get("id") or "")
                new_id = d_entry["new_id"]
                if old_id:
                    id_map[old_id] = new_id

                doc = Document(
                    id=new_id,
                    project_id=new_project_id,
                    original_filename=str(d.get("original_filename") or "document")[:255],
                    description=d.get("description"),
                    content_type=str(d.get("content_type") or "application/octet-stream")[:100],
                    file_size=int(d.get("file_size") or 0),
                    sha256=str(d.get("sha256") or "")[:64],
                    storage_path=d_entry["storage_path"],
                )
                self.db.add(doc)

            # Emulation presets
            for p in parsed["emulation_presets"]:
                if not isinstance(p, dict) or "name" not in p or "mode" not in p:
                    raise ValueError("Invalid archive: malformed emulation preset entry")
                old_id = str(p.get("id") or "")
                new_id = uuid.uuid4()
                if old_id:
                    id_map[old_id] = new_id

                preset = EmulationPreset(
                    id=new_id,
                    project_id=new_project_id,
                    name=str(p["name"])[:255],
                    description=p.get("description"),
                    mode=str(p["mode"])[:20],
                    binary_path=p.get("binary_path"),
                    arguments=p.get("arguments"),
                    architecture=p.get("architecture"),
                    port_forwards=p.get("port_forwards"),
                    kernel_name=p.get("kernel_name"),
                    init_path=p.get("init_path"),
                    pre_init_script=p.get("pre_init_script"),
                    stub_profile=str(p.get("stub_profile") or "none")[:50],
                )
                self.db.add(preset)

            await self.db.flush()

            # Per-firmware DB entities (cache, SBOM, fuzzing)
            for fw_entry in parsed["firmware"]:
                new_fw_id = fw_entry["new_id"]

                # Analysis cache (deduplicate keys on import)
                seen_cache_keys: set[tuple[str, str]] = set()
                for c in fw_entry["analysis_cache"]:
                    if not isinstance(c, dict) or "operation" not in c:
                        continue
                    sha = str(c.get("binary_sha256") or "")[:64]
                    op = str(c["operation"])[:255]
                    if (sha, op) in seen_cache_keys:
                        continue
                    seen_cache_keys.add((sha, op))
                    self.db.add(
                        AnalysisCache(
                            id=uuid.uuid4(),
                            firmware_id=new_fw_id,
                            binary_path=c.get("binary_path"),
                            binary_sha256=sha,
                            operation=op,
                            result=c.get("result"),
                        )
                    )

                # SBOM components
                for c in fw_entry["sbom_components"]:
                    if not isinstance(c, dict) or "name" not in c or "type" not in c:
                        continue
                    old_id = str(c.get("id") or "")
                    new_id = uuid.uuid4()
                    if old_id:
                        id_map[old_id] = new_id
                    self.db.add(
                        SbomComponent(
                            id=new_id,
                            firmware_id=new_fw_id,
                            name=str(c["name"])[:255],
                            version=c.get("version"),
                            type=str(c["type"])[:50],
                            cpe=c.get("cpe"),
                            purl=c.get("purl"),
                            supplier=c.get("supplier"),
                            detection_source=str(c.get("detection_source") or "import")[:100],
                            detection_confidence=c.get("detection_confidence"),
                            file_paths=c.get("file_paths"),
                            metadata_=c.get("metadata") or {},
                        )
                    )

                await self.db.flush()

                # SBOM vulnerabilities (full fidelity: resolution + AI severity + finding_id)
                seen_vuln_keys: set[tuple[uuid.UUID, str]] = set()
                for v in fw_entry["sbom_vulnerabilities"]:
                    if not isinstance(v, dict) or "cve_id" not in v or "severity" not in v:
                        continue
                    old_comp_id = str(v.get("component_id") or "")
                    new_comp_id = id_map.get(old_comp_id)
                    if not new_comp_id:
                        continue
                    cve_id = str(v["cve_id"])[:20]
                    if (new_comp_id, cve_id) in seen_vuln_keys:
                        continue
                    seen_vuln_keys.add((new_comp_id, cve_id))

                    old_finding_id = v.get("finding_id")
                    new_finding_id = id_map.get(str(old_finding_id)) if old_finding_id else None

                    vuln = SbomVulnerability(
                        id=uuid.uuid4(),
                        component_id=new_comp_id,
                        firmware_id=new_fw_id,
                        cve_id=cve_id,
                        cvss_score=v.get("cvss_score"),
                        cvss_vector=v.get("cvss_vector"),
                        severity=str(v["severity"])[:20],
                        description=v.get("description"),
                        published_date=_parse_dt(v.get("published_date")),
                        finding_id=new_finding_id,
                        resolution_status=str(v.get("resolution_status") or "open")[:20],
                        resolution_justification=v.get("resolution_justification"),
                        resolved_by=v.get("resolved_by"),
                        resolved_at=_parse_dt(v.get("resolved_at")),
                        adjusted_cvss_score=v.get("adjusted_cvss_score"),
                        adjusted_severity=v.get("adjusted_severity"),
                        adjustment_rationale=v.get("adjustment_rationale"),
                    )
                    self.db.add(vuln)

                # Fuzzing campaigns & crashes
                for c in fw_entry["fuzzing_campaigns"]:
                    if not isinstance(c, dict) or "binary_path" not in c:
                        continue
                    old_id = str(c.get("id") or "")
                    new_id = uuid.uuid4()
                    if old_id:
                        id_map[old_id] = new_id

                    imported_status = (
                        "stopped"
                        if c.get("status") in ("running", "starting")
                        else str(c.get("status") or "created")[:20]
                    )
                    self.db.add(
                        FuzzingCampaign(
                            id=new_id,
                            project_id=new_project_id,
                            firmware_id=new_fw_id,
                            binary_path=str(c["binary_path"])[:512],
                            status=imported_status,
                            config=c.get("config"),
                            stats=c.get("stats"),
                            crashes_count=int(c.get("crashes_count") or 0),
                            error_message=c.get("error_message"),
                            started_at=_parse_dt(c.get("started_at")),
                            stopped_at=_parse_dt(c.get("stopped_at")),
                        )
                    )

                    for cr in c.get("_crashes", []):
                        if not isinstance(cr, dict) or "crash_filename" not in cr:
                            continue
                        crash_input = None
                        raw = cr.get("crash_input")
                        if raw and isinstance(raw, str):
                            try:
                                crash_input = base64.b64decode(raw)
                            except Exception:
                                pass
                        elif isinstance(raw, bytes):
                            crash_input = raw

                        old_finding = cr.get("finding_id")
                        new_finding = id_map.get(str(old_finding)) if old_finding else None
                        self.db.add(
                            FuzzingCrash(
                                id=uuid.uuid4(),
                                campaign_id=new_id,
                                crash_filename=str(cr["crash_filename"])[:255],
                                crash_input=crash_input,
                                crash_size=cr.get("crash_size"),
                                signal=cr.get("signal"),
                                stack_trace=cr.get("stack_trace"),
                                exploitability=cr.get("exploitability"),
                                triage_output=cr.get("triage_output"),
                                finding_id=new_finding,
                            )
                        )

            # Link Finding.component_id now that SBOM components are mapped
            for finding, old_comp_id in imported_findings:
                if old_comp_id and str(old_comp_id) in id_map:
                    finding.component_id = id_map[str(old_comp_id)]

            await self.db.flush()
            return project
        except Exception:
            shutil.rmtree(project_dir, ignore_errors=True)
            raise

    # ── Synchronous archive parsing & sandboxed extraction ─────────

    def _extract_archive_sync(
        self,
        archive_source: bytes | str | os.PathLike,
        new_project_id: uuid.UUID,
        project_dir: str,
    ) -> dict:
        source_obj = io.BytesIO(archive_source) if isinstance(archive_source, (bytes, bytearray)) else archive_source
        try:
            zf_ctx = zipfile.ZipFile(source_obj, "r")
        except zipfile.BadZipFile as exc:
            raise ValueError("Invalid archive: not a valid ZIP file") from exc

        with zf_ctx as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ValueError(
                    f"Archive contains too many entries ({len(infos)} > {MAX_ARCHIVE_MEMBERS})"
                )

            namelist_set: set[str] = set()
            for info in infos:
                if not _is_safe_member_name(info.filename):
                    raise ValueError(f"Invalid archive: suspicious path '{info.filename}'")
                namelist_set.add(info.filename)

            if "manifest.json" not in namelist_set:
                raise ValueError("Invalid archive: missing manifest.json")
            manifest = self._read_json_member(zf, "manifest.json")
            if not isinstance(manifest, dict):
                raise ValueError("Invalid archive: malformed manifest.json")

            version = manifest.get("archive_version", 0)
            if not isinstance(version, int) or version > ARCHIVE_VERSION:
                raise ValueError(
                    f"Archive version {version} is newer than supported ({ARCHIVE_VERSION}). "
                    "Please update your FirmwareGuard instance."
                )

            if "project.json" not in namelist_set:
                raise ValueError("Invalid archive: missing project.json")
            project_data = self._read_json_member(zf, "project.json")
            if not isinstance(project_data, dict):
                raise ValueError("Invalid archive: malformed project.json")

            budget = _ExtractionBudget(self._max_uncompressed_bytes())
            os.makedirs(project_dir, exist_ok=True)

            # Firmware
            firmware_entries: list[dict] = []
            for old_fw_id_str in self._list_firmware_dirs(namelist_set):
                fw_entry = self._extract_single_firmware(
                    zf, namelist_set, old_fw_id_str, project_dir, budget
                )
                if fw_entry is not None:
                    firmware_entries.append(fw_entry)

            # Findings
            findings = (
                self._read_json_member(zf, "findings.json")
                if "findings.json" in namelist_set
                else []
            )
            if not isinstance(findings, list):
                raise ValueError("Invalid archive: findings.json must be a list")

            # Documents
            docs_meta = (
                self._read_json_member(zf, "documents/metadata.json")
                if "documents/metadata.json" in namelist_set
                else []
            )
            if not isinstance(docs_meta, list):
                raise ValueError("Invalid archive: documents/metadata.json must be a list")
            documents = self._extract_documents(zf, namelist_set, docs_meta, project_dir, budget)

            # Emulation presets
            presets = (
                self._read_json_member(zf, "emulation_presets.json")
                if "emulation_presets.json" in namelist_set
                else []
            )
            if not isinstance(presets, list):
                raise ValueError("Invalid archive: emulation_presets.json must be a list")

            return {
                "project": project_data,
                "firmware": firmware_entries,
                "findings": findings,
                "documents": documents,
                "emulation_presets": presets,
            }

    @staticmethod
    def _list_firmware_dirs(namelist_set: set[str]) -> list[str]:
        fw_ids: set[str] = set()
        for name in namelist_set:
            if name.startswith("firmware/") and name.count("/") >= 2:
                parts = name.split("/")
                if len(parts) >= 2 and parts[1]:
                    fw_ids.add(parts[1])
        return sorted(fw_ids)

    def _extract_single_firmware(
        self,
        zf: zipfile.ZipFile,
        namelist_set: set[str],
        old_fw_id_str: str,
        project_dir: str,
        budget: _ExtractionBudget,
    ) -> dict | None:
        prefix = f"firmware/{old_fw_id_str}"
        meta_member = f"{prefix}/metadata.json"
        if meta_member not in namelist_set:
            return None

        fw_data = self._read_json_member(zf, meta_member)
        if not isinstance(fw_data, dict):
            raise ValueError(f"Invalid archive: malformed {meta_member}")

        new_fw_id = uuid.uuid4()
        fw_dir = os.path.join(project_dir, "firmware", str(new_fw_id))
        os.makedirs(fw_dir, exist_ok=True)

        # Extract original firmware binary safely
        storage_path: str | None = None
        orig_prefix = f"{prefix}/original/"
        orig_files = sorted(
            n for n in namelist_set
            if n.startswith(orig_prefix) and n != orig_prefix and not n.endswith("/")
        )
        if orig_files:
            orig_name = _safe_filename(os.path.basename(orig_files[0]), "firmware.bin")
            storage_path = validate_path(fw_dir, orig_name)
            with zf.open(orig_files[0]) as src, open(storage_path, "wb") as dst:
                while chunk := src.read(65536):
                    budget.consume(len(chunk))
                    dst.write(chunk)

        # Extract filesystem safely (regular files first, then contained symlinks, then permissions)
        extracted_path: str | None = None
        extraction_dir: str | None = None
        kernel_path: str | None = None
        extracted_prefix = f"{prefix}/extracted/"
        has_extracted = any(
            n.startswith(extracted_prefix) and n != extracted_prefix
            for n in namelist_set
        )
        if has_extracted:
            extracted_base = os.path.join(fw_dir, "_extracted")
            os.makedirs(extracted_base, exist_ok=True)
            self._extract_filesystem(zf, namelist_set, extracted_prefix, extracted_base, budget)

            # Reconstruct extraction_dir / extracted_path safely if multi-partition archive
            rel_rootfs = fw_data.get("extracted_relpath")
            if isinstance(rel_rootfs, str) and rel_rootfs.strip():
                try:
                    candidate_rootfs = validate_path(extracted_base, rel_rootfs)
                    if os.path.isdir(candidate_rootfs) and candidate_rootfs != os.path.realpath(extracted_base):
                        extraction_dir = extracted_base
                        extracted_path = candidate_rootfs
                    else:
                        extracted_path = extracted_base
                except PathTraversalError:
                    extracted_path = extracted_base
            else:
                extracted_path = extracted_base

            # Never trust archive kernel_path; re-detect safely inside extracted directory
            kernel_path = detect_kernel(extraction_dir or extracted_base, extracted_path)

        def _read_list(subname: str) -> list:
            member = f"{prefix}/{subname}"
            if member not in namelist_set:
                return []
            val = self._read_json_member(zf, member)
            return val if isinstance(val, list) else []

        return {
            "old_id": old_fw_id_str,
            "new_id": new_fw_id,
            "data": fw_data,
            "storage_path": storage_path,
            "extracted_path": extracted_path,
            "extraction_dir": extraction_dir,
            "kernel_path": kernel_path,
            "analysis_cache": _read_list("analysis_cache.json"),
            "sbom_components": _read_list("sbom_components.json"),
            "sbom_vulnerabilities": _read_list("sbom_vulnerabilities.json"),
            "fuzzing_campaigns": _read_list("fuzzing_campaigns.json"),
        }

    def _extract_filesystem(
        self,
        zf: zipfile.ZipFile,
        namelist_set: set[str],
        prefix: str,
        dest_root: str,
        budget: _ExtractionBudget,
    ) -> None:
        """Extract an archived filesystem safely:
        1) Regular directories & files first (no symlinks exist yet).
        2) Symlinks second, dropping any symlink whose target escapes dest_root.
        3) Permissions third, strictly validated inside dest_root and never following symlinks.
        """
        dest_root_real = os.path.realpath(dest_root)
        perms_member = f"{prefix}permissions.json"
        permissions_data: list[dict] = []
        if perms_member in namelist_set:
            try:
                raw_perms = self._read_json_member(zf, perms_member)
                if isinstance(raw_perms, list):
                    permissions_data = raw_perms
            except ValueError:
                pass

        symlink_members: list[tuple[str, str]] = []
        members = sorted(
            n for n in namelist_set
            if n.startswith(prefix) and n != prefix and n != perms_member
        )

        # Pass 1: Directories and regular files ONLY
        for name in members:
            rel = name[len(prefix):]
            if not rel:
                continue
            if not _is_safe_member_name(rel):
                raise ValueError(f"Invalid archive path: '{name}'")

            if rel.endswith(".symlink"):
                symlink_members.append((name, rel[:-8]))
                continue

            dest = validate_path(dest_root_real, rel)
            if _has_symlink_ancestor(dest_root_real, dest):
                raise ValueError(f"Archive path traverses symlink: '{name}'")

            if name.endswith("/"):
                os.makedirs(dest, exist_ok=True)
                continue

            parent = os.path.dirname(dest)
            os.makedirs(parent, exist_ok=True)
            with zf.open(name) as src, open(dest, "wb") as dst:
                while chunk := src.read(65536):
                    budget.consume(len(chunk))
                    dst.write(chunk)

        # Pass 2: Symlinks (strictly contained within dest_root_real)
        for name, real_rel in symlink_members:
            if not real_rel or not _is_safe_member_name(real_rel):
                continue
            info = zf.getinfo(name)
            if info.file_size > 4096:
                continue
            target = zf.read(info).decode("utf-8", errors="replace").strip("\x00")
            if not target:
                continue

            dest = os.path.normpath(os.path.join(dest_root_real, real_rel))
            if not is_within_root(dest_root_real, dest):
                continue
            parent = os.path.dirname(dest)
            if _has_symlink_ancestor(dest_root_real, parent):
                continue

            # Reject absolute or relative symlink targets that resolve outside dest_root_real
            if os.path.isabs(target):
                continue
            resolved_target = os.path.normpath(os.path.join(parent, target))
            if not is_within_root(dest_root_real, resolved_target):
                continue

            os.makedirs(parent, exist_ok=True)
            if os.path.lexists(dest):
                if os.path.isdir(dest) and not os.path.islink(dest):
                    continue
                os.unlink(dest)
            try:
                os.symlink(target, dest)
            except OSError:
                pass

        # Pass 3: Permissions manifest (validated containment, no symlink follow, strip suid/sgid)
        for entry in permissions_data:
            if not isinstance(entry, dict):
                continue
            if entry.get("type") not in ("file", "directory"):
                continue
            rel_path = entry.get("path")
            if not isinstance(rel_path, str) or not _is_safe_member_name(rel_path):
                continue
            try:
                target_path = validate_path(dest_root_real, rel_path)
            except PathTraversalError:
                continue
            if _has_symlink_ancestor(dest_root_real, target_path):
                continue
            if not os.path.lexists(target_path) or os.path.islink(target_path):
                continue
            try:
                raw_mode = int(str(entry.get("mode", "0o644")), 8)
                safe_mode = raw_mode & 0o777  # Never restore setuid/setgid/sticky bits on host
                os.chmod(target_path, safe_mode)
            except (OSError, ValueError):
                pass

    def _extract_documents(
        self,
        zf: zipfile.ZipFile,
        namelist_set: set[str],
        docs_data: list[dict],
        project_dir: str,
        budget: _ExtractionBudget,
    ) -> list[dict]:
        doc_dir = os.path.join(project_dir, "documents")
        os.makedirs(doc_dir, exist_ok=True)
        extracted_docs: list[dict] = []

        for d in docs_data:
            if not isinstance(d, dict) or "original_filename" not in d:
                continue
            old_id = str(d.get("id") or "")
            new_id = uuid.uuid4()
            orig_name = str(d["original_filename"])
            safe_name = _safe_filename(orig_name, "document")

            # Support both new sanitized archive_filename and legacy original_filename keys
            candidate_arcs = []
            if d.get("archive_filename"):
                candidate_arcs.append(f"documents/files/{old_id}_{d['archive_filename']}")
            candidate_arcs.append(f"documents/files/{old_id}_{orig_name}")
            candidate_arcs.append(f"documents/files/{old_id}_{safe_name}")

            matched_arc = next((a for a in candidate_arcs if a in namelist_set), None)
            storage_path = ""
            if matched_arc is not None:
                storage_path = validate_path(doc_dir, f"{new_id}_{safe_name}")
                with zf.open(matched_arc) as src, open(storage_path, "wb") as dst:
                    while chunk := src.read(65536):
                        budget.consume(len(chunk))
                        dst.write(chunk)

            extracted_docs.append({
                "new_id": new_id,
                "data": d,
                "storage_path": storage_path,
            })

        return extracted_docs

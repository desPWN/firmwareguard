"""Ghidra-based binary analysis service with full-binary caching.

Runs Ghidra once per binary via AnalyzeBinary.java to extract all data
(functions, imports, exports, xrefs, disassembly, decompilation, binary_info),
stores everything in PostgreSQL analysis_cache, and serves subsequent queries
instantly from the DB.

Falls back to DecompileFunction.java for single-function decompilation requests
on functions not covered in the initial batch (top 200 by size).
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import signal
import tempfile
import uuid
from dataclasses import dataclass, field

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.analysis_cache import AnalysisCache

logger = logging.getLogger(__name__)

# Markers used by both AnalyzeBinary.java and DecompileFunction.java
_START_MARKER = "===ANALYSIS_START==="
_END_MARKER = "===ANALYSIS_END==="
_DECOMPILE_START = "===DECOMPILE_START==="
_DECOMPILE_END = "===DECOMPILE_END==="

_SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9_]+\.java$")

# Architecture mapping: Ghidra processor names → common short names
# Order matters: check more specific strings before prefixes (e.g. x86-64 before x86, aarch64 before arm)
_ARCH_MAP: list[tuple[str, str]] = [
    ("AARCH64", "aarch64"),
    ("ARM64", "aarch64"),
    ("ARM", "arm"),
    ("MIPS", "mips"),
    ("x86-64", "x86_64"),
    ("x86_64", "x86_64"),
    ("AMD64", "x86_64"),
    ("x86", "x86"),
    ("PowerPC", "ppc"),
    ("sparc", "sparc"),
]


def _compute_sha256(file_path: str) -> str:
    """Compute SHA256 hash of a file."""
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _detect_elf_stripped(file_path: str) -> bool:
    """Return True if file_path is an ELF binary without a .symtab section."""
    try:
        from elftools.elf.elffile import ELFFile

        with open(file_path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                return False
            f.seek(0)
            elf = ELFFile(f)
            return elf.get_section_by_name(".symtab") is None
    except Exception:
        return False


def _detect_os(fmt: str) -> str:
    """Infer target OS from Ghidra executable format string."""
    low = (fmt or "").lower()
    if "elf" in low:
        return "linux"
    if "portable executable" in low or low == "pe" or "pe " in low:
        return "windows"
    if "mach-o" in low or "macho" in low:
        return "macos"
    return "unknown"


def _map_architecture(ghidra_arch: str) -> str:
    """Map Ghidra architecture string to common short name."""
    low = ghidra_arch.lower()
    for key, val in _ARCH_MAP:
        if key.lower() in low:
            return val
    return low


def make_cache_operation_key(prefix: str, symbol: str, max_len: int = 95) -> str:
    """Build a cache operation key guaranteed to fit inside AnalysisCache.operation.

    Long mangled C++/Rust symbol names are truncated + SHA256-suffixed so they
    never trigger PostgreSQL StringDataRightTruncationError even on 100-char columns.
    """
    raw = f"{prefix}:{symbol}"
    if len(raw) <= max_len:
        return raw
    digest = hashlib.sha256(symbol.encode("utf-8", errors="replace")).hexdigest()[:16]
    keep = max(8, max_len - len(prefix) - 2 - len(digest))
    return f"{prefix}:{symbol[:keep]}:{digest}"


def _parse_analysis_output(raw_output: str) -> dict | None:
    """Extract JSON from Ghidra AnalyzeBinary.java output between markers.

    Ghidra wraps println() output with log prefixes like:
      INFO  AnalyzeBinary.java> {json...} (GhidraScript)
    So we extract the outermost { ... } between the markers.
    """
    start = raw_output.find(_START_MARKER)
    end = raw_output.find(_END_MARKER)

    if start == -1 or end == -1 or end <= start:
        return None

    content = raw_output[start + len(_START_MARKER):end].strip()
    if not content:
        return None

    json_start = content.find("{")
    json_end = content.rfind("}")
    if json_start == -1 or json_end == -1 or json_end <= json_start:
        logger.error("No JSON object found between analysis markers")
        return None

    json_str = content[json_start:json_end + 1]

    try:
        return json.loads(json_str)
    except json.JSONDecodeError as exc:
        logger.error("Failed to parse Ghidra analysis JSON: %s", exc)
        return None


def _parse_decompile_output(raw_output: str) -> str | None:
    """Extract decompiled code from DecompileFunction.java output between markers."""
    start = raw_output.find(_DECOMPILE_START)
    end = raw_output.find(_DECOMPILE_END)

    if start == -1 or end == -1 or end <= start:
        return None

    content = raw_output[start + len(_DECOMPILE_START):end].strip()
    return content if content else None


def _build_analyze_command(
    binary_path: str,
    script_name: str,
    project_dir: str,
    script_args: list[str] | None = None,
) -> list[str]:
    """Build a Ghidra analyzeHeadless command.

    Untrusted script arguments are NEVER placed on the analyzeHeadless CLI
    (where leading `-` tokens are parsed as HeadlessAnalyzer flags such as
    `-scriptPath` or `-postScript`). Instead, callers pass arguments via
    FIRMWAREGUARD_SCRIPT_ARGS_FILE in `run_ghidra_subprocess`.
    """
    if not _SCRIPT_NAME_RE.match(script_name):
        raise ValueError(f"Invalid Ghidra script name: {script_name}")

    settings = get_settings()
    ghidra_path = settings.ghidra_path
    scripts_path = settings.ghidra_scripts_path

    analyze_headless = os.path.join(ghidra_path, "support", "analyzeHeadless")
    project_name = f"firmwareguard_{uuid.uuid4().hex[:8]}"

    cmd = [
        analyze_headless,
        project_dir,
        project_name,
        "-import",
        binary_path,
        "-scriptPath",
        scripts_path,
        "-postScript",
        script_name,
        "-deleteProject",
    ]
    return cmd


def _write_script_args_file(project_dir: str, script_args: list[str]) -> str:
    """Write script arguments as base64 lines inside project_dir for safe IPC."""
    args_file = os.path.join(project_dir, "fg_script_args.b64")
    lines = []
    for arg in script_args:
        if "\x00" in arg:
            raise ValueError("Null byte not allowed in Ghidra script argument")
        lines.append(base64.b64encode(arg.encode("utf-8")).decode("ascii"))
    with open(args_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    return args_file


async def run_ghidra_subprocess(
    binary_path: str,
    script_name: str,
    script_args: list[str] | None = None,
) -> str:
    """Run a Ghidra headless script and return the raw stdout."""
    settings = get_settings()

    with tempfile.TemporaryDirectory(prefix="ghidra_") as project_dir:
        cmd = _build_analyze_command(binary_path, script_name, project_dir)

        env = os.environ.copy()
        env["FIRMWAREGUARD_DECOMPILE_BUDGET_SEC"] = str(
            max(30, settings.ghidra_timeout - 60)
        )
        if script_args:
            args_file = _write_script_args_file(project_dir, script_args)
            env["FIRMWAREGUARD_SCRIPT_ARGS_FILE"] = args_file
        else:
            env.pop("FIRMWAREGUARD_SCRIPT_ARGS_FILE", None)

        logger.info(
            "Running Ghidra %s on %s",
            script_name,
            os.path.basename(binary_path),
        )

        popen_kwargs: dict = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": env,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        try:
            process = await asyncio.create_subprocess_exec(*cmd, **popen_kwargs)
        except FileNotFoundError:
            raise RuntimeError(
                f"Ghidra not found at {cmd[0]}. "
                "Install Ghidra or set GHIDRA_PATH / GHIDRA_INSTALL_DIR in .env."
            )

        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=settings.ghidra_timeout,
            )
        except asyncio.TimeoutError:
            # Kill the entire process group so the child Java JVM does not orphan
            if os.name != "nt":
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
            else:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(process.wait(), timeout=10)
            except asyncio.TimeoutError:
                pass
            raise TimeoutError(
                f"Ghidra analysis timed out after {settings.ghidra_timeout}s"
            )

        stdout_text = stdout.decode("utf-8", errors="replace")
        stderr_text = stderr.decode("utf-8", errors="replace")

        if process.returncode != 0:
            known_markers = (
                _START_MARKER, _DECOMPILE_START,
                "===STRING_REFS_START===", "===TAINT_START===",
                "===STACK_LAYOUT_START===", "===GLOBAL_LAYOUT_START===",
            )
            has_output = any(m in stdout_text for m in known_markers)
            if not has_output:
                logger.error(
                    "Ghidra failed (rc=%d): %s",
                    process.returncode,
                    stderr_text[-500:],
                )
                raise RuntimeError(
                    f"Ghidra analysis failed (exit code {process.returncode})"
                )

        return stdout_text


@dataclass
class _InFlightAnalysis:
    """Tracks a single in-flight Ghidra analysis for concurrent waiters."""

    event: asyncio.Event = field(default_factory=asyncio.Event)
    error: BaseException | None = None


class GhidraAnalysisCache:
    """Cache for full-binary Ghidra analysis results.

    Runs Ghidra once per binary via AnalyzeBinary.java, stores all extracted
    data in the analysis_cache table, and serves subsequent queries from DB.

    Includes a per-(firmware_id, binary_sha256) concurrency guard so concurrent
    callers wait for the in-flight producer, observe committed rows, and receive
    any producer failure instead of silent empty results.
    """

    def __init__(self) -> None:
        self._analysis_locks: dict[tuple[uuid.UUID, str], _InFlightAnalysis] = {}
        self._lock = asyncio.Lock()

    async def _get_binary_sha256(self, binary_path: str) -> str:
        """Compute SHA256 in a worker thread."""
        return await asyncio.to_thread(_compute_sha256, binary_path)

    async def get_binary_sha256(self, binary_path: str) -> str:
        """Public wrapper: compute SHA256 in a worker thread."""
        return await self._get_binary_sha256(binary_path)

    async def _is_analysis_complete(
        self,
        firmware_id: uuid.UUID,
        binary_sha256: str,
        db: AsyncSession,
    ) -> bool:
        """Check if full analysis has been completed for this binary."""
        stmt = select(AnalysisCache.id).where(
            AnalysisCache.firmware_id == firmware_id,
            AnalysisCache.binary_sha256 == binary_sha256,
            AnalysisCache.operation == "ghidra_full_analysis",
        )
        result = await db.execute(stmt)
        return result.scalars().first() is not None

    async def get_cached(
        self,
        firmware_id: uuid.UUID,
        binary_sha256: str,
        operation: str,
        db: AsyncSession,
    ) -> dict | None:
        """Get a cached result by operation key (public API)."""
        return await self._get_cached(firmware_id, binary_sha256, operation, db)

    async def _get_cached(
        self,
        firmware_id: uuid.UUID,
        binary_sha256: str,
        operation: str,
        db: AsyncSession,
    ) -> dict | None:
        """Get a cached result by operation key."""
        stmt = select(AnalysisCache.result).where(
            AnalysisCache.firmware_id == firmware_id,
            AnalysisCache.binary_sha256 == binary_sha256,
            AnalysisCache.operation == operation,
        )
        result = await db.execute(stmt)
        row = result.scalars().first()
        if row is not None and isinstance(row, dict):
            return row
        return None

    async def store_cached(
        self,
        firmware_id: uuid.UUID,
        binary_path: str,
        binary_sha256: str,
        operation: str,
        result_data: dict,
        db: AsyncSession,
    ) -> None:
        """Store a result in the cache (public API)."""
        await self._store_cached(
            firmware_id, binary_path, binary_sha256, operation, result_data, db,
        )

    async def _store_cached(
        self,
        firmware_id: uuid.UUID,
        binary_path: str,
        binary_sha256: str,
        operation: str,
        result_data: dict,
        db: AsyncSession,
    ) -> None:
        """Store a single result in the cache, replacing any existing row."""
        await db.execute(
            delete(AnalysisCache).where(
                AnalysisCache.firmware_id == firmware_id,
                AnalysisCache.binary_sha256 == binary_sha256,
                AnalysisCache.operation == operation,
            )
        )
        cache_entry = AnalysisCache(
            firmware_id=firmware_id,
            binary_path=binary_path,
            binary_sha256=binary_sha256,
            operation=operation,
            result=result_data,
        )
        db.add(cache_entry)
        await db.flush()

    async def _store_batch(
        self,
        firmware_id: uuid.UUID,
        binary_path: str,
        binary_sha256: str,
        items: list[tuple[str, dict]],
        db: AsyncSession,
    ) -> None:
        """Batch-replace multiple cache entries in minimal DB roundtrips."""
        if not items:
            return
        # Deduplicate operations (last write wins) to respect unique index
        deduped: dict[str, dict] = {}
        for op, payload in items:
            deduped[op] = payload
        ops = list(deduped.keys())

        await db.execute(
            delete(AnalysisCache).where(
                AnalysisCache.firmware_id == firmware_id,
                AnalysisCache.binary_sha256 == binary_sha256,
                AnalysisCache.operation.in_(ops),
            )
        )
        db.add_all([
            AnalysisCache(
                firmware_id=firmware_id,
                binary_path=binary_path,
                binary_sha256=binary_sha256,
                operation=op,
                result=payload,
            )
            for op, payload in deduped.items()
        ])
        await db.flush()

    async def _run_full_analysis(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        binary_sha256: str,
        db: AsyncSession,
    ) -> None:
        """Run AnalyzeBinary.java and batch-store all results in DB."""
        raw_output = await run_ghidra_subprocess(binary_path, "AnalyzeBinary.java")

        data = _parse_analysis_output(raw_output)
        if data is None:
            raise RuntimeError(
                "Ghidra full analysis produced no parseable output. "
                "Check Ghidra installation and binary compatibility."
            )

        batch: list[tuple[str, dict]] = []

        sections = [
            ("functions", "functions"),
            ("imports", "imports"),
            ("exports", "exports"),
            ("binary_info", "binary_info"),
            ("xrefs", "xrefs"),
            ("main_detection", "main_detection"),
        ]
        for key, operation in sections:
            if key in data:
                batch.append((operation, {key: data[key]}))

        disassembly = data.get("disassembly", {})
        for func_name, disasm_text in disassembly.items():
            op = make_cache_operation_key("disasm", func_name)
            batch.append((op, {"disassembly": disasm_text}))

        decompilation = data.get("decompilation", {})
        for func_name, code in decompilation.items():
            op = make_cache_operation_key("decompile", func_name)
            batch.append((op, {"decompiled_code": code}))

        function_count = len(data.get("functions", []))
        decompile_count = len(decompilation)
        batch.append((
            "ghidra_full_analysis",
            {
                "status": "complete",
                "function_count": function_count,
                "decompiled_count": decompile_count,
            },
        ))

        await self._store_batch(firmware_id, binary_path, binary_sha256, batch, db)

        logger.info(
            "Ghidra full analysis complete for %s: %d functions, %d decompiled",
            os.path.basename(binary_path),
            function_count,
            decompile_count,
        )

    async def ensure_analysis(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> str:
        """Ensure full analysis has been run for this binary. Returns binary_sha256.

        Uses a per-(firmware_id, binary_sha256) concurrency guard, commits cache
        rows before waking waiters, and propagates producer errors to waiters.
        """
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        binary_sha256 = await self._get_binary_sha256(binary_path)

        if await self._is_analysis_complete(firmware_id, binary_sha256, db):
            return binary_sha256

        lock_key = (firmware_id, binary_sha256)
        wait_state: _InFlightAnalysis | None = None
        own_state: _InFlightAnalysis | None = None

        async with self._lock:
            if lock_key in self._analysis_locks:
                wait_state = self._analysis_locks[lock_key]
            else:
                own_state = _InFlightAnalysis()
                self._analysis_locks[lock_key] = own_state

        if wait_state is not None:
            await wait_state.event.wait()
            if wait_state.error is not None:
                raise wait_state.error
            return binary_sha256

        assert own_state is not None
        try:
            if not await self._is_analysis_complete(firmware_id, binary_sha256, db):
                await self._run_full_analysis(
                    binary_path, firmware_id, binary_sha256, db,
                )
                # Commit before signaling waiters so separate DB sessions see the rows
                await db.commit()
        except BaseException as exc:
            own_state.error = exc
            raise
        finally:
            async with self._lock:
                self._analysis_locks.pop(lock_key, None)
            own_state.event.set()

        return binary_sha256

    async def get_functions(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> list[dict]:
        """Get function list for a binary (sorted by size desc)."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "functions", db)
        if cached:
            functions = cached.get("functions", [])
            main_cached = await self._get_cached(
                firmware_id, binary_sha256, "main_detection", db,
            )
            if main_cached:
                main_info = main_cached.get("main_detection", {})
                if main_info.get("found") and main_info.get("method") == "libc_start_main_arg":
                    main_addr = main_info.get("address")
                    for func in functions:
                        if func.get("address") == main_addr and func["name"].startswith("FUN_"):
                            func["name"] = "main"
                            break
            return functions
        return []

    async def get_disassembly(
        self,
        binary_path: str,
        function_name: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
        max_instructions: int = 200,
    ) -> str:
        """Get disassembly for a function."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        op_key = make_cache_operation_key("disasm", function_name)
        cached = await self._get_cached(firmware_id, binary_sha256, op_key, db)
        if cached is None and op_key != f"disasm:{function_name}":
            cached = await self._get_cached(
                firmware_id, binary_sha256, f"disasm:{function_name}", db
            )
        if cached:
            disasm = cached.get("disassembly", "")
            lines = disasm.split("\n")
            if len(lines) > max_instructions:
                lines = lines[:max_instructions]
                lines.append(f"... (truncated at {max_instructions} instructions)")
            return "\n".join(lines)

        return (
            f"No disassembly found for function '{function_name}'. "
            f"Use list_functions to see available function names."
        )

    async def get_imports(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> list[dict]:
        """Get import list for a binary."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "imports", db)
        if cached:
            return cached.get("imports", [])
        return []

    async def get_exports(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> list[dict]:
        """Get export list for a binary."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "exports", db)
        if cached:
            return cached.get("exports", [])
        return []

    async def get_xrefs_to(
        self,
        binary_path: str,
        target: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> list[dict]:
        """Get cross-references to a function/symbol."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "xrefs", db)
        if not cached:
            return []

        xrefs = cached.get("xrefs", {})

        func_xrefs = xrefs.get(target, {})
        direct_results = func_xrefs.get("to", [])
        if direct_results:
            return direct_results

        reverse_results: list[dict] = []
        for func_name, func_data in xrefs.items():
            for ref in func_data.get("from", []):
                if ref.get("to_func") == target:
                    reverse_results.append({
                        "from": ref.get("from", ref.get("address", "unknown")),
                        "type": ref.get("type", "CALL"),
                        "from_func": func_name,
                    })
        return reverse_results

    async def get_xrefs_from(
        self,
        binary_path: str,
        target: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> list[dict]:
        """Get cross-references from a function/symbol."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "xrefs", db)
        if cached:
            xrefs = cached.get("xrefs", {})
            func_xrefs = xrefs.get(target, {})
            return func_xrefs.get("from", [])
        return []

    async def get_binary_info(
        self,
        binary_path: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> dict:
        """Get binary metadata in r2-compatible shape for frontend compatibility."""
        binary_sha256 = await self.ensure_analysis(binary_path, firmware_id, db)

        cached = await self._get_cached(firmware_id, binary_sha256, "binary_info", db)
        if not cached:
            return {}

        info = cached.get("binary_info", {})

        raw_arch = info.get("arch", "unknown")
        bits = info.get("bits", 0)
        arch = _map_architecture(raw_arch)
        if arch == "x86" and bits == 64:
            arch = "x86_64"
        endian = info.get("endian", "unknown")
        fmt = info.get("format", "unknown")
        libs = info.get("libraries", [])
        entry = info.get("entry_point", "unknown")
        compiler = info.get("compiler", "unknown")
        image_base = info.get("image_base", "unknown")
        stripped = await asyncio.to_thread(_detect_elf_stripped, binary_path)

        return {
            "core": {
                "format": fmt,
                "file": binary_path,
            },
            "bin": {
                "file": binary_path,
                "bintype": "elf" if "elf" in fmt.lower() else fmt.lower(),
                "arch": arch,
                "bits": bits,
                "endian": endian,
                "os": _detect_os(fmt),
                "machine": raw_arch,
                "class": f"ELF{bits}" if "elf" in fmt.lower() else fmt,
                "lang": compiler if compiler != "unknown" else "c",
                "stripped": stripped,
                "static": len(libs) == 0,
                "libs": libs,
                "entry_point": entry,
                "image_base": image_base,
            },
        }

    async def decompile_function(
        self,
        binary_path: str,
        function_name: str,
        firmware_id: uuid.UUID,
        db: AsyncSession,
    ) -> str:
        """Decompile a function, using cached results or falling back to single-function Ghidra."""
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        binary_sha256 = await self._get_binary_sha256(binary_path)
        operation = make_cache_operation_key("decompile", function_name)

        cached = await self._get_cached(firmware_id, binary_sha256, operation, db)
        if cached is None and operation != f"decompile:{function_name}":
            cached = await self._get_cached(
                firmware_id, binary_sha256, f"decompile:{function_name}", db
            )
        if cached:
            code = cached.get("decompiled_code")
            if code:
                logger.info(
                    "Cache hit for %s:%s",
                    os.path.basename(binary_path),
                    function_name,
                )
                return code

        raw_output = await run_ghidra_subprocess(
            binary_path,
            "DecompileFunction.java",
            script_args=[function_name],
        )

        decompiled = _parse_decompile_output(raw_output)
        if decompiled is None:
            if "ERROR: Function" in raw_output and "not found" in raw_output:
                lines = raw_output.split("\n")
                # Check indentation BEFORE stripping leading spaces!
                func_lines = [
                    line.strip()
                    for line in lines
                    if line.startswith("  ") and "@" in line
                ]
                suggestion = ""
                if func_lines:
                    suggestion = "\n\nAvailable functions:\n" + "\n".join(func_lines[:20])
                return f"Function '{function_name}' not found in binary.{suggestion}"
            return "Decompilation produced no output. The function may be too small or a thunk."

        await self._store_cached(
            firmware_id, binary_path, binary_sha256, operation,
            {"decompiled_code": decompiled}, db,
        )

        return decompiled


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_analysis_cache = GhidraAnalysisCache()


def get_analysis_cache() -> GhidraAnalysisCache:
    """Get the module-level GhidraAnalysisCache singleton."""
    return _analysis_cache


# ---------------------------------------------------------------------------
# Legacy wrapper — maintains backward compatibility
# ---------------------------------------------------------------------------


async def decompile_function(
    binary_path: str,
    function_name: str,
    firmware_id: uuid.UUID,
    db: AsyncSession,
) -> str:
    """Decompile a function using Ghidra headless, with caching."""
    cache = get_analysis_cache()
    return await cache.decompile_function(binary_path, function_name, firmware_id, db)

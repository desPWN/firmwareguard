"""FirmwareGuard MCP Server — exposes firmware analysis tools via the Model Context Protocol.

Usage:
    firmwareguard-mcp --project-id <uuid>

Connects to the FirmwareGuard database, loads the specified project and firmware,
then serves all registered analysis tools over stdio for MCP-compatible
clients (Claude Desktop, Claude Code, etc.).

Supports dynamic project switching via the switch_project tool — no need
to restart the MCP server process when changing projects.
"""

import argparse
import asyncio
import hashlib
import logging
import os
import sys
import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolResult,
    GetPromptResult,
    Prompt,
    PromptMessage,
    Resource,
    TextContent,
    Tool,
)

from app.ai import create_tool_registry
from app.ai.system_prompt import build_system_prompt
from app.ai.tool_registry import DOCKER_STORAGE_ROOT, ToolContext, ToolRegistry
from app.config import get_settings
from app.models.analysis_cache import AnalysisCache
from app.models.firmware import Firmware
from app.models.project import Project

# All logging goes to stderr — stdout is the MCP protocol channel
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("firmwareguard.mcp")

# Tools that should NOT be exposed via MCP (currently none after orchestrator removal).
EXCLUDED_TOOLS: set[str] = set()


@dataclass
class ProjectState:
    """Mutable container for the active project/firmware context.

    All MCP handler closures reference a single instance of this class.
    The switch_project tool swaps its fields atomically under a lock.
    """

    project_id: uuid.UUID = field(default_factory=lambda: uuid.UUID(int=0))
    project_name: str = ""
    project_desc: str = ""
    firmware_id: uuid.UUID = field(default_factory=lambda: uuid.UUID(int=0))
    firmware_filename: str = "unknown"
    architecture: str | None = None
    endianness: str | None = None
    extracted_path: str = ""
    extraction_dir: str | None = None


def _resolve_storage_root() -> str | None:
    """Find a host-accessible path for the firmware Docker volume.

    When the MCP server runs on the host (not inside Docker), DB paths
    like /data/firmware/... don't exist.  We attempt several strategies:

    1. If DOCKER_STORAGE_ROOT exists on this machine (we're inside
       Docker or have a bind mount), no translation needed.
    2. Check STORAGE_ROOT from settings — it may point to a local dev
       directory (e.g., ./data/firmware).
    3. Inspect the Docker volume's host mountpoint — requires the
       directory to be readable by the current user.

    Returns the host-side path or None if no translation is possible.
    """
    # Strategy 1: Docker-internal path exists (running inside Docker)
    if os.path.isdir(DOCKER_STORAGE_ROOT):
        return None

    # Strategy 2: Settings-based STORAGE_ROOT (local dev setup)
    settings = get_settings()
    if settings.storage_root != DOCKER_STORAGE_ROOT:
        resolved = os.path.realpath(settings.storage_root)
        if os.path.isdir(resolved):
            return resolved

    # Strategy 3: Docker volume mountpoint (requires read access)
    client = None
    try:
        import docker as docker_sdk

        client = docker_sdk.from_env()
        for vol_name in ("firmwareguard_firmware_data", "firmware_data"):
            try:
                vol = client.volumes.get(vol_name)
                mountpoint = vol.attrs.get("Mountpoint", "")
                if mountpoint and os.path.isdir(mountpoint):
                    return mountpoint
            except docker_sdk.errors.NotFound:
                continue
    except Exception as exc:
        logger.debug("Could not inspect Docker volumes: %s", exc)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    return None


def _translate_path(path: str, host_storage_root: str | None) -> str:
    """Rewrite a Docker-internal path to the host-side equivalent.

    Uses os.path.normpath so Windows hosts never receive mixed separators.
    If host_storage_root is None, returns path unchanged.
    """
    if not host_storage_root or not path:
        return path
    if path == DOCKER_STORAGE_ROOT:
        return os.path.normpath(host_storage_root)
    prefix = DOCKER_STORAGE_ROOT + "/"
    if path.startswith(prefix):
        rel = path[len(prefix):]
        parts = [p for p in rel.split("/") if p]
        return os.path.normpath(os.path.join(host_storage_root, *parts))
    return path


def _compute_sha256(file_path: str) -> str:
    """Compute SHA256 hash of a file."""
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _code_cleanup_operation_key(function_name: str) -> str:
    """Build cache operation key for code cleanup, hashing very long names."""
    op = f"code_cleanup:{function_name}"
    if len(op) <= 95:
        return op
    digest = hashlib.sha256(function_name.encode("utf-8")).hexdigest()[:16]
    return f"code_cleanup:{function_name[:60]}:{digest}"


async def _handle_save_code_cleanup(
    input: dict, context: ToolContext
) -> str:
    """Save AI-cleaned decompiled code to the analysis cache.

    This lets the MCP client clean up Ghidra decompilation output and persist
    it so it appears in the FirmwareGuard web UI's "AI Cleaned" toggle.
    """
    binary_path_arg = input.get("binary_path", "")
    function_name = input.get("function_name", "")
    cleaned_code = input.get("cleaned_code", "")

    if not binary_path_arg or not function_name or not cleaned_code:
        return "Error: binary_path, function_name, and cleaned_code are all required."

    full_path = context.resolve_path(binary_path_arg)
    if not os.path.isfile(full_path):
        return f"Error: '{binary_path_arg}' is not a file."

    binary_sha256 = await asyncio.to_thread(_compute_sha256, full_path)

    operation = _code_cleanup_operation_key(function_name)

    # Check if an entry already exists and update it, or create a new one
    stmt = (
        select(AnalysisCache)
        .where(
            AnalysisCache.firmware_id == context.firmware_id,
            AnalysisCache.binary_sha256 == binary_sha256,
            AnalysisCache.operation == operation,
        )
        .order_by(AnalysisCache.created_at.desc())
    )
    existing = (await context.db.execute(stmt)).scalars().first()

    if existing:
        existing.result = {"cleaned_code": cleaned_code}
    else:
        entry = AnalysisCache(
            firmware_id=context.firmware_id,
            binary_path=full_path,
            binary_sha256=binary_sha256,
            operation=operation,
            result={"cleaned_code": cleaned_code},
        )
        context.db.add(entry)

    await context.db.flush()
    return f"Saved cleaned code for {function_name} in {binary_path_arg}."


def _build_tool_registry() -> ToolRegistry:
    """Build the full tool registry, exclude MCP-inappropriate tools, add MCP-only tools."""
    registry = create_tool_registry()

    # Remove tools that shouldn't be in MCP
    for name in EXCLUDED_TOOLS:
        registry._tools.pop(name, None)

    # Add the MCP-only save_code_cleanup tool
    registry.register(
        name="save_code_cleanup",
        description=(
            "Save AI-cleaned decompiled code to the FirmwareGuard analysis cache. "
            "After you clean up Ghidra decompiled code (rename variables, add comments, etc.), "
            "call this tool to persist the result so it appears in the FirmwareGuard web UI's "
            '"AI Cleaned" toggle. Use the same binary_path and function_name from '
            "the decompile_function tool call."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the binary within the firmware filesystem.",
                },
                "function_name": {
                    "type": "string",
                    "description": "Name of the function that was decompiled and cleaned.",
                },
                "cleaned_code": {
                    "type": "string",
                    "description": "The cleaned-up pseudo-C code to save.",
                },
            },
            "required": ["binary_path", "function_name", "cleaned_code"],
        },
        handler=_handle_save_code_cleanup,
    )

    return registry


async def _load_project(
    session: AsyncSession,
    project_id: uuid.UUID,
    firmware_id: uuid.UUID | None = None,
) -> tuple[Project, Firmware]:
    """Load and validate the project and its active unpacked firmware."""
    project = await session.get(Project, project_id)
    if not project:
        raise ValueError(f"Project {project_id} not found.")

    if firmware_id is not None:
        stmt = select(Firmware).where(
            Firmware.id == firmware_id,
            Firmware.project_id == project_id,
        )
        firmware = (await session.execute(stmt)).scalar_one_or_none()
        if not firmware:
            raise ValueError(
                f"Firmware {firmware_id} not found for project {project_id}."
            )
        if not firmware.extracted_path:
            raise ValueError(
                f"Firmware {firmware_id} for project {project_id} has not been unpacked (no extracted_path)."
            )
        return project, firmware

    stmt = (
        select(Firmware)
        .where(
            Firmware.project_id == project_id,
            Firmware.extracted_path.isnot(None),
        )
        .order_by(Firmware.created_at.desc())
        .limit(1)
    )
    firmware = (await session.execute(stmt)).scalars().first()
    if not firmware:
        # Distinguish "no firmware uploaded" from "firmware not unpacked yet"
        any_stmt = select(Firmware.id).where(Firmware.project_id == project_id).limit(1)
        has_any = (await session.execute(any_stmt)).scalars().first()
        if has_any is not None:
            raise ValueError(
                f"Firmware for project {project_id} has not been unpacked (no extracted_path)."
            )
        raise ValueError(f"No firmware found for project {project_id}.")

    return project, firmware


async def _build_project_state(
    session: AsyncSession,
    project_id: uuid.UUID,
    host_storage_root: str | None,
    firmware_id: uuid.UUID | None = None,
) -> ProjectState:
    """Load project data from DB into a new staging ProjectState object."""
    project, firmware = await _load_project(
        session, project_id, firmware_id=firmware_id
    )
    extracted_path = firmware.extracted_path or ""
    extraction_dir = firmware.extraction_dir

    if host_storage_root:
        extracted_path = _translate_path(extracted_path, host_storage_root)
        if extraction_dir:
            extraction_dir = _translate_path(extraction_dir, host_storage_root)

    return ProjectState(
        project_id=project.id,
        project_name=project.name,
        project_desc=project.description or "",
        firmware_id=firmware.id,
        firmware_filename=firmware.original_filename or "unknown",
        architecture=firmware.architecture,
        endianness=firmware.endianness,
        extracted_path=extracted_path,
        extraction_dir=extraction_dir,
    )


def _apply_project_state(target: ProjectState, source: ProjectState) -> None:
    """Copy all fields from a validated staging ProjectState into the active state."""
    target.project_id = source.project_id
    target.project_name = source.project_name
    target.project_desc = source.project_desc
    target.firmware_id = source.firmware_id
    target.firmware_filename = source.firmware_filename
    target.architecture = source.architecture
    target.endianness = source.endianness
    target.extracted_path = source.extracted_path
    target.extraction_dir = source.extraction_dir


async def run_server(
    project_id: uuid.UUID,
    firmware_id: uuid.UUID | None = None,
    lock_project: bool = False,
) -> None:
    """Start the MCP server for a given project."""
    settings = get_settings()

    # Create a standalone async engine (not sharing the FastAPI module-level one)
    engine = create_async_engine(settings.database_url, echo=False)
    session_factory = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )

    try:
        # Resolve host-side storage root once at startup
        host_storage_root = _resolve_storage_root()
        if host_storage_root:
            logger.info(
                "Path translation active: %s → %s",
                DOCKER_STORAGE_ROOT,
                host_storage_root,
            )

        # Mutable state object — all closures reference this single instance.
        # switch_project updates it under state_lock only after staging succeeds.
        state = ProjectState()
        state_lock = asyncio.Lock()

        # Load initial project
        try:
            async with session_factory() as init_session:
                initial_state = await _build_project_state(
                    init_session,
                    project_id,
                    host_storage_root,
                    firmware_id=firmware_id,
                )
        except ValueError as exc:
            logger.error(str(exc))
            sys.exit(1)

        if not os.path.isdir(initial_state.extracted_path):
            logger.error(
                "Extracted firmware path does not exist: %s",
                initial_state.extracted_path,
            )
            logger.error(
                "The database stores Docker-internal paths. To fix this, either:\n"
                "  1. Run the MCP server inside Docker:\n"
                "     docker exec -i firmwareguard-backend-1 uv run firmwareguard-mcp --project-id %s\n"
                "  2. Set STORAGE_ROOT in .env to point to a local copy of the firmware data",
                project_id,
            )
            sys.exit(1)

        _apply_project_state(state, initial_state)

        logger.info(
            "Loaded project '%s' — firmware: %s (%s, %s)",
            state.project_name,
            state.firmware_filename,
            state.architecture or "unknown arch",
            state.endianness or "unknown endian",
        )
        logger.info("Firmware root: %s", state.extracted_path)
        if lock_project:
            logger.info("Project switching locked (--lock-project enabled).")

        # Build tool registry
        registry = _build_tool_registry()

        # --- Register MCP-only project management tools ---

        async def _handle_get_project_info(input: dict, context: ToolContext) -> str:
            """Return info about the currently active project."""
            lines = [
                f"Project: {state.project_name}",
                f"Project ID: {state.project_id}",
                f"Description: {state.project_desc or '(none)'}",
                f"Firmware: {state.firmware_filename}",
                f"Firmware ID: {state.firmware_id}",
                f"Architecture: {state.architecture or 'unknown'}",
                f"Endianness: {state.endianness or 'unknown'}",
                f"Extracted Path: {state.extracted_path}",
            ]
            return "\n".join(lines)

        registry.register(
            name="get_project_info",
            description=(
                "Get information about the currently active FirmwareGuard project. "
                "Returns the project name, ID, firmware details, and architecture. "
                "Use this to verify which project the MCP server is connected to."
            ),
            input_schema={
                "type": "object",
                "properties": {},
            },
            handler=_handle_get_project_info,
        )

        if not lock_project:
            async def _handle_switch_project(input: dict, context: ToolContext) -> str:
                """Switch the MCP server to a different project/firmware without restarting."""
                new_project_id_str = (input.get("project_id") or "").strip()
                if not new_project_id_str:
                    return "Error: project_id is required."

                try:
                    new_project_id = uuid.UUID(new_project_id_str)
                except ValueError:
                    return f"Error: '{new_project_id_str}' is not a valid UUID."

                new_firmware_id: uuid.UUID | None = None
                fw_id_str = (input.get("firmware_id") or "").strip()
                if fw_id_str:
                    try:
                        new_firmware_id = uuid.UUID(fw_id_str)
                    except ValueError:
                        return f"Error: '{fw_id_str}' is not a valid UUID."

                async with state_lock:
                    if new_project_id == state.project_id and (
                        new_firmware_id is None or new_firmware_id == state.firmware_id
                    ):
                        return (
                            f"Already connected to project '{state.project_name}' "
                            f"({state.project_id})."
                        )

                    old_name = state.project_name
                    old_id = state.project_id

                    try:
                        staged = await _build_project_state(
                            context.db,
                            new_project_id,
                            host_storage_root,
                            firmware_id=new_firmware_id,
                        )
                    except ValueError as exc:
                        return f"Error: {exc}"

                    if not os.path.isdir(staged.extracted_path):
                        return (
                            f"Error: Extracted firmware path does not exist: {staged.extracted_path}\n"
                            f"Remained on project '{old_name}'."
                        )

                    _apply_project_state(state, staged)

                logger.info(
                    "Switched project: '%s' (%s) → '%s' (%s)",
                    old_name,
                    old_id,
                    state.project_name,
                    state.project_id,
                )

                lines = [
                    f"Switched to project '{state.project_name}'.",
                    f"  Project ID: {state.project_id}",
                    f"  Firmware: {state.firmware_filename}",
                    f"  Firmware ID: {state.firmware_id}",
                    f"  Architecture: {state.architecture or 'unknown'}",
                    f"  Endianness: {state.endianness or 'unknown'}",
                ]
                return "\n".join(lines)

            registry.register(
                name="switch_project",
                description=(
                    "Switch the MCP server to a different FirmwareGuard project (or firmware "
                    "version) without restarting. Takes a project UUID and optional firmware UUID "
                    "and reloads all context (firmware, paths, metadata). "
                    "Call get_project_info afterwards to confirm the switch."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "project_id": {
                            "type": "string",
                            "description": "UUID of the project to switch to.",
                        },
                        "firmware_id": {
                            "type": "string",
                            "description": "Optional UUID of a specific firmware version within that project.",
                        },
                    },
                    "required": ["project_id"],
                },
                handler=_handle_switch_project,
            )

            async def _handle_list_projects(input: dict, context: ToolContext) -> str:
                """List all available projects."""
                stmt = select(Project).order_by(Project.created_at.desc())
                result = await context.db.execute(stmt)
                projects = result.scalars().all()

                if not projects:
                    return "No projects found."

                lines = [f"Available projects ({len(projects)}):"]
                for p in projects:
                    marker = " ← active" if p.id == state.project_id else ""
                    lines.append(
                        f"  {p.id}  {p.name}  ({p.status}){marker}"
                    )
                lines.append("")
                lines.append("Use switch_project with a project ID to change the active project.")
                return "\n".join(lines)

            registry.register(
                name="list_projects",
                description=(
                    "List all available FirmwareGuard projects with their IDs and status. "
                    "The currently active project is marked. "
                    "Use switch_project to change to a different project."
                ),
                input_schema={
                    "type": "object",
                    "properties": {},
                },
                handler=_handle_list_projects,
            )

        tool_count = len(registry._tools)
        logger.info("Registered %d tools.", tool_count)

        # Create MCP server
        server = Server("firmwareguard")

        # --- Tool listing ---
        @server.list_tools()
        async def list_tools() -> list[Tool]:
            tools = []
            for tool_def in registry._tools.values():
                tools.append(
                    Tool(
                        name=tool_def.name,
                        description=tool_def.description,
                        inputSchema=tool_def.input_schema,
                    )
                )
            return tools

        # --- Tool dispatch ---
        @server.call_tool()
        async def call_tool(
            name: str, arguments: dict | None
        ) -> CallToolResult:
            args = arguments or {}
            async with session_factory() as session:
                context = ToolContext(
                    project_id=state.project_id,
                    firmware_id=state.firmware_id,
                    extracted_path=state.extracted_path,
                    db=session,
                    extraction_dir=state.extraction_dir,
                    host_storage_root=host_storage_root,
                )
                try:
                    result, is_error = await registry.execute_with_status(
                        name, args, context
                    )
                    if is_error:
                        await session.rollback()
                    else:
                        await session.commit()
                except Exception:
                    await session.rollback()
                    raise
            return CallToolResult(
                content=[TextContent(type="text", text=result)],
                isError=is_error,
            )

        # --- Resources ---
        @server.list_resources()
        async def list_resources() -> list[Resource]:
            return [
                Resource(
                    uri="firmwareguard://project/info",
                    name="Project Info",
                    description="Project and firmware metadata for the current analysis session.",
                    mimeType="text/plain",
                )
            ]

        @server.read_resource()
        async def read_resource(uri) -> str:
            if str(uri) == "firmwareguard://project/info":
                lines = [
                    f"Project: {state.project_name}",
                    f"Description: {state.project_desc}",
                    f"Project ID: {state.project_id}",
                    f"Firmware: {state.firmware_filename}",
                    f"Firmware ID: {state.firmware_id}",
                    f"Architecture: {state.architecture or 'unknown'}",
                    f"Endianness: {state.endianness or 'unknown'}",
                    f"Extracted Path: {state.extracted_path}",
                ]
                return "\n".join(lines)
            raise ValueError(f"Unknown resource: {uri}")

        # --- Prompts ---
        @server.list_prompts()
        async def list_prompts() -> list[Prompt]:
            return [
                Prompt(
                    name="firmware-analysis",
                    description=(
                        "System prompt for firmware reverse engineering and security analysis. "
                        "Provides methodology guidance and firmware context."
                    ),
                )
            ]

        @server.get_prompt()
        async def get_prompt(
            name: str, arguments: dict[str, str] | None
        ) -> GetPromptResult:
            if name == "firmware-analysis":
                prompt_text = build_system_prompt(
                    project_name=state.project_name,
                    firmware_filename=state.firmware_filename,
                    architecture=state.architecture,
                    endianness=state.endianness,
                    extracted_path=state.extracted_path,
                )
                return GetPromptResult(
                    description="FirmwareGuard firmware analysis system prompt",
                    messages=[
                        PromptMessage(
                            role="user",
                            content=TextContent(type="text", text=prompt_text),
                        )
                    ],
                )
            raise ValueError(f"Unknown prompt: {name}")

        # --- Run ---
        logger.info("Starting FirmwareGuard MCP server (stdio transport)...")
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )
    finally:
        await engine.dispose()


def main() -> None:
    """CLI entry point for the firmwareguard-mcp command."""
    parser = argparse.ArgumentParser(
        description="FirmwareGuard MCP Server — firmware analysis tools over MCP",
    )
    parser.add_argument(
        "--project-id",
        required=True,
        type=str,
        help="UUID of the project to analyze.",
    )
    parser.add_argument(
        "--firmware-id",
        required=False,
        default=None,
        type=str,
        help="Optional UUID of a specific firmware version within the project.",
    )
    parser.add_argument(
        "--lock-project",
        action="store_true",
        default=False,
        help="Lock MCP session to the specified project (omits list_projects and switch_project).",
    )
    args = parser.parse_args()

    try:
        project_id = uuid.UUID(args.project_id)
    except ValueError:
        print(f"Error: '{args.project_id}' is not a valid UUID.", file=sys.stderr)
        sys.exit(1)

    firmware_id: uuid.UUID | None = None
    if args.firmware_id:
        try:
            firmware_id = uuid.UUID(args.firmware_id)
        except ValueError:
            print(f"Error: '{args.firmware_id}' is not a valid UUID.", file=sys.stderr)
            sys.exit(1)

    asyncio.run(
        run_server(
            project_id,
            firmware_id=firmware_id,
            lock_project=args.lock_project,
        )
    )


if __name__ == "__main__":
    main()

import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import UUID

import jsonschema
from sqlalchemy.ext.asyncio import AsyncSession

from app.utils.truncation import truncate_output

DOCKER_STORAGE_ROOT = "/data/firmware"


@dataclass
class ToolContext:
    project_id: UUID
    firmware_id: UUID
    extracted_path: str
    db: AsyncSession
    extraction_dir: str | None = None
    host_storage_root: str | None = None

    def translate_path(self, path: str) -> str:
        """Translate a Docker-internal storage path to the host-side path when configured."""
        if not self.host_storage_root or not path:
            return path
        if path == DOCKER_STORAGE_ROOT:
            return os.path.normpath(self.host_storage_root)
        prefix = DOCKER_STORAGE_ROOT + "/"
        if path.startswith(prefix):
            rel = path[len(prefix):]
            parts = [p for p in rel.split("/") if p]
            return os.path.normpath(os.path.join(self.host_storage_root, *parts))
        return path

    def resolve_path(self, path: str) -> str:
        """Resolve a virtual firmware path to a real filesystem path.

        Handles virtual top-level paths like /rootfs/..., /jffs2-root/...,
        etc. when extraction_dir is set.  Falls back to simple validation
        against extracted_path for legacy (non-virtual) mode.
        """
        from app.services.file_service import FileService

        svc = FileService(self.extracted_path, extraction_dir=self.extraction_dir)
        return svc._resolve(path)

    def real_root_for(self, path: str) -> str:
        """Get the real filesystem root to use for relative path computation.

        When virtual paths are active:
        - "/" or "" maps to extraction_dir (the virtual top-level root).
        - "/rootfs/..." maps to extracted_path.
        - "/<partition>/..." maps to that partition's real directory.
        Returns the appropriate base so relative path computation stays clean.
        """
        from app.services.file_service import FileService

        if not self.extraction_dir:
            return os.path.realpath(self.extracted_path)
        svc = FileService(self.extracted_path, extraction_dir=self.extraction_dir)
        if not svc.extraction_dir:
            return os.path.realpath(self.extracted_path)
        clean = (path or "").strip("/")
        # Virtual top-level root
        if not clean:
            return os.path.realpath(svc.extraction_dir)
        # Paths inside rootfs
        if clean == svc.ROOTFS_VNAME or clean.startswith(svc.ROOTFS_VNAME + "/"):
            return os.path.realpath(self.extracted_path)
        # Paths inside a virtual partition — use the partition's real directory
        vmap = svc._build_virtual_map()
        top_name = clean.split("/", 1)[0]
        if top_name in vmap:
            return os.path.realpath(vmap[top_name])
        # Fallback: use extraction_dir
        return os.path.realpath(svc.extraction_dir)

    def to_virtual_path(self, abs_path: str) -> str:
        """Convert a real filesystem path inside the firmware into a clean virtual POSIX path.

        Prevents leaking raw host/container paths or broken '/../../...' paths when
        virtual-root mode is active.
        """
        from app.services.file_service import FileService

        real_target = os.path.realpath(abs_path)
        real_rootfs = os.path.realpath(self.extracted_path)

        def _under(root: str, target: str) -> str | None:
            if target == root:
                return ""
            prefix = root if root.endswith(os.sep) else root + os.sep
            if target.startswith(prefix):
                return os.path.relpath(target, root).replace("\\", "/")
            return None

        if not self.extraction_dir:
            rel = _under(real_rootfs, real_target)
            if rel is not None:
                return f"/{rel}" if rel else "/"
            return "/" + os.path.basename(real_target)

        svc = FileService(self.extracted_path, extraction_dir=self.extraction_dir)
        if not svc.extraction_dir:
            rel = _under(real_rootfs, real_target)
            if rel is not None:
                return f"/{rel}" if rel else "/"
            return "/" + os.path.basename(real_target)

        # Prefer rootfs first
        rel = _under(real_rootfs, real_target)
        if rel is not None:
            return f"/{svc.ROOTFS_VNAME}/{rel}" if rel else f"/{svc.ROOTFS_VNAME}"

        # Then virtual partitions (longest real path first to handle nested dirs)
        vmap = svc._build_virtual_map()
        sorted_vmap = sorted(
            ((vname, os.path.realpath(vpath)) for vname, vpath in vmap.items()),
            key=lambda item: len(item[1]),
            reverse=True,
        )
        for vname, real_vpath in sorted_vmap:
            rel = _under(real_vpath, real_target)
            if rel is not None:
                return f"/{vname}/{rel}" if rel else f"/{vname}"

        # Finally extraction_dir directly
        real_ext = os.path.realpath(svc.extraction_dir)
        rel = _under(real_ext, real_target)
        if rel is not None:
            return f"/{rel}" if rel else "/"

        return "/" + os.path.basename(real_target)


@dataclass
class ToolDefinition:
    name: str
    description: str
    input_schema: dict
    handler: Callable[[dict, ToolContext], Awaitable[str]]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(
        self,
        name: str,
        description: str,
        input_schema: dict,
        handler: Callable[[dict, ToolContext], Awaitable[str]],
    ) -> None:
        self._tools[name] = ToolDefinition(
            name=name,
            description=description,
            input_schema=input_schema,
            handler=handler,
        )

    def subset(self, tool_names: list[str]) -> "ToolRegistry":
        """Return a new ToolRegistry containing only the named tools."""
        new_registry = ToolRegistry()
        for name in tool_names:
            if name in self._tools:
                new_registry._tools[name] = self._tools[name]
        return new_registry

    def get_anthropic_tools(self) -> list[dict]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in self._tools.values()
        ]

    async def execute_with_status(
        self, name: str, input: dict | None, context: ToolContext
    ) -> tuple[str, bool]:
        """Validate arguments, execute the named tool, and return (output, is_error)."""
        tool = self._tools.get(name)
        if tool is None:
            return f"Error: unknown tool '{name}'", True

        args = {} if input is None else input
        if not isinstance(args, dict):
            return f"Error: invalid arguments for '{name}': expected object", True

        if isinstance(tool.input_schema, dict):
            try:
                jsonschema.validate(instance=args, schema=tool.input_schema)
            except jsonschema.ValidationError as exc:
                field_path = ".".join(str(p) for p in exc.absolute_path)
                loc = f" ({field_path})" if field_path else ""
                return f"Error: invalid arguments for '{name}'{loc}: {exc.message}", True
            except jsonschema.SchemaError:
                # Never break execution on a malformed custom schema
                pass

        try:
            result = await tool.handler(args, context)
        except Exception as exc:
            return f"Error executing {name}: {exc}", True

        is_error = isinstance(result, str) and (
            result.startswith("Error:") or result.startswith("Error ")
        )
        return truncate_output(result), is_error

    async def execute(
        self, name: str, input: dict | None, context: ToolContext
    ) -> str:
        """Execute a tool and return its truncated output string."""
        text, _ = await self.execute_with_status(name, input, context)
        return text

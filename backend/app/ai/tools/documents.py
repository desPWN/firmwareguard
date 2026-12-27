import asyncio
import os
import types
import uuid

from sqlalchemy import select

from app.ai.tool_registry import ToolContext, ToolRegistry
from app.models.document import Document
from app.schemas.document import MAX_DOCUMENT_SIZE_MB
from app.services.document_service import DocumentService

_MAX_DOCUMENT_BYTES = MAX_DOCUMENT_SIZE_MB * 1024 * 1024
_RESERVED_READONLY_FILENAMES = {"firmwareguard.md"}
_BINARY_DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx"}


async def _read_document_text(document: Document, context: ToolContext) -> str:
    """Read document text using host-translated storage path without mutating ORM state."""
    translated = context.translate_path(document.storage_path)
    proxy = types.SimpleNamespace(
        storage_path=translated,
        original_filename=document.original_filename,
    )
    return await asyncio.to_thread(DocumentService.read_text_content, proxy)


def register_document_tools(registry: ToolRegistry) -> None:
    registry.register(
        name="read_scratchpad",
        description=(
            "Read the agent scratchpad for the current project. "
            "The scratchpad persists analysis notes, progress, and context across sessions. "
            "You should call this tool at the start of each session (alongside read_project_instructions) "
            "to check for notes left by prior sessions."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_read_scratchpad,
    )

    registry.register(
        name="update_scratchpad",
        description=(
            "Update the agent scratchpad for the current project with new content. "
            "Use this to persist analysis notes, progress updates, key findings, and context "
            "for future sessions. The content parameter replaces the entire scratchpad. "
            "Keep it organized with clear headers. "
            "If no scratchpad exists yet (older projects), one will be created automatically."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "The full new content for the scratchpad (replaces existing content)",
                },
            },
            "required": ["content"],
        },
        handler=_handle_update_scratchpad,
    )

    registry.register(
        name="save_document",
        description=(
            "Save a text document (script, code, notes, etc.) to the current project. "
            "Use this to persist POC exploit scripts, analysis notes, configuration files, "
            "or any other text artifacts. The document will appear in the project's "
            "documents list and can be downloaded from the web UI. "
            "If a document with the same filename already exists, it will be updated "
            "in-place rather than creating a duplicate (FIRMWAREGUARD.md is protected and "
            "cannot be overwritten). Binary formats (.pdf, .doc, .docx) are not supported "
            "for text writes. Max size: 10MB. "
            "Allowed text extensions: .py, .sh, .bash, .js, .ts, .c, .h, .cpp, .rs, .go, .java, "
            ".yaml, .yml, .toml, .ini, .cfg, .rb, .pl, .lua, .txt, .md, .csv, .json, .xml, .html."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Filename with text extension, e.g. 'poc_exploit.py', 'analysis_notes.md'",
                },
                "content": {
                    "type": "string",
                    "description": "The text content of the document (max 10MB)",
                },
                "description": {
                    "type": "string",
                    "description": "Optional description of the document's purpose",
                },
            },
            "required": ["filename", "content"],
        },
        handler=_handle_save_document,
    )

    registry.register(
        name="read_project_instructions",
        description=(
            "Read the FIRMWAREGUARD.md project instructions file. "
            "This file contains project-specific instructions, context, and notes "
            "provided by the user to guide your analysis. "
            "You should call this tool at the start of each session to check for "
            "any special instructions before beginning work."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_read_instructions,
    )

    registry.register(
        name="list_project_documents",
        description=(
            "List all supplementary documents uploaded to the current project. "
            "These may include scope documents, Rules of Engagement, prior reports, "
            "or other reference materials provided by the user."
        ),
        input_schema={
            "type": "object",
            "properties": {},
        },
        handler=_handle_list_documents,
    )

    registry.register(
        name="read_project_document",
        description=(
            "Read the text content of a project document by its ID. "
            "For PDF files, text is extracted automatically. "
            "Supports optional offset and length pagination (in characters) for large documents. "
            "Use list_project_documents first to see available documents and their IDs."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "document_id": {
                    "type": "string",
                    "description": "UUID of the document to read",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Character offset to start reading from (default: 0)",
                },
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 28000,
                    "description": "Maximum number of characters to return (optional, max 28000)",
                },
            },
            "required": ["document_id"],
        },
        handler=_handle_read_document,
    )


async def _handle_save_document(input: dict, context: ToolContext) -> str:
    filename = (input.get("filename") or "").strip()
    content = input.get("content", "")
    description = input.get("description")

    if not filename:
        return "Error: filename is required."
    if not content:
        return "Error: content is required and cannot be empty."

    # Protect reserved project instructions file from being overwritten by tools
    base_lower = os.path.basename(filename.replace("\\", "/")).lower()
    if base_lower in _RESERVED_READONLY_FILENAMES:
        return (
            f"Error: '{filename}' is a reserved user-managed instructions file "
            "and cannot be overwritten via save_document."
        )

    ext = os.path.splitext(filename)[1].lower()
    if ext in _BINARY_DOCUMENT_EXTENSIONS:
        return (
            f"Error: cannot write plain text to binary document extension '{ext}'. "
            "Use a text format such as .md, .txt, .json, or .py."
        )

    content_bytes = content.encode("utf-8")
    if len(content_bytes) > _MAX_DOCUMENT_BYTES:
        return (
            f"Error: content exceeds maximum document size of {MAX_DOCUMENT_SIZE_MB}MB "
            f"({len(content_bytes):,} bytes)."
        )

    # Check if a document with this filename already exists (to report create vs update)
    existing_result = await context.db.execute(
        select(Document)
        .where(
            Document.project_id == context.project_id,
            Document.original_filename == filename,
        )
        .order_by(Document.created_at.desc())
    )
    is_update = existing_result.scalars().first() is not None

    svc = DocumentService(context.db)
    try:
        document = await svc.create_document(
            project_id=context.project_id,
            filename=filename,
            content=content,
            description=description,
        )
    except ValueError as exc:
        return f"Error: {exc}"

    action = "updated" if is_update else "created"
    size_kb = document.file_size / 1024
    return (
        f"Document {action} successfully.\n"
        f"  Filename: {document.original_filename}\n"
        f"  Size: {size_kb:.1f} KB\n"
        f"  Type: {document.content_type}\n"
        f"  ID: {document.id}"
    )


async def _handle_read_scratchpad(input: dict, context: ToolContext) -> str:
    result = await context.db.execute(
        select(Document)
        .where(
            Document.project_id == context.project_id,
            Document.original_filename == "SCRATCHPAD.md",
        )
        .order_by(Document.created_at.desc())
    )
    document = result.scalars().first()
    if document is None:
        return (
            "No scratchpad exists for this project yet. "
            "Use update_scratchpad to create one and persist notes for future sessions."
        )

    content = await _read_document_text(document, context)
    return (
        "=== Agent Scratchpad ===\n\n"
        f"{content}\n\n"
        "=== End Scratchpad ===\n\n"
        "Use update_scratchpad to update these notes."
    )


async def _handle_update_scratchpad(input: dict, context: ToolContext) -> str:
    content = input.get("content", "")
    if not content:
        return "Error: content is required and cannot be empty."

    content_bytes = content.encode("utf-8")
    if len(content_bytes) > _MAX_DOCUMENT_BYTES:
        return (
            f"Error: scratchpad content exceeds maximum size of {MAX_DOCUMENT_SIZE_MB}MB "
            f"({len(content_bytes):,} bytes)."
        )

    # Look for existing scratchpad
    result = await context.db.execute(
        select(Document)
        .where(
            Document.project_id == context.project_id,
            Document.original_filename == "SCRATCHPAD.md",
        )
        .order_by(Document.created_at.desc())
    )
    document = result.scalars().first()

    svc = DocumentService(context.db)

    if document is not None:
        await svc.update_content(document.id, content)
    else:
        # Auto-create for projects that predate this feature
        await svc.create_note(
            project_id=context.project_id,
            title="SCRATCHPAD",
            content=content,
        )

    byte_count = len(content_bytes)
    return f"Scratchpad updated successfully ({byte_count} bytes)."


async def _handle_read_instructions(input: dict, context: ToolContext) -> str:
    result = await context.db.execute(
        select(Document)
        .where(
            Document.project_id == context.project_id,
            Document.original_filename == "FIRMWAREGUARD.md",
        )
        .order_by(Document.created_at.desc())
    )
    document = result.scalars().first()

    if document is None:
        return (
            "No FIRMWAREGUARD.md instructions file found for this project. "
            "The user has not provided any project-specific instructions."
        )

    content = await _read_document_text(document, context)
    filename = document.original_filename or "FIRMWAREGUARD.md"
    return (
        f"=== Project Instructions ({filename}) ===\n\n"
        f"{content}\n\n"
        "=== End Project Instructions ===\n\n"
        "Follow these instructions as they apply to your analysis."
    )


async def _handle_list_documents(input: dict, context: ToolContext) -> str:
    svc = DocumentService(context.db)
    documents = await svc.list_by_project(context.project_id)
    if not documents:
        return "No documents have been uploaded to this project."

    lines = [f"Found {len(documents)} project document(s):\n"]
    for doc in documents:
        desc = f" — {doc.description}" if doc.description else ""
        size_kb = doc.file_size / 1024
        lines.append(
            f"- {doc.original_filename}{desc} "
            f"({size_kb:.1f} KB, {doc.content_type}) "
            f"(ID: {doc.id})"
        )
    return "\n".join(lines)


async def _handle_read_document(input: dict, context: ToolContext) -> str:
    doc_id_str = input.get("document_id", "")
    try:
        doc_id = uuid.UUID(doc_id_str)
    except (ValueError, AttributeError):
        return f"Error: Invalid document ID: {doc_id_str}"

    offset = int(input.get("offset", 0))
    if offset < 0:
        return "Error: offset must be >= 0."

    length = input.get("length")
    if length is not None:
        length = int(length)
        if length < 1:
            return "Error: length must be >= 1."
        length = min(length, 28000)

    svc = DocumentService(context.db)
    document = await svc.get(doc_id)
    if not document or document.project_id != context.project_id:
        return f"Error: Document {doc_id_str} not found in this project."

    content = await _read_document_text(document, context)
    total_chars = len(content)

    if offset > 0 or length is not None:
        end = offset + length if length is not None else total_chars
        page = content[offset:end]
    else:
        page = content
        end = total_chars

    header = (
        f"Document: {document.original_filename}\n"
        f"Type: {document.content_type}\n"
        f"Size: {document.file_size} bytes ({total_chars} chars)\n"
    )
    if document.description:
        header += f"Description: {document.description}\n"
    if offset > 0 or end < total_chars:
        shown_end = min(end, total_chars)
        header += f"Range: chars {offset}-{shown_end} of {total_chars}\n"
    header += "---\n"

    footer = ""
    if end < total_chars:
        footer = (
            f"\n\n... [showing chars {offset}-{end} of {total_chars}. "
            f"Call read_project_document with offset={end} to continue.]"
        )

    return header + page + footer

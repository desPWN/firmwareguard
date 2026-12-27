import asyncio
import hashlib
import mimetypes
import os
import re
import uuid

import aiofiles
from fastapi import UploadFile
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.document import Document
from app.schemas.document import (
    ALLOWED_EXTENSIONS,
    MAX_DOCUMENT_SIZE_MB,
    MAX_DOCUMENTS_PER_PROJECT,
)

MAX_DOCUMENT_BYTES = MAX_DOCUMENT_SIZE_MB * 1024 * 1024
_PROTECTED_FILENAMES = frozenset({"firmwareguard.md"})


def _sanitize_doc_filename(filename: str, fallback: str = "document.txt") -> str:
    """Sanitize and bound a document filename for both DB (255) and POSIX NAME_MAX (with UUID prefix)."""
    base = os.path.basename((filename or "").replace("\\", "/"))
    stem, ext = os.path.splitext(base)
    ext = re.sub(r"[^a-zA-Z0-9.]", "", ext)[:20]
    stem = re.sub(r"[^\w.\- ]", "_", stem).strip(" ._")
    if not stem:
        stem = os.path.splitext(fallback)[0]
    # Keep total length <= 180 so '<uuid36>_<safe>' always stays well under 255 bytes
    max_stem = max(1, 180 - len(ext))
    return f"{stem[:max_stem]}{ext}"


class DocumentService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def upload(
        self,
        project_id: uuid.UUID,
        file: UploadFile,
        description: str | None = None,
    ) -> Document:
        count_result = await self.db.execute(
            select(func.count()).select_from(Document).where(
                Document.project_id == project_id,
            )
        )
        current_count = count_result.scalar_one()
        if current_count >= MAX_DOCUMENTS_PER_PROJECT:
            raise ValueError(
                f"Maximum of {MAX_DOCUMENTS_PER_PROJECT} documents per project reached"
            )

        raw_filename = (file.filename or "document").strip()
        original_filename = os.path.basename(raw_filename.replace("\\", "/"))[:255] or "document"
        safe_filename = _sanitize_doc_filename(original_filename)
        content_type = (file.content_type or "application/octet-stream")[:100]

        settings = get_settings()
        doc_id = uuid.uuid4()
        storage_dir = os.path.join(
            settings.storage_root, "projects", str(project_id), "documents"
        )
        os.makedirs(storage_dir, exist_ok=True)
        storage_path = os.path.join(storage_dir, f"{doc_id}_{safe_filename}")

        hasher = hashlib.sha256()
        total_size = 0

        try:
            async with aiofiles.open(storage_path, "wb") as out_file:
                while chunk := await file.read(64 * 1024):
                    total_size += len(chunk)
                    if total_size > MAX_DOCUMENT_BYTES:
                        raise ValueError(
                            f"File exceeds maximum size of {MAX_DOCUMENT_SIZE_MB}MB"
                        )
                    hasher.update(chunk)
                    await out_file.write(chunk)

            document = Document(
                id=doc_id,
                project_id=project_id,
                original_filename=original_filename,
                description=description,
                content_type=content_type,
                file_size=total_size,
                sha256=hasher.hexdigest(),
                storage_path=storage_path,
            )
            self.db.add(document)
            await self.db.flush()
            return document
        except Exception:
            if os.path.exists(storage_path):
                try:
                    os.remove(storage_path)
                except OSError:
                    pass
            raise

    async def list_by_project(self, project_id: uuid.UUID) -> list[Document]:
        result = await self.db.execute(
            select(Document)
            .where(Document.project_id == project_id)
            .order_by(Document.created_at.desc())
        )
        return list(result.scalars().all())

    async def get(self, document_id: uuid.UUID) -> Document | None:
        result = await self.db.execute(
            select(Document).where(Document.id == document_id)
        )
        return result.scalar_one_or_none()

    async def update_description(
        self, document_id: uuid.UUID, description: str | None
    ) -> Document | None:
        document = await self.get(document_id)
        if document is None:
            return None
        document.description = description
        await self.db.flush()
        return document

    async def delete(self, document_id: uuid.UUID) -> bool:
        document = await self.get(document_id)
        if document is None:
            return False
        storage_path = document.storage_path
        await self.db.delete(document)
        await self.db.commit()
        if storage_path and os.path.exists(storage_path):
            try:
                await asyncio.to_thread(os.remove, storage_path)
            except OSError:
                pass
        return True

    async def create_note(
        self,
        project_id: uuid.UUID,
        title: str,
        content: str = "",
    ) -> Document:
        content_bytes = content.encode("utf-8")
        if len(content_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(
                f"Note content exceeds maximum size of {MAX_DOCUMENT_SIZE_MB}MB"
            )

        count_result = await self.db.execute(
            select(func.count()).select_from(Document).where(
                Document.project_id == project_id,
            )
        )
        current_count = count_result.scalar_one()
        if current_count >= MAX_DOCUMENTS_PER_PROJECT:
            raise ValueError(
                f"Maximum of {MAX_DOCUMENTS_PER_PROJECT} documents per project reached"
            )

        safe_title = re.sub(r"[/\\]+", "_", title.strip()).strip(" .")[:170]
        if not safe_title:
            safe_title = "Untitled"
        filename = f"{safe_title}.md"
        safe_disk_name = _sanitize_doc_filename(filename, "Untitled.md")

        sha256 = hashlib.sha256(content_bytes).hexdigest()
        file_size = len(content_bytes)

        settings = get_settings()
        doc_id = uuid.uuid4()
        storage_dir = os.path.join(
            settings.storage_root, "projects", str(project_id), "documents"
        )
        os.makedirs(storage_dir, exist_ok=True)
        storage_path = os.path.join(storage_dir, f"{doc_id}_{safe_disk_name}")

        try:
            async with aiofiles.open(storage_path, "wb") as f:
                await f.write(content_bytes)

            document = Document(
                id=doc_id,
                project_id=project_id,
                original_filename=filename[:255],
                description=None,
                content_type="text/markdown",
                file_size=file_size,
                sha256=sha256,
                storage_path=storage_path,
            )
            self.db.add(document)
            await self.db.flush()
            return document
        except Exception:
            if os.path.exists(storage_path):
                try:
                    os.remove(storage_path)
                except OSError:
                    pass
            raise

    async def create_document(
        self,
        project_id: uuid.UUID,
        filename: str,
        content: str,
        description: str | None = None,
    ) -> Document:
        """Create or update a project document from a filename and text content.

        If a document with the same filename already exists in the project,
        it is updated in-place rather than creating a duplicate. Refuses to
        overwrite protected project instruction files (e.g. FIRMWAREGUARD.md).
        """
        clean_name = os.path.basename((filename or "").replace("\\", "/")).strip()
        if not clean_name:
            raise ValueError("Filename cannot be empty")
        if clean_name.lower() in _PROTECTED_FILENAMES:
            raise ValueError(
                f"Cannot overwrite protected project file '{clean_name}'"
            )

        ext = os.path.splitext(clean_name)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise ValueError(
                f"File extension '{ext}' not allowed. "
                f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
            )

        content_bytes = content.encode("utf-8")
        if len(content_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(
                f"Document content exceeds maximum size of {MAX_DOCUMENT_SIZE_MB}MB"
            )

        sha256 = hashlib.sha256(content_bytes).hexdigest()
        file_size = len(content_bytes)
        content_type = (mimetypes.guess_type(clean_name)[0] or "text/plain")[:100]
        bounded_orig = clean_name[:255]

        # Use .first() rather than scalar_one_or_none() to avoid MultipleResultsFound on legacy duplicates
        result = await self.db.execute(
            select(Document)
            .where(
                Document.project_id == project_id,
                Document.original_filename == bounded_orig,
            )
            .order_by(Document.created_at.desc())
        )
        existing = result.scalars().first()

        if existing is not None:
            existing.sha256 = sha256
            existing.file_size = file_size
            existing.content_type = content_type
            if description is not None:
                existing.description = description

            async with aiofiles.open(existing.storage_path, "wb") as f:
                await f.write(content_bytes)

            await self.db.flush()
            return existing

        count_result = await self.db.execute(
            select(func.count()).select_from(Document).where(
                Document.project_id == project_id,
            )
        )
        current_count = count_result.scalar_one()
        if current_count >= MAX_DOCUMENTS_PER_PROJECT:
            raise ValueError(
                f"Maximum of {MAX_DOCUMENTS_PER_PROJECT} documents per project reached"
            )

        safe_filename = _sanitize_doc_filename(bounded_orig)

        settings = get_settings()
        doc_id = uuid.uuid4()
        storage_dir = os.path.join(
            settings.storage_root, "projects", str(project_id), "documents"
        )
        os.makedirs(storage_dir, exist_ok=True)
        storage_path = os.path.join(storage_dir, f"{doc_id}_{safe_filename}")

        try:
            async with aiofiles.open(storage_path, "wb") as f:
                await f.write(content_bytes)

            document = Document(
                id=doc_id,
                project_id=project_id,
                original_filename=bounded_orig,
                description=description,
                content_type=content_type,
                file_size=file_size,
                sha256=sha256,
                storage_path=storage_path,
            )
            self.db.add(document)
            await self.db.flush()
            return document
        except Exception:
            if os.path.exists(storage_path):
                try:
                    os.remove(storage_path)
                except OSError:
                    pass
            raise

    async def update_content(
        self,
        document_id: uuid.UUID,
        content: str,
    ) -> Document | None:
        document = await self.get(document_id)
        if document is None:
            return None

        content_bytes = content.encode("utf-8")
        if len(content_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(
                f"Document content exceeds maximum size of {MAX_DOCUMENT_SIZE_MB}MB"
            )

        document.sha256 = hashlib.sha256(content_bytes).hexdigest()
        document.file_size = len(content_bytes)

        async with aiofiles.open(document.storage_path, "wb") as f:
            await f.write(content_bytes)

        await self.db.flush()
        return document

    @staticmethod
    def read_text_content(document: Document) -> str:
        """Read document content as text. Uses pypdf for PDFs."""
        path = document.storage_path
        if not os.path.exists(path):
            return "[Error: file not found on disk]"

        lower = document.original_filename.lower()
        if lower.endswith(".pdf"):
            try:
                from pypdf import PdfReader

                reader = PdfReader(path)
                pages = []
                for page in reader.pages:
                    text = page.extract_text()
                    if text:
                        pages.append(text)
                return "\n\n".join(pages) if pages else "[No extractable text in PDF]"
            except Exception as exc:
                return f"[Error extracting PDF text: {exc}]"

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except Exception as exc:
            return f"[Error reading file: {exc}]"

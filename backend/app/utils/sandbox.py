import os
from collections.abc import Iterator


class PathTraversalError(ValueError):
    """Raised when a path escapes the allowed root directory."""


def is_within_root(root_dir: str, candidate_path: str) -> bool:
    """Return True if candidate_path's resolved realpath stays inside root_dir."""
    real_root = os.path.realpath(root_dir)
    real_target = os.path.realpath(candidate_path)
    root_prefix = real_root if real_root.endswith(os.sep) else real_root + os.sep
    return real_target == real_root or real_target.startswith(root_prefix)


def validate_path(extracted_root: str, requested_path: str) -> str:
    """Resolve and validate that path stays within extracted_root.

    Uses os.path.realpath() to resolve symlinks and canonicalize,
    then checks the result starts with the real root + os.sep (or is the root itself)
    to prevent path traversal and prefix collision attacks.

    Raises:
        PathTraversalError: If the resolved path escapes extracted_root.
    """
    real_root = os.path.realpath(extracted_root)
    root_prefix = real_root if real_root.endswith(os.sep) else real_root + os.sep
    # Strip leading slashes/backslashes so os.path.join cannot discard real_root
    cleaned = requested_path.lstrip("/\\")
    full_path = os.path.realpath(os.path.join(real_root, cleaned))

    # Must be the root itself or under root + separator
    if full_path != real_root and not full_path.startswith(root_prefix):
        raise PathTraversalError("Path traversal detected")

    return full_path


def safe_walk(
    top: str, *, followlinks: bool = True
) -> Iterator[tuple[str, list[str], list[str]]]:
    """Like os.walk() but follows symlinks safely with cycle AND containment checks.

    Firmware filesystems frequently use symlinks for standard directories
    (e.g. /bin -> /usr/bin, /lib -> /usr/lib). Plain os.walk() skips these
    entirely because followlinks defaults to False.  This wrapper enables
    followlinks, tracks visited real-directory inodes to break cycles, and
    strictly enforces that every descended directory and yielded file stays
    inside os.path.realpath(top).
    """
    real_root = os.path.realpath(top)
    root_prefix = real_root if real_root.endswith(os.sep) else real_root + os.sep
    visited: set[tuple[int, int]] = set()  # (dev, inode) pairs

    def _contained(path: str) -> bool:
        try:
            real_target = os.path.realpath(path)
        except OSError:
            return False
        return real_target == real_root or real_target.startswith(root_prefix)

    for dirpath, dirs, files in os.walk(top, followlinks=followlinks):
        # Enforce realpath containment for the current directory
        if not _contained(dirpath):
            dirs.clear()
            continue

        # Check if we've already visited this real directory (cycle detection)
        try:
            st = os.stat(dirpath)
            key = (st.st_dev, st.st_ino)
            if key in visited:
                dirs.clear()  # prune — don't recurse further
                continue
            visited.add(key)
        except OSError:
            dirs.clear()
            continue

        # Prune subdirectories (including symlinked dirs) that escape real_root
        dirs[:] = [
            d for d in dirs
            if _contained(os.path.join(dirpath, d))
        ]

        # Filter files (including symlinked files) that escape real_root
        safe_files = [
            f for f in files
            if _contained(os.path.join(dirpath, f))
        ]

        yield dirpath, dirs, safe_files

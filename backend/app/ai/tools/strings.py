"""String analysis AI tools for firmware reverse engineering."""

import asyncio
import hashlib
import hmac
import logging
import math
import os
import re
import warnings
from collections import Counter

from app.ai.tool_registry import ToolContext, ToolRegistry
from app.utils.sandbox import is_within_root, safe_walk

logger = logging.getLogger(__name__)

MAX_STRINGS = 200
MAX_GREP_RESULTS = 100
MAX_CRED_RESULTS = 100
MAX_EXTRACT_FILE_BYTES = 20 * 1024 * 1024  # 20MB cap for fallback extraction
MAX_STRINGS_STDOUT_BYTES = 4 * 1024 * 1024  # 4MB stdout cap for `strings`

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# Hash type identification for /etc/shadow analysis
_HASH_TYPES = {
    "$1$": ("MD5", "WEAK"),
    "$2a$": ("Blowfish", "OK"),
    "$2b$": ("Blowfish", "OK"),
    "$2y$": ("Blowfish", "OK"),
    "$5$": ("SHA-256", "OK"),
    "$6$": ("SHA-512", "OK"),
    "$y$": ("yescrypt", "OK"),
}

# Common default passwords found in embedded firmware
_COMMON_PASSWORDS = [
    "admin", "root", "password", "1234", "12345", "123456",
    "default", "changeme", "toor", "pass", "guest", "user",
    "test", "administrator", "support",
]

# Patterns for string categorisation
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_FILEPATH_RE = re.compile(r"(?:/[\w._-]+){2,}")
_CRED_RE = re.compile(
    r"(?:password|passwd|secret|api_key|token|credential)\s*[=:]\s*\S+",
    re.IGNORECASE,
)

# Crypto file extensions
_CRYPTO_EXTENSIONS = {
    ".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".pub",
}

# SSH key filenames
_SSH_KEY_NAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys",
}

# PEM header patterns
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN\s+(RSA |EC |DSA |OPENSSH )?(PRIVATE KEY|CERTIFICATE|PUBLIC KEY)-----"
)

# Credential patterns for find_hardcoded_credentials
_CREDENTIAL_PATTERNS = [
    re.compile(r"password\s*[=:]\s*(\S+)", re.IGNORECASE),
    re.compile(r"passwd\s*[=:]\s*(\S+)", re.IGNORECASE),
    re.compile(r"secret\s*[=:]\s*(\S+)", re.IGNORECASE),
    re.compile(r"api_key\s*[=:]\s*(\S+)", re.IGNORECASE),
    re.compile(r"token\s*[=:]\s*(\S+)", re.IGNORECASE),
    re.compile(r"credential\s*[=:]\s*(\S+)", re.IGNORECASE),
]


# ---------------------------------------------------------------------------
# Pure-Python Unix crypt verifiers (MD5 $1$, SHA-256 $5$, SHA-512 $6$)
# Works on Windows and Python 3.13+ where stdlib `crypt` is unavailable.
# ---------------------------------------------------------------------------


def _b64_from_24bit(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    out = []
    for _ in range(n):
        out.append(_ITOA64[w & 0x3F])
        w >>= 6
    return "".join(out)


def _extend_bytes(src: bytes, length: int) -> bytes:
    if not src or length <= 0:
        return b""
    reps = (length // len(src)) + 1
    return (src * reps)[:length]


def _md5_crypt(password: str, salt: str) -> str:
    pw = password.encode("utf-8")
    salt_b = salt.encode("utf-8")[:8]
    magic = b"$1$"

    b = hashlib.md5(pw + salt_b + pw).digest()
    a_ctx = hashlib.md5(pw + magic + salt_b)
    a_ctx.update(_extend_bytes(b, len(pw)))

    n = len(pw)
    while n > 0:
        a_ctx.update(b"\x00" if (n & 1) else pw[:1])
        n >>= 1
    a = a_ctx.digest()

    for i in range(1000):
        c_ctx = hashlib.md5()
        c_ctx.update(pw if (i & 1) else a)
        if i % 3:
            c_ctx.update(salt_b)
        if i % 7:
            c_ctx.update(pw)
        c_ctx.update(a if (i & 1) else pw)
        a = c_ctx.digest()

    encoded = (
        _b64_from_24bit(a[0], a[6], a[12], 4)
        + _b64_from_24bit(a[1], a[7], a[13], 4)
        + _b64_from_24bit(a[2], a[8], a[14], 4)
        + _b64_from_24bit(a[3], a[9], a[15], 4)
        + _b64_from_24bit(a[4], a[10], a[5], 4)
        + _b64_from_24bit(0, 0, a[11], 2)
    )
    return f"$1${salt_b.decode('utf-8')}${encoded}"


def _sha_crypt(password: str, salt: str, algo: str, rounds: int | None) -> str:
    pw = password.encode("utf-8")
    salt_b = salt.encode("utf-8")[:16]
    hash_fn = hashlib.sha256 if algo == "5" else hashlib.sha512

    custom_rounds = rounds is not None
    r = 5000 if rounds is None else max(1000, min(rounds, 999_999_999))

    b = hash_fn(pw + salt_b + pw).digest()
    a_ctx = hash_fn(pw + salt_b)
    a_ctx.update(_extend_bytes(b, len(pw)))
    n = len(pw)
    while n > 0:
        a_ctx.update(b if (n & 1) else pw)
        n >>= 1
    a = a_ctx.digest()

    dp = hash_fn(pw * len(pw)).digest()
    p = _extend_bytes(dp, len(pw))

    ds = hash_fn(salt_b * (16 + a[0])).digest()
    s = _extend_bytes(ds, len(salt_b))

    for i in range(r):
        c_ctx = hash_fn()
        c_ctx.update(p if (i & 1) else a)
        if i % 3:
            c_ctx.update(s)
        if i % 7:
            c_ctx.update(p)
        c_ctx.update(a if (i & 1) else p)
        a = c_ctx.digest()

    if algo == "5":
        order = (
            (0, 10, 20, 4), (21, 1, 11, 4), (12, 22, 2, 4), (3, 13, 23, 4),
            (24, 4, 14, 4), (15, 25, 5, 4), (6, 16, 26, 4), (27, 7, 17, 4),
            (18, 28, 8, 4), (9, 19, 29, 4), (None, 31, 30, 3),
        )
    else:
        order = (
            (0, 21, 42, 4), (22, 43, 1, 4), (44, 2, 23, 4), (3, 24, 45, 4),
            (25, 46, 4, 4), (47, 5, 26, 4), (6, 27, 48, 4), (28, 49, 7, 4),
            (50, 8, 29, 4), (9, 30, 51, 4), (31, 52, 10, 4), (53, 11, 32, 4),
            (12, 33, 54, 4), (34, 55, 13, 4), (56, 14, 35, 4), (15, 36, 57, 4),
            (37, 58, 16, 4), (59, 17, 38, 4), (18, 39, 60, 4), (40, 61, 19, 4),
            (62, 20, 41, 4), (None, None, 63, 2),
        )

    encoded = "".join(
        _b64_from_24bit(
            0 if i2 is None else a[i2],
            0 if i1 is None else a[i1],
            a[i0],
            cnt,
        )
        for i2, i1, i0, cnt in order
    )
    rounds_part = f"rounds={r}$" if custom_rounds else ""
    return f"${algo}${rounds_part}{salt_b.decode('utf-8')}${encoded}"


def _verify_unix_crypt(password: str, pw_hash: str) -> bool:
    """Verify a password against a Unix shadow hash (pure-Python for $1$/$5$/$6$)."""
    if pw_hash.startswith("$1$"):
        parts = pw_hash.split("$")
        if len(parts) >= 4:
            computed = _md5_crypt(password, parts[2])
            return hmac.compare_digest(computed, pw_hash)
        return False

    if pw_hash.startswith(("$5$", "$6$")):
        algo = pw_hash[1]
        parts = pw_hash.split("$")
        if len(parts) == 4:
            computed = _sha_crypt(password, parts[2], algo, rounds=None)
            return hmac.compare_digest(computed, pw_hash)
        if len(parts) >= 5 and parts[2].startswith("rounds="):
            try:
                rounds = int(parts[2].split("=", 1)[1])
            except ValueError:
                return False
            computed = _sha_crypt(password, parts[3], algo, rounds=rounds)
            return hmac.compare_digest(computed, pw_hash)
        return False

    # Fallback to stdlib crypt (for legacy DES / bcrypt / yescrypt on Linux <3.13)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            import crypt
        computed = crypt.crypt(password, pw_hash)
        return computed is not None and hmac.compare_digest(computed, pw_hash)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------


async def _run_bounded_subprocess_lines(
    args: list[str],
    cwd: str,
    timeout: int = 30,
    max_lines: int | None = None,
    max_bytes: int = MAX_STRINGS_STDOUT_BYTES,
) -> tuple[list[str], bool]:
    """Run a subprocess asynchronously, streaming stdout with line/byte caps.

    Terminates the subprocess early once max_lines or max_bytes is reached.
    Returns (lines, was_capped).
    """
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        cwd=cwd,
    )
    lines: list[str] = []
    total_bytes = 0
    capped = False

    async def _collect() -> None:
        nonlocal total_bytes, capped
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            total_bytes += len(raw)
            if total_bytes > max_bytes:
                capped = True
                break
            lines.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
            if max_lines is not None and len(lines) >= max_lines:
                capped = True
                break

    try:
        await asyncio.wait_for(_collect(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Command timed out after {timeout}s: {args[0]}")
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()

    return lines, capped


def _categorize_strings(lines: list[str]) -> dict[str, list[str]]:
    """Categorize extracted strings into meaningful groups."""
    categories: dict[str, list[str]] = {
        "urls": [],
        "ip_addresses": [],
        "email_addresses": [],
        "file_paths": [],
        "potential_credentials": [],
        "other": [],
    }
    seen: set[str] = set()

    for line in lines:
        line = line.strip()
        if not line or line in seen:
            continue
        seen.add(line)

        categorized = False
        if _URL_RE.search(line):
            categories["urls"].append(line)
            categorized = True
        if _IP_RE.search(line):
            categories["ip_addresses"].append(line)
            categorized = True
        if _EMAIL_RE.search(line):
            categories["email_addresses"].append(line)
            categorized = True
        if _CRED_RE.search(line):
            categories["potential_credentials"].append(line)
            categorized = True
        if _FILEPATH_RE.search(line) and not categorized:
            categories["file_paths"].append(line)
            categorized = True
        if not categorized:
            categories["other"].append(line)

    return categories


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _is_text_file(path: str) -> bool:
    """Check if a file is likely text by scanning for null bytes."""
    try:
        with open(path, "rb") as f:
            chunk = f.read(1024)
        return b"\x00" not in chunk
    except (OSError, PermissionError):
        return False


def _extract_strings_python(path: str, min_length: int) -> tuple[list[str], bool]:
    """Pure-Python bounded ASCII string extraction fallback."""
    capped = False
    with open(path, "rb") as f:
        data = f.read(MAX_EXTRACT_FILE_BYTES + 1)
    if len(data) > MAX_EXTRACT_FILE_BYTES:
        data = data[:MAX_EXTRACT_FILE_BYTES]
        capped = True
    pat = re.compile(rb"[ -~]{" + str(min_length).encode() + rb",}")
    lines: list[str] = []
    for m in pat.finditer(data):
        lines.append(m.group(0).decode("utf-8", errors="replace"))
        if len(lines) >= 50_000:
            capped = True
            break
    return lines, capped


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------


async def _handle_extract_strings(input: dict, context: ToolContext) -> str:
    """Extract and categorize interesting strings from a file."""
    path = context.resolve_path(input["path"])
    min_length = int(input.get("min_length", 6))

    if min_length < 1:
        return "Error: min_length must be >= 1."
    min_length = min(min_length, 1024)

    if not os.path.isfile(path):
        return f"Error: '{input['path']}' is not a file."

    capped = False
    try:
        lines, capped = await _run_bounded_subprocess_lines(
            ["strings", "-n", str(min_length), path],
            cwd=context.extracted_path,
            timeout=30,
            max_lines=50_000,
            max_bytes=MAX_STRINGS_STDOUT_BYTES,
        )
    except TimeoutError as exc:
        return f"Error: {exc}"
    except (FileNotFoundError, OSError):
        lines, capped = await asyncio.to_thread(
            _extract_strings_python, path, min_length
        )

    total_count = len(lines)
    categories = _categorize_strings(lines)

    cap_suffix = "+" if capped else ""
    parts: list[str] = [
        f"Extracted strings from {input['path']} ({total_count}{cap_suffix} total, min length {min_length}):",
        "",
    ]

    shown = 0
    for cat_name, cat_items in categories.items():
        if not cat_items:
            continue
        label = cat_name.replace("_", " ").title()
        parts.append(f"## {label} ({len(cat_items)} found)")
        for item in cat_items:
            if shown >= MAX_STRINGS:
                break
            parts.append(f"  {item}")
            shown += 1
        parts.append("")
        if shown >= MAX_STRINGS:
            parts.append(f"... [truncated: showing {MAX_STRINGS} of {total_count}{cap_suffix} strings]")
            break

    return "\n".join(parts)


def _search_strings_python(
    search_path: str,
    containment_root: str,
    pattern: str,
    context: ToolContext,
) -> tuple[list[str], bool]:
    """Pure-Python sandboxed regex search across firmware text files."""
    rgx = re.compile(pattern)
    results: list[str] = []
    truncated = False

    if os.path.isfile(search_path):
        if is_within_root(containment_root, search_path) and _is_text_file(search_path):
            vpath = context.to_virtual_path(search_path)
            try:
                with open(search_path, "r", encoding="utf-8", errors="ignore") as f:
                    for lno, line in enumerate(f, start=1):
                        if rgx.search(line):
                            if len(results) >= MAX_GREP_RESULTS:
                                truncated = True
                                break
                            results.append(f"{vpath}:{lno}:{line.strip()[:300]}")
            except OSError:
                pass
        return results, truncated

    for root, _dirs, files in safe_walk(search_path):
        for fname in files:
            fpath = os.path.join(root, fname)
            if not is_within_root(containment_root, fpath):
                continue
            if not _is_text_file(fpath):
                continue
            vpath = context.to_virtual_path(fpath)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    for lno, line in enumerate(f, start=1):
                        if rgx.search(line):
                            if len(results) >= MAX_GREP_RESULTS:
                                return results, True
                            results.append(f"{vpath}:{lno}:{line.strip()[:300]}")
            except OSError:
                continue
    return results, truncated


async def _handle_search_strings(input: dict, context: ToolContext) -> str:
    """Search for a regex pattern across firmware filesystem files."""
    pattern = input["pattern"]
    input_path = input.get("path", "/")
    search_path = context.resolve_path(input_path)
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)

    results: list[str] = []
    truncated = False

    try:
        raw_lines, capped = await _run_bounded_subprocess_lines(
            [
                "grep", "-rn",
                "--binary-files=without-match",
                f"--max-count={MAX_GREP_RESULTS}",
                "-E", "--", pattern,
                search_path,
            ],
            cwd=context.extracted_path,
            timeout=30,
            max_lines=MAX_GREP_RESULTS + 1,
            max_bytes=2 * 1024 * 1024,
        )
        truncated = capped or len(raw_lines) > MAX_GREP_RESULTS
        for line in raw_lines[:MAX_GREP_RESULTS]:
            # Format: <abs_path>:<lineno>:<text> (or <lineno>:<text> if single file)
            if os.path.isfile(search_path):
                vpath = context.to_virtual_path(search_path)
                results.append(f"{vpath}:{line[:300]}")
            else:
                parts = line.split(":", 2)
                if len(parts) == 3:
                    matched_file, lno, text = parts
                    if not is_within_root(containment_root, matched_file):
                        continue
                    vpath = context.to_virtual_path(matched_file)
                    results.append(f"{vpath}:{lno}:{text[:300]}")
                else:
                    results.append(line[:300])
    except TimeoutError:
        return "Error: search timed out after 30s. Try a more specific pattern or path."
    except (FileNotFoundError, OSError):
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"Error: invalid regex pattern '{pattern}': {exc}"
        try:
            results, truncated = await asyncio.wait_for(
                asyncio.to_thread(
                    _search_strings_python,
                    search_path,
                    containment_root,
                    pattern,
                    context,
                ),
                timeout=30,
            )
        except asyncio.TimeoutError:
            return "Error: search timed out after 30s. Try a more specific pattern or path."

    if not results:
        return f"No matches found for pattern '{pattern}'."

    header = f"Found {len(results)} match(es) for '{pattern}'"
    if truncated:
        header += f" (showing first {MAX_GREP_RESULTS})"
    header += ":\n"

    return header + "\n".join(results)


def _scan_crypto_material(
    search_path: str, containment_root: str, context: ToolContext
) -> dict[str, list[str]]:
    findings: dict[str, list[str]] = {
        "private_keys": [],
        "certificates": [],
        "public_keys": [],
        "ssh_keys": [],
        "crypto_files": [],
    }

    for dirpath, _dirs, files in safe_walk(search_path):
        for name in files:
            abs_path = os.path.join(dirpath, name)
            if not is_within_root(containment_root, abs_path):
                continue
            rel_path = context.to_virtual_path(abs_path)

            _, ext = os.path.splitext(name)
            ext = ext.lower()

            if name in _SSH_KEY_NAMES:
                findings["ssh_keys"].append(rel_path)
                continue

            pem_matched = False
            try:
                if os.path.isfile(abs_path) and os.path.getsize(abs_path) <= 1_000_000:
                    if _is_text_file(abs_path):
                        with open(abs_path, "r", errors="replace") as f:
                            header = f.read(4096)
                        match = _PEM_HEADER_RE.search(header)
                        if match:
                            pem_matched = True
                            kind = match.group(2)
                            if "PRIVATE" in kind:
                                findings["private_keys"].append(rel_path)
                            elif "CERTIFICATE" in kind:
                                findings["certificates"].append(rel_path)
                            elif "PUBLIC" in kind:
                                findings["public_keys"].append(rel_path)
            except (OSError, PermissionError):
                pass

            if not pem_matched and ext in _CRYPTO_EXTENSIONS:
                findings["crypto_files"].append(f"{rel_path} ({ext})")

    return findings


async def _handle_find_crypto_material(input: dict, context: ToolContext) -> str:
    """Find cryptographic keys, certificates, and related files."""
    input_path = input.get("path", "/")
    search_path = context.resolve_path(input_path)
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)

    findings = await asyncio.to_thread(
        _scan_crypto_material, search_path, containment_root, context
    )

    total = sum(len(v) for v in findings.values())
    if total == 0:
        return "No cryptographic material found."

    parts: list[str] = [f"Found {total} crypto-related file(s):", ""]
    for cat_name, items in findings.items():
        if not items:
            continue
        label = cat_name.replace("_", " ").title()
        parts.append(f"## {label} ({len(items)})")
        for item in items:
            parts.append(f"  {item}")
        parts.append("")

    return "\n".join(parts)


def _identify_hash_type(pw_hash: str) -> tuple[str, str]:
    """Identify password hash type and strength. Returns (type_name, strength)."""
    if not pw_hash or pw_hash in ("!", "*", "!!", "x", "NP", "LK"):
        return ("locked/disabled", "N/A")
    for prefix, (name, strength) in _HASH_TYPES.items():
        if pw_hash.startswith(prefix):
            return (name, strength)
    if len(pw_hash) == 13 and pw_hash.isascii():
        return ("DES", "WEAK")
    return ("unknown", "UNKNOWN")


def _try_common_passwords(pw_hash: str) -> str | None:
    """Try cracking a hash against common default passwords."""
    for password in _COMMON_PASSWORDS:
        try:
            if _verify_unix_crypt(password, pw_hash):
                return password
        except Exception:
            continue
    return None


def _analyze_shadow_file(
    shadow_path: str, display_path: str, results: list[dict[str, str]],
) -> list[str]:
    """Analyze a shadow file for password security issues. Returns issue lines."""
    issues: list[str] = []
    try:
        with open(shadow_path, "r", errors="replace") as f:
            for line_num, line in enumerate(f, 1):
                parts = line.strip().split(":")
                if len(parts) < 2:
                    continue
                user = parts[0]
                pw_hash = parts[1]

                if not pw_hash or pw_hash in ("", "!"):
                    results.append({
                        "file": display_path,
                        "line": str(line_num),
                        "match": f"User '{user}' has empty/disabled password hash: '{pw_hash}'",
                        "entropy": "n/a",
                        "category": "shadow",
                    })
                    if pw_hash == "":
                        issues.append(
                            f"  [CRITICAL] {display_path}:{line_num}: "
                            f"User '{user}' has NO password (empty hash)"
                        )
                    continue

                if pw_hash in ("*", "!!", "x", "NP", "LK"):
                    continue

                hash_type, strength = _identify_hash_type(pw_hash)

                if strength == "WEAK":
                    issues.append(
                        f"  [HIGH] {display_path}:{line_num}: "
                        f"User '{user}' uses weak {hash_type} password hash"
                    )
                    results.append({
                        "file": display_path,
                        "line": str(line_num),
                        "match": f"User '{user}': weak {hash_type} hash",
                        "entropy": "n/a",
                        "category": "shadow_weak_hash",
                    })

                cracked = _try_common_passwords(pw_hash)
                if cracked:
                    issues.append(
                        f"  [CRITICAL] {display_path}:{line_num}: "
                        f"User '{user}' has default password: '{cracked}' "
                        f"(hash type: {hash_type})"
                    )
                    results.append({
                        "file": display_path,
                        "line": str(line_num),
                        "match": f"User '{user}': default password '{cracked}' ({hash_type})",
                        "entropy": "n/a",
                        "category": "shadow_cracked",
                    })
    except (OSError, PermissionError):
        pass
    return issues


def _analyze_passwd_file(
    passwd_path: str, display_path: str, results: list[dict[str, str]],
) -> list[str]:
    """Analyze a passwd file for security issues. Returns issue lines."""
    issues: list[str] = []
    try:
        with open(passwd_path, "r", errors="replace") as f:
            for line_num, line in enumerate(f, 1):
                parts = line.strip().split(":")
                if len(parts) < 7:
                    continue
                user = parts[0]
                pw_field = parts[1]
                uid = parts[2]
                shell = parts[6]

                if uid == "0" and user != "root":
                    issues.append(
                        f"  [HIGH] {display_path}:{line_num}: "
                        f"Non-root account '{user}' has UID 0 (root-equivalent)"
                    )
                    results.append({
                        "file": display_path,
                        "line": str(line_num),
                        "match": f"UID 0 non-root account: {user}",
                        "entropy": "n/a",
                        "category": "passwd_uid0",
                    })

                no_login_shells = {
                    "/bin/false", "/usr/bin/false", "/sbin/nologin",
                    "/usr/sbin/nologin", "/bin/sync",
                }
                if pw_field == "" and shell.strip() not in no_login_shells:
                    issues.append(
                        f"  [CRITICAL] {display_path}:{line_num}: "
                        f"User '{user}' has empty password field with login shell '{shell.strip()}'"
                    )
                    results.append({
                        "file": display_path,
                        "line": str(line_num),
                        "match": f"Empty password with shell: {user} ({shell.strip()})",
                        "entropy": "n/a",
                        "category": "passwd_empty",
                    })
    except (OSError, PermissionError):
        pass
    return issues


def _scan_hardcoded_credentials(
    search_path: str,
    containment_root: str,
    rootfs_root: str,
    context: ToolContext,
) -> tuple[list[dict[str, str]], list[str]]:
    results: list[dict[str, str]] = []
    auth_issues: list[str] = []

    # Check /etc/shadow and /etc_ro/shadow with strict symlink containment
    for shadow_rel in ("etc/shadow", "etc_ro/shadow"):
        shadow_path = os.path.join(rootfs_root, shadow_rel)
        if is_within_root(containment_root, shadow_path) and os.path.isfile(shadow_path):
            issues = _analyze_shadow_file(
                shadow_path, context.to_virtual_path(shadow_path), results
            )
            auth_issues.extend(issues)

    # Check /etc/passwd and /etc_ro/passwd with strict symlink containment
    for passwd_rel in ("etc/passwd", "etc_ro/passwd"):
        passwd_path = os.path.join(rootfs_root, passwd_rel)
        if is_within_root(containment_root, passwd_path) and os.path.isfile(passwd_path):
            issues = _analyze_passwd_file(
                passwd_path, context.to_virtual_path(passwd_path), results
            )
            auth_issues.extend(issues)

    # Walk filesystem for credential patterns
    for dirpath, _dirs, files in safe_walk(search_path):
        if len(results) >= MAX_CRED_RESULTS:
            break
        for name in files:
            if len(results) >= MAX_CRED_RESULTS:
                break

            abs_path = os.path.join(dirpath, name)
            if not is_within_root(containment_root, abs_path):
                continue
            if not os.path.isfile(abs_path):
                continue
            try:
                if os.path.getsize(abs_path) > 1_000_000:
                    continue
            except OSError:
                continue
            if not _is_text_file(abs_path):
                continue

            rel_path = context.to_virtual_path(abs_path)

            try:
                with open(abs_path, "r", errors="replace") as f:
                    for line_num, line in enumerate(f, 1):
                        if len(results) >= MAX_CRED_RESULTS:
                            break
                        for pat in _CREDENTIAL_PATTERNS:
                            m = pat.search(line)
                            if m:
                                value = m.group(1)
                                entropy = _shannon_entropy(value)
                                results.append({
                                    "file": rel_path,
                                    "line": str(line_num),
                                    "match": line.strip()[:200],
                                    "entropy": f"{entropy:.2f}",
                                    "category": "credential_pattern",
                                })
                                break  # one match per line
            except (OSError, PermissionError):
                continue

    return results, auth_issues


async def _handle_find_hardcoded_credentials(
    input: dict, context: ToolContext
) -> str:
    """Find hardcoded passwords, API keys, tokens, and other credentials."""
    input_path = input.get("path", "/")
    search_path = context.resolve_path(input_path)
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)
    rootfs_root = os.path.realpath(context.extracted_path)

    results, auth_issues = await asyncio.to_thread(
        _scan_hardcoded_credentials,
        search_path,
        containment_root,
        rootfs_root,
        context,
    )

    if not results and not auth_issues:
        return "No hardcoded credentials found."

    parts: list[str] = [f"Found {len(results)} potential credential(s):", ""]

    if auth_issues:
        parts.append(f"## Authentication Issues ({len(auth_issues)})")
        parts.extend(auth_issues)
        parts.append("")

    pattern_results = [r for r in results if r.get("category") == "credential_pattern"]

    high_entropy: list[dict[str, str]] = []
    low_entropy: list[dict[str, str]] = []
    for r in pattern_results:
        if r["entropy"] == "n/a" or float(r["entropy"]) > 4.0:
            high_entropy.append(r)
        else:
            low_entropy.append(r)

    if high_entropy:
        parts.append(f"## Likely Real Secrets (high entropy >4.0 bits) — {len(high_entropy)}")
        for r in high_entropy:
            parts.append(f"  {r['file']}:{r['line']}  entropy={r['entropy']}")
            parts.append(f"    {r['match']}")
        parts.append("")

    if low_entropy:
        parts.append(f"## Possible Credentials (lower entropy) — {len(low_entropy)}")
        for r in low_entropy:
            parts.append(f"  {r['file']}:{r['line']}  entropy={r['entropy']}")
            parts.append(f"    {r['match']}")
        parts.append("")

    if len(results) >= MAX_CRED_RESULTS:
        parts.append(f"... [truncated: showing first {MAX_CRED_RESULTS} results]")

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register_string_tools(registry: ToolRegistry) -> None:
    """Register all string analysis tools with the given registry."""

    registry.register(
        name="extract_strings",
        description=(
            "Extract and categorize interesting strings from a file (binary or text). "
            "Strings are categorized into: URLs, IP addresses, email addresses, "
            "file paths, potential credentials, and other. "
            "Max 200 strings returned."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to extract strings from",
                },
                "min_length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1024,
                    "default": 6,
                    "description": "Minimum string length (1-1024, default: 6)",
                },
            },
            "required": ["path"],
        },
        handler=_handle_extract_strings,
    )

    registry.register(
        name="search_strings",
        description=(
            "Search for a regex pattern across all text files in the firmware filesystem "
            "(like grep -rn). Returns matching lines with file paths and line numbers. "
            "Max 100 results. Timeout: 30 seconds."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regex pattern to search for (extended regex syntax)",
                },
                "path": {
                    "type": "string",
                    "description": "Directory to search in (default: '/')",
                },
            },
            "required": ["pattern"],
        },
        handler=_handle_search_strings,
    )

    registry.register(
        name="find_crypto_material",
        description=(
            "Scan the firmware filesystem for cryptographic material: "
            "private keys, certificates, public keys, SSH keys, "
            "and files with crypto-related extensions (.pem, .key, .crt, etc.). "
            "Also checks file contents for PEM headers."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory to search in (default: '/')",
                },
            },
            "required": [],
        },
        handler=_handle_find_crypto_material,
    )

    registry.register(
        name="find_hardcoded_credentials",
        description=(
            "Search firmware filesystem for hardcoded passwords, API keys, tokens, "
            "and other credentials. Enhanced analysis includes:\n"
            "- /etc/shadow & /etc_ro/shadow: hash type identification (DES, MD5, "
            "SHA-256, SHA-512), weak hash flagging, and cracking against 15 common "
            "default passwords (admin, root, password, 1234, etc.)\n"
            "- /etc/passwd & /etc_ro/passwd: UID-0 non-root accounts, empty password "
            "fields with login shells\n"
            "- Filesystem scan: password/secret/token assignments in text files\n"
            "Results ranked by Shannon entropy. Max 100 results."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory to search in (default: '/')",
                },
            },
            "required": [],
        },
        handler=_handle_find_hardcoded_credentials,
    )

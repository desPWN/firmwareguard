"""Security assessment AI tools for firmware analysis.

Tools for evaluating the security posture of an extracted firmware filesystem:
config file auditing, setuid detection, init script analysis, filesystem
permissions, CVE lookups, and certificate analysis.
"""

import asyncio
import logging
import os
import re
import stat
from datetime import datetime, timezone

from app.ai.tool_registry import ToolContext, ToolRegistry
from app.utils.sandbox import is_within_root, safe_walk

logger = logging.getLogger(__name__)

MAX_RESULTS = 100
MAX_PER_CATEGORY = 50

# Certificate file extensions to scan for
_CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".p12", ".pfx"}

# Directories commonly containing certificates in firmware
_CERT_SEARCH_DIRS = [
    "etc/ssl", "etc/ssl/certs", "etc/ssl/private",
    "etc/pki", "etc/pki/tls", "etc/pki/tls/certs",
    "etc/certificates", "etc/https", "etc/lighttpd",
    "usr/share/ca-certificates", "etc/ca-certificates",
]

# Component aliases for exact/word-boundary CVE matching
_COMPONENT_ALIASES: dict[str, set[str]] = {
    "busybox": {"busybox"},
    "openssl": {"openssl", "libssl", "libcrypto"},
    "dropbear": {"dropbear", "dropbear-ssh"},
    "dnsmasq": {"dnsmasq"},
    "lighttpd": {"lighttpd"},
    "curl": {"curl", "libcurl"},
    "uclibc": {"uclibc", "uclibc-ng"},
    "linux": {"linux", "linux-kernel", "linux kernel", "kernel"},
}


def _parse_version_key(v: str) -> tuple[tuple[int, ...], str]:
    """Parse a version string into (numeric_tuple, letter_suffix) for comparison.

    Correctly preserves OpenSSL-style letter suffixes so '1.1.1k' < '1.1.1w'.
    """
    m = re.match(r"^\s*(\d+(?:\.\d+)*)([a-zA-Z]*)", v)
    if not m:
        return ((0,), "")
    nums = tuple(int(p) for p in m.group(1).split("."))
    suffix = m.group(2).lower()
    return (nums, suffix)


def _compare_versions(a: str, b: str) -> int:
    """Compare two version strings: -1 if a < b, 0 if equal, 1 if a > b."""
    nums_a, suf_a = _parse_version_key(a)
    nums_b, suf_b = _parse_version_key(b)
    max_len = max(len(nums_a), len(nums_b))
    pad_a = nums_a + (0,) * (max_len - len(nums_a))
    pad_b = nums_b + (0,) * (max_len - len(nums_b))
    if pad_a != pad_b:
        return -1 if pad_a < pad_b else 1
    if suf_a != suf_b:
        return -1 if suf_a < suf_b else 1
    return 0


def _component_matches(component_input: str, comp_pat: str) -> bool:
    """Match component name using exact/alias/word-boundary checks.

    Prevents false substring matches such as 'linux' matching 'selinux'.
    """
    aliases = _COMPONENT_ALIASES.get(comp_pat, {comp_pat})
    if component_input in aliases:
        return True
    # Check token boundary match for multi-word descriptions (e.g. "busybox 1.33")
    tokens = [t for t in re.split(r"[\s/,:;]+", component_input) if t]
    return any(t in aliases for t in tokens)


# ---------------------------------------------------------------------------
# check_known_cves
# ---------------------------------------------------------------------------


async def _handle_check_known_cves(input: dict, context: ToolContext) -> str:
    """Look up known CVEs for a given component and version.

    Uses a local pattern database of commonly-vulnerable embedded Linux
    components.  This is intentionally offline — no external API calls — so
    results are best-effort.  The AI should cross-reference with its own
    knowledge for more complete coverage.
    """
    component = input["component"].strip().lower()
    version = input["version"].strip()

    # Lightweight offline CVE knowledge base for common embedded components.
    # Each entry: (component_pattern, min_inclusive_or_None, max_exclusive, cve_id, severity, summary)
    cve_db: list[tuple[str, str | None, str, str, str, str]] = [
        # BusyBox
        ("busybox", None, "1.36.0", "CVE-2022-48174", "critical",
         "Stack overflow in BusyBox ash (awk applet) allows code execution"),
        ("busybox", None, "1.35.0", "CVE-2022-28391", "high",
         "BusyBox DNS resolution use-after-free"),
        ("busybox", None, "1.34.0", "CVE-2021-42386", "high",
         "BusyBox awk heap-use-after-free"),
        ("busybox", None, "1.34.0", "CVE-2021-42385", "high",
         "BusyBox awk divide-by-zero"),
        ("busybox", None, "1.34.0", "CVE-2021-42384", "high",
         "BusyBox awk use-after-free in evaluate"),
        # OpenSSL (branch-aware so 1.1.1 does not trigger 3.0.x CVEs)
        ("openssl", "1.1.1", "1.1.1w", "CVE-2023-5678", "medium",
         "OpenSSL DH key generation excessive time (DoS)"),
        ("openssl", "3.0.0", "3.0.12", "CVE-2023-5363", "medium",
         "OpenSSL incorrect cipher key/IV length processing"),
        ("openssl", "1.1.1", "1.1.1u", "CVE-2023-2650", "medium",
         "OpenSSL ASN1 object identifier DoS"),
        ("openssl", "1.0.1", "1.0.1g", "CVE-2014-0160", "critical",
         "Heartbleed: TLS heartbeat buffer over-read"),
        # Dropbear SSH
        ("dropbear", None, "2022.83", "CVE-2021-36369", "high",
         "Dropbear trivial authentication bypass via empty password"),
        ("dropbear", None, "2020.81", "CVE-2020-36254", "high",
         "Dropbear MITM attack due to algorithm negotiation issue"),
        # dnsmasq
        ("dnsmasq", None, "2.86", "CVE-2021-3448", "medium",
         "dnsmasq DNS rebinding protection bypass"),
        ("dnsmasq", None, "2.83", "CVE-2020-25681", "critical",
         "dnsmasq DNSpooq heap buffer overflow in DNSSEC"),
        # lighttpd
        ("lighttpd", None, "1.4.72", "CVE-2023-3447", "medium",
         "lighttpd use-after-free in h2 connection handling"),
        # curl
        ("curl", None, "8.4.0", "CVE-2023-38545", "critical",
         "SOCKS5 heap buffer overflow in curl"),
        ("curl", None, "7.87.0", "CVE-2022-43551", "high",
         "curl HSTS bypass via IDN encoding"),
        # uClibc / uClibc-ng
        ("uclibc", None, "1.0.43", "CVE-2022-30295", "high",
         "uClibc-ng DNS transaction ID predictability"),
        # Linux kernel (common embedded versions)
        ("linux", "5.8.0", "5.15.25", "CVE-2022-0847", "critical",
         "DirtyPipe: arbitrary file overwrite via splice"),
        ("linux", None, "5.4.0", "CVE-2021-22555", "high",
         "Netfilter heap-out-of-bounds write for privilege escalation"),
    ]

    matches: list[str] = []

    for comp_pat, min_ver, max_ver, cve_id, severity, summary in cve_db:
        if not _component_matches(component, comp_pat):
            continue
        if min_ver is not None and _compare_versions(version, min_ver) < 0:
            continue
        if _compare_versions(version, max_ver) < 0:
            range_str = f">={min_ver}, <{max_ver}" if min_ver else f"<{max_ver}"
            matches.append(
                f"  [{severity.upper()}] {cve_id}\n"
                f"    {summary}\n"
                f"    Affected: {comp_pat} {range_str}, your version: {version}"
            )

    if not matches:
        return (
            f"No known CVEs found for {component} {version} in the local database.\n"
            "Note: This database covers common embedded components only. "
            "Cross-reference with NVD or other sources for comprehensive results."
        )

    header = f"Found {len(matches)} potential CVE(s) for {component} {version}:\n"
    return header + "\n\n".join(matches)


# ---------------------------------------------------------------------------
# analyze_config_security
# ---------------------------------------------------------------------------

# Patterns for common insecure config settings
_CONFIG_CHECKS: list[tuple[str, str, re.Pattern, str, str]] = [
    # (filename_pattern, check_name, regex, severity, description)
    ("shadow", "empty_password",
     re.compile(r"^([^:]+)::"), "critical",
     "Account '{match}' has an empty password hash — no password required for login"),
    ("shadow", "weak_hash_des",
     re.compile(r"^([^:]+):[^$!*x]"), "high",
     "Account '{match}' uses DES password hash (trivially crackable)"),
    ("passwd", "uid0_extra",
     re.compile(r"^(?!root:)([^:]+):[^:]*:0:"), "high",
     "Non-root account '{match}' has UID 0 (root-equivalent)"),
    ("passwd", "no_password_field",
     re.compile(r"^([^:]+)::"), "medium",
     "Account '{match}' has empty password field in passwd"),
    ("sshd_config", "root_login",
     re.compile(r"^\s*PermitRootLogin\s+(yes|without-password)", re.IGNORECASE), "high",
     "SSH allows root login (PermitRootLogin {match})"),
    ("sshd_config", "password_auth",
     re.compile(r"^\s*PasswordAuthentication\s+yes", re.IGNORECASE), "medium",
     "SSH allows password authentication (prefer key-based auth)"),
    ("sshd_config", "empty_passwords",
     re.compile(r"^\s*PermitEmptyPasswords\s+yes", re.IGNORECASE), "critical",
     "SSH allows empty passwords"),
    ("httpd.conf", "dir_listing",
     re.compile(r"^\s*Options\s+.*Indexes", re.IGNORECASE), "medium",
     "Apache directory listing enabled (Options Indexes)"),
    ("lighttpd.conf", "dir_listing",
     re.compile(r'^\s*dir-listing\.activate\s*=\s*"enable"', re.IGNORECASE), "medium",
     "Lighttpd directory listing enabled"),
    ("telnetd", "telnet_enabled",
     re.compile(r"telnetd", re.IGNORECASE), "high",
     "Telnet daemon enabled — sends credentials in plaintext"),
]


async def _handle_analyze_config_security(input: dict, context: ToolContext) -> str:
    """Analyze a specific config file for common insecure settings."""
    path = input["path"]
    full_path = context.resolve_path(path)

    if not os.path.isfile(full_path):
        return f"Error: '{path}' is not a file."

    try:
        with open(full_path, "r", errors="replace") as f:
            content = f.read(256_000)  # 256KB limit
    except PermissionError:
        return f"Error: Cannot read '{path}' — permission denied."

    basename = os.path.basename(full_path).lower()
    findings: list[str] = []

    for fname_pattern, check_name, regex, severity, desc_template in _CONFIG_CHECKS:
        if fname_pattern not in basename and fname_pattern not in path.lower():
            continue
        for line_num, line in enumerate(content.splitlines(), 1):
            m = regex.search(line)
            if m:
                match_val = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                desc = desc_template.format(match=match_val)
                findings.append(
                    f"  [{severity.upper()}] Line {line_num}: {desc}\n"
                    f"    {line.rstrip()}"
                )

    # Generic checks applicable to any config file
    for line_num, line in enumerate(content.splitlines(), 1):
        stripped = line.strip().lower()
        # Debug mode flags
        if re.search(r"\bdebug\s*[=:]\s*(true|1|on|yes)\b", stripped, re.IGNORECASE):
            findings.append(
                f"  [LOW] Line {line_num}: Debug mode appears to be enabled\n"
                f"    {line.rstrip()}"
            )
        # Default/common passwords in config values
        for pwd in ("admin", "password", "1234", "default", "root", "toor", "changeme"):
            if re.search(rf"\b(password|passwd|pass|pwd|secret)\s*[=:]\s*['\"]?{pwd}\b",
                         stripped, re.IGNORECASE):
                findings.append(
                    f"  [HIGH] Line {line_num}: Possible default/weak password\n"
                    f"    {line.rstrip()}"
                )
                break  # one match per line

    if not findings:
        return f"No obvious security issues found in '{path}'."

    header = f"Found {len(findings)} potential issue(s) in '{path}':\n\n"
    return header + "\n\n".join(findings[:MAX_RESULTS])


# ---------------------------------------------------------------------------
# check_setuid_binaries
# ---------------------------------------------------------------------------


def _scan_setuid_binaries(search_root: str, context: ToolContext) -> tuple[list[str], list[str]]:
    """Synchronous filesystem walk for setuid/setgid binaries."""
    setuid_files: list[str] = []
    setgid_files: list[str] = []

    for dirpath, _dirs, files in safe_walk(search_root):
        for name in files:
            abs_path = os.path.join(dirpath, name)
            try:
                st = os.lstat(abs_path)
            except OSError:
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            rel = context.to_virtual_path(abs_path)
            mode = st.st_mode

            if mode & stat.S_ISUID:
                owner = f"uid={st.st_uid}"
                setuid_files.append(f"  SETUID  {oct(mode)[-4:]}  {owner}  {rel}")
            if mode & stat.S_ISGID:
                owner = f"gid={st.st_gid}"
                setgid_files.append(f"  SETGID  {oct(mode)[-4:]}  {owner}  {rel}")

            if len(setuid_files) + len(setgid_files) >= MAX_RESULTS:
                break
        if len(setuid_files) + len(setgid_files) >= MAX_RESULTS:
            break

    return setuid_files, setgid_files


async def _handle_check_setuid_binaries(input: dict, context: ToolContext) -> str:
    """Find all setuid/setgid files in the firmware filesystem."""
    input_path = input.get("path") or "/"
    search_root = context.resolve_path(input_path)

    setuid_files, setgid_files = await asyncio.to_thread(
        _scan_setuid_binaries, search_root, context
    )

    lines: list[str] = []

    if setuid_files:
        lines.append(f"Setuid binaries ({len(setuid_files)}):")
        lines.append("  These run with the file owner's privileges regardless of who executes them.")
        lines.append("")
        lines.extend(setuid_files)
        lines.append("")

    if setgid_files:
        lines.append(f"Setgid binaries ({len(setgid_files)}):")
        lines.append("  These run with the file group's privileges.")
        lines.append("")
        lines.extend(setgid_files)
        lines.append("")

    if not lines:
        return "No setuid or setgid binaries found."

    lines.append(
        "Note: Setuid-root binaries are common attack targets. "
        "Check each for known vulnerabilities and unnecessary permissions."
    )

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# analyze_init_scripts
# ---------------------------------------------------------------------------

# Known network-facing services that are security-relevant
_KNOWN_SERVICES = {
    "telnetd": ("high", "Telnet daemon — plaintext credential transmission"),
    "ftpd": ("high", "FTP daemon — plaintext credential transmission"),
    "vsftpd": ("medium", "FTP daemon (vsftpd)"),
    "tftpd": ("high", "TFTP daemon — unauthenticated file access"),
    "httpd": ("info", "HTTP server"),
    "lighttpd": ("info", "Lighttpd HTTP server"),
    "nginx": ("info", "Nginx HTTP/reverse proxy"),
    "uhttpd": ("info", "uHTTPd (OpenWrt web server)"),
    "sshd": ("info", "SSH daemon"),
    "dropbear": ("info", "Dropbear SSH daemon"),
    "dnsmasq": ("info", "DNS/DHCP server"),
    "miniupnpd": ("medium", "UPnP daemon — may expose internal services"),
    "snmpd": ("medium", "SNMP daemon — check community strings"),
    "mosquitto": ("info", "MQTT broker"),
    "upnpd": ("medium", "UPnP daemon"),
    "smbd": ("medium", "Samba file sharing"),
    "nmbd": ("medium", "NetBIOS name service"),
}


def _scan_init_scripts(
    search_root: str, containment_root: str, context: ToolContext
) -> tuple[list[tuple[str, str]], list[str]]:
    """Inspect init configuration inside search_root with strict symlink containment."""
    service_entries: list[tuple[str, str]] = []
    raw_entries: list[str] = []

    def _safe_file(candidate: str) -> bool:
        return is_within_root(containment_root, candidate) and os.path.isfile(candidate)

    def _safe_dir(candidate: str) -> bool:
        return is_within_root(containment_root, candidate) and os.path.isdir(candidate)

    # Determine root directories to inspect:
    # If caller passed "/" in virtual-root mode, inspect rootfs (extracted_path) as well.
    roots_to_scan = [search_root]
    if (
        context.extraction_dir
        and os.path.realpath(search_root) == os.path.realpath(context.extraction_dir)
    ):
        roots_to_scan.append(os.path.realpath(context.extracted_path))

    seen_files: set[str] = set()

    for base_root in roots_to_scan:
        # 1. Check inittab (either base_root/etc/inittab or base_root/inittab if caller passed /etc)
        for rel_inittab in ("etc/inittab", "etc_ro/inittab", "inittab"):
            inittab_path = os.path.join(base_root, rel_inittab)
            if not _safe_file(inittab_path):
                continue
            real_p = os.path.realpath(inittab_path)
            if real_p in seen_files:
                continue
            seen_files.add(real_p)
            vpath = context.to_virtual_path(inittab_path)
            try:
                with open(inittab_path, "r", errors="replace") as f:
                    for line_num, line in enumerate(f.readlines()[:200], 1):
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        raw_entries.append(f"  {vpath}:{line_num}: {line}")
                        for svc_name, (severity, desc) in _KNOWN_SERVICES.items():
                            if svc_name in line.lower():
                                service_entries.append((
                                    f"  [{severity.upper()}] {svc_name}: {desc}",
                                    f"    Source: {vpath}:{line_num}",
                                ))
                                break
            except (PermissionError, OSError):
                pass

        # 2. Check init.d scripts
        for rel_initd in ("etc/init.d", "etc_ro/init.d", "init.d"):
            initd_path = os.path.join(base_root, rel_initd)
            if not _safe_dir(initd_path):
                continue
            try:
                names = sorted(os.listdir(initd_path))
            except OSError:
                continue
            for script_name in names:
                script_path = os.path.join(initd_path, script_name)
                if not _safe_file(script_path):
                    continue
                real_p = os.path.realpath(script_path)
                if real_p in seen_files:
                    continue
                seen_files.add(real_p)
                vpath = context.to_virtual_path(script_path)
                raw_entries.append(f"  {vpath}")
                try:
                    with open(script_path, "r", errors="replace") as f:
                        content = f.read(8192).lower()
                except (PermissionError, OSError):
                    continue
                for svc_name, (severity, desc) in _KNOWN_SERVICES.items():
                    if svc_name in content:
                        service_entries.append((
                            f"  [{severity.upper()}] {svc_name}: {desc}",
                            f"    Source: {vpath}",
                        ))

        # 3. Check rc.d links
        for rel_rcd in ("etc/rc.d", "rc.d"):
            rcd_path = os.path.join(base_root, rel_rcd)
            if not _safe_dir(rcd_path):
                continue
            try:
                for link_name in sorted(os.listdir(rcd_path)):
                    link_full = os.path.join(rcd_path, link_name)
                    raw_entries.append(f"  {context.to_virtual_path(link_full)}")
            except OSError:
                pass

        # 4. Check systemd units
        for systemd_dir in (
            "etc/systemd/system",
            "lib/systemd/system",
            "usr/lib/systemd/system",
            "systemd/system",
        ):
            sd_path = os.path.join(base_root, systemd_dir)
            if not _safe_dir(sd_path):
                continue
            try:
                unit_names = sorted(os.listdir(sd_path))
            except OSError:
                continue
            for unit_name in unit_names:
                if not unit_name.endswith(".service"):
                    continue
                unit_path = os.path.join(sd_path, unit_name)
                if not _safe_file(unit_path):
                    continue
                real_p = os.path.realpath(unit_path)
                if real_p in seen_files:
                    continue
                seen_files.add(real_p)
                vpath = context.to_virtual_path(unit_path)
                raw_entries.append(f"  {vpath}")
                try:
                    with open(unit_path, "r", errors="replace") as f:
                        content = f.read(4096).lower()
                except (PermissionError, OSError):
                    continue
                for svc_name, (severity, desc) in _KNOWN_SERVICES.items():
                    if svc_name in content:
                        service_entries.append((
                            f"  [{severity.upper()}] {svc_name}: {desc}",
                            f"    Source: {vpath}",
                        ))

    return service_entries, raw_entries


async def _handle_analyze_init_scripts(input: dict, context: ToolContext) -> str:
    """Parse init scripts and inittab to identify services started at boot."""
    input_path = input.get("path") or "/"
    search_root = context.resolve_path(input_path)
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)

    service_entries, raw_entries = await asyncio.to_thread(
        _scan_init_scripts, search_root, containment_root, context
    )

    # Deduplicate cleanly on (service_line, source_line) tuples
    seen: set[tuple[str, str]] = set()
    unique_services: list[tuple[str, str]] = []
    for pair in service_entries:
        if pair not in seen:
            seen.add(pair)
            unique_services.append(pair)

    lines: list[str] = []

    if unique_services:
        lines.append(f"Network/security-relevant services ({len(unique_services)}):")
        lines.append("")
        for svc_line, src_line in unique_services:
            lines.append(svc_line)
            lines.append(src_line)
        lines.append("")

    if raw_entries:
        dedup_raw = list(dict.fromkeys(raw_entries))
        lines.append(f"All init entries found ({len(dedup_raw)}):")
        lines.append("")
        lines.extend(dedup_raw[:MAX_RESULTS])
    else:
        lines.append("No init scripts, inittab, or systemd units found.")

    return "\n".join(lines) if lines else "No init system configuration found."


# ---------------------------------------------------------------------------
# check_filesystem_permissions
# ---------------------------------------------------------------------------

# Truly secret files that must NEVER be world-readable (excludes normal 0644 /etc/passwd, /etc/group, public .crt)
_SECRET_FILE_SUFFIXES = {
    "etc/shadow", "etc/shadow-", "etc/gshadow", "etc/gshadow-",
    "etc_ro/shadow", "etc_ro/gshadow",
}

_SECRET_NAME_PATTERNS = re.compile(
    r"(\.key$|^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$|"
    r"\.htpasswd$|\.env$|credentials|secrets)",
    re.IGNORECASE,
)

_PRIVATE_KEY_NAME_RE = re.compile(
    r"(\.key$|^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$|priv(?:ate)?.*\.pem$)",
    re.IGNORECASE,
)


def _is_private_key_file(abs_path: str, name: str, rel: str) -> bool:
    """Return True if the file is a private key (not a public cert or .pub key)."""
    lower_name = name.lower()
    if lower_name.endswith((".pub", ".crt", ".cer")):
        return False
    if _PRIVATE_KEY_NAME_RE.search(name):
        return True
    if lower_name.endswith(".pem"):
        if "/private/" in rel.lower():
            return True
        try:
            with open(abs_path, "rb") as f:
                header = f.read(128)
            return b"PRIVATE KEY" in header
        except (OSError, PermissionError):
            return False
    return False


def _scan_filesystem_permissions(
    search_root: str, containment_root: str, context: ToolContext
) -> tuple[list[str], list[str]]:
    """Walk filesystem checking world-writable and weak-permission secret files with separate caps."""
    world_writable: list[str] = []
    sensitive_weak: list[str] = []

    for dirpath, dirs, files in safe_walk(search_root):
        for name in files + dirs:
            abs_path = os.path.join(dirpath, name)
            if not is_within_root(containment_root, abs_path):
                continue
            try:
                st = os.lstat(abs_path)
            except OSError:
                continue

            mode = st.st_mode
            rel = context.to_virtual_path(abs_path)
            perm_str = oct(mode)[-4:]

            # World-writable files/directories (capped independently)
            if len(world_writable) < MAX_PER_CATEGORY:
                if stat.S_ISREG(mode) and (mode & stat.S_IWOTH):
                    world_writable.append(f"  {perm_str}  {rel}")
                elif stat.S_ISDIR(mode) and (mode & stat.S_IWOTH) and not (mode & stat.S_ISVTX):
                    world_writable.append(f"  {perm_str}  {rel}/  (no sticky bit)")

            # Truly secret files with overly loose permissions (capped independently)
            if len(sensitive_weak) < MAX_PER_CATEGORY and stat.S_ISREG(mode):
                rel_norm = rel.lstrip("/")
                if rel_norm.startswith("rootfs/"):
                    rel_norm = rel_norm[len("rootfs/"):]
                is_priv_key = _is_private_key_file(abs_path, name, rel)
                is_secret = (
                    rel_norm in _SECRET_FILE_SUFFIXES
                    or bool(_SECRET_NAME_PATTERNS.search(name))
                    or is_priv_key
                )
                if is_secret:
                    if is_priv_key and (mode & 0o077) != 0:
                        sensitive_weak.append(
                            f"  {perm_str}  {rel}  (private key accessible by group/others)"
                        )
                    elif mode & stat.S_IROTH:
                        sensitive_weak.append(
                            f"  {perm_str}  {rel}  (world-readable secret file)"
                        )

            if (
                len(world_writable) >= MAX_PER_CATEGORY
                and len(sensitive_weak) >= MAX_PER_CATEGORY
            ):
                return world_writable, sensitive_weak

    return world_writable, sensitive_weak


async def _handle_check_filesystem_permissions(input: dict, context: ToolContext) -> str:
    """Check for world-writable files and weak permissions on sensitive files."""
    input_path = input.get("path") or "/"
    search_root = context.resolve_path(input_path)
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)

    world_writable, sensitive_weak = await asyncio.to_thread(
        _scan_filesystem_permissions, search_root, containment_root, context
    )

    lines: list[str] = []

    if world_writable:
        cap_note = f" (capped at {MAX_PER_CATEGORY})" if len(world_writable) >= MAX_PER_CATEGORY else ""
        lines.append(f"World-writable files/directories ({len(world_writable)}{cap_note}):")
        lines.append("  These can be modified by any user on the system.")
        lines.append("")
        lines.extend(world_writable)
        lines.append("")

    if sensitive_weak:
        cap_note = f" (capped at {MAX_PER_CATEGORY})" if len(sensitive_weak) >= MAX_PER_CATEGORY else ""
        lines.append(f"Secret files with weak permissions ({len(sensitive_weak)}{cap_note}):")
        lines.append("")
        lines.extend(sensitive_weak)
        lines.append("")

    if not lines:
        return "No obvious filesystem permission issues found."

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# analyze_certificate
# ---------------------------------------------------------------------------


def _find_cert_files(
    containment_root: str,
    rootfs_root: str,
    resolved_target: str | None,
) -> list[str]:
    """Find certificate files safely contained inside containment_root."""
    cert_files: list[str] = []
    seen_real: set[str] = set()

    def _add_if_safe_cert(candidate: str, check_pem: bool = True) -> bool:
        """Append candidate if inside containment_root and looks like a cert. Returns True if cap hit."""
        if not is_within_root(containment_root, candidate):
            return False
        real_c = os.path.realpath(candidate)
        if real_c in seen_real or not os.path.isfile(real_c):
            return False
        _, ext = os.path.splitext(candidate)
        if ext.lower() in _CERT_EXTENSIONS or (check_pem and _is_pem_file(real_c)):
            seen_real.add(real_c)
            cert_files.append(candidate)
        return len(cert_files) >= MAX_RESULTS

    if resolved_target is not None:
        if not is_within_root(containment_root, resolved_target):
            return []
        if os.path.isfile(resolved_target):
            return [resolved_target]
        if os.path.isdir(resolved_target):
            for dirpath, _dirs, files in safe_walk(resolved_target):
                for name in files:
                    if _add_if_safe_cert(os.path.join(dirpath, name), check_pem=True):
                        return cert_files
            return cert_files
        return []

    # Scan known certificate directories inside rootfs
    for cert_dir in _CERT_SEARCH_DIRS:
        full_dir = os.path.join(rootfs_root, cert_dir)
        if not is_within_root(containment_root, full_dir) or not os.path.isdir(full_dir):
            continue
        for dirpath, _dirs, files in safe_walk(full_dir):
            for name in files:
                if _add_if_safe_cert(os.path.join(dirpath, name), check_pem=True):
                    return cert_files

    # Fall back to scanning entire containment_root by extension if nothing found yet
    if not cert_files:
        for dirpath, _dirs, files in safe_walk(containment_root):
            for name in files:
                if _add_if_safe_cert(os.path.join(dirpath, name), check_pem=False):
                    return cert_files

    return cert_files


def _is_pem_file(path: str) -> bool:
    """Quick check if a file looks like PEM format."""
    try:
        with open(path, "rb") as f:
            header = f.read(64)
        return b"-----BEGIN" in header
    except (OSError, PermissionError):
        return False


def _audit_certificate(cert_data: bytes, file_path: str, display_path: str) -> dict:
    """Parse and audit a single certificate. Returns a dict with info and issues."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
    except ImportError:
        return {"error": "cryptography library not installed"}

    cert = None
    parse_error = None

    # Try PEM first, then DER
    try:
        cert = x509.load_pem_x509_certificate(cert_data)
    except Exception:
        try:
            cert = x509.load_der_x509_certificate(cert_data)
        except Exception as exc:
            parse_error = str(exc)

    if cert is None:
        return {"error": f"Failed to parse certificate: {parse_error}"}

    now = datetime.now(timezone.utc)

    # Extract info
    info: dict = {
        "path": display_path,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "serial": str(cert.serial_number),
    }

    # Key info
    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        info["key_type"] = "RSA"
        info["key_size"] = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        info["key_type"] = "EC"
        info["key_size"] = pub_key.key_size
    elif isinstance(pub_key, dsa.DSAPublicKey):
        info["key_type"] = "DSA"
        info["key_size"] = pub_key.key_size
    else:
        info["key_type"] = type(pub_key).__name__
        info["key_size"] = 0

    # Signature algorithm
    info["signature_algorithm"] = cert.signature_algorithm_oid._name

    # Self-signed check
    info["self_signed"] = cert.issuer == cert.subject

    # SANs
    try:
        san_ext = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        info["sans"] = [str(n) for n in san_ext.value]
    except x509.ExtensionNotFound:
        info["sans"] = []

    # Wildcard check
    cn_values = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    info["wildcard"] = any("*" in attr.value for attr in cn_values)

    # Security issues
    issues: list[dict] = []

    # Expired
    if now > cert.not_valid_after_utc:
        issues.append({
            "severity": "HIGH",
            "issue": f"Certificate expired on {cert.not_valid_after_utc.date()}",
        })

    # Not yet valid
    if now < cert.not_valid_before_utc:
        issues.append({
            "severity": "MEDIUM",
            "issue": f"Certificate not valid until {cert.not_valid_before_utc.date()}",
        })

    # Weak key size
    if info["key_type"] == "RSA" and info["key_size"] < 2048:
        issues.append({
            "severity": "HIGH",
            "issue": f"Weak RSA key size: {info['key_size']} bits (minimum 2048)",
        })

    # Weak signature algorithm
    sig_algo = info["signature_algorithm"].lower()
    if "md5" in sig_algo:
        issues.append({
            "severity": "CRITICAL",
            "issue": "MD5 signature algorithm (broken, trivially forgeable)",
        })
    elif "sha1" in sig_algo:
        issues.append({
            "severity": "HIGH",
            "issue": "SHA-1 signature algorithm (deprecated, collision attacks exist)",
        })

    # Self-signed
    if info["self_signed"]:
        issues.append({
            "severity": "MEDIUM",
            "issue": "Self-signed certificate (no third-party trust chain)",
        })

    # Wildcard
    if info["wildcard"]:
        issues.append({
            "severity": "LOW",
            "issue": "Wildcard certificate",
        })

    info["issues"] = issues
    return info


def _collect_and_audit_certs(
    containment_root: str,
    rootfs_root: str,
    resolved_target: str | None,
    context: ToolContext,
) -> tuple[int, list[dict]]:
    cert_files = _find_cert_files(containment_root, rootfs_root, resolved_target)
    results: list[dict] = []
    for cert_file in cert_files[:MAX_RESULTS]:
        if not is_within_root(containment_root, cert_file):
            continue
        try:
            with open(cert_file, "rb") as f:
                cert_data = f.read(100_000)  # 100KB limit per cert
        except (OSError, PermissionError):
            continue

        result = _audit_certificate(
            cert_data, cert_file, context.to_virtual_path(cert_file)
        )
        if "error" not in result:
            results.append(result)
    return len(cert_files), results


async def _handle_analyze_certificate(input: dict, context: ToolContext) -> str:
    """Parse and audit X.509 certificates found in the firmware."""
    search_path = input.get("path")
    resolved_target = context.resolve_path(search_path) if search_path else None
    containment_root = os.path.realpath(context.extraction_dir or context.extracted_path)
    rootfs_root = os.path.realpath(context.extracted_path)

    total_found, results = await asyncio.to_thread(
        _collect_and_audit_certs,
        containment_root,
        rootfs_root,
        resolved_target,
        context,
    )

    if total_found == 0:
        return "No certificate files found in the firmware filesystem."

    if not results:
        return (
            f"Found {total_found} certificate file(s) but none could be parsed. "
            "Files may be in an unsupported format or corrupted."
        )

    # Build output
    total_issues = sum(len(r.get("issues", [])) for r in results)
    lines = [
        f"Analyzed {len(results)} certificate(s), {total_issues} issue(s) found:",
        "",
    ]

    for r in results:
        issues = r.get("issues", [])
        issue_summary = f"  [{len(issues)} issue(s)]" if issues else "  [OK]"
        lines.append(f"## {r['path']}{issue_summary}")
        lines.append(f"  Subject:    {r['subject']}")
        lines.append(f"  Issuer:     {r['issuer']}")
        lines.append(f"  Valid:      {r['not_before'][:10]} to {r['not_after'][:10]}")
        lines.append(f"  Key:        {r['key_type']} {r['key_size']} bits")
        lines.append(f"  Signature:  {r['signature_algorithm']}")
        if r.get("self_signed"):
            lines.append("  Self-signed: yes")
        if r.get("sans"):
            lines.append(f"  SANs:       {', '.join(r['sans'][:10])}")

        for issue in issues:
            lines.append(f"  [{issue['severity']}] {issue['issue']}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register_security_tools(registry: ToolRegistry) -> None:
    """Register all security assessment tools with the given registry."""

    registry.register(
        name="check_known_cves",
        description=(
            "Look up known CVEs for a given software component and version. "
            "Covers common embedded Linux components: BusyBox, OpenSSL, "
            "Dropbear, dnsmasq, lighttpd, curl, uClibc, Linux kernel. "
            "Uses a local database — results are best-effort. "
            "Cross-reference with your own knowledge for completeness."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "component": {
                    "type": "string",
                    "description": "Software component name (e.g. 'busybox', 'openssl', 'dropbear')",
                },
                "version": {
                    "type": "string",
                    "description": "Version string (e.g. '1.33.0', '1.1.1k')",
                },
            },
            "required": ["component", "version"],
        },
        handler=_handle_check_known_cves,
    )

    registry.register(
        name="analyze_config_security",
        description=(
            "Analyze a configuration file for security issues. Checks for: "
            "empty passwords in /etc/shadow, extra UID-0 accounts in /etc/passwd, "
            "insecure SSH settings (root login, password auth, empty passwords), "
            "web server directory listing, debug mode flags, and default/weak "
            "passwords in config values. Works on any text config file."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the configuration file to analyze (e.g. '/etc/shadow', '/etc/ssh/sshd_config')",
                },
            },
            "required": ["path"],
        },
        handler=_handle_analyze_config_security,
    )

    registry.register(
        name="check_setuid_binaries",
        description=(
            "Find all setuid and setgid binaries in the firmware filesystem. "
            "Setuid-root binaries are common privilege escalation targets. "
            "Returns file permissions, owner info, and paths."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory to scan (default: entire filesystem)",
                },
            },
            "required": [],
        },
        handler=_handle_check_setuid_binaries,
    )

    registry.register(
        name="analyze_init_scripts",
        description=(
            "Analyze init scripts, inittab, and systemd units to identify "
            "services started at boot. Flags security-relevant services: "
            "telnet (plaintext), FTP, TFTP (unauthenticated), UPnP, SNMP. "
            "Covers /etc/inittab, /etc/init.d/, /etc/rc.d/, and systemd units."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Root directory to scan (default: entire filesystem)",
                },
            },
            "required": [],
        },
        handler=_handle_analyze_init_scripts,
    )

    registry.register(
        name="check_filesystem_permissions",
        description=(
            "Check for filesystem permission issues: world-writable files "
            "and directories (without sticky bit), sensitive files with "
            "overly permissive access (shadow, private keys, credentials, "
            "SSH configs). Helps identify privilege escalation opportunities."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory to scan (default: entire filesystem)",
                },
            },
            "required": [],
        },
        handler=_handle_check_filesystem_permissions,
    )

    registry.register(
        name="analyze_certificate",
        description=(
            "Parse and audit X.509 certificates (PEM and DER format) found in "
            "the firmware. Reports subject, issuer, validity dates, key type and "
            "size, signature algorithm, SANs, and self-signed status. Flags "
            "security issues: expired certs, weak keys (<2048 RSA), weak "
            "signatures (MD5, SHA-1), self-signed certs, and wildcards. "
            "If no path given, scans /etc/ssl/, /etc/pki/, and common cert "
            "directories. Pass a file path to analyze a specific certificate."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Path to a certificate file or directory to scan. "
                        "If omitted, scans common certificate directories "
                        "(/etc/ssl/, /etc/pki/, etc.) and falls back to "
                        "scanning the entire filesystem by extension."
                    ),
                },
            },
            "required": [],
        },
        handler=_handle_analyze_certificate,
    )

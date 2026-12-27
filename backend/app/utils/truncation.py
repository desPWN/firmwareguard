from app.config import get_settings


def _trim_utf8_boundary(data: bytes) -> bytes:
    """Trim any incomplete trailing UTF-8 multibyte sequence."""
    if not data:
        return data
    # Walk back up to 3 bytes if the slice ended mid-codepoint
    end = len(data)
    while end > 0 and (data[end - 1] & 0xC0) == 0x80:
        end -= 1
    if end > 0:
        lead = data[end - 1]
        if lead >= 0xC0:
            if (lead & 0xE0) == 0xC0:
                needed = 2
            elif (lead & 0xF0) == 0xE0:
                needed = 3
            elif (lead & 0xF8) == 0xF0:
                needed = 4
            else:
                needed = 1
            if len(data) - (end - 1) < needed:
                return data[: end - 1]
    return data


def truncate_output(
    text: str,
    max_kb: int | None = None,
    *,
    header: str = "",
) -> str:
    """Truncate tool output to stay within UTF-8 byte limits.

    When *header* is provided, reserves its byte budget first so the header
    is always preserved intact before truncating the body. Cuts at the last
    newline before the remaining byte limit and never splits multi-byte
    UTF-8 characters.
    """
    if max_kb is None:
        max_kb = get_settings().max_tool_output_kb

    max_bytes = max(0, int(max_kb) * 1024)
    header_bytes = header.encode("utf-8") if header else b""
    body_bytes = text.encode("utf-8")
    total_bytes = len(header_bytes) + len(body_bytes)

    if total_bytes <= max_bytes:
        return f"{header}{text}" if header else text

    total_kb = total_bytes / 1024
    # Reserve space for header and truncation notice while keeping positive body budget when possible
    notice_reserve = 64
    if max_bytes == 0:
        body_budget = 0
    elif len(header_bytes) >= max_bytes:
        # Preserve as much of header as fits cleanly
        header_bytes = _trim_utf8_boundary(header_bytes[:max_bytes])
        body_budget = 0
    else:
        available = max_bytes - len(header_bytes)
        body_budget = max(0, available - notice_reserve) if available > notice_reserve else available

    truncated = body_bytes[:body_budget]
    last_newline = truncated.rfind(b"\n")
    if last_newline > 0:
        truncated = truncated[:last_newline]
    else:
        truncated = _trim_utf8_boundary(truncated)

    shown_kb = (len(header_bytes) + len(truncated)) / 1024
    prefix = header_bytes.decode("utf-8", errors="replace") if header_bytes else ""
    body_result = truncated.decode("utf-8", errors="replace")
    return (
        f"{prefix}{body_result}"
        f"\n\n... [truncated: showing ~{shown_kb:.0f}KB of {total_kb:.0f}KB]"
    )

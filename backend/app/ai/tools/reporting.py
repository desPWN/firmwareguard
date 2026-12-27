import uuid

from app.ai.tool_registry import ToolContext, ToolRegistry
from app.schemas.finding import FindingCreate, FindingStatus, FindingUpdate, Severity
from app.services.finding_service import FindingService

_VALID_SEVERITIES = {s.value for s in Severity}
_VALID_STATUSES = {s.value for s in FindingStatus}


def register_reporting_tools(registry: ToolRegistry) -> None:
    registry.register(
        name="add_finding",
        description=(
            "Record a security finding for the current firmware project. "
            "Use this whenever you identify a security issue, vulnerability, or notable concern. "
            "Severity levels: critical, high, medium, low, info."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "description": "Short descriptive title for the finding (max 255 chars)",
                },
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Severity level of the finding",
                },
                "description": {
                    "type": "string",
                    "description": "Detailed description of the finding, including why it matters and potential impact",
                },
                "evidence": {
                    "type": "string",
                    "description": "Supporting evidence: command output, file contents, code snippets, etc.",
                },
                "file_path": {
                    "type": "string",
                    "maxLength": 512,
                    "description": "Filesystem path of the affected file (relative to firmware root, max 512 chars)",
                },
                "line_number": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Line number in the affected file, if applicable",
                },
                "cve_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Associated CVE identifiers, e.g. ['CVE-2023-1234']",
                },
                "cwe_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Associated CWE identifiers, e.g. ['CWE-798', 'CWE-259'] for hardcoded credentials",
                },
                "source": {
                    "type": "string",
                    "enum": ["ai_discovered", "manual", "sbom_scan", "fuzzing", "security_review"],
                    "description": "How this finding was discovered (default: ai_discovered)",
                },
            },
            "required": ["title", "severity", "description"],
        },
        handler=_handle_add_finding,
    )

    registry.register(
        name="list_findings",
        description=(
            "List security findings recorded for the current project. "
            "Optionally filter by severity or status, with pagination via offset and limit."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Filter by severity level",
                },
                "status": {
                    "type": "string",
                    "enum": ["open", "confirmed", "false_positive", "fixed"],
                    "description": "Filter by finding status",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Pagination offset (default: 0)",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                    "description": "Maximum number of findings to return (1-200, default: 50)",
                },
            },
        },
        handler=_handle_list_findings,
    )

    registry.register(
        name="update_finding",
        description=(
            "Update an existing finding's status, severity, or details. "
            "Use this to mark findings as confirmed, false_positive, or fixed, "
            "or to refine the description/evidence."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "finding_id": {
                    "type": "string",
                    "description": "UUID of the finding to update",
                },
                "title": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "description": "Updated title (max 255 chars)",
                },
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Updated severity level",
                },
                "status": {
                    "type": "string",
                    "enum": ["open", "confirmed", "false_positive", "fixed"],
                    "description": "New status for the finding",
                },
                "file_path": {
                    "type": "string",
                    "maxLength": 512,
                    "description": "Updated affected file path (max 512 chars)",
                },
                "description": {
                    "type": "string",
                    "description": "Updated description",
                },
                "evidence": {
                    "type": "string",
                    "description": "Updated or additional evidence",
                },
            },
            "required": ["finding_id"],
        },
        handler=_handle_update_finding,
    )


async def _handle_add_finding(input: dict, context: ToolContext) -> str:
    title = (input.get("title") or "").strip()
    if not title:
        return "Error: title is required and cannot be empty."
    if len(title) > 255:
        return "Error: title must be at most 255 characters."

    severity_raw = input.get("severity", "")
    if severity_raw not in _VALID_SEVERITIES:
        return (
            f"Error: invalid severity '{severity_raw}'. "
            f"Must be one of: {', '.join(sorted(_VALID_SEVERITIES))}."
        )

    file_path = input.get("file_path")
    if file_path is not None and len(file_path) > 512:
        return "Error: file_path must be at most 512 characters."

    line_number = input.get("line_number")
    if line_number is not None and (not isinstance(line_number, int) or isinstance(line_number, bool) or line_number < 1):
        return "Error: line_number must be an integer >= 1."

    svc = FindingService(context.db)
    data = FindingCreate(
        title=title,
        severity=Severity(severity_raw),
        description=input.get("description"),
        evidence=input.get("evidence"),
        file_path=file_path,
        line_number=line_number,
        cve_ids=input.get("cve_ids"),
        cwe_ids=input.get("cwe_ids"),
        source=input.get("source", "ai_discovered"),
    )
    finding = await svc.create(context.project_id, data)
    await context.db.commit()
    return (
        f"Finding recorded: {finding.title} [{finding.severity}] "
        f"(ID: {finding.id})"
    )


async def _handle_list_findings(input: dict, context: ToolContext) -> str:
    offset = int(input.get("offset", 0))
    if offset < 0:
        return "Error: offset must be >= 0."
    limit = int(input.get("limit", 50))
    if limit < 1:
        return "Error: limit must be >= 1."
    limit = min(limit, 200)

    svc = FindingService(context.db)
    findings = await svc.list_by_project(
        context.project_id,
        severity=input.get("severity"),
        status=input.get("status"),
    )
    if not findings:
        return "No findings recorded for this project."

    total = len(findings)
    page = findings[offset:offset + limit]
    if not page:
        return f"No findings at offset {offset} (total: {total})."

    lines = [f"Showing findings {offset + 1}-{offset + len(page)} of {total}:\n"]
    for f in page:
        status_badge = f"[{f.status}]" if f.status != "open" else ""
        file_info = f" in {f.file_path}" if f.file_path else ""
        lines.append(
            f"- [{f.severity.upper()}] {f.title}{file_info} {status_badge} (ID: {f.id})"
        )
    if offset + len(page) < total:
        lines.append(
            f"\n{total - offset - len(page)} more finding(s). "
            f"Use offset={offset + limit} to see the next batch."
        )
    return "\n".join(lines)


async def _handle_update_finding(input: dict, context: ToolContext) -> str:
    raw_id = input.get("finding_id", "")
    try:
        finding_id = uuid.UUID(str(raw_id))
    except ValueError:
        return f"Error: invalid finding_id '{raw_id}'."

    svc = FindingService(context.db)
    finding = await svc.get(finding_id)
    if not finding or finding.project_id != context.project_id:
        return f"Error: Finding {raw_id} not found in this project."

    update_fields: dict = {}
    if "title" in input and input["title"] is not None:
        title = str(input["title"]).strip()
        if not title:
            return "Error: title cannot be empty."
        if len(title) > 255:
            return "Error: title must be at most 255 characters."
        update_fields["title"] = title
    if "severity" in input and input["severity"] is not None:
        sev = input["severity"]
        if sev not in _VALID_SEVERITIES:
            return (
                f"Error: invalid severity '{sev}'. "
                f"Must be one of: {', '.join(sorted(_VALID_SEVERITIES))}."
            )
        update_fields["severity"] = Severity(sev)
    if "status" in input and input["status"] is not None:
        st = input["status"]
        if st not in _VALID_STATUSES:
            return (
                f"Error: invalid status '{st}'. "
                f"Must be one of: {', '.join(sorted(_VALID_STATUSES))}."
            )
        update_fields["status"] = FindingStatus(st)
    if "file_path" in input and input["file_path"] is not None:
        fp = str(input["file_path"])
        if len(fp) > 512:
            return "Error: file_path must be at most 512 characters."
        update_fields["file_path"] = fp
    if "description" in input:
        update_fields["description"] = input["description"]
    if "evidence" in input:
        update_fields["evidence"] = input["evidence"]

    if not update_fields:
        return "No fields to update."

    data = FindingUpdate(**update_fields)
    updated = await svc.update(finding_id, data)
    await context.db.commit()
    return f"Finding updated: {updated.title} [{updated.severity}] — status: {updated.status}"

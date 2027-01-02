from __future__ import annotations

import csv
import email
import email.header
import email.message
import email.policy
import email.utils
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path, PureWindowsPath
from typing import Any

from bluewardmcp.guard import (
    FORBIDDEN_NAMES,
    GuardError,
    Result,
    resolve_evidence,
    resolve_inside,
    scan_taint,
)

LIMITS: dict[str, int] = {
    "eml_bytes": 52_428_800,
    "eml_mime_parts": 10_000,
    "eml_links": 10_000,
    "evtx_bytes": 209_715_200,
    "evtx_scan_seconds": 15,
    "timeline_file_bytes": 104_857_600,
    "timeline_rows": 200_000,
    "catalog_files": 1_000,
    "catalog_hash_bytes": 104_857_600,
    "powershell_timeout_seconds": 25,
    "response_chars": 80_000,
    "listed_items": 100,
    "listed_chars": 500,
}

csv.field_size_limit(LIMITS["timeline_file_bytes"])


def _page(items: list[Any], offset: int, limit: int, total: int | None = None) -> tuple[list[Any], dict[str, Any]]:
    """Trim a page to the response budget and describe where the next one starts."""
    total = len(items) if total is None else total
    page: list[Any] = []
    used = 0
    for item in items[:limit]:
        used += len(json.dumps(item))
        if page and used > LIMITS["response_chars"]:
            break
        page.append(item)
    end = offset + len(page)
    return page, {"offset": offset, "limit": limit, "next_offset": end if page and end < total else None}


def _clip(text: str) -> str:
    cap = LIMITS["listed_chars"]
    return text if len(text) <= cap else f"{text[:cap]}...(len={len(text)})"


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _hash_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _run_ps(script: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if sys.platform != "win32":
        raise GuardError("WINDOWS_REQUIRED", "this collector requires Windows PowerShell 5.1")
    # MCP clients start servers without PSModulePath; unset, PowerShell scans every installed module on each call.
    prelude = (
        "$ErrorActionPreference = 'Stop'; $env:PSModulePath = \"$PSHOME\\Modules\"; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    )
    seconds = LIMITS["powershell_timeout_seconds"]
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "None",
                "-OutputFormat",
                "Text",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                prelude + script,
            ],
            env={**os.environ, **{f"BLUEWARD_ARG_{key}": str(value) for key, value in arguments.items()}},
            stdin=subprocess.DEVNULL,  # the inherited pipe carries MCP messages
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise GuardError("TIMEOUT", f"PowerShell collector exceeded {seconds}s timeout") from exc
    except OSError as exc:
        raise GuardError("POWERSHELL_UNAVAILABLE", f"could not execute powershell.exe: {exc}") from exc
    if proc.returncode != 0:
        raise GuardError(
            "POWERSHELL_ERROR", (proc.stderr or proc.stdout).strip()[:400] or f"exit code {proc.returncode}"
        )
    return json.loads(proc.stdout)


# Evidence inventory

_CATEGORIES = {
    ".eml": "email_eml",
    ".evtx": "windows_evtx",
    ".csv": "tabular_log",
    ".tsv": "tabular_log",
    ".jsonl": "jsonl_log",
    ".json": "json_artifact",
    ".log": "text_log",
    ".txt": "text_log",
}


def catalog_evidence(root: Path, *, limit: int, offset: int, subfolder: str = "") -> Result:
    start = resolve_inside(root, subfolder) if subfolder else root
    if not start.is_dir():
        raise GuardError("INVALID_PATH", f"not a folder: {subfolder}")
    entries: list[dict[str, Any]] = []
    notes: list[str] = []

    def _allowed(path: Path) -> bool:
        if path.name.lower() in FORBIDDEN_NAMES | {".git", ".venv"} or Path(os.path.realpath(path)) != path:
            notes.append(f"Skipped restricted or linked path: {path.relative_to(root).as_posix()}")
            return False
        return True

    def _files() -> Iterator[Path]:
        for folder, dirnames, filenames in os.walk(start):
            dirnames[:] = [name for name in sorted(dirnames) if _allowed(Path(folder, name))]
            yield from (path for name in sorted(filenames) if _allowed(path := Path(folder, name)))

    files = _files()
    for path in islice(files, LIMITS["catalog_files"]):
        rel = path.relative_to(root).as_posix()
        try:
            stat = path.stat()
            sha256 = _hash_file(path) if stat.st_size <= LIMITS["catalog_hash_bytes"] else None
        except OSError:
            notes.append(f"Unreadable file skipped: {rel}")
            continue
        if sha256 is None:
            notes.append(f"Skipped SHA-256 for file over 100 MiB: {rel}")
        entries.append(
            {
                "path": rel,
                "category": _CATEGORIES.get(path.suffix.lower(), "other"),
                "size_bytes": stat.st_size,
                "modified_utc": _iso(datetime.fromtimestamp(stat.st_mtime, timezone.utc)),
                "sha256": sha256,
            }
        )
    truncated = next(files, None) is not None

    page, paging = _page(entries[offset:], offset, limit, len(entries))
    notes = notes[: LIMITS["listed_items"]]
    return Result(
        summary=f"Cataloged {len(entries)} file(s) under {subfolder or '.'} (returning {len(page)}).",
        data={
            "total_files": len(entries),
            "truncated": truncated,
            "counts_by_category": dict(Counter(entry["category"] for entry in entries)),
            **paging,
            "files": page,
            "notes": notes,
        },
        limitations=[
            "Links and restricted names (.env, .ssh, .git) are skipped during directory walks.",
            f"Directory walk stops at {LIMITS['catalog_files']} files; SHA-256 hashing skips files over 100 MiB.",
        ],
        source=start.relative_to(root).as_posix(),
        taint=scan_taint({"files": [entry["path"] for entry in page], "notes": notes}),
    )


# Email

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RECEIVED_FROM_RE = re.compile(r"(?i)\bfrom\s+([^\s();]+)")
_AUTH_MECH_RE = re.compile(r"\s*(spf|dkim|dmarc)(?:\s*/\s*\d+)?\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
_AUTH_RESULTS = frozenset(
    {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "bestguesspass", "policy"}
)
_PROGRAM_EXTS = frozenset({".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx"})
_RISKY_EXTS = _PROGRAM_EXTS | frozenset(
    ".js .jse .vbs .vbe .wsf .hta .bat .cmd .ps1 .lnk .msi .iso .img .vhd .vhdx .one .html .htm .svg .chm .url".split()
    + ".docm .dotm .xlsm .xlam .xltm .xll .pptm .ppam .jar".split()
)
_ANCHOR_RE = re.compile(r"<a\b([^<>]{0,2000})>", re.IGNORECASE)
_HREF_RE = re.compile(r"\bhref\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]*>")
_HOST_RE = re.compile(r"(?:https?://)?(?:[^/@\s]*@)?((?:[\w-]+\.)+[a-z]{2,})(?::\d+)?(?:[/?#]\S*)?")
_DOCUMENT_EXTS = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".csv", ".jpg", ".jpeg", ".png", ".zip"}
)


def _decode(data: bytes, charset: str | None) -> str:
    try:
        return data.decode(charset or "utf-8", errors="replace")
    except (LookupError, ValueError):
        return data.decode("latin-1")


def _header_text(raw: Any) -> str:
    try:
        chunks = email.header.decode_header(raw)
    except Exception:
        chunks = [(str(raw), None)]
    text = "".join(_decode(chunk, charset) if isinstance(chunk, bytes) else str(chunk) for chunk, charset in chunks)
    return re.sub(r"\s+", " ", text).strip()


def _header(msg: email.message.Message, name: str) -> str:
    return _header_text(msg.get(name, ""))


def _attachment_warning(filename: str, content: bytes, *, inside_zip: bool = False) -> str | None:
    *_, previous, last = ["", "", *(part.strip().lower() for part in PureWindowsPath(filename.rstrip(" .")).suffixes)]
    header = int.from_bytes(content[60:64], "little")
    if content[:2] == b"MZ" and content[header : header + 4] == b"PE\0\0" and last not in _PROGRAM_EXTS:
        return f"Windows program with {last or 'no'} extension"
    if last in _RISKY_EXTS and previous in _DOCUMENT_EXTS:
        return f"{last} file named like a {previous} document"
    if last in _RISKY_EXTS:
        return f"risky file type {last}"
    if content[:2] == b"PK" and not inside_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = list(islice(zf.namelist(), 1000))
        except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
            return "damaged zip structure"
        if any(name.lower().endswith("vbaproject.bin") for name in names):
            return "document with macros"
        inner = filter(None, (_attachment_warning(name, b"", inside_zip=True) for name in names))
        return next((f"zip contains {warning}" for warning in inner), None)
    return None


def _link_mismatches(text: str) -> list[dict[str, str]]:
    found = []
    for anchor in islice(_ANCHOR_RE.finditer(text), LIMITS["eml_links"]):
        label = re.split("</a", text[anchor.end() : anchor.end() + 500], maxsplit=1, flags=re.IGNORECASE)[0]
        href = _HREF_RE.search(anchor.group(1))
        shown = _HOST_RE.fullmatch(html.unescape(_TAG_RE.sub("", label)).strip().lower())
        actual = _HOST_RE.match(html.unescape(href.group(1)).strip().lower()) if href else None
        if not shown or not actual:
            continue
        if "/" not in shown.group(0) and PureWindowsPath(shown.group(0)).suffix in _DOCUMENT_EXTS:
            continue
        a, b = (f".{m.group(1).removeprefix('www.')}" for m in (shown, actual))
        if not a.endswith(b) and not b.endswith(a):
            found.append({"shown": a[1:], "actual": b[1:]})
    return found


def _domain(address: str) -> str:
    _, at, domain = email.utils.parseaddr(address)[1].rpartition("@")
    return domain.strip().lower() if at else ""


def _split_auth_header(raw: str) -> tuple[list[str], bool]:
    segments = [""]
    depth = 0
    quoted = False
    chars = iter(raw)
    for ch in chars:
        if ch == "\\" and (quoted or depth):
            next(chars, None)
        elif quoted:
            quoted = ch != '"'
        elif ch == "(":
            depth += 1
        elif depth:
            depth -= ch == ")"
        elif ch == '"':
            quoted = True
            segments[-1] += "?"
        elif ch == ";":
            segments.append("")
        else:
            segments[-1] += ch
    return segments, quoted or depth > 0


def _auth_results(msg: email.message.Message, notes: list[str]) -> dict[str, str | None]:
    parsed: list[tuple[str | None, list[str]]] = []
    for raw in msg.get_all("Authentication-Results", []):
        segments, malformed = _split_auth_header(re.sub(r"\s+", " ", str(raw)))
        if malformed:
            notes.append("Authentication-Results header has an unclosed quote or comment; text after it was ignored.")
        if _AUTH_MECH_RE.match(segments[0]):
            parsed.append((None, segments))
        elif segments[0].strip():
            parsed.append((segments[0].split()[0].lower(), segments[1:]))

    server = parsed[0][0] if parsed else None
    if parsed and server is None:
        notes.append("Topmost Authentication-Results header has no server ID, as Microsoft 365 writes it.")
    others = sorted({name or "(no server ID)" for name, _ in parsed if name != server})
    if others:
        notes.append(f"Ignored lower Authentication-Results headers from other server IDs: {', '.join(others)}")

    seen: dict[str, set[str]] = {"spf": set(), "dkim": set(), "dmarc": set()}
    for name, segments in parsed:
        for m in filter(None, map(_AUTH_MECH_RE.match, segments if name == server else [])):
            value = m.group(2).lower()
            seen[m.group(1).lower()].add(value if value in _AUTH_RESULTS else "Unrecognized")
    verdicts = {mech: "Conflicting" if len(found) > 1 else next(iter(found), "None") for mech, found in seen.items()}
    return {"authserv_id": server, **verdicts}


def inspect_eml(root: Path, *, path: str, max_body_chars: int) -> Result:
    target = resolve_evidence(root, path, max_bytes=LIMITS["eml_bytes"])
    raw = target.read_bytes()
    notes: list[str] = []
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.compat32)
        parts = list(islice(msg.walk(), LIMITS["eml_mime_parts"] + 1))
    except RecursionError as exc:
        raise GuardError("LIMIT_EXCEEDED", "MIME nesting is too deep") from exc
    if len(parts) > LIMITS["eml_mime_parts"]:
        parts.pop()
        notes.append(f"Stopped at {len(parts)} MIME parts.")

    names = ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Message-ID")
    headers: dict[str, str | None] = {name.lower().replace("-", "_"): _header(msg, name) for name in names}
    headers["date_raw"], headers["date_utc"] = _header(msg, "Date"), None
    if headers["date_raw"]:
        try:
            sent = email.utils.parsedate_to_datetime(headers["date_raw"])
            headers["date_utc"] = _iso(sent if sent.tzinfo else sent.replace(tzinfo=timezone.utc))
        except (ValueError, OverflowError):
            notes.append("Could not parse Date header into UTC timestamp.")

    auth = _auth_results(msg, notes)
    domains = {field: _domain(headers[field] or "") for field in ("from", "reply_to", "return_path")}
    received = _header_text(msg.get_all("Received", [""])[-1])
    relay = _RECEIVED_FROM_RE.search(received)
    oldest_received = (
        {
            "raw": received[:400],
            "from_host": relay.group(1) if relay else None,
            "ipv4_candidates": list(dict.fromkeys(_IPV4_RE.findall(received))),
        }
        if received
        else None
    )

    attachments: list[dict[str, Any]] = []
    embedded: list[dict[str, Any]] = []
    texts: list[str] = []
    previews: list[str] = []
    mismatches: list[dict[str, str]] = []
    for part in parts:
        ctype = part.get_content_type()
        if part.is_multipart():
            if ctype == "message/rfc822":
                embedded += [
                    {
                        "subject": _header(m, "Subject"),
                        "from": _header(m, "From"),
                        "authentication_results": _auth_results(m, notes),
                    }
                    for m in part.get_payload()
                ]
            continue
        content = part.get_payload(decode=True) or b""
        filename = _header_text(part.get_filename() or "")
        warning = _attachment_warning(filename, content)
        attached = part.get_content_disposition() == "attachment" or (
            filename and (warning or ctype not in ("text/plain", "text/html"))
        )
        if attached:
            attachments.append(
                {
                    "filename": filename or "(unnamed)",
                    "content_type": ctype,
                    "size_bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "warning": warning,
                }
            )
        if ctype in ("text/plain", "text/html", "image/svg+xml"):
            texts.append(_decode(content, part.get_content_charset()))
            mismatches += [m for m in _link_mismatches(texts[-1]) if m not in mismatches]
            if ctype == "text/plain" and not attached:
                previews.append(texts[-1])

    urls = list(dict.fromkeys(u for text in texts for m in _URL_RE.findall(text) if (u := m.rstrip(".,;)>'\"\\"))))
    body = "\n".join(previews).strip() or "".join(texts[:1]).strip()
    taint = scan_taint(
        {
            "headers": headers,
            "urls": urls,
            "attachments": [a["filename"] for a in attachments],
            "embedded_messages": embedded,
            "oldest_received": oldest_received,
            "analysis_notes": notes,
            "text_parts": [text[:100_000] for text in texts],
        }
    )
    warned = sum(a["warning"] is not None for a in attachments)
    cap = LIMITS["listed_items"]
    rel = target.relative_to(root).as_posix()
    return Result(
        summary=(
            f"Parsed {rel}: {len(urls)} URL(s), {len(attachments)} attachment(s), {warned} with warnings, {len(mismatches)} misleading link(s), "
            f"auth(spf={auth['spf']}, dkim={auth['dkim']}, dmarc={auth['dmarc']}), taint_flagged={taint['flagged']}."
        ),
        data={
            "headers": {name: _clip(value) if value else value for name, value in headers.items()},
            "authentication_results": auth,
            "sender_evidence": {
                **{f"{field}_domain": domain or None for field, domain in domains.items()},
                "reply_to_mismatch": bool(domains["from"] and domains["reply_to"])
                and domains["from"] != domains["reply_to"],
                "return_path_mismatch": bool(domains["from"] and domains["return_path"])
                and domains["from"] != domains["return_path"],
                "oldest_received": oldest_received,
            },
            "url_count": len(urls),
            "urls": [_clip(url) for url in urls[:cap]],
            "misleading_links": [{k: _clip(v) for k, v in m.items()} for m in mismatches[:cap]],
            "attachment_count": len(attachments),
            "attachment_warning_count": warned,
            "attachments": [{**a, "filename": _clip(a["filename"])} for a in attachments[:cap]],
            "embedded_message_count": len(embedded),
            "embedded_messages": [
                {**e, "subject": _clip(e["subject"]), "from": _clip(e["from"])} for e in embedded[:cap]
            ],
            "body_preview": body[:max_body_chars],
            "body_truncated": len(body) > max_body_chars,
            "mime_parts_inspected": len(parts),
            "analysis_notes": [_clip(note) for note in notes[:cap]],
        },
        limitations=[
            "SPF, DKIM and DMARC values are read from the topmost Authentication-Results server ID and not verified against DNS.",
            "The oldest Received header is investigative evidence and can be forged by upstream relays.",
            "Attachment SHA-256 hashes identify decoded bytes; they do not classify a file as safe or malicious.",
            f"Lists return the first {cap} items next to their total count; taint scanning covers all of them.",
            "URL extraction is lexical; HTML is never rendered and no network requests are made.",
        ],
        source=rel,
        sha256=hashlib.sha256(raw).hexdigest(),
        taint=taint,
    )


# Windows event logs

SYSMON_EVENT_IDS = (1, 3, 11, 22)
DEFAULT_EVENT_IDS = (
    *SYSMON_EVENT_IDS,
    1102,
    1116,
    4104,
    4624,
    4625,
    4648,
    4672,
    4688,
    4698,
    4720,
    4728,
    4732,
    4740,
    4768,
    4769,
    7045,
)
_LEAD_BY_ID = {
    1102: "audit_log_cleared",
    4625: "failed_logon",
    4648: "explicit_credentials_logon",
    4672: "special_privileges_assigned",
    4698: "scheduled_task_created",
    4720: "account_created",
    4728: "group_member_added",
    4732: "group_member_added",
    4740: "account_locked_out",
    7045: "service_installed",
}
# Only leads that point to one technique; the rest need more context.
_ATTACK = {
    "account_created": "T1136",
    "asrep_roasting_no_preauth": "T1558.004",
    "audit_log_cleared": "T1685.005",
    "group_member_added": "T1098.007",
    "kerberoasting_rc4_ticket": "T1558.003",
    "log_clear_command": "T1685.005",
    "office_spawned_interpreter": "T1204.002",
    "recovery_disabled": "T1490",
    "scheduled_task_created": "T1053.005",
    "service_installed": "T1543.003",
    "startup_folder_file": "T1547.001",
    "suspicious_scriptblock": "T1059.001",
    "system_binary_proxy": "T1218",
}


def _all_of(*parts: str) -> str:
    """Match when every part appears anywhere, in linear time."""
    return r"\A" + "".join(rf"(?=[\s\S]*?{part})" for part in parts)


_SUSP_CMD_RE = re.compile(
    r"(?i)-enc\b|-encodedcommand\b|frombase64string|invoke-expression|\biex\b|downloadstring|"
    + _all_of(r"\b(?:powershell|pwsh)\b", r"\s[-/]e(?:c|n\w*)?\s+[a-z0-9+/=]{8,}")
    + "|"
    + _all_of("certutil", "-urlcache")
)
_COMMAND_LEADS = {
    "suspicious_commandline": _SUSP_CMD_RE,
    "system_binary_proxy": re.compile(
        "(?i)"
        + _all_of(r"\bmshta\b", "(?:https?|javascript|vbscript):")
        + "|"
        + _all_of(r"\bregsvr32\b", r"(?:/i:\s*https?:|\bscrobj\b)")
        + "|"
        + _all_of(r"\brundll32\b", "javascript:")
    ),
    "recovery_disabled": re.compile(
        "(?i)"
        + _all_of(r"\bvssadmin\b", r"\b(?:delete|resize)\s+shadow")
        + "|"
        + _all_of(r"\bwmic\b", "shadowcopy", r"\bdelete\b")
        + "|"
        + _all_of(r"\bbcdedit\b", r"recoveryenabled\s+no\b")
        + "|"
        + _all_of(r"\bwbadmin\b", r"\bdelete\b")
    ),
    "log_clear_command": re.compile(r"(?i)\bwevtutil(?:\.exe)?[\"']?\s+(?:cl|clear-log)\b|\bclear-eventlog\b"),
}
_SUSP_SCRIPT_RE = re.compile(
    r"(?i)(?:amsiutils|amsiinitfailed|net\.webclient|downloadfile|reflection\.assembly\]::load|virtualalloc"
    r"|invoke-mimikatz|sekurlsa|minidumpwritedump|set-mppreference[^\r\n]*-disable|add-mppreference[^\r\n]*-exclusion)"
)
_OFFICE_RE = re.compile(r"(?i)(?:^|\\)(?:winword|excel|powerpnt|outlook|onenote|msaccess|mspub)\.exe$")
_INTERPRETER_RE = re.compile(
    r"(?i)(?:^|\\)(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$"
)
_STARTUP_RE = re.compile(r"(?i)\\start menu\\programs\\startup\\")
_DROP_RE = re.compile(
    r"(?i)\\(?:temp|downloads|users\\public)\\.*\.(?:exe|dll|scr|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk)$"
)


def detect_leads(event: dict[str, Any]) -> list[str]:
    event_id = event["event_id"]
    provider = event["provider"].lower()
    fields = {name.lower(): value for name, value in event["event_data"].items()}

    def field(name: str) -> str:
        return fields.get(name, "")

    if "sysmon" in provider:
        interpreter = bool(_INTERPRETER_RE.search(field("image")))
        startup = bool(_STARTUP_RE.search(field("targetfilename")))
        checks = {
            1: {
                **{lead: pattern.search(field("commandline")) for lead, pattern in _COMMAND_LEADS.items()},
                "office_spawned_interpreter": interpreter and _OFFICE_RE.search(field("parentimage")),
            },
            3: {"interpreter_public_connection": interpreter and classify_ip_scope(field("destinationip")) == "Public"},
            11: {
                "startup_folder_file": startup,
                "executable_dropped": not startup and _DROP_RE.search(field("targetfilename")),
            },
            22: {"interpreter_dns_query": interpreter},
        }.get(event_id, {})
        return [lead for lead, hit in checks.items() if hit]

    if event_id == 4688:
        return [lead for lead, pattern in _COMMAND_LEADS.items() if pattern.search(field("commandline"))]

    service = field("servicename").lower()
    script = field("scriptblocktext")
    checks = {
        1116: ("defender_detection", "defender" in provider),
        4104: (
            "suspicious_scriptblock",
            "powershell" in provider and (_SUSP_CMD_RE.search(script) or _SUSP_SCRIPT_RE.search(script)),
        ),
        4768: (
            "asrep_roasting_no_preauth",
            field("status") in ("0x0", "0")
            and field("preauthtype") == "0"
            and not field("targetusername").endswith("$"),
        ),
        4769: (
            "kerberoasting_rc4_ticket",
            field("ticketencryptiontype").lower() in ("0x17", "0x18")
            and service not in ("", "krbtgt")
            and not service.endswith("$"),
        ),
    }
    lead, hit = checks.get(event_id, (_LEAD_BY_ID.get(event_id), True))
    return [lead] if lead and hit else []


_EVTX_PS_SCRIPT = r"""
$identity = $env:BLUEWARD_ARG_IDENTITY
$limit = [int]$env:BLUEWARD_ARG_LIMIT
$offset = [int]$env:BLUEWARD_ARG_OFFSET
$budget = [int]$env:BLUEWARD_ARG_SCAN_SECONDS
$sysmonIds = @($env:BLUEWARD_ARG_SYSMON_IDS -split ',' | Where-Object { $_ } | ForEach-Object { [int]$_ })
$plainIdentity = $identity -and $identity -notmatch '[&<>''"]'

$xpath = '*'
if ($env:BLUEWARD_ARG_IDS) {
    $xpath = '*[System[(' + (($env:BLUEWARD_ARG_IDS -split ',' | ForEach-Object { "EventID=$([int]$_)" }) -join ' or ') + ')]]'
}
$query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
    $env:BLUEWARD_ARG_PATH, [System.Diagnostics.Eventing.Reader.PathType]::FilePath, $xpath)
$query.ReverseDirection = $true

function Test-Identity([string]$raw) {
    $start = $raw.IndexOf('<EventData')
    if ($start -lt 0) { $start = $raw.IndexOf('<UserData') }
    if ($start -lt 0) { return $false }
    if ($plainIdentity -and $raw.IndexOf($identity, $start, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    $text = [System.Net.WebUtility]::HtmlDecode(($raw.Substring($start) -replace '<[^>]*>', "`n"))
    return $text.IndexOf($identity, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
}

$total = 0
$partial = $false
$page = New-Object System.Collections.ArrayList
$clock = [System.Diagnostics.Stopwatch]::StartNew()
$reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
try {
    while ($null -ne ($ev = $reader.ReadEvent())) {
        if ($clock.Elapsed.TotalSeconds -gt $budget) {
            $ev.Dispose()
            $partial = $true
            break
        }
        if ($sysmonIds -contains $ev.Id -and $ev.ProviderName -notlike '*sysmon*') { $ev.Dispose(); continue }
        if ($identity -and -not (Test-Identity $ev.ToXml())) { $ev.Dispose(); continue }
        if ($total -ge $offset -and $page.Count -lt $limit) { [void]$page.Add($ev) } else { $ev.Dispose() }
        $total++
    }
} finally {
    $reader.Dispose()
}

$rows = @(foreach ($ev in $page) {
    try {
        $xml = [xml]$ev.ToXml()
        $fields = [ordered]@{}
        $index = 0
        foreach ($node in $xml.SelectNodes("/*/*[local-name()='EventData']/*[local-name()='Data'] | /*/*[local-name()='UserData']//*[not(*)]")) {
            $name = $node.GetAttribute('Name')
            if (-not $name) { $name = if ($node.get_LocalName() -eq 'Data') { "Data$index" } else { $node.get_LocalName() } }
            $fields[$name] = [string]$node.get_InnerText()
            $index++
        }
        $message = ''
        $level = ''
        try { $message = [string]$ev.FormatDescription() } catch {}
        try { $level = [string]$ev.LevelDisplayName } catch {}
        if ($message.Length -gt 800) { $message = $message.Substring(0, 800) }
        [ordered]@{
            record_id = $ev.RecordId
            event_id = [int]$ev.Id
            time_utc = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss+00:00') } else { $null }
            provider = [string]$ev.ProviderName
            level = $level
            computer = [string]$ev.MachineName
            event_data = $fields
            message = $message
        }
    } finally {
        $ev.Dispose()
    }
})

ConvertTo-Json -InputObject ([ordered]@{ total_matched = $total; partial = $partial; events = $rows }) -Depth 6 -Compress
"""


def inspect_evtx(
    root: Path,
    *,
    path: str,
    all_events: bool,
    limit: int,
    offset: int,
    event_ids: list[int] | None = None,
    identity: str = "",
) -> Result:
    target = resolve_evidence(root, path, max_bytes=LIMITS["evtx_bytes"])
    if target.suffix.lower() != ".evtx":
        raise GuardError("INVALID_PATH", "inspect_evtx requires a .evtx file")
    identity = identity.strip()
    defaults = not all_events and not event_ids
    ids = [] if all_events else event_ids or DEFAULT_EVENT_IDS
    found = _run_ps(
        _EVTX_PS_SCRIPT,
        {
            "PATH": target,
            "IDS": ",".join(map(str, ids)),
            "SYSMON_IDS": ",".join(map(str, SYSMON_EVENT_IDS)) if defaults else "",
            "SCAN_SECONDS": LIMITS["evtx_scan_seconds"],
            "IDENTITY": identity,
            "LIMIT": limit,
            "OFFSET": offset,
        },
    )

    events, total = found["events"], found["total_matched"]
    taint = scan_taint(events)
    for event in events:
        event["leads"] = detect_leads(event)
        event["event_data"] = {_clip(name): _clip(value) for name, value in event["event_data"].items()}
    events, paging = _page(events, offset, limit, total)
    leads = Counter(lead for event in events for lead in event["leads"])
    rel = target.relative_to(root).as_posix()
    return Result(
        summary=f"Read {rel}: {total} matching event(s) (returning {len(events)}), leads={leads.total()}.",
        data={
            "total_matched": total,
            "scan_partial": found["partial"],
            **paging,
            "event_ids_filter": list(ids) or None,
            "identity_filter": identity or None,
            "lead_counts": dict(leads),
            "attack_techniques": {lead: _ATTACK[lead] for lead in leads if lead in _ATTACK},
            "events": events,
        },
        limitations=[
            "Detected leads (for example RC4 0x17 Kerberos tickets or encoded command lines) are triage hints, not verdicts.",
            f"Scanning stops after {LIMITS['evtx_scan_seconds']} seconds; when scan_partial is true, older events were not read.",
            "Identity matching reads EventData and UserData values, not the rendered message.",
            "Event messages are truncated to 800 characters and EventData values to 500; leads and taint use the full EventData.",
            "Sysmon and PowerShell 4104 leads need that logging enabled on the source host.",
        ],
        source=rel,
        sha256=_hash_file(target),
        taint=taint,
    )


# Timeline

_TIME_KEYS = ("timestamp", "time_utc", "timecreated", "datetime", "utc", "time", "date", "fecha")
_SLASH_DATE_RE = re.compile(r"(?<![\d/])(\d{1,2})/(\d{1,2})/\d{4}(?!\d)")
_CLOCK_FORMATS = ("%H:%M:%S", "%H:%M:%S.%f", "%H:%M", "%I:%M:%S %p", "%I:%M %p")
_STAMP_RE = re.compile(
    r"\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|\d{1,2}/\d{1,2}/\d{4},? \d{1,2}:\d\d(?::\d\d)?(?:\s?[ap]\.?\s?m\b\.?)?",
    re.IGNORECASE,
)
_DATA_ROW_RE = re.compile(r"\d:\d\d|\d{4}-\d\d-\d\d|\b\d{10}(?:\d{3})?\b")
_EPOCH_RE = re.compile(r"\d{10}(?:\.\d+)?|\d{13}")


def _parse_time(raw: str, *, day_first: bool, epoch: bool) -> datetime | None:
    text = re.sub(r"\s+", " ", raw[:80]).strip()
    if _EPOCH_RE.fullmatch(text):
        seconds = float(text) / (1000 if len(text) == 13 and "." not in text else 1)
        return (
            datetime.fromtimestamp(seconds, timezone.utc) if epoch and 946_684_800 <= seconds <= 4_102_444_800 else None
        )
    if _SLASH_DATE_RE.match(text):
        text = re.sub(r"(?i)\s*([ap])\.?\s?m\.?$", r" \1m", text).replace(",", "")
        for clock in _CLOCK_FORMATS:
            try:
                return datetime.strptime(text, f"{'%d/%m' if day_first else '%m/%d'}/%Y {clock}").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue
        return None
    try:
        moment = datetime.fromisoformat(re.sub(r"^(\d{4})/(\d\d)/", r"\1-\2-", text))
        return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


def _row_time(row: dict[str, str], day_first: bool) -> datetime | None:
    hinted = [
        value
        for hint in _TIME_KEYS
        for key, value in row.items()
        if hint in key.lower() or key.lower() in ("ts", "epoch")
    ]
    parsed = (_parse_time(value, day_first=day_first, epoch=True) for value in hinted)
    fallback = (_parse_time(value, day_first=day_first, epoch=False) for value in row.values())
    return next(filter(None, parsed), None) or next(filter(None, fallback), None)


def _read_log(path: Path, rel: str, notes: list[str]) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    sample = raw[:4096]
    if sample.count(0) > len(sample) // 4:
        encoding = "utf-16-le" if sample[1::2].count(0) > sample[::2].count(0) else "utf-16-be"
        notes.append(f"{rel}: decoded as {encoding} without a byte order mark")
        return raw.decode(encoding, errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        notes.append(f"{rel}: not valid UTF-8; decoded as Windows-1252")
        return raw.decode("cp1252", errors="replace")


def _uses_day_first(text: str, rel: str, notes: list[str]) -> bool:
    pairs = {(int(first), int(second)) for first, second in _SLASH_DATE_RE.findall(text)}
    day_first = any(first > 12 for first, _ in pairs)
    month_first = any(second > 12 for _, second in pairs)
    if pairs and day_first == month_first:
        notes.append(f"{rel}: slash dates are ambiguous; read as month/day/year")
    return day_first and not month_first


def _rows(text: str, ext: str, rel: str, notes: list[str]) -> Iterator[tuple[int, dict[str, str]]]:
    if ext == ".jsonl":
        for number, line in enumerate(io.StringIO(text, newline=None), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                notes.append(f"{rel}:{number}: invalid JSON skipped")
                row = None
            fields = row.items() if isinstance(row, dict) else ()
            yield number, {key: "" if value is None else str(value) for key, value in fields}
        return
    first, second = [*text[:8192].splitlines(), "", ""][:2]
    delimiter = "\t" if ext == ".tsv" else max(",\t;|", key=first.count)
    has_header = not _DATA_ROW_RE.search(first)
    if ext in (".txt", ".log") and not (has_header and 0 < first.count(delimiter) <= second.count(delimiter)):
        for number, line in enumerate(io.StringIO(text, newline=None), start=1):
            if line.strip():
                stamp = _STAMP_RE.search(line)
                yield number, {"time": stamp.group(0) if stamp else "", "message": line.strip()}
        return
    names = (
        None
        if has_header
        else [f"column_{n}" for n in range(1, len(next(csv.reader([first], delimiter=delimiter))) + 1)]
    )
    reader = csv.DictReader(io.StringIO(text, newline=""), names, delimiter=delimiter, restkey="extra_columns")
    try:
        for number, row in enumerate(reader, start=2 if has_header else 1):
            yield (
                number,
                {str(key): " ".join(value) if isinstance(value, list) else value or "" for key, value in row.items()},
            )
    except csv.Error as exc:
        notes.append(f"{rel}: stopped after line {reader.line_num}: {exc}")


def _compile_term(term: str) -> re.Pattern[str]:
    right = r"(?![A-Za-z0-9_.])" if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", term) else r"(?![A-Za-z0-9_])"
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}{right}", re.IGNORECASE)


def build_timeline(
    root: Path, *, files: list[str], identity: str, limit: int, offset: int, aliases: list[str] | None = None
) -> Result:
    identity, aliases = identity.strip(), [alias.strip() for alias in aliases or [] if alias.strip()]
    if not identity:
        raise GuardError("INVALID_ARGUMENT", "identity must not be blank")
    terms = [(term.lower(), _compile_term(term)) for term in (identity, *aliases)]
    matched: list[tuple[datetime, dict[str, Any]]] = []
    notes: list[str] = []
    hashes: dict[str, str] = {}
    scanned = unparsed = 0

    for name in files:
        target = resolve_evidence(root, name, max_bytes=LIMITS["timeline_file_bytes"])
        rel, ext = target.relative_to(root).as_posix(), target.suffix.lower()
        if ext not in (".jsonl", ".csv", ".tsv", ".txt", ".log"):
            raise GuardError("INVALID_PATH", f"unsupported log extension for build_timeline: {rel}")
        hashes[rel] = _hash_file(target)
        text = _read_log(target, rel, notes)
        day_first = _uses_day_first(text, rel, notes)
        for line, row in islice(_rows(text, ext, rel, notes), LIMITS["timeline_rows"] - scanned):
            scanned += 1
            vals = tuple(row.values())
            term = next((label for label, rx in terms if any(rx.search(v) for v in vals)), None)
            if term is None:
                continue
            moment = _row_time(row, day_first)
            if moment is None:
                unparsed += 1
                notes.append(f"{rel}:{line}: matched identity but timestamp could not be parsed")
                continue
            fields = {key[:100]: value[:300] for key, value in islice(row.items(), LIMITS["listed_items"])}
            matched.append(
                (
                    moment,
                    {"time_utc": _iso(moment), "source": rel, "line": line, "matched_term": term, "fields": fields},
                )
            )

    truncated = scanned >= LIMITS["timeline_rows"]
    if truncated:
        notes.insert(0, f"Reached row limit ({LIMITS['timeline_rows']}); remaining rows skipped.")
    matched.sort(key=lambda pair: (pair[0], pair[1]["source"], pair[1]["line"]))
    previous = None
    for moment, event in matched:
        event["delta_seconds"] = round((moment - previous).total_seconds(), 3) if previous else None
        previous = moment

    page, paging = _page([event for _, event in matched[offset : offset + limit]], offset, limit, len(matched))
    notes = [_clip(note) for note in notes[:50]]
    return Result(
        summary=f"Correlated {len(matched)} timeline event(s) across {len(files)} file(s) for '{identity}' ({scanned} rows scanned).",
        data={
            "identity": identity,
            "aliases": aliases,
            "rows_scanned": scanned,
            "truncated": truncated,
            "total_matched": len(matched),
            "matched_without_timestamp": unparsed,
            **paging,
            "events": page,
            "notes": notes,
        },
        limitations=[
            "Timestamps without an explicit timezone offset are assumed to be UTC.",
            "Slash dates are read as month/day/year unless the file contains a day above 12 in first position.",
            f"Row scanning stops at {LIMITS['timeline_rows']} total rows and {LIMITS['timeline_file_bytes']} bytes per file.",
            "Identity matching uses case-insensitive token boundaries across log fields.",
        ],
        source=list(hashes),
        sha256=hashes,
        taint=scan_taint({"events": page, "notes": notes}),
    )


# Live network


def classify_ip_scope(addr: str) -> str:
    if not addr:
        return "Unknown"
    cleaned = addr.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return "Unknown"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "Unspecified"
    if ip.is_loopback:
        return "Loopback"
    if ip.is_link_local:
        return "LinkLocal"
    if ip.is_multicast:
        return "Multicast"
    if ip.is_private:
        return "Private"
    return "Public"


_SYMBOLIC_PORTS: dict[str, tuple[int, int]] = {
    "rpc": (49152, 65535),
    "rpcepmap": (135, 135),
    "iphttps": (443, 443),
    "teredo": (3544, 3544),
}


def port_matches(spec: Any, port: int) -> bool:
    for token in str(spec if not isinstance(spec, list) else ",".join(map(str, spec))).lower().split(","):
        cleaned = token.strip()
        if cleaned in _SYMBOLIC_PORTS:
            lo, hi = _SYMBOLIC_PORTS[cleaned]
            if lo <= port <= hi:
                return True
            continue
        low, _, high = cleaned.partition("-")
        if low == "any" or (low.isdigit() and (high or low).isdigit() and int(low) <= port <= int(high or low)):
            return True
    return False


_NET_PS_SCRIPT = r"""
$proto = $env:BLUEWARD_ARG_PROTO
$state = $env:BLUEWARD_ARG_STATE
$port = [int]$env:BLUEWARD_ARG_PORT

$select = @{ ErrorAction = 'SilentlyContinue' }
if ($port) { $select['LocalPort'] = $port }
$sockets = @()
if ($proto -ne 'UDP') {
    $byState = if ($state -eq 'All') { @{} } else { @{ State = $state } }
    $sockets += @(Get-NetTCPConnection @select @byState | Select-Object *, @{ n = 'Protocol'; e = { 'TCP' } })
}
if ($proto -ne 'TCP') {
    $sockets += @(Get-NetUDPEndpoint @select | Select-Object *, @{ n = 'Protocol'; e = { 'UDP' } })
}

$processes = @{}
Get-Process | ForEach-Object { $processes[[int]$_.Id] = $_ }
$signatures = @{}
$rows = @(foreach ($socket in ($sockets | Select-Object -First ([int]$env:BLUEWARD_ARG_LIMIT))) {
    $process = $processes[[int]$socket.OwningProcess]
    $path = $null
    try { $path = $process.Path } catch {}
    $isUnc = $path -and ($path.StartsWith('\\') -or $path.StartsWith('//'))
    if ($path -and -not $isUnc -and -not $signatures.ContainsKey($path)) {
        $signatures[$path] = try { Get-AuthenticodeSignature -LiteralPath $path } catch { $null }
    }
    $signature = if ($path -and -not $isUnc) { $signatures[$path] } else { $null }
    $tcp = $socket.Protocol -eq 'TCP'
    [ordered]@{
        protocol = $socket.Protocol
        state = if ($tcp) { [string]$socket.State } else { 'Bound' }
        local_address = [string]$socket.LocalAddress
        local_port = [int]$socket.LocalPort
        remote_address = if ($tcp) { [string]$socket.RemoteAddress } else { $null }
        remote_port = if ($tcp) { [int]$socket.RemotePort } else { $null }
        pid = [int]$socket.OwningProcess
        process = $process.ProcessName
        path = $path
        authenticode = if ($isUnc) { 'SkippedUNC' } elseif ($signature) { [string]$signature.Status } else { 'Unavailable' }
        signer = if ($signature.SignerCertificate) { [string]$signature.SignerCertificate.Subject } else { $null }
    }
})

$firewall = @(if ($env:BLUEWARD_ARG_FIREWALL -eq '1') {
    $activeProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
        switch ([string]$_.NetworkCategory) {
            'DomainAuthenticated' { 'Domain' }
            'Private' { 'Private' }
            'Public' { 'Public' }
        }
    } | Select-Object -Unique)
    $rules = @{}
    Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | ForEach-Object {
        $prof = [string]$_.Profile
        if ($activeProfiles.Count -gt 0 -and $prof -ne 'Any') {
            $matched = $false
            foreach ($ap in $activeProfiles) {
                if ($prof -match "\b$ap\b") { $matched = $true; break }
            }
            if (-not $matched) { return }
        }
        $rules[$_.Name] = $_
    }
    foreach ($filter in Get-NetFirewallPortFilter -ErrorAction SilentlyContinue) {
        $rule = $rules[$filter.InstanceID]
        if (-not $rule) { continue }
        [ordered]@{
            name = [string]$rule.DisplayName
            action = [string]$rule.Action
            profile = [string]$rule.Profile
            protocol = [string]$filter.Protocol
            local_port = $filter.LocalPort
        }
    }
})

ConvertTo-Json -InputObject ([ordered]@{ connections = $rows; firewall_rules = $firewall }) -Depth 5 -Compress
"""


def snapshot_network(
    *, protocol: str, state: str, include_firewall: bool, limit: int, port: int | None = None
) -> Result:
    with_firewall = include_firewall or port is not None
    found = _run_ps(
        _NET_PS_SCRIPT,
        {
            "PROTO": protocol,
            "STATE": state,
            "PORT": port or 0,
            "FIREWALL": int(with_firewall),
            "LIMIT": limit,
        },
    )
    connections = found["connections"]
    for conn in connections:
        conn["local_scope"] = classify_ip_scope(conn["local_address"])
        conn["remote_scope"] = classify_ip_scope(conn["remote_address"]) if conn["remote_address"] else None
    ports = {port} if port else {conn["local_port"] for conn in connections if conn["state"] == "Listen"}
    rules = [
        rule
        for rule in found["firewall_rules"]
        if (protocol == "All" or rule["protocol"].upper() in ("ANY", protocol))
        and any(port_matches(rule["local_port"], number) for number in ports)
    ][: LIMITS["listed_items"]]
    public = sum(conn["state"] == "Established" and conn["remote_scope"] == "Public" for conn in connections)
    unsigned = sum(conn["authenticode"] == "NotSigned" for conn in connections)
    return Result(
        summary=f"Captured {len(connections)} socket(s) (public_established={public}, unsigned={unsigned}, fw_rules={len(rules)}).",
        data={
            "protocol": protocol,
            "state": state,
            "port_filter": port,
            "counts": {
                "connections": len(connections),
                "public_established": public,
                "unsigned_processes": unsigned,
                "matching_inbound_firewall_rules": len(rules),
            },
            "connections": connections,
            "firewall_rules": rules,
        },
        limitations=[
            "Runs in the current Windows security context; paths and signatures of protected processes may show as Unavailable without administrator rights.",
            "Firewall correlation matches enabled inbound rules by port and protocol; address, interface and program filters are not evaluated.",
        ],
        source="windows:NetTCPIP+NetSecurity",
        taint=scan_taint({"connections": connections, "firewall_rules": rules}),
    )

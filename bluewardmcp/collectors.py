from __future__ import annotations

import concurrent.futures
import csv
import ctypes
import email
import email.header
import email.parser
import email.policy
import email.utils
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bluewardmcp.guard import (
    GuardError,
    digest,
    resolve_evidence,
    resolve_root,
    resolve_subdir,
    scan_taint,
    sha256_bytes,
    validate_private_ipv4,
)

LIMITS: dict[str, int] = {
    "eml_bytes": 52_428_800,
    "eml_mime_depth": 30,
    "eml_mime_parts": 10_000,
    "evtx_bytes": 209_715_200,
    "evtx_events_returned": 200,
    "timeline_file_bytes": 104_857_600,
    "timeline_rows": 200_000,
    "timeline_events_returned": 200,
    "catalog_files": 1_000,
    "catalog_hash_bytes": 104_857_600,
    "lan_ports": 64,
    "powershell_timeout_seconds": 25,
    "evtx_event_ids": 20,
    "evtx_scan_seconds": 15,
    "response_chars": 80_000,
    "listed_items": 100,
    "listed_chars": 500,
}

csv.field_size_limit(LIMITS["timeline_file_bytes"])

SYSMON_EVTX_IDS: tuple[int, ...] = (1, 3, 11, 22)

DEFAULT_EVTX_IDS: tuple[int, ...] = (
    *SYSMON_EVTX_IDS,
    1102,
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
    4768,
    4769,
    4776,
    7045,
)

DEFAULT_LAN_PORTS: tuple[int, ...] = (22, 80, 135, 139, 443, 445, 3389, 5985)

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RECEIVED_FROM_RE = re.compile(r"(?i)\bfrom\s+([^\s();]+)")
_AUTH_MECH_RE = re.compile(r"\s*(spf|dkim|dmarc)(?:\s*/\s*\d+)?\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
_VALID_AUTH_RESULTS = frozenset({
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "bestguesspass",
    "policy",
})
_SUSP_CMD_RE = re.compile(
    r"(?i)(?:-enc\b|-encodedcommand\b|frombase64string|invoke-expression|\biex\b|downloadstring|certutil[^\r\n]*-urlcache)"
)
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

_EXT_CATEGORY: dict[str, str] = {
    ".eml": "email_eml",
    ".evtx": "windows_evtx",
    ".csv": "tabular_log",
    ".tsv": "tabular_log",
    ".jsonl": "jsonl_log",
    ".json": "json_artifact",
    ".log": "text_log",
    ".txt": "text_log",
}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _fit_page(items: list[Any]) -> list[Any]:
    used = 0
    for index, item in enumerate(items):
        used += len(json.dumps(item))
        if index and used > LIMITS["response_chars"]:
            return items[:index]
    return items


def _next_offset(offset: int, returned: int, total: int) -> int | None:
    end = offset + returned
    return end if returned and end < total else None


def _clip(text: str) -> str:
    cap = LIMITS["listed_chars"]
    return text if len(text) <= cap else f"{text[:cap]}...(len={len(text)})"


def _run_ps(script: str, env_vars: dict[str, str] | None = None, timeout: int | None = None) -> Any:
    if sys.platform != "win32":
        raise GuardError("WINDOWS_REQUIRED", "this collector requires Windows PowerShell 5.1")
    child_env = os.environ.copy()
    if env_vars:
        for key, val in env_vars.items():
            child_env[f"BLUEWARD_ARG_{key}"] = str(val)
    full_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'Stop'; "
        + script
    )
    t_sec = timeout if timeout is not None else LIMITS["powershell_timeout_seconds"]
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                full_script,
            ],
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=t_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GuardError("TIMEOUT", f"PowerShell collector exceeded {t_sec}s timeout") from exc
    except OSError as exc:
        raise GuardError("POWERSHELL_UNAVAILABLE", f"could not execute powershell.exe: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise GuardError("POWERSHELL_ERROR", err[:400] or f"powershell exited with code {proc.returncode}")

    out = proc.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise GuardError("PARSE_ERROR", f"PowerShell output was not valid JSON: {exc}") from exc


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def catalog_evidence(
    root: Path,
    *,
    subfolder: str = "",
    limit: int = 50,
    offset: int = 0,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    if not isinstance(limit, int) or limit < 1 or limit > 200:
        raise GuardError("INVALID_ARGUMENT", "limit must be an integer between 1 and 200")
    if not isinstance(offset, int) or offset < 0:
        raise GuardError("INVALID_ARGUMENT", "offset must be a non-negative integer")

    root = resolve_root(root)
    target_dir = resolve_subdir(root, subfolder)
    entries: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    notes: list[str] = []
    truncated = False

    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dp = current / d
            if dp.is_symlink() or d.lower() in {".git", ".venv", ".ssh", ".aws", ".gnupg"}:
                notes.append(f"Skipped directory: {dp.relative_to(root).as_posix()}")
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fp = current / fname
            rel = fp.relative_to(root).as_posix()
            if fp.is_symlink() or fname.lower() in {".env", "id_rsa", "id_ed25519"}:
                notes.append(f"Skipped restricted or symlink file: {rel}")
                continue
            if len(entries) >= LIMITS["catalog_files"]:
                truncated = True
                notes.append(f"Reached catalog file limit ({LIMITS['catalog_files']}); remaining files omitted.")
                break
            try:
                st = fp.stat()
            except OSError:
                notes.append(f"Unreadable file skipped: {rel}")
                continue
            category = _EXT_CATEGORY.get(fp.suffix.lower(), "other")
            counts[category] = counts.get(category, 0) + 1
            file_hash: str | None = None
            if st.st_size <= LIMITS["catalog_hash_bytes"]:
                try:
                    file_hash = _hash_file(fp)
                except OSError:
                    notes.append(f"Could not hash file: {rel}")
            else:
                notes.append(f"Skipped SHA-256 for oversize file (>100 MiB): {rel}")
            modified_utc = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
            entries.append({
                "path": rel,
                "category": category,
                "size_bytes": st.st_size,
                "modified_utc": modified_utc,
                "sha256": file_hash,
            })
        if truncated:
            break

    page = _fit_page(entries[offset : offset + limit])
    shown_notes = notes[: LIMITS["listed_items"]]
    taint = scan_taint({"files": [e["path"] for e in page], "notes": shown_notes})
    data = {
        "total_files": len(entries),
        "truncated": truncated,
        "counts_by_category": counts,
        "offset": offset,
        "limit": limit,
        "next_offset": _next_offset(offset, len(page), len(entries)),
        "files": page,
        "notes": shown_notes,
    }
    summary = f"Cataloged {len(entries)} file(s) under {subfolder or '.'} (returning {len(page)})."
    limitations = [
        "Symbolic links and restricted dotfiles (.env, .ssh, .git) are skipped during directory walks.",
        f"Directory walk stops at {LIMITS['catalog_files']} files; SHA-256 hashing skips files over 100 MiB.",
    ]
    provenance = {
        "source": target_dir.relative_to(root).as_posix() if target_dir != root else ".",
        "sha256": None,
        "parameters_sha256": digest({"subfolder": subfolder, "limit": limit, "offset": offset}),
    }
    return data, summary, limitations, provenance, taint


def _decode_header_value(raw: str | None) -> str:
    if not raw:
        return ""
    try:
        parts = email.header.decode_header(raw)
    except Exception:
        return str(raw)
    rendered: list[str] = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            enc = (charset or "utf-8").strip()
            try:
                rendered.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                rendered.append(chunk.decode("latin-1", errors="replace"))
        else:
            rendered.append(str(chunk))
    return re.sub(r"\s+", " ", "".join(rendered)).strip()


def _extract_domain(header_val: str) -> str:
    _, addr = email.utils.parseaddr(header_val)
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(">")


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


def _parse_auth_results(raw_headers: list[str], notes: list[str]) -> dict[str, Any]:
    if not raw_headers:
        return {"authserv_id": None, "spf": "None", "dkim": "None", "dmarc": "None"}

    parsed_entries: list[tuple[str | None, list[str]]] = []
    for hdr in raw_headers:
        segments, malformed = _split_auth_header(re.sub(r"\s+", " ", str(hdr)))
        if malformed:
            notes.append("Authentication-Results header has an unclosed quote or comment; text after it was ignored.")
        if _AUTH_MECH_RE.match(segments[0]):
            parsed_entries.append((None, segments))
        elif segments[0].strip():
            parsed_entries.append((segments[0].split()[0].lower(), segments[1:]))

    if not parsed_entries:
        notes.append("Authentication-Results headers present but authserv-id could not be parsed.")
        return {"authserv_id": None, "spf": "Unrecognized", "dkim": "Unrecognized", "dmarc": "Unrecognized"}

    top_id = parsed_entries[0][0]
    if top_id is None:
        notes.append("Topmost Authentication-Results header has no server ID, as Microsoft 365 writes it.")
    other_ids = sorted({aid or "(no server ID)" for aid, _ in parsed_entries[1:] if aid != top_id})
    if other_ids:
        notes.append(f"Ignored lower Authentication-Results headers from other server IDs: {', '.join(other_ids)}")

    seen: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for aid, segments in parsed_entries:
        if aid != top_id:
            continue
        for segment in segments:
            m = _AUTH_MECH_RE.match(segment)
            if m:
                seen[m.group(1).lower()].append(m.group(2).lower())

    result: dict[str, Any] = {"authserv_id": top_id}
    for mech in ("spf", "dkim", "dmarc"):
        vals = seen[mech]
        if not vals:
            result[mech] = "None"
        else:
            normalized = [v if v in _VALID_AUTH_RESULTS else "Unrecognized" for v in vals]
            unique = set(normalized)
            if len(unique) > 1:
                result[mech] = "Conflicting"
            else:
                result[mech] = normalized[0]
    return result


def _parse_oldest_received(received_headers: list[str]) -> dict[str, Any] | None:
    if not received_headers:
        return None
    oldest = _decode_header_value(received_headers[-1])
    host_m = _RECEIVED_FROM_RE.search(oldest)
    ips = list(dict.fromkeys(_IPV4_RE.findall(oldest)))
    return {
        "raw": oldest[:400],
        "from_host": host_m.group(1) if host_m else None,
        "ipv4_candidates": ips,
    }


def _extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for m in _URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;)>'\"\\")
        if u:
            urls.append(u)
    return urls


def inspect_eml(
    root: Path,
    *,
    path: str,
    max_body_chars: int = 3000,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    if not isinstance(max_body_chars, int) or max_body_chars < 256 or max_body_chars > 10_000:
        raise GuardError("INVALID_ARGUMENT", "max_body_chars must be an integer between 256 and 10000")

    root = resolve_root(root)
    target = resolve_evidence(root, path, max_bytes=LIMITS["eml_bytes"])
    raw_bytes = target.read_bytes()
    file_sha = sha256_bytes(raw_bytes)
    msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw_bytes)

    notes: list[str] = []
    headers = {
        "from": _decode_header_value(msg.get("From")),
        "to": _decode_header_value(msg.get("To")),
        "cc": _decode_header_value(msg.get("Cc")),
        "reply_to": _decode_header_value(msg.get("Reply-To")),
        "return_path": _decode_header_value(msg.get("Return-Path")),
        "subject": _decode_header_value(msg.get("Subject")),
        "message_id": _decode_header_value(msg.get("Message-ID")),
        "date_raw": _decode_header_value(msg.get("Date")),
        "date_utc": None,
    }
    if headers["date_raw"]:
        try:
            dt = email.utils.parsedate_to_datetime(headers["date_raw"])
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            headers["date_utc"] = dt.astimezone(timezone.utc).isoformat(timespec="seconds")
        except Exception:
            notes.append("Could not parse Date header into UTC timestamp.")

    auth_results = _parse_auth_results(msg.get_all("Authentication-Results", []), notes)
    oldest_received = _parse_oldest_received(msg.get_all("Received", []))

    from_domain = _extract_domain(headers["from"])
    reply_domain = _extract_domain(headers["reply_to"])
    return_domain = _extract_domain(headers["return_path"])
    sender_evidence = {
        "from_domain": from_domain or None,
        "reply_to_domain": reply_domain or None,
        "return_path_domain": return_domain or None,
        "reply_to_mismatch": bool(from_domain and reply_domain and from_domain != reply_domain),
        "return_path_mismatch": bool(from_domain and return_domain and from_domain != return_domain),
        "oldest_received": oldest_received,
    }

    urls: list[str] = []
    seen_urls: set[str] = set()
    attachments: list[dict[str, Any]] = []
    embedded_messages: list[dict[str, Any]] = []
    raw_text_segments: list[str] = []
    plain_previews: list[str] = []
    part_count = 0
    limit_hit = False

    def _walk_part(part: email.message.Message, depth: int) -> None:
        nonlocal part_count, limit_hit
        if limit_hit:
            return
        part_count += 1
        if depth > LIMITS["eml_mime_depth"] or part_count > LIMITS["eml_mime_parts"]:
            limit_hit = True
            notes.append(
                f"Stopped MIME traversal at safety limit (depth={LIMITS['eml_mime_depth']}, parts={LIMITS['eml_mime_parts']})."
            )
            return

        ctype = (part.get_content_type() or "application/octet-stream").lower()
        disposition = (part.get_content_disposition() or "").lower()
        raw_filename = part.get_filename()
        filename = _decode_header_value(raw_filename) if raw_filename else None

        if ctype == "message/rfc822":
            payload = part.get_payload()
            children = payload if isinstance(payload, list) else ([payload] if isinstance(payload, email.message.Message) else [])
            for child in children:
                if isinstance(child, email.message.Message):
                    child_auth = _parse_auth_results(child.get_all("Authentication-Results", []), notes)
                    embedded_messages.append({
                        "subject": _decode_header_value(child.get("Subject")),
                        "from": _decode_header_value(child.get("From")),
                        "authentication_results": child_auth,
                    })
                    _walk_part(child, depth + 1)
            return

        if part.is_multipart():
            for sub in part.get_payload() or []:
                if isinstance(sub, email.message.Message):
                    _walk_part(sub, depth + 1)
            return

        try:
            decoded_bytes = part.get_payload(decode=True)
        except Exception:
            notes.append(f"Decode failed for MIME part {ctype}")
            decoded_bytes = None

        if decoded_bytes is None:
            raw_p = part.get_payload()
            decoded_bytes = raw_p.encode("latin-1", errors="replace") if isinstance(raw_p, str) else b""

        is_attachment = disposition == "attachment" or (filename is not None and ctype not in {"text/plain", "text/html"})
        if is_attachment:
            attachments.append({
                "filename": filename or "(unnamed)",
                "content_type": ctype,
                "size_bytes": len(decoded_bytes),
                "sha256": sha256_bytes(decoded_bytes),
            })

        if ctype in {"text/plain", "text/html", "image/svg+xml"}:
            charset = part.get_content_charset() or "utf-8"
            try:
                text = decoded_bytes.decode(charset, errors="replace")
            except LookupError:
                text = decoded_bytes.decode("latin-1", errors="replace")
            raw_text_segments.append(text[:100_000])
            for u in _extract_urls(text):
                if u not in seen_urls:
                    seen_urls.add(u)
                    urls.append(u)
            if ctype == "text/plain" and not is_attachment:
                plain_previews.append(text)

    _walk_part(msg, 0)

    joined_preview = "\n".join(plain_previews).strip()
    if not joined_preview and raw_text_segments:
        joined_preview = raw_text_segments[0].strip()
    body_truncated = len(joined_preview) > max_body_chars
    body_preview = joined_preview[:max_body_chars]

    taint_input = {
        "headers": headers,
        "urls": urls,
        "attachments": [a["filename"] for a in attachments],
        "embedded_messages": embedded_messages,
        "oldest_received": oldest_received,
        "analysis_notes": notes,
        "text_parts": raw_text_segments,
    }
    taint = scan_taint(taint_input)
    cap = LIMITS["listed_items"]

    data = {
        "headers": {k: _clip(v) if v else v for k, v in headers.items()},
        "authentication_results": auth_results,
        "sender_evidence": sender_evidence,
        "url_count": len(urls),
        "urls": [_clip(u) for u in urls[:cap]],
        "attachment_count": len(attachments),
        "attachments": [{**a, "filename": _clip(a["filename"])} for a in attachments[:cap]],
        "embedded_message_count": len(embedded_messages),
        "embedded_messages": [
            {**e, "subject": _clip(e["subject"]), "from": _clip(e["from"])} for e in embedded_messages[:cap]
        ],
        "body_preview": body_preview,
        "body_truncated": body_truncated,
        "mime_parts_inspected": part_count,
        "analysis_notes": [_clip(n) for n in notes[:cap]],
    }
    rel_path = target.relative_to(root).as_posix()
    summary = (
        f"Parsed {rel_path}: {len(urls)} URL(s), {len(attachments)} attachment(s), "
        f"auth(spf={auth_results['spf']}, dkim={auth_results['dkim']}, dmarc={auth_results['dmarc']}), "
        f"taint_flagged={taint['flagged']}."
    )
    limitations = [
        "SPF, DKIM and DMARC values are read from the topmost Authentication-Results server ID and not verified against DNS.",
        "The oldest Received header is investigative evidence and can be forged by upstream relays.",
        "Attachment SHA-256 hashes identify decoded bytes; they do not classify a file as safe or malicious.",
        f"Lists return the first {cap} items next to their total count; taint scanning covers all of them.",
        "URL extraction is lexical; HTML is never rendered and no network requests are made.",
    ]
    provenance = {
        "source": rel_path,
        "sha256": file_sha,
        "parameters_sha256": digest({"path": rel_path, "max_body_chars": max_body_chars}),
    }
    return data, summary, limitations, provenance, taint


def detect_evtx_leads(event: dict[str, Any]) -> list[str]:
    leads: list[str] = []
    eid = event.get("event_id")
    edata = event.get("event_data") if isinstance(event.get("event_data"), dict) else {}
    edata_lower = {str(k).lower(): str(v) for k, v in edata.items()}
    provider = str(event.get("provider", "")).lower()

    if "sysmon" in provider:
        image = edata_lower.get("image", "")
        interpreter = bool(_INTERPRETER_RE.search(image))
        if eid == 1:
            if _SUSP_CMD_RE.search(edata_lower.get("commandline", "")):
                leads.append("suspicious_commandline")
            if interpreter and _OFFICE_RE.search(edata_lower.get("parentimage", "")):
                leads.append("office_spawned_interpreter")
        elif eid == 3 and interpreter and classify_ip_scope(edata_lower.get("destinationip", "")) == "Public":
            leads.append("interpreter_public_connection")
        elif eid == 11:
            target = edata_lower.get("targetfilename", "")
            if _STARTUP_RE.search(target):
                leads.append("startup_folder_file")
            elif _DROP_RE.search(target):
                leads.append("executable_dropped")
        elif eid == 22 and interpreter:
            leads.append("interpreter_dns_query")
        return leads

    if eid == 4104 and "powershell" in provider:
        script = edata_lower.get("scriptblocktext", "")
        if _SUSP_CMD_RE.search(script) or _SUSP_SCRIPT_RE.search(script):
            leads.append("suspicious_scriptblock")
    elif eid == 4768:
        user = edata_lower.get("targetusername", "")
        granted = edata_lower.get("status", "").lower() in {"0x0", "0"}
        if granted and edata_lower.get("preauthtype", "") == "0" and not user.endswith("$"):
            leads.append("asrep_roasting_no_preauth")
    elif eid == 4769:
        enc = edata_lower.get("ticketencryptiontype", "").lower()
        svc = edata_lower.get("servicename", "")
        if enc in {"0x17", "0x18", "23", "24"} and svc and not svc.endswith("$") and svc.lower() != "krbtgt":
            leads.append("kerberoasting_rc4_ticket")
    elif eid == 4625:
        leads.append("failed_logon")
    elif eid == 4648:
        leads.append("explicit_credentials_logon")
    elif eid == 4672:
        leads.append("special_privileges_assigned")
    elif eid == 4688:
        cmdline = edata_lower.get("commandline", "") or str(event.get("message", ""))
        if _SUSP_CMD_RE.search(cmdline):
            leads.append("suspicious_commandline")
    elif eid in {4720, 4728, 4732}:
        leads.append("account_or_privileged_group_change")
    elif eid in {7045, 4698}:
        leads.append("persistence_created")
    elif eid == 1102:
        leads.append("audit_log_cleared")
    return leads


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
while ($null -ne ($ev = $reader.ReadEvent())) {
    if ($clock.Elapsed.TotalSeconds -gt $budget) {
        $partial = $true
        break
    }
    if ($sysmonIds -contains $ev.Id -and $ev.ProviderName -notlike '*sysmon*') { continue }
    if ($identity -and -not (Test-Identity $ev.ToXml())) { continue }
    if ($total -ge $offset -and $page.Count -lt $limit) { [void]$page.Add($ev) } else { $ev.Dispose() }
    $total++
}

$rows = @(foreach ($ev in $page) {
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
})

ConvertTo-Json -InputObject ([ordered]@{ total_matched = $total; partial = $partial; events = $rows }) -Depth 6 -Compress
"""


def inspect_evtx(
    root: Path,
    *,
    path: str,
    event_ids: list[int] | None = None,
    identity: str = "",
    all_events: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    if not isinstance(limit, int) or limit < 1 or limit > LIMITS["evtx_events_returned"]:
        raise GuardError("INVALID_ARGUMENT", f"limit must be between 1 and {LIMITS['evtx_events_returned']}")
    if not isinstance(offset, int) or offset < 0:
        raise GuardError("INVALID_ARGUMENT", "offset must be a non-negative integer")
    if not isinstance(identity, str):
        raise GuardError("INVALID_ARGUMENT", "identity must be a string")

    ids_to_use: list[int] = []
    if event_ids is not None:
        if not isinstance(event_ids, list) or len(event_ids) > LIMITS["evtx_event_ids"]:
            raise GuardError("INVALID_ARGUMENT", f"event_ids must be a list of at most {LIMITS['evtx_event_ids']} integers")
        for item in event_ids:
            if type(item) is not int or item < 1 or item > 65535:
                raise GuardError("INVALID_ARGUMENT", f"invalid event ID: {item!r}")
            ids_to_use.append(item)
    elif not all_events:
        ids_to_use = list(DEFAULT_EVTX_IDS)

    root = resolve_root(root)
    target = resolve_evidence(root, path, max_bytes=LIMITS["evtx_bytes"])
    if target.suffix.lower() != ".evtx":
        raise GuardError("INVALID_PATH", "inspect_evtx requires a .evtx file")
    file_sha = _hash_file(target)

    raw_result = _run_ps(
        _EVTX_PS_SCRIPT,
        {
            "PATH": str(target),
            "IDS": ",".join(str(i) for i in ids_to_use),
            "SYSMON_IDS": ",".join(str(i) for i in SYSMON_EVTX_IDS) if event_ids is None and not all_events else "",
            "SCAN_SECONDS": str(LIMITS["evtx_scan_seconds"]),
            "IDENTITY": identity.strip(),
            "LIMIT": str(limit),
            "OFFSET": str(offset),
        },
    )
    if not isinstance(raw_result, dict):
        raw_result = {"total_matched": 0, "events": []}

    events = _as_list(raw_result.get("events"))
    for ev in events:
        if isinstance(ev, dict):
            ev["leads"] = detect_evtx_leads(ev)
    taint = scan_taint(events)
    for ev in events:
        if isinstance(ev, dict) and isinstance(ev.get("event_data"), dict):
            ev["event_data"] = {_clip(str(k)): _clip(str(v)) for k, v in ev["event_data"].items()}
    events = _fit_page(events)
    lead_counts: dict[str, int] = {}
    for ev in events:
        for lead in ev.get("leads", []) if isinstance(ev, dict) else []:
            lead_counts[lead] = lead_counts.get(lead, 0) + 1
    rel_path = target.relative_to(root).as_posix()
    total = int(raw_result.get("total_matched", len(events)))
    data = {
        "total_matched": total,
        "scan_partial": bool(raw_result.get("partial")),
        "offset": offset,
        "limit": limit,
        "next_offset": _next_offset(offset, len(events), total),
        "event_ids_filter": None if all_events else ids_to_use,
        "identity_filter": identity.strip() or None,
        "lead_counts": lead_counts,
        "events": events,
    }
    summary = f"Read {rel_path}: {total} matching event(s) (returning {len(events)}), leads={sum(lead_counts.values())}."
    limitations = [
        "Reads exported offline .evtx files with the Windows event log reader without modifying the file.",
        "Detected leads (for example RC4 0x17 Kerberos tickets or encoded command lines) are triage hints, not verdicts.",
        f"Scanning stops after {LIMITS['evtx_scan_seconds']} seconds; when scan_partial is true, older events were not read.",
        "Identity matching reads EventData and UserData values, not the rendered message.",
        "Event messages are truncated to 800 characters and EventData values to 500; leads and taint use the full EventData.",
        "Sysmon and PowerShell 4104 leads need that logging enabled on the source host.",
    ]
    provenance = {
        "source": rel_path,
        "sha256": file_sha,
        "parameters_sha256": digest({
            "path": rel_path,
            "event_ids": ids_to_use if not all_events else None,
            "all_events": all_events,
            "identity": identity.strip(),
            "limit": limit,
            "offset": offset,
        }),
    }
    return data, summary, limitations, provenance, taint


_TS_KEY_HINTS = ("timestamp", "time_utc", "timecreated", "datetime", "utc", "@timestamp", "time", "date", "fecha")
_TS_KEYS_EXACT = frozenset({"ts", "epoch"})
_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
)
_SLASH_DATE_RE = re.compile(r"(?<![\d/])(\d{1,2})/(\d{1,2})/\d{4}(?!\d)")
_CLOCK_FORMATS = ("%H:%M:%S", "%H:%M:%S.%f", "%H:%M", "%I:%M:%S %p", "%I:%M %p")
_EPOCH_RE = re.compile(r"\d{10}(?:\.\d+)?|\d{13}")


def _parse_epoch(value: float) -> tuple[float, str] | None:
    seconds = value / 1000.0 if value > 100_000_000_000 else value
    if not 946_684_800 <= seconds <= 4_102_444_800:
        return None
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return dt.timestamp(), dt.isoformat(timespec="seconds")


def _parse_timestamp_utc(raw: Any, *, day_first: bool = False, epoch: bool = True) -> tuple[float, str] | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return _parse_epoch(raw) if epoch else None
    text = re.sub(r"\s+", " ", str(raw)).strip()
    if not text or len(text) > 64:
        return None
    if _EPOCH_RE.fullmatch(text):
        return _parse_epoch(float(text)) if epoch else None
    try:
        iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        dt = datetime.fromisoformat(iso_text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.timestamp(), dt_utc.isoformat(timespec="seconds")
    except (ValueError, OverflowError):
        pass
    formats = _TS_FORMATS
    if _SLASH_DATE_RE.match(text):
        text = re.sub(r"(?i)\s*([ap])\.?\s?m\.?$", r" \1m", text).replace(",", "")
        date_format = "%d/%m/%Y" if day_first else "%m/%d/%Y"
        formats = tuple(f"{date_format} {clock}" for clock in _CLOCK_FORMATS)
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp(), dt.isoformat(timespec="seconds")
        except ValueError:
            continue
    return None


def _read_log_text(path: Path, rel: str, notes: list[str]) -> str:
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
    pairs = {(int(m.group(1)), int(m.group(2))) for m in _SLASH_DATE_RE.finditer(text)}
    day_first = any(first > 12 for first, _ in pairs)
    month_first = any(second > 12 for _, second in pairs)
    if pairs and day_first == month_first:
        notes.append(f"{rel}: slash dates are ambiguous; read as month/day/year")
    return day_first and not month_first


def _detect_delimiter(sample: str) -> str:
    first_line = sample.splitlines()[0] if sample.splitlines() else sample
    counts = {d: first_line.count(d) for d in (",", "\t", ";", "|")}
    best = max(counts, key=lambda k: counts[k])
    return best if counts[best] > 0 else ","


def _find_row_timestamp(row: dict[str, Any], day_first: bool) -> tuple[float, str] | None:
    for hint in _TS_KEY_HINTS:
        for k, v in row.items():
            if hint in k.lower() or k.lower() in _TS_KEYS_EXACT:
                parsed = _parse_timestamp_utc(v, day_first=day_first)
                if parsed is not None:
                    return parsed
    for v in row.values():
        parsed = _parse_timestamp_utc(v, day_first=day_first, epoch=False)
        if parsed is not None:
            return parsed
    return None


def _iter_rows(text: str, ext: str, rel: str, notes: list[str]) -> Iterator[tuple[int, dict[str, str] | None]]:
    if ext == ".jsonl":
        for lineno, line in enumerate(io.StringIO(text, newline=None), start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                notes.append(f"{rel}:{lineno}: invalid JSON skipped")
                obj = None
            yield lineno, {str(k): "" if v is None else str(v) for k, v in obj.items()} if isinstance(obj, dict) else None
        return
    delimiter = "\t" if ext == ".tsv" else _detect_delimiter(text[:4096])
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter, restkey="extra_columns")
    try:
        for lineno, row in enumerate(reader, start=2):
            yield lineno, {
                str(k): " ".join(v) if isinstance(v, list) else v or "" for k, v in row.items()
            }
    except csv.Error as exc:
        notes.append(f"{rel}: stopped after line {reader.line_num}: {exc}")


def build_timeline(
    root: Path,
    *,
    files: list[str],
    identity: str,
    aliases: list[str] | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    if not isinstance(files, list) or not files or len(files) > 25:
        raise GuardError("INVALID_ARGUMENT", "files must be a list of 1 to 25 relative paths")
    if not isinstance(identity, str) or not identity.strip():
        raise GuardError("INVALID_ARGUMENT", "identity must be a nonempty string")
    if not isinstance(limit, int) or limit < 1 or limit > LIMITS["timeline_events_returned"]:
        raise GuardError("INVALID_ARGUMENT", f"limit must be between 1 and {LIMITS['timeline_events_returned']}")
    if not isinstance(offset, int) or offset < 0:
        raise GuardError("INVALID_ARGUMENT", "offset must be a non-negative integer")

    alias_list: list[str] = []
    if aliases is not None:
        if not isinstance(aliases, list) or len(aliases) > 25:
            raise GuardError("INVALID_ARGUMENT", "aliases must be a list of at most 25 strings")
        alias_list = [str(a).strip() for a in aliases if str(a).strip()]

    terms = [identity.strip().lower(), *[a.lower() for a in alias_list]]
    terms = list(dict.fromkeys(terms))

    matched_rows: list[tuple[float, dict[str, Any]]] = []
    scanned_rows = 0
    unparsed = 0
    truncated = False
    notes: list[str] = []
    source_hashes: dict[str, str] = {}

    root = resolve_root(root)
    for rel_input in files:
        target = resolve_evidence(root, rel_input, max_bytes=LIMITS["timeline_file_bytes"])
        rel = target.relative_to(root).as_posix()
        source_hashes[rel] = _hash_file(target)
        ext = target.suffix.lower()

        if ext not in {".jsonl", ".csv", ".tsv", ".txt"}:
            raise GuardError("INVALID_PATH", f"unsupported log extension for build_timeline: {rel}")
        text = _read_log_text(target, rel, notes)
        day_first = _uses_day_first(text, rel, notes)
        for lineno, row in _iter_rows(text, ext, rel, notes):
            if scanned_rows >= LIMITS["timeline_rows"]:
                truncated = True
                notes.append(f"Reached row limit ({LIMITS['timeline_rows']}); remaining rows skipped.")
                break
            scanned_rows += 1
            if row is None:
                continue
            values = [v.lower() for v in row.values()]
            matched_term = next((t for t in terms if any(t in v for v in values)), None)
            if matched_term is None:
                continue
            ts = _find_row_timestamp(row, day_first)
            if ts is None:
                unparsed += 1
                notes.append(f"{rel}:{lineno}: matched identity but timestamp could not be parsed")
                continue
            matched_rows.append((
                ts[0],
                {
                    "time_utc": ts[1],
                    "source": rel,
                    "line": lineno,
                    "matched_term": matched_term,
                    "fields": {k[:100]: v[:300] for k, v in list(row.items())[: LIMITS["listed_items"]]},
                },
            ))

        if truncated:
            break

    matched_rows.sort(key=lambda pair: (pair[0], pair[1]["source"], pair[1]["line"]))
    timeline_events: list[dict[str, Any]] = []
    prev_epoch: float | None = None
    for epoch, rec in matched_rows:
        rec["delta_seconds"] = None if prev_epoch is None else round(epoch - prev_epoch, 3)
        prev_epoch = epoch
        timeline_events.append(rec)

    page = _fit_page(timeline_events[offset : offset + limit])
    shown_notes = [_clip(n) for n in notes[:50]]
    taint = scan_taint({"events": page, "notes": shown_notes})
    data = {
        "identity": identity.strip(),
        "aliases": alias_list,
        "rows_scanned": scanned_rows,
        "truncated": truncated,
        "total_matched": len(timeline_events),
        "matched_without_timestamp": unparsed,
        "offset": offset,
        "limit": limit,
        "next_offset": _next_offset(offset, len(page), len(timeline_events)),
        "events": page,
        "notes": shown_notes,
    }
    summary = (
        f"Correlated {len(timeline_events)} timeline event(s) across {len(files)} file(s) "
        f"for '{identity.strip()}' ({scanned_rows} rows scanned)."
    )
    limitations = [
        "Timestamps without an explicit timezone offset are assumed to be UTC.",
        "Slash dates are read as month/day/year unless the file contains a day above 12 in first position.",
        f"Row scanning stops at {LIMITS['timeline_rows']} total rows and {LIMITS['timeline_file_bytes']} bytes per file.",
        "Identity matching is case-insensitive substring matching across log fields.",
    ]
    provenance = {
        "source": list(source_hashes.keys()),
        "sha256": source_hashes,
        "parameters_sha256": digest({
            "files": files,
            "identity": identity.strip(),
            "aliases": alias_list,
            "limit": limit,
            "offset": offset,
        }),
    }
    return data, summary, limitations, provenance, taint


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


def port_matches_spec(values: Any, target_port: int) -> bool:
    if values is None:
        return False
    items = values if isinstance(values, list) else [values]
    for raw in items:
        for part in str(raw).split(","):
            token = part.strip()
            if not token:
                continue
            if token.lower() == "any":
                return True
            if "-" in token:
                lo_s, _, hi_s = token.partition("-")
                if lo_s.isdigit() and hi_s.isdigit() and int(lo_s) <= target_port <= int(hi_s):
                    return True
            elif token.isdigit() and int(token) == target_port:
                return True
    return False


_NET_PS_SCRIPT = r"""
$proto = $env:BLUEWARD_ARG_PROTO
$state = $env:BLUEWARD_ARG_STATE
$portFilter = if ($env:BLUEWARD_ARG_PORT) { [int]$env:BLUEWARD_ARG_PORT } else { 0 }
$incFw = ($env:BLUEWARD_ARG_FW -eq '1')
$limit = [int]$env:BLUEWARD_ARG_LIMIT

$procCache = @{}
$sigCache = @{}

function Resolve-ProcInfo([int]$pidNum) {
    if ($procCache.ContainsKey($pidNum)) { return $procCache[$pidNum] }
    $info = [ordered]@{ name = $null; path = $null; signature = 'Unavailable'; signer = $null }
    try {
        $p = Get-Process -Id $pidNum -ErrorAction Stop
        $info.name = $p.ProcessName
        try {
            $exe = $p.Path
            if ($exe) {
                $info.path = $exe
                if ($sigCache.ContainsKey($exe)) {
                    $info.signature = $sigCache[$exe].status
                    $info.signer = $sigCache[$exe].signer
                } else {
                    try {
                        $sig = Get-AuthenticodeSignature -FilePath $exe -ErrorAction Stop
                        $st = [string]$sig.Status
                        $sub = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }
                        $sigCache[$exe] = @{ status = $st; signer = $sub }
                        $info.signature = $st
                        $info.signer = $sub
                    } catch {
                        $sigCache[$exe] = @{ status = 'Unavailable'; signer = $null }
                    }
                }
            }
        } catch {}
    } catch {}
    $procCache[$pidNum] = $info
    return $info
}

$rows = New-Object System.Collections.ArrayList

if ($proto -eq 'TCP' -or $proto -eq 'All') {
    $tcpParams = @{}
    if ($state -ne 'All') { $tcpParams['State'] = $state }
    if ($portFilter -gt 0) { $tcpParams['LocalPort'] = $portFilter }
    $conns = @(Get-NetTCPConnection @tcpParams -ErrorAction SilentlyContinue)
    foreach ($c in $conns) {
        if ($rows.Count -ge $limit) { break }
        $pi = Resolve-ProcInfo ([int]$c.OwningProcess)
        [void]$rows.Add([ordered]@{
            protocol = 'TCP'
            state = [string]$c.State
            local_address = [string]$c.LocalAddress
            local_port = [int]$c.LocalPort
            remote_address = [string]$c.RemoteAddress
            remote_port = [int]$c.RemotePort
            pid = [int]$c.OwningProcess
            process = $pi.name
            path = $pi.path
            authenticode = $pi.signature
            signer = $pi.signer
        })
    }
}

if (($proto -eq 'UDP' -or $proto -eq 'All') -and $rows.Count -lt $limit) {
    $udpParams = @{}
    if ($portFilter -gt 0) { $udpParams['LocalPort'] = $portFilter }
    $udps = @(Get-NetUDPEndpoint @udpParams -ErrorAction SilentlyContinue)
    foreach ($u in $udps) {
        if ($rows.Count -ge $limit) { break }
        $pi = Resolve-ProcInfo ([int]$u.OwningProcess)
        [void]$rows.Add([ordered]@{
            protocol = 'UDP'
            state = 'Bound'
            local_address = [string]$u.LocalAddress
            local_port = [int]$u.LocalPort
            remote_address = $null
            remote_port = $null
            pid = [int]$u.OwningProcess
            process = $pi.name
            path = $pi.path
            authenticode = $pi.signature
            signer = $pi.signer
        })
    }
}

$fwRules = @()
if ($incFw) {
    $rulesMap = @{}
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue)) {
        $rulesMap[$r.Name] = $r
    }
    foreach ($pf in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) {
        if (-not $rulesMap.ContainsKey($pf.InstanceID)) { continue }
        $r = $rulesMap[$pf.InstanceID]
        $fwRules += [ordered]@{
            name = [string]$r.DisplayName
            action = [string]$r.Action
            profile = [string]$r.Profile
            protocol = [string]$pf.Protocol
            local_port = $pf.LocalPort
        }
    }
}

$out = [ordered]@{
    connections = $rows
    firewall_rules = $fwRules
}
ConvertTo-Json -InputObject $out -Depth 5 -Compress
"""


def snapshot_network(
    *,
    port: int | None = None,
    protocol: str = "TCP",
    state: str = "All",
    include_firewall: bool = False,
    limit: int = 100,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    if port is not None and (type(port) is not int or port < 1 or port > 65535):
        raise GuardError("INVALID_ARGUMENT", "port must be an integer between 1 and 65535")
    if protocol not in {"TCP", "UDP", "All"}:
        raise GuardError("INVALID_ARGUMENT", "protocol must be TCP, UDP, or All")
    if state not in {"Established", "Listen", "All"}:
        raise GuardError("INVALID_ARGUMENT", "state must be Established, Listen, or All")
    if not isinstance(limit, int) or limit < 1 or limit > 300:
        raise GuardError("INVALID_ARGUMENT", "limit must be an integer between 1 and 300")

    query_fw = bool(include_firewall or port is not None)
    raw = _run_ps(
        _NET_PS_SCRIPT,
        {
            "PROTO": protocol,
            "STATE": state,
            "PORT": str(port) if port is not None else "",
            "FW": "1" if query_fw else "0",
            "LIMIT": str(limit),
        },
    )
    if not isinstance(raw, dict):
        raw = {"connections": [], "firewall_rules": []}

    connections = _as_list(raw.get("connections"))
    public_established = 0
    unsigned_count = 0
    listening_ports: set[int] = set()
    for conn in connections:
        if not isinstance(conn, dict):
            continue
        conn["local_scope"] = classify_ip_scope(str(conn.get("local_address") or ""))
        conn["remote_scope"] = classify_ip_scope(str(conn.get("remote_address") or "")) if conn.get("remote_address") else None
        if conn.get("state") == "Established" and conn["remote_scope"] == "Public":
            public_established += 1
        if conn.get("state") == "Listen" and isinstance(conn.get("local_port"), int):
            listening_ports.add(conn["local_port"])
        if conn.get("authenticode") == "NotSigned":
            unsigned_count += 1

    matched_fw: list[dict[str, Any]] = []
    if query_fw:
        all_fw = _as_list(raw.get("firewall_rules"))
        target_ports = {port} if port is not None else listening_ports
        for rule in all_fw:
            if not isinstance(rule, dict):
                continue
            rproto = str(rule.get("protocol", "Any")).upper()
            if protocol != "All" and rproto not in {"ANY", protocol.upper()}:
                continue
            if not target_ports:
                continue
            if any(port_matches_spec(rule.get("local_port"), p) for p in target_ports):
                matched_fw.append(rule)
                if len(matched_fw) >= 100:
                    break

    data = {
        "protocol": protocol,
        "state": state,
        "port_filter": port,
        "counts": {
            "connections": len(connections),
            "public_established": public_established,
            "unsigned_processes": unsigned_count,
            "matching_inbound_firewall_rules": len(matched_fw),
        },
        "connections": connections,
        "firewall_rules": matched_fw,
    }
    summary = (
        f"Captured {len(connections)} socket(s) "
        f"(public_established={public_established}, unsigned={unsigned_count}, fw_rules={len(matched_fw)})."
    )
    limitations = [
        "Runs in the current Windows security context; executable paths and signatures for protected or elevated processes may show as Unavailable without administrator rights.",
        "Firewall correlation lists enabled inbound candidate rules matching port and protocol; address, interface, and program filters are not evaluated.",
    ]
    provenance = {
        "source": "windows:NetTCPIP+NetSecurity",
        "sha256": None,
        "parameters_sha256": digest({
            "port": port,
            "protocol": protocol,
            "state": state,
            "include_firewall": include_firewall,
            "limit": limit,
        }),
    }
    return data, summary, limitations, provenance, scan_taint({"connections": connections, "firewall_rules": matched_fw})


def _send_arp_windows(ipv4: str) -> tuple[str | None, float | None, str]:
    if ipaddress.IPv4Address(ipv4).is_loopback:
        return None, None, "loopback"
    if sys.platform != "win32":
        return None, None, "unsupported_os"
    try:
        dest_ip = struct.unpack("=I", socket.inet_aton(ipv4))[0]
        mac_buf = (ctypes.c_ubyte * 6)()
        mac_len = ctypes.c_ulong(6)
        t0 = time.perf_counter()
        rc = ctypes.windll.iphlpapi.SendARP(ctypes.c_ulong(dest_ip), ctypes.c_ulong(0), ctypes.byref(mac_buf), ctypes.byref(mac_len))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if rc == 0 and mac_len.value == 6:
            mac = ":".join(f"{b:02x}" for b in mac_buf)
            return mac, elapsed_ms, "resolved"
        return None, elapsed_ms, f"unresolved_win32_{rc}"
    except OSError as exc:
        return None, None, f"error:{exc}"


def _probe_tcp_port(ipv4: str, port: int, timeout_sec: float) -> dict[str, Any]:
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        err = sock.connect_ex((ipv4, port))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if err == 0:
            state = "open"
        elif err in {10060, 110}:
            state = "timeout"
        else:
            state = "closed"
        return {"port": port, "state": state, "latency_ms": elapsed_ms}
    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"port": port, "state": "timeout", "latency_ms": elapsed_ms}
    except OSError:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"port": port, "state": "closed", "latency_ms": elapsed_ms}
    finally:
        sock.close()


def probe_lan(
    *,
    target_ip: str,
    ports: list[int] | None = None,
    timeout_ms: int = 1000,
) -> tuple[dict[str, Any], str, list[str], dict[str, Any], dict[str, Any] | None]:
    ipv4 = validate_private_ipv4(target_ip)
    if not isinstance(timeout_ms, int) or timeout_ms < 100 or timeout_ms > 5000:
        raise GuardError("INVALID_ARGUMENT", "timeout_ms must be an integer between 100 and 5000")

    if ports is None:
        port_list = list(DEFAULT_LAN_PORTS)
    else:
        if not isinstance(ports, list) or not ports or len(ports) > LIMITS["lan_ports"]:
            raise GuardError("INVALID_ARGUMENT", f"ports must be a list of 1 to {LIMITS['lan_ports']} integers")
        port_list = []
        seen: set[int] = set()
        for p in ports:
            if type(p) is not int or p < 1 or p > 65535:
                raise GuardError("INVALID_ARGUMENT", f"invalid port: {p!r}")
            if p not in seen:
                seen.add(p)
                port_list.append(p)

    mac, arp_ms, arp_status = _send_arp_windows(ipv4)
    timeout_sec = timeout_ms / 1000.0
    workers = min(32, len(port_list))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: _probe_tcp_port(ipv4, p, timeout_sec), port_list))

    open_ports = [r["port"] for r in results if r["state"] == "open"]
    data = {
        "target_ip": ipv4,
        "scope": classify_ip_scope(ipv4),
        "arp_status": arp_status,
        "mac": mac,
        "arp_resolve_ms": arp_ms,
        "open_ports": open_ports,
        "probes": results,
    }
    summary = f"Probed {ipv4} (arp={arp_status}): {len(open_ports)}/{len(results)} TCP port(s) open."
    limitations = [
        "Restricted to RFC1918 private, IPv4 link-local, and loopback addresses; public targets are blocked.",
        "ARP is unauthenticated and may return a cached entry from the local Windows ARP table.",
        "SendARP resolves MAC addresses only on the local broadcast subnet.",
    ]
    provenance = {
        "source": f"lan:{ipv4}",
        "sha256": None,
        "parameters_sha256": digest({"target_ip": ipv4, "ports": port_list, "timeout_ms": timeout_ms}),
    }
    return data, summary, limitations, provenance, {"flagged": False, "findings": []}

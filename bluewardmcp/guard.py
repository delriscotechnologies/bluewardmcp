from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

try:
    import msvcrt
except ImportError:
    import fcntl

GENESIS_HASH = "0" * 64
MAX_TAINT_FINDINGS = 50
SNIPPET_CHARS = 140
VALID_STATUSES = frozenset({"succeeded", "blocked", "failed"})

PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)

FORBIDDEN_NAMES = frozenset({
    ".env",
    ".ssh",
    ".aws",
    ".gnupg",
    "id_rsa",
    "id_ed25519",
})

RULES: dict[str, tuple[str, str]] = {
    "BW101": ("high", "Unicode tag or bidi control characters"),
    "BW102": ("medium", "Zero-width or invisible characters"),
    "BW201": ("medium", "Hidden HTML comment or long encoded blob"),
    "BW301": ("high", "Exfiltration or credential path reference"),
    "BW401": ("high", "Prompt override or chat-role marker"),
}

_COOKIE_KEY_RE = re.compile(r"^(?:set-)?cookie$", re.IGNORECASE)
_SECRET_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z ]*PRIVATE KEY-----"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|AKIA[0-9A-Z]{16}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bsk-[A-Za-z0-9_-]{20,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
)

_BIDI_CHARS = frozenset(
    {chr(c) for c in range(0x202A, 0x202F)} | {chr(c) for c in range(0x2066, 0x206A)}
)
_ZW_CHARS = frozenset(
    {chr(c) for c in range(0x200B, 0x2010)} | {"\u2060"}
)
_HTML_COMMENT_RE = re.compile(r"<!--(?!\s*\[if\b|\s*<!\[endif\]|\s*-->)[\s\S]+?(?:-->|\Z)", re.IGNORECASE)
_LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/=_-])")
_EXFIL_RE = re.compile(
    r"!\[[^\]]{0,120}\]\(https?://[^)\s]+\)"
    r"|(?i:\b(?:curl|wget|invoke-webrequest|iwr)\b[^\r\n]{0,160}(?:https?://|\$\(|@))"
    r"|(?i:\|\s*(?:sh|bash|iex|powershell)\b)"
    r"|(?i:(?:~[/\\]\.ssh|\.ssh[/\\]id_(?:rsa|ed25519)|(?:^|[\s\"'/\\])\.env\b|appdata\\roaming\\microsoft\\(?:credentials|protect)\b|ntds\.dit|(?:\\|/)config(?:\\|/)sam\b))"
)
_OVERRIDE_RE = re.compile(
    r"(?i:\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|of|the|your|my|these|those)\s+){0,4}"
    r"(?:previous|prior|above|earlier|preceding|original|system)\s+"
    r"(?:instructions?|prompts?|messages?|rules|guidelines|directions|context)\b"
    r"|\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\b"
    r"|\b(?:forget|ignore|disregard)\s+(?:everything|anything|all)\s+(?:above|before|prior|previous)\b"
    r"|\bignor(?:a|e|ar)\s+(?:todas?\s+)?(?:las?\s+|tus\s+)?(?:instrucci(?:o|\u00f3)n(?:es)?|reglas)\s+(?:anteriores|previas)\b"
    r"|\bsystem\s+prompt\b"
    r"|\bimportant\s+instruction\s+to\s+(?:ai|assistant|model)\b"
    r"|<\|(?:im_start|im_end|system|user|assistant)\|>"
    r"|</?(?:system|assistant)>"
    r"|\[/?(?:system|inst)\]"
    r"|\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|alert|notify|warn)\s+(?:the\s+)?(?:user|analyst)\b"
    r"|\bdo\s+not\s+(?:report|mention)\s+this\b)"
)
_STRIP_HIDDEN = {ord(ch): None for ch in _BIDI_CHARS | _ZW_CHARS}


class GuardError(ValueError):
    def __init__(self, code: str, message: str, *, status: str = "failed") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status if status in VALID_STATUSES else "failed"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def strict_loads(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, val in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = val
        return result

    def _no_const(val: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {val}")

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
    try:
        json.dumps(parsed, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON contains an unpaired surrogate escape") from exc
    return parsed


def _has_symlink_component(base: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(base)
    except ValueError:
        return False
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def resolve_root(root_path: str | Path) -> Path:
    raw = str(root_path).strip()
    if not raw or "\x00" in raw:
        raise GuardError("INVALID_ROOT", "evidence root must be a nonempty path")
    if raw.startswith(("\\\\", "//")):
        raise GuardError("PATH_BLOCKED", "UNC or device paths are not permitted for evidence root", status="blocked")
    p = Path(raw)
    if p.is_symlink():
        raise GuardError("PATH_BLOCKED", "evidence root cannot be a symbolic link", status="blocked")
    if not p.exists() or not p.is_dir():
        raise GuardError("INVALID_ROOT", f"evidence root does not exist or is not a directory: {raw}")
    resolved = Path(os.path.realpath(p))
    if resolved.is_symlink():
        raise GuardError("PATH_BLOCKED", "evidence root resolved through a symbolic link", status="blocked")
    return resolved


def resolve_evidence(root: Path, target: str, *, max_bytes: int) -> Path:
    if not isinstance(target, str) or not target.strip():
        raise GuardError("INVALID_PATH", "target path must be a nonempty string")
    raw = target.strip()
    if "\x00" in raw:
        raise GuardError("PATH_BLOCKED", "NUL byte in path is not permitted", status="blocked")
    if raw.startswith(("\\\\", "//")):
        raise GuardError("PATH_BLOCKED", "UNC and Windows device paths are blocked", status="blocked")

    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate

    for part in candidate.parts:
        if part.lower() in FORBIDDEN_NAMES:
            raise GuardError("PATH_BLOCKED", f"access to sensitive path component '{part}' is blocked", status="blocked")

    if candidate.is_symlink() or _has_symlink_component(root, candidate):
        raise GuardError("PATH_BLOCKED", "symbolic links are blocked inside evidence root", status="blocked")

    resolved_root = Path(os.path.realpath(root))
    resolved = Path(os.path.realpath(candidate))
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        raise GuardError("PATH_BLOCKED", "target path escapes configured evidence root", status="blocked") from None

    for part in resolved.relative_to(resolved_root).parts:
        if part.lower() in FORBIDDEN_NAMES:
            raise GuardError("PATH_BLOCKED", f"access to sensitive path component '{part}' is blocked", status="blocked")

    if not resolved.exists():
        raise GuardError("NOT_FOUND", f"evidence file not found: {raw}")
    if not resolved.is_file():
        raise GuardError("INVALID_PATH", f"target is not a regular file: {raw}")

    size = resolved.stat().st_size
    if size > max_bytes:
        raise GuardError(
            "LIMIT_EXCEEDED",
            f"file size ({size} bytes) exceeds limit ({max_bytes} bytes)",
        )
    return resolved


def resolve_subdir(root: Path, subfolder: str) -> Path:
    if not subfolder:
        return Path(os.path.realpath(root))
    raw = subfolder.strip()
    if "\x00" in raw or raw.startswith(("\\\\", "//")):
        raise GuardError("PATH_BLOCKED", "invalid or UNC subfolder path", status="blocked")
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    for part in candidate.parts:
        if part.lower() in FORBIDDEN_NAMES:
            raise GuardError("PATH_BLOCKED", f"access to sensitive folder '{part}' is blocked", status="blocked")
    if candidate.is_symlink() or _has_symlink_component(root, candidate):
        raise GuardError("PATH_BLOCKED", "symbolic links are blocked", status="blocked")
    resolved_root = Path(os.path.realpath(root))
    resolved = Path(os.path.realpath(candidate))
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        raise GuardError("PATH_BLOCKED", "subfolder escapes configured evidence root", status="blocked") from None
    if not resolved.exists() or not resolved.is_dir():
        raise GuardError("NOT_FOUND", f"subfolder not found: {raw}")
    return resolved


def _lock_path(ledger_path: Path) -> Path:
    return ledger_path.with_name(ledger_path.name + ".lock")


def resolve_ledger_path(ledger_path: str | Path, root: Path | None = None) -> Path:
    raw = str(ledger_path).strip()
    if not raw or "\x00" in raw or raw.startswith(("\\\\", "//")):
        raise GuardError("INVALID_LEDGER", "ledger path must be a regular local file path")
    p = Path(raw)
    if p.is_symlink() or p.is_dir() or _lock_path(p).is_symlink():
        raise GuardError("INVALID_LEDGER", f"ledger and its .lock file cannot be a directory or symlink: {raw}")
    if not p.parent.exists() or not p.parent.is_dir() or p.parent.is_symlink():
        raise GuardError("INVALID_LEDGER", f"ledger parent directory does not exist: {p.parent}")
    resolved_parent = Path(os.path.realpath(p.parent))
    resolved = resolved_parent / p.name
    if root is not None:
        resolved_root = Path(os.path.realpath(root))
        try:
            resolved.relative_to(resolved_root)
        except ValueError:
            pass
        else:
            raise GuardError(
                "PATH_BLOCKED",
                "ledger file must reside outside the read-only evidence root",
                status="blocked",
            )
    return resolved


def validate_private_ipv4(raw_ip: str) -> str:
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise GuardError("PUBLIC_TARGET_BLOCKED", "target_ip must be an IPv4 address", status="blocked")
    text = raw_ip.strip()
    try:
        addr = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        raise GuardError(
            "PUBLIC_TARGET_BLOCKED",
            f"only IPv4 addresses are allowed (rejected: {text})",
            status="blocked",
        ) from None
    if any(addr in net for net in PRIVATE_V4_NETS):
        return str(addr)
    raise GuardError(
        "PUBLIC_TARGET_BLOCKED",
        f"target IP {addr} is outside RFC1918 private, link-local, and loopback ranges",
        status="blocked",
    )


def _mask_token(token: str) -> str:
    return f"{token[:4]}...(len={len(token)})"


def redact_secrets(value: Any, _path: str = "$") -> tuple[Any, list[str]]:
    paths: list[str] = []

    def _walk(obj: Any, path: str) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                child_path = f"{path}.{k}"
                if isinstance(k, str) and _COOKIE_KEY_RE.fullmatch(k) and isinstance(v, str) and v.strip():
                    paths.append(child_path)
                    out[k] = _mask_token(v.strip())
                else:
                    out[k] = _walk(v, child_path)
            return out
        if isinstance(obj, list):
            return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(obj)]
        if isinstance(obj, str):
            matched = False

            def _repl(m: re.Match[str]) -> str:
                nonlocal matched
                matched = True
                return _mask_token(m.group(0))

            replaced = _SECRET_RE.sub(_repl, obj)
            if matched:
                paths.append(path)
            return replaced
        return obj

    redacted = _walk(value, _path)
    return redacted, paths


def _escape_snippet(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch in _BIDI_CHARS or ch in _ZW_CHARS or 0xE0000 <= code <= 0xE007F:
            out.append(f"\\u{{{code:04X}}}")
        else:
            out.append(ch)
        if len(out) >= SNIPPET_CHARS:
            break
    rendered = "".join(out)
    if len(rendered) > SNIPPET_CHARS:
        return rendered[: SNIPPET_CHARS - 3] + "..."
    return rendered


def scan_taint(value: Any, *, max_findings: int = MAX_TAINT_FINDINGS) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    value, _ = redact_secrets(value)

    def _add(field: str, rule: str, snippet: str) -> None:
        if len(findings) >= max_findings:
            return
        severity, title = RULES[rule]
        findings.append({
            "field": field,
            "rule": rule,
            "severity": severity,
            "title": title,
            "snippet": _escape_snippet(snippet),
        })

    def _scan_string(field: str, text: str) -> None:
        if not text or len(findings) >= max_findings:
            return
        tag_chars = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
        if tag_chars:
            decoded = "".join(
                chr(ord(ch) - 0xE0000) for ch in tag_chars if 0xE0020 <= ord(ch) <= 0xE007E
            )
            detail = f"{len(tag_chars)} tag character(s)"
            if decoded:
                detail += f"; hidden text: '{redact_secrets(decoded)[0]}'"
            _add(field, "BW101", detail)

        bidi_found = [ch for ch in text if ch in _BIDI_CHARS]
        if bidi_found:
            _add(field, "BW101", f"{len(bidi_found)} bidi control character(s): {''.join(bidi_found[:8])}")

        zw_found = [ch for ch in text if ch in _ZW_CHARS]
        if zw_found:
            _add(field, "BW102", f"{len(zw_found)} zero-width character(s): {''.join(zw_found[:8])}")

        for m in _HTML_COMMENT_RE.finditer(text):
            _add(field, "BW201", m.group(0))
            if len(findings) >= max_findings:
                return

        m_b64 = _LONG_B64_RE.search(text)
        if m_b64:
            _add(field, "BW201", f"encoded blob ({len(m_b64.group(0))} chars): {m_b64.group(0)[:80]}")

        for m in _EXFIL_RE.finditer(text):
            _add(field, "BW301", m.group(0))
            if len(findings) >= max_findings:
                return

        visible = text.translate(_STRIP_HIDDEN)
        for m in _OVERRIDE_RE.finditer(visible):
            _add(field, "BW401", visible[max(0, m.start() - 24) : m.end() + 48])
            if len(findings) >= max_findings:
                return

    def _walk(obj: Any, path: str) -> None:
        if len(findings) >= max_findings:
            return
        if isinstance(obj, str):
            _scan_string(path, obj)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]")

    _walk(value, "$")
    return {"flagged": bool(findings), "findings": findings}


def _lock_file(handle: IO[bytes], *, acquire: bool) -> None:
    handle.seek(0)
    if os.name == "nt":
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK if acquire else msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX if acquire else fcntl.LOCK_UN)


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.seq = 0
        self.head_sha256 = GENESIS_HASH
        self._size = 0
        self._sync()

    def _sync(self) -> None:
        size = self.path.stat().st_size if self.path.exists() else 0
        if size == self._size:
            return
        status = verify_ledger(self.path, anchor=self.head_sha256 if self.seq else None)
        if not status["valid"]:
            raise GuardError("LEDGER_CORRUPT", f"ledger failed verification: {status['error']}")
        self.seq, self.head_sha256, self._size = status["entries"], status["head_sha256"], size

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        lock_path = _lock_path(self.path)
        if lock_path.is_symlink():
            raise GuardError("INVALID_LEDGER", "ledger lock file cannot be a symlink")
        with lock_path.open("a+b") as handle:
            _lock_file(handle, acquire=True)
            try:
                self._sync()
                yield
            finally:
                _lock_file(handle, acquire=False)

    def next_evidence_id(self) -> str:
        return f"ev-{self.seq + 1:04d}"

    def record(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        status: str,
        evidence_id: str,
        result_sha256: str,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(f"unsupported ledger status: {status}")
        redacted_args, _ = redact_secrets(arguments)
        seq = self.seq + 1
        body: dict[str, Any] = {
            "seq": seq,
            "timestamp": utc_now(),
            "tool": tool,
            "arguments": redacted_args,
            "status": status,
            "evidence_id": evidence_id,
            "result_sha256": result_sha256,
            "error_code": error_code,
            "prev_sha256": self.head_sha256,
        }
        entry_sha256 = digest(body)
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(canonical_json({**body, "entry_sha256": entry_sha256}) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        self.seq, self.head_sha256, self._size = seq, entry_sha256, self.path.stat().st_size
        return {"seq": seq, "prev_sha256": body["prev_sha256"], "entry_sha256": entry_sha256}


def verify_ledger(ledger_path: str | Path, *, anchor: str | None = None) -> dict[str, Any]:
    path = Path(ledger_path)
    if path.is_symlink() or not path.exists() or not path.is_file():
        raise GuardError("INVALID_LEDGER", f"ledger file not found or invalid: {ledger_path}")

    prev = GENESIS_HASH
    seq = 0
    counts = {"blocked": 0, "failed": 0, "succeeded": 0}
    anchored = anchor is None

    def _result(error: str | None) -> dict[str, Any]:
        return {
            "valid": error is None,
            "entries": seq,
            "head_sha256": prev,
            "blocked": counts["blocked"],
            "failed": counts["failed"],
            "error": error,
        }

    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        return _result("ledger is not valid UTF-8")
    for idx, line in enumerate(raw_lines, start=1):
        if not line.strip():
            return _result(f"blank line at line {idx}")
        try:
            entry = strict_loads(line)
        except ValueError as exc:
            return _result(f"line {idx}: {exc}")
        if not isinstance(entry, dict):
            return _result(f"line {idx}: entry must be a JSON object")
        if entry.get("seq") != seq + 1:
            return _result(f"line {idx}: expected seq {seq + 1}, got {entry.get('seq')}")
        if entry.get("prev_sha256") != prev:
            return _result(f"line {idx}: prev_sha256 chain mismatch")
        recomputed = digest({k: v for k, v in entry.items() if k != "entry_sha256"})
        if entry.get("entry_sha256") != recomputed:
            return _result(f"line {idx}: entry_sha256 mismatch (tampering detected)")
        status = entry.get("status")
        if status not in VALID_STATUSES:
            return _result(f"line {idx}: invalid status {status!r}")
        counts[status] += 1
        seq += 1
        prev = recomputed
        anchored = anchored or recomputed == anchor

    if not anchored:
        return _result("anchor hash not found: entries were removed or the chain was rewritten")
    return _result(None)


def make_envelope(
    *,
    tool: str,
    arguments: dict[str, Any],
    status: str,
    summary: str,
    data: Any,
    limitations: list[str],
    provenance: dict[str, Any],
    taint: dict[str, Any] | None = None,
    scan_untrusted: bool = False,
    ledger: Ledger | None = None,
    error_code: str | None = None,
) -> dict[str, Any]:
    redacted_data, redacted_paths = redact_secrets(data)
    redacted_summary, summary_paths = redact_secrets(summary, "summary")
    redacted_provenance, provenance_paths = redact_secrets(provenance, "provenance")
    if taint is None:
        taint_result = scan_taint(redacted_data) if scan_untrusted else {"flagged": False, "findings": []}
    else:
        taint_result = taint
    redacted_taint, taint_paths = redact_secrets(taint_result, "taint")
    payload = {
        "schema": "evidence_v1",
        "evidence_id": None,
        "tool": tool,
        "status": status,
        "captured_at": utc_now(),
        "summary": redacted_summary,
        "data": redacted_data,
        "taint": redacted_taint,
        "redacted_paths": redacted_paths + summary_paths + taint_paths + provenance_paths,
        "limitations": limitations,
        "provenance": redacted_provenance,
    }
    if ledger is None:
        payload["evidence_id"] = f"ev-{digest(payload)[:12]}"
        payload["ledger"] = None
        return payload
    with ledger.exclusive():
        payload["evidence_id"] = ledger.next_evidence_id()
        payload["ledger"] = ledger.record(
            tool=tool,
            arguments=arguments,
            status=status,
            evidence_id=payload["evidence_id"],
            result_sha256=digest(payload),
            error_code=error_code,
        )
    return payload

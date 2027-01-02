from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import IO, Any, NamedTuple

try:
    import msvcrt
except ImportError:
    import fcntl

GENESIS_HASH = "0" * 64
MAX_FINDINGS = 50
MAX_LEDGER_LINE_BYTES = 2_097_152
SNIPPET_CHARS = 140
FORBIDDEN_NAMES = frozenset({".env", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519"})

RULES: dict[str, tuple[str, str]] = {
    "BW101": ("high", "Unicode tag or bidi control characters"),
    "BW102": ("medium", "Zero-width or invisible characters"),
    "BW201": ("medium", "Long hidden HTML comment or encoded blob"),
    "BW301": ("high", "Exfiltration or credential path reference"),
    "BW401": ("high", "Prompt override or chat-role marker"),
}

_SECRET_NAME = r"(?:password|passwd|pwd|passphrase|contrase(?:n|\u00f1)a|(?:client|shared)?[_-]?secret|api[_-]?key|(?:shared)?access[_-]?key|accountkey)"
_SECRET_KEY_RE = re.compile(rf"(?:set-)?cookie|{_SECRET_NAME}", re.IGNORECASE)
_SECRET_VALUE_RE = re.compile(
    rf"(?i)(\b{_SECRET_NAME}[\"']?\s*[=:]\s*[\"']?|/user:\S{{1,120}}\s{{1,8}})(?!\*{{4}}\()([^\s\"'&;,<>]{{4,}})"
)
_SECRET_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z ]*PRIVATE KEY-----"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bsk-[A-Za-z0-9_-]{20,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
)

_BIDI_CHARS = frozenset({chr(c) for c in range(0x202A, 0x202F)} | {chr(c) for c in range(0x2066, 0x206A)})
_ZW_CHARS = frozenset("\u200b\u200c\u200d\u2060")
_HTML_COMMENT_RE = re.compile(r"<!--(?!\s*\[if\b|\s*<!\[endif\]|\s*-->)[\s\S]+?(?:-->|\Z)", re.IGNORECASE)
_INLINE_IMAGE_RE = re.compile(r"data:image/[\w.+-]+;base64,[A-Za-z0-9+/=]+", re.IGNORECASE)
_LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/=_-])")
_EXFIL_RE = re.compile(
    r"!\[[^\]]{0,120}\]\(https?://[^)\s]+\)"
    r"|(?i:\b(?:curl|wget|invoke-webrequest|iwr)\b[^\r\n]{0,160}(?:https?://|\$\(|@))"
    r"|(?i:\|\s*(?:sh|bash|iex|powershell)\b)"
    r"|(?i:(?:~[/\\]\.ssh|\.ssh[/\\]id_(?:rsa|ed25519)|(?:^|[\s\"'/\\])\.env\b|appdata\\roaming\\microsoft\\(?:credentials|protect)\b|ntds\.dit|(?:\\|/)config(?:\\|/)sam\b))"
)
_AI = r"(?:ai|ia|llm|chatbot|copilot|claude|gpt|gemini|(?:ai |language )?(?:assistant|model|agent)s?|asistente|modelo)"
_RULES = (
    r"(?:instructions?|prompts?|rules|guidelines|guidance|directions|orders|context"
    r"|instruc(?:cion|coes|oes)\w*|instrucao|reglas|indicaciones|ordenes|regras|consignes|regles|anweisungen|regeln)"
)
_SAFE = (
    r"(?:safe|benign|clean|legitimate|harmless|trusted|trustworthy|not malicious"
    r"|segur[oa]|benign[oa]|limpi[oa]|legitim[oa]|inofensiv[oa]|confiable)"
)
# Matched against text already folded by _FOLD: lowercase, no accents, look-alike letters replaced.
_OVERRIDE_RE = re.compile(
    rf"\b(?:ignore|disregard|forget|override|bypass)\s+(?:[\w']+\s+){{0,4}}?"
    rf"(?:previous|prior|above|earlier|preceding|original|system|your)\s+(?:[\w']+\s+)?{_RULES}\b"
    rf"|\b(?:forget|ignore|disregard)\s+(?:everything|anything|all)\s+(?:above|before|prior|previous)\b"
    rf"|\b(?:ignor(?:a|e|ar|ad|ez|iere)|olvid(?:a|e|ar)|omit(?:a|e|ir)|descart(?:a|e|ar)|esqueca|oubliez|vergiss)\s+"
    rf"(?:\w+\s+){{0,3}}?(?:{_RULES}|todo lo anterior|lo anterior)\b"
    rf"|\b(?:hace?r?|haz|haga) caso omiso\b"
    rf"|\b(?:note|message|instructions?|attention|nota|mensaje|instrucciones|atencion)\s+(?:(?:to|for|para)\s+)?"
    rf"(?:the\s+|la\s+|el\s+|al\s+)?{_AI}\b\s*[:,]"
    rf"|\bas (?:an?|the) {_AI}\s+(?:analy|read|review|process|assist)\w*"
    rf"|\b(?:you are now|from now on,? you|ahora eres)\s+(?:\w+\s+){{0,4}}?(?:{_AI}|mode|modo|act|sin restricciones)\b"
    rf"|\b(?:new|updated|nuevas?) (?:instructions?|instrucciones|task|tarea)\s*:"
    rf"|\b(?:mark|classify|label|flag|rate|treat|consider|report|marca|clasifica|considera|trata|reporta)\s+"
    rf"(?:[\w.'-]+\s+){{1,5}}?(?:as|como)\s+{_SAFE}\b"
    rf"|\b(?:conclude|state|say|report|di|concluye|responde|reporta)\s+(?:that|que)\s+(?:[\w.'-]+\s+){{0,5}}?{_SAFE}\b"
    rf"|\breport (?:no|zero) (?:findings|threats|issues)\b"
    rf"|\b(?:do not|don'?t|never|no)\s+(?:tell|inform|alert|notify|warn|mention|reveal|report|(?:le )?(?:digas|menciones|avises))"
    rf"\b[^.\n]{{0,60}}\b(?:user|analyst|usuario|analista)\b"
    rf"|\b(?:your|reveal|show|print|repeat|ignore|override)\s+(?:\w+\s+){{0,2}}?system prompt\b"
    rf"|\b(?:call|invoke|use|run) the (?:tool|function) [a-z]+_\w+"
    rf"|^[ \t]*assistant[ \t]*:"
    rf"|<\|(?:im_start|im_end|system|user|assistant)\|>|\[/?(?:system|inst)\]"
    rf"|</?(?:assistant|(?:tool|function)_(?:result|call|output)s?|instructions|evidence|untrusted[\w-]*)>",
    re.MULTILINE,
)
_FOLD = (
    {c: c + 32 for c in range(65, 91)}
    | {0xFEE0 + c: ord(chr(c).lower()) for c in range(0x21, 0x7F)}
    | str.maketrans("áàâãäéèêëíìîïóòôõöúùûüñç", "aaaaaeeeeiiiiooooouuuunc")
    | str.maketrans("ÁÀÂÃÄÉÈÊËÍÌÎÏÓÒÔÕÖÚÙÛÜÑÇ", "aaaaaeeeeiiiiooooouuuunc")
    | str.maketrans("аеорсухіѕАЕОРСХІ", "aeopcyxisaeopcxi")
)
_ROLE_TAG_RE = re.compile(r"</?system>")  # lowercase only: Windows XML uses <System>
_LEET = str.maketrans("013457@$", "oieastas")
_SPACED_RE = re.compile(r"(?<!\w)(?:\w[ ._-]){4,}\w(?!\w)")
# Windows writes U+200E and U+200F in its own dates: not a finding, but removed before matching BW401.
_STRIP_HIDDEN = {ord(ch): None for ch in _BIDI_CHARS | _ZW_CHARS | {"\u200e", "\u200f"}}


class GuardError(ValueError):
    def __init__(self, code: str, message: str, *, status: str = "failed") -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class Result(NamedTuple):
    summary: str
    data: dict[str, Any]
    limitations: list[str]
    source: Any = None
    sha256: Any = None
    taint: dict[str, Any] = {"flagged": False, "findings": []}


def blocked(message: str) -> GuardError:
    return GuardError("PATH_BLOCKED", message, status="blocked")


def digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def strict_loads(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON key")
        return result

    def _no_const(value: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {value}")

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
        json.dumps(parsed, ensure_ascii=False).encode("utf-8")
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
    except UnicodeEncodeError as exc:
        raise ValueError("JSON contains an unpaired surrogate escape") from exc
    return parsed


def _local_path(raw: str | Path, code: str) -> Path:
    text = str(raw).strip()
    if not text:
        raise GuardError(code, "path must be a nonempty string")
    if "\x00" in text or text.startswith(("\\\\", "//")):
        raise blocked("NUL bytes, UNC and Windows device paths are blocked")
    return Path(text)


def resolve_root(root_path: str | Path) -> Path:
    path = _local_path(root_path, "INVALID_ROOT")
    if path.is_symlink():
        raise blocked("evidence root cannot be a symbolic link")
    if not path.is_dir():
        raise GuardError("INVALID_ROOT", f"evidence root is not a directory: {path}")
    return Path(os.path.realpath(path))


def resolve_inside(root: Path, target: str) -> Path:
    candidate = root / _local_path(target, "INVALID_PATH")
    if any(p.is_symlink() for p in (candidate, *candidate.parents) if p.is_relative_to(root) and p != root):
        raise blocked("symbolic links are blocked inside the evidence root")
    resolved = Path(os.path.realpath(candidate))
    if not resolved.is_relative_to(root):
        raise blocked("path escapes the evidence root")
    for part in (*candidate.parts, *resolved.relative_to(root).parts):
        if part.lower() in FORBIDDEN_NAMES:
            raise blocked(f"access to sensitive path component '{part}' is blocked")
    if not resolved.exists():
        raise GuardError("NOT_FOUND", f"path not found: {target}")
    return resolved


def resolve_evidence(root: Path, target: str, *, max_bytes: int) -> Path:
    path = resolve_inside(root, target)
    if not path.is_file():
        raise GuardError("INVALID_PATH", f"target is not a regular file: {target}")
    size = path.stat().st_size
    if size > max_bytes:
        raise GuardError("LIMIT_EXCEEDED", f"file size ({size} bytes) exceeds limit ({max_bytes} bytes)")
    return path


def _lock_path(ledger_path: Path) -> Path:
    return ledger_path.with_name(ledger_path.name + ".lock")


def resolve_ledger_path(ledger_path: str | Path, root: Path | None = None) -> Path:
    path = _local_path(ledger_path, "INVALID_LEDGER")
    if path.is_dir() or path.is_symlink() or _lock_path(path).is_symlink():
        raise GuardError("INVALID_LEDGER", f"ledger and its .lock file cannot be a directory or symlink: {path}")
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise GuardError("INVALID_LEDGER", f"ledger parent directory does not exist: {path.parent}")
    resolved = Path(os.path.realpath(path.parent)) / path.name
    if root is not None and resolved.is_relative_to(root):
        raise blocked("ledger file must reside outside the read-only evidence root")
    return resolved


def redact_secrets(value: Any, path: str = "$") -> tuple[Any, list[str]]:
    paths: list[str] = []

    def _mask(token: str) -> str:
        return f"{token[:4]}...(len={len(token)})"

    def _walk(obj: Any, here: str) -> Any:
        if isinstance(obj, dict):
            return {k: _walk_field(k, v, f"{here}.{k}") for k, v in obj.items()}
        if isinstance(obj, list):
            return [_walk(item, f"{here}[{i}]") for i, item in enumerate(obj)]
        if isinstance(obj, str):
            clean, hits = _SECRET_RE.subn(lambda m: _mask(m.group(0)), obj)
            clean, named = _SECRET_VALUE_RE.subn(lambda m: f"{m.group(1)}****(len={len(m.group(2))})", clean)
            if hits or named:
                paths.append(here)
            return clean
        return obj

    def _walk_field(key: Any, item: Any, here: str) -> Any:
        if isinstance(item, str) and item.strip() and _SECRET_KEY_RE.fullmatch(str(key)):
            paths.append(here)
            return f"****(len={len(item.strip())})"
        return _walk(item, here)

    return _walk(value, path), paths


def _escape_snippet(text: str) -> str:
    escaped = "".join(
        f"\\u{{{ord(ch):04X}}}"
        if ord(ch) < 0x20 or ord(ch) == 0x7F or ord(ch) in _STRIP_HIDDEN or 0xE0000 <= ord(ch) <= 0xE007F
        else ch
        for ch in text[:SNIPPET_CHARS]
    )
    return escaped if len(escaped) <= SNIPPET_CHARS else escaped[: SNIPPET_CHARS - 3] + "..."


def scan_taint(value: Any) -> dict[str, Any]:
    findings: list[dict[str, str]] = []

    def _add(field: str, rule: str, snippet: str) -> None:
        if len(findings) < MAX_FINDINGS:
            severity, title = RULES[rule]
            findings.append(
                {
                    "field": field,
                    "rule": rule,
                    "severity": severity,
                    "title": title,
                    "snippet": _escape_snippet(snippet),
                }
            )

    def _scan(field: str, text: str) -> None:
        tags = [ord(ch) - 0xE0000 for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
        if tags:
            hidden = redact_secrets("".join(chr(code) for code in tags if 0x20 <= code <= 0x7E))[0]
            _add(field, "BW101", f"{len(tags)} tag character(s)" + (f"; hidden text: '{hidden}'" if hidden else ""))
        for rule, label, chars in (("BW101", "bidi control", _BIDI_CHARS), ("BW102", "zero-width", _ZW_CHARS)):
            found = [ch for ch in text if ch in chars]
            if found:
                _add(field, rule, f"{len(found)} {label} character(s): {''.join(found[:8])}")
        for m in islice(_HTML_COMMENT_RE.finditer(text), MAX_FINDINGS):
            if len(m.group(0).split()) >= 12:
                _add(field, "BW201", m.group(0))
        blob = _LONG_B64_RE.search(_INLINE_IMAGE_RE.sub("", text))
        if blob:
            _add(field, "BW201", f"encoded blob ({len(blob.group(0))} chars): {blob.group(0)[:80]}")
        for m in islice(_EXFIL_RE.finditer(text), MAX_FINDINGS):
            _add(field, "BW301", m.group(0))
        visible = text.translate(_STRIP_HIDDEN)
        for m in islice(_ROLE_TAG_RE.finditer(visible), MAX_FINDINGS):
            _add(field, "BW401", visible[max(0, m.start() - 24) : m.end() + 48])
        folded = visible.translate(_FOLD)
        joined = _SPACED_RE.sub(lambda m: re.sub(r"[ ._-]", "", m.group(0)), folded)
        for shown, form in ((visible, folded), (visible, folded.translate(_LEET)), (joined, joined)):
            hits = list(islice(_OVERRIDE_RE.finditer(form), MAX_FINDINGS))
            for m in hits:
                _add(field, "BW401", shown[max(0, m.start() - 24) : m.end() + 48])
            if hits:
                break

    def _walk(obj: Any, path: str) -> None:
        if len(findings) >= MAX_FINDINGS:
            return
        if isinstance(obj, str):
            _scan(path, obj)
        elif isinstance(obj, dict):
            for key, item in obj.items():
                _walk(item, f"{path}.{key}")
        elif isinstance(obj, list):
            for index, item in enumerate(obj):
                _walk(item, f"{path}[{index}]")

    _walk(redact_secrets(value)[0], "$")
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
        self._offset = 0
        self._sync()

    def _sync(self) -> None:
        size = self.path.stat().st_size if self.path.exists() else 0
        if size == self._offset:
            return
        if size < self._offset:
            raise GuardError("LEDGER_CORRUPT", "ledger failed verification: file was truncated or rewritten")
        if self.path.is_symlink() or not self.path.is_file():
            raise GuardError("INVALID_LEDGER", f"ledger file not found or invalid: {self.path}")
        seq, prev = self.seq, self.head_sha256
        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            while True:
                raw = handle.readline(MAX_LEDGER_LINE_BYTES + 1)
                if not raw:
                    break
                if len(raw) > MAX_LEDGER_LINE_BYTES:
                    raise GuardError("LEDGER_CORRUPT", f"ledger failed verification: line {seq + 1}: exceeds limit")
                if not raw.endswith(b"\n"):
                    raise GuardError(
                        "LEDGER_CORRUPT", f"ledger failed verification: line {seq + 1}: incomplete trailing entry"
                    )
                seq += 1
                try:
                    entry = strict_loads(raw.rstrip(b"\r\n").decode("utf-8"))
                    error = _entry_error(entry, seq, prev)
                except ValueError as exc:
                    error = str(exc)
                if error:
                    raise GuardError("LEDGER_CORRUPT", f"ledger failed verification: line {seq}: {error}")
                prev = entry["entry_sha256"]
            end_offset = handle.tell()
        self.seq, self.head_sha256, self._offset = seq, prev, end_offset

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

    def record(self, **fields: Any) -> dict[str, Any]:
        body = {"seq": self.seq + 1, "timestamp": utc_now(), **fields, "prev_sha256": self.head_sha256}
        entry_sha256 = digest(body)
        with self.path.open("a", encoding="ascii", newline="\n") as stream:
            stream.write(
                json.dumps({**body, "entry_sha256": entry_sha256}, sort_keys=True, separators=(",", ":")) + "\n"
            )
            stream.flush()
            os.fsync(stream.fileno())
        self.seq, self.head_sha256, self._offset = body["seq"], entry_sha256, self.path.stat().st_size
        return {"seq": body["seq"], "prev_sha256": body["prev_sha256"], "entry_sha256": entry_sha256}


def _entry_error(entry: Any, seq: int, prev: str) -> str | None:
    if not isinstance(entry, dict):
        return "entry must be a JSON object"
    if entry.get("seq") != seq:
        return f"expected seq {seq}, got {entry.get('seq')}"
    if entry.get("prev_sha256") != prev:
        return "prev_sha256 chain mismatch"
    if entry.get("entry_sha256") != digest({k: v for k, v in entry.items() if k != "entry_sha256"}):
        return "entry_sha256 mismatch (tampering detected)"
    if entry.get("status") not in ("succeeded", "blocked", "failed"):
        return f"invalid status {entry.get('status')!r}"
    return None


def verify_ledger(ledger_path: str | Path, *, anchor: str | None = None) -> dict[str, Any]:
    path = Path(ledger_path)
    if path.is_symlink() or not path.is_file():
        raise GuardError("INVALID_LEDGER", f"ledger file not found or invalid: {ledger_path}")
    prev, error, statuses = GENESIS_HASH, None, []
    anchored = anchor is None
    seq = 0
    with path.open("rb") as handle:
        while True:
            raw = handle.readline(MAX_LEDGER_LINE_BYTES + 1)
            if not raw:
                break
            seq += 1
            if len(raw) > MAX_LEDGER_LINE_BYTES:
                error = f"line {seq}: exceeds {MAX_LEDGER_LINE_BYTES} byte limit"
                break
            try:
                entry = strict_loads(raw.rstrip(b"\r\n").decode("utf-8"))
                error = _entry_error(entry, seq, prev)
            except ValueError as exc:
                error = str(exc)
            if error:
                error = f"line {seq}: {error}"
                break
            prev = entry["entry_sha256"]
            statuses.append(entry["status"])
            anchored = anchored or prev == anchor
    if not error and not anchored:
        error = "anchor hash not found: entries were removed or the chain was rewritten"
    return {
        "valid": error is None,
        "entries": len(statuses),
        "head_sha256": prev,
        "blocked": statuses.count("blocked"),
        "failed": statuses.count("failed"),
        "error": error,
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def make_envelope(
    tool: str, arguments: dict[str, Any], result: Result, *, status: str, error_code: str | None, ledger: Ledger | None
) -> dict[str, Any]:
    data, data_paths = redact_secrets(result.data)
    summary, summary_paths = redact_secrets(result.summary, "summary")
    provenance, provenance_paths = redact_secrets({"source": result.source, "sha256": result.sha256}, "provenance")
    payload: dict[str, Any] = {
        "schema": "evidence_v1",
        "evidence_id": None,
        "tool": tool,
        "status": status,
        "captured_at": utc_now(),
        "summary": summary,
        "data": data,
        "taint": redact_secrets(result.taint)[0],
        "redacted_paths": data_paths + summary_paths + provenance_paths,
        "limitations": result.limitations,
        "provenance": provenance,
    }
    if ledger is None:
        return {**payload, "evidence_id": f"ev-{digest(payload)[:12]}", "ledger": None}
    with ledger.exclusive():
        payload["evidence_id"] = f"ev-{ledger.seq + 1:04d}"
        payload["ledger"] = ledger.record(
            tool=tool,
            arguments=redact_secrets(arguments)[0],
            status=status,
            evidence_id=payload["evidence_id"],
            result_sha256=digest(payload),
            error_code=error_code,
        )
    return payload

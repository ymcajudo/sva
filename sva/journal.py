"""수정 전과 수정 내용을 기록하고, 그 기록으로 되돌린다."""

from __future__ import annotations

import contextvars
import difflib
import json
import os
import re
import shlex
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

MAX_BYTES = 2_000_000
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@:-]+$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.@+-]+$")
_MODE_RE = re.compile(r"^[0-7]{3,4}$")
_REG_PATH_RE = re.compile(r"HK(LM|CU|U|CR)(\\[^\\\r\n]+)+$")
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

NET_SWITCHES = {
    "lockoutthreshold": "lockoutbadcount",
    "lockoutduration": "lockoutduration",
    "minpwlen": "minimumpasswordlength",
    "maxpwage": "maximumpasswordage",
    "minpwage": "minimumpasswordage",
    "uniquepw": "passwordhistorysize",
}

STATUS_LABEL = {
    "applied": "적용됨",
    "partial": "일부 적용",
    "restored": "원복됨",
    "restore_failed": "원복 실패",
}

_RESTORABLE = {"applied", "partial", "restore_failed"}
_active: contextvars.ContextVar[Session | None] = contextvars.ContextVar("sva_journal", default=None)
_suspend: contextvars.ContextVar[bool] = contextvars.ContextVar("sva_journal_suspend", default=False)


class Session:
    def __init__(self, host, meta: dict):
        self.code = str(meta.get("code") or "item")
        self.title = str(meta.get("title") or "")
        self.kind = str(meta.get("kind") or "")
        self.preview = str(meta.get("preview") or "")
        self.plan = str(meta.get("plan") or "")
        self.answers = {str(key): str(value) for key, value in (meta.get("answers") or {}).items()}
        self.reload = [unit for unit in (meta.get("reload") or []) if unit]
        self.changes: list[dict] = []
        self.created_at = _now()
        self.connection = _connection(host)
        self.id = _new_id(self.code)
        self._last_captured: str | None = None

    def finish(self, ok: bool, message: str) -> str | None:
        if not self.changes:
            return None
        _save(
            {
                "version": 1,
                "id": self.id,
                "created_at": self.created_at,
                "status": "applied" if ok else "partial",
                "message": message,
                "host": self.connection.get("hostname") or "",
                "os_family": self.connection.get("os_family") or "",
                "connection": self.connection,
                "code": self.code,
                "title": self.title,
                "kind": self.kind,
                "preview": self.preview,
                "plan": self.plan,
                "answers": self.answers,
                "reload": self.reload,
                "changes": self.changes,
            }
        )
        return self.id


def journal_dir() -> Path:
    override = os.environ.get("SVA_JOURNAL_DIR")
    if override:
        return Path(override)
    return Path("reports") / "rollback"


def current() -> Session | None:
    if _suspend.get():
        return None
    return _active.get()


@contextmanager
def begin(host, *, code: str, title: str, kind: str, preview: str = "", plan: str = "", answers=None, reload=None):
    if _active.get() is not None and not _suspend.get():
        raise RuntimeError("이미 기록 중인 수정이 있습니다.")
    session = Session(
        host,
        {
            "code": code,
            "title": title,
            "kind": kind,
            "preview": preview,
            "plan": plan,
            "answers": answers,
            "reload": reload,
        },
    )
    token = _active.set(session)
    try:
        yield session
    finally:
        _active.reset(token)


def note_reload(*units: str) -> None:
    session = current()
    if session is None:
        return
    for unit in units:
        if unit and unit not in session.reload:
            session.reload.append(unit)


def capture_file(host, path: str, after: str) -> tuple[bool, str]:
    """세션이 열려 있으면 덮어쓰기 전에 파일 내용을 기록한다."""
    session = current()
    if session is None:
        return True, ""
    status, content = _read_exact(host, path)
    if status == "error":
        return False, f"{path} 수정 전 내용을 읽지 못했습니다. {content or ''}".strip()
    if status == "link":
        return False, f"{path} 은 심볼릭 링크라 자동으로 덮어쓰지 않습니다."
    if status == "dir":
        return False, f"{path} 은 디렉터리라 자동으로 덮어쓰지 않습니다."
    if status not in {"ok", "missing"}:
        return False, f"{path} 수정 전 상태를 확인하지 못했습니다."
    existed = status == "ok"
    before = content or ""
    if existed and len(before) > MAX_BYTES:
        return False, f"{path} 이 너무 커서 원복 기록을 남길 수 없습니다."
    if len(after or "") > MAX_BYTES:
        return False, "기록할 수정 내용이 너무 큽니다."
    if existed and before == after:
        session._last_captured = None
        return True, ""
    info = stat_exact(host, path) if existed else None
    session.changes.append(
        {
            "type": "file",
            "path": path,
            "existed": existed,
            "before": before if existed else "",
            "after": after,
            "before_mode": format(info.mode, "o") if info else "",
            "before_owner": info.owner if info else "",
            "before_group": info.group if info else "",
            "summary": f"새 파일 {path}" if not existed else f"파일 {path}",
        }
    )
    session._last_captured = path
    return True, ""


def discard_file(path: str) -> None:
    session = current()
    if session is None or session._last_captured != path:
        return
    if session.changes and session.changes[-1].get("type") == "file" and session.changes[-1].get("path") == path:
        session.changes.pop()
    session._last_captured = None


def remember(record: dict | None, **after) -> None:
    session = current()
    if session is None or not record:
        return
    item = dict(record)
    item.update(after)
    session.changes.append(item)


def probe_perm(host, path: str) -> tuple[dict | None, str]:
    info = stat_exact(host, path)
    if info is None:
        return None, f"{path} 의 현재 권한을 읽지 못해 수정하지 않습니다."
    if info.is_link:
        return None, f"{path} 은 심볼릭 링크라 권한을 자동으로 바꾸지 않습니다."
    mode = format(info.mode, "o")
    return {
        "type": "perm",
        "path": path,
        "before_mode": mode,
        "before_owner": info.owner,
        "before_group": info.group,
        "summary": f"{path} 권한 {mode} {info.owner}:{info.group}",
    }, ""


def probe_service(host, name: str) -> tuple[dict | None, str]:
    if not _UNIT_RE.fullmatch(name or ""):
        return None, f"서비스 이름이 올바르지 않습니다: {name}"
    active = host.run(["systemctl", "is-active", name], timeout=20)
    enabled = host.run(["systemctl", "is-enabled", name], timeout=20)
    if active.returncode == 127 or enabled.returncode == 127:
        return None, "systemctl 을 실행하지 못했습니다."
    before_active = (active.stdout or "").strip() or "unknown"
    before_enabled = (enabled.stdout or "").strip() or "unknown"
    return {
        "type": "service",
        "name": name,
        "before_active": before_active,
        "before_enabled": before_enabled,
        "summary": f"{name} 상태 {before_active}, 부팅 {before_enabled}",
    }, ""


def probe_winsvc(host, name: str) -> tuple[dict | None, str]:
    if not _SERVICE_NAME_RE.fullmatch(name or ""):
        return None, f"서비스 이름이 올바르지 않습니다: {name}"
    script = (
        "$s = Get-CimInstance Win32_Service -Filter \"Name='"
        + name
        + "'\"; "
        "if (-not $s) { '{}' } else { $s | Select-Object Name,State,StartMode | ConvertTo-Json -Compress }"
    )
    result = host.run(["powershell", "-NoProfile", "-Command", script], timeout=40)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "서비스 조회 실패").strip()
        return None, detail
    text = (result.stdout or "").strip()
    if not text or text == "{}":
        return {
            "type": "winsvc",
            "name": name,
            "existed": False,
            "before_state": "",
            "before_start": "",
            "summary": f"{name} 은 이전에 없었습니다",
        }, ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, "서비스 상태를 해석하지 못했습니다."
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict):
        return None, "서비스 상태를 해석하지 못했습니다."
    return {
        "type": "winsvc",
        "name": name,
        "existed": True,
        "before_state": str(data.get("State") or ""),
        "before_start": str(data.get("StartMode") or ""),
        "summary": f"{name} 상태 {data.get('State')}, 시작 {data.get('StartMode')}",
    }, ""


def probe_reg(host, path: str, name: str) -> tuple[dict | None, str]:
    if not _REG_PATH_RE.fullmatch(path or "") or not re.fullmatch(r"[^\\\r\n]+", name or ""):
        return None, "레지스트리 경로 또는 값 이름이 올바르지 않습니다."
    result = host.run(["reg", "query", path, "/v", name], timeout=20)
    text = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    if result.returncode != 0:
        if re.search(r"denied|거부|액세스", text, re.I):
            return None, f"{path} {name} 이전 값을 읽지 못했습니다. {text}"
        return {
            "type": "reg",
            "path": path,
            "name": name,
            "existed": False,
            "before_type": "",
            "before_data": "",
            "summary": f"{name} 은 이전에 없었습니다",
        }, ""
    found_type = ""
    found_data = ""
    for line in (result.stdout or "").splitlines():
        match = re.search(rf"{re.escape(name)}\s+(REG_\w+)\s+(.*)$", line.strip())
        if match:
            found_type = match.group(1)
            found_data = match.group(2).strip()
            break
    if not found_type:
        return None, f"{path} {name} 이전 값을 해석하지 못했습니다."
    stored = _reg_data_for_add(found_type, found_data)
    return {
        "type": "reg",
        "path": path,
        "name": name,
        "existed": True,
        "before_type": found_type,
        "before_data": stored,
        "summary": f"{name}={stored}",
    }, ""


def probe_net(host, switch: str) -> tuple[dict | None, str]:
    key = NET_SWITCHES.get(switch or "")
    if not key:
        return None, f"지원하지 않는 net accounts 항목입니다: {switch}"
    result = host.run(["net", "accounts"], timeout=20)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "net accounts 실패").strip()
        return None, "이전 암호 정책을 읽지 못했습니다. " + detail
    from sva.windows_ctx import parse_net_accounts

    found = parse_net_accounts(result.stdout)
    if key not in found:
        return None, f"{switch} 이전 값을 net accounts 결과에서 찾지 못했습니다."
    return {
        "type": "net",
        "switch": switch,
        "before": found[key],
        "summary": f"net accounts /{switch}:{found[key]}",
    }, ""


def probe_secedit(host, key: str = "PasswordComplexity") -> tuple[dict | None, str]:
    if not re.fullmatch(r"[A-Za-z0-9]+", key or ""):
        return None, "정책 이름이 올바르지 않습니다."
    fd, path = tempfile.mkstemp(suffix=".inf")
    os.close(fd)
    try:
        from sva.host import call_privileged

        result = call_privileged(host, ["secedit", "/export", "/cfg", path, "/quiet"], timeout=60)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "secedit 실패").strip()
            return None, "이전 보안 정책을 읽지 못했습니다. " + detail
        raw = Path(path).read_bytes()
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    value = ""
    for line in _decode_text(raw).splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(key.lower()) and "=" in stripped:
            value = stripped.split("=", 1)[1].strip()
            break
    if value == "":
        return None, f"{key} 이전 값을 찾지 못해 수정하지 않습니다."
    return {
        "type": "secedit",
        "key": key,
        "before": value,
        "summary": f"{key} = {value}",
    }, ""


def load(entry_id: str) -> dict:
    path = _entry_path(entry_id)
    if not path.is_file():
        raise ValueError(f"원복 기록 {entry_id} 이 없습니다.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"원복 기록을 읽지 못했습니다: {exc}") from exc
    if not isinstance(data, dict) or data.get("id") != entry_id:
        raise ValueError("원복 기록 형식이 올바르지 않습니다.")
    return data


def list_entries() -> list[dict]:
    folder = journal_dir()
    if not folder.is_dir():
        return []
    found = []
    for path in folder.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("id"):
            found.append(data)
    found.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    return found


def can_restore(entry: dict) -> bool:
    return entry.get("status") in _RESTORABLE


def status_label(status: str) -> str:
    return STATUS_LABEL.get(status, status or "")


def overlaps(entry: dict) -> list[str]:
    keys = _change_keys(entry)
    created = entry.get("created_at") or ""
    found = []
    for other in list_entries():
        if other.get("id") == entry.get("id"):
            continue
        if other.get("status") not in _RESTORABLE:
            continue
        if (other.get("created_at") or "") <= created:
            continue
        if keys & _change_keys(other):
            found.append(str(other.get("id") or ""))
    return [item for item in found if item]


def connect(entry: dict):
    spec = entry.get("connection") or {}
    ssh = spec.get("ssh") or ""
    if ssh:
        from sva.host import SshHost

        identity = spec.get("identity") or None
        return SshHost(ssh, port=int(spec.get("port") or 22), identity=identity)
    from sva.host import LocalHost

    host = LocalHost()
    expected = entry.get("os_family") or spec.get("os_family") or ""
    if expected and host.os_family != expected:
        raise ValueError(f"이 기록은 {expected} 에서 만든 것입니다. 이 PC는 {host.os_family} 입니다.")
    return host


def restore(host, entry_id: str) -> tuple[bool, str]:
    entry = load(entry_id)
    if not can_restore(entry):
        return False, f"이 기록은 {status_label(entry.get('status') or '')} 상태라 되돌리지 않습니다."
    if not entry.get("changes"):
        return False, "기록에 되돌릴 변경이 없습니다."
    token = _suspend.set(True)
    notes: list[str] = []
    try:
        for change in reversed(entry["changes"]):
            ok, message = _undo(host, change)
            notes.append(message if ok else "되돌리지 못했습니다. " + message)
            if not ok:
                entry["status"] = "restore_failed"
                entry["restore_note"] = "\n".join(notes)
                _save(entry)
                return False, "\n".join(notes)
        reload_note = _reload_listed(host, entry.get("reload") or [])
        if reload_note:
            notes.append(reload_note)
        entry["status"] = "restored"
        entry["restored_at"] = _now()
        entry["restore_note"] = "\n".join(notes)
        _save(entry)
        return True, "수정 전 상태로 되돌렸습니다.\n" + "\n".join(note for note in notes if note)
    finally:
        _suspend.reset(token)


def file_diff(before: str | None, after: str | None) -> str:
    diff = difflib.unified_diff(
        (before or "").splitlines(),
        (after or "").splitlines(),
        fromfile="수정 전",
        tofile="수정 후",
        lineterm="",
    )
    return "\n".join(diff) or "(내용 차이 없음)"


def describe(change: dict) -> str:
    kind = change.get("type")
    if kind == "file":
        return str(change.get("summary") or change.get("path") or "파일")
    if kind == "perm":
        return (
            f"{change.get('path')} 권한 "
            f"{change.get('before_mode')} {change.get('before_owner')}:{change.get('before_group')} "
            f"-> {change.get('after_mode')} {change.get('after_owner')}"
        )
    if kind == "service":
        return (
            f"{change.get('name')} {change.get('before_active')}/{change.get('before_enabled')} "
            f"-> {change.get('after_active')}/{change.get('after_enabled')}"
        )
    if kind == "winsvc":
        if not change.get("existed"):
            return f"{change.get('name')} 은 이전에 없었습니다"
        return f"{change.get('name')} {change.get('before_state')}/{change.get('before_start')} -> 중지/사용 안 함"
    if kind == "reg":
        if not change.get("existed"):
            return f"{change.get('name')} 새 값 {change.get('after_data')}"
        return f"{change.get('name')} {change.get('before_data')} -> {change.get('after_data')}"
    if kind == "net":
        return f"net accounts /{change.get('switch')}:{change.get('before')} -> {change.get('after')}"
    if kind == "secedit":
        return f"{change.get('key')} {change.get('before')} -> {change.get('after')}"
    return str(change.get("summary") or kind or "변경")


def format_list(entries: list[dict] | None = None) -> str:
    rows = list_entries() if entries is None else entries
    if not rows:
        return "원복 기록이 없습니다. 조치를 적용하면 reports/rollback 에 남습니다."
    lines = ["기록ID\t시각\t호스트\t항목\t상태\t수정"]
    for entry in rows:
        preview = (entry.get("preview") or entry.get("plan") or "").replace("\n", " ")
        lines.append(
            "\t".join(
                [
                    str(entry.get("id") or ""),
                    str(entry.get("created_at") or ""),
                    str(entry.get("host") or ""),
                    str(entry.get("code") or ""),
                    status_label(str(entry.get("status") or "")),
                    preview[:80],
                ]
            )
        )
    return "\n".join(lines)


def format_detail(entry: dict) -> str:
    lines = [
        f"기록 {entry.get('id')}",
        f"시각: {entry.get('created_at')}",
        f"호스트: {entry.get('host')} ({entry.get('os_family')})",
        f"항목: {entry.get('code')} {entry.get('title')}",
        f"상태: {status_label(str(entry.get('status') or ''))}",
    ]
    target = (entry.get("connection") or {}).get("ssh")
    if target:
        lines.append(f"SSH: {target}")
    if entry.get("plan"):
        lines.append("수정 내용: " + str(entry["plan"]))
    if entry.get("preview"):
        lines.append("적용: " + str(entry["preview"]))
    if entry.get("answers"):
        bits = [f"{key}={value}" for key, value in entry["answers"].items()]
        lines.append("입력: " + ", ".join(bits)[:300])
    later = overlaps(entry)
    if later:
        lines.append("이후 기록과 같은 대상을 바꿨습니다: " + ", ".join(later))
        lines.append("이 기록을 되돌리면 그 이후 수정이 덮일 수 있습니다.")
    lines.append("")
    lines.append(f"변경 {len(entry.get('changes') or [])}건")
    for change in entry.get("changes") or []:
        lines.append("- " + describe(change))
        if change.get("type") == "file":
            diff = file_diff(change.get("before"), change.get("after"))
            shown = diff.splitlines()
            lines.extend(shown[:60])
            if len(shown) > 60:
                lines.append(f"... {len(shown) - 60}줄 생략")
    return "\n".join(lines)


def stat_exact(host, path: str):
    invalidate = getattr(host, "invalidate", None)
    if invalidate:
        invalidate(path)
    info = host.stat(path)
    if info is not None or getattr(host, "os_family", "") == "windows":
        return info
    if not hasattr(host, "is_admin") or host.is_admin():
        return info
    result = _run_root(host, ["stat", "-c", "%A|%U|%G|%F", "--", path], timeout=20)
    if result.returncode != 0:
        return None
    from sva.host import _parse_stat

    return _parse_stat(path, result.stdout)


def _undo(host, change: dict) -> tuple[bool, str]:
    kind = change.get("type")
    if kind == "file":
        return _undo_file(host, change)
    if kind == "perm":
        return _restore_perm(
            host,
            str(change.get("path") or ""),
            str(change.get("before_mode") or ""),
            str(change.get("before_owner") or ""),
            str(change.get("before_group") or ""),
        )
    if kind == "service":
        return _undo_service(host, change)
    if kind == "winsvc":
        return _undo_winsvc(host, change)
    if kind == "reg":
        return _undo_reg(host, change)
    if kind == "net":
        return _undo_net(host, change)
    if kind == "secedit":
        return _undo_secedit(host, change)
    return False, f"알 수 없는 변경 종류입니다: {kind}"


def _undo_file(host, change: dict) -> tuple[bool, str]:
    path = str(change.get("path") or "")
    if not change.get("existed"):
        return _remove_file(host, path)
    ok, message = _put_file(host, path, str(change.get("before") or ""))
    if not ok:
        return False, message
    mode = str(change.get("before_mode") or "")
    owner = str(change.get("before_owner") or "")
    group = str(change.get("before_group") or "")
    if not mode and not owner:
        return True, message
    perm_ok, perm_message = _restore_perm(host, path, mode, owner, group)
    if not perm_ok:
        return False, message + "\n" + perm_message
    return True, message + "\n" + perm_message


def _undo_service(host, change: dict) -> tuple[bool, str]:
    name = str(change.get("name") or "")
    if not _UNIT_RE.fullmatch(name):
        return False, "서비스 이름이 올바르지 않습니다."
    enabled = str(change.get("before_enabled") or "")
    active = str(change.get("before_active") or "")
    notes = []
    if enabled in {"enabled", "enabled-runtime", "linked", "alias", "indirect", "generated"}:
        action = ["systemctl", "enable", name]
    elif enabled == "disabled":
        action = ["systemctl", "disable", name]
    elif enabled == "masked":
        action = ["systemctl", "mask", name]
    else:
        action = None
        notes.append(f"{name} 부팅 설정 {enabled or '없음'} 은 그대로 둡니다.")
    if action:
        result = _run_root(host, action)
        notes.append(f"{' '.join(action)}: {result.returncode}")
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            if detail:
                notes.append(detail)
            return False, "\n".join(notes)
    if active in {"active", "activating"}:
        result = _run_root(host, ["systemctl", "start", name])
        notes.append(f"start {name}: {result.returncode}")
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            if detail:
                notes.append(detail)
            return False, "\n".join(notes)
    elif active in {"inactive", "failed", "deactivating"}:
        result = _run_root(host, ["systemctl", "stop", name])
        notes.append(f"stop {name}: {result.returncode}")
        if result.returncode != 0 and enabled not in {"not-found", "unknown"}:
            detail = (result.stderr or result.stdout or "").strip()
            if detail and ("not found" in detail.lower() or "없" in detail):
                notes.append(detail)
            else:
                if detail:
                    notes.append(detail)
                return False, "\n".join(notes)
    return True, "\n".join(notes) or f"{name} 이전 상태를 유지합니다."


def _undo_winsvc(host, change: dict) -> tuple[bool, str]:
    name = str(change.get("name") or "")
    if not _SERVICE_NAME_RE.fullmatch(name):
        return False, "서비스 이름이 올바르지 않습니다."
    if not change.get("existed"):
        return True, f"{name} 은 원래 없어서 서비스 상태를 바꾸지 않습니다."
    startup = {
        "Auto": "Automatic",
        "Automatic": "Automatic",
        "Manual": "Manual",
        "Disabled": "Disabled",
        "Boot": "Boot",
        "System": "System",
    }.get(str(change.get("before_start") or ""))
    if not startup:
        return False, f"{name} 시작 유형을 되돌리는 방법을 모릅니다."
    script = f"Set-Service -Name {name} -StartupType {startup}"
    state = str(change.get("before_state") or "")
    if state == "Running":
        script += f"; Start-Service -Name {name}"
    elif state == "Stopped":
        script += f"; Stop-Service -Name {name} -Force -ErrorAction SilentlyContinue"
    from sva.host import call_privileged

    result = call_privileged(host, ["powershell", "-NoProfile", "-Command", script], timeout=40)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "서비스 원복 실패").strip()
        return False, detail
    return True, f"{name} 시작 {startup}, 상태 {state or '유지'}"


def _undo_reg(host, change: dict) -> tuple[bool, str]:
    path = str(change.get("path") or "")
    name = str(change.get("name") or "")
    if not _REG_PATH_RE.fullmatch(path) or not re.fullmatch(r"[^\\\r\n]+", name):
        return False, "레지스트리 경로가 올바르지 않습니다."
    if not change.get("existed"):
        from sva.host import call_privileged

        result = call_privileged(host, ["reg", "delete", path, "/v", name, "/f"], timeout=20)
        if result.returncode == 0:
            return True, f"{name} 값을 삭제했습니다."
        check = host.run(["reg", "query", path, "/v", name], timeout=20)
        if check.returncode != 0:
            return True, f"{name} 값은 이미 없습니다."
        detail = (result.stderr or result.stdout or "reg delete 실패").strip()
        return False, detail
    kind = str(change.get("before_type") or "REG_SZ")
    data = str(change.get("before_data") or "")
    if not re.fullmatch(r"REG_[A-Z0-9_]+", kind):
        return False, "레지스트리 형식이 올바르지 않습니다."
    from sva.host import call_privileged

    result = call_privileged(host, ["reg", "add", path, "/v", name, "/t", kind, "/d", data, "/f"], timeout=20)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "reg add 실패").strip()
        return False, detail
    return True, f"{name}={data}"


def _undo_net(host, change: dict) -> tuple[bool, str]:
    switch = str(change.get("switch") or "")
    if switch not in NET_SWITCHES:
        return False, "지원하지 않는 net accounts 항목입니다."
    value = str(change.get("before") if change.get("before") is not None else "")
    if switch == "maxpwage" and value == "0":
        value = "unlimited"
    if value != "unlimited" and not re.fullmatch(r"\d{1,5}", value):
        return False, f"이전 값이 숫자가 아닙니다: {value}"
    from sva.host import call_privileged

    result = call_privileged(host, ["net", "accounts", f"/{switch}:{value}"], timeout=30)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "net accounts 실패").strip()
        return False, detail
    return True, f"net accounts /{switch}:{value}"


def _undo_secedit(host, change: dict) -> tuple[bool, str]:
    key = str(change.get("key") or "")
    value = str(change.get("before") or "")
    if not re.fullmatch(r"[A-Za-z0-9]+", key) or not re.fullmatch(r"\d{1,5}", value):
        return False, "이전 보안 정책 값이 올바르지 않습니다."
    content = f"[Unicode]\nUnicode=yes\n[System Access]\n{key} = {value}\n"
    fd, path = tempfile.mkstemp(suffix=".inf")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-16") as handle:
            handle.write(content)
        database = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "security", "local.sdb")
        from sva.host import call_privileged

        result = call_privileged(
            host,
            ["secedit", "/configure", "/db", database, "/cfg", path, "/areas", "SECURITYPOLICY"],
            timeout=60,
        )
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "secedit 실패").strip()
        return False, detail
    return True, f"{key} = {value}"


def _put_file(host, path: str, content: str) -> tuple[bool, str]:
    if not _safe_path(path):
        return False, "파일 경로가 올바르지 않습니다."
    custom = getattr(host, "write_exact", None)
    if custom:
        return custom(path, content)
    from sva.edit import write_privileged

    return write_privileged(host, path, content)


def _remove_file(host, path: str) -> tuple[bool, str]:
    if not _safe_path(path):
        return False, "파일 경로가 올바르지 않습니다."
    custom = getattr(host, "remove_exact", None)
    if custom:
        return custom(path)
    result = _run_root(host, ["rm", "-f", "--", path])
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "삭제 실패").strip()
        return False, detail
    invalidate = getattr(host, "invalidate", None)
    if invalidate:
        invalidate(path)
    return True, f"{path} 을 삭제했습니다."


def _restore_perm(host, path: str, mode: str, owner: str, group: str) -> tuple[bool, str]:
    if not _safe_path(path):
        return False, "파일 경로가 올바르지 않습니다."
    custom = getattr(host, "perm_exact", None)
    if custom:
        return custom(path, mode, owner, group)
    if mode and not _MODE_RE.fullmatch(mode):
        return False, "권한 값이 올바르지 않습니다."
    if owner and not _NAME_RE.fullmatch(owner):
        return False, "소유자 이름이 올바르지 않습니다."
    if group and not _NAME_RE.fullmatch(group):
        return False, "그룹 이름이 올바르지 않습니다."
    parts = []
    if owner:
        spec = f"{owner}:{group}" if group else owner
        parts.append(f"chown {shlex.quote(spec)} {shlex.quote(path)}")
    if mode:
        parts.append(f"chmod {shlex.quote(mode)} {shlex.quote(path)}")
    if not parts:
        return True, f"{path} 이전 권한 정보가 없습니다."
    result = _run_root(host, ["bash", "-lc", " && ".join(parts)])
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "권한 복구 실패").strip()
        return False, detail
    return True, f"{path} 권한 {mode} {owner}:{group}".strip()


def _reload_listed(host, units: list[str]) -> str:
    if not units or getattr(host, "os_family", "") == "windows":
        return ""
    notes = []
    for unit in units:
        if not _UNIT_RE.fullmatch(unit):
            continue
        state = host.run(["systemctl", "is-active", unit], timeout=15)
        if (state.stdout or "").strip() != "active":
            continue
        result = _run_root(host, ["systemctl", "reload", unit])
        notes.append(f"{unit} reload {result.returncode}")
        if result.returncode == 0:
            break
    return "\n".join(notes)


def _run_root(host, argv: list[str], timeout: int = 40):
    from sva.host import call_privileged

    return call_privileged(host, argv, timeout=timeout)


def _read_exact(host, path: str) -> tuple[str, str | None]:
    method = getattr(host, "read_exact", None)
    if method is not None:
        return method(path)
    info = host.stat(path) if hasattr(host, "stat") else None
    if info and info.is_link:
        return "link", None
    if info and info.is_dir:
        return "dir", None
    content = host.read_file(path)
    if content is None and (info is None or not info.is_file):
        return "missing", None
    if content is None:
        return "error", "읽기 실패"
    return "ok", content


def _connection(host) -> dict:
    ssh = getattr(host, "target", "") or ""
    identity = getattr(host, "identity", None) or ""
    return {
        "ssh": ssh,
        "port": int(getattr(host, "port", 22) or 22),
        "identity": identity,
        "hostname": getattr(host, "hostname", "") or "",
        "os_family": getattr(host, "os_family", "") or "",
    }


def _change_keys(entry: dict) -> set[str]:
    found = set()
    for change in entry.get("changes") or []:
        kind = change.get("type")
        if kind in {"file", "perm"}:
            found.add("path:" + str(change.get("path") or ""))
        elif kind in {"service", "winsvc"}:
            found.add(f"{kind}:" + str(change.get("name") or ""))
        elif kind == "reg":
            found.add("reg:" + str(change.get("path") or "") + "|" + str(change.get("name") or ""))
        elif kind == "net":
            found.add("net:" + str(change.get("switch") or ""))
        elif kind == "secedit":
            found.add("secedit:" + str(change.get("key") or ""))
    return found


def _entry_path(entry_id: str) -> Path:
    if not _ID_RE.fullmatch(entry_id or ""):
        raise ValueError("원복 기록 ID가 올바르지 않습니다.")
    return journal_dir() / f"{entry_id}.json"


def _save(entry: dict) -> None:
    path = _entry_path(str(entry["id"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _new_id(code: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", code).strip("._") or "item"
    folder = journal_dir()
    folder.mkdir(parents=True, exist_ok=True)
    for index in range(100):
        suffix = "" if index == 0 else f"_{index + 1}"
        candidate = f"{stamp}_{safe}{suffix}"[:81]
        if not _ID_RE.fullmatch(candidate):
            continue
        if not (folder / f"{candidate}.json").exists():
            return candidate
    raise RuntimeError("원복 기록 이름을 만들지 못했습니다.")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _reg_data_for_add(kind: str, data: str) -> str:
    if kind == "REG_DWORD" and re.fullmatch(r"0x[0-9a-fA-F]+", data or ""):
        return str(int(data, 16))
    return data


def _decode_text(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff") or b"\x00" in raw[:80]:
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace")


def _safe_path(path: str) -> bool:
    if not path or "\n" in path or "\r" in path or "\x00" in path:
        return False
    if path.startswith("/") and not path.startswith("//"):
        return True
    return bool(re.match(r"^[A-Za-z]:\\", path))

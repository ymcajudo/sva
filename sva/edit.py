"""설정 파일의 한 줄을 바꾸고, 바꾸기 전에 백업을 남긴다."""

from __future__ import annotations

import re
import shlex

from sva.journal import capture_file, discard_file


def upsert_key(text: str, key: str, value: str, equals: bool = False) -> str:
    """주석이 아닌 key 줄을 바꾼다. 없으면 파일 끝에 추가한다."""
    pattern = re.compile(rf"^(\s*){re.escape(key)}(\s*=\s*|\s+)\S+", re.I)
    found = False
    lines = []
    source = text or ""
    for line in source.splitlines():
        if line.lstrip().startswith("#"):
            lines.append(line)
            continue
        if pattern.match(line):
            use_equals = equals or "=" in line
            lines.append(f"{key} = {value}" if use_equals else f"{key} {value}")
            found = True
        else:
            lines.append(line)
    if not found:
        lines.append(f"{key} = {value}" if equals else f"{key} {value}")
    body = "\n".join(lines)
    if source.endswith("\n") or not source:
        body += "\n"
    return body


def write_privileged(host, path: str, content: str) -> tuple[bool, str]:
    """root이면 tee, 아니면 sudo -n 으로 저장한다. 기존 파일은 .sva-bak 으로 복사한다.

    원복 세션이 열려 있으면 저장 전에 수정 전 내용과 수정 후 내용을 기록한다.
    """
    ok, message = capture_file(host, path, content)
    if not ok:
        return False, message
    backup = path + ".sva-bak"
    quoted = shlex.quote(path)
    quoted_bak = shlex.quote(backup)
    script = f"if [ -f {quoted} ]; then cp -a {quoted} {quoted_bak}; fi; tee {quoted} >/dev/null"
    if host.is_admin():
        result = host.run(["bash", "-lc", script], stdin=content, timeout=30)
    else:
        result = host.run(["sudo", "-n", "bash", "-lc", script], stdin=content, timeout=30)
    if result.returncode != 0:
        discard_file(path)
        detail = (result.stderr or result.stdout or "저장 실패").strip()
        return False, detail
    invalidate = getattr(host, "invalidate", None)
    if invalidate:
        invalidate(path)
    return True, f"백업 {backup} 후 {path} 을 저장했습니다."


def first_existing_dir(host, paths: list[str]) -> str | None:
    for path in paths:
        info = host.stat(path)
        if info and info.is_dir:
            return path
    return None

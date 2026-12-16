"""설정 파일 파싱과 권한 비교."""

from __future__ import annotations

import re


def uncommented(text: str | None):
    if not text:
        return
    for line in text.splitlines():
        body = line.split("#", 1)[0].strip()
        if body:
            yield body


def conf_map(text: str | None) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in uncommented(text):
        if "=" in line:
            key, value = line.split("=", 1)
            found[key.strip().lower()] = value.strip().strip('"').strip("'")
        else:
            parts = line.split(None, 1)
            if len(parts) == 2:
                found.setdefault(parts[0].lower(), parts[1].strip())
    return found


def mode_within(mode: int, limit: int) -> bool:
    """권한 비트가 limit 안에 들어가는지 본다. 600은 644보다 좁다."""
    return (mode & 0o777 & ~limit) == 0


def mode_text(mode: int) -> str:
    return format(mode & 0o7777, "04o")


def parse_passwd(text: str | None) -> list[dict]:
    users = []
    if not text:
        return users
    for line in text.splitlines():
        if not line or line.startswith("#") or line.startswith("+") or line.startswith("-"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid = int(parts[2])
            gid = int(parts[3])
        except ValueError:
            continue
        users.append(
            {
                "name": parts[0],
                "passwd": parts[1],
                "uid": uid,
                "gid": gid,
                "gecos": parts[4],
                "home": parts[5],
                "shell": parts[6],
            }
        )
    return users


def parse_group(text: str | None) -> list[dict]:
    groups = []
    if not text:
        return groups
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 3:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        members = [m for m in (parts[3].split(",") if len(parts) > 3 else []) if m]
        groups.append({"name": parts[0], "gid": gid, "members": members})
    return groups


def interactive_shell(shell: str) -> bool:
    name = shell.strip().lower()
    return name not in {
        "",
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/bin/nologin",
        "nologin",
        "false",
    }


def hash_algorithm(field: str) -> str:
    if field.startswith("$y$"):
        return "yescrypt"
    if field.startswith("$gy$"):
        return "gost-yescrypt"
    if field.startswith("$6$"):
        return "SHA-512"
    if field.startswith("$5$"):
        return "SHA-256"
    if field.startswith("$2"):
        return "bcrypt"
    if field.startswith("$1$"):
        return "MD5"
    if field in {"*", "!", "!!", "x", ""}:
        return "잠김/없음"
    if field.startswith("!"):
        return "잠김"
    return "DES/기타"


SAFE_HASHES = {"yescrypt", "gost-yescrypt", "SHA-512", "SHA-256", "bcrypt", "잠김/없음", "잠김"}


def path_is_unsafe(value: str) -> bool:
    parts = value.split(":")
    if not parts:
        return False
    if parts[0] == "" or parts[-1] == "" or "" in parts or "." in parts:
        return True
    return False


def first_int(pattern: str, text: str | None) -> int | None:
    if not text:
        return None
    match = re.search(pattern, text, re.I)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return None


def clip(lines: list[str], limit: int = 40) -> str:
    if not lines:
        return "(출력 없음)"
    head = lines[:limit]
    if len(lines) > limit:
        head.append(f"... 외 {len(lines) - limit}건")
    return "\n".join(head)


def strip_apache_comments(text: str) -> str:
    kept = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(line.split("#", 1)[0])
    return "\n".join(kept)

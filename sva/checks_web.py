"""KISA 웹서버 항목 WEB-01 ~ WEB-08.

Apache와 Nginx가 동작할 때만 판정한다.
"""

from __future__ import annotations

import re

from sva.linux_ctx import LinuxContext
from sva.models import check
from sva.util import strip_apache_comments

P = "linux"
APACHE_GLOBS = (
    "/etc/httpd/conf/httpd.conf",
    "/etc/httpd/conf.d/*.conf",
    "/etc/apache2/apache2.conf",
    "/etc/apache2/sites-enabled/*",
    "/etc/apache2/conf-enabled/*",
    "/etc/apache2/conf.d/*.conf",
)
NGINX_GLOBS = (
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/*.conf",
    "/etc/nginx/sites-enabled/*",
)


def _paths(ctx: LinuxContext, patterns: tuple[str, ...]) -> list[str]:
    found = []
    for pattern in patterns:
        if any(char in pattern for char in "*?["):
            found.extend(ctx.glob(pattern))
        elif ctx.exists(pattern):
            found.append(pattern)
    unique = []
    for path in found:
        if path not in unique:
            unique.append(path)
    return unique


def _text(ctx: LinuxContext, paths: list[str]) -> str:
    chunks = []
    for path in paths:
        body = ctx.read(path)
        if body:
            chunks.append(strip_apache_comments(body))
    return "\n".join(chunks)


def _stacks(ctx: LinuxContext):
    apache_on = ctx.daemon_on(["httpd", "apache2"])
    nginx_on = ctx.daemon_on(["nginx"])
    apache_paths = _paths(ctx, APACHE_GLOBS) if apache_on else []
    nginx_paths = _paths(ctx, NGINX_GLOBS) if nginx_on else []
    return apache_on, nginx_on, apache_paths, nginx_paths, _text(ctx, apache_paths), _text(ctx, nginx_paths)


def _na(apache_on: bool, nginx_on: bool):
    if not apache_on and not nginx_on:
        return "N/A", "Apache와 Nginx가 동작하지 않습니다.", "httpd, apache2, nginx 미구동"


def _docroots(apache: str, nginx: str) -> list[str]:
    roots = []
    for match in re.finditer(r'^\s*DocumentRoot\s+"?([^"\s]+)"?', apache, re.M | re.I):
        roots.append(match.group(1))
    for match in re.finditer(r"^\s*root\s+([^;]+);", nginx, re.M):
        roots.append(match.group(1).strip().strip("\"'"))
    unique = []
    for root in roots:
        if root and root not in unique:
            unique.append(root)
    return unique


def _size(token: str) -> int | None:
    match = re.match(r"(\d+)\s*([kmg])?", token.strip(), re.I)
    if not match:
        return None
    value = int(match.group(1))
    unit = (match.group(2) or "").lower()
    return value * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]


@check("WEB-01", "웹서비스 디렉터리 리스팅 제거", "웹서비스", "상", P)
def check_web01(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    if apache_on and re.search(r"^\s*Options\b[^\n]*\bIndexes\b", apache, re.I | re.M):
        bad.append("Apache Options Indexes")
    if nginx_on and re.search(r"^\s*autoindex\s+on\s*;", nginx, re.I | re.M):
        bad.append("nginx autoindex on")
    evidence = "\n".join(bad) or "Indexes/autoindex on 없음"
    if bad:
        return "취약", "디렉터리 목록 표시가 켜져 있습니다.", evidence
    return "양호", "디렉터리 리스팅이 꺼져 있습니다.", evidence


@check("WEB-02", "웹서비스 웹 프로세스 권한 제한", "웹서비스", "상", P)
def check_web02(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    notes = []
    if apache_on:
        users = re.findall(r"^\s*User\s+(\S+)", apache, re.I | re.M)
        notes.append("Apache User=" + (", ".join(users) or "(지시어 없음)"))
        if any(user.lower() == "root" for user in users):
            bad.append("Apache User root")
    if nginx_on:
        users = re.findall(r"^\s*user\s+([^;]+);", nginx, re.I | re.M)
        notes.append("nginx user=" + (", ".join(users) or "(지시어 없음, 패키지 기본은 root가 아님)"))
        if any(user.strip().split()[0].lower() == "root" for user in users):
            bad.append("nginx user root")
    evidence = "\n".join(notes)
    if bad:
        return "취약", "웹 프로세스가 root로 동작하도록 되어 있습니다.", evidence
    return "양호", "웹 프로세스 계정이 root가 아닙니다.", evidence


@check("WEB-03", "웹서비스 상위 디렉터리 접근 금지", "웹서비스", "상", P)
def check_web03(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    if apache_on:
        blocks = re.findall(r"<Directory\s+/?[\"']?/['\"]?\s*>(.*?)</Directory>", apache, re.I | re.S)
        denied = any(re.search(r"Require\s+all\s+denied|Deny\s+from\s+all", block, re.I) for block in blocks)
        if not denied:
            bad.append("Apache <Directory /> 에 Require all denied 또는 Deny from all 없음")
    if nginx_on and re.search(r"^\s*(root|alias)\s+/;", nginx, re.I | re.M):
        bad.append("nginx root 또는 alias 가 /")
    if bad:
        return "취약", "웹 루트 바깥 또는 최상위 경로 접근을 막지 않았습니다.", "\n".join(bad)
    return "양호", "최상위 경로 접근이 막혀 있거나 문서 루트가 / 가 아닙니다.", "상위 경로 제한 확인"


@check("WEB-04", "웹서비스 불필요한 파일 제거", "웹서비스", "상", P)
def check_web04(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    roots = _docroots(apache, nginx)
    if not roots:
        return "수동", "DocumentRoot 또는 root 경로를 찾지 못했습니다.", "문서 루트 없음"
    hits = []
    for root in roots[:6]:
        lines = ctx.find_lines(
            [
                "find",
                root,
                "-maxdepth",
                "3",
                "(",
                "-iname",
                "*.bak",
                "-o",
                "-iname",
                "*.old",
                "-o",
                "-iname",
                "*sample*",
                "-o",
                "-iname",
                "*phpinfo*",
                "-o",
                "-iname",
                "manual",
                ")",
            ],
            timeout=40,
        )
        if lines is None:
            return "수동", "문서 루트 파일 검색을 마치지 못했습니다.", root
        hits.extend(lines[:20])
    if hits:
        return "취약", "문서 루트에 샘플, 백업, 매뉴얼 파일이 있습니다.", "\n".join(hits[:40])
    return "양호", "문서 루트에서 샘플·백업 파일을 찾지 못했습니다.", "\n".join(roots)


@check("WEB-05", "웹서비스 링크 사용 금지", "웹서비스", "상", P)
def check_web05(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    for line in apache.splitlines():
        if re.search(r"^\s*Options\b", line, re.I) and re.search(r"\bFollowSymLinks\b", line, re.I):
            if not re.search(r"SymLinksIfOwnerMatch", line, re.I):
                bad.append("Apache " + line.strip())
    if nginx_on and not re.search(r"^\s*disable_symlinks\s+(on|if_not_owner)\s*;", nginx, re.I | re.M):
        bad.append("nginx disable_symlinks 없음")
    if bad:
        return "취약", "심볼릭 링크를 따라가도록 되어 있습니다.", "\n".join(bad[:20])
    return "양호", "심볼릭 링크 따라가기가 제한되어 있습니다.", "FollowSymLinks/disable_symlinks 확인"


@check("WEB-06", "웹서비스 파일 업로드 및 다운로드 제한", "웹서비스", "상", P)
def check_web06(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    notes = []
    limit = 100 * 1024 * 1024
    if apache_on:
        values = [int(item) for item in re.findall(r"^\s*LimitRequestBody\s+(\d+)", apache, re.I | re.M)]
        notes.append("Apache LimitRequestBody=" + (", ".join(str(v) for v in values) or "없음(무제한)"))
        if not values or any(value == 0 or value > limit for value in values):
            bad.append("Apache 본문 크기 제한이 없거나 100MB를 초과")
    if nginx_on:
        tokens = re.findall(r"^\s*client_max_body_size\s+([^;]+);", nginx, re.I | re.M)
        notes.append("nginx client_max_body_size=" + (", ".join(tokens) or "없음(기본 1MB)"))
        for token in tokens:
            size = _size(token)
            if size is None or size == 0 or size > limit:
                bad.append(f"nginx client_max_body_size {token}")
    if bad:
        return "취약", "업로드 본문 크기 제한이 없거나 100MB를 넘습니다.", "\n".join(notes + bad)
    return "양호", "업로드 본문 크기가 100MB 이하로 제한됩니다.", "\n".join(notes)


def _unsafe_root(path: str) -> bool:
    normal = path.rstrip("/") or "/"
    if normal in {"/", "/usr", "/etc", "/root", "/home", "/var"}:
        return True
    return normal.startswith("/etc/") or normal.startswith("/root/") or normal.startswith("/home/")


@check("WEB-07", "웹서비스 영역의 분리", "웹서비스", "상", P)
def check_web07(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    roots = _docroots(apache, nginx)
    if not roots:
        return "수동", "문서 루트를 찾지 못했습니다.", "DocumentRoot/root 없음"
    bad = [root for root in roots if _unsafe_root(root)]
    evidence = "\n".join(roots)
    if bad:
        return "취약", "문서 루트가 시스템 최상위, 홈, /etc 쪽에 있습니다.", evidence
    return "양호", "문서 루트가 시스템 디렉터리와 분리되어 있습니다.", evidence


@check("WEB-08", "웹서비스 정보 숨김", "웹서비스", "중", P)
def check_web08(ctx: LinuxContext):
    apache_on, nginx_on, _ap, _np, apache, nginx = _stacks(ctx)
    skipped = _na(apache_on, nginx_on)
    if skipped:
        return skipped
    bad = []
    notes = []
    if apache_on:
        tokens = re.findall(r"^\s*ServerTokens\s+(\S+)", apache, re.I | re.M)
        signature = re.findall(r"^\s*ServerSignature\s+(\S+)", apache, re.I | re.M)
        notes.append("ServerTokens=" + (", ".join(tokens) or "없음(기본 Full)"))
        notes.append("ServerSignature=" + (", ".join(signature) or "없음"))
        if not tokens or any(token.lower() not in {"prod", "productonly"} for token in tokens):
            bad.append("ServerTokens Prod 아님")
        if not signature or any(item.lower() != "off" for item in signature):
            bad.append("ServerSignature Off 아님")
    if nginx_on:
        tokens = re.findall(r"^\s*server_tokens\s+(\S+);", nginx, re.I | re.M)
        notes.append("server_tokens=" + (", ".join(tokens) or "없음(기본 on)"))
        if not tokens or any(token.lower() != "off" for token in tokens):
            bad.append("server_tokens off 아님")
    if bad:
        return "취약", "응답에 웹서버 버전 또는 서명 정보가 나올 수 있습니다.", "\n".join(notes + bad)
    return "양호", "버전 정보와 서버 서명이 숨겨져 있습니다.", "\n".join(notes)


def web_checks():
    order = [f"WEB-{index:02d}" for index in range(1, 9)]
    found = {fn.code: fn for fn in globals().values() if getattr(fn, "platform", None) == "linux" and str(getattr(fn, "code", "")).startswith("WEB-")}
    missing = [code for code in order if code not in found]
    if missing:
        raise RuntimeError("누락된 웹 항목: " + ", ".join(missing))
    return [found[code] for code in order]

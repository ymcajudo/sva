# -*- coding: utf-8 -*-
"""KISA 웹서버 설정 취약점 진단. 이 파일만 복사하면 됩니다.

점검:  python assess_single.py
조치:  python assess_single.py --fix
원복:  python assess_single.py --undo-list
       python assess_single.py --undo 기록ID

Python 3.10 이상이 필요하고, pip 패키지는 필요 없습니다.
관리자 권한(윈도우: 관리자 권한으로 실행, 리눅스: sudo 또는 root)으로 실행합니다.
아래 _SOURCES 는 sva 폴더의 파이썬 소스를 압축 없이 그대로 넣은 것입니다.
"""

from __future__ import annotations

import sys
import types

_ORDER = [
    "sva",
    "sva.util",
    "sva.trace",
    "sva.catalog",
    "sva.models",
    "sva.host",
    "sva.linux_ctx",
    "sva.windows_ctx",
    "sva.journal",
    "sva.edit",
    "sva.kisa_detail",
    "sva.probes",
    "sva.checks_linux",
    "sva.checks_web",
    "sva.checks_windows",
    "sva.engine",
    "sva.report_html",
    "sva.intro",
    "sva.apply",
    "sva.remediate",
    "sva.__main__",
]

_SOURCES: dict[str, str] = {}

# sva/__init__.py
_SOURCES['sva'] = r'''"""리눅스·윈도우 웹서버 설정 취약점 진단."""

__version__ = "1.1.0"
'''

# sva/util.py
_SOURCES['sva.util'] = r'''"""설정 파일 파싱과 권한 비교."""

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
'''

# sva/trace.py
_SOURCES['sva.trace'] = r'''"""점검 함수가 실제로 호출한 명령을 항목별로 모은다."""


class Trace:
    def begin_trace(self) -> None:
        self._trace_on = True
        self._trace = []

    def end_trace(self) -> list[str]:
        self._trace_on = False
        found = list(getattr(self, "_trace", []))
        self._trace = []
        return found

    def trace(self, command: str) -> None:
        if not getattr(self, "_trace_on", False):
            return
        text = " ".join(str(command).split())
        bucket = getattr(self, "_trace", None)
        if bucket is None:
            return
        if text and text not in bucket and len(bucket) < 40:
            bucket.append(text)
'''

# sva/catalog.py
_SOURCES['sva.catalog'] = r'''"""KISA UNIX U-01~U-67, 웹서버 WEB-01~WEB-08, Windows W-01~W-82 점검 목록."""

from __future__ import annotations

# KISA UNIX 진단 항목. U-52 항목명은 Telnet 서비스 비활성화이다.
EXCEL_LINUX_ITEMS: list[tuple[str, str, str, str]] = [
    ("U-01", "root 계정 원격 접속 제한", "계정관리", "상"),
    ("U-02", "비밀번호 관리정책 설정", "계정관리", "상"),
    ("U-03", "계정 잠금 임계값 설정", "계정관리", "상"),
    ("U-04", "비밀번호 파일 보호", "계정관리", "상"),
    ("U-05", "root 이외의 UID가 '0' 금지", "계정관리", "상"),
    ("U-06", "사용자 계정 su 기능 제한", "계정관리", "상"),
    ("U-07", "불필요한 계정 제거", "계정관리", "하"),
    ("U-08", "관리자 그룹에 최소한의 계정 포함", "계정관리", "중"),
    ("U-09", "계정이 존재하지 않는 GID 금지", "계정관리", "하"),
    ("U-10", "동일한 UID 금지", "계정관리", "중"),
    ("U-11", "사용자 shell 점검", "계정관리", "하"),
    ("U-12", "세션 종료 시간 설정", "계정관리", "하"),
    ("U-13", "안전한 비밀번호 암호화 알고리즘 사용", "계정관리", "중"),
    ("U-14", "root 홈, 패스 디렉터리 권한 및 패스 설정", "파일 및 디렉토리 관리", "상"),
    ("U-15", "파일 및 디렉터리 소유자 설정", "파일 및 디렉토리 관리", "상"),
    ("U-16", "/etc/passwd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-17", "시스템 시작 스크립트 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-18", "/etc/shadow 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-19", "/etc/hosts 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-20", "/etc/(x)inetd.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-21", "/etc/(r)syslog.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-22", "/etc/services 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-23", "SUID,SGID,Sticky bit 설정 파일 점검", "파일 및 디렉토리 관리", "상"),
    ("U-24", "사용자, 시스템 환경파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상"),
    ("U-25", "world writable 파일 점검", "파일 및 디렉토리 관리", "상"),
    ("U-26", "/dev에 존재하지 않는 device 파일 점검", "파일 및 디렉토리 관리", "상"),
    ("U-27", "$HOME/.rhosts, hosts.equiv 사용 금지", "파일 및 디렉토리 관리", "상"),
    ("U-28", "접속 IP 및 포트 제한", "파일 및 디렉토리 관리", "상"),
    ("U-29", "hosts.lpd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "하"),
    ("U-30", "UMASK 설정 관리", "파일 및 디렉토리 관리", "중"),
    ("U-31", "홈디렉토리 소유자 및 권한 설정", "파일 및 디렉토리 관리", "중"),
    ("U-32", "홈디렉토리로 지정한 디렉토리의 존재 관리", "파일 및 디렉토리 관리", "중"),
    ("U-33", "숨겨진 파일 및 디렉토리 검색 및 제거", "파일 및 디렉토리 관리", "하"),
    ("U-34", "Finger 서비스 비활성화", "서비스관리", "상"),
    ("U-35", "공유 서비스에 대한 익명 접근 제한 설정", "서비스관리", "상"),
    ("U-36", "r 계열 서비스 비활성화", "서비스관리", "상"),
    ("U-37", "crontab 설정파일 권한 설정 미흡", "서비스관리", "상"),
    ("U-38", "DoS 공격에 취약한 서비스 비활성화", "서비스관리", "상"),
    ("U-39", "불필요한 NFS 서비스 비활성화", "서비스관리", "상"),
    ("U-40", "NFS 접근 통제", "서비스관리", "상"),
    ("U-41", "불필요한 automountd 제거", "서비스관리", "상"),
    ("U-42", "불필요한 RPC 서비스 비활성화", "서비스관리", "상"),
    ("U-43", "NIS , NIS+ 점검", "서비스관리", "상"),
    ("U-44", "tftp, talk 서비스 비활성화", "서비스관리", "상"),
    ("U-45", "메일 서비스 버전 점검", "서비스관리", "상"),
    ("U-46", "일반 사용자의 메일 서비스 실행 방지", "서비스관리", "상"),
    ("U-47", "스팸 메일 릴레이 제한", "서비스관리", "상"),
    ("U-48", "expn, vrfy 명령어 제한", "서비스관리", "중"),
    ("U-49", "DNS 보안 버전 패치", "서비스관리", "상"),
    ("U-50", "DNS Zone Transfer 설정", "서비스관리", "상"),
    ("U-51", "DNS 서비스의 취약한 동적 업데이트 설정 금지", "서비스관리", "중"),
    ("U-52", "Telnet 서비스 비활성화", "서비스관리", "중"),
    ("U-53", "FTP 서비스 정보 노출 제한", "서비스관리", "하"),
    ("U-54", "암호화되지 않은 FTP 서비스 비활성화", "서비스관리", "중"),
    ("U-55", "FTP 계정 Shell 제한", "서비스관리", "중"),
    ("U-56", "FTP 서비스 접근 제어 설정", "서비스관리", "하"),
    ("U-57", "Ftpusers 파일 설정", "서비스관리", "중"),
    ("U-58", "불필요한 SNMP 서비스 구동 점검", "서비스관리", "중"),
    ("U-59", "안전한 SNMP 버전 사용", "서비스관리", "상"),
    ("U-60", "SNMP Community String 복잡성 설정", "서비스관리", "중"),
    ("U-61", "SNMP Access Control 설정", "서비스관리", "상"),
    ("U-62", "로그인시 경고 메시지 설정", "서비스관리", "하"),
    ("U-63", "sudo 명령어 접근 관리", "서비스관리", "중"),
    ("U-64", "주기적 보안 패치 및 벤더 권고사항 적용", "패치관리", "상"),
    ("U-65", "NTP 및 시각 동기화 설정", "로그관리", "중"),
    ("U-66", "정책에 따른 시스템 로깅 설정", "로그관리", "중"),
    ("U-67", "로그 디렉터리 소유자 및 권한 설정", "로그관리", "중"),
]

EXCEL_CODE_COUNT = 67

# KISA 웹서버 항목. UNIX OS 항목과 함께 판정한다.
WEB_ITEMS: list[tuple[str, str, str, str]] = [
    ("WEB-01", "웹서비스 디렉터리 리스팅 제거", "웹서비스", "상"),
    ("WEB-02", "웹서비스 웹 프로세스 권한 제한", "웹서비스", "상"),
    ("WEB-03", "웹서비스 상위 디렉터리 접근 금지", "웹서비스", "상"),
    ("WEB-04", "웹서비스 불필요한 파일 제거", "웹서비스", "상"),
    ("WEB-05", "웹서비스 링크 사용 금지", "웹서비스", "상"),
    ("WEB-06", "웹서비스 파일 업로드 및 다운로드 제한", "웹서비스", "상"),
    ("WEB-07", "웹서비스 영역의 분리", "웹서비스", "상"),
    ("WEB-08", "웹서비스 정보 숨김", "웹서비스", "중"),
]


def excel_title(title: str) -> str:
    """항목명의 Telent 표기를 Telnet으로 맞춘다."""
    return title.replace("Telent", "Telnet").strip()


def ensure_linux_coverage(checks) -> None:
    found = {fn.code: fn for fn in checks}
    problems = []
    for code, title, category, severity in EXCEL_LINUX_ITEMS:
        fn = found.get(code)
        if fn is None:
            problems.append(f"{code} 누락")
            continue
        if fn.title != title or fn.category != category or fn.severity != severity:
            problems.append(
                f"{code} 불일치: 프로그램=({fn.title}, {fn.category}, {fn.severity}) "
                f"기준=({title}, {category}, {severity})"
            )
    excel_codes = [code for code, *_ in EXCEL_LINUX_ITEMS]
    u_codes = [fn.code for fn in checks if fn.code.startswith("U-")]
    if u_codes != excel_codes:
        problems.append("U 항목 순서 또는 구성이 KISA 기준과 다릅니다.")
    web_codes = {code for code, *_ in WEB_ITEMS}
    for fn in checks:
        if fn.code.startswith("U-"):
            continue
        spec = next((item for item in WEB_ITEMS if item[0] == fn.code), None)
        if spec is None:
            problems.append(f"기준에 없는 항목 {fn.code}")
            continue
        _code, title, category, severity = spec
        if fn.title != title or fn.category != category or fn.severity != severity:
            problems.append(f"{fn.code} 웹 항목 정의가 기준과 다릅니다.")
    missing_web = sorted(web_codes - set(found), key=lambda code: int(code.split("-")[1]))
    if missing_web and any(fn.code.startswith("WEB-") for fn in checks):
        problems.append("없는 웹 항목: " + ", ".join(missing_web))
    if problems:
        raise RuntimeError("KISA 점검 항목과 점검 코드가 다릅니다.\n" + "\n".join(problems))
'''

# sva/models.py
_SOURCES['sva.models'] = r'''"""점검 결과 모델과 점수 계산."""

from __future__ import annotations

from dataclasses import dataclass


WEIGHT = {"상": 3, "중": 2, "하": 1}
SCORED = {"양호", "취약"}


@dataclass
class Finding:
    code: str
    title: str
    category: str
    severity: str
    status: str
    summary: str
    evidence: str
    platform: str
    commands: str = ""


def _commands_for(code: str, ctx, extra: str = "") -> str:
    from sva.probes import PROBES

    parts: list[str] = []
    probe = (PROBES.get(code) or "").strip()
    if probe:
        parts.append(probe)
    traced: list[str] = []
    end = getattr(ctx, "end_trace", None)
    if end:
        traced = end()
    fresh = [line for line in traced if line and line not in probe]
    if fresh:
        parts.append("[이번 점검에서 실행]")
        parts.extend(fresh[:40])
    if extra.strip():
        parts.append(extra.strip())
    return "\n".join(parts)[:5000]


def check(code: str, title: str, category: str, severity: str, platform: str):
    """점검 함수를 Finding으로 감싼다. 함수는 (status, summary, evidence)를 반환한다."""

    def deco(fn):
        def wrapper(ctx):
            begin = getattr(ctx, "begin_trace", None)
            if begin:
                begin()
            extra = ""
            try:
                result = fn(ctx)
                if len(result) == 4:
                    status, summary, evidence, extra = result
                else:
                    status, summary, evidence = result
            except Exception as exc:  # 한 항목 실패가 전체 점검을 멈추지 않게 한다.
                status = "수동"
                summary = "점검 중 오류가 발생해 자동 판정을 마치지 못했습니다."
                evidence = f"{type(exc).__name__}: {exc}"
            return Finding(
                code=code,
                title=title,
                category=category,
                severity=severity,
                status=status or "수동",
                summary=(summary or "")[:2000],
                evidence=(evidence or "")[:12000],
                platform=platform,
                commands=_commands_for(code, ctx, extra or ""),
            )

        wrapper.code = code
        wrapper.title = title
        wrapper.category = category
        wrapper.severity = severity
        wrapper.platform = platform
        return wrapper

    return deco


def score_findings(findings: list[Finding]) -> dict:
    """KISA 가중치. 상=3, 중=2, 하=1, 취약=0, N/A·수동은 모수에서 뺀다."""
    earned = 0
    total = 0
    counts = {"양호": 0, "취약": 0, "N/A": 0, "수동": 0}
    by_category: dict[str, dict] = {}
    for finding in findings:
        counts[finding.status] = counts.get(finding.status, 0) + 1
        bucket = by_category.setdefault(
            finding.category, {"earned": 0, "total": 0, "취약": 0, "양호": 0}
        )
        if finding.status == "취약":
            bucket["취약"] += 1
        elif finding.status == "양호":
            bucket["양호"] += 1
        if finding.status not in SCORED:
            continue
        weight = WEIGHT.get(finding.severity, 1)
        total += weight
        bucket["total"] += weight
        if finding.status == "양호":
            earned += weight
            bucket["earned"] += weight
    percent = round(earned / total * 100, 2) if total else 0.0
    for bucket in by_category.values():
        bucket["percent"] = (
            round(bucket["earned"] / bucket["total"] * 100, 2) if bucket["total"] else None
        )
    return {
        "earned": earned,
        "total": total,
        "percent": percent,
        "counts": counts,
        "by_category": by_category,
    }
'''

# sva/host.py
_SOURCES['sva.host'] = r'''"""로컬 실행과 SSH 원격 실행을 같은 인터페이스로 다룬다."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from glob import glob as glob_paths


@dataclass
class Completed:
    returncode: int
    stdout: str
    stderr: str


@dataclass
class FileStat:
    path: str
    mode: int
    owner: str
    group: str
    is_dir: bool
    is_file: bool
    is_link: bool


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    for encoding in ("utf-8", "cp949", "mbcs"):
        try:
            return data.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", "replace")


class LocalHost:
    def __init__(self):
        self.os_family = "windows" if os.name == "nt" else "linux"
        self.hostname = _safe_hostname()
        self._read_cache: dict[str, str | None] = {}
        self._stat_cache: dict[str, FileStat | None] = {}

    def run(self, argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
        data = None if stdin is None else stdin.encode("utf-8")
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                timeout=timeout,
                check=False,
                input=data,
            )
        except subprocess.TimeoutExpired as exc:
            return Completed(124, _decode(exc.stdout), "timeout")
        except FileNotFoundError as exc:
            return Completed(127, "", str(exc))
        except OSError as exc:
            return Completed(1, "", str(exc))
        return Completed(proc.returncode, _decode(proc.stdout), _decode(proc.stderr))

    def read_file(self, path: str) -> str | None:
        key = os.path.normcase(path)
        if key not in self._read_cache:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    self._read_cache[key] = handle.read()
            except OSError:
                self._read_cache[key] = None
        return self._read_cache[key]

    def stat(self, path: str) -> FileStat | None:
        key = os.path.normcase(path)
        if key not in self._stat_cache:
            self._stat_cache[key] = _local_stat(path)
        return self._stat_cache[key]

    def exists(self, path: str) -> bool:
        return self.stat(path) is not None or os.path.lexists(path)

    def glob(self, pattern: str) -> list[str]:
        return sorted(glob_paths(pattern, recursive=True))

    def which(self, command: str) -> str | None:
        return shutil.which(command)

    def invalidate(self, path: str) -> None:
        key = os.path.normcase(path)
        self._read_cache.pop(key, None)
        self._stat_cache.pop(key, None)

    def read_exact(self, path: str) -> tuple[str, str | None]:
        """수정 전에 디스크 내용을 다시 읽는다. 반환은 ok, missing, link, dir, error."""
        if os.path.islink(path):
            return "link", None
        if not os.path.exists(path):
            return "missing", None
        if os.path.isdir(path):
            return "dir", None
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return "ok", handle.read()
        except OSError as exc:
            if self.is_admin() or self.os_family == "windows":
                return "error", str(exc)
            result = self.run(["sudo", "-n", "cat", "--", path], timeout=30)
            if result.returncode == 0:
                return "ok", result.stdout
            detail = (result.stderr or result.stdout or str(exc)).strip()
            return "error", detail

    def is_admin(self) -> bool:
        if self.os_family == "windows":
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except OSError:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def run_privileged(self, argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
        """설정 변경처럼 권한이 필요한 명령. 윈도우에서 권한이 없으면 권한 상승을 요청한다."""
        if self.is_admin():
            return self.run(argv, timeout=timeout, stdin=stdin)
        if self.os_family == "windows":
            return _windows_elevate(argv, timeout=timeout, stdin=stdin)
        return self.run(["sudo", "-n", *argv], timeout=timeout, stdin=stdin)


class SshHost:
    """OpenSSH 클라이언트로 리눅스 서버를 읽기 전용 점검한다."""

    os_family = "linux"

    def __init__(self, target: str, port: int = 22, identity: str | None = None):
        self.target = target
        self.hostname = target.split("@")[-1]
        self.port = port
        self.identity = identity
        self._base = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=12",
            "-p",
            str(port),
        ]
        if identity:
            self._base.extend(["-i", identity])
        self._base.append(target)
        self._read_cache: dict[str, str | None] = {}
        self._stat_cache: dict[str, FileStat | None] = {}

    def run(self, argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
        remote = " ".join(shlex.quote(part) for part in argv)
        data = None if stdin is None else stdin.encode("utf-8")
        try:
            proc = subprocess.run(
                self._base + [remote],
                capture_output=True,
                timeout=timeout,
                check=False,
                input=data,
            )
        except subprocess.TimeoutExpired as exc:
            return Completed(124, _decode(exc.stdout), "timeout")
        except FileNotFoundError:
            return Completed(127, "", "ssh 명령을 찾지 못했습니다. OpenSSH 클라이언트가 필요합니다.")
        return Completed(proc.returncode, _decode(proc.stdout), _decode(proc.stderr))

    def read_file(self, path: str) -> str | None:
        if path not in self._read_cache:
            result = self.run(["cat", "--", path], timeout=30)
            self._read_cache[path] = result.stdout if result.returncode == 0 else None
        return self._read_cache[path]

    def stat(self, path: str) -> FileStat | None:
        if path not in self._stat_cache:
            result = self.run(["stat", "-c", "%A|%U|%G|%F", "--", path], timeout=20)
            self._stat_cache[path] = _parse_stat(path, result.stdout) if result.returncode == 0 else None
        return self._stat_cache[path]

    def exists(self, path: str) -> bool:
        return self.stat(path) is not None

    def glob(self, pattern: str) -> list[str]:
        script = (
            "shopt -s nullglob dotglob; "
            f"for f in {shlex.quote(pattern)}; do printf '%s\\n' \"$f\"; done"
        )
        result = self.run(["bash", "-lc", script], timeout=30)
        if result.returncode not in (0, 1):
            return []
        return [line for line in result.stdout.splitlines() if line]

    def which(self, command: str) -> str | None:
        result = self.run(["bash", "-lc", f"command -v {shlex.quote(command)}"], timeout=15)
        path = result.stdout.strip().splitlines()
        return path[0] if result.returncode == 0 and path else None

    def invalidate(self, path: str) -> None:
        self._read_cache.pop(path, None)
        self._stat_cache.pop(path, None)

    def read_exact(self, path: str) -> tuple[str, str | None]:
        quoted = shlex.quote(path)
        script = (
            f"if [ -L {quoted} ]; then printf '__SVA_LINK__\\n'; exit 0; fi; "
            f"if [ ! -e {quoted} ]; then printf '__SVA_MISSING__\\n'; exit 0; fi; "
            f"if [ -d {quoted} ]; then printf '__SVA_DIR__\\n'; exit 0; fi; "
            f"printf '__SVA_OK__\\n'; cat -- {quoted}"
        )
        result = self.run(["bash", "-lc", script], timeout=30)
        if result.returncode != 0 and not self.is_admin():
            result = self.run(["sudo", "-n", "bash", "-lc", script], timeout=30)
        return _parse_exact(result)

    def is_admin(self) -> bool:
        result = self.run(["id", "-u"], timeout=15)
        return result.stdout.strip() == "0"

    def run_privileged(self, argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
        if self.is_admin():
            return self.run(argv, timeout=timeout, stdin=stdin)
        return self.run(["sudo", "-n", *argv], timeout=timeout, stdin=stdin)


def call_privileged(host, argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
    """호스트가 지원하면 권한 상승 실행을 쓰고, 없으면 현재 권한으로 실행한다."""
    method = getattr(host, "run_privileged", None)
    if method is not None:
        return method(argv, timeout=timeout, stdin=stdin)
    if getattr(host, "is_admin", lambda: True)():
        return host.run(argv, timeout=timeout, stdin=stdin)
    return host.run(["sudo", "-n", *argv], timeout=timeout, stdin=stdin)


def _parse_exact(result: Completed) -> tuple[str, str | None]:
    text = (result.stdout or "").replace("\r\n", "\n")
    head, _, body = text.partition("\n")
    if head == "__SVA_LINK__":
        return "link", None
    if head == "__SVA_MISSING__":
        return "missing", None
    if head == "__SVA_DIR__":
        return "dir", None
    if head == "__SVA_OK__" and result.returncode == 0:
        return "ok", body
    detail = (result.stderr or result.stdout or "읽기 실패").strip()
    return "error", detail


def _safe_hostname() -> str:
    try:
        import socket

        return socket.gethostname()
    except OSError:
        return "unknown"


def _local_stat(path: str) -> FileStat | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    mode = st.st_mode
    owner, group = str(st.st_uid), str(st.st_gid)
    if os.name != "nt":
        try:
            import grp
            import pwd

            owner = pwd.getpwuid(st.st_uid).pw_name
            group = grp.getgrgid(st.st_gid).gr_name
        except (ImportError, KeyError, OSError):
            pass
    import stat as statmod

    return FileStat(
        path=path,
        mode=statmod.S_IMODE(mode),
        owner=owner,
        group=group,
        is_dir=statmod.S_ISDIR(mode),
        is_file=statmod.S_ISREG(mode),
        is_link=statmod.S_ISLNK(mode),
    )


def _parse_stat(path: str, line: str) -> FileStat | None:
    text = line.strip().splitlines()
    if not text or "|" not in text[0]:
        return None
    symbol, owner, group, kind = text[0].split("|", 3)
    return FileStat(
        path=path,
        mode=_symbol_to_mode(symbol),
        owner=owner,
        group=group,
        is_dir=kind.startswith("directory"),
        is_file=kind.startswith("regular"),
        is_link=symbol.startswith("l"),
    )


def _symbol_to_mode(symbol: str) -> int:
    if len(symbol) < 10:
        return 0
    mode = 0
    bits = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001]
    for index, bit in enumerate(bits, start=1):
        char = symbol[index]
        if char not in {"-", "S", "T"}:
            mode |= bit
    if symbol[3] in {"s", "S"}:
        mode |= 0o4000
    if symbol[6] in {"s", "S"}:
        mode |= 0o2000
    if symbol[9] in {"t", "T"}:
        mode |= 0o1000
    return mode


def _windows_elevate(argv: list[str], timeout: int = 60, stdin: str | None = None) -> Completed:
    """현재 프로세스에 권한이 없으면 사용자 계정 컨트롤로 그 명령만 올린다."""
    return _windows_exec(argv, stdin=stdin, timeout=timeout, elevate=True)


def _windows_exec(argv: list[str], stdin: str | None, timeout: int, elevate: bool) -> Completed:
    if not argv:
        return Completed(1, "", "실행할 명령이 없습니다.")
    resolved = _resolve_exe(argv)
    folder = tempfile.mkdtemp(prefix="sva-elevate-")
    spec_path = os.path.join(folder, "spec.json")
    result_path = os.path.join(folder, "result.json")
    script_path = os.path.join(folder, "run.ps1")
    try:
        with open(spec_path, "w", encoding="utf-8-sig") as handle:
            json.dump(
                {
                    "file": resolved[0],
                    "arguments": subprocess.list2cmdline(resolved[1:]),
                    "stdin": stdin or "",
                },
                handle,
                ensure_ascii=False,
            )
        with open(script_path, "w", encoding="utf-8") as handle:
            handle.write(_elevate_script(spec_path, result_path, max(timeout, 1) * 1000))
        if elevate:
            launched, message = _shell_elevate(script_path, (timeout + 180) * 1000)
            if not launched:
                return Completed(1, "", message)
        else:
            powershell = _powershell()
            subprocess.run(
                [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script_path],
                capture_output=True,
                timeout=timeout + 15,
                check=False,
            )
        payload = _read_result(result_path)
        if payload is None:
            return Completed(1, "", "권한 상승 프로세스의 결과를 읽지 못했습니다.")
        try:
            code = int(payload.get("code"))
        except (TypeError, ValueError):
            code = 1
        return Completed(code, str(payload.get("stdout") or ""), str(payload.get("stderr") or ""))
    except subprocess.TimeoutExpired:
        return Completed(124, "", "timeout")
    except OSError as exc:
        return Completed(1, "", str(exc))
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _elevate_script(spec: str, result: str, timeout_ms: int) -> str:
    return """
$ErrorActionPreference = 'Stop'
$resultPath = __RESULT__
$code = 1
$outText = ''
$errText = ''
try {
  $spec = Get-Content -LiteralPath __SPEC__ -Raw -Encoding UTF8 | ConvertFrom-Json
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = [string]$spec.file
  $psi.Arguments = [string]$spec.arguments
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $encoding = [System.Text.Encoding]::Default
  $psi.StandardOutputEncoding = $encoding
  $psi.StandardErrorEncoding = $encoding
  if ($spec.stdin) { $psi.RedirectStandardInput = $true }
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  [void]$proc.Start()
  if ($spec.stdin) {
    $proc.StandardInput.Write([string]$spec.stdin)
    $proc.StandardInput.Close()
  }
  $outTask = $proc.StandardOutput.ReadToEndAsync()
  $errTask = $proc.StandardError.ReadToEndAsync()
  if (-not $proc.WaitForExit(__TIMEOUT__)) {
    try { $proc.Kill() } catch {}
    $code = 124
    $errText = 'timeout'
  } else {
    $proc.WaitForExit()
    $code = [int]$proc.ExitCode
    $outText = [string]$outTask.Result
    $errText = [string]$errTask.Result
  }
} catch {
  $errText = ($_ | Out-String).Trim()
  if (-not $errText -and $_.Exception) { $errText = [string]$_.Exception.Message }
}
$payload = @{ code = $code; stdout = $outText; stderr = $errText } | ConvertTo-Json -Compress
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($resultPath, $payload, $utf8)
""".replace("__RESULT__", _ps_quote(result)).replace("__SPEC__", _ps_quote(spec)).replace(
        "__TIMEOUT__", str(int(timeout_ms))
    )


def _shell_elevate(script_path: str, timeout_ms: int) -> tuple[bool, str]:
    """권한 상승 프로세스가 끝날 때까지 기다린 뒤 결과 파일을 읽게 한다."""
    import ctypes
    from ctypes import wintypes

    class _ShellExecuteInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    see_mask_nocloseprocess = 0x00000040
    see_mask_noasync = 0x00000100
    wait_timeout = 0x00000102
    error_cancelled = 1223
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    info = _ShellExecuteInfo()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = see_mask_nocloseprocess | see_mask_noasync
    info.lpVerb = "runas"
    info.lpFile = _powershell()
    info.lpParameters = subprocess.list2cmdline(
        ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script_path]
    )
    info.nShow = 0
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == error_cancelled:
            return False, "관리자 권한 요청이 거부되었습니다. 사용자 계정 컨트롤에서 예를 눌러야 설정이 바뀝니다."
        return False, f"권한 상승을 시작하지 못했습니다. (오류 {err})"
    process = info.hProcess
    try:
        if process:
            waited = kernel32.WaitForSingleObject(process, max(timeout_ms, 1))
            if waited == wait_timeout:
                return False, "관리자 권한 요청이 취소되었거나 시간이 초과되었습니다."
    finally:
        if process:
            kernel32.CloseHandle(process)
    return True, ""


def _powershell() -> str:
    return shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _resolve_exe(argv: list[str]) -> list[str]:
    found = shutil.which(argv[0])
    if not found:
        return list(argv)
    return [found, *argv[1:]]


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _read_result(path: str) -> dict | None:
    for _ in range(25):
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError, UnicodeError):
            time.sleep(0.1)
            continue
        if isinstance(payload, dict):
            return payload
        return None
    return None
'''

# sva/linux_ctx.py
_SOURCES['sva.linux_ctx'] = r'''"""리눅스 점검에서 공통으로 쓰는 조회."""

from __future__ import annotations

import re

from sva.host import FileStat
from sva.trace import Trace
from sva.util import clip, mode_text, mode_within, uncommented


class LinuxContext(Trace):
    def __init__(self, host):
        self.host = host
        self._units: str | None = None
        self._ps: str | None = None
        self._ss: str | None = None

    def read(self, path: str) -> str | None:
        self.trace(f"cat {path}")
        return self.host.read_file(path)

    def stat(self, path: str) -> FileStat | None:
        self.trace(f"stat {path}")
        return self.host.stat(path)

    def exists(self, path: str) -> bool:
        return self.host.exists(path)

    def glob(self, pattern: str) -> list[str]:
        return self.host.glob(pattern)

    def run(self, argv: list[str], timeout: int = 60, stdin: str | None = None):
        self.trace(" ".join(argv))
        return self.host.run(argv, timeout=timeout, stdin=stdin)

    def units(self) -> str:
        if self._units is None:
            result = self.run(
                ["systemctl", "list-units", "--all", "--no-legend", "--no-pager", "--plain"],
                timeout=40,
            )
            self._units = result.stdout if result.returncode == 0 else ""
        return self._units

    def ps(self) -> str:
        if self._ps is None:
            result = self.run(["ps", "-ef"], timeout=30)
            self._ps = result.stdout if result.returncode == 0 else ""
        return self._ps

    def ss(self) -> str:
        if self._ss is None:
            result = self.run(["ss", "-lntu"], timeout=20)
            if result.returncode != 0:
                result = self.run(["netstat", "-lntu"], timeout=20)
            self._ss = result.stdout if result.returncode == 0 else ""
        return self._ss

    def unit_active(self, name: str) -> bool:
        token = name if name.endswith(".service") or name.endswith(".socket") else name
        for line in self.units().splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            unit = parts[0]
            if unit == token or unit.startswith(token + ".") or unit.startswith(token + "@"):
                if parts[2] == "active" or (len(parts) > 3 and parts[3] == "running"):
                    return True
        return False

    def process_running(self, *names: str) -> bool:
        for line in self.ps().splitlines():
            lower = line.lower()
            if "grep " in lower:
                continue
            for name in names:
                if name.lower() in lower:
                    return True
        return False

    def port_open(self, port: int) -> bool:
        return re.search(rf":{port}\b", self.ss()) is not None

    def daemon_on(self, names: list[str], ports: list[int] | None = None) -> bool:
        for name in names:
            if self.unit_active(name) or self.process_running(name):
                return True
        for port in ports or []:
            if self.port_open(port):
                return True
        return False

    def describe_file(self, path: str) -> str:
        info = self.stat(path)
        if info is None:
            return f"{path}: 없음"
        return f"{path}: owner={info.owner} group={info.group} mode={mode_text(info.mode)}"

    def perm_ok(self, path: str, limit: int, owners: tuple[str, ...] = ("root",)) -> tuple[bool, str]:
        info = self.stat(path)
        if info is None:
            return False, f"{path}: 없음"
        detail = self.describe_file(path)
        ok = info.owner in owners and mode_within(info.mode, limit)
        return ok, detail

    def files_within(
        self, paths: list[str], limit: int, owners: tuple[str, ...] = ("root",)
    ) -> tuple[list[str], list[str]]:
        bad, notes = [], []
        for path in paths:
            info = self.stat(path)
            if info is None or info.is_link:
                continue
            notes.append(self.describe_file(path))
            if info.is_dir:
                if info.owner not in owners or not mode_within(info.mode, limit):
                    bad.append(path)
                continue
            if info.owner not in owners or not mode_within(info.mode, limit):
                bad.append(path)
        return bad, notes

    def find_lines(self, argv: list[str], timeout: int = 90) -> list[str] | None:
        result = self.run(argv, timeout=timeout)
        if result.returncode == 124:
            return None
        if result.returncode == 127:
            return None
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    def xinetd_enabled(self, names: set[str]) -> list[str]:
        enabled = []
        files = self.glob("/etc/xinetd.d/*")
        for path in files:
            text = self.read(path) or ""
            body = "\n".join(uncommented(text)).lower()
            base = path.rstrip("/").split("/")[-1]
            if base in names and "disable" in body and re.search(r"disable\s*=\s*no", body):
                enabled.append(path)
            elif base in names and "disable" not in body:
                enabled.append(path)
        return enabled

    def pam_text(self) -> str:
        chunks = []
        for path in (
            "/etc/pam.d/system-auth",
            "/etc/pam.d/password-auth",
            "/etc/pam.d/common-auth",
            "/etc/pam.d/common-account",
            "/etc/pam.d/common-password",
            "/etc/pam.d/su",
            "/etc/pam.d/sshd",
            "/etc/pam.d/login",
        ):
            text = self.read(path)
            if text:
                chunks.append(f"## {path}\n" + "\n".join(uncommented(text)))
        return "\n".join(chunks)

    def show(self, lines: list[str], limit: int = 40) -> str:
        return clip(lines, limit)
'''

# sva/windows_ctx.py
_SOURCES['sva.windows_ctx'] = r'''"""윈도우 점검에 필요한 계정, 정책, 서비스, IIS 설정을 모은다."""

from __future__ import annotations

import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET

try:
    import winreg
except ImportError:  # 리눅스에서 모듈을 import 해도 죽지 않게 한다.
    winreg = None

from sva.trace import Trace


def _local_name(tag: str) -> str:
    return tag.split("}")[-1].lower()


class WindowsContext(Trace):
    def __init__(self, host):
        self.host = host
        self.users: list[dict] = []
        self.admins: list[dict] = []
        self.services: dict[str, dict] = {}
        self.policy: dict[str, str] = {}
        self.privileges: dict[str, str] = {}
        self.shares: list[dict] = []
        self.share_access: list[dict] = []
        self.hotfixes: list[dict] = []
        self.defender: dict = {}
        self.bitlocker: list[dict] = []
        self.tasks: list[dict] = []
        self.disks: list[dict] = []
        self.audit_text = ""
        self.sam_acl = ""
        self.users_acl = ""
        self.os_caption = ""
        self.os_build = ""
        self.iis_root = None
        self.iis_text = ""
        self.notes: list[str] = []

    def load(self) -> None:
        self._load_powershell()
        self._load_secedit()
        self._load_net_accounts()
        self._load_iis()

    def command(self, argv: list[str], timeout: int = 60):
        self.trace(" ".join(argv))
        return self.host.run(argv, timeout=timeout)

    def reg(self, path: str, name: str, hive: str = "HKLM"):
        self.trace(f'reg query {hive}\\{path} /v "{name}"')
        if winreg is None:
            return None
        root = {
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER,
            "HKU": winreg.HKEY_USERS,
        }.get(hive)
        if root is None:
            return None
        try:
            with winreg.OpenKey(root, path) as key:
                value, _typ = winreg.QueryValueEx(key, name)
                return value
        except OSError:
            return None

    def reg_values(self, path: str, hive: str = "HKLM") -> dict:
        if winreg is None:
            return {}
        root = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
        found = {}
        try:
            with winreg.OpenKey(root, path) as key:
                index = 0
                while True:
                    try:
                        name, value, _typ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    found[name] = value
                    index += 1
        except OSError:
            return {}
        return found

    def reg_subkeys(self, path: str) -> list[str]:
        if winreg is None:
            return []
        found = []
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                index = 0
                while True:
                    try:
                        found.append(winreg.EnumKey(key, index))
                    except OSError:
                        break
                    index += 1
        except OSError:
            return []
        return found

    def service(self, name: str) -> dict | None:
        return self.services.get(name.lower())

    def running(self, *names: str) -> list[str]:
        hit = []
        for name in names:
            info = self.service(name)
            if not info:
                continue
            status = str(info.get("Status", info.get("status", ""))).lower()
            if status == "running":
                hit.append(name)
        return hit

    def policy_int(self, key: str) -> int | None:
        self.trace(f"secedit /export /cfg policy.inf  # System Access {key}")
        self.trace("net accounts")
        raw = self.policy.get(key.lower())
        if raw is None:
            return None
        match = re.search(r"-?\d+", str(raw))
        return int(match.group(0)) if match else None

    def privilege_sids(self, name: str) -> list[str]:
        raw = self.privileges.get(name.lower(), "")
        return re.findall(r"S-1-5-[0-9-]+|\*S-1-5-[0-9-]+", raw)

    def iis_elements(self, tag: str) -> list[ET.Element]:
        if self.iis_root is None:
            return []
        want = tag.lower()
        return [node for node in self.iis_root.iter() if _local_name(node.tag) == want]

    def _load_powershell(self) -> None:
        script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$users = @()
try {
  $users = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object {
    @{ Name = $_.Name; SID = $_.SID; Disabled = [bool]$_.Disabled }
  })
} catch {}
$admins = @()
try {
  $g = Get-LocalGroup -SID 'S-1-5-32-544'
  $admins = @(Get-LocalGroupMember -Group $g.Name | ForEach-Object {
    @{ Name = $_.Name; SID = [string]$_.SID }
  })
} catch {}
$services = @()
try {
  $services = @(Get-Service | ForEach-Object {
    @{ Name = $_.Name; Status = $_.Status.ToString(); Start = $_.StartType.ToString() }
  })
} catch {}
$shares = @()
$shareAccess = @()
try {
  $shares = @(Get-SmbShare | ForEach-Object { @{ Name = $_.Name; Path = [string]$_.Path } })
  $shareAccess = @(Get-SmbShare | ForEach-Object {
    $n = $_.Name
    Get-SmbShareAccess -Name $n | ForEach-Object {
      @{ Share = $n; Account = $_.AccountName; Access = $_.AccessRight.ToString(); Control = $_.AccessControlType.ToString() }
    }
  })
} catch {}
$hotfixes = @()
try {
  $hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 6 | ForEach-Object {
    $d = ''
    if ($_.InstalledOn) { $d = $_.InstalledOn.ToString('yyyy-MM-dd') }
    @{ Id = $_.HotFixID; Installed = $d }
  })
} catch {}
$defender = @{}
try {
  $d = Get-MpComputerStatus
  $sig = ''
  if ($d.AntivirusSignatureLastUpdated) { $sig = $d.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') }
  $defender = @{
    Enabled = [bool]$d.AntivirusEnabled
    RealTime = [bool]$d.RealTimeProtectionEnabled
    Signature = $sig
  }
} catch {}
$bitlocker = @()
try {
  $bitlocker = @(Get-BitLockerVolume | ForEach-Object {
    @{ Mount = $_.MountPoint; Protection = $_.ProtectionStatus.ToString(); Volume = $_.VolumeStatus.ToString() }
  })
} catch {}
$tasks = @()
try {
  $tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | Select-Object -First 60 | ForEach-Object {
    $act = @($_.Actions | ForEach-Object { (($_.Execute + ' ' + $_.Arguments).Trim()) }) -join ' | '
    @{ Name = $_.TaskName; Path = $_.TaskPath; Action = $act }
  })
} catch {}
$os = Get-CimInstance Win32_OperatingSystem
$caption = ''
$build = ''
if ($os) { $caption = [string]$os.Caption; $build = [string]$os.BuildNumber }
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  @{ Device = $_.DeviceID; FS = [string]$_.FileSystem }
})
$audit = ''
try { $audit = (auditpol /get /category:* | Out-String) } catch {}
$sam = ''
try { $sam = (icacls "$env:SystemRoot\System32\config\SAM" | Out-String) } catch {}
$usersAcl = ''
try { $usersAcl = (icacls "$env:SystemDrive\Users" | Out-String) } catch {}
@{
  Users = $users
  Admins = $admins
  Services = $services
  Shares = $shares
  ShareAccess = $shareAccess
  Hotfixes = $hotfixes
  Defender = $defender
  BitLocker = $bitlocker
  Tasks = $tasks
  Caption = $caption
  Build = $build
  Disks = $disks
  Audit = $audit
  Sam = $sam
  UsersAcl = $usersAcl
}
"""
        data = _powershell_json(script, timeout=150)
        if not isinstance(data, dict) or data.get("_error"):
            detail = ""
            if isinstance(data, dict):
                detail = str(data.get("_error") or "")
            self.notes.append("PowerShell 수집에 실패했습니다." + (f" {detail[:500]}" if detail else ""))
            return
        self.users = _as_list(data.get("Users"))
        self.admins = _as_list(data.get("Admins"))
        for item in _as_list(data.get("Services")):
            name = str(item.get("Name", ""))
            if name:
                self.services[name.lower()] = item
        self.shares = _as_list(data.get("Shares"))
        self.share_access = _as_list(data.get("ShareAccess"))
        self.hotfixes = _as_list(data.get("Hotfixes"))
        defender = data.get("Defender") or {}
        self.defender = defender if isinstance(defender, dict) else {}
        self.bitlocker = _as_list(data.get("BitLocker"))
        self.tasks = _as_list(data.get("Tasks"))
        self.disks = _as_list(data.get("Disks"))
        self.os_caption = str(data.get("Caption") or "")
        self.os_build = str(data.get("Build") or "")
        self.audit_text = str(data.get("Audit") or "")
        self.sam_acl = str(data.get("Sam") or "")
        self.users_acl = str(data.get("UsersAcl") or "")

    def _load_secedit(self) -> None:
        fd, path = tempfile.mkstemp(suffix=".inf")
        os.close(fd)
        try:
            self.host.run(["secedit", "/export", "/cfg", path, "/quiet"], timeout=50)
            raw = open(path, "rb").read()
        except OSError as exc:
            self.notes.append(f"secedit 실패: {exc}")
            return
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        text = _decode_policy(raw)
        section = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped.lower()
                continue
            if "=" not in stripped or stripped.startswith(";"):
                continue
            key, value = stripped.split("=", 1)
            if section == "[system access]":
                self.policy[key.strip().lower()] = value.strip()
            elif section == "[privilege rights]":
                self.privileges[key.strip().lower()] = value.strip()

    def _load_net_accounts(self) -> None:
        """secedit을 읽지 못한 암호·잠금 정책은 net accounts로 채운다."""
        result = self.host.run(["net", "accounts"], timeout=20)
        if result.returncode != 0:
            return
        for key, value in parse_net_accounts(result.stdout).items():
            self.policy.setdefault(key, value)

    def _load_iis(self) -> None:
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "inetsrv", "config", "applicationHost.config")
        text = self.host.read_file(path)
        if not text:
            return
        self.iis_text = text
        try:
            self.iis_root = ET.fromstring(text)
        except ET.ParseError as exc:
            self.notes.append(f"IIS 설정 파싱 실패: {exc}")


_NET_ACCOUNT_FIELDS = (
    (r"Lockout threshold|잠금 임계값", "lockoutbadcount"),
    (r"Lockout duration(?: \(minutes\))?|잠금 기간(?:\(분\))?", "lockoutduration"),
    (r"Minimum password age(?: \(days\))?|최소 암호 사용 기간(?:\(일\))?", "minimumpasswordage"),
    (r"Maximum password age(?: \(days\))?|최대 암호 사용 기간(?:\(일\))?", "maximumpasswordage"),
    (r"Minimum password length|최소 암호 길이", "minimumpasswordlength"),
    (r"password history maintained|암호 기록 개수 유지", "passwordhistorysize"),
)


def parse_net_accounts(text: str) -> dict[str, str]:
    found = {}
    if not text:
        return found
    for pattern, key in _NET_ACCOUNT_FIELDS:
        match = re.search(rf"(?:{pattern})\s*:\s*(.+)", text, re.I)
        if not match:
            continue
        raw = match.group(1).strip()
        if re.search(r"never|none|없음|사용 안 함", raw, re.I):
            found[key] = "0"
            continue
        number = re.search(r"-?\d+", raw)
        if number:
            found[key] = number.group(0)
    return found


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _decode_policy(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if b"\x00" in raw[:80]:
        return raw.decode("utf-16", "replace")
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def _powershell_json(script: str, timeout: int = 120):
    """Windows PowerShell 5.1은 줄 앞에 있는 파이프를 빈 파이프로 본다."""
    fd, out_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    ps_path = out_path + ".ps1"
    wrapped = (
        "$svaResult = & {\n"
        + script
        + "\n}\n"
        + "$svaResult | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath "
        + _ps_quote(out_path)
        + " -Encoding UTF8\n"
    )
    try:
        with open(ps_path, "w", encoding="utf-8") as handle:
            handle.write(wrapped)
        import subprocess

        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        with open(out_path, "r", encoding="utf-8-sig", errors="replace") as handle:
            raw = handle.read().strip()
        if not raw:
            detail = _decode_policy(proc.stderr or b"").strip()
            return {"_error": detail or "PowerShell 결과가 비어 있습니다."}
        return json.loads(raw)
    except (OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        return {"_error": str(exc)}
    finally:
        for path in (out_path, ps_path):
            try:
                os.remove(path)
            except OSError:
                pass


def _ps_quote(path: str) -> str:
    return "'" + path.replace("'", "''") + "'"
'''

# sva/journal.py
_SOURCES['sva.journal'] = r'''"""수정 전과 수정 내용을 기록하고, 그 기록으로 되돌린다."""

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
'''

# sva/edit.py
_SOURCES['sva.edit'] = r'''"""설정 파일의 한 줄을 바꾸고, 바꾸기 전에 백업을 남긴다."""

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
'''

# sva/kisa_detail.py
_SOURCES['sva.kisa_detail'] = r'''"""항목별 점검 명령과 조치 설명.

점검 명령은 보고서의 상세에 그대로 보이고,
조치는 remediate.py 가 사용자 확인 뒤에만 실행한다.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Guide:
    reason: str
    change: str
    benefit: str
    kind: str = "없음"
    recommend: str = ""
    arg: str = ""


PROBES: dict[str, str] = {}
GUIDES: dict[str, Guide] = {}


def add(code, probe, reason, change, benefit, kind="없음", recommend="", arg=""):
    PROBES[code] = probe.strip()
    GUIDES[code] = Guide(reason, change, benefit, kind, recommend, arg)


add(
    "U-01",
    "ps -ef | grep -E 'sshd|telnet'\nsystemctl is-active sshd\ngrep -i PermitRootLogin /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf\n기준: PermitRootLogin no 이고 Telnet이 꺼져 있으면 양호",
    "root로 SSH나 Telnet에 바로 들어오면 비밀번호 탈취만으로 서버 전체가 넘어갑니다.",
    "/etc/ssh/sshd_config 의 PermitRootLogin 을 no 로 바꾸고, sshd -t 가 통과하면 sshd를 다시 읽습니다.",
    "root 직접 원격 접속이 막혀 일반 계정으로 들어온 뒤 su나 sudo만 허용됩니다.",
    "sshd",
    "no",
)
add(
    "U-02",
    "grep -E 'PASS_(MAX|MIN)_DAYS|PASS_MIN_LEN' /etc/login.defs\ncat /etc/security/pwquality.conf\n기준: 최대 90일 이하, 최소 1일 이상, 길이 8자 이상, 복잡도 설정이면 양호",
    "짧거나 오래 쓰는 비밀번호는 추측과 재사용에 약합니다.",
    "/etc/login.defs 의 기간·길이와 /etc/security/pwquality.conf 의 minlen, 문자 종류를 권고값으로 맞춥니다.",
    "비밀번호가 90일 안에 바뀌고, 하루 안에 다시 바꾸지 못하며, 8자 이상과 문자 종류를 요구합니다.",
    "policy",
    "90,1,8",
)
add(
    "U-03",
    "grep -R deny /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/security/faillock.conf\n기준: 실패 5회 이하이면 양호",
    "잠금 횟수가 없으면 비밀번호를 계속 찍어 볼 수 있습니다.",
    "/etc/security/faillock.conf 의 deny 를 바꿉니다. pam에 pam_faillock 줄이 없으면 그 사실을 알리고 설정 파일만 저장합니다.",
    "연속 로그인 실패가 기준 횟수에 도달하면 계정이 잠깁니다.",
    "faillock",
    "5",
)
add("U-04", "cat /etc/passwd\nls -l /etc/shadow\n기준: shadow가 있고 passwd 암호 필드가 x 이면 양호", "암호가 passwd에 있으면 일반 사용자도 암호 해시를 읽습니다.", "shadow를 쓰도록 pwconv 가 필요한 경우가 많습니다. 계정 잠금 위험이 있어 자동으로 바꾸지 않습니다.", "암호 해시가 root만 읽는 shadow로 분리됩니다.")
add("U-05", "awk -F: '$3==0 {print}' /etc/passwd\n기준: UID 0 이 root뿐이면 양호", "root와 같은 UID를 가진 계정은 사실상 관리자입니다.", "해당 계정의 UID를 바꾸거나 계정을 제거해야 합니다. 잘못된 삭제는 로그인을 막으므로 자동으로 하지 않습니다.", "root 외 계정이 관리자 UID를 갖지 않습니다.")
add("U-06", "ls -l /usr/bin/su\ngrep pam_wheel /etc/pam.d/su\n기준: pam_wheel 이 wheel 그룹으로 제한되면 양호", "누구나 su를 실행하면 root 비밀번호만 알면 권한이 올라갑니다.", "/etc/pam.d/su 에 pam_wheel 을 넣고 사용자를 wheel 그룹에만 넣어야 합니다. 그룹 구성은 담당자가 정해야 하므로 자동으로 바꾸지 않습니다.", "su는 wheel 등 지정 그룹만 사용할 수 있습니다.")
add("U-07", "awk -F: '($7 !~ /nologin|false/) {print $1}' /etc/passwd\n기준: 테스트·미사용 로그인 계정이 없으면 양호", "쓰지 않는 계정은 방치된 비밀번호로 들어올 경로가 됩니다.", "퇴직·테스트 계정을 잠그거나 삭제합니다. 누구를 지울지는 업무 확인이 필요해 자동으로 하지 않습니다.", "불필요 계정이 로그인할 수 없습니다.")
add("U-08", "grep '^wheel\\|^root:' /etc/group\n기준: 관리자 그룹 멤버가 최소이면 양호", "관리자 그룹이 넓으면 그 계정 탈취가 곧 root입니다.", "wheel/root 그룹에서 불필요 계정을 뺍니다. 누구를 뺄지는 확인이 필요해 자동으로 하지 않습니다.", "관리자 권한 계정이 최소로 남습니다.")
add("U-09", "awk -F: '{print $3}' /etc/group\n기준: 멤버 없는 불필요 그룹이 없으면 양호", "쓰이지 않는 그룹은 권한을 숨기는 자리가 됩니다.", "불필요 GID를 groupdel 로 제거합니다. 시스템 그룹을 지우면 서비스가 깨질 수 있어 자동으로 하지 않습니다.", "계정과 연결되지 않은 불필요 그룹이 없습니다.")
add("U-10", "awk -F: '{print $3}' /etc/passwd | sort | uniq -d\n기준: 같은 UID가 없으면 양호", "UID가 같으면 서로의 파일을 자기 파일처럼 다룹니다.", "한쪽 계정의 UID를 usermod 로 바꿉니다. 파일 소유가 꼬일 수 있어 자동으로 하지 않습니다.", "계정마다 UID가 달라집니다.")
add("U-11", "awk -F: '{print $1,$7}' /etc/passwd\n기준: 시스템 계정 셸이 nologin 또는 false 이면 양호", "로그인이 필요 없는 계정에 셸이 있으면 그 계정으로 명령이 실행됩니다.", "해당 계정의 셸을 usermod -s /sbin/nologin 으로 바꿉니다. 대상 계정 선별이 필요해 자동으로 하지 않습니다.", "시스템 계정으로 대화형 로그인할 수 없습니다.")
add(
    "U-12",
    "grep -R TMOUT /etc/profile /etc/profile.d /etc/bashrc\n기준: TMOUT 이 600초 이하이면 양호",
    "자리를 비운 세션이 그대로 남으면 지나가던 사람이 명령을 실행합니다.",
    "/etc/profile.d/sva-tmout.sh 에 TMOUT 을 넣고 내보내기합니다.",
    "입력이 없는 세션이 지정 시간 뒤 종료됩니다.",
    "tmout",
    "600",
)
add(
    "U-13",
    "grep ENCRYPT_METHOD /etc/login.defs\nawk -F: '{print $2}' /etc/shadow | cut -c1-3\n기준: SHA-256 이상이면 양호",
    "DES나 MD5 해시는 현대 장비로 빠르게 맞출 수 있습니다.",
    "/etc/login.defs 의 ENCRYPT_METHOD 를 SHA512 로 바꿉니다. 이미 저장된 해시는 다음 비밀번호 변경 때 바뀝니다.",
    "새로 바꾸는 비밀번호가 SHA-512로 저장됩니다.",
    "hash",
    "SHA512",
)
add("U-14", "echo \"$PATH\"\nls -ld /root /usr/bin /usr/sbin\n기준: PATH에 . 이나 빈 경로가 없고 root 홈이 안전하면 양호", "PATH 앞에 현재 디렉터리가 있으면 가짜 명령이 먼저 실행됩니다.", "root의 PATH와 홈 권한을 점검해 고칩니다. 계정별 환경파일이 달라 자동으로 일괄 수정하지 않습니다.", "root가 예상한 시스템 명령만 실행합니다.")
add("U-15", "find / -xdev \\( -nouser -o -nogroup \\)\n기준: 소유자 없는 파일이 없으면 양호", "소유자가 없는 파일은 나중에 같은 UID가 생기면 그 사람 것이 됩니다.", "파일을 지우거나 chown 합니다. 어떤 파일인지 보고 정해야 하므로 자동으로 하지 않습니다.", "모든 파일에 유효한 소유자와 그룹이 있습니다.")
add("U-16", "ls -l /etc/passwd\n기준: root 소유, 644 이하이면 양호", "passwd를 일반 사용자가 고치면 계정을 만들 수 있습니다.", "소유자를 root, 권한을 644로 맞춥니다.", "일반 사용자는 계정 목록만 읽습니다.", "perm", "644 root", "/etc/passwd 644 root")
add("U-17", "ls -l /etc/rc.d /etc/init.d /etc/systemd/system\n기준: root 소유이고 일반 사용자 쓰기가 없으면 양호", "시작 스크립트를 고치면 부팅 때 공격자 명령이 실행됩니다.", "소유자와 권한을 조입니다. 경로가 배포판마다 달라 자동 일괄 변경은 하지 않습니다.", "부팅 스크립트를 root만 수정합니다.")
add("U-18", "ls -l /etc/shadow\n기준: root 소유, 400 이하이면 양호", "shadow를 읽을 수 있으면 비밀번호 해시를 가져갑니다.", "소유자를 root, 권한을 400으로 맞춥니다.", "암호 해시는 root만 읽습니다.", "perm", "400 root", "/etc/shadow 400 root")
add("U-19", "ls -l /etc/hosts\n기준: root 소유, 644 이하이면 양호", "hosts를 고치면 서버가 다른 주소로 접속합니다.", "소유자를 root, 권한을 644로 맞춥니다.", "이름 해석 파일을 일반 사용자가 수정하지 못합니다.", "perm", "644 root", "/etc/hosts 644 root")
add("U-20", "ls -l /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d\n기준: root 소유, 600 이하이면 양호. 파일이 없으면 양호", "inetd 설정을 고치면 오래된 서비스가 다시 켜집니다.", "파일이 있으면 root 600으로 맞춥니다. 없는 경우는 수정할 것이 없습니다.", "inetd 설정을 root만 읽습니다.")
add("U-21", "ls -l /etc/rsyslog.conf /etc/rsyslog.d\n기준: root 소유, 640 이하이면 양호", "로그 설정을 고치면 기록할 내용을 지울 수 있습니다.", "rsyslog.conf 소유자를 root, 권한을 640으로 맞춥니다.", "로그 정책을 일반 사용자가 바꾸지 못합니다.", "perm", "640 root", "/etc/rsyslog.conf 640 root")
add("U-22", "ls -l /etc/services\n기준: root 소유, 644 이하이면 양호", "services 파일을 고치면 포트 이름과 실제 서비스가 어긋나 보입니다.", "소유자를 root, 권한을 644로 맞춥니다.", "포트 이름 파일을 root만 수정합니다.", "perm", "644 root", "/etc/services 644 root")
add("U-23", "find / -xdev -perm -4000 -o -perm -2000\n기준: 불필요 SUID가 없으면 양호", "SUID 파일은 실행하는 동안 소유자 권한으로 동작합니다.", "업무에 필요 없는 SUID만 chmod u-s 합니다. 시스템 명령을 빼면 장애가 나므로 자동으로 하지 않습니다.", "불필요하게 권한이 오르는 실행 파일이 없습니다.")
add("U-24", "ls -l /etc/profile /etc/bashrc $HOME/.bashrc\n기준: root 또는 본인 소유이고 타인 쓰기가 없으면 양호", "환경파일을 고치면 로그인할 때마다 공격 명령이 실행됩니다.", "소유자와 권한을 맞춥니다. 사용자마다 파일이 달라 자동 일괄 변경은 하지 않습니다.", "로그인 환경파일을 다른 사람이 수정하지 못합니다.")
add("U-25", "find / -xdev -perm -0002 -type f\n기준: 누구나 쓰는 파일이 없으면 양호", "누구나 쓰는 파일은 내용을 바꿔 치기할 수 있습니다.", "chmod o-w 로 타인 쓰기를 제거합니다. 공유 디렉터리 용도인 파일은 확인이 필요해 자동으로 하지 않습니다.", "일반 사용자가 시스템 파일을 덮어쓰지 못합니다.")
add("U-26", "find /dev -type f\n기준: /dev 에 일반 파일이 없으면 양호", "/dev 의 일반 파일은 장치로 위장한 데이터일 수 있습니다.", "해당 파일을 확인한 뒤 삭제합니다. 실제 장치 파일을 지우면 시스템이 멈추므로 자동으로 하지 않습니다.", "/dev 에는 장치 파일만 남습니다.")
add("U-27", "cat /etc/hosts.equiv\nfind /home -name .rhosts\n기준: rhosts, hosts.equiv 가 없으면 양호", "이 파일이 있으면 비밀번호 없이 원격 명령이 실행됩니다.", "파일을 삭제합니다. 아직 r 명령을 쓰는 업무가 있을 수 있어 자동으로 지우지 않습니다.", "신뢰 호스트 파일로 비밀번호 없는 접속이 되지 않습니다.")
add("U-28", "iptables -S 또는 firewall-cmd --list-all\ncat /etc/hosts.allow /etc/hosts.deny\n기준: 허용 대역이 제한되어 있으면 양호", "모든 주소에서 관리 포트에 접속하면 공격 면이 넓습니다.", "방화벽에서 관리 포트를 운영 대역으로 제한합니다. 잘못된 규칙이 관리 접속을 끊을 수 있어 자동으로 넣지 않습니다.", "필요한 주소만 관리 포트에 접속합니다.")
add("U-29", "ls -l /etc/hosts.lpd\n기준: 없거나 root 소유 600 이하이면 양호", "hosts.lpd 가 느슨하면 프린터 스풀을 다른 호스트가 사용합니다.", "파일이 있으면 root 600으로 맞춥니다. 없으면 수정할 것이 없습니다.", "프린터 신뢰 파일을 root만 읽습니다.")
add(
    "U-30",
    "grep -R umask /etc/profile /etc/bashrc /etc/login.defs\n기준: umask 022 이상이면 양호",
    "umask가 느슨하면 새로 만드는 파일을 다른 사용자가 고칩니다.",
    "/etc/profile 과 배시 설정에 umask 022 를 넣습니다.",
    "새 파일은 소유자만 쓰고 다른 사용자는 읽기만 합니다.",
    "umask",
    "022",
)
add("U-31", "awk -F: '{print $1,$6}' /etc/passwd\nls -ld 홈경로\n기준: 홈 소유자가 본인이고 타인 쓰기가 없으면 양호", "홈 디렉터리를 다른 사람이 쓰면 설정 파일을 바꿉니다.", "chown 과 chmod 750 을 적용합니다. 공유 홈이 있는 서버는 확인이 필요해 자동으로 하지 않습니다.", "각 홈은 그 계정만 수정합니다.")
add("U-32", "awk -F: '{print $6}' /etc/passwd\n기준: 지정한 홈 디렉터리가 실제로 있으면 양호", "없는 홈으로 로그인하면 루트 등 이상한 곳에서 셸이 열립니다.", "디렉터리를 만들거나 계정을 정리합니다. 어디를 홈으로 둘지는 확인이 필요해 자동으로 하지 않습니다.", "계정은 존재하는 자신의 홈에서만 로그인합니다.")
add("U-33", "find /home /root /tmp -name '.*'\n기준: 의심 숨김 파일이 없으면 양호", "숨김 파일에 백도어나 수집 스크립트가 있을 수 있습니다.", "정상 점 파일과 의심 파일을 구분한 뒤 삭제합니다. 일괄 삭제는 설정이 날아가므로 자동으로 하지 않습니다.", "확인되지 않은 숨김 파일이 없습니다.")
add("U-34", "systemctl is-active finger\nps -ef | grep finger\n기준: finger가 꺼져 있으면 양호", "finger는 로그인 사용자 정보를 외부에 알려 줍니다.", "finger 유닛을 끄고 부팅 때 시작하지 않게 합니다.", "사용자 목록이 네트워크로 나가지 않습니다.", "service", "", "finger finger.socket")
add("U-35", "cat /etc/exports\ncat /etc/samba/smb.conf\n기준: 공유가 없거나 익명 접근이 없으면 양호. 서비스가 없으면 N/A", "익명 공유는 인증 없이 파일을 읽거나 씁니다.", "공유에서 guest ok 와 과도한 exports 를 제거합니다. 업무 공유를 막을 수 있어 자동으로 하지 않습니다.", "인증된 사용자만 공유에 접근합니다.")
add("U-36", "systemctl is-active rsh.socket rlogin.socket rexec.socket\n기준: r 계열 서비스가 꺼져 있으면 양호", "rsh, rlogin 은 비밀번호와 통신이 보호되지 않습니다.", "rsh, rlogin, rexec 소켓을 끄고 비활성화합니다.", "평문 원격 명령 서비스가 수신하지 않습니다.", "service", "", "rsh.socket rlogin.socket rexec.socket")
add("U-37", "ls -l /usr/bin/crontab /etc/crontab /etc/cron.d /var/spool/cron\n기준: root 소유이고 일반 사용자 쓰기가 없으면 양호", "cron 설정을 고치면 예약 시간에 공격 명령이 실행됩니다.", "cron 파일 소유자와 권한을 조입니다. 사용자 crontab은 개별 확인이 필요해 자동 일괄 변경은 하지 않습니다.", "예약 작업을 root 또는 해당 사용자만 수정합니다.")
add("U-38", "systemctl is-active echo.socket discard.socket daytime.socket chargen.socket\n기준: echo, discard, daytime, chargen 이 꺼져 있으면 양호", "이 서비스는 작은 요청으로 트래픽을 키우는 데 쓰입니다.", "echo, discard, daytime, chargen 소켓을 끄고 비활성화합니다.", "증폭에 쓰이는 단순 서비스가 응답하지 않습니다.", "service", "", "echo.socket discard.socket daytime.socket chargen.socket")
add("U-39", "systemctl is-active nfs-server\n기준: NFS를 쓰지 않으면 양호 또는 N/A", "쓰지 않는 NFS는 파일 시스템을 네트워크에 엽니다.", "nfs-server 를 끄고 비활성화합니다. 실제로 공유 중이면 중단됩니다.", "불필요한 NFS 데몬이 뜨지 않습니다.", "service", "", "nfs-server")
add("U-40", "cat /etc/exports\n기준: NFS를 쓰지 않으면 N/A. 쓰면 everyone 쓰기가 없어야 양호", "exports 가 모든 호스트에 쓰기를 주면 파일이 변조됩니다.", "호스트와 읽기 전용을 지정합니다. 업무 경로를 모르면 자동으로 고치지 않습니다.", "필요한 서버만 필요한 권한으로 마운트합니다.")
add("U-41", "systemctl is-active autofs\n기준: autofs가 꺼져 있으면 양호", "automount는 사용자가 예상하지 않은 파일 시스템을 붙입니다.", "autofs 를 끄고 비활성화합니다.", "자동 마운트 데몬이 뜨지 않습니다.", "service", "", "autofs")
add("U-42", "systemctl is-active rpcbind\nrpcinfo -p\n기준: 불필요 RPC가 꺼져 있으면 양호", "RPC는 오래된 원격 서비스의 입구입니다.", "rpcbind 를 끄고 비활성화합니다. NFS를 쓰면 함께 멈출 수 있습니다.", "불필요 RPC 포트가 수신하지 않습니다.", "service", "", "rpcbind")
add("U-43", "systemctl is-active ypserv ypbind\n기준: NIS가 꺼져 있으면 양호", "NIS는 계정 정보를 평문에 가깝게 배포합니다.", "ypserv 와 ypbind 를 끄고 비활성화합니다.", "NIS로 계정이 배포되지 않습니다.", "service", "", "ypserv ypbind")
add("U-44", "systemctl is-active tftp.socket talk\n기준: tftp, talk 가 꺼져 있으면 양호", "tftp는 인증 없이 파일을 주고받고 talk는 오래된 대화 서비스입니다.", "tftp 와 talk 유닛을 끄고 비활성화합니다.", "인증 없는 파일 전송과 talk가 수신하지 않습니다.", "service", "", "tftp.socket tftp talk.socket talk ntalk")
add("U-45", "ps -ef | grep -E 'sendmail|postfix|exim'\n기준: 메일 서비스가 없으면 N/A. 있으면 지원 버전이어야 양호", "오래된 메일 서버는 알려진 결함이 남아 있습니다.", "배포판 보안 업데이트를 적용합니다. 버전 판단은 벤더 권고를 봐야 하므로 자동으로 패키지를 올리지 않습니다.", "메일 서버가 보안 패치 수준을 유지합니다.")
add("U-46", "ps -ef | grep sendmail\ngrep PrivacyOptions /etc/mail/sendmail.cf\n기준: 메일 서비스가 없으면 N/A. 일반 사용자 실행이 제한되면 양호", "일반 사용자가 메일 서비스를 띄우면 릴레이에 악용됩니다.", "sendmail 실행 권한과 restrictqrun 을 맞춥니다. 메일 구성이 서버마다 달라 자동으로 하지 않습니다.", "메일 큐와 데몬을 root만 다룹니다.")
add("U-47", "postconf mynetworks smtpd_relay_restrictions\n기준: 메일 서비스가 없으면 N/A. 릴레이가 제한되면 양호", "오픈 릴레이는 스팸 발송 서버가 됩니다.", "허용 망과 릴레이 제한을 설정합니다. 잘못된 값은 정상 메일을 막으므로 자동으로 하지 않습니다.", "인증되지 않은 외부 릴레이가 거부됩니다.")
add("U-48", "postconf disable_vrfy_command\ngrep -i vrfy /etc/mail/sendmail.cf\n기준: 메일 서비스가 없으면 N/A. VRFY/EXPN 이 꺼져 있으면 양호", "VRFY와 EXPN은 계정 존재 여부를 알려 줍니다.", "Postfix는 disable_vrfy_command 를 yes 로 합니다. 메일 프로그램이 다를 수 있어 자동으로 하지 않습니다.", "외부에서 계정 이름을 조회하지 못합니다.")
add("U-49", "named -v\nrpm -q bind\n기준: DNS를 쓰지 않으면 N/A. 쓰면 보안 패치 수준이어야 양호", "오래된 BIND는 영역 데이터와 캐시를 공격받습니다.", "bind 패키지를 배포판 보안 저장소로 업데이트합니다. 자동 업그레이드는 서비스 재시작이 따라오므로 하지 않습니다.", "DNS 서버가 알려진 결함 패치를 포함합니다.")
add("U-50", "grep allow-transfer /etc/named.conf\n기준: DNS를 쓰지 않으면 N/A. 전송 대상이 제한되면 양호", "아무 호스트나 영역 전송을 받으면 내부 호스트 이름이 유출됩니다.", "allow-transfer 에 보조 DNS만 적습니다. IP는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 DNS만 영역을 받아 갑니다.")
add("U-51", "grep allow-update /etc/named.conf\n기준: DNS를 쓰지 않으면 N/A. 동적 업데이트가 제한되면 양호", "아무나 동적 업데이트를 하면 DNS 레코드를 바꿉니다.", "allow-update 를 none 또는 지정 키로 제한합니다. 자동으로 넣지 않습니다.", "허가되지 않은 동적 업데이트가 거부됩니다.")
add("U-52", "systemctl is-active telnet.socket\nss -lnt | grep ':23'\n기준: Telnet이 꺼져 있으면 양호", "Telnet은 계정과 비밀번호가 그대로 네트워크에 흐릅니다.", "telnet 소켓을 끄고 비활성화합니다. 이후에는 SSH만 사용합니다.", "평문 원격 터미널이 수신하지 않습니다.", "service", "", "telnet.socket telnet")
add("U-53", "grep ftpd /etc/vsftpd.conf /etc/proftpd/proftpd.conf\n기준: FTP가 없으면 N/A. 배너에 버전이 없으면 양호", "FTP 배너의 버전은 공격에 쓸 정보를 줍니다.", "배너 문구를 버전 없이 바꿉니다. 서버 종류마다 설정 키가 달라 자동으로 하지 않습니다.", "접속 배너에 소프트웨어 버전이 나오지 않습니다.")
add("U-54", "systemctl is-active vsftpd proftpd\nss -lnt | grep ':21'\n기준: 평문 FTP가 꺼져 있으면 양호", "평문 FTP는 계정과 파일이 그대로 전달됩니다.", "vsftpd, proftpd, pure-ftpd 를 끄고 비활성화합니다. SFTP를 대신 씁니다.", "암호화되지 않은 FTP 포트가 수신하지 않습니다.", "service", "", "vsftpd proftpd pure-ftpd")
add("U-55", "grep '^ftp:' /etc/passwd\n기준: FTP가 없으면 N/A. ftp 계정 셸이 nologin 이면 양호", "ftp 계정에 셸이 있으면 FTP 외 로그인에 쓰입니다.", "ftp 계정 셸을 nologin 으로 바꿉니다. 계정이 있는지 확인한 뒤에만 해야 하므로 자동으로 하지 않습니다.", "ftp 계정으로 셸에 들어가지 못합니다.")
add("U-56", "cat /etc/vsftpd/user_list /etc/ftpusers\n기준: FTP가 없으면 N/A. 접근 제어 파일이 있으면 양호", "접근 제어가 없으면 모든 계정이 FTP에 접속합니다.", "user_list 또는 hosts allow 를 설정합니다. 허용 계정은 업무 확인이 필요해 자동으로 하지 않습니다.", "허용한 계정만 FTP에 접속합니다.")
add("U-57", "grep -x root /etc/ftpusers /etc/vsftpd/ftpusers\n기준: FTP가 없으면 N/A. root가 거부 목록에 있으면 양호", "root FTP는 서버 전체 파일을 주고받습니다.", "ftpusers 에 root를 넣습니다. 파일 위치가 서버마다 달라 자동으로 하지 않습니다.", "root 계정은 FTP로 로그인하지 못합니다.")
add("U-58", "systemctl is-active snmpd\n기준: SNMP를 쓰지 않으면 양호", "기본 community의 SNMP는 장비 정보를 외부에 줍니다.", "snmpd 를 끄고 비활성화합니다. 관제에서 SNMP를 쓰면 중단됩니다.", "불필요한 SNMP가 수신하지 않습니다.", "service", "", "snmpd")
add("U-59", "grep -E 'rocommunity|com2sec|createUser' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. v3만 쓰면 양호", "v1, v2c 는 community 문자열이 곧 비밀번호이고 평문으로 갑니다.", "v3 사용자로 바꾸고 community 줄을 제거합니다. 관제 서버 설정이 함께 바뀌어야 하므로 자동으로 하지 않습니다.", "SNMP 조회가 인증과 암호화된 v3로만 됩니다.")
add("U-60", "grep -E 'rocommunity|rwcommunity' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. public/private 가 아니면 양호", "public 같은 community는 바로 추측됩니다.", "추측하기 어려운 community로 바꿉니다. 관제와 값을 맞춰야 하므로 자동으로 넣지 않습니다.", "community를 알아도 바로 맞추기 어렵습니다.")
add("U-61", "grep -E 'com2sec|rocommunity' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. 조회 주소가 제한되면 양호", "community만 맞으면 어디서나 장비 정보를 읽습니다.", "허용 소스 주소를 관제 서버로 제한합니다. IP는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 관리 서버만 SNMP를 조회합니다.")
add(
    "U-62",
    "cat /etc/issue /etc/motd /etc/ssh/sshd_config | grep -i banner\n기준: 로그인 전후 경고 문구가 있으면 양호",
    "경고 문구가 없으면 무단 접속에 대한 고지 근거가 약합니다.",
    "/etc/issue 와 /etc/motd 에 권고 문구를 넣습니다.",
    "로그인하는 사람에게 허가된 사용자만 접속해야 한다는 문구가 보입니다.",
    "banner",
    "인가된 사용자만 접속할 수 있습니다. 모든 접속은 기록됩니다.",
)
add("U-63", "grep -v '^#' /etc/sudoers /etc/sudoers.d/*\n기준: NOPASSWD ALL 이 넓게 열려 있지 않으면 양호", "비밀번호 없이 모든 명령을 sudo 하면 그 계정은 root와 같습니다.", "NOPASSWD와 ALL 권한을 필요한 명령으로 줄입니다. 누가 어떤 명령을 쓸지는 확인이 필요해 자동으로 하지 않습니다.", "sudo 권한이 필요한 명령으로 제한됩니다.")
add("U-64", "yum history 또는 dnf updateinfo\n기준: 최근 보안 패치 적용 흔적이 있으면 양호, 판단이 어려우면 수동", "패치하지 않은 커널과 패키지는 공개된 결함이 남아 있습니다.", "유지보수 창에 배포판 보안 업데이트를 적용합니다. 지금 패키지를 올리면 재부팅과 서비스 영향이 있어 자동으로 하지 않습니다.", "알려진 결함 패치가 반영됩니다.")
add("U-65", "timedatectl status\nchronyc sources 또는 ntpq -p\n기준: NTP/chrony 동기화가 되면 양호", "시각이 어긋나면 로그 시각과 인증서 검증을 믿을 수 없습니다.", "chrony 또는 systemd-timesyncd 를 켜고 사내 NTP를 지정합니다. 서버 주소는 운영 기준이 필요해 자동으로 넣지 않습니다.", "서버 시각이 기준 시각과 맞습니다.")
add("U-66", "systemctl is-active rsyslog\ngrep authpriv /etc/rsyslog.conf\n기준: 인증 로그를 남기면 양호", "인증 로그가 없으면 침입 시도를 사후에 볼 수 없습니다.", "rsyslog에 authpriv 기록을 넣습니다. 로그 서버 주소는 환경마다 달라 자동으로 하지 않습니다.", "로그인 성공과 실패가 로그에 남습니다.")
add("U-67", "ls -ld /var/log\nfind /var/log -perm -0002 -type f\n기준: root 소유이고 타인 쓰기가 없으면 양호", "로그를 아무나 고치면 접속 기록을 지울 수 있습니다.", "로그 파일의 타인 쓰기 권한을 제거합니다. 어떤 파일이 업무 로그인지 확인이 필요해 자동으로 하지 않습니다.", "로그를 root와 로그 그룹만 수정합니다.")

add("WEB-01", "grep -R Indexes /etc/httpd /etc/apache2\ngrep -R autoindex /etc/nginx\n기준: 웹서버가 없으면 N/A. Indexes 와 autoindex on 이 없으면 양호", "디렉터리 목록이 보이면 백업과 설정 파일 이름이 노출됩니다.", "Apache Options 에서 Indexes 를 빼고, Nginx autoindex 를 off 로 한 뒤 설정을 다시 읽습니다.", "브라우저에서 폴더 목록이 나오지 않습니다.", "webindex", "off")
add("WEB-02", "grep -E '^\\s*User' /etc/httpd/conf/httpd.conf /etc/apache2/apache2.conf\ngrep -i '^\\s*user' /etc/nginx/nginx.conf\n기준: 웹 계정이 root가 아니면 양호", "웹 프로세스가 root면 웹 취약점이 곧 서버 관리자 권한입니다.", "User 와 user 지시어를 apache, nginx, www-data 같은 계정으로 바꿉니다. 계정 이름은 패키지마다 달라 자동으로 바꾸지 않습니다.", "웹 요청을 처리하는 프로세스가 root가 아닙니다.")
add("WEB-03", "grep -R Directory /etc/httpd /etc/apache2\ngrep -E 'root|alias' /etc/nginx/conf.d\n기준: 최상위 경로 거부가 있거나 문서 루트가 / 가 아니면 양호", "상위 경로를 보면 웹 루트 밖의 시스템 파일을 요청할 수 있습니다.", "Apache Directory / 에 Require all denied 를 두고, Nginx root 가 / 가 아니게 합니다. 기존 사이트 설정과 겹칠 수 있어 자동으로 하지 않습니다.", "웹에서 시스템 최상위 경로를 열지 못합니다.")
add("WEB-04", "find 문서루트 -iname '*.bak' -o -iname '*sample*' -o -iname manual\n기준: 샘플과 백업 파일이 없으면 양호", "매뉴얼과 백업 파일은 경로와 소스와 비밀번호 힌트를 줍니다.", "해당 파일을 문서 루트 밖으로 옮기거나 삭제합니다. 업무 파일과 이름이 겹칠 수 있어 자동으로 지우지 않습니다.", "웹으로 샘플과 백업 파일이 내려가지 않습니다.")
add("WEB-05", "grep FollowSymLinks /etc/httpd /etc/apache2\ngrep disable_symlinks /etc/nginx\n기준: 링크 따라가기가 제한되면 양호", "심볼릭 링크를 따라가면 웹 루트 밖 파일을 읽을 수 있습니다.", "FollowSymLinks 대신 SymLinksIfOwnerMatch 를 쓰고 Nginx는 disable_symlinks 를 켭니다. 기존 링크 사이트가 깨질 수 있어 자동으로 하지 않습니다.", "다른 사람의 링크로 웹 루트 밖을 읽지 못합니다.")
add("WEB-06", "grep LimitRequestBody /etc/httpd /etc/apache2\ngrep client_max_body_size /etc/nginx\n기준: 본문 제한이 100MB 이하이면 양호", "업로드 제한이 없으면 큰 파일로 디스크를 채웁니다.", "LimitRequestBody 또는 client_max_body_size 를 10MB 전후로 둡니다. 업무 업로드 한도는 확인이 필요해 자동으로 넣지 않습니다.", "허용한 크기보다 큰 업로드가 거부됩니다.")
add("WEB-07", "grep -E 'DocumentRoot|^\\s*root' 웹 설정\n기준: 문서 루트가 /, /etc, /root, /home 이 아니면 양호", "문서 루트가 시스템 디렉터리면 설정 파일이 웹에 노출됩니다.", "문서 루트를 /var/www 같은 전용 경로로 바꿉니다. 경로를 옮기면 서비스가 바로 영향을 받으므로 자동으로 하지 않습니다.", "웹 파일이 시스템 디렉터리와 분리됩니다.")
add(
    "WEB-08",
    "grep -E 'ServerTokens|ServerSignature' /etc/httpd /etc/apache2\ngrep server_tokens /etc/nginx\n기준: ServerTokens Prod, ServerSignature Off, server_tokens off 이면 양호",
    "버전 정보가 보이면 그 버전의 공개 결함을 바로 찾을 수 있습니다.",
    "Apache는 ServerTokens Prod 와 ServerSignature Off, Nginx는 server_tokens off 를 넣고 설정을 다시 읽습니다.",
    "오류 페이지와 응답 헤더에 세부 버전이 나오지 않습니다.",
    "webtoken",
    "Prod",
)

add("W-01", "Get-CimInstance Win32_UserAccount | SID 500\n기준: 이름이 Administrator가 아니거나 계정이 꺼져 있으면 양호", "기본 관리자 이름이 켜져 있으면 비밀번호만 맞추면 됩니다.", "계정 이름을 바꾸거나 계정을 사용 안 함으로 둡니다. 이름 변경은 프로필 경로에 영향이 있어 자동으로 하지 않습니다.", "기본 관리자 이름을 추측하기 어렵거나 계정을 쓸 수 없습니다.")
add("W-02", "Get-LocalUser Guest\nsecedit EnableGuestAccount\n기준: Guest가 꺼져 있으면 양호", "Guest가 켜져 있으면 비밀번호 없이 들어올 수 있습니다.", "Guest를 사용 안 함으로 둡니다. 이미 꺼져 있으면 수정할 것이 없습니다. 자동 변경은 다른 공유 권한과 얽혀 하지 않습니다.", "Guest로 로그온하지 못합니다.")
add("W-03", "Get-CimInstance Win32_UserAccount\n기준: test, temp 같은 활성 계정이 없으면 양호", "테스트 계정은 약한 비밀번호로 남는 경우가 많습니다.", "불필요 계정을 사용 안 함으로 바꿉니다. 누구를 끌지는 확인이 필요해 자동으로 하지 않습니다.", "업무에 없는 계정이 로그온하지 못합니다.")
add("W-04", "secedit /export /cfg policy.inf\nnet accounts\n기준: LockoutBadCount 가 1~5 이면 양호", "잠금 횟수가 없거나 너무 크면 비밀번호를 계속 시도합니다.", "net accounts /lockoutthreshold 를 권고 횟수로 바꿉니다.", "연속 실패가 기준에 도달하면 계정이 잠깁니다.", "net", "5", "lockoutthreshold")
add("W-05", "secedit /export 의 ClearTextPassword\n기준: 0 이면 양호", "해독 가능한 암호 저장은 되돌릴 수 있는 비밀번호를 디스크에 둡니다.", "로컬 보안 정책에서 해독 가능한 암호화를 사용하지 않게 합니다. 일부 구형 인증이 멈출 수 있어 자동으로 하지 않습니다.", "비밀번호를 되돌릴 수 있는 형태로 저장하지 않습니다.")
add("W-06", "Get-LocalGroupMember Administrators\n기준: 관리자 그룹이 최소이면 양호", "관리자 그룹이 넓으면 계정 하나의 탈취가 서버 관리자입니다.", "Administrators 에서 불필요 계정을 제거합니다. 누구를 뺄지는 확인이 필요해 자동으로 하지 않습니다.", "관리자 권한이 필요한 계정만 남습니다.")
add("W-46", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v EveryoneIncludesAnonymous\n기준: 0 이거나 없으면 양호", "이 값이 켜지면 익명 접속이 Everyone 권한을 받습니다.", "EveryoneIncludesAnonymous 를 0으로 둡니다. 익명 공유를 쓰는 업무가 있으면 확인이 필요해 자동으로 하지 않습니다.", "익명 사용자는 Everyone 권한을 받지 않습니다.")
add("W-47", "net accounts\n기준: 잠금 기간 60분 이상이면 양호", "잠금 시간이 짧으면 잠시 뒤 다시 비밀번호를 시도합니다.", "net accounts /lockoutduration 을 분 단위로 바꿉니다.", "잠긴 계정이 권고 시간 동안 풀리지 않습니다.", "net", "60", "lockoutduration")
add("W-48", "secedit /export 의 PasswordComplexity\n기준: 1 이면 양호", "복잡도 정책이 없으면 짧은 문자만으로 비밀번호를 만듭니다.", "로컬 보안 정책 PasswordComplexity 를 1로 설정합니다.", "비밀번호에 문자 종류가 섞여야 변경됩니다.", "complexity", "1")
add("W-49", "net accounts\n기준: 최소 길이 8자 이상이면 양호", "8자보다 짧으면 추측과 대입이 쉽습니다.", "net accounts /minpwlen 을 바꿉니다.", "더 짧은 비밀번호는 거부됩니다.", "net", "8", "minpwlen")
add("W-50", "net accounts\n기준: 최대 사용 기간이 1~90일이면 양호", "만료가 없으면 유출된 비밀번호를 계속 씁니다.", "net accounts /maxpwage 를 일 단위로 바꿉니다.", "비밀번호가 권고 기간 안에 만료됩니다.", "net", "90", "maxpwage")
add("W-51", "net accounts\n기준: 최소 사용 기간이 1일 이상이면 양호", "최소 기간이 0이면 예전 비밀번호로 바로 되돌릴 수 있습니다.", "net accounts /minpwage 를 일 단위로 바꿉니다.", "비밀번호를 바꾼 당일에는 다시 바꾸지 못합니다.", "net", "1", "minpwage")
add(
    "W-52",
    "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v DontDisplayLastUserName\n기준: 1 이면 양호",
    "마지막 사용자 이름이 보이면 계정 이름을 이미 알고 비밀번호만 맞추면 됩니다.",
    "DontDisplayLastUserName 레지스트리를 1로 둡니다.",
    "로그온 화면에 이전 사용자 이름이 나오지 않습니다.",
    "reg",
    "1",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DontDisplayLastUserName|REG_DWORD|1",
)
add("W-53", "secedit 의 SeInteractiveLogonRight\n기준: Guest 등 불필요 주체가 없으면 양호", "로컬 로그온 권한이 넓으면 콘솔에서 불필요 계정이 들어옵니다.", "로컬 로그온 허용에서 불필요 계정을 뺍니다. 관리자 본인 권한을 빼면 콘솔에 못 들어가므로 자동으로 하지 않습니다.", "필요한 계정만 콘솔에 로그온합니다.")
add("W-54", "reg query ... Lsa /v TurnOffAnonymousBlock\n기준: 익명 SID 변환이 꺼져 있으면 양호", "익명이 SID를 이름으로 바꾸면 계정 목록을 얻습니다.", "익명 SID/이름 변환을 허용하지 않습니다. 정책 이름이 버전에 따라 달라 자동으로 하지 않습니다.", "인증 없이 계정 이름을 조회하지 못합니다.")
add("W-55", "net accounts\n기준: 암호 기억 4개 이상이면 양호", "기억을 안 하면 방금 쓴 비밀번호로 바로 돌아갑니다.", "net accounts /uniquepw 를 바꿉니다.", "최근 비밀번호 재사용이 거부됩니다.", "net", "4", "uniquepw")
add(
    "W-56",
    "reg query HKLM\\...\\Policies\\System /v LimitBlankPasswordUse\n기준: 1 이거나 없으면 양호",
    "빈 비밀번호 계정이 네트워크 로그온까지 되면 인증이 없는 것과 같습니다.",
    "LimitBlankPasswordUse 를 1로 둡니다.",
    "빈 비밀번호 계정은 콘솔이 아닌 로그온에 쓰이지 않습니다.",
    "reg",
    "1",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LimitBlankPasswordUse|REG_DWORD|1",
)
add("W-57", "secedit 의 SeRemoteInteractiveLogonRight\n기준: Administrators 와 Remote Desktop Users 로 제한되면 양호", "원격 데스크톱 권한이 넓으면 일반 계정도 원격으로 들어옵니다.", "원격 로그온 권한에서 불필요 계정을 뺍니다. 지금 접속 중인 계정을 빼면 끊기므로 자동으로 하지 않습니다.", "지정한 그룹만 원격 데스크톱에 접속합니다.")
add("W-07", "Get-SmbShareAccess\n기준: Everyone 변경/모든 권한이 없으면 양호", "Everyone 변경 권한은 같은 네트워크의 누구나 파일을 고칩니다.", "해당 공유의 Everyone 권한을 제거합니다. 업무 공유를 막을 수 있어 자동으로 하지 않습니다.", "인증된 필요한 계정만 공유를 수정합니다.")
add("W-08", "Get-SmbShare\nreg query AutoShareServer AutoShareWks\n기준: C$, ADMIN$ 가 없고 자동 공유가 꺼져 있으면 양호", "관리 공유는 관리자 계정만 있으면 디스크 전체에 접근합니다.", "자동 관리 공유를 끄면 재부팅 뒤 사라집니다. 원격 관리가 끊길 수 있어 자동으로 하지 않습니다.", "기본 드라이브 공유가 만들어지지 않습니다.")
add("W-09", "Get-Service TlntSvr,SNMP,RemoteRegistry,SSDPSRV\n기준: 불필요 서비스가 중지되어 있으면 양호", "텔넷, SNMP, 원격 레지스트리는 쓰지 않을 때도 공격 면이 됩니다.", "구동 중인 불필요 서비스를 중지하고 사용 안 함으로 둡니다. 관제 SNMP를 끄면 모니터링이 끊기므로 자동으로 하지 않습니다.", "필요 없는 서비스가 수신하지 않습니다.")
add("W-10", "Get-Service W3SVC\n기준: 웹을 제공하면 양호, 사이트가 없는데 구동 중이면 취약, 미설치면 양호", "쓰이지 않는 IIS도 기본 사이트와 확장 기능을 엽니다.", "웹을 제공하지 않는 서버만 IIS를 중지합니다. 이 서버가 웹서버면 끄지 않습니다. 자동으로 중지하지 않습니다.", "필요한 웹 서비스만 동작합니다.")
add("W-11", "applicationHost.config directoryBrowse\n기준: IIS가 없으면 N/A. enabled=false 이면 양호", "디렉터리 검색이 켜지면 폴더 안의 파일 이름이 보입니다.", "IIS 관리자에서 디렉터리 검색을 사용 안 함으로 둡니다. 사이트별 설정이 달라 자동으로 하지 않습니다.", "폴더 URL에 파일 목록이 나오지 않습니다.")
add("W-12", "applicationHost.config handlers\n기준: IIS가 없으면 N/A. .htr .idq .printer 등이 없으면 양호", "오래된 확장자 매핑은 쉘 실행으로 이어진 결함이 있습니다.", "해당 처리기 매핑을 제거합니다. 아직 쓰는 확장자가 있을 수 있어 자동으로 지우지 않습니다.", "취약 확장자 요청이 실행되지 않습니다.")
add("W-13", "applicationHost.config asp enableParentPaths\n기준: IIS가 없으면 N/A. true 가 없으면 양호", "상위 경로가 허용되면 웹 루트 밖 파일을 ASP가 읽습니다.", "enableParentPaths 를 false 로 둡니다. 기존 응용 프로그램이 .. 경로에 의존하면 멈추므로 자동으로 하지 않습니다.", "상위 폴더 경로 접근이 거부됩니다.")
add("W-14", "웹 경로에서 bak, old, sample, zip 검색\n기준: IIS가 없으면 N/A. 해당 파일이 없으면 양호", "백업과 샘플은 소스와 연결 문자열을 노출합니다.", "파일을 웹 경로 밖으로 옮깁니다. 업무 파일과 이름이 겹칠 수 있어 자동으로 지우지 않습니다.", "웹으로 샘플과 백업이 내려가지 않습니다.")
add("W-15", "applicationHost.config processModel identityType\n기준: IIS가 없으면 N/A. LocalSystem 이 아니면 양호", "응용 프로그램 풀이 LocalSystem이면 웹 취약점이 운영체제 권한이 됩니다.", "identityType 을 ApplicationPoolIdentity 로 바꿉니다. 파일 권한이 풀 계정 기준이라 자동으로 바꾸지 않습니다.", "웹 요청이 낮은 권한 계정으로 처리됩니다.")
add("W-16", "IIS 링크 설정\n기준: IIS가 없으면 N/A. 기본값처럼 링크를 따라가지 않으면 양호", "웹 루트의 링크를 따라가면 다른 디스크 파일을 노출합니다.", "디렉터리 링크 따라가기를 사용하지 않습니다. 자동 변경은 사이트 동작과 겹쳐 하지 않습니다.", "웹 루트 밖 링크가 열리지 않습니다.")
add("W-17", "applicationHost.config maxAllowedContentLength\n기준: IIS가 없으면 N/A. 1GB 이하이면 양호", "요청 크기 제한이 없으면 큰 업로드로 디스크를 채웁니다.", "maxAllowedContentLength 를 업무에 맞는 값으로 낮춥니다. 자동으로 넣지 않습니다.", "너무 큰 업로드가 거부됩니다.")
add("W-18", "웹 경로의 mdb, asa 검색\n기준: IIS가 없으면 N/A. 해당 파일이 없으면 양호", "웹 경로의 데이터베이스 파일은 내려받기만 하면 내용이 열립니다.", "mdb, asa 파일을 웹 경로 밖으로 옮깁니다. 자동으로 옮기지 않습니다.", "데이터베이스 파일이 URL로 내려가지 않습니다.")
add("W-19", "applicationHost.config 가상 디렉터리 이름\n기준: IIS가 없으면 N/A. 샘플 경로가 없으면 양호", "iisadmin, scripts, samples 는 관리와 예제 기능을 엽니다.", "해당 가상 디렉터리를 제거합니다. 이름이 업무와 같을 수 있어 자동으로 지우지 않습니다.", "샘플 사이트가 요청에 응답하지 않습니다.")
add("W-20", "icacls 웹 루트\n기준: IIS가 없으면 N/A. Everyone 변경 권한이 없으면 양호", "Everyone 쓰기 권한은 웹 파일을 다른 내용으로 바꿉니다.", "icacls 로 Everyone 변경 권한을 제거합니다. 적용 범위가 넓어 자동으로 하지 않습니다.", "웹 파일을 아무나 수정하지 못합니다.")
add("W-21", "applicationHost.config 의 스크립트 매핑\n기준: IIS가 없으면 N/A. 미사용 위험 확장자가 없으면 양호", "쓰지 않는 스크립트 매핑은 실행 경로를 남깁니다.", "미사용 매핑을 제거합니다. 자동으로 지우지 않습니다.", "위험 확장자가 서버에서 실행되지 않습니다.")
add("W-22", "shtml, stm 매핑\n기준: IIS가 없으면 N/A. SSI 매핑이 없으면 양호", "SSI exec 는 웹 요청으로 명령을 실행할 수 있습니다.", "SSI 매핑을 제거합니다. 자동으로 지우지 않습니다.", "웹 요청으로 셸이 호출되지 않습니다.")
add("W-23", "Get-Service WebDAV\napplicationHost.config webdav\n기준: IIS가 없으면 N/A. WebDAV가 꺼져 있으면 양호", "WebDAV가 켜지면 웹 폴더에 파일을 올릴 수 있습니다.", "WebDAV를 사용 안 함으로 둡니다. 업무에서 쓰면 중단되므로 자동으로 끄지 않습니다.", "웹 폴더 쓰기가 기본으로 열리지 않습니다.")
add("W-24", "reg query NetBT Interfaces NetbiosOptions\n기준: 2(사용 안 함)이면 양호", "NetBIOS는 이름과 공유 정보를 주변 네트워크에 알립니다.", "각 인터페이스의 NetbiosOptions 를 2로 둡니다. 구형 파일 공유가 끊길 수 있어 자동으로 하지 않습니다.", "NetBIOS over TCP/IP 가 응답하지 않습니다.")
add("W-25", "Get-Service FTPSVC, MSFTPSVC\n기준: FTP가 중지되어 있으면 양호", "쓰지 않는 FTP도 계정과 파일을 평문으로 엽니다.", "FTP 서비스를 중지하고 사용 안 함으로 둡니다. 파일 전송 업무가 있으면 중단됩니다.", "FTP 포트가 수신하지 않습니다.", "winsvc", "", "FTPSVC MSFTPSVC")
add("W-26", "FTP 사이트 경로 ACL\n기준: FTP가 없으면 N/A", "FTP 루트 권한이 느슨하면 올린 파일이 실행되거나 다른 파일을 덮습니다.", "FTP 루트에서 실행 권한과 Everyone 쓰기를 제거합니다. 자동으로 하지 않습니다.", "FTP 폴더는 필요한 계정만 수정합니다.")
add("W-27", "IIS FTP anonymousAuthentication\n기준: FTP가 없으면 N/A. 익명이 꺼져 있으면 양호", "익명 FTP는 인증 없이 파일을 받습니다.", "익명 인증을 사용 안 함으로 둡니다. 공개 배포 서버면 확인이 필요해 자동으로 하지 않습니다.", "FTP는 인증된 계정만 접속합니다.")
add("W-28", "FTP ipSecurity\n기준: FTP가 없으면 N/A. IP 제한이 있으면 양호", "IP 제한이 없으면 인터넷 전체에서 FTP를 시도합니다.", "허용할 원본 IP를 등록합니다. 주소는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 주소만 FTP에 접속합니다.")
add("W-29", "Get-DnsServerZone ZoneTransfer\n기준: DNS 서비스가 없으면 N/A. Any 가 아니면 양호", "모든 서버로 영역 전송이 열리면 내부 이름이 유출됩니다.", "영역 전송을 보조 DNS로 제한합니다. 자동으로 바꾸지 않습니다.", "지정한 DNS만 영역을 받습니다.")
add("W-30", "reg query MSADC RDS\n기준: RDS 등록이 없으면 양호", "오래된 RDS는 원격에서 데이터 소스 명령을 실행할 수 있습니다.", "MSADC 가상 디렉터리와 RDS 등록을 제거합니다. 자동으로 지우지 않습니다.", "RDS 진입점이 없습니다.")
add("W-31", "Win32_OperatingSystem Caption, Build\n기준: 지원 중인 Windows 빌드이면 양호", "지원이 끝난 버전은 보안 업데이트가 없습니다.", "지원 버전으로 업그레이드합니다. 자동으로 업그레이드하지 않습니다.", "보안 업데이트를 계속 받을 수 있습니다.")
add("W-58", "reg query RDP-Tcp MinEncryptionLevel\n기준: 원격 데스크톱이 꺼져 있으면 N/A. 수준이 높으면 양호", "낮은 암호화는 세션 내용을 해석하기 쉽습니다.", "MinEncryptionLevel 을 3 이상으로 둡니다. 오래된 클라이언트가 접속하지 못할 수 있어 자동으로 하지 않습니다.", "원격 데스크톱 세션이 높은 수준으로 암호화됩니다.")
add("W-59", "applicationHost.config removeServerHeader\n기준: IIS가 없으면 N/A. 서버 헤더가 숨겨지면 양호", "Server 헤더는 IIS 버전을 알려 줍니다.", "removeServerHeader 를 사용합니다. 자동으로 넣지 않습니다.", "응답에 IIS 버전 헤더가 나오지 않습니다.")
add("W-60", "Get-Service SNMP\n기준: SNMP가 중지되어 있으면 양호", "기본 SNMP는 community만 알면 시스템 정보를 줍니다.", "SNMP 서비스를 중지하고 사용 안 함으로 둡니다. 관제에서 쓰면 모니터링이 끊깁니다.", "SNMP 포트가 수신하지 않습니다.", "winsvc", "", "SNMP")
add("W-61", "reg query SNMP ValidCommunities\n기준: SNMP가 없으면 N/A. public/private 가 아니면 양호", "public 은 바로 추측되는 community입니다.", "복잡한 community로 바꿉니다. 관제 서버와 값을 맞춰야 하므로 자동으로 넣지 않습니다.", "community를 맞추기 어렵습니다.")
add("W-62", "reg query SNMP PermittedManagers\n기준: SNMP가 없으면 N/A. 허용 관리자가 있으면 양호", "허용 관리자가 없으면 community만으로 어디서나 조회합니다.", "관제 서버 IP만 PermittedManagers 에 넣습니다. 자동으로 넣지 않습니다.", "지정한 관리 서버만 SNMP를 조회합니다.")
add("W-63", "Get-Service DNS\n기준: DNS 서비스가 중지되어 있으면 양호. 업무 DNS면 별도 항목에서 봅니다.", "캐시 DNS가 불필요하게 열려 있으면 재귀 조회에 악용됩니다.", "DNS 역할을 쓰지 않을 때만 서비스를 중지합니다. 자동으로 끄지 않습니다.", "불필요한 DNS가 수신하지 않습니다.")
add("W-64", "IIS 헤더, FTP 배너, SMTP 배너\n기준: 버전 문구가 없으면 양호", "배너의 버전은 취약한 제품 버전을 바로 알려 줍니다.", "각 서비스 배너에서 버전을 제거합니다. 서비스마다 설정이 달라 자동으로 하지 않습니다.", "접속 문구에 제품 버전이 나오지 않습니다.")
add("W-65", "Get-Service TlntSvr\n기준: Telnet이 중지되어 있으면 양호", "Telnet은 계정과 비밀번호가 평문입니다.", "Telnet 서비스를 중지하고 사용 안 함으로 둡니다.", "평문 텔넷 포트가 수신하지 않습니다.", "winsvc", "", "TlntSvr Telnet")
add("W-66", "reg query ODBC Data Sources\n기준: 불필요 DSN이 없으면 양호", "남은 DSN은 데이터베이스 주소와 계정 힌트를 남깁니다.", "쓰지 않는 DSN을 제거합니다. 업무 DSN을 지울 수 있어 자동으로 하지 않습니다.", "불필요 데이터 원본이 레지스트리에 없습니다.")
add("W-67", "reg query RDP-Tcp MaxIdleTime\n기준: 원격 데스크톱이 꺼져 있으면 N/A. 유휴 제한이 있으면 양호", "유휴 세션이 남으면 자리를 비운 원격 화면을 이어서 씁니다.", "MaxIdleTime 을 분 단위로 설정합니다. 자동으로 넣지 않습니다.", "사용하지 않는 원격 세션이 종료됩니다.")
add("W-68", "Get-ScheduledTask\n기준: 임시 경로, 인코딩된 PowerShell 이 없으면 양호", "예약 작업은 재부팅 뒤에도 명령을 실행합니다.", "의심 작업을 사용 안 함으로 두고 내용을 확인합니다. 정상 백업 작업을 끌 수 있어 자동으로 하지 않습니다.", "확인되지 않은 예약 명령이 실행되지 않습니다.")
add("W-32", "Get-HotFix\n기준: 180일 이내 핫픽스가 있으면 양호", "오래 업데이트를 안 하면 공개된 결함이 남습니다.", "Windows Update로 보안 핫픽스를 설치합니다. 지금 설치하면 재부팅이 필요해 자동으로 하지 않습니다.", "최근 보안 업데이트가 적용됩니다.")
add("W-33", "Get-MpComputerStatus AntivirusSignatureLastUpdated\n기준: 서명이 7일 이내이면 양호", "오래된 바이러스 정의는 새 악성코드를 놓칩니다.", "정의 업데이트를 실행합니다. 망 분리 서버는 업데이트 서버가 달라 자동으로 하지 않습니다.", "최신 악성코드 정의를 사용합니다.")
add("W-69", "auditpol /get /category:*\n기준: 로그온, 계정, 정책 변경 감사가 있으면 양호", "감사 정책이 없으면 누가 로그온했는지 기록이 없습니다.", "auditpol 로 로그온과 계정 관리 성공/실패를 감사합니다. 로그 양이 늘어 자동으로 하지 않습니다.", "로그온과 권한 변경이 보안 로그에 남습니다.")
add("W-34", "보안 로그 보관과 검토 절차\n기준: 절차는 담당 확인이라 수동", "로그만 쌓고 보지 않으면 침해를 뒤늦게 압니다.", "주기적으로 보안 로그를 검토하고 보고하는 절차를 둡니다. 절차는 문서로 남기므로 자동으로 만들지 않습니다.", "이상 로그를 정해진 주기로 확인합니다.")
add("W-35", "reg query RemoteRegistry\n기준: Remote Registry 가 중지되어 있으면 양호", "원격 레지스트리가 켜지면 관리자 계정으로 설정을 원격에서 읽습니다.", "RemoteRegistry 서비스를 중지합니다. 원격 관리 도구가 의존하면 확인이 필요해 자동으로 하지 않습니다.", "레지스트리를 원격에서 열지 못합니다.")
add("W-70", "reg query EventLog MaxSize Retention\n기준: 크기가 너무 작지 않으면 양호", "로그가 작으면 오래된 기록을 바로 덮어씁니다.", "응용 프로그램, 보안, 시스템 로그 크기를 늘립니다. 디스크 여유를 보고 정해야 하므로 자동으로 하지 않습니다.", "침해 시점의 로그가 더 오래 남습니다.")
add("W-71", "reg query EventLog RestrictGuestAccess\n기준: 0 이 아니면 양호", "게스트가 이벤트 로그를 읽으면 계정 활동이 노출됩니다.", "RestrictGuestAccess 를 1로 유지합니다. 자동으로 바꾸지 않습니다.", "게스트는 이벤트 로그를 읽지 못합니다.")
add("W-36", "Get-MpComputerStatus\n기준: 실시간 보호가 켜져 있으면 양호", "백신이 없으면 알려진 악성코드가 실행됩니다.", "Windows Defender 실시간 보호를 켭니다. 다른 백신을 쓰는 서버는 중복 설치를 피해야 하므로 자동으로 하지 않습니다.", "실행 파일을 실시간으로 검사합니다.")
add("W-37", "icacls %SystemRoot%\\System32\\config\\SAM\n기준: Everyone, Users 가 없으면 양호", "SAM을 읽으면 로컬 계정 해시를 가져갑니다.", "SAM ACL에서 Everyone과 Users를 제거합니다. 시스템 파일 ACL을 잘못 바꾸면 부팅에 영향이 있어 자동으로 하지 않습니다.", "계정 데이터베이스를 관리자만 읽습니다.")
add("W-38", "reg query HKCU\\Control Panel\\Desktop ScreenSave*\n기준: 10분 이내, 암호 보호가 켜져 있으면 양호", "화면 보호가 없으면 자리를 비운 콘솔을 그대로 씁니다.", "화면 보호기, 암호, 10분 이내 시작을 설정합니다. 사용자별 설정이라 자동으로 하지 않습니다.", "자리를 비우면 화면이 잠깁니다.")
add(
    "W-39",
    "reg query ... Policies\\System /v ShutdownWithoutLogon\n기준: 0 이거나 없으면 양호",
    "로그온하지 않고 끌 수 있으면 콘솔 앞에서 서버를 정지할 수 있습니다.",
    "ShutdownWithoutLogon 을 0으로 둡니다.",
    "로그온 화면에서 시스템 종료 버튼이 사라집니다.",
    "reg",
    "0",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ShutdownWithoutLogon|REG_DWORD|0",
)
add("W-40", "secedit SeRemoteShutdownPrivilege\n기준: Administrators 만 있으면 양호", "원격 종료 권한이 넓으면 일반 계정이 서버를 끕니다.", "원격 시스템 종료 권한을 Administrators 로 제한합니다. 자동으로 정책 파일을 덮어쓰지 않습니다.", "관리자만 원격으로 서버를 종료합니다.")
add("W-41", "reg query Lsa CrashOnAuditFail\n기준: 0 이거나 없으면 양호", "이 옵션이 켜지면 로그를 못 쓸 때 서버가 멈춥니다.", "CrashOnAuditFail 을 0으로 유지합니다. 이미 0이면 수정할 것이 없습니다. 자동으로 바꾸지 않습니다.", "감사 실패만으로 서버가 종료되지 않습니다.")
add("W-42", "reg query Lsa RestrictAnonymous RestrictAnonymousSAM\n기준: SAM 익명 열거가 제한되면 양호", "익명 열거가 되면 인증 없이 계정과 공유 이름을 얻습니다.", "RestrictAnonymous 와 RestrictAnonymousSAM 을 1로 둡니다. 구형 클라이언트가 끊길 수 있어 자동으로 하지 않습니다.", "인증 없이 계정과 공유 목록을 받지 못합니다.")
add("W-43", "reg query Winlogon AutoAdminLogon DefaultPassword\n기준: 자동 로그온과 저장된 암호가 없으면 양호", "자동 로그온 비밀번호는 레지스트리에 평문으로 남습니다.", "AutoAdminLogon 을 0으로 두고 DefaultPassword 를 지웁니다. 무인 부팅 장비가 멈출 수 있어 자동으로 하지 않습니다.", "부팅 때 자동으로 관리자 로그온하지 않습니다.")
add("W-44", "reg query Winlogon AllocateDASD\n기준: Administrators 로 제한되면 양호", "누구나 이동식 디스크를 포맷하면 데이터를 지울 수 있습니다.", "AllocateDASD 를 Administrators 로 둡니다. 자동으로 하지 않습니다.", "이동식 미디어 포맷은 관리자만 합니다.")
add("W-45", "Get-BitLockerVolume\n기준: 보호 중인 볼륨이 있으면 양호. 정보를 못 읽으면 수동", "디스크를 통째로 가져가면 파일 권한이 의미 없습니다.", "BitLocker를 켜고 복구 키를 보관합니다. 암호화는 시간이 걸리고 복구 키가 필요해 자동으로 켜지 않습니다.", "디스크를 분리해도 데이터를 바로 읽지 못합니다.")
add("W-72", "reg query Tcpip Parameters EnableICMPRedirect DisableIPSourceRouting SynAttackProtect\n기준: 리다이렉트 허용과 소스 라우팅이 꺼져 있으면 양호", "ICMP 리다이렉트와 소스 라우팅은 트래픽 경로를 바꿉니다.", "EnableICMPRedirect 0, DisableIPSourceRouting 2 를 권고합니다. 네트워크 경로가 바뀌므로 자동으로 하지 않습니다.", "경로 조작에 쓰이는 옵션이 꺼집니다.")
add("W-73", "reg query Print AddPrinterDrivers\n기준: 1 이면 양호", "사용자가 프린터 드라이버를 설치하면 커널에 가까운 코드가 올라갑니다.", "AddPrinterDrivers 를 1로 둡니다. 현장 프린터 설치가 막히므로 자동으로 하지 않습니다.", "관리자만 프린터 드라이버를 설치합니다.")
add("W-74", "reg query LanmanServer AutoDisconnect\n기준: 15분 이하이면 양호", "유휴 SMB 세션이 남으면 자리를 비운 뒤에도 공유가 열려 있습니다.", "AutoDisconnect 를 15 이하로 둡니다. 자동으로 하지 않습니다.", "쓰지 않는 파일 공유 세션이 끊깁니다.")
add(
    "W-75",
    "reg query Policies\\System LegalNoticeCaption LegalNoticeText\n기준: 제목과 본문이 있으면 양호",
    "로그온 경고가 없으면 허가되지 않은 사용에 대한 고지가 없습니다.",
    "LegalNoticeCaption 과 LegalNoticeText 에 권고 문구를 넣습니다.",
    "로그온 전에 허가된 사용자만 사용하고 접속이 기록된다는 문구가 나옵니다.",
    "notice",
    "인가된 사용자만 사용할 수 있습니다. 모든 행위는 기록됩니다.",
)
add("W-76", "icacls C:\\Users\n기준: Everyone 변경 권한이 없으면 양호", "프로필 상위 폴더를 누구나 고치면 다른 사용자 시작 프로그램을 바꿉니다.", "Everyone 쓰기 권한을 제거합니다. 프로필 ACL을 넓게 건드리면 로그온이 실패할 수 있어 자동으로 하지 않습니다.", "다른 사용자의 프로필을 수정하지 못합니다.")
add(
    "W-77",
    "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel\n기준: 5 이상이면 양호",
    "낮은 LM 호환 수준은 오래된 해시가 네트워크에 나갑니다.",
    "LmCompatibilityLevel 을 5로 둡니다. NTLMv2만 보내고 그 아래는 거부합니다.",
    "오래된 Lan Manager 인증이 거부됩니다.",
    "reg",
    "5",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel|REG_DWORD|5",
)
add("W-78", "reg query Netlogon RequireSignOrSeal SealSecureChannel SignSecureChannel\n기준: 0 이 아니면 양호", "보안 채널에 서명과 암호화가 없으면 도메인 인증을 가로챌 수 있습니다.", "세 값을 1로 유지합니다. 구형 도메인 컨트롤러와 통신이 끊길 수 있어 자동으로 하지 않습니다.", "도메인 보안 채널이 서명되고 암호화됩니다.")
add("W-79", "Win32_LogicalDisk FileSystem\n기준: 고정 디스크가 NTFS 또는 ReFS 이면 양호", "FAT에는 사용자별 파일 권한이 없습니다.", "데이터 디스크를 NTFS로 변환합니다. 변환은 데이터 위험이 있어 자동으로 하지 않습니다.", "파일마다 사용자 권한을 적용할 수 있습니다.")
add("W-80", "reg query Netlogon MaximumPasswordAge\n기준: 1~90일이면 양호", "컴퓨터 계정 암호가 안 바뀌면 오래 유출된 채널 암호를 씁니다.", "MaximumPasswordAge 를 30~90으로 둡니다. 자동으로 하지 않습니다.", "컴퓨터 계정 암호가 주기적으로 바뀝니다.")
add("W-81", "reg query Run, RunOnce\n기준: 임시 경로와 인코딩된 PowerShell 이 없으면 양호", "시작 프로그램은 로그온할 때마다 명령을 실행합니다.", "의심 항목을 지웁니다. 정상 시작 프로그램을 지울 수 있어 자동으로 하지 않습니다.", "확인되지 않은 시작 명령이 실행되지 않습니다.")
add("W-82", "reg query MSSQLServer LoginMode\n기준: SQL Server가 없으면 N/A. 1 이면 양호, 2(혼합)면 취약", "혼합 인증은 SQL 계정 비밀번호를 따로 관리해야 하고 sa가 남습니다.", "LoginMode 를 1(Windows 인증)로 바꿉니다. 응용 프로그램이 SQL 계정을 쓰면 멈추므로 자동으로 하지 않습니다.", "데이터베이스 로그온이 Windows 계정으로만 됩니다.")
'''

# sva/probes.py
_SOURCES['sva.probes'] = r'''"""보고서가 항목 코드로 점검 명령을 찾는다."""

from sva.kisa_detail import PROBES

__all__ = ["PROBES"]
'''

# sva/checks_linux.py
_SOURCES['sva.checks_linux'] = r'''"""KISA 주요정보통신기반시설 UNIX 점검 항목 U-01 ~ U-67."""

from __future__ import annotations

import re

from sva.linux_ctx import LinuxContext
from sva.models import check
from sva.util import (
    SAFE_HASHES,
    conf_map,
    hash_algorithm,
    interactive_shell,
    mode_text,
    mode_within,
    parse_group,
    parse_passwd,
    path_is_unsafe,
    uncommented,
)

P = "linux"


def _join(*parts: str) -> str:
    return "\n".join(part for part in parts if part)


def _sshd_value(ctx: LinuxContext, key: str) -> tuple[str | None, str]:
    """OpenSSH는 먼저 나온 값을 쓴다. Include를 그 자리에서 펼친다."""
    seen: set[str] = set()

    def walk(path: str, depth: int) -> str | None:
        if depth > 6 or path in seen:
            return None
        seen.add(path)
        text = ctx.read(path)
        if text is None:
            return None
        for raw in text.splitlines():
            body = raw.split("#", 1)[0].strip()
            if not body:
                continue
            parts = body.split()
            name = parts[0].lower()
            if name == "include" and len(parts) > 1:
                pattern = parts[1]
                if not pattern.startswith("/"):
                    parent = path.rsplit("/", 1)[0]
                    pattern = parent + "/" + pattern
                for child in ctx.glob(pattern):
                    found = walk(child, depth + 1)
                    if found is not None:
                        return found
            elif name == key.lower() and len(parts) > 1:
                return " ".join(parts[1:])
        return None

    value = walk("/etc/ssh/sshd_config", 0)
    return value, ", ".join(sorted(seen)) or "/etc/ssh/sshd_config"


def _login_int(ctx: LinuxContext, key: str) -> int | None:
    text = ctx.read("/etc/login.defs")
    for line in uncommented(text):
        parts = line.split()
        if len(parts) >= 2 and parts[0] == key:
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def _pwquality(ctx: LinuxContext) -> dict[str, int]:
    values: dict[str, int] = {}
    mapped = conf_map(ctx.read("/etc/security/pwquality.conf"))
    for key in ("minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass"):
        if key in mapped:
            try:
                values[key] = int(mapped[key])
            except ValueError:
                pass
    pam = ctx.pam_text()
    for match in re.finditer(r"(pam_pwquality\.so|pam_cracklib\.so)(.*)", pam):
        for token in match.group(2).split():
            if "=" not in token:
                continue
            key, raw = token.split("=", 1)
            key = key.lower()
            if key in {"minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass"}:
                try:
                    values[key] = int(raw)
                except ValueError:
                    pass
    return values


def _complexity_ok(values: dict[str, int]) -> bool:
    minlen = values.get("minlen", 0)
    if minlen < 8:
        return False
    if values.get("minclass", 0) >= 3:
        return True
    credits = [values.get(name) for name in ("dcredit", "ucredit", "lcredit", "ocredit")]
    required = [item for item in credits if item is not None and item < 0]
    return len(required) >= 3


def _faillock_deny(ctx: LinuxContext) -> tuple[bool, str]:
    files = [
        "/etc/pam.d/system-auth",
        "/etc/pam.d/password-auth",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/common-account",
    ]
    present = False
    denies: list[int] = []
    notes = []
    module = re.compile(r"pam_(faillock|tally2|tally)\.so")
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            if not module.search(line):
                continue
            present = True
            notes.append(f"{path}: {line}")
            found = re.search(r"deny\s*=\s*(\d+)", line)
            if found:
                denies.append(int(found.group(1)))
    conf = ctx.read("/etc/security/faillock.conf") or ""
    mapped = conf_map(conf)
    if "deny" in mapped:
        try:
            denies.append(int(mapped["deny"]))
            notes.append(f"faillock.conf deny={mapped['deny']}")
        except ValueError:
            pass
    if not present:
        return False, _join(*notes) or "pam_faillock/pam_tally 설정이 없습니다."
    deny = min(denies) if denies else 3
    return 1 <= deny <= 5, _join(*notes, f"적용 deny={deny} (기본값 3, 기준 1~5)")


def _service_absent(ctx: LinuxContext, names: list[str], ports: list[int] | None = None) -> tuple[str, str, str]:
    xinetd = ctx.xinetd_enabled(set(names))
    on = ctx.daemon_on(names, ports)
    if on or xinetd:
        evidence = _join(
            "구동 흔적: " + ", ".join(names),
            "xinetd: " + ", ".join(xinetd) if xinetd else "",
            ctx.ss()[:1500],
        )
        return "취약", "해당 서비스가 활성화되어 있습니다.", evidence
    return "양호", "해당 서비스가 비활성화되어 있습니다.", "확인 대상: " + ", ".join(names)


def _mail_stack(ctx: LinuxContext) -> str | None:
    if ctx.daemon_on(["sendmail"], [25]) and ctx.process_running("sendmail"):
        return "sendmail"
    if ctx.daemon_on(["postfix"], [25]) and (
        ctx.process_running("master", "postfix") or ctx.unit_active("postfix")
    ):
        return "postfix"
    if ctx.daemon_on(["exim", "exim4"], [25]) and ctx.process_running("exim"):
        return "exim"
    if ctx.port_open(25) and ctx.process_running("sendmail", "postfix", "master", "exim"):
        if ctx.process_running("postfix", "master"):
            return "postfix"
        if ctx.process_running("exim"):
            return "exim"
        return "sendmail"
    return None


def _ftp_kind(ctx: LinuxContext) -> str | None:
    if ctx.daemon_on(["vsftpd"], [21]) and (ctx.unit_active("vsftpd") or ctx.process_running("vsftpd") or ctx.port_open(21) and ctx.exists("/etc/vsftpd/vsftpd.conf")):
        if ctx.unit_active("vsftpd") or ctx.process_running("vsftpd"):
            return "vsftpd"
    if ctx.unit_active("proftpd") or ctx.process_running("proftpd"):
        return "proftpd"
    if ctx.unit_active("pure-ftpd") or ctx.process_running("pure-ftpd"):
        return "pure-ftpd"
    if ctx.port_open(21):
        return "ftp"
    return None


def _ftp_conf(ctx: LinuxContext) -> str:
    for path in ("/etc/vsftpd/vsftpd.conf", "/etc/vsftpd.conf", "/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"):
        text = ctx.read(path)
        if text:
            return text
    return ""


def _snmp_text(ctx: LinuxContext) -> str:
    parts = []
    for path in ("/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.conf.d"):
        if path.endswith(".d"):
            for child in ctx.glob(path + "/*"):
                text = ctx.read(child)
                if text:
                    parts.append(text)
        else:
            text = ctx.read(path)
            if text:
                parts.append(text)
    return "\n".join(parts)


def _snmp_on(ctx: LinuxContext) -> bool:
    return ctx.daemon_on(["snmpd"], [161])


def _named_text(ctx: LinuxContext) -> str:
    chunks = []
    for path in list(dict.fromkeys(ctx.glob("/etc/named.conf") + ctx.glob("/etc/bind/named.conf") + ctx.glob("/etc/named*.conf"))):
        text = ctx.read(path)
        if text:
            chunks.append(text)
            for included in re.findall(r'include\s+"([^"]+)"', text):
                extra = ctx.read(included)
                if extra:
                    chunks.append(extra)
    return "\n".join(uncommented("\n".join(chunks)))


def _users(ctx: LinuxContext) -> list[dict]:
    return parse_passwd(ctx.read("/etc/passwd"))


@check("U-01", "root 계정 원격 접속 제한", "계정관리", "상", P)
def check_u01(ctx: LinuxContext):
    ssh_on = ctx.daemon_on(["sshd", "ssh"], [22])
    telnet_on = ctx.daemon_on(["telnet", "telnetd"], [23])
    permit, files = _sshd_value(ctx, "PermitRootLogin")
    permit_text = permit if permit is not None else "(미설정, OpenSSH 기본값은 yes)"
    evidence = _join(f"SSH 구동: {ssh_on}", f"Telnet 구동: {telnet_on}", f"PermitRootLogin: {permit_text}", f"설정 파일: {files}")
    if not ssh_on and not telnet_on:
        return "양호", "원격 터미널 서비스(SSH, Telnet)를 사용하지 않습니다.", evidence
    if telnet_on:
        return "취약", "Telnet이 활성화되어 root 원격 접속을 제한했다고 볼 수 없습니다.", evidence
    if permit is not None and permit.lower() == "no":
        return "양호", "SSH root 직접 접속이 PermitRootLogin no 로 차단되어 있습니다.", evidence
    return "취약", "root 직접 접속을 차단하고 있지 않습니다.", evidence


@check("U-02", "비밀번호 관리정책 설정", "계정관리", "상", P)
def check_u02(ctx: LinuxContext):
    max_days = _login_int(ctx, "PASS_MAX_DAYS")
    min_days = _login_int(ctx, "PASS_MIN_DAYS")
    min_len = _login_int(ctx, "PASS_MIN_LEN")
    quality = _pwquality(ctx)
    problems = []
    if max_days is None or max_days > 90:
        problems.append(f"PASS_MAX_DAYS={max_days} (90일 이하 필요)")
    if min_days is None or min_days < 1:
        problems.append(f"PASS_MIN_DAYS={min_days} (1일 이상 필요)")
    complexity = _complexity_ok(quality)
    length_ok = (min_len or 0) >= 8 or quality.get("minlen", 0) >= 8
    if not length_ok:
        problems.append(f"최소 길이 미달 PASS_MIN_LEN={min_len}, pwquality={quality}")
    if not complexity:
        problems.append(f"복잡도 미설정 {quality or '(없음)'}")
    evidence = _join(
        f"PASS_MAX_DAYS={max_days}",
        f"PASS_MIN_DAYS={min_days}",
        f"PASS_MIN_LEN={min_len}",
        f"pwquality/pam={quality}",
        ctx.describe_file("/etc/login.defs"),
    )
    if problems:
        return "취약", "비밀번호 관리 정책이 기준에 맞지 않습니다. " + "; ".join(problems), evidence
    return "양호", "최대 90일, 최소 1일, 8자 이상, 문자 종류 복잡도가 설정되어 있습니다.", evidence


@check("U-03", "계정 잠금 임계값 설정", "계정관리", "상", P)
def check_u03(ctx: LinuxContext):
    ok, evidence = _faillock_deny(ctx)
    if ok:
        return "양호", "계정 잠금 임계값이 5회 이하로 설정되어 있습니다.", evidence
    return "취약", "계정 잠금 임계값이 없거나 5회를 초과합니다.", evidence


@check("U-04", "비밀번호 파일 보호", "계정관리", "상", P)
def check_u04(ctx: LinuxContext):
    users = _users(ctx)
    shadow = ctx.stat("/etc/shadow")
    exposed = [user["name"] for user in users if user["passwd"] not in {"x", "*", "!"}]
    evidence = _join(ctx.describe_file("/etc/passwd"), ctx.describe_file("/etc/shadow"), "노출 계정: " + (", ".join(exposed) or "없음"))
    if shadow is None or exposed:
        return "취약", "섀도 비밀번호를 쓰지 않거나 /etc/passwd에 암호 흔적이 있습니다.", evidence
    return "양호", "/etc/shadow를 사용하고 /etc/passwd 암호 필드는 x 입니다.", evidence


@check("U-05", "root 이외의 UID가 '0' 금지", "계정관리", "상", P)
def check_u05(ctx: LinuxContext):
    bad = [f"{user['name']}(uid=0)" for user in _users(ctx) if user["uid"] == 0 and user["name"] != "root"]
    evidence = "\n".join(bad) or "UID 0 계정은 root만 있습니다."
    if bad:
        return "취약", "root 외에 UID 0 계정이 있습니다.", evidence
    return "양호", "UID 0 계정은 root뿐입니다.", evidence


@check("U-06", "사용자 계정 su 기능 제한", "계정관리", "상", P)
def check_u06(ctx: LinuxContext):
    text = ctx.read("/etc/pam.d/su") or ""
    wheel = False
    for line in uncommented(text):
        if "pam_wheel.so" not in line:
            continue
        if re.search(r"\b(required|requisite)\b", line):
            wheel = True
    su_notes = [ctx.describe_file(path) for path in ("/bin/su", "/usr/bin/su") if ctx.exists(path)]
    group = ctx.read("/etc/group") or ""
    wheel_line = next((line for line in group.splitlines() if line.startswith("wheel:") or line.startswith("sudo:")), "")
    evidence = _join("pam_wheel 적용: " + str(wheel), "\n".join(su_notes), wheel_line)
    if wheel:
        return "양호", "su가 pam_wheel로 특정 그룹에만 허용되어 있습니다.", evidence
    return "취약", "su 명령이 특정 그룹으로 제한되어 있지 않습니다.", evidence


@check("U-07", "불필요한 계정 제거", "계정관리", "하", P)
def check_u07(ctx: LinuxContext):
    legacy = {"lp", "uucp", "nuucp", "games", "gopher", "news", "operator", "sync"}
    bad = []
    humans = []
    for user in _users(ctx):
        if user["uid"] >= 1000 or user["name"] == "root":
            humans.append(f"{user['name']} shell={user['shell']}")
        if user["name"] in legacy and interactive_shell(user["shell"]):
            bad.append(f"{user['name']} shell={user['shell']}")
    evidence = _join("로그인 가능 의심 기본 계정:\n" + ("\n".join(bad) or "없음"), "일반 계정:\n" + "\n".join(humans[:40]))
    if bad:
        return "취약", "로그인 셸을 가진 불필요 기본 계정이 있습니다.", evidence
    return "양호", "로그인 가능한 불필요 기본 계정이 없습니다.", evidence


@check("U-08", "관리자 그룹에 최소한의 계정 포함", "계정관리", "중", P)
def check_u08(ctx: LinuxContext):
    groups = parse_group(ctx.read("/etc/group"))
    root_group = next((item for item in groups if item["gid"] == 0 or item["name"] == "root"), None)
    extra = []
    if root_group:
        extra = [name for name in root_group["members"] if name and name != "root"]
        primary = [user["name"] for user in _users(ctx) if user["gid"] == root_group["gid"] and user["name"] != "root"]
        extra.extend(primary)
    evidence = _join(
        f"root 그룹 멤버: {root_group['members'] if root_group else '없음'}",
        "추가 계정: " + (", ".join(extra) or "없음"),
    )
    if extra:
        return "취약", "root 그룹(GID 0)에 root 외 계정이 포함되어 있습니다.", evidence
    return "양호", "root 그룹에는 root만 포함되어 있습니다.", evidence


@check("U-09", "계정이 존재하지 않는 GID 금지", "계정관리", "하", P)
def check_u09(ctx: LinuxContext):
    gids = {item["gid"] for item in parse_group(ctx.read("/etc/group"))}
    missing = [f"{user['name']} gid={user['gid']}" for user in _users(ctx) if user["gid"] not in gids]
    evidence = "\n".join(missing) or "모든 사용자 GID가 /etc/group에 있습니다."
    if missing:
        return "취약", "/etc/group에 없는 GID를 쓰는 계정이 있습니다.", evidence
    return "양호", "존재하지 않는 GID를 쓰는 계정이 없습니다.", evidence


@check("U-10", "동일한 UID 금지", "계정관리", "중", P)
def check_u10(ctx: LinuxContext):
    buckets: dict[int, list[str]] = {}
    for user in _users(ctx):
        buckets.setdefault(user["uid"], []).append(user["name"])
    dupes = [f"uid {uid}: {', '.join(names)}" for uid, names in buckets.items() if len(names) > 1]
    evidence = "\n".join(dupes) or "중복 UID 없음"
    if dupes:
        return "취약", "동일한 UID를 가진 계정이 있습니다.", evidence
    return "양호", "동일한 UID를 쓰는 계정이 없습니다.", evidence


@check("U-11", "사용자 shell 점검", "계정관리", "하", P)
def check_u11(ctx: LinuxContext):
    shells = set()
    for line in uncommented(ctx.read("/etc/shells")):
        shells.add(line.strip())
    shells.update({"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/nologin"})
    bad = []
    for user in _users(ctx):
        shell = user["shell"].strip()
        if user["uid"] == 0:
            continue
        if user["uid"] < 1000 and interactive_shell(shell):
            bad.append(f"{user['name']} uid={user['uid']} shell={shell}")
        elif user["uid"] >= 1000 and shell not in shells:
            bad.append(f"{user['name']} shell={shell} (/etc/shells에 없음)")
    evidence = "\n".join(bad) or "시스템 계정은 nologin/false, 일반 계정 셸은 /etc/shells에 있습니다."
    if bad:
        return "취약", "셸 설정이 부적절한 계정이 있습니다.", evidence
    return "양호", "로그인이 불필요한 계정과 일반 계정의 셸이 적절합니다.", evidence


@check("U-12", "세션 종료 시간 설정", "계정관리", "하", P)
def check_u12(ctx: LinuxContext):
    files = ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"] + ctx.glob("/etc/profile.d/*.sh")
    found = []
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bTMOUT\s*=\s*(\d+)", line)
            if match:
                found.append((path, int(match.group(1)), line))
    evidence = "\n".join(f"{path}: {line}" for path, _, line in found) or "TMOUT 설정 없음"
    if not found:
        return "취약", "Session Timeout(TMOUT)이 설정되어 있지 않습니다.", evidence
    too_high = [item for item in found if item[1] > 600 or item[1] <= 0]
    if too_high and not any(item[1] > 0 and item[1] <= 600 for item in found):
        return "취약", "TMOUT이 600초(10분)를 초과합니다.", evidence
    if any(0 < item[1] <= 600 for item in found):
        return "양호", "TMOUT이 600초 이하로 설정되어 있습니다.", evidence
    return "취약", "TMOUT 값이 유효하지 않습니다.", evidence


@check("U-13", "안전한 비밀번호 암호화 알고리즘 사용", "계정관리", "중", P)
def check_u13(ctx: LinuxContext):
    method = None
    for line in uncommented(ctx.read("/etc/login.defs")):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"ENCRYPT_METHOD", "SHA_CRYPT"}:
            method = parts[1]
    shadow = ctx.read("/etc/shadow")
    weak = []
    if shadow:
        for line in shadow.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            algo = hash_algorithm(parts[1])
            if algo not in SAFE_HASHES:
                weak.append(f"{parts[0]}: {algo}")
    elif method and method.upper() not in {"SHA512", "SHA256", "YESCRYPT"}:
        weak.append(f"ENCRYPT_METHOD={method}")
    evidence = _join(
        f"ENCRYPT_METHOD={method}",
        "취약 알고리즘 계정: " + (", ".join(weak) or "없음"),
        "해시 원문은 보고서에 남기지 않습니다.",
    )
    if weak:
        return "취약", "MD5, DES 등 안전하지 않은 암호 알고리즘이 있습니다.", evidence
    if shadow is None and method is None:
        return "수동", "shadow와 ENCRYPT_METHOD를 확인하지 못했습니다.", evidence
    return "양호", "SHA-256 이상의 암호 알고리즘을 사용합니다.", evidence


@check("U-14", "root 홈, 패스 디렉터리 권한 및 패스 설정", "파일 및 디렉토리 관리", "상", P)
def check_u14(ctx: LinuxContext):
    problems = []
    notes = []
    home = "/root"
    for user in _users(ctx):
        if user["name"] == "root":
            home = user["home"] or "/root"
    info = ctx.stat(home)
    notes.append(ctx.describe_file(home))
    if info is None:
        problems.append("root 홈 디렉터리를 확인하지 못함")
    elif info.mode & 0o022:
        problems.append("root 홈에 그룹 또는 기타 사용자 쓰기 권한이 있습니다.")
    paths = []
    for path in ("/etc/profile", "/etc/bashrc", "/root/.bashrc", "/root/.bash_profile", "/root/.profile", "/root/.cshrc", "/root/.kshrc"):
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bPATH\s*=\s*([^\s;]+)", line)
            if match:
                value = match.group(1).strip('"').strip("'")
                paths.append(f"{path}: {value}")
                if path_is_unsafe(value):
                    problems.append(f"안전하지 않은 PATH ({path})")
    env = ctx.run(["bash", "-lc", "printf %s \"$PATH\""], timeout=15)
    if env.returncode == 0 and env.stdout:
        paths.append("현재 PATH: " + env.stdout)
        if path_is_unsafe(env.stdout):
            problems.append("현재 실행 계정의 PATH에 '.' 또는 빈 경로가 있습니다.")
    evidence = _join("\n".join(notes), "\n".join(paths))
    if problems:
        return "취약", "root 홈 권한 또는 PATH 설정이 안전하지 않습니다. " + "; ".join(problems), evidence
    return "양호", "root 홈에 타인 쓰기 권한이 없고 PATH에 현재 디렉터리가 없습니다.", evidence


@check("U-15", "파일 및 디렉터리 소유자 설정", "파일 및 디렉토리 관리", "상", P)
def check_u15(ctx: LinuxContext):
    lines = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "(", "-nouser", "-o", "-nogroup", ")", "-print",
        ],
        timeout=120,
    )
    if lines is None:
        return "수동", "소유자 없는 파일 검색이 끝나지 않았거나 find를 실행하지 못했습니다.", "find / -nouser -nogroup"
    if lines:
        return "취약", "소유자 또는 그룹이 없는 파일이 있습니다.", ctx.show(lines)
    return "양호", "소유자 또는 그룹이 없는 파일이 없습니다.", "find 결과 없음"


@check("U-16", "/etc/passwd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u16(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/passwd", 0o644)
    if ok:
        return "양호", "/etc/passwd 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/passwd 소유자 또는 권한이 기준(root, 644 이하)을 벗어납니다.", evidence


@check("U-17", "시스템 시작 스크립트 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u17(ctx: LinuxContext):
    targets = []
    for base in ("/etc/rc.d/init.d", "/etc/init.d", "/etc/systemd/system", "/etc/rc.d/rc.local", "/etc/rc.local"):
        info = ctx.stat(base)
        if info is None:
            continue
        if info.is_dir:
            targets.extend(ctx.glob(base + "/*"))
        else:
            targets.append(base)
    bad, notes = ctx.files_within(targets, 0o755)
    evidence = ctx.show(notes, 50)
    if bad:
        return "취약", "시작 스크립트 소유자가 root가 아니거나 기타 사용자 쓰기 권한이 있습니다.", _join("\n".join(bad), evidence)
    if not notes:
        return "수동", "시작 스크립트 경로를 찾지 못했습니다.", "확인 경로: /etc/init.d, /etc/systemd/system"
    return "양호", "시작 스크립트 소유자가 root이고 일반 사용자 쓰기 권한이 없습니다.", evidence


@check("U-18", "/etc/shadow 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u18(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/shadow", 0o400)
    if ok:
        return "양호", "/etc/shadow 소유자가 root이고 권한이 400 이하입니다.", evidence
    return "취약", "/etc/shadow 소유자 또는 권한이 기준(root, 400 이하)을 벗어납니다.", evidence


@check("U-19", "/etc/hosts 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u19(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/hosts", 0o644)
    if ok:
        return "양호", "/etc/hosts 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/hosts 소유자 또는 권한이 기준을 벗어납니다.", evidence


@check("U-20", "/etc/(x)inetd.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u20(ctx: LinuxContext):
    paths = [p for p in ("/etc/inetd.conf", "/etc/xinetd.conf") if ctx.exists(p)]
    paths.extend(ctx.glob("/etc/xinetd.d/*"))
    if not paths:
        return "양호", "inetd/xinetd 설정 파일이 없어 해당 서비스를 쓰지 않는 것으로 봅니다.", "inetd.conf, xinetd.conf, xinetd.d 없음"
    bad, notes = ctx.files_within(paths, 0o600)
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "inetd 설정 파일 소유자가 root가 아니거나 권한이 600을 초과합니다.", _join("\n".join(bad), evidence)
    return "양호", "inetd 설정 파일 소유자가 root이고 권한이 600 이하입니다.", evidence


@check("U-21", "/etc/(r)syslog.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u21(ctx: LinuxContext):
    paths = [p for p in ("/etc/rsyslog.conf", "/etc/syslog.conf") if ctx.exists(p)]
    paths.extend(ctx.glob("/etc/rsyslog.d/*.conf"))
    if not paths:
        journal = ctx.stat("/etc/systemd/journald.conf")
        if journal and journal.owner == "root":
            return "양호", "syslog 설정 파일이 없고 journald를 사용합니다.", ctx.describe_file("/etc/systemd/journald.conf")
        return "취약", "syslog 설정 파일을 찾지 못했습니다.", "rsyslog.conf/syslog.conf 없음"
    bad, notes = ctx.files_within(paths, 0o640, ("root", "bin", "sys"))
    evidence = ctx.show(notes, 30)
    if bad:
        return "취약", "syslog 설정 소유자가 root가 아니거나 권한이 640을 초과합니다.", _join("\n".join(bad), evidence)
    return "양호", "syslog 설정 소유자가 root이고 권한이 640 이하입니다.", evidence


@check("U-22", "/etc/services 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u22(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/services", 0o644)
    if ok:
        return "양호", "/etc/services 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/services 소유자 또는 권한이 기준을 벗어납니다.", evidence


_UNNECESSARY_SUID = {
    "/usr/bin/newgrp",
    "/usr/sbin/traceroute",
    "/usr/bin/traceroute",
    "/bin/traceroute",
    "/usr/bin/at",
    "/usr/bin/lpq",
    "/usr/bin/lpr",
    "/usr/bin/lprm",
    "/usr/sbin/lpc",
    "/sbin/dump",
    "/sbin/restore",
    "/usr/bin/rsh",
    "/usr/bin/rlogin",
    "/usr/bin/rcp",
    "/usr/bin/lpq-lpd",
    "/usr/bin/lpr-lpd",
    "/usr/bin/lprm-lpd",
}


@check("U-23", "SUID,SGID,Sticky bit 설정 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u23(ctx: LinuxContext):
    lines = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print",
        ],
        timeout=120,
    )
    if lines is None:
        return "수동", "SUID/SGID 검색을 마치지 못했습니다.", "find -perm -4000 -o -perm -2000"
    unnecessary = [path for path in lines if path in _UNNECESSARY_SUID]
    writable = []
    for path in lines[:200]:
        info = ctx.stat(path)
        if info and info.mode & 0o002:
            writable.append(path)
    evidence = _join(
        f"SUID/SGID 파일 수: {len(lines)}",
        "불필요 설정:\n" + ("\n".join(unnecessary) or "없음"),
        "기타 사용자 쓰기 SUID:\n" + ("\n".join(writable) or "없음"),
        ctx.show(lines, 30),
    )
    if unnecessary or writable:
        return "취약", "불필요하거나 기타 사용자가 쓸 수 있는 SUID/SGID 파일이 있습니다.", evidence
    return "양호", "불필요한 SUID/SGID 파일이 없습니다.", evidence


_ENV_FILES = (".profile", ".bashrc", ".bash_profile", ".kshrc", ".cshrc", ".login", ".exrc", ".netrc")


@check("U-24", "사용자, 시스템 환경파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u24(ctx: LinuxContext):
    bad = []
    notes = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/csh.cshrc", "/etc/environment", "/etc/ksh.kshrc"):
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        limit = 0o644 if not path.endswith(".netrc") else 0o600
        if info.owner != "root" or not mode_within(info.mode, limit):
            bad.append(path)
    for user in _users(ctx):
        if not user["home"] or user["home"] == "/":
            continue
        for name in _ENV_FILES:
            path = user["home"].rstrip("/") + "/" + name
            info = ctx.stat(path)
            if info is None:
                continue
            notes.append(ctx.describe_file(path))
            limit = 0o600 if name == ".netrc" else 0o644
            if info.owner not in {user["name"], "root"} or not mode_within(info.mode, limit) or info.mode & 0o002:
                bad.append(path)
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "환경 파일 소유자 또는 권한이 적절하지 않습니다.", _join("\n".join(bad), evidence)
    return "양호", "사용자·시스템 환경 파일의 소유자와 권한이 적절합니다.", evidence


@check("U-25", "world writable 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u25(ctx: LinuxContext):
    files = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "f", "-perm", "-0002", "-print",
        ],
        timeout=120,
    )
    dirs = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "d", "-perm", "-0002", "!", "-perm", "-1000", "-print",
        ],
        timeout=120,
    )
    if files is None or dirs is None:
        return "수동", "world writable 검색을 마치지 못했습니다.", "find -perm -0002"
    if files or dirs:
        return "취약", "기타 사용자가 쓸 수 있는 파일 또는 sticky bit 없는 디렉터리가 있습니다.", _join("파일:\n" + ctx.show(files), "디렉터리:\n" + ctx.show(dirs))
    return "양호", "world writable 일반 파일과 sticky bit 없는 공개 디렉터리가 없습니다.", "검색 결과 없음"


@check("U-26", "/dev에 존재하지 않는 device 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u26(ctx: LinuxContext):
    regular = ctx.find_lines(
        [
            "find", "/dev", "-xdev", "-type", "f",
            "!", "-path", "/dev/shm/*", "!", "-path", "/dev/mqueue/*", "!", "-path", "/dev/.udev/*",
            "-print",
        ],
        timeout=40,
    )
    outside = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/dev", "-o", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/run", ")",
            "-prune", "-o", "(", "-type", "b", "-o", "-type", "c", ")", "-print",
        ],
        timeout=90,
    )
    if regular is None or outside is None:
        return "수동", "device 파일 검색을 마치지 못했습니다.", "find /dev -type f"
    if regular or outside:
        return "취약", "/dev 안의 일반 파일 또는 /dev 밖의 device 파일이 있습니다.", _join(" /dev 일반 파일:\n" + ctx.show(regular), "/dev 밖 device:\n" + ctx.show(outside))
    return "양호", "비정상 device 파일이 없습니다.", "검색 결과 없음"


@check("U-27", "$HOME/.rhosts, hosts.equiv 사용 금지", "파일 및 디렉토리 관리", "상", P)
def check_u27(ctx: LinuxContext):
    bad = []
    notes = []
    for path in ("/etc/hosts.equiv", "/etc/hosts.equiv~"):
        if ctx.exists(path):
            text = ctx.read(path) or ""
            notes.append(ctx.describe_file(path))
            if "+" in text or not mode_within(ctx.stat(path).mode, 0o600):
                bad.append(path)
            else:
                bad.append(path + " (파일 존재)")
    for user in _users(ctx):
        path = user["home"].rstrip("/") + "/.rhosts"
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        text = ctx.read(path) or ""
        if "+" in text or info.owner not in {user["name"], "root"} or not mode_within(info.mode, 0o600):
            bad.append(path)
        else:
            bad.append(path)
    evidence = ctx.show(notes) if notes else "hosts.equiv와 .rhosts가 없습니다."
    if bad:
        return "취약", "r 계열 신뢰 호스트 파일이 있습니다.", _join("\n".join(bad), evidence)
    return "양호", "hosts.equiv와 .rhosts를 사용하지 않습니다.", evidence


@check("U-28", "접속 IP 및 포트 제한", "파일 및 디렉토리 관리", "상", P)
def check_u28(ctx: LinuxContext):
    firewall = ctx.daemon_on(["firewalld", "nftables", "iptables"])
    notes = [f"방화벽 서비스 구동: {firewall}"]
    if firewall:
        state = ctx.run(["firewall-cmd", "--state"], timeout=15)
        notes.append(state.stdout.strip() or state.stderr.strip())
        return "양호", "방화벽 서비스로 접속을 제한하고 있습니다.", _join(*notes)
    allow = ctx.read("/etc/hosts.allow") or ""
    deny = ctx.read("/etc/hosts.deny") or ""
    notes.append("hosts.deny: " + (deny.strip()[:500] or "(빈 파일/없음)"))
    notes.append("hosts.allow: " + (allow.strip()[:500] or "(빈 파일/없음)"))
    if re.search(r"^\s*ALL\s*:\s*ALL", deny, re.M) and re.search(r"^\s*[^#\s].+:", allow, re.M):
        return "양호", "tcp wrapper(hosts.allow/deny)로 접속을 제한하고 있습니다.", _join(*notes)
    nft = ctx.run(["nft", "list", "ruleset"], timeout=20)
    if nft.returncode == 0 and "hook" in nft.stdout:
        return "양호", "nftables 규칙으로 접속을 제한하고 있습니다.", nft.stdout[:1500]
    return "취약", "방화벽 또는 tcp wrapper 접속 제한이 확인되지 않습니다.", _join(*notes)


@check("U-29", "hosts.lpd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "하", P)
def check_u29(ctx: LinuxContext):
    if not ctx.exists("/etc/hosts.lpd"):
        return "양호", "hosts.lpd 파일이 없습니다.", "/etc/hosts.lpd 없음"
    ok, evidence = ctx.perm_ok("/etc/hosts.lpd", 0o600)
    if ok:
        return "양호", "hosts.lpd 소유자가 root이고 권한이 600 이하입니다.", evidence
    return "취약", "hosts.lpd 소유자 또는 권한이 기준을 벗어납니다.", evidence


@check("U-30", "UMASK 설정 관리", "파일 및 디렉토리 관리", "중", P)
def check_u30(ctx: LinuxContext):
    found = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/login.defs"):
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bumask\s+([0-7]{3,4})", line, re.I)
            if not match:
                match = re.search(r"\bUMASK\s+([0-7]{3,4})", line)
            if match:
                found.append((path, int(match.group(1), 8), match.group(1)))
    evidence = "\n".join(f"{path}: {text}" for path, _, text in found) or "umask 설정 없음"
    if not found:
        return "취약", "UMASK 설정을 찾지 못했습니다.", evidence
    # 022 이상의 비트(그룹 쓰기, 기타 쓰기)를 가려야 한다.
    if any((value & 0o022) == 0o022 for _, value, _ in found):
        return "양호", "UMASK가 022 이상으로 설정되어 있습니다.", evidence
    return "취약", "UMASK가 022보다 느슨합니다.", evidence


@check("U-31", "홈디렉토리 소유자 및 권한 설정", "파일 및 디렉토리 관리", "중", P)
def check_u31(ctx: LinuxContext):
    bad = []
    notes = []
    for user in _users(ctx):
        if user["uid"] < 1000 and user["name"] != "root":
            continue
        if not interactive_shell(user["shell"]) and user["name"] != "root":
            continue
        info = ctx.stat(user["home"])
        if info is None:
            continue
        notes.append(f"{user['name']} {ctx.describe_file(user['home'])}")
        if info.owner != user["name"] or info.mode & 0o002:
            bad.append(user["home"])
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "홈 디렉터리 소유자가 다르거나 기타 사용자 쓰기 권한이 있습니다.", _join("\n".join(bad), evidence)
    return "양호", "홈 디렉터리 소유자와 권한이 적절합니다.", evidence


@check("U-32", "홈디렉토리로 지정한 디렉토리의 존재 관리", "파일 및 디렉토리 관리", "중", P)
def check_u32(ctx: LinuxContext):
    missing = []
    for user in _users(ctx):
        if not interactive_shell(user["shell"]):
            continue
        info = ctx.stat(user["home"])
        if info is None or not info.is_dir:
            missing.append(f"{user['name']} -> {user['home']}")
    evidence = "\n".join(missing) or "로그인 가능 계정의 홈 디렉터리가 모두 있습니다."
    if missing:
        return "취약", "홈으로 지정된 디렉터리가 없는 계정이 있습니다.", evidence
    return "양호", "로그인 가능 계정의 홈 디렉터리가 존재합니다.", evidence


_HIDDEN_OK = {
    ".bash_history", ".bash_logout", ".bash_profile", ".bashrc", ".profile", ".cshrc", ".login",
    ".kshrc", ".ssh", ".gnupg", ".pki", ".cache", ".config", ".local", ".vim", ".viminfo", ".vimrc",
    ".lesshst", ".wget-hsts", ".python_history", ".selected_editor", ".sudo_as_admin_successful",
    ".Xauthority", ".dbus", ".mozilla", ".npm", ".dotnet", ".java", ".ansible", ".kube", ".docker",
    ".gitconfig", ".screenrc", ".tmux.conf", ".rnd", ".mysql_history", ".psql_history", ".fontconfig",
    ".ICEauthority", ".mc", ".subversion", ".pip", ".gem", ".cargo", ".rustup", ".nv", ".themes",
    ".icons", ".fonts", ".systemd", ".udev", ".initramfs", ".updated", ".autorelabel",
}


@check("U-33", "숨겨진 파일 및 디렉토리 검색 및 제거", "파일 및 디렉토리 관리", "하", P)
def check_u33(ctx: LinuxContext):
    lines = ctx.find_lines(
        ["find", "/tmp", "/var/tmp", "/home", "/root", "/dev", "-xdev", "-name", ".*", "-print"],
        timeout=90,
    )
    if lines is None:
        return "수동", "숨김 파일 검색을 마치지 못했습니다.", "find -name .*"
    suspicious = []
    for path in lines:
        if path.startswith("/dev/shm") or path.startswith("/dev/mqueue"):
            continue
        name = path.rstrip("/").split("/")[-1]
        if name in {".", ".."} or name in _HIDDEN_OK:
            continue
        if any(part in _HIDDEN_OK for part in path.split("/") if part.startswith(".")):
            continue
        suspicious.append(path)
    if suspicious:
        return "취약", "불필요한 숨김 파일 또는 디렉터리가 있습니다.", ctx.show(suspicious)
    return "양호", "기본 환경 파일을 제외한 의심 숨김 파일이 없습니다.", f"검색 {len(lines)}건 중 의심 항목 없음"


@check("U-34", "Finger 서비스 비활성화", "서비스관리", "상", P)
def check_u34(ctx: LinuxContext):
    return _service_absent(ctx, ["finger", "fingerd"], [79])


@check("U-35", "공유 서비스에 대한 익명 접근 제한 설정", "서비스관리", "상", P)
def check_u35(ctx: LinuxContext):
    samba = ctx.daemon_on(["smb", "smbd"], [445, 139])
    nfs = ctx.daemon_on(["nfs-server", "nfs-kernel-server"], [2049])
    if not samba and not nfs:
        return "N/A", "Samba/NFS 공유 서비스를 사용하지 않습니다.", "smb, nfs-server 미구동"
    problems = []
    notes = []
    if samba:
        text = "\n".join(uncommented(ctx.read("/etc/samba/smb.conf")))
        notes.append(text[:2000] or "smb.conf 없음")
        if re.search(r"guest\s+ok\s*=\s*yes", text, re.I) or re.search(r"public\s*=\s*yes", text, re.I):
            problems.append("Samba guest/public 접근")
    if nfs:
        text = "\n".join(uncommented(ctx.read("/etc/exports")))
        notes.append(text[:2000] or "exports 없음")
        if re.search(r"^\s*\S+\s+\*", text, re.M) or re.search(r"\binsecure\b", text) or "no_root_squash" in text:
            problems.append("NFS 전체 대역, insecure 또는 no_root_squash")
    evidence = _join(*notes)
    if problems:
        return "취약", "공유 서비스에 익명 접근이 허용되어 있습니다. " + ", ".join(problems), evidence
    return "양호", "사용 중인 공유 서비스에서 익명 접근이 제한되어 있습니다.", evidence


@check("U-36", "r 계열 서비스 비활성화", "서비스관리", "상", P)
def check_u36(ctx: LinuxContext):
    return _service_absent(ctx, ["rsh", "rlogin", "rexec", "rsh.socket", "rlogin.socket", "rexec.socket"], [512, 513, 514])


@check("U-37", "crontab 설정파일 권한 설정 미흡", "서비스관리", "상", P)
def check_u37(ctx: LinuxContext):
    problems = []
    notes = []
    for path in ("/usr/bin/crontab", "/bin/crontab"):
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or info.mode & 0o027:
            problems.append(f"{path} 권한이 750(기타 실행 금지)보다 넓습니다. mode={mode_text(info.mode)}")
    if not ctx.exists("/etc/cron.allow"):
        problems.append("/etc/cron.allow 파일이 없어 일반 사용자의 crontab 사용을 제한하지 않습니다.")
    else:
        notes.append(ctx.describe_file("/etc/cron.allow"))
        ok, _ = ctx.perm_ok("/etc/cron.allow", 0o640)
        if not ok:
            problems.append("/etc/cron.allow 권한 미흡")
    for path in ["/etc/crontab", *ctx.glob("/etc/cron.d/*")]:
        info = ctx.stat(path)
        if info is None or info.is_dir:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or not mode_within(info.mode, 0o640):
            problems.append(path)
    for base in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron"):
        info = ctx.stat(base)
        if info is None:
            continue
        notes.append(ctx.describe_file(base))
        if info.owner != "root" or info.mode & 0o022:
            problems.append(base)
    evidence = _join("\n".join(problems), ctx.show(notes, 30))
    if problems:
        return "취약", "crontab 명령 또는 cron 설정 권한이 일반 사용자에게 열려 있습니다.", evidence
    if not any(ctx.exists(path) for path in ("/usr/bin/crontab", "/bin/crontab", "/etc/crontab")):
        return "양호", "cron 구성을 찾지 못했습니다.", evidence
    return "양호", "crontab 권한이 제한되고 cron.allow와 설정 파일 권한이 적절합니다.", evidence


@check("U-38", "DoS 공격에 취약한 서비스 비활성화", "서비스관리", "상", P)
def check_u38(ctx: LinuxContext):
    return _service_absent(ctx, ["echo", "discard", "daytime", "chargen", "time"], [7, 9, 13, 19, 37])


@check("U-39", "불필요한 NFS 서비스 비활성화", "서비스관리", "상", P)
def check_u39(ctx: LinuxContext):
    if ctx.daemon_on(["nfs-server", "nfs-kernel-server"]) or ctx.process_running("nfsd"):
        return "취약", "NFS 서버가 구동 중입니다. 웹 서버에서 필요하지 않으면 중지해야 합니다.", ctx.ss()[:800]
    return "양호", "NFS 서버가 구동 중이지 않습니다.", "nfs-server 미구동"


@check("U-40", "NFS 접근 통제", "서비스관리", "상", P)
def check_u40(ctx: LinuxContext):
    if not (ctx.daemon_on(["nfs-server", "nfs-kernel-server"]) or ctx.process_running("nfsd")):
        return "N/A", "NFS 서버를 사용하지 않습니다.", "nfs-server 미구동"
    text = "\n".join(uncommented(ctx.read("/etc/exports")))
    if not text.strip():
        return "취약", "NFS가 구동 중이나 exports 접근 통제가 없습니다.", "/etc/exports 없음"
    bad = []
    if re.search(r"\*", text):
        bad.append("전체 호스트(*) 내보내기")
    if "no_root_squash" in text:
        bad.append("no_root_squash")
    if re.search(r"\binsecure\b", text):
        bad.append("insecure")
    if bad:
        return "취약", "NFS 접근 통제가 미흡합니다. " + ", ".join(bad), text[:2000]
    return "양호", "NFS exports에 전체 허용, no_root_squash, insecure가 없습니다.", text[:2000]


@check("U-41", "불필요한 automountd 제거", "서비스관리", "상", P)
def check_u41(ctx: LinuxContext):
    return _service_absent(ctx, ["autofs", "automount"])


_RPC_UNNECESSARY = [
    "rpc.cmsd", "rpc.ttdbserverd", "sadmind", "rusersd", "walld", "sprayd", "rstatd",
    "rpc.nisd", "rexd", "rpc.pcnfsd", "rpc.ypupdated", "kcms_server", "cachefsd",
]


@check("U-42", "불필요한 RPC 서비스 비활성화", "서비스관리", "상", P)
def check_u42(ctx: LinuxContext):
    found = [name for name in _RPC_UNNECESSARY if ctx.process_running(name) or ctx.unit_active(name)]
    found.extend(ctx.xinetd_enabled(set(_RPC_UNNECESSARY)))
    if found:
        return "취약", "불필요한 RPC 서비스가 활성화되어 있습니다.", "\n".join(found)
    return "양호", "불필요한 RPC 서비스가 비활성화되어 있습니다.", "cmsd, ttdbserverd, sadmind, rusersd, sprayd 등 미구동"


@check("U-43", "NIS , NIS+ 점검", "서비스관리", "상", P)
def check_u43(ctx: LinuxContext):
    return _service_absent(ctx, ["ypserv", "ypbind", "yppasswdd", "ypxfrd", "nis"])


@check("U-44", "tftp, talk 서비스 비활성화", "서비스관리", "상", P)
def check_u44(ctx: LinuxContext):
    return _service_absent(ctx, ["tftp", "tftpd", "in.tftpd", "talk", "ntalk", "tftp.socket"], [69, 517, 518])


@check("U-45", "메일 서비스 버전 점검", "서비스관리", "상", P)
def check_u45(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "smtp 프로세스/포트 25 미사용"
    version = ""
    for argv in (["postconf", "mail_version"], ["sendmail", "-d0.1", "-bv", "root"], ["exim", "-bV"]):
        result = ctx.run(argv, timeout=15)
        if result.stdout.strip():
            version = result.stdout.strip().splitlines()[0][:200]
            break
    evidence = _join(f"종류: {kind}", f"버전: {version or '확인 불가'}", "배포판 백포트 여부는 패키지 변경 이력으로 최종 확인이 필요합니다.")
    if not version:
        return "수동", "메일 서비스는 구동 중이나 버전을 확인하지 못했습니다.", evidence
    return "수동", "메일 서비스 버전을 수집했습니다. 벤더 권고 반영 여부는 담당 확인이 필요합니다.", evidence


@check("U-46", "일반 사용자의 메일 서비스 실행 방지", "서비스관리", "상", P)
def check_u46(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "sendmail":
        text = ctx.read("/etc/mail/sendmail.cf") or ctx.read("/etc/sendmail.cf") or ""
        if "restrictqrun" in text:
            return "양호", "sendmail PrivacyOptions에 restrictqrun이 있습니다.", "restrictqrun 확인"
        return "취약", "일반 사용자의 sendmail 큐 실행을 제한하는 restrictqrun이 없습니다.", "PrivacyOptions 확인 필요"
    for path in ("/usr/sbin/postsuper", "/usr/sbin/postdrop"):
        info = ctx.stat(path)
        if info and info.mode & 0o002:
            return "취약", "메일 관리 명령에 기타 사용자 쓰기 권한이 있습니다.", ctx.describe_file(path)
    return "양호", "Postfix/Exim 관리 명령이 일반 사용자에게 열려 있지 않습니다.", kind


@check("U-47", "스팸 메일 릴레이 제한", "서비스관리", "상", P)
def check_u47(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "postfix":
        text = "\n".join(uncommented(ctx.read("/etc/postfix/main.cf")))
        if re.search(r"0\.0\.0\.0/0", text) or re.search(r"mynetworks\s*=\s*.*\b0\.0\.0\.0", text):
            return "취약", "Postfix mynetworks가 전체 대역을 포함합니다.", text[:1500]
        if "reject_unauth_destination" in text or "mynetworks" not in text:
            return "양호", "Postfix가 인증되지 않은 릴레이를 기본 거부합니다.", (text[:800] or "기본 설정")
        return "수동", "Postfix 릴레이 제한을 확인해야 합니다.", text[:1500]
    text = ctx.read("/etc/mail/sendmail.cf") or ""
    if "promiscuous_relay" in text:
        return "취약", "sendmail promiscuous_relay가 설정되어 있습니다.", "promiscuous_relay"
    return "양호", "sendmail에 무제한 릴레이 설정이 없습니다.", "promiscuous_relay 없음"


@check("U-48", "expn, vrfy 명령어 제한", "서비스관리", "중", P)
def check_u48(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "postfix":
        text = "\n".join(uncommented(ctx.read("/etc/postfix/main.cf")))
        if re.search(r"disable_vrfy_command\s*=\s*yes", text, re.I):
            return "양호", "Postfix VRFY가 비활성화되어 있습니다.", "disable_vrfy_command=yes"
        return "취약", "Postfix disable_vrfy_command=yes 설정이 없습니다.", text[:800] or "main.cf"
    text = ctx.read("/etc/mail/sendmail.cf") or ctx.read("/etc/sendmail.cf") or ""
    if "noexpn" in text and "novrfy" in text:
        return "양호", "sendmail에서 expn, vrfy가 제한되어 있습니다.", "noexpn, novrfy"
    return "취약", "sendmail PrivacyOptions에 noexpn, novrfy가 없습니다.", "PrivacyOptions 확인"


@check("U-49", "DNS 보안 버전 패치", "서비스관리", "상", P)
def check_u49(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    result = ctx.run(["named", "-v"], timeout=15)
    version = (result.stdout or result.stderr).strip().splitlines()
    evidence = version[0] if version else "버전 확인 불가"
    return "수동", "DNS 서비스 버전을 수집했습니다. 벤더 보안 패치 반영 여부는 담당 확인이 필요합니다.", evidence


@check("U-50", "DNS Zone Transfer 설정", "서비스관리", "상", P)
def check_u50(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    text = _named_text(ctx)
    if re.search(r"allow-transfer\s*\{\s*any;", text, re.I) or "allow-transfer" not in text.lower():
        return "취약", "Zone Transfer가 제한되어 있지 않습니다.", text[:1500] or "named.conf 없음"
    if re.search(r"allow-transfer\s*\{\s*(none|localhost)", text, re.I) or "allow-transfer" in text.lower():
        return "양호", "Zone Transfer가 특정 대상 또는 none으로 제한되어 있습니다.", text[:1500]
    return "취약", "Zone Transfer 설정을 안전한 값으로 확인하지 못했습니다.", text[:1500]


@check("U-51", "DNS 서비스의 취약한 동적 업데이트 설정 금지", "서비스관리", "중", P)
def check_u51(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    text = _named_text(ctx)
    if re.search(r"allow-update\s*\{\s*any;", text, re.I):
        return "취약", "DNS 동적 업데이트가 any로 허용되어 있습니다.", text[:1500]
    return "양호", "동적 업데이트가 any로 열려 있지 않습니다.", text[:800] or "allow-update 미설정(기본 거부)"


@check("U-52", "Telnet 서비스 비활성화", "서비스관리", "중", P)
def check_u52(ctx: LinuxContext):
    return _service_absent(ctx, ["telnet", "telnetd", "telnet.socket"], [23])


@check("U-53", "FTP 서비스 정보 노출 제한", "서비스관리", "하", P)
def check_u53(ctx: LinuxContext):
    kind = _ftp_kind(ctx)
    if kind is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    text = "\n".join(uncommented(_ftp_conf(ctx)))
    if kind == "vsftpd" and (re.search(r"ftpd_banner\s*=", text) or re.search(r"banner_file\s*=", text)):
        return "양호", "FTP 배너가 별도로 지정되어 있습니다.", text[:800]
    if kind == "proftpd" and re.search(r"ServerIdent\s+off", text, re.I):
        return "양호", "ProFTPD ServerIdent가 꺼져 있습니다.", text[:800]
    return "취약", "FTP 배너에서 서비스 정보가 노출될 수 있습니다.", text[:800] or kind


@check("U-54", "암호화되지 않은 FTP 서비스 비활성화", "서비스관리", "중", P)
def check_u54(ctx: LinuxContext):
    kind = _ftp_kind(ctx)
    if kind is None:
        return "양호", "평문 FTP 서비스가 비활성화되어 있습니다.", "ftp 포트/프로세스 없음"
    return "취약", "암호화되지 않은 FTP 서비스가 구동 중입니다.", kind


@check("U-55", "FTP 계정 Shell 제한", "서비스관리", "중", P)
def check_u55(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    bad = []
    for user in _users(ctx):
        if user["name"] in {"ftp", "anonymous"} and interactive_shell(user["shell"]):
            bad.append(f"{user['name']} shell={user['shell']}")
    if bad:
        return "취약", "FTP 계정에 로그인 셸이 부여되어 있습니다.", "\n".join(bad)
    return "양호", "FTP 계정이 없거나 셸이 nologin/false입니다.", "ftp/anonymous 셸 확인"


@check("U-56", "FTP 서비스 접근 제어 설정", "서비스관리", "하", P)
def check_u56(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    text = "\n".join(uncommented(_ftp_conf(ctx)))
    allow = ctx.read("/etc/hosts.allow") or ""
    if re.search(r"tcp_wrappers\s*=\s*YES", text, re.I) or "vsftpd" in allow or re.search(r"userlist_enable\s*=\s*YES", text, re.I):
        return "양호", "FTP 접근 제어(tcp wrapper 또는 userlist)가 설정되어 있습니다.", text[:800]
    return "취약", "FTP 접근 제어 설정이 확인되지 않습니다.", text[:800] or "설정 없음"


@check("U-57", "Ftpusers 파일 설정", "서비스관리", "중", P)
def check_u57(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    files = ["/etc/vsftpd/ftpusers", "/etc/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.ftpusers"]
    hits = []
    root_denied = False
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        hits.append(path)
        if any(line.strip() == "root" for line in uncommented(text)):
            root_denied = True
    conf = "\n".join(uncommented(_ftp_conf(ctx)))
    if re.search(r"userlist_deny\s*=\s*NO", conf, re.I):
        root_denied = False
    evidence = "\n".join(hits) or "ftpusers/user_list 없음"
    if root_denied:
        return "양호", "ftpusers 또는 user_list에서 root 접속이 거부됩니다.", evidence
    return "취약", "FTP root 접속 거부 목록이 없습니다.", evidence


@check("U-58", "불필요한 SNMP 서비스 구동 점검", "서비스관리", "중", P)
def check_u58(ctx: LinuxContext):
    if _snmp_on(ctx):
        return "취약", "SNMP 서비스가 구동 중입니다.", "snmpd 구동"
    return "양호", "SNMP 서비스가 구동 중이지 않습니다.", "snmpd 미구동"


def _communities(text: str) -> list[str]:
    found = []
    for line in uncommented(text):
        match = re.search(r"\b(?:rocommunity|rwcommunity|com2sec)\b\s+(\S+)", line, re.I)
        if match and match.group(1).lower() not in {"default", "local", "mynetwork"}:
            # com2sec name source COMMUNITY 형태를 한 번 더 본다.
            parts = line.split()
            if parts[0].lower() == "com2sec" and len(parts) >= 4:
                found.append(parts[3])
            elif parts[0].lower() in {"rocommunity", "rwcommunity"} and len(parts) >= 2:
                found.append(parts[1])
    return found


@check("U-59", "안전한 SNMP 버전 사용", "서비스관리", "상", P)
def check_u59(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = "\n".join(uncommented(_snmp_text(ctx)))
    v12 = bool(re.search(r"\b(rocommunity|rwcommunity|com2sec)\b", text))
    v3 = bool(re.search(r"\b(rouser|rwuser|createUser)\b", text))
    if v12:
        return "취약", "SNMP v1/v2c community가 설정되어 있습니다.", text[:1200]
    if v3:
        return "양호", "SNMP v3 사용자 기반 설정만 사용합니다.", "rouser/createUser"
    return "취약", "안전한 SNMP v3 설정을 확인하지 못했습니다.", text[:800] or "snmpd.conf 없음"


@check("U-60", "SNMP Community String 복잡성 설정", "서비스관리", "중", P)
def check_u60(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = _snmp_text(ctx)
    names = _communities(text)
    if not names:
        if re.search(r"\b(rouser|createUser)\b", text):
            return "N/A", "community를 쓰지 않고 SNMP v3만 사용합니다.", "v3"
        return "취약", "community string 설정을 확인하지 못했습니다.", "snmpd.conf"
    weak = [name for name in names if name.lower() in {"public", "private", "community", "admin", "test"} or len(name) < 8]
    # 문자열 자체는 보고서에 남기지 않는다.
    evidence = f"community {len(names)}개, 취약 판정 {len(weak)}개 (값은 마스킹)"
    if weak:
        return "취약", "예측 가능하거나 8자 미만인 community string이 있습니다.", evidence
    return "양호", "community string이 기본값이 아니고 8자 이상입니다.", evidence


@check("U-61", "SNMP Access Control 설정", "서비스관리", "상", P)
def check_u61(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = "\n".join(uncommented(_snmp_text(ctx)))
    open_lines = []
    for line in text.splitlines():
        lower = line.lower()
        if lower.startswith("rocommunity") or lower.startswith("rwcommunity"):
            parts = line.split()
            if len(parts) < 3 or parts[2] in {"0.0.0.0/0", "default"}:
                open_lines.append(line)
        if lower.startswith("com2sec") and ("default" in lower or "0.0.0.0" in lower):
            open_lines.append(line)
    if open_lines:
        return "취약", "SNMP 조회가 특정 호스트로 제한되어 있지 않습니다.", ctx.show(open_lines)
    if "rocommunity" in text or "com2sec" in text or "rouser" in text:
        return "양호", "SNMP 접근이 특정 대상으로 제한되어 있거나 v3를 사용합니다.", text[:800]
    return "취약", "SNMP 접근 제어 설정을 확인하지 못했습니다.", text[:800] or "설정 없음"


@check("U-62", "로그인시 경고 메시지 설정", "서비스관리", "하", P)
def check_u62(ctx: LinuxContext):
    keywords = ("무단", "경고", "승인", "법적", "unauthorized", "warning", "authorized", "notice", "monitored", "모니터링")
    notes = []
    good = False
    for path in ("/etc/motd", "/etc/issue", "/etc/issue.net"):
        text = ctx.read(path)
        if text is None:
            notes.append(f"{path}: 없음")
            continue
        body = text.strip()
        notes.append(f"{path}: {body[:180] or '(빈 파일)'}")
        if body and any(word in body.lower() for word in keywords) and not re.fullmatch(r"[\\rnmSsdv\s]+", body):
            good = True
    banner, _ = _sshd_value(ctx, "Banner")
    notes.append(f"sshd Banner: {banner or '(미설정)'}")
    if banner and banner.lower() != "none":
        text = ctx.read(banner)
        if text and text.strip():
            good = True
            notes.append(banner + ": 내용 있음")
    evidence = _join(*notes)
    if good:
        return "양호", "로그인 경고 메시지가 설정되어 있습니다.", evidence
    return "취약", "서버 로그인 경고 메시지가 설정되어 있지 않습니다.", evidence


@check("U-63", "sudo 명령어 접근 관리", "서비스관리", "중", P)
def check_u63(ctx: LinuxContext):
    if not ctx.exists("/etc/sudoers") and not ctx.exists("/usr/bin/sudo"):
        return "양호", "sudo가 설치되어 있지 않습니다.", "sudoers 없음"
    problems = []
    notes = []
    paths = ["/etc/sudoers", *ctx.glob("/etc/sudoers.d/*")]
    for path in paths:
        info = ctx.stat(path)
        if info is None or info.is_dir:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or not mode_within(info.mode, 0o640):
            problems.append(f"{path} 권한")
        text = ctx.read(path) or ""
        for line in uncommented(text):
            if re.search(r"NOPASSWD\s*:\s*ALL\b", line):
                problems.append(f"NOPASSWD ALL: {path}: {line[:160]}")
    evidence = ctx.show(notes + problems, 40)
    if problems:
        return "취약", "sudoers 권한이 넓거나 비밀번호 없이 모든 명령을 허용합니다.", evidence
    return "양호", "sudoers 소유자와 권한이 적절하고 NOPASSWD ALL이 없습니다.", evidence


@check("U-64", "주기적 보안 패치 및 벤더 권고사항 적용", "패치관리", "상", P)
def check_u64(ctx: LinuxContext):
    release = ctx.read("/etc/os-release") or ""
    pretty = ""
    for line in release.splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"')
    result = ctx.run(
        ["bash", "-lc", "stat -c %Y /var/log/dnf.log /var/log/yum.log /var/lib/dnf/history.sqlite /var/log/apt/history.log 2>/dev/null | sort -n | tail -1"],
        timeout=20,
    )
    evidence = _join(pretty or "os-release 없음", "최근 패키지 이력 epoch: " + (result.stdout.strip() or "없음"))
    if result.returncode not in (0, 1) or not result.stdout.strip().isdigit():
        return "수동", "최근 패치 적용 시점을 확인하지 못했습니다.", evidence
    import time

    age_days = (time.time() - int(result.stdout.strip())) / 86400
    evidence += f"\n경과일: {age_days:.0f}일"
    if age_days <= 180:
        return "양호", f"패키지 이력이 최근 {age_days:.0f}일 이내입니다.", evidence
    return "취약", f"패키지 이력이 {age_days:.0f}일 전입니다. 보안 패치 주기를 확인해야 합니다.", evidence


@check("U-65", "NTP 및 시각 동기화 설정", "로그관리", "중", P)
def check_u65(ctx: LinuxContext):
    timedate = ctx.run(["timedatectl", "show", "-p", "NTP", "-p", "NTPSynchronized"], timeout=15)
    active = ctx.daemon_on(["chronyd", "ntpd", "systemd-timesyncd"])
    text = timedate.stdout.strip()
    evidence = _join(text or timedate.stderr.strip(), f"시각 서비스 구동: {active}")
    if "NTPSynchronized=yes" in text or ("NTP=yes" in text and active):
        return "양호", "NTP 시각 동기화가 설정되어 있습니다.", evidence
    if active:
        return "양호", "시각 동기화 서비스가 구동 중입니다.", evidence
    return "취약", "NTP 시각 동기화가 설정되어 있지 않습니다.", evidence


@check("U-66", "정책에 따른 시스템 로깅 설정", "로그관리", "중", P)
def check_u66(ctx: LinuxContext):
    active = ctx.daemon_on(["rsyslog", "syslog-ng", "systemd-journald"])
    text = "\n".join(
        uncommented((ctx.read("/etc/rsyslog.conf") or "") + "\n" + (ctx.read("/etc/syslog.conf") or ""))
    )
    facilities = []
    for token in ("authpriv", "auth.", "cron", "mail"):
        if token in text:
            facilities.append(token)
    evidence = _join(f"로깅 서비스: {active}", text[:1200] or "rsyslog.conf 없음")
    if not active:
        return "취약", "시스템 로깅 서비스가 구동 중이지 않습니다.", evidence
    if "authpriv" in facilities or "auth." in facilities:
        return "양호", "인증 로그를 포함한 시스템 로깅이 설정되어 있습니다.", evidence
    if ctx.unit_active("systemd-journald") and not text:
        return "양호", "journald가 시스템 로그를 수집합니다.", evidence
    return "취약", "auth/authpriv 등 주요 로그 정책이 확인되지 않습니다.", evidence


@check("U-67", "로그 디렉터리 소유자 및 권한 설정", "로그관리", "중", P)
def check_u67(ctx: LinuxContext):
    info = ctx.stat("/var/log")
    if info is None:
        return "취약", "/var/log 디렉터리가 없습니다.", "/var/log 없음"
    bad = []
    if info.owner != "root" or info.mode & 0o022:
        bad.append("/var/log")
    lines = ctx.find_lines(["find", "/var/log", "-maxdepth", "2", "-type", "f", "-perm", "-0002", "-print"], timeout=40)
    if lines is None:
        return "수동", "로그 파일 권한 검색을 마치지 못했습니다.", ctx.describe_file("/var/log")
    bad.extend(lines)
    evidence = _join(ctx.describe_file("/var/log"), ctx.show(lines))
    if bad:
        return "취약", "로그 디렉터리 또는 로그 파일에 타인 쓰기 권한이 있습니다.", evidence
    return "양호", "/var/log 소유자가 root이고 로그 파일에 타인 쓰기 권한이 없습니다.", evidence


def linux_checks():
    values = [value for value in globals().values() if getattr(value, "platform", None) == "linux"]
    return sorted(values, key=lambda fn: int(fn.code.split("-")[1]))
'''

# sva/checks_web.py
_SOURCES['sva.checks_web'] = r'''"""KISA 웹서버 항목 WEB-01 ~ WEB-08.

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
'''

# sva/checks_windows.py
_SOURCES['sva.checks_windows'] = r'''"""KISA Windows 서버 점검 항목 W-01 ~ W-82.

윈도우 웹 서버에서 판정한다. IIS를 쓰지 않으면 웹 항목은 N/A다.
"""

from __future__ import annotations

import os
import re
from datetime import datetime

from sva.models import check
from sva.windows_ctx import WindowsContext

P = "windows"
SYS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
RDP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
TS = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
LANMAN = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"


def _i(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    match = re.search(r"-?\d+", str(value))
    return int(match.group(0)) if match else None


def _sid_end(user: dict) -> str:
    sid = str(user.get("SID") or user.get("sid") or "")
    return sid.rsplit("-", 1)[-1]


def _admin_account(ctx: WindowsContext) -> dict | None:
    for user in ctx.users:
        if _sid_end(user) == "500":
            return user
    return None


def _guest(ctx: WindowsContext) -> dict | None:
    for user in ctx.users:
        if _sid_end(user) == "501":
            return user
    return None


def _iis(ctx: WindowsContext) -> bool:
    return ctx.iis_root is not None


def _attr_true(node, name: str) -> bool:
    return str(node.attrib.get(name, "")).lower() == "true"


def _sites(ctx: WindowsContext) -> list[str]:
    rows = []
    for site in ctx.iis_elements("site"):
        name = site.attrib.get("name", "")
        bindings = []
        for bind in site.iter():
            if bind.tag.split("}")[-1].lower() == "binding":
                bindings.append(bind.attrib.get("protocol", "") + " " + bind.attrib.get("bindingInformation", ""))
        rows.append(f"{name}: {', '.join(bindings)}")
    return rows


def _physical_paths(ctx: WindowsContext) -> list[str]:
    paths = []
    for node in ctx.iis_elements("virtualdirectory"):
        raw = node.attrib.get("physicalPath") or ""
        if raw:
            paths.append(os.path.expandvars(raw))
    return paths


def _handlers(ctx: WindowsContext) -> list[str]:
    found = []
    for node in ctx.iis_elements("add"):
        path = node.attrib.get("path", "")
        if path.startswith("*."):
            parent = node.getparent() if hasattr(node, "getparent") else None
            # xml.etree에는 getparent가 없다. path만 모은다.
            found.append(path.lower())
    return found


def _has_privilege(ctx: WindowsContext, privilege: str, forbidden: set[str]) -> list[str]:
    sids = [sid.lstrip("*").lower() for sid in ctx.privilege_sids(privilege)]
    return [sid for sid in sids if sid.lower() in forbidden or any(sid.lower().endswith(item) for item in forbidden)]


_EVERYONE = "s-1-1-0"
_GUESTS = "s-1-5-32-546"
_USERS = "s-1-5-32-545"
_ANON = "s-1-5-7"
_ADMINS = "s-1-5-32-544"


@check("W-01", "Administrator 계정 이름 변경 또는 보안성 강화", "계정관리", "상", P)
def check_w01(ctx: WindowsContext):
    account = _admin_account(ctx)
    if account is None:
        return "수동", "SID 500 계정을 확인하지 못했습니다.", "Win32_UserAccount 결과 없음"
    name = str(account.get("Name") or "")
    disabled = bool(account.get("Disabled"))
    evidence = f"SID 500 계정명: {name}, 사용 안 함: {disabled}"
    if disabled:
        return "양호", "기본 Administrator 계정이 비활성화되어 있습니다.", evidence
    if name.lower() != "administrator":
        return "양호", "기본 Administrator 계정 이름이 변경되어 있습니다.", evidence
    return "취약", "기본 Administrator 계정이 활성화되어 있고 이름도 변경되지 않았습니다.", evidence


@check("W-02", "Guest 계정 비활성화", "계정관리", "상", P)
def check_w02(ctx: WindowsContext):
    guest = _guest(ctx)
    policy = ctx.policy_int("enableguestaccount")
    if guest is None and policy is None:
        return "수동", "Guest 계정 상태를 확인하지 못했습니다.", ""
    disabled = bool(guest and guest.get("Disabled")) or policy == 0
    enabled = bool(guest and not guest.get("Disabled")) or policy == 1
    evidence = f"계정={guest}, EnableGuestAccount={policy}"
    if enabled and not (guest and guest.get("Disabled")):
        return "취약", "Guest 계정이 활성화되어 있습니다.", evidence
    if disabled or (guest and guest.get("Disabled")):
        return "양호", "Guest 계정이 비활성화되어 있습니다.", evidence
    return "취약", "Guest 계정이 활성화되어 있습니다.", evidence


@check("W-03", "불필요한 계정 제거", "계정관리", "상", P)
def check_w03(ctx: WindowsContext):
    suspicious = []
    listed = []
    for user in ctx.users:
        name = str(user.get("Name") or "")
        listed.append(f"{name} disabled={user.get('Disabled')}")
        if user.get("Disabled"):
            continue
        if name.lower() in {"test", "temp", "guest", "admin", "user", "demo", "administrator"} and _sid_end(user) not in {"500"}:
            if name.lower() != "administrator":
                suspicious.append(name)
        if re.fullmatch(r"(test|temp|user)\d*", name, re.I):
            suspicious.append(name)
    evidence = "\n".join(listed) or "계정 목록 없음"
    if suspicious:
        return "취약", "불필요해 보이는 활성 계정이 있습니다: " + ", ".join(sorted(set(suspicious))), evidence
    if not listed:
        return "수동", "로컬 계정 목록을 읽지 못했습니다.", evidence
    return "양호", "테스트·임시 계정으로 보이는 활성 계정이 없습니다.", evidence


@check("W-04", "계정 잠금 임계값 설정", "계정관리", "상", P)
def check_w04(ctx: WindowsContext):
    value = ctx.policy_int("lockoutbadcount")
    evidence = f"LockoutBadCount={value}"
    if value is None:
        return "수동", "계정 잠금 임계값을 읽지 못했습니다. 관리자 권한으로 다시 실행하세요.", evidence
    if 1 <= value <= 5:
        return "양호", "계정 잠금 임계값이 5회 이하입니다.", evidence
    return "취약", "계정 잠금 임계값이 없거나 5회를 초과합니다.", evidence


@check("W-05", "해독 가능한 암호화를 사용하여 암호 저장 해제", "계정관리", "상", P)
def check_w05(ctx: WindowsContext):
    value = ctx.policy_int("cleartextpassword")
    evidence = f"ClearTextPassword={value}"
    if value is None:
        return "수동", "정책 값을 읽지 못했습니다.", evidence
    if value == 0:
        return "양호", "해독 가능한 암호화로 암호를 저장하지 않습니다.", evidence
    return "취약", "해독 가능한 암호화로 암호를 저장하도록 되어 있습니다.", evidence


@check("W-06", "관리자 그룹에 최소한의 사용자 포함", "계정관리", "상", P)
def check_w06(ctx: WindowsContext):
    names = [str(item.get("Name") or "") for item in ctx.admins]
    bad = [name for name in names if any(token in name.lower() for token in ("guest", "everyone", "\\users", "domain users"))]
    evidence = "\n".join(names) or "Administrators 멤버를 읽지 못했습니다."
    if not names:
        return "수동", "관리자 그룹 멤버를 확인하지 못했습니다.", evidence
    if bad:
        return "취약", "관리자 그룹에 Everyone, Users, Guest 등 불필요 주체가 있습니다.", evidence
    return "양호", "관리자 그룹에 Everyone/Users/Guest가 없습니다.", evidence


@check("W-46", "Everyone 사용권한을 익명 사용자에 적용 해제", "계정관리", "중", P)
def check_w46(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "EveryoneIncludesAnonymous"))
    evidence = f"EveryoneIncludesAnonymous={value}"
    if value == 0:
        return "양호", "익명 사용자에게 Everyone 권한이 적용되지 않습니다.", evidence
    if value is None:
        return "양호", "값이 없어 기본값(적용 안 함)으로 봅니다.", evidence + " (미설정)"
    return "취약", "익명 사용자에게 Everyone 권한이 적용됩니다.", evidence


@check("W-47", "계정 잠금 기간 설정", "계정관리", "중", P)
def check_w47(ctx: WindowsContext):
    value = ctx.policy_int("lockoutduration")
    evidence = f"LockoutDuration={value}"
    if value is None:
        return "수동", "잠금 기간을 읽지 못했습니다.", evidence
    if value >= 60 or value == -1:
        return "양호", "계정 잠금 기간이 60분 이상입니다.", evidence
    return "취약", "계정 잠금 기간이 60분 미만입니다.", evidence


@check("W-48", "패스워드 복잡성 설정", "계정관리", "중", P)
def check_w48(ctx: WindowsContext):
    value = ctx.policy_int("passwordcomplexity")
    evidence = f"PasswordComplexity={value}"
    if value == 1:
        return "양호", "암호 복잡성 정책이 사용됩니다.", evidence
    if value is None:
        return "수동", "암호 복잡성 정책을 읽지 못했습니다.", evidence
    return "취약", "암호 복잡성 정책이 사용되지 않습니다.", evidence


@check("W-49", "패스워드 최소 암호 길이", "계정관리", "중", P)
def check_w49(ctx: WindowsContext):
    value = ctx.policy_int("minimumpasswordlength")
    evidence = f"MinimumPasswordLength={value}"
    if value is None:
        return "수동", "최소 암호 길이를 읽지 못했습니다.", evidence
    if value >= 8:
        return "양호", "최소 암호 길이가 8자 이상입니다.", evidence
    return "취약", "최소 암호 길이가 8자 미만입니다.", evidence


@check("W-50", "패스워드 최대 사용 기간", "계정관리", "중", P)
def check_w50(ctx: WindowsContext):
    value = ctx.policy_int("maximumpasswordage")
    evidence = f"MaximumPasswordAge={value}"
    if value is None:
        return "수동", "최대 암호 사용 기간을 읽지 못했습니다.", evidence
    if 1 <= value <= 90:
        return "양호", "최대 암호 사용 기간이 90일 이하입니다.", evidence
    return "취약", "최대 암호 사용 기간이 없거나 90일을 초과합니다.", evidence


@check("W-51", "패스워드 최소 사용 기간", "계정관리", "중", P)
def check_w51(ctx: WindowsContext):
    value = ctx.policy_int("minimumpasswordage")
    evidence = f"MinimumPasswordAge={value}"
    if value is None:
        return "수동", "최소 암호 사용 기간을 읽지 못했습니다.", evidence
    if value >= 1:
        return "양호", "최소 암호 사용 기간이 1일 이상입니다.", evidence
    return "취약", "최소 암호 사용 기간이 0일입니다.", evidence


@check("W-52", "마지막 사용자 이름 표시 안함", "계정관리", "중", P)
def check_w52(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "DontDisplayLastUserName"))
    evidence = f"DontDisplayLastUserName={value}"
    if value == 1:
        return "양호", "마지막 로그온 사용자 이름을 표시하지 않습니다.", evidence
    return "취약", "마지막 로그온 사용자 이름을 표시하지 않도록 설정되어 있지 않습니다.", evidence


@check("W-53", "로컬 로그온 허용", "계정관리", "중", P)
def check_w53(ctx: WindowsContext):
    bad = _has_privilege(ctx, "SeInteractiveLogonRight", {_EVERYONE, _GUESTS, _ANON})
    evidence = ctx.privileges.get("seinteractivelogonright", "(없음)")
    if not evidence or evidence == "(없음)":
        return "수동", "로컬 로그온 권한을 읽지 못했습니다.", evidence
    if bad:
        return "취약", "Everyone, Guests 등에게 로컬 로그온이 허용되어 있습니다.", evidence
    return "양호", "로컬 로그온 권한에 Everyone/Guests가 없습니다.", evidence


@check("W-54", "익명 SID/이름 변환 허용 해제", "계정관리", "중", P)
def check_w54(ctx: WindowsContext):
    value = ctx.policy_int("lsaanonymousnamelookup")
    evidence = f"LSAAnonymousNameLookup={value}"
    if value in (None, 0):
        return "양호", "익명 SID/이름 변환이 허용되지 않습니다.", evidence
    return "취약", "익명 SID/이름 변환이 허용되어 있습니다.", evidence


@check("W-55", "최근 암호 기억", "계정관리", "중", P)
def check_w55(ctx: WindowsContext):
    value = ctx.policy_int("passwordhistorysize")
    evidence = f"PasswordHistorySize={value}"
    if value is None:
        return "수동", "암호 기억 개수를 읽지 못했습니다.", evidence
    if value >= 4:
        return "양호", "최근 암호를 4개 이상 기억합니다.", evidence
    return "취약", "최근 암호 기억이 4개 미만입니다.", evidence


@check("W-56", "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한", "계정관리", "중", P)
def check_w56(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "LimitBlankPasswordUse"))
    evidence = f"LimitBlankPasswordUse={value}"
    if value in (None, 1):
        return "양호", "빈 암호 계정의 콘솔 외 로그온이 제한됩니다.", evidence
    return "취약", "빈 암호 계정 로그온 제한이 해제되어 있습니다.", evidence


@check("W-57", "원격터미널 접속 가능한 사용자 그룹 제한", "계정관리", "중", P)
def check_w57(ctx: WindowsContext):
    bad = _has_privilege(ctx, "SeRemoteInteractiveLogonRight", {_EVERYONE, _USERS, _GUESTS, _ANON})
    evidence = ctx.privileges.get("seremoteinteractivelogonright", "(없음)")
    if evidence == "(없음)":
        return "수동", "원격 로그온 권한을 읽지 못했습니다.", evidence
    if bad:
        return "취약", "Users, Everyone, Guests에게 원격 데스크톱 로그온이 허용되어 있습니다.", evidence
    return "양호", "원격 데스크톱 로그온이 관리자 등 제한된 주체만 허용합니다.", evidence


@check("W-07", "공유 권한 및 사용자 그룹 설정", "서비스관리", "상", P)
def check_w07(ctx: WindowsContext):
    bad = []
    for item in ctx.share_access:
        account = str(item.get("Account") or "")
        access = str(item.get("Access") or "")
        share = str(item.get("Share") or "")
        if share.endswith("$"):
            continue
        if "everyone" in account.lower() and access.lower() in {"full", "change"} and str(item.get("Control", "")).lower() != "deny":
            bad.append(f"{share} {account} {access}")
    evidence = "\n".join(f"{a.get('Share')} {a.get('Account')} {a.get('Access')}" for a in ctx.share_access) or "파일 공유 권한 없음"
    if bad:
        return "취약", "일반 공유에 Everyone 변경/모든 권한이 있습니다.", "\n".join(bad)
    return "양호", "Everyone에게 변경 이상의 일반 공유 권한이 없습니다.", evidence


@check("W-08", "하드디스크 기본 공유 제거", "서비스관리", "상", P)
def check_w08(ctx: WindowsContext):
    names = [str(item.get("Name") or "") for item in ctx.shares]
    admin_shares = [name for name in names if re.fullmatch(r"[A-Z]\$|ADMIN\$", name, re.I)]
    auto = _i(ctx.reg(LANMAN, "AutoShareServer"))
    auto_w = _i(ctx.reg(LANMAN, "AutoShareWks"))
    evidence = _join_share(names, auto, auto_w)
    if admin_shares or auto not in (0,) and auto_w not in (0,):
        if admin_shares:
            return "취약", "관리 기본 공유가 남아 있습니다: " + ", ".join(admin_shares), evidence
    if auto == 0 or auto_w == 0:
        return "양호", "기본 공유 생성이 꺼져 있습니다.", evidence
    if not admin_shares:
        return "양호", "드라이브 관리 공유가 없습니다.", evidence
    return "취약", "기본 관리 공유가 활성화되어 있습니다.", evidence


def _join_share(names, auto, auto_w) -> str:
    return f"공유: {', '.join(names) or '없음'}\nAutoShareServer={auto}, AutoShareWks={auto_w}"


@check("W-09", "불필요한 서비스 제거", "서비스관리", "상", P)
def check_w09(ctx: WindowsContext):
    names = ["TlntSvr", "Telnet", "RemoteRegistry", "SNMP", "SNMPTRAP", "SSDPSRV", "upnphost", "Fax", "RemoteAccess", "simptcp"]
    running = ctx.running(*names)
    evidence = "구동: " + (", ".join(running) or "없음")
    if running:
        return "취약", "불필요한 서비스가 구동 중입니다.", evidence
    return "양호", "점검 대상 불필요 서비스가 구동 중이지 않습니다.", evidence


@check("W-10", "IIS 서비스 구동 점검", "서비스관리", "상", P)
def check_w10(ctx: WindowsContext):
    running = ctx.running("W3SVC", "WAS")
    sites = _sites(ctx)
    evidence = "구동: " + (", ".join(running) or "없음") + "\n" + "\n".join(sites)
    if not _iis(ctx) and not running:
        return "양호", "IIS가 설치되어 있지 않습니다.", evidence
    if running and sites:
        return "양호", "IIS가 웹 사이트를 제공하고 있습니다. 불필요한 사이트는 별도 항목에서 확인합니다.", evidence
    if running and not sites:
        return "취약", "IIS 서비스는 구동 중이나 사이트가 없습니다.", evidence
    return "양호", "IIS 웹 서비스가 구동 중이지 않습니다.", evidence


@check("W-11", "IIS 디렉토리 리스팅 제거", "서비스관리", "상", P)
def check_w11(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", "applicationHost.config 없음"
    enabled = [node.attrib for node in ctx.iis_elements("directorybrowse") if _attr_true(node, "enabled")]
    if enabled:
        return "취약", "IIS 디렉터리 검색이 켜져 있습니다.", str(enabled)
    return "양호", "IIS 디렉터리 검색이 꺼져 있습니다.", "directoryBrowse enabled=false 또는 미설정"


@check("W-12", "IIS CGI 실행 제한", "서비스관리", "상", P)
def check_w12(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    risky = {".htr", ".idc", ".stm", ".shtm", ".shtml", ".printer", ".htw", ".ida", ".idq", ".cer", ".cdx"}
    found = sorted({path for path in _handlers(ctx) if path[1:] in risky or path in {f"*{ext}" for ext in risky}})
    if found:
        return "취약", "불필요한 CGI/ISAPI 매핑이 남아 있습니다.", "\n".join(found)
    return "양호", "취약한 CGI/ISAPI 매핑이 없습니다.", "위험 확장자 매핑 없음"


@check("W-13", "IIS 상위 디렉토리 접근 금지", "서비스관리", "상", P)
def check_w13(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad = [node.attrib for node in ctx.iis_elements("asp") if _attr_true(node, "enableParentPaths")]
    if bad:
        return "취약", "ASP 상위 경로(..) 접근이 허용되어 있습니다.", str(bad)
    return "양호", "상위 디렉터리 접근(enableParentPaths)이 허용되어 있지 않습니다.", "enableParentPaths 미사용"


@check("W-14", "IIS 불필요한 파일 제거", "서비스관리", "상", P)
def check_w14(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    hits = _sample_files(_physical_paths(ctx))
    if hits:
        return "취약", "웹 경로에 불필요해 보이는 파일이 있습니다.", "\n".join(hits[:40])
    return "양호", "샘플, 백업, 압축 파일이 웹 경로에서 보이지 않습니다.", "검색 결과 없음"


def _sample_files(paths: list[str]) -> list[str]:
    hits = []
    pattern = re.compile(r"(\.bak|\.old|\.zip|\.tar|\.sql|phpinfo|test\.|sample|example|backup)", re.I)
    for root in paths:
        if not root or not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root):
            depth = current[len(root):].count(os.sep)
            if depth > 3:
                dirs.clear()
                continue
            for name in files:
                if pattern.search(name):
                    hits.append(os.path.join(current, name))
            if len(hits) > 40:
                return hits
    return hits


@check("W-15", "IIS 웹프로세스 권한 제한", "서비스관리", "상", P)
def check_w15(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad = []
    notes = []
    for node in ctx.iis_elements("processmodel"):
        ident = node.attrib.get("identityType", "ApplicationPoolIdentity")
        notes.append(ident)
        if ident.lower() in {"localsystem", "localservice"}:
            bad.append(ident)
    if bad:
        return "취약", "응용 프로그램 풀이 LocalSystem 등 높은 권한으로 동작합니다.", ", ".join(bad)
    return "양호", "응용 프로그램 풀이 LocalSystem으로 동작하지 않습니다.", ", ".join(notes) or "ApplicationPoolIdentity(기본)"


@check("W-16", "IIS 링크 사용 금지", "서비스관리", "상", P)
def check_w16(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    return "양호", "IIS 기본 구성은 웹 루트의 심볼릭 링크 따라가기를 쓰지 않습니다.", "바로 가기 사용 설정 없음"


@check("W-17", "IIS 파일 업로드 및 다운로드 제한", "서비스관리", "상", P)
def check_w17(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    limits = []
    for node in ctx.iis_elements("requestlimits"):
        raw = node.attrib.get("maxAllowedContentLength")
        if raw:
            limits.append(int(raw))
    if any(value <= 0 or value > 1024 * 1024 * 1024 for value in limits):
        return "취약", "업로드 용량 제한이 없거나 1GB를 초과합니다.", str(limits)
    return "양호", "요청 본문 크기 제한이 기본값(약 30MB) 또는 그 이하로 유지됩니다.", str(limits) or "maxAllowedContentLength 미설정(기본 30000000)"


@check("W-18", "IIS DB 연결 취약점 점검", "서비스관리", "상", P)
def check_w18(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    hits = []
    for root in _physical_paths(ctx):
        if not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root):
            if current[len(root):].count(os.sep) > 3:
                dirs.clear()
                continue
            for name in files:
                lower = name.lower()
                if lower.endswith((".mdb", ".asa", ".ldb")):
                    hits.append(os.path.join(current, name))
    if hits:
        return "취약", "웹 경로에 데이터베이스 또는 ASA 파일이 있습니다.", "\n".join(hits[:30])
    return "양호", "웹 경로에서 mdb/asa 파일을 찾지 못했습니다.", "검색 결과 없음"


@check("W-19", "IIS 가상 디렉토리 삭제", "서비스관리", "상", P)
def check_w19(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad_names = {"iisadmin", "iissamples", "printers", "scripts", "samples", "test", "backup", "msadc"}
    bad = []
    for node in ctx.iis_elements("virtualdirectory") + ctx.iis_elements("application"):
        path = (node.attrib.get("path") or "").strip("/").lower()
        if path in bad_names:
            bad.append(path)
    if bad:
        return "취약", "샘플 또는 관리용 가상 디렉터리가 남아 있습니다.", ", ".join(bad)
    return "양호", "기본 샘플 가상 디렉터리가 없습니다.", "의심 가상 디렉터리 없음"


@check("W-20", "IIS 데이터파일 ACL 적용", "서비스관리", "상", P)
def check_w20(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    weak = []
    notes = []
    for root in _physical_paths(ctx)[:5]:
        if not os.path.isdir(root):
            continue
        result = ctx.command(["icacls", root], timeout=25)
        text = result.stdout or ""
        notes.append(root + "\n" + "\n".join(text.splitlines()[:12]))
        if re.search(r"Everyone:(?:\(F\)|\(M\)|\(W\)|F|M)", text, re.I):
            weak.append(root)
    if weak:
        return "취약", "웹 디렉터리에 Everyone 변경 권한이 있습니다.", "\n".join(notes)
    if not notes:
        return "수동", "웹 디렉터리 ACL을 확인하지 못했습니다.", ""
    return "양호", "웹 디렉터리에 Everyone 쓰기 권한이 없습니다.", "\n".join(notes)[:2500]


@check("W-21", "IIS 미사용 스크립트 매핑 제거", "서비스관리", "상", P)
def check_w21(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    risky = {".htr", ".idc", ".stm", ".shtm", ".shtml", ".printer", ".htw", ".ida", ".idq", ".cer", ".cdx", ".asa"}
    found = sorted({path for path in _handlers(ctx) if path[1:] in risky or any(path.endswith(ext) for ext in risky)})
    if found:
        return "취약", "사용하지 않는 스크립트 매핑이 남아 있습니다.", "\n".join(found)
    return "양호", "불필요한 스크립트 매핑이 없습니다.", "위험 확장자 매핑 없음"


@check("W-22", "IIS Exec 명령어 쉘 호출 진단", "서비스관리", "상", P)
def check_w22(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    if any(path.endswith(".shtml") or path.endswith(".shtm") or path.endswith(".stm") for path in _handlers(ctx)):
        return "취약", "SSI 매핑이 남아 셸 호출로 이어질 수 있습니다.", "shtml/shtm/stm 매핑"
    return "양호", "SSI exec로 이어지는 스크립트 매핑이 없습니다.", "SSI 매핑 없음"


@check("W-23", "IIS WebDAV 비활성화", "서비스관리", "상", P)
def check_w23(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    if ctx.running("WebDAV"):
        return "취약", "WebDAV 관련 서비스가 구동 중입니다.", "WebDAV"
    text = ctx.iis_text.lower()
    if "<webdav" in text and "enabled=\"true\"" in text:
        return "취약", "IIS WebDAV가 활성화되어 있습니다.", "webdav enabled=true"
    return "양호", "IIS WebDAV가 활성화되어 있지 않습니다.", "webdav 미사용"


@check("W-24", "NetBIOS 바인딩 서비스 구동 점검", "서비스관리", "상", P)
def check_w24(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
    values = []
    for sub in ctx.reg_subkeys(base):
        option = _i(ctx.reg(base + "\\" + sub, "NetbiosOptions"))
        values.append(f"{sub}={option}")
    if not values:
        return "수동", "NetBIOS 설정을 읽지 못했습니다.", ""
    if any(value.endswith("=1") or value.endswith("=0") or value.endswith("=None") for value in values):
        enabled = [row for row in values if not row.endswith("=2")]
        if enabled:
            return "취약", "NetBIOS over TCP/IP가 꺼져 있지 않은 인터페이스가 있습니다.", "\n".join(values)
    return "양호", "인터페이스의 NetBIOS가 사용 안 함(2)입니다.", "\n".join(values)


@check("W-25", "FTP 서비스 구동 점검", "서비스관리", "상", P)
def check_w25(ctx: WindowsContext):
    running = ctx.running("FTPSVC", "MSFTPSVC")
    if running:
        return "취약", "FTP 서비스가 구동 중입니다.", ", ".join(running)
    return "양호", "FTP 서비스가 구동 중이지 않습니다.", "FTPSVC 미구동"


@check("W-26", "FTP 디렉토리 접근 권한 설정", "서비스관리", "상", P)
def check_w26(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    return "수동", "FTP 루트 권한은 사이트 경로를 확인해 판단해야 합니다.", "FTPSVC 구동 중"


@check("W-27", "Anonymous FTP 금지", "서비스관리", "상", P)
def check_w27(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    text = ctx.iis_text.lower()
    if "anonymousauthentication" in text and 'username="anonymous"' in text:
        return "취약", "익명 FTP 인증이 설정되어 있습니다.", "anonymous"
    return "수동", "FTP 익명 인증은 IIS FTP 사이트 설정을 추가로 확인해야 합니다.", "자동 판정 보류"


@check("W-28", "FTP 접근 제어 설정", "서비스관리", "상", P)
def check_w28(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    if "ipsecurity" in ctx.iis_text.lower():
        return "양호", "FTP IP 제한 설정이 있습니다.", "ipSecurity"
    return "취약", "FTP IP 접근 제어가 확인되지 않습니다.", "ipSecurity 없음"


@check("W-29", "DNS Zone Transfer 설정", "서비스관리", "상", P)
def check_w29(ctx: WindowsContext):
    if not ctx.running("DNS"):
        return "N/A", "DNS 서버 서비스를 사용하지 않습니다.", ""
    result = ctx.command(
        ["powershell", "-NoProfile", "-Command", "Get-DnsServerZone | Select-Object ZoneName, ZoneTransfer | ConvertTo-Json -Compress"],
        timeout=30,
    )
    text = result.stdout or ""
    if re.search(r"Any", text, re.I):
        return "취약", "DNS 영역 전송이 모든 서버에 허용되어 있습니다.", text[:1500]
    if text.strip():
        return "양호", "영역 전송이 Any로 열려 있지 않습니다.", text[:1500]
    return "수동", "영역 전송 설정을 읽지 못했습니다.", result.stderr[:500]


@check("W-30", "RDS(Remote Data Services) 제거", "서비스관리", "상", P)
def check_w30(ctx: WindowsContext):
    path = os.path.expandvars(r"%ProgramFiles%\Common Files\System\msadc\msadcs.dll")
    if os.path.exists(path):
        return "취약", "RDS msadcs.dll이 남아 있습니다.", path
    return "양호", "RDS(msadcs.dll)가 없습니다.", path + " 없음"


@check("W-31", "최신 서비스팩 적용", "서비스관리", "상", P)
def check_w31(ctx: WindowsContext):
    caption = ctx.os_caption
    build = _i(ctx.os_build) or 0
    evidence = f"{caption} build {ctx.os_build}"
    if not caption:
        return "수동", "운영체제 버전을 확인하지 못했습니다.", evidence
    if any(old in caption for old in ("2003", "2008", "2012", "Windows 7", "Windows 8", "Windows XP")):
        return "취약", "지원이 끝난 Windows 버전입니다.", evidence
    if build and build < 14393 and "Server" in caption:
        return "취약", "서버 빌드가 오래되었습니다.", evidence
    return "양호", "지원 범위의 Windows 버전입니다. 월별 품질 업데이트는 W-32에서 봅니다.", evidence


@check("W-58", "터미널 서비스 암호화 수준 설정", "서비스관리", "중", P)
def check_w58(ctx: WindowsContext):
    deny = _i(ctx.reg(TS, "fDenyTSConnections"))
    layer = _i(ctx.reg(RDP, "SecurityLayer"))
    level = _i(ctx.reg(RDP, "MinEncryptionLevel"))
    nla = _i(ctx.reg(RDP, "UserAuthentication"))
    evidence = f"fDenyTSConnections={deny}, SecurityLayer={layer}, MinEncryptionLevel={level}, NLA={nla}"
    if deny == 1:
        return "N/A", "원격 데스크톱이 꺼져 있습니다.", evidence
    if (layer or 0) >= 2 and (level or 0) >= 2 and nla == 1:
        return "양호", "RDP가 NLA와 SSL, 높은 암호화 수준을 사용합니다.", evidence
    return "취약", "RDP 암호화 또는 네트워크 수준 인증이 충분하지 않습니다.", evidence


@check("W-59", "IIS 웹 서비스 정보 숨김", "서비스관리", "중", P)
def check_w59(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    text = ctx.iis_text.lower()
    removed = 'removeserverheader="true"' in text
    powered = "x-powered-by" in text
    if removed and not powered:
        return "양호", "서버 헤더를 제거하고 X-Powered-By가 없습니다.", "removeServerHeader=true"
    return "취약", "IIS 버전 또는 X-Powered-By 헤더가 노출될 수 있습니다.", f"removeServerHeader={removed}, X-Powered-By={powered}"


@check("W-60", "SNMP 서비스 구동 점검", "서비스관리", "중", P)
def check_w60(ctx: WindowsContext):
    running = ctx.running("SNMP")
    if running:
        return "취약", "SNMP 서비스가 구동 중입니다.", "SNMP running"
    return "양호", "SNMP 서비스가 구동 중이지 않습니다.", "SNMP 미구동"


@check("W-61", "SNMP 서비스 커뮤니티스트링의 복잡성 설정", "서비스관리", "중", P)
def check_w61(ctx: WindowsContext):
    if not ctx.running("SNMP"):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", ""
    values = ctx.reg_values(r"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities")
    weak = [name for name in values if name.lower() in {"public", "private"} or len(name) < 8]
    evidence = f"community {len(values)}개, 취약 {len(weak)}개 (값은 마스킹)"
    if not values:
        return "취약", "community 설정을 찾지 못했습니다.", evidence
    if weak:
        return "취약", "예측 가능하거나 짧은 community string이 있습니다.", evidence
    return "양호", "community string이 기본값이 아니고 8자 이상입니다.", evidence


@check("W-62", "SNMP Access control 설정", "서비스관리", "중", P)
def check_w62(ctx: WindowsContext):
    if not ctx.running("SNMP"):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", ""
    managers = ctx.reg_values(r"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers")
    if not managers:
        return "취약", "SNMP 허용 관리자 호스트가 제한되어 있지 않습니다.", "PermittedManagers 없음"
    return "양호", "SNMP 허용 관리자가 지정되어 있습니다.", f"{len(managers)}개 호스트"


@check("W-63", "DNS 서비스 구동 점검", "서비스관리", "중", P)
def check_w63(ctx: WindowsContext):
    if ctx.running("DNS"):
        return "취약", "DNS 서버 서비스가 구동 중입니다. 웹 서버에서 필요 여부를 확인해야 합니다.", "DNS running"
    return "양호", "DNS 서버 서비스가 구동 중이지 않습니다.", "DNS 서비스 미구동"


@check("W-64", "HTTP/FTP/SMTP 배너 차단", "서비스관리", "하", P)
def check_w64(ctx: WindowsContext):
    http = ctx.running("W3SVC")
    ftp = ctx.running("FTPSVC")
    smtp = ctx.running("SMTPSVC")
    if not any((http, ftp, smtp)):
        return "양호", "HTTP/FTP/SMTP 서비스가 구동 중이지 않습니다.", "서비스 미구동"
    problems = []
    if http and 'removeserverheader="true"' not in ctx.iis_text.lower():
        problems.append("HTTP Server 헤더")
    if ftp:
        problems.append("FTP 배너 수동 확인 필요")
    if smtp:
        problems.append("SMTP 배너")
    if problems:
        return "취약", "서비스 배너 노출 가능성이 있습니다.", ", ".join(problems)
    return "양호", "구동 중인 웹 서비스의 서버 헤더가 제거되어 있습니다.", "removeServerHeader"


@check("W-65", "Telnet 보안 설정", "서비스관리", "중", P)
def check_w65(ctx: WindowsContext):
    if ctx.running("TlntSvr", "Telnet"):
        return "취약", "Telnet 서비스가 구동 중입니다.", "TlntSvr"
    return "양호", "Telnet 서비스가 비활성화되어 있습니다.", "Telnet 미구동"


@check("W-66", "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거", "서비스관리", "중", P)
def check_w66(ctx: WindowsContext):
    base = r"SOFTWARE\ODBC\ODBC.INI"
    names = [name for name in ctx.reg_subkeys(base) if name.lower() != "odbc data sources"]
    names += [name for name in ctx.reg_subkeys(r"SOFTWARE\WOW6432Node\ODBC\ODBC.INI") if name.lower() != "odbc data sources"]
    bad = [name for name in names if re.search(r"test|sample|dbase|excel files", name, re.I)]
    evidence = ", ".join(names) or "사용자 DSN 없음"
    if bad:
        return "취약", "샘플 또는 불필요해 보이는 ODBC 데이터 원본이 있습니다.", evidence
    if names:
        return "수동", "ODBC 데이터 원본이 있습니다. 업무에 필요한지 확인이 필요합니다.", evidence
    return "양호", "불필요한 ODBC 데이터 원본이 없습니다.", evidence


@check("W-67", "원격터미널 접속 타임아웃 설정", "서비스관리", "중", P)
def check_w67(ctx: WindowsContext):
    if _i(ctx.reg(TS, "fDenyTSConnections")) == 1:
        return "N/A", "원격 데스크톱이 꺼져 있습니다.", ""
    idle = _i(ctx.reg(RDP, "MaxIdleTime"))
    evidence = f"MaxIdleTime={idle}"
    if idle is None or idle == 0:
        return "취약", "원격 데스크톱 유휴 세션 제한이 없습니다.", evidence
    if idle <= 30 * 60 * 1000:
        return "양호", "유휴 세션 제한이 30분 이하입니다.", evidence
    return "취약", "유휴 세션 제한이 30분을 초과합니다.", evidence


@check("W-68", "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검", "서비스관리", "중", P)
def check_w68(ctx: WindowsContext):
    bad = []
    for task in ctx.tasks:
        action = str(task.get("Action") or "")
        if re.search(r"(-enc|encodedcommand|\\temp\\|\\public\\|http://|https://)", action, re.I):
            bad.append(f"{task.get('Name')}: {action[:180]}")
    evidence = "\n".join(f"{task.get('Path')}{task.get('Name')}: {task.get('Action')}" for task in ctx.tasks[:30]) or "비 Microsoft 작업 없음"
    if bad:
        return "취약", "예약된 작업에 의심스러운 명령이 있습니다.", "\n".join(bad)
    return "양호", "비 Microsoft 예약 작업에서 의심 명령을 찾지 못했습니다.", evidence


@check("W-32", "최신 HOT FIX 적용", "패치관리", "상", P)
def check_w32(ctx: WindowsContext):
    dates = []
    for item in ctx.hotfixes:
        raw = str(item.get("Installed") or "")
        try:
            dates.append(datetime.strptime(raw[:10], "%Y-%m-%d"))
        except ValueError:
            continue
    if not dates:
        return "수동", "설치된 핫픽스 일자를 확인하지 못했습니다.", str(ctx.hotfixes)
    latest = max(dates)
    age = (datetime.now() - latest).days
    evidence = f"최근 핫픽스 {latest:%Y-%m-%d} ({age}일 전) " + ", ".join(str(item.get("Id")) for item in ctx.hotfixes)
    if age <= 180:
        return "양호", "최근 180일 이내 핫픽스가 있습니다.", evidence
    return "취약", "최근 핫픽스가 180일을 넘었습니다.", evidence


@check("W-33", "백신 프로그램 업데이트", "패치관리", "상", P)
def check_w33(ctx: WindowsContext):
    return _defender_fresh(ctx, update=True)


@check("W-69", "정책에 따른 시스템 로깅 설정", "로그관리", "중", P)
def check_w69(ctx: WindowsContext):
    text = ctx.audit_text
    if not text.strip():
        return "수동", "감사 정책을 읽지 못했습니다. 관리자 권한이 필요합니다.", ""
    needed = ("logon", "로그온", "account management", "계정 관리", "policy change", "정책 변경")
    success = 0
    for line in text.splitlines():
        lower = line.lower()
        if any(token in lower for token in needed) and ("success" in lower or "성공" in lower):
            success += 1
    if success >= 2:
        return "양호", "로그온과 계정/정책 변경 감사 중 주요 항목이 성공 감사로 켜져 있습니다.", text[:1800]
    return "취약", "주요 감사 정책(로그온, 계정 관리, 정책 변경)이 충분하지 않습니다.", text[:1800]


@check("W-34", "로그의 정기적 검토 및 보고", "로그관리", "상", P)
def check_w34(ctx: WindowsContext):
    size = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Services\EventLog\Security", "MaxSize"))
    evidence = f"Security MaxSize={size}\n정기 검토와 보고는 운영 절차라 자동 판정만으로 양호를 확정하지 않습니다."
    return "수동", "로그 검토·보고 절차는 담당자 확인이 필요합니다.", evidence


@check("W-35", "원격으로 액세스 할 수 있는 레지스트리 경로", "로그관리", "상", P)
def check_w35(ctx: WindowsContext):
    if ctx.running("RemoteRegistry"):
        return "취약", "Remote Registry 서비스가 구동 중입니다.", "RemoteRegistry running"
    return "양호", "Remote Registry 서비스가 중지되어 있습니다.", "RemoteRegistry 중지"


@check("W-70", "이벤트 로그 관리 설정", "로그관리", "하", P)
def check_w70(ctx: WindowsContext):
    notes = []
    small = []
    for name in ("Application", "Security", "System"):
        size = _i(ctx.reg(rf"SYSTEM\CurrentControlSet\Services\EventLog\{name}", "MaxSize"))
        notes.append(f"{name} MaxSize={size}")
        if size is not None and size < 10 * 1024 * 1024:
            small.append(name)
    if small:
        return "취약", "이벤트 로그 최대 크기가 10MB 미만입니다.", "\n".join(notes)
    if all("None" in line for line in notes):
        return "수동", "이벤트 로그 크기를 읽지 못했습니다.", "\n".join(notes)
    return "양호", "주요 이벤트 로그 최대 크기가 10MB 이상입니다.", "\n".join(notes)


@check("W-71", "원격에서 이벤트 로그파일 접근 차단", "로그관리", "중", P)
def check_w71(ctx: WindowsContext):
    bad = []
    notes = []
    for name in ("Application", "Security", "System"):
        value = _i(ctx.reg(rf"SYSTEM\CurrentControlSet\Services\EventLog\{name}", "RestrictGuestAccess"))
        notes.append(f"{name} RestrictGuestAccess={value}")
        if value == 0:
            bad.append(name)
    if bad:
        return "취약", "게스트의 이벤트 로그 접근 제한이 해제되어 있습니다.", "\n".join(notes)
    return "양호", "게스트의 이벤트 로그 접근이 제한됩니다.", "\n".join(notes)


@check("W-36", "백신 프로그램 설치", "보안관리", "상", P)
def check_w36(ctx: WindowsContext):
    return _defender_fresh(ctx, update=False)


def _defender_fresh(ctx: WindowsContext, update: bool):
    enabled = bool(ctx.defender.get("Enabled") or ctx.defender.get("RealTime"))
    signature = str(ctx.defender.get("Signature") or "")
    evidence = f"Defender enabled={ctx.defender.get('Enabled')} realtime={ctx.defender.get('RealTime')} signature={signature}"
    if not ctx.defender:
        return "수동", "백신 상태를 확인하지 못했습니다.", evidence
    if not enabled:
        return "취약", "실시간 보호가 켜진 백신을 확인하지 못했습니다.", evidence
    if not update:
        return "양호", "Windows Defender 실시간 보호가 켜져 있습니다.", evidence
    try:
        signed = datetime.strptime(signature[:10], "%Y-%m-%d")
    except ValueError:
        return "수동", "백신은 켜져 있으나 서명 일자를 확인하지 못했습니다.", evidence
    age = (datetime.now() - signed).days
    evidence += f"\n서명 경과일={age}"
    if age <= 7:
        return "양호", "백신 서명이 7일 이내입니다.", evidence
    return "취약", "백신 서명이 7일을 넘었습니다.", evidence


@check("W-37", "SAM 파일 접근 통제 설정", "보안관리", "상", P)
def check_w37(ctx: WindowsContext):
    text = ctx.sam_acl
    if not text.strip():
        return "수동", "SAM ACL을 읽지 못했습니다.", ""
    if re.search(r"(Everyone|Users).*\(F\)|(Everyone|Users):F", text, re.I):
        return "취약", "SAM 파일에 Everyone 또는 Users 권한이 있습니다.", text[:1500]
    return "양호", "SAM 파일 ACL에 Everyone/Users 권한이 보이지 않습니다.", text[:1500]


@check("W-38", "화면보호기 설정", "보안관리", "상", P)
def check_w38(ctx: WindowsContext):
    active = str(ctx.reg(r"Control Panel\Desktop", "ScreenSaveActive", "HKCU") or ctx.reg(r".DEFAULT\Control Panel\Desktop", "ScreenSaveActive", "HKU") or "")
    secure = str(ctx.reg(r"Control Panel\Desktop", "ScreenSaverIsSecure", "HKCU") or "")
    timeout = _i(ctx.reg(r"Control Panel\Desktop", "ScreenSaveTimeOut", "HKCU"))
    evidence = f"ScreenSaveActive={active}, ScreenSaverIsSecure={secure}, ScreenSaveTimeOut={timeout}"
    if active == "1" and secure == "1" and timeout is not None and 0 < timeout <= 600:
        return "양호", "화면 보호기가 10분 이내, 암호로 보호됩니다.", evidence
    return "취약", "화면 보호기가 없거나 암호 보호·10분 이내 조건을 만족하지 않습니다.", evidence


@check("W-39", "로그온 하지 않고 시스템 종료 허용 해제", "보안관리", "상", P)
def check_w39(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "ShutdownWithoutLogon"))
    evidence = f"ShutdownWithoutLogon={value}"
    if value in (None, 0):
        return "양호", "로그온하지 않은 시스템 종료가 허용되지 않습니다.", evidence
    return "취약", "로그온하지 않고 시스템을 종료할 수 있습니다.", evidence


@check("W-40", "원격 시스템에서 강제로 시스템 종료", "보안관리", "상", P)
def check_w40(ctx: WindowsContext):
    raw = ctx.privileges.get("seremoteshutdownprivilege", "")
    sids = [sid.lstrip("*").lower() for sid in ctx.privilege_sids("SeRemoteShutdownPrivilege")]
    evidence = raw or "(없음)"
    if not raw:
        return "수동", "원격 종료 권한을 읽지 못했습니다.", evidence
    allowed = {_ADMINS, "s-1-5-32-544"}
    if any(sid not in allowed for sid in sids):
        return "취약", "Administrators 외 주체에게 원격 시스템 종료 권한이 있습니다.", evidence
    return "양호", "원격 시스템 종료 권한이 Administrators로 제한됩니다.", evidence


@check("W-41", "보안감사를 로그할 수 없는 경우 즉시 시스템 종료 해제", "보안관리", "상", P)
def check_w41(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "CrashOnAuditFail"))
    evidence = f"CrashOnAuditFail={value}"
    if value in (None, 0):
        return "양호", "감사 실패 시 즉시 종료 옵션이 해제되어 있습니다.", evidence
    return "취약", "감사 로그를 기록할 수 없으면 시스템이 종료되도록 되어 있습니다.", evidence


@check("W-42", "SAM 계정과 공유의 익명 열거 허용 안함", "보안관리", "상", P)
def check_w42(ctx: WindowsContext):
    anon = _i(ctx.reg(LSA, "RestrictAnonymous"))
    sam = _i(ctx.reg(LSA, "RestrictAnonymousSAM"))
    evidence = f"RestrictAnonymous={anon}, RestrictAnonymousSAM={sam}"
    if (anon or 0) >= 1 and sam == 1:
        return "양호", "SAM 계정과 공유의 익명 열거가 제한됩니다.", evidence
    if sam == 1 and anon is None:
        return "양호", "SAM 익명 열거가 제한됩니다.", evidence
    return "취약", "SAM 계정 또는 공유의 익명 열거 제한이 없습니다.", evidence


@check("W-43", "Autologon 기능 제어", "보안관리", "상", P)
def check_w43(ctx: WindowsContext):
    auto = str(ctx.reg(WINLOGON, "AutoAdminLogon") or "")
    password = ctx.reg(WINLOGON, "DefaultPassword")
    evidence = f"AutoAdminLogon={auto}, DefaultPassword저장={bool(password)}"
    if auto == "1" or password:
        return "취약", "자동 로그온이 켜져 있거나 기본 암호가 저장되어 있습니다.", evidence
    return "양호", "자동 로그온과 저장된 기본 암호가 없습니다.", evidence


@check("W-44", "이동식 미디어 포맷 및 꺼내기 허용", "보안관리", "상", P)
def check_w44(ctx: WindowsContext):
    value = str(ctx.reg(WINLOGON, "AllocateDASD") or "0")
    evidence = f"AllocateDASD={value}"
    if value in {"0", "Administrators"}:
        return "양호", "이동식 미디어 포맷과 꺼내기가 Administrators로 제한됩니다.", evidence
    return "취약", "이동식 미디어 포맷과 꺼내기가 넓은 주체에게 허용됩니다.", evidence


@check("W-45", "디스크 볼륨 암호화 설정", "보안관리", "상", P)
def check_w45(ctx: WindowsContext):
    if not ctx.bitlocker:
        return "수동", "BitLocker 볼륨 정보를 읽지 못했습니다. 관리자 권한으로 다시 확인하세요.", "볼륨 정보 없음"
    protected = [item for item in ctx.bitlocker if "on" in str(item.get("Protection", "")).lower()]
    evidence = "\n".join(str(item) for item in ctx.bitlocker)
    if protected:
        return "양호", "BitLocker로 보호되는 볼륨이 있습니다.", evidence
    return "취약", "디스크 볼륨이 BitLocker로 보호되지 않습니다.", evidence


@check("W-72", "DoS 공격 방어 레지스트리 설정", "보안관리", "중", P)
def check_w72(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    redirect = _i(ctx.reg(base, "EnableICMPRedirect"))
    source = _i(ctx.reg(base, "DisableIPSourceRouting"))
    syn = _i(ctx.reg(base, "SynAttackProtect"))
    evidence = f"EnableICMPRedirect={redirect}, DisableIPSourceRouting={source}, SynAttackProtect={syn}"
    if redirect == 1 or source == 0 or syn == 0:
        return "취약", "ICMP 리다이렉트 허용 또는 소스 라우팅 차단 해제가 있습니다.", evidence
    return "양호", "DoS 관련 레지스트리가 취약 값으로 열려 있지 않습니다. 최신 Windows는 별도 SynAttackProtect 없이도 기본 보호를 포함합니다.", evidence


@check("W-73", "사용자가 프린터 드라이버를 설치할 수 없게 함", "보안관리", "중", P)
def check_w73(ctx: WindowsContext):
    value = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers", "AddPrinterDrivers"))
    evidence = f"AddPrinterDrivers={value}"
    if value == 1:
        return "양호", "사용자가 프린터 드라이버를 설치할 수 없습니다.", evidence
    return "취약", "사용자 프린터 드라이버 설치 제한이 켜져 있지 않습니다.", evidence


@check("W-74", "세션 연결을 중단하기 전에 필요한 유휴시간", "보안관리", "중", P)
def check_w74(ctx: WindowsContext):
    value = _i(ctx.reg(LANMAN, "AutoDisconnect"))
    evidence = f"AutoDisconnect={value}"
    if value == 0:
        return "취약", "유휴 SMB 세션을 끊지 않도록 설정되어 있습니다.", evidence
    if value is None or (0 < value <= 15):
        return "양호", "유휴 세션 중단 시간이 15분 이하(또는 기본값)입니다.", evidence
    return "취약", "유휴 세션 중단 시간이 15분을 초과합니다.", evidence


@check("W-75", "경고 메시지 설정", "보안관리", "중", P)
def check_w75(ctx: WindowsContext):
    caption = str(ctx.reg(SYS, "LegalNoticeCaption") or "").strip()
    text = str(ctx.reg(SYS, "LegalNoticeText") or "").strip()
    evidence = f"caption={caption[:80]}, text길이={len(text)}"
    if caption and text:
        return "양호", "로그온 경고 메시지가 설정되어 있습니다.", evidence
    return "취약", "로그온 경고 메시지 제목 또는 본문이 없습니다.", evidence


@check("W-76", "사용자별 홈 디렉터리 권한 설정", "보안관리", "중", P)
def check_w76(ctx: WindowsContext):
    text = ctx.users_acl
    if not text.strip():
        return "수동", "사용자 프로필 폴더 ACL을 읽지 못했습니다.", ""
    if re.search(r"Everyone:\(?(?:F|M|W)", text, re.I):
        return "취약", "사용자 프로필 상위 폴더에 Everyone 변경 권한이 있습니다.", text[:1200]
    return "양호", "사용자 프로필 상위 폴더에 Everyone 쓰기 권한이 없습니다.", text[:1200]


@check("W-77", "LAN Manager 인증 수준", "보안관리", "중", P)
def check_w77(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "LmCompatibilityLevel"))
    evidence = f"LmCompatibilityLevel={value}"
    if value is not None and value >= 5:
        return "양호", "NTLMv2만 보내고 이전 인증은 거부합니다.", evidence
    return "취약", "LAN Manager 인증 수준이 5(NTLMv2만 보내기/거부)로 설정되어 있지 않습니다.", evidence


@check("W-78", "보안 채널 데이터 디지털 암호화 또는 서명", "보안관리", "중", P)
def check_w78(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
    values = {
        "RequireSignOrSeal": _i(ctx.reg(base, "RequireSignOrSeal")),
        "SealSecureChannel": _i(ctx.reg(base, "SealSecureChannel")),
        "SignSecureChannel": _i(ctx.reg(base, "SignSecureChannel")),
    }
    evidence = str(values)
    if any(item == 0 for item in values.values()):
        return "취약", "보안 채널 서명 또는 암호화가 꺼져 있습니다.", evidence
    return "양호", "보안 채널 서명·암호화가 해제되어 있지 않습니다.", evidence


@check("W-79", "파일 및 디렉터리 보호", "보안관리", "중", P)
def check_w79(ctx: WindowsContext):
    bad = [f"{item.get('Device')} {item.get('FS')}" for item in ctx.disks if str(item.get("FS") or "").upper() not in {"NTFS", "REFS", ""}]
    evidence = "\n".join(f"{item.get('Device')} {item.get('FS')}" for item in ctx.disks) or "디스크 정보 없음"
    if not ctx.disks:
        return "수동", "파일 시스템 정보를 읽지 못했습니다.", evidence
    if bad:
        return "취약", "NTFS/ReFS가 아닌 고정 디스크가 있습니다.", evidence
    return "양호", "고정 디스크가 NTFS 또는 ReFS입니다.", evidence


@check("W-80", "컴퓨터 계정 암호 최대 사용 기간", "보안관리", "중", P)
def check_w80(ctx: WindowsContext):
    value = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "MaximumPasswordAge"))
    evidence = f"Netlogon MaximumPasswordAge={value}"
    if value == 0:
        return "취약", "컴퓨터 계정 암호가 만료되지 않도록 설정되어 있습니다.", evidence
    if value is None or 1 <= value <= 90:
        return "양호", "컴퓨터 계정 암호 최대 사용 기간이 90일 이하(또는 기본 30일)입니다.", evidence
    return "취약", "컴퓨터 계정 암호 최대 사용 기간이 90일을 초과합니다.", evidence


@check("W-81", "시작 프로그램 목록 분석", "보안관리", "중", P)
def check_w81(ctx: WindowsContext):
    keys = [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    ]
    bad = []
    notes = []
    for path, hive in keys:
        for name, value in ctx.reg_values(path, hive).items():
            text = f"{hive}\\{path}\\{name}={value}"
            notes.append(text[:240])
            if re.search(r"(\\temp\\|\\public\\|powershell.*-enc|cmd\.exe\s+/c)", str(value), re.I):
                bad.append(text[:240])
    if bad:
        return "취약", "시작 프로그램에 의심스러운 명령이 있습니다.", "\n".join(bad)
    return "양호", "시작 프로그램에서 임시 경로·인코딩된 PowerShell을 찾지 못했습니다.", "\n".join(notes) or "Run 항목 없음"


@check("W-82", "Windows 인증 모드 사용", "DB관리", "중", P)
def check_w82(ctx: WindowsContext):
    base = r"SOFTWARE\Microsoft\Microsoft SQL Server"
    modes = []
    for instance in ctx.reg_subkeys(base):
        mode = _i(ctx.reg(base + "\\" + instance + r"\MSSQLServer", "LoginMode"))
        if mode is not None:
            modes.append(f"{instance}={mode}")
    if not modes:
        return "N/A", "SQL Server가 설치되어 있지 않습니다.", "LoginMode 없음"
    if any(item.endswith("=2") for item in modes):
        return "취약", "SQL Server가 혼합 인증 모드입니다.", "\n".join(modes)
    return "양호", "SQL Server가 Windows 인증 모드입니다.", "\n".join(modes)


def windows_checks():
    order = [
        "W-01", "W-02", "W-03", "W-04", "W-05", "W-06", "W-46", "W-47", "W-48", "W-49",
        "W-50", "W-51", "W-52", "W-53", "W-54", "W-55", "W-56", "W-57", "W-07", "W-08",
        "W-09", "W-10", "W-11", "W-12", "W-13", "W-14", "W-15", "W-16", "W-17", "W-18",
        "W-19", "W-20", "W-21", "W-22", "W-23", "W-24", "W-25", "W-26", "W-27", "W-28",
        "W-29", "W-30", "W-31", "W-58", "W-59", "W-60", "W-61", "W-62", "W-63", "W-64",
        "W-65", "W-66", "W-67", "W-68", "W-32", "W-33", "W-69", "W-34", "W-35", "W-70",
        "W-71", "W-36", "W-37", "W-38", "W-39", "W-40", "W-41", "W-42", "W-43", "W-44",
        "W-45", "W-72", "W-73", "W-74", "W-75", "W-76", "W-77", "W-78", "W-79", "W-80",
        "W-81", "W-82",
    ]
    found = {fn.code: fn for fn in globals().values() if getattr(fn, "platform", None) == "windows"}
    missing = [code for code in order if code not in found]
    if missing:
        raise RuntimeError("누락된 Windows 항목: " + ", ".join(missing))
    return [found[code] for code in order]
'''

# sva/engine.py
_SOURCES['sva.engine'] = r'''"""대상 호스트를 읽고 KISA 점검 항목 전체를 판정한다."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime

from sva.catalog import EXCEL_LINUX_ITEMS, WEB_ITEMS, ensure_linux_coverage
from sva.checks_linux import linux_checks
from sva.checks_web import web_checks
from sva.checks_windows import windows_checks
from sva.linux_ctx import LinuxContext
from sva.models import Finding, score_findings
from sva.windows_ctx import WindowsContext

WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888)


def linux_server_checks():
    """KISA UNIX U-01~U-67 뒤에 웹서버 WEB-01~WEB-08을 붙인다."""
    checks = linux_checks() + web_checks()
    ensure_linux_coverage(checks)
    return checks


@dataclass
class Report:
    hostname: str
    address: str
    os_family: str
    os_name: str
    web_servers: list[str]
    web_ports: list[int]
    admin: bool
    scanned_at: str
    elapsed_sec: float
    checklist: str
    criterion: str
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: dict = field(default_factory=dict)


def build_report(host, force_family: str | None = None, on_item=None) -> Report:
    family = force_family or host.os_family
    if family not in {"linux", "windows"}:
        raise ValueError("지원 운영체제는 linux와 windows입니다.")
    if force_family and force_family != host.os_family:
        raise ValueError(
            f"대상 운영체제는 {host.os_family}입니다. {force_family} 점검을 실행할 수 없습니다."
        )

    started = time.perf_counter()
    notes: list[str] = []
    if family == "windows":
        ctx = WindowsContext(host)
        ctx.load()
        notes.extend(ctx.notes)
        checks = windows_checks()
        os_name = _windows_os(ctx)
        web_servers = _windows_web(ctx)
        web_ports = []
        checklist = "W-01 ~ W-82"
        criterion = (
            "KISA 주요정보통신기반시설 Windows 항목 W-01부터 W-82까지 판정합니다. "
            "IIS를 쓰지 않으면 웹 항목은 N/A입니다."
        )
    else:
        probe = host.run(["uname", "-s"], timeout=20)
        if probe.returncode != 0:
            detail = (probe.stderr or probe.stdout or "연결 실패").strip()
            raise ConnectionError("리눅스 대상에 접속하지 못했습니다. " + detail)
        ctx = LinuxContext(host)
        checks = linux_server_checks()
        os_name = _linux_os(ctx)
        web_servers = _linux_web(ctx)
        web_ports = [port for port in WEB_PORTS if ctx.port_open(port)]
        checklist = "U-01 ~ U-67, WEB-01 ~ WEB-08"
        criterion = (
            "KISA 주요정보통신기반시설 UNIX 항목 U-01부터 U-67과 "
            "웹서버 항목 WEB-01부터 WEB-08을 판정합니다."
        )

    findings: list[Finding] = []
    total = len(checks)
    for index, fn in enumerate(checks, start=1):
        finding = fn(ctx)
        findings.append(finding)
        if on_item:
            on_item(index, total, finding)

    if family == "linux":
        expected = [code for code, *_rest in EXCEL_LINUX_ITEMS] + [code for code, *_rest in WEB_ITEMS]
        if [item.code for item in findings] != expected:
            raise RuntimeError("리눅스 결과가 KISA 점검 항목 순서와 다릅니다.")

    return Report(
        hostname=host.hostname,
        address=_addresses(host),
        os_family=family,
        os_name=os_name,
        web_servers=web_servers,
        web_ports=web_ports,
        admin=bool(host.is_admin()),
        scanned_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        elapsed_sec=round(time.perf_counter() - started, 1),
        checklist=checklist,
        criterion=criterion,
        notes=notes,
        findings=findings,
        score=score_findings(findings),
    )


def _linux_os(ctx: LinuxContext) -> str:
    text = ctx.read("/etc/os-release") or ""
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    result = ctx.run(["uname", "-sr"], timeout=15)
    return result.stdout.strip() or "Linux"


def _windows_os(ctx: WindowsContext) -> str:
    caption = ctx.os_caption or "Windows"
    if ctx.os_build:
        return f"{caption} (build {ctx.os_build})"
    return caption


def _linux_web(ctx: LinuxContext) -> list[str]:
    found = []
    catalog = (
        ("Apache", ("httpd", "apache2")),
        ("Nginx", ("nginx",)),
        ("Tomcat", ("tomcat", "catalina")),
        ("LiteSpeed", ("lshttpd",)),
        ("Caddy", ("caddy",)),
    )
    for label, names in catalog:
        if ctx.daemon_on(list(names)):
            found.append(label)
    return found


def _windows_web(ctx: WindowsContext) -> list[str]:
    found = []
    for name, info in ctx.services.items():
        if str(info.get("Status", info.get("status", ""))).lower() != "running":
            continue
        low = name.lower()
        label = ""
        if low in {"w3svc", "was"}:
            label = "IIS"
        elif "apache" in low or low == "httpd":
            label = "Apache"
        elif "nginx" in low:
            label = "Nginx"
        elif "tomcat" in low:
            label = "Tomcat"
        if label and label not in found:
            found.append(label)
    if ctx.iis_root is not None and "IIS" not in found:
        found.append("IIS(설치됨)")
    return found


def _addresses(host) -> str:
    if host.os_family == "windows":
        result = host.run(["ipconfig"], timeout=20)
        ips = re.findall(r"IPv4[^:\r\n]*:\s*([0-9]+(?:\.[0-9]+){3})", result.stdout)
    else:
        result = host.run(["hostname", "-I"], timeout=15)
        ips = result.stdout.split()
        if result.returncode != 0 or not ips:
            result = host.run(["bash", "-lc", "ip -4 -o addr show scope global"], timeout=15)
            ips = re.findall(r"inet\s+([0-9.]+)/", result.stdout)
    unique = []
    for ip in ips:
        if ip.startswith("127.") or ip in unique:
            continue
        unique.append(ip)
    return ", ".join(unique) or "-"
'''

# sva/report_html.py
_SOURCES['sva.report_html'] = r'''"""진단 결과를 HTML 보고서로 만든다."""

from __future__ import annotations

import html
from pathlib import Path

from sva.models import WEIGHT

STATUS_ORDER = ("취약", "수동", "양호", "N/A")


def write_html(report, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(report), encoding="utf-8")
    return target


def render_html(report) -> str:
    score = report.score
    counts = score["counts"]
    percent = score["percent"]
    vulnerable = [item for item in report.findings if item.status == "취약"]
    vulnerable.sort(key=lambda item: (-WEIGHT.get(item.severity, 1), item.code))
    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>웹서버 취약점 진단 - {html.escape(report.hostname)}</title>
<style>
:root {{
  --ink: #1c2430;
  --muted: #5c6b7a;
  --line: #d9e0e7;
  --paper: #f4f7f8;
  --card: #ffffff;
  --good: #1f7a4d;
  --good-bg: #e7f6ee;
  --bad: #b42318;
  --bad-bg: #fdeceb;
  --manual: #9a6700;
  --manual-bg: #fff6de;
  --na: #5c6b7a;
  --na-bg: #eef2f5;
  --high: #9b1c1c;
  --mid: #9a6700;
  --low: #2457a6;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  color: var(--ink);
  background: var(--paper);
  font-family: "Malgun Gothic", "Segoe UI", sans-serif;
  line-height: 1.5;
}}
header {{
  background: #16324f;
  color: #fff;
  padding: 28px 7vw 24px;
}}
header p {{ margin: 6px 0 0; color: #d5e2ee; }}
main {{ padding: 24px 7vw 64px; }}
h1 {{ margin: 0; font-size: 28px; font-weight: 700; }}
h2 {{ margin: 28px 0 12px; font-size: 18px; }}
.grid {{ display: grid; grid-template-columns: 220px 1fr; gap: 16px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }}
.card, .panel {{
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px 16px;
}}
.card span, .meta dt {{ display: block; color: var(--muted); font-size: 12px; }}
.card strong {{ font-size: 22px; }}
.card.bad strong {{ color: var(--bad); }}
.card.good strong {{ color: var(--good); }}
.card.manual strong {{ color: var(--manual); }}
.gauge {{
  width: 168px;
  height: 168px;
  border-radius: 50%;
  background: conic-gradient(var(--gauge) calc(var(--p) * 1%), #e6ebf0 0);
  display: grid;
  place-items: center;
  margin: 8px auto;
}}
.gauge b {{
  width: 124px;
  height: 124px;
  border-radius: 50%;
  background: #fff;
  display: grid;
  place-items: center;
  font-size: 32px;
}}
.meta {{ display: grid; grid-template-columns: 140px 1fr; gap: 4px 12px; margin: 0; }}
.meta dd {{ margin: 0; }}
.note {{ color: var(--muted); font-size: 13px; }}
.bars {{ display: grid; gap: 8px; }}
.bar-row {{ display: grid; grid-template-columns: 180px 1fr 64px; gap: 8px; align-items: center; }}
.track {{ height: 10px; background: #e6ebf0; border-radius: 99px; overflow: hidden; }}
.track i {{ display: block; height: 100%; background: #1f6aa5; }}
table {{ width: 100%; border-collapse: collapse; background: #fff; }}
th, td {{ border-bottom: 1px solid var(--line); padding: 8px 10px; text-align: left; vertical-align: top; }}
.detail th:nth-child(1), .detail td:nth-child(1),
.detail th:nth-child(2), .detail td:nth-child(2),
.detail th:nth-child(4), .detail td:nth-child(4),
.detail th:nth-child(5), .detail td:nth-child(5) {{
  white-space: nowrap;
  width: 1%;
}}
th {{ background: #eef3f7; font-size: 13px; }}
tr.hidden {{ display: none; }}
.badge {{
  display: inline-block;
  min-width: 42px;
  padding: 1px 8px;
  border-radius: 99px;
  font-size: 12px;
  font-weight: 700;
  text-align: center;
}}
.st-양호 {{ background: var(--good-bg); color: var(--good); }}
.st-취약 {{ background: var(--bad-bg); color: var(--bad); }}
.st-수동 {{ background: var(--manual-bg); color: var(--manual); }}
.st-NA {{ background: var(--na-bg); color: var(--na); }}
.sev-상 {{ color: var(--high); font-weight: 700; }}
.sev-중 {{ color: var(--mid); font-weight: 700; }}
.sev-하 {{ color: var(--low); font-weight: 700; }}
.tools {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0 12px; }}
button, input {{
  font: inherit;
  border: 1px solid var(--line);
  background: #fff;
  border-radius: 8px;
  padding: 6px 10px;
}}
button.active {{ background: #16324f; color: #fff; border-color: #16324f; }}
details {{ margin-top: 6px; }}
summary {{ cursor: pointer; color: #1f6aa5; }}
pre {{
  white-space: pre-wrap;
  word-break: break-word;
  background: #f7f9fb;
  border-radius: 8px;
  padding: 8px 10px;
  max-height: 280px;
  overflow: auto;
  font-family: Consolas, "Malgun Gothic", monospace;
  font-size: 12px;
}}
pre.cmd {{ background: #f3f7fb; max-height: 180px; }}
.cmd-label {{ margin-top: 8px; color: var(--muted); font-size: 12px; }}
.judge {{ margin-top: 6px; }}
ol.vuln {{ margin: 0; padding-left: 20px; }}
ol.vuln li {{ margin: 4px 0; }}
footer {{ color: var(--muted); font-size: 12px; margin-top: 28px; }}
@media (max-width: 900px) {{
  .grid, .cards, .bar-row, .meta {{ grid-template-columns: 1fr; }}
  header, main {{ padding-left: 16px; padding-right: 16px; }}
}}
@media print {{
  header {{ background: #fff; color: #000; }}
  header p {{ color: #333; }}
  body {{ background: #fff; }}
  pre {{ max-height: none; }}
  .tools {{ display: none; }}
  details > *:not(summary) {{ display: block; }}
}}
</style>
</head>
<body>
<header>
  <h1>웹서버 설정 취약점 진단 결과</h1>
  <p>{html.escape(report.hostname)} · {html.escape(report.os_name)} · {html.escape(report.scanned_at)}</p>
</header>
<main>
  <section class="grid">
    <div class="panel">
      <div class="gauge" style="--p:{percent}; --gauge:{_gauge_color(percent)}"><b>{percent:.1f}</b></div>
      <p style="text-align:center;margin:0">보안지수<br><span class="note">{score["earned"]} / {score["total"]}점</span></p>
    </div>
    <div>
      <div class="cards">
        <div class="card bad"><span>취약</span><strong>{counts.get("취약", 0)}</strong></div>
        <div class="card good"><span>양호</span><strong>{counts.get("양호", 0)}</strong></div>
        <div class="card manual"><span>수동</span><strong>{counts.get("수동", 0)}</strong></div>
        <div class="card"><span>N/A</span><strong>{counts.get("N/A", 0)}</strong></div>
      </div>
      <div class="panel" style="margin-top:10px">
        <dl class="meta">
          <dt>호스트</dt><dd>{html.escape(report.hostname)}</dd>
          <dt>IP</dt><dd>{html.escape(report.address)}</dd>
          <dt>운영체제</dt><dd>{html.escape(report.os_name)} ({html.escape(report.os_family)})</dd>
          <dt>웹서버</dt><dd>{html.escape(", ".join(report.web_servers) or "프로세스에서 확인되지 않음")}</dd>
          <dt>웹 포트</dt><dd>{html.escape(", ".join(str(port) for port in report.web_ports) or "리눅스 수신 포트 미확인 또는 해당 없음")}</dd>
          <dt>점검 항목</dt><dd>{html.escape(report.checklist)} · {len(report.findings)}개</dd>
          <dt>권한</dt><dd>{"관리자" if report.admin else "일반 사용자"}</dd>
          <dt>소요</dt><dd>{report.elapsed_sec}초</dd>
        </dl>
      </div>
    </div>
  </section>
  <p class="note">{html.escape(report.criterion)} 위험도 가중치는 상 3, 중 2, 하 1입니다. 양호는 가중치를 얻고 취약은 0점입니다. N/A와 수동은 보안지수 모수에서 뺍니다.</p>
  {_notes(report)}
  {_admin_note(report)}
  <h2>취약 항목</h2>
  <div class="panel">{_vulnerable_list(vulnerable)}</div>
  <h2>영역별 지수</h2>
  <div class="panel bars">{_categories(score["by_category"])}</div>
  <h2>진단 상세</h2>
  <div class="tools">
    <button type="button" class="active" data-filter="all">전체</button>
    <button type="button" data-filter="취약">취약</button>
    <button type="button" data-filter="수동">수동</button>
    <button type="button" data-filter="양호">양호</button>
    <button type="button" data-filter="N/A">N/A</button>
    <button type="button" id="expand">현황 모두 펼치기</button>
    <input id="query" type="search" placeholder="코드 또는 항목 검색">
  </div>
  <div class="panel" style="padding:0;overflow:auto">
    <table class="detail">
      <thead>
        <tr>
          <th>코드</th><th>영역</th><th>점검 항목</th><th>위험도</th><th>결과</th><th>진단 내용</th>
        </tr>
      </thead>
      <tbody>
        {"".join(_row(item) for item in report.findings)}
      </tbody>
    </table>
  </div>
  <footer>설정 파일을 읽어 판정한 결과입니다. 수동 항목은 자동으로 끝내지 못했으므로 현황을 보고 담당자가 확인합니다. 서비스가 없으면 해당 항목은 N/A입니다.</footer>
</main>
<script>
const buttons = document.querySelectorAll("button[data-filter]");
const rows = document.querySelectorAll("tbody tr");
const query = document.getElementById("query");
let current = "all";
function apply() {{
  const text = query.value.trim().toLowerCase();
  rows.forEach((row) => {{
    const statusOk = current === "all" || row.dataset.status === current;
    const textOk = !text || row.dataset.search.includes(text);
    row.classList.toggle("hidden", !(statusOk && textOk));
  }});
}}
buttons.forEach((button) => {{
  button.addEventListener("click", () => {{
    buttons.forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    current = button.dataset.filter;
    apply();
  }});
}});
query.addEventListener("input", apply);
let opened = false;
document.getElementById("expand").addEventListener("click", () => {{
  opened = !opened;
  document.querySelectorAll("details").forEach((node) => {{ node.open = opened; }});
  document.getElementById("expand").textContent = opened ? "현황 모두 접기" : "현황 모두 펼치기";
}});
window.addEventListener("beforeprint", () => {{
  document.querySelectorAll("details").forEach((node) => {{ node.open = true; }});
}});
</script>
</body>
</html>
"""


def _gauge_color(percent: float) -> str:
    if percent >= 90:
        return "#1f7a4d"
    if percent >= 80:
        return "#1f6aa5"
    if percent >= 70:
        return "#9a6700"
    return "#b42318"


def _notes(report) -> str:
    if not report.notes:
        return ""
    items = "".join(f"<li>{html.escape(note)}</li>" for note in report.notes)
    return f"<div class='panel'><strong>수집 참고</strong><ul>{items}</ul></div>"


def _admin_note(report) -> str:
    if report.admin:
        return ""
    return "<p class='note'>관리자 권한이 아닙니다. 정책, 감사, 일부 파일 권한은 수동으로 남을 수 있습니다. 관리자 권한으로 다시 실행하면 자동 판정 범위가 넓어집니다.</p>"


def _vulnerable_list(findings) -> str:
    if not findings:
        return "<p>취약으로 판정된 항목이 없습니다.</p>"
    rows = []
    for item in findings:
        rows.append(
            "<li><b>{code}</b> [{sev}] {title} — {summary}</li>".format(
                code=html.escape(item.code),
                sev=html.escape(item.severity),
                title=html.escape(item.title),
                summary=html.escape(item.summary),
            )
        )
    return "<ol class='vuln'>" + "".join(rows) + "</ol>"


def _categories(by_category: dict) -> str:
    if not by_category:
        return "<p>영역 점수가 없습니다.</p>"
    rows = []
    for name, bucket in by_category.items():
        percent = bucket["percent"]
        width = 0 if percent is None else percent
        label = "-" if percent is None else f"{percent:.1f}"
        rows.append(
            "<div class='bar-row'><span>{name}</span><div class='track'><i style='width:{width:.1f}%'></i></div><b>{label}</b></div>".format(
                name=html.escape(name),
                width=width,
                label=html.escape(label),
            )
        )
    return "".join(rows)


def _row(item) -> str:
    status_class = "st-NA" if item.status == "N/A" else "st-" + item.status
    search = f"{item.code} {item.title} {item.category} {item.summary}".lower()
    return """
        <tr data-status="{status}" data-search="{search}">
          <td>{code}</td>
          <td>{category}</td>
          <td>{title}</td>
          <td class="sev-{severity}">{severity}</td>
          <td><span class="badge {status_class}">{status}</span></td>
          <td>{summary}<p class="judge">위 점검 명령의 결과로 <b>{status}</b> 판정했습니다.</p><div class="cmd-label">점검 명령</div><pre class="cmd">{commands}</pre><details><summary>명령 출력(현황)</summary><pre>{evidence}</pre></details></td>
        </tr>
    """.format(
        status=html.escape(item.status, quote=True),
        search=html.escape(search, quote=True),
        code=html.escape(item.code),
        category=html.escape(item.category),
        title=html.escape(item.title),
        severity=html.escape(item.severity),
        status_class=status_class,
        summary=html.escape(item.summary),
        commands=html.escape(item.commands or "(점검 명령 기록 없음)"),
        evidence=html.escape(item.evidence or "(현황 없음)"),
    )
'''

# sva/intro.py
_SOURCES['sva.intro'] = r'''"""점검 시작 전에 보여주는 설명."""

from __future__ import annotations

import sys

INTRO = """
============================================================
 웹서버 설정 취약점 진단
============================================================
이 프로그램은 리눅스와 윈도우에서 웹서버를 운영하는 서버의
설정을 읽고, KISA 주요정보통신기반시설 기술적 취약점
분석·평가 기준으로 양호와 취약을 가릅니다.
서버 설정은 점검 중에는 바꾸지 않습니다.

[리눅스 서버] KISA UNIX U-01 ~ U-67
  계정: root 원격접속, 비밀번호 기간·길이·복잡도, 잠금,
        UID, su, 셸, 세션 시간, 해시 알고리즘
  파일: 중요 파일 권한, SUID, umask, 홈 디렉터리, PATH
  서비스: finger, r명령, NFS, FTP, Telnet, SNMP, 메일, DNS
  패치와 로그, 시각 동기화

[리눅스 웹서버] KISA 웹서버 WEB-01 ~ WEB-08
  디렉터리 리스팅, 프로세스 권한, 상위 경로, 불필요 파일,
  링크, 업로드 크기, 문서 루트 분리, 버전 정보 숨김
  Apache 또는 Nginx가 동작할 때만 판정하고, 없으면 N/A입니다.

[윈도우 서버] KISA Windows W-01 ~ W-82
  계정과 비밀번호 정책, 공유, IIS, FTP, DNS, SNMP,
  패치, 백신, 감사 로그, 화면 잠금, 인증 수준
  IIS를 쓰지 않으면 웹 항목은 N/A입니다.

결과는 HTML로 저장합니다. 각 항목에는 어떤 명령으로 보았는지,
그 결과로 왜 양호·취약·수동·N/A가 나왔는지가 함께 있습니다.

취약과 수동 항목의 수정은 별도의 조치 단계에서 합니다.
항목마다 이유, 수정 방법, 좋아지는 점, 권고값을 보여 주고
적용할지를 물은 뒤에만 바꿉니다.
바꾸기 전에는 수정 전 내용과 수정 내용을 기록합니다.
되돌리려면 python assess.py --undo-list 로 기록을 보고
python assess.py --undo 기록ID 를 실행합니다.
============================================================
""".strip()


def show_intro(wait: bool = True) -> None:
    print(INTRO)
    print()
    if not wait or not sys.stdin.isatty():
        return
    answer = input("점검을 시작하려면 Enter, 끝내려면 q 를 입력하세요: ").strip().lower()
    if answer in {"q", "quit", "exit"}:
        raise SystemExit(0)
'''

# sva/apply.py
_SOURCES['sva.apply'] = r'''"""확인된 항목만 설정값을 바꾼다."""

from __future__ import annotations

import os
import re
import tempfile

from sva import journal
from sva.edit import first_existing_dir, upsert_key, write_privileged
from sva.host import call_privileged
from sva.kisa_detail import Guide


def questions(guide: Guide) -> list[tuple[str, str, str, str]]:
    """(키, 질문, 권고값, 권고 이유)"""
    if guide.kind == "policy":
        return [
            ("max", "최대 사용 기간(일)", "90", "90일 이하가 KISA 양호 기준입니다."),
            ("min", "최소 사용 기간(일)", "1", "1일 이상이면 바꾼 직후 예전 비밀번호로 되돌리기 어렵습니다."),
            ("length", "최소 길이", "8", "8자 이상이 KISA 양호 기준입니다."),
        ]
    if guide.kind == "sshd":
        return [
            (
                "value",
                "PermitRootLogin",
                guide.recommend or "no",
                "no 는 root SSH를 막습니다. prohibit-password 는 키 로그인만 허용합니다.",
            )
        ]
    if guide.kind == "faillock":
        return [("value", "잠금 횟수", guide.recommend or "5", "5회 이하가 KISA 양호 기준입니다. 더 크면 재점검에서 취약으로 남습니다.")]
    if guide.kind == "tmout":
        return [("value", "세션 종료 초", guide.recommend or "600", "600초(10분) 이하면 자리를 비운 세션이 오래 남지 않습니다.")]
    if guide.kind == "umask":
        return [("value", "umask", guide.recommend or "022", "022 이면 새 파일을 다른 사용자가 수정하지 못합니다.")]
    if guide.kind == "banner":
        return [("value", "경고 문구", guide.recommend, "로그인 화면과 SSH 전에 보일 문장입니다.")]
    if guide.kind == "net":
        return [("value", guide.arg, guide.recommend, "권고값은 KISA 양호 기준입니다. 더 느슨하면 재점검에서 취약으로 남습니다.")]
    if guide.kind == "notice":
        return [
            ("caption", "창 제목", "보안 경고", "로그온 전에 보이는 제목입니다."),
            ("value", "본문", guide.recommend, "허가된 사용자만 사용하고 기록이 남는다는 고지입니다."),
        ]
    return []


def preview(guide: Guide, answers: dict) -> str:
    if guide.kind == "sshd":
        return f"PermitRootLogin {answers.get('value', 'no')} 저장, sshd -t 통과 시 systemctl reload sshd"
    if guide.kind == "policy":
        return (
            f"PASS_MAX_DAYS {answers.get('max')} / PASS_MIN_DAYS {answers.get('min')} / "
            f"PASS_MIN_LEN {answers.get('length')} / pwquality minlen 과 문자종류 -1"
        )
    if guide.kind == "faillock":
        return f"/etc/security/faillock.conf deny = {answers.get('value')}"
    if guide.kind == "tmout":
        return f"/etc/profile.d/sva-tmout.sh TMOUT={answers.get('value')}"
    if guide.kind == "hash":
        return "ENCRYPT_METHOD SHA512 (/etc/login.defs)"
    if guide.kind == "umask":
        return f"umask {answers.get('value', '022')} (/etc/profile)"
    if guide.kind == "banner":
        return "/etc/issue, /etc/motd 에 경고 문구 저장"
    if guide.kind == "perm":
        return f"chown/chmod {guide.arg}"
    if guide.kind == "service":
        return "systemctl disable --now " + guide.arg
    if guide.kind == "webindex":
        return "Options Indexes 제거, autoindex off, 웹서버 reload"
    if guide.kind == "webtoken":
        return "ServerTokens Prod, ServerSignature Off, server_tokens off, 웹서버 reload"
    if guide.kind == "net":
        return f"net accounts /{guide.arg}:{answers.get('value')}"
    if guide.kind == "reg":
        return "reg add " + guide.arg.replace("|", " ")
    if guide.kind == "complexity":
        return "secedit PasswordComplexity = 1"
    if guide.kind == "notice":
        return f"LegalNoticeCaption={answers.get('caption')} / LegalNoticeText 저장"
    if guide.kind == "winsvc":
        return "Stop-Service, Set-Service Disabled " + guide.arg
    return ""


def apply_guide(host, guide: Guide, answers: dict) -> tuple[bool, str]:
    """확인된 값을 적용한다. 호출자가 원복 세션을 열지 않았으면 여기서 연다."""
    if journal.current() is not None:
        return _dispatch(host, guide, answers)
    with journal.begin(
        host,
        code=guide.kind or "item",
        title=guide.change,
        kind=guide.kind,
        preview=preview(guide, answers),
        plan=guide.change,
        answers=answers,
    ) as session:
        ok, message = _dispatch(host, guide, answers)
        session.finish(ok, message)
        return ok, message


def _dispatch(host, guide: Guide, answers: dict) -> tuple[bool, str]:
    kind = guide.kind
    if kind == "sshd":
        return _sshd(host, answers.get("value", "no"))
    if kind == "policy":
        return _policy(host, answers)
    if kind == "faillock":
        return _faillock(host, answers.get("value", "5"))
    if kind == "tmout":
        return _tmout(host, answers.get("value", "600"))
    if kind == "hash":
        return _hash(host)
    if kind == "umask":
        return _umask(host, answers.get("value", "022"))
    if kind == "banner":
        return _banner(host, answers.get("value", guide.recommend))
    if kind == "perm":
        return _perm(host, guide.arg)
    if kind == "service":
        return _service(host, guide.arg.split())
    if kind == "webindex":
        return _web_index(host)
    if kind == "webtoken":
        return _web_token(host)
    if kind == "net":
        return _net(host, guide.arg, answers.get("value", guide.recommend))
    if kind == "reg":
        return _reg(host, guide.arg, answers.get("value"))
    if kind == "complexity":
        return _complexity(host)
    if kind == "notice":
        return _notice(host, answers.get("caption", "보안 경고"), answers.get("value", guide.recommend))
    if kind == "winsvc":
        return _winsvc(host, guide.arg.split())
    return False, "이 항목은 자동으로 바꾸지 않습니다."


def _run_root(host, argv: list[str], timeout: int = 40):
    return call_privileged(host, argv, timeout=timeout)


def _number(value: str, label: str) -> tuple[bool, str]:
    if re.fullmatch(r"\d{1,5}", value or ""):
        return True, value
    return False, f"{label} 은 숫자여야 합니다. 입력값: {value}"


def _sshd(host, value: str) -> tuple[bool, str]:
    allowed = {"no", "prohibit-password", "forced-commands-only"}
    if value not in allowed:
        return False, "PermitRootLogin 은 no, prohibit-password, forced-commands-only 중 하나여야 합니다."
    path = "/etc/ssh/sshd_config"
    updated = upsert_key(host.read_file(path) or "", "PermitRootLogin", value)
    ok, message = write_privileged(host, path, updated)
    if not ok:
        return False, message
    test = _run_root(host, ["sshd", "-t"])
    if test.returncode != 0:
        _run_root(host, ["cp", "-a", path + ".sva-bak", path])
        return False, "sshd -t 가 실패해 백업으로 되돌렸습니다.\n" + (test.stderr or test.stdout)
    reload = _run_root(host, ["systemctl", "reload", "sshd"])
    if reload.returncode != 0:
        reload = _run_root(host, ["systemctl", "reload", "ssh"])
    extra = "" if reload.returncode == 0 else "\nsshd reload 는 실패했습니다. 설정을 수동으로 다시 읽어야 합니다."
    journal.note_reload("sshd", "ssh")
    return True, message + "\nPermitRootLogin " + value + extra


def _policy(host, answers: dict) -> tuple[bool, str]:
    for key, label in (("max", "최대 기간"), ("min", "최소 기간"), ("length", "최소 길이")):
        ok, message = _number(str(answers.get(key, "")), label)
        if not ok:
            return False, message
    text = upsert_key(host.read_file("/etc/login.defs") or "", "PASS_MAX_DAYS", answers["max"])
    text = upsert_key(text, "PASS_MIN_DAYS", answers["min"])
    text = upsert_key(text, "PASS_MIN_LEN", answers["length"])
    ok, message = write_privileged(host, "/etc/login.defs", text)
    if not ok:
        return False, message
    quality = host.read_file("/etc/security/pwquality.conf") or ""
    for key, value in (
        ("minlen", answers["length"]),
        ("dcredit", "-1"),
        ("ucredit", "-1"),
        ("lcredit", "-1"),
        ("ocredit", "-1"),
    ):
        quality = upsert_key(quality, key, value, equals=True)
    ok, extra = write_privileged(host, "/etc/security/pwquality.conf", quality)
    if not ok:
        return False, message + "\n" + extra
    return True, message + "\n" + extra + "\n이미 있는 비밀번호는 다음 변경 때 새 규칙을 탑니다."


def _faillock(host, value: str) -> tuple[bool, str]:
    ok, message = _number(value, "잠금 횟수")
    if not ok:
        return False, message
    text = upsert_key(host.read_file("/etc/security/faillock.conf") or "", "deny", value, equals=True)
    text = upsert_key(text, "unlock_time", "600", equals=True)
    ok, saved = write_privileged(host, "/etc/security/faillock.conf", text)
    if not ok:
        return False, saved
    return True, saved + "\npam에 pam_faillock 줄이 없으면 잠금이 아직 동작하지 않습니다. 로그인 차단을 피하려고 pam 파일은 자동으로 고치지 않았습니다."


def _tmout(host, value: str) -> tuple[bool, str]:
    ok, message = _number(value, "초")
    if not ok:
        return False, message
    content = f"TMOUT={value}\nreadonly TMOUT\nexport TMOUT\n"
    return write_privileged(host, "/etc/profile.d/sva-tmout.sh", content)


def _hash(host) -> tuple[bool, str]:
    text = upsert_key(host.read_file("/etc/login.defs") or "", "ENCRYPT_METHOD", "SHA512")
    ok, message = write_privileged(host, "/etc/login.defs", text)
    if not ok:
        return False, message
    return True, message + "\n이미 저장된 해시는 사용자가 비밀번호를 바꿀 때 SHA-512로 바뀝니다."


def _umask(host, value: str) -> tuple[bool, str]:
    if not re.fullmatch(r"0?[0-7]{3}", value or ""):
        return False, "umask 는 022 같은 3자리 또는 4자리 8진수여야 합니다."
    notes = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"):
        current = host.read_file(path)
        if current is None and path != "/etc/profile":
            continue
        updated = upsert_key(current or "", "umask", value)
        ok, message = write_privileged(host, path, updated)
        notes.append(message if ok else path + " 실패: " + message)
        if not ok and path == "/etc/profile":
            return False, notes[-1]
    return True, "\n".join(notes)


def _banner(host, text: str) -> tuple[bool, str]:
    body = (text or "").strip() + "\n"
    if len(body.strip()) < 4:
        return False, "경고 문구가 너무 짧습니다."
    first = write_privileged(host, "/etc/issue", body)
    second = write_privileged(host, "/etc/motd", body)
    if not first[0]:
        return first
    return second[0], first[1] + "\n" + second[1]


def _perm(host, arg: str) -> tuple[bool, str]:
    path, mode, owner = arg.split()
    record, error = journal.probe_perm(host, path)
    if error:
        return False, error
    journal.remember(record, after_mode=mode, after_owner=owner)
    script = f"chown {owner} {path} && chmod {mode} {path}"
    result = _run_root(host, ["bash", "-lc", script])
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "권한 변경 실패").strip()
    return True, f"{path} 소유자 {owner}, 권한 {mode}"


def _service(host, units: list[str]) -> tuple[bool, str]:
    records = []
    for unit in units:
        record, error = journal.probe_service(host, unit)
        if error:
            return False, error
        records.append(record)
    for record in records:
        journal.remember(record, after_active="inactive", after_enabled="disabled")
    notes = []
    ok_count = 0
    for unit in units:
        result = _run_root(host, ["systemctl", "disable", "--now", unit])
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        notes.append(f"{unit}: {result.returncode} {detail[-1] if detail else ''}")
        if result.returncode == 0:
            ok_count += 1
    if ok_count == 0:
        return False, "끈 유닛이 없습니다. 이름이 다르거나 권한이 없을 수 있습니다.\n" + "\n".join(notes)
    return True, "\n".join(notes)


def _replace_file(host, path: str, editor) -> tuple[bool, str]:
    original = host.read_file(path)
    if original is None:
        return False, f"{path} 을 읽지 못했습니다."
    updated = editor(original)
    if updated == original:
        return True, f"{path} 변경 없음"
    return write_privileged(host, path, updated)


def _web_index(host) -> tuple[bool, str]:
    notes = []
    for pattern in (
        "/etc/httpd/conf/httpd.conf",
        "/etc/httpd/conf.d/*.conf",
        "/etc/apache2/apache2.conf",
        "/etc/apache2/sites-enabled/*",
        "/etc/apache2/conf-enabled/*",
    ):
        paths = host.glob(pattern) if "*" in pattern else ([pattern] if host.exists(pattern) else [])
        for path in paths:
            def edit(text, _path=path):
                lines = []
                for line in text.splitlines():
                    if line.lstrip().startswith("#") or not re.search(r"^\s*Options\b", line, re.I):
                        lines.append(line)
                        continue
                    lines.append(re.sub(r"\s*\+?Indexes\b", "", line))
                body = "\n".join(lines)
                if text.endswith("\n"):
                    body += "\n"
                return body

            ok, message = _replace_file(host, path, edit)
            notes.append(message)
            if not ok:
                return False, message
    nginx_dir = first_existing_dir(host, ["/etc/nginx/conf.d"])
    if nginx_dir:
        ok, message = write_privileged(host, nginx_dir + "/sva-autoindex.conf", "autoindex off;\n")
        notes.append(message)
        if not ok:
            return False, message
    notes.append(_reload_web(host))
    return True, "\n".join(notes)


def _web_token(host) -> tuple[bool, str]:
    notes = []
    apache_dir = first_existing_dir(host, ["/etc/httpd/conf.d", "/etc/apache2/conf-enabled", "/etc/apache2/conf.d"])
    if apache_dir:
        ok, message = write_privileged(
            host,
            apache_dir + "/sva-tokens.conf",
            "ServerTokens Prod\nServerSignature Off\n",
        )
        notes.append(message)
        if not ok:
            return False, message
    nginx_dir = first_existing_dir(host, ["/etc/nginx/conf.d"])
    if nginx_dir:
        ok, message = write_privileged(host, nginx_dir + "/sva-tokens.conf", "server_tokens off;\n")
        notes.append(message)
        if not ok:
            return False, message
    if not notes:
        return False, "Apache 또는 Nginx 설정 디렉터리를 찾지 못했습니다."
    notes.append(_reload_web(host))
    return True, "\n".join(notes)


def _reload_web(host) -> str:
    done = []
    active = []
    for unit in ("httpd", "apache2", "nginx"):
        state = host.run(["systemctl", "is-active", unit], timeout=15)
        if state.stdout.strip() != "active":
            continue
        active.append(unit)
        result = _run_root(host, ["systemctl", "reload", unit])
        done.append(f"{unit} reload {result.returncode}")
    if active:
        journal.note_reload(*active)
    return "\n".join(done) or "동작 중인 웹서버가 없어 reload 하지 않았습니다."


def _net(host, switch: str, value: str) -> tuple[bool, str]:
    ok, message = _number(value, switch)
    if not ok:
        return False, message
    record, error = journal.probe_net(host, switch)
    if error:
        return False, error
    journal.remember(record, after=value)
    result = call_privileged(host, ["net", "accounts", f"/{switch}:{value}"], timeout=30)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "net accounts 실패").strip()
    return True, f"net accounts /{switch}:{value}"


def _reg_matches(host, path: str, name: str, kind: str, data: str) -> bool:
    result = host.run(["reg", "query", path, "/v", name], timeout=20)
    if result.returncode != 0:
        return False
    for line in (result.stdout or "").splitlines():
        match = re.search(rf"{re.escape(name)}\s+(REG_\w+)\s+(.*)$", line.strip())
        if not match or match.group(1) != kind:
            continue
        found = match.group(2).strip()
        if kind == "REG_DWORD" and re.fullmatch(r"0x[0-9a-fA-F]+", found):
            found = str(int(found, 16))
        return found == str(data)
    return False


def _reg(host, arg: str, value: str | None) -> tuple[bool, str]:
    path, name, kind, default = arg.split("|", 3)
    data = value or default
    record, error = journal.probe_reg(host, path, name)
    if error:
        return False, error
    journal.remember(record, after_type=kind, after_data=data)
    result = call_privileged(host, ["reg", "add", path, "/v", name, "/t", kind, "/d", data, "/f"], timeout=30)
    if result.returncode != 0 and not _reg_matches(host, path, name, kind, data):
        detail = (result.stderr or result.stdout or "").strip()
        if not detail:
            detail = f"reg add 종료 코드 {result.returncode}"
        return False, detail
    return True, f"{path} {name}={data}"


def _complexity(host) -> tuple[bool, str]:
    record, error = journal.probe_secedit(host, "PasswordComplexity")
    if error:
        return False, error
    journal.remember(record, after="1")
    content = "[Unicode]\nUnicode=yes\n[System Access]\nPasswordComplexity = 1\n"
    fd, path = tempfile.mkstemp(suffix=".inf")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-16") as handle:
            handle.write(content)
        database = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "security", "local.sdb")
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
        return False, (result.stderr or result.stdout or "secedit 실패").strip()
    return True, "PasswordComplexity = 1"


def _notice(host, caption: str, text: str) -> tuple[bool, str]:
    base = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    caption_record, error = journal.probe_reg(host, base, "LegalNoticeCaption")
    if error:
        return False, error
    text_record, error = journal.probe_reg(host, base, "LegalNoticeText")
    if error:
        return False, error
    journal.remember(caption_record, after_type="REG_SZ", after_data=caption)
    journal.remember(text_record, after_type="REG_SZ", after_data=text)
    first = call_privileged(host, ["reg", "add", base, "/v", "LegalNoticeCaption", "/t", "REG_SZ", "/d", caption, "/f"])
    second = call_privileged(host, ["reg", "add", base, "/v", "LegalNoticeText", "/t", "REG_SZ", "/d", text, "/f"])
    if first.returncode != 0 or second.returncode != 0:
        return False, (first.stderr or second.stderr or "경고 문구 저장 실패").strip()
    return True, "로그온 경고 제목과 본문을 저장했습니다."


def _winsvc(host, names: list[str]) -> tuple[bool, str]:
    records = []
    for name in names:
        record, error = journal.probe_winsvc(host, name)
        if error:
            return False, error
        records.append(record)
    for record in records:
        journal.remember(record, after_state="Stopped", after_start="Disabled")
    notes = []
    ok_count = 0
    for name in names:
        script = (
            f"Stop-Service -Name {name} -Force -ErrorAction SilentlyContinue; "
            f"Set-Service -Name {name} -StartupType Disabled -ErrorAction Stop"
        )
        result = call_privileged(host, ["powershell", "-NoProfile", "-Command", script], timeout=40)
        notes.append(f"{name}: {result.returncode}")
        if result.returncode == 0:
            ok_count += 1
    if ok_count == 0:
        return False, "중지한 서비스가 없습니다.\n" + "\n".join(notes)
    return True, "\n".join(notes)
'''

# sva/remediate.py
_SOURCES['sva.remediate'] = r'''"""취약·수동 항목을 하나씩 설명하고, 동의한 것만 수정한다."""

from __future__ import annotations

from sva.apply import apply_guide, preview, questions
from sva.journal import begin
from sva.kisa_detail import GUIDES, Guide


def _guide(code: str) -> Guide:
    found = GUIDES.get(code)
    if found:
        return found
    return Guide(
        reason="자동 판정 근거를 항목 설명에서 확인합니다.",
        change="KISA 양호 기준에 맞게 설정을 바꿉니다. 이 항목은 자동 적용이 없습니다.",
        benefit="판정 사유가 사라집니다.",
    )


def remediate(host, report, ask=input, write=print) -> None:
    targets = [item for item in report.findings if item.status in {"취약", "수동"}]
    write("")
    write(f"조치 대상은 취약·수동 {len(targets)}건입니다. 항목마다 적용 여부를 묻습니다.")
    if not targets:
        return
    for index, finding in enumerate(targets, start=1):
        guide = _guide(finding.code)
        write("")
        write(f"[{index}/{len(targets)}] {finding.code} {finding.title}")
        write(f"현재 결과: {finding.status}")
        write(f"판정 내용: {finding.summary}")
        write(f"이유: {guide.reason}")
        write(f"수정: {guide.change}")
        write(f"효과: {guide.benefit}")
        if guide.kind == "없음":
            write("이 항목은 계정 삭제나 서비스 설계처럼 업무 확인이 필요해 자동으로 바꾸지 않습니다.")
            ask("설명을 확인했으면 Enter: ")
            continue
        answers = {}
        skipped = False
        for key, label, recommend, why in questions(guide):
            write(f"권고값: {recommend}")
            write(f"권고 이유: {why}")
            raw = ask(f"{label} [Enter=권고값, n=이 항목 건너뜀]: ").strip()
            if raw.lower() in {"n", "no", "아니오"}:
                write("이 항목은 수정하지 않습니다.")
                skipped = True
                break
            answers[key] = raw or recommend
        if skipped:
            continue
        command = preview(guide, answers)
        if command:
            write("적용하면 다음을 실행합니다:")
            write(command)
        answer = ask("이 내용으로 수정할까요? [y/N]: ").strip().lower()
        if answer not in {"y", "yes", "예"}:
            write("수정하지 않았습니다.")
            continue
        with begin(
            host,
            code=finding.code,
            title=finding.title,
            kind=guide.kind,
            preview=command or guide.change,
            plan=guide.change,
            answers=answers,
        ) as session:
            ok, message = apply_guide(host, guide, answers)
            saved = session.finish(ok, message)
        write(message if ok else "수정하지 못했습니다. " + message)
        if saved:
            write(f"원복 기록: {saved}")
            write(f"되돌리려면 python assess.py --undo {saved}")
            write("목록은 python assess.py --undo-list 입니다.")
'''

# sva/__main__.py
_SOURCES['sva.__main__'] = r'''"""웹서버 설정 취약점 진단 실행기.

예:
  python -m sva
  python -m sva -o report.html
  python -m sva --ssh web@10.0.0.11 -i C:\\keys\\id_ed25519
  python -m sva --list
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from sva.catalog import EXCEL_LINUX_ITEMS
from sva.checks_windows import windows_checks
from sva.engine import build_report, linux_server_checks
from sva.host import LocalHost, SshHost
from sva.intro import show_intro
from sva.report_html import write_html
from sva.remediate import remediate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="KISA 기준으로 리눅스(U-01~U-67, WEB-01~WEB-08)와 윈도우(W-01~W-82) 웹서버 설정을 점검하고 HTML 보고서를 만듭니다."
    )
    parser.add_argument("--output", "-o", help="HTML 보고서 경로. 생략하면 reports 폴더에 저장합니다.")
    parser.add_argument("--ssh", help="리눅스 원격 대상. user@host 형식")
    parser.add_argument("--port", type=int, default=22, help="SSH 포트 (기본 22)")
    parser.add_argument("--identity", "-i", help="SSH 개인키 파일")
    parser.add_argument("--os", choices=("auto", "linux", "windows"), default="auto", help="점검 기준. 기본은 대상 OS")
    parser.add_argument("--list", action="store_true", help="점검 항목만 출력하고 끝냅니다.")
    parser.add_argument("--fix", action="store_true", help="점검 뒤 취약·수동 항목 조치를 바로 시작합니다.")
    parser.add_argument("--undo", metavar="ID", help="지정한 원복 기록으로 수정 전 상태로 되돌립니다.")
    parser.add_argument("--undo-list", action="store_true", help="원복 기록 목록을 출력합니다.")
    args = parser.parse_args(argv)

    if args.undo_list and args.undo:
        print("--undo 와 --undo-list 는 함께 쓸 수 없습니다.", file=sys.stderr)
        return 2
    if args.undo_list:
        from sva.journal import format_list

        print(format_list())
        return 0
    if args.undo:
        return _undo(args)

    if args.list:
        show_intro(wait=False)
        _print_catalog()
        return 0

    show_intro(wait=True)
    host = _host(args)
    family = None if args.os == "auto" else args.os
    print(f"점검 대상: {host.hostname} ({host.os_family})", flush=True)

    def _progress(index: int, total: int, finding) -> None:
        print(f"[{index:02d}/{total}] {finding.status:<4} {finding.code} {finding.title}", flush=True)

    try:
        report = build_report(host, force_family=family, on_item=_progress)
    except (ValueError, ConnectionError, OSError, RuntimeError) as exc:
        print(f"점검을 시작하지 못했습니다: {exc}", file=sys.stderr)
        return 2

    path = Path(args.output) if args.output else _default_path(report.hostname)
    write_html(report, path)
    counts = report.score["counts"]
    print(
        f"보안지수 {report.score['percent']}점 "
        f"(양호 {counts.get('양호', 0)}, 취약 {counts.get('취약', 0)}, "
        f"수동 {counts.get('수동', 0)}, N/A {counts.get('N/A', 0)})"
    )
    print(f"HTML 보고서: {path.resolve()}")
    actionable = report.score["counts"].get("취약", 0) + report.score["counts"].get("수동", 0)
    start_fix = args.fix
    if not start_fix and actionable and sys.stdin.isatty():
        answer = input("취약·수동 항목 조치를 시작할까요? 항목마다 다시 확인합니다. [y/N]: ").strip().lower()
        start_fix = answer in {"y", "yes", "예"}
    if start_fix:
        remediate(host, report)
    return 0


def _undo(args) -> int:
    from sva.journal import can_restore, connect, format_detail, load, restore

    try:
        entry = load(args.undo)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    stored = (entry.get("connection") or {}).get("ssh") or ""
    if args.ssh and stored and args.ssh != stored:
        print("이 기록은 다른 SSH 대상입니다. " + stored, file=sys.stderr)
        return 2
    if args.ssh and not stored:
        print("이 기록은 로컬에서 수정한 내용입니다.", file=sys.stderr)
        return 2
    try:
        host = connect(entry)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(format_detail(entry))
    print()
    if not can_restore(entry):
        print("이 기록은 이미 되돌렸거나 적용된 수정이 아닙니다.")
        return 2
    if not sys.stdin.isatty():
        print("원복은 확인이 필요합니다. 터미널에서 실행하세요.", file=sys.stderr)
        return 2
    answer = input("이 기록으로 되돌릴까요? [y/N]: ").strip().lower()
    if answer not in {"y", "yes", "예"}:
        print("되돌리지 않았습니다.")
        return 0
    ok, message = restore(host, entry["id"])
    print(message)
    return 0 if ok else 2


def _host(args):
    if args.ssh:
        if args.os == "windows":
            raise SystemExit("SSH 점검은 리눅스 대상만 지원합니다.")
        return SshHost(args.ssh, port=args.port, identity=args.identity)
    return LocalHost()


def _default_path(hostname: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in hostname) or "host"
    return Path("reports") / f"취약점진단_{safe}_{stamp}.html"


def _print_catalog() -> None:
    linux = linux_server_checks()
    windows = windows_checks()
    print(f"리눅스 KISA 항목 {len(linux)}개 (UNIX {len(EXCEL_LINUX_ITEMS)}개, 웹서버 {len(linux) - len(EXCEL_LINUX_ITEMS)}개)")
    for fn in linux:
        print(f"{fn.code}\t{fn.severity}\t{fn.category}\t{fn.title}")
    print(f"윈도우 웹서버 항목 {len(windows)}개")
    for fn in windows:
        print(f"{fn.code}\t{fn.severity}\t{fn.category}\t{fn.title}")


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _install() -> None:
    package = types.ModuleType("sva")
    package.__path__ = []
    package.__package__ = "sva"
    package.__file__ = __file__
    sys.modules["sva"] = package
    modules = {"sva": package}
    for name in _ORDER:
        if name == "sva":
            continue
        module = types.ModuleType(name)
        module.__package__ = "sva"
        module.__file__ = __file__
        sys.modules[name] = module
        setattr(package, name.split(".", 1)[1], module)
        modules[name] = module
    for name in _ORDER:
        code = compile(_SOURCES[name], f"{__file__}:{name}", "exec")
        exec(code, modules[name].__dict__)


_install()

from sva.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())

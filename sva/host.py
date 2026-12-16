"""로컬 실행과 SSH 원격 실행을 같은 인터페이스로 다룬다."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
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

    def is_admin(self) -> bool:
        if self.os_family == "windows":
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except OSError:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0


class SshHost:
    """OpenSSH 클라이언트로 리눅스 서버를 읽기 전용 점검한다."""

    os_family = "linux"

    def __init__(self, target: str, port: int = 22, identity: str | None = None):
        self.target = target
        self.hostname = target.split("@")[-1]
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

    def is_admin(self) -> bool:
        result = self.run(["id", "-u"], timeout=15)
        return result.stdout.strip() == "0"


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

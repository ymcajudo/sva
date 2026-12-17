"""로컬 실행과 SSH 원격 실행을 같은 인터페이스로 다룬다."""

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

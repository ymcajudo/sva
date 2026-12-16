"""리눅스 점검에서 공통으로 쓰는 조회."""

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

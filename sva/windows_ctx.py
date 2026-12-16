"""윈도우 점검에 필요한 계정, 정책, 서비스, IIS 설정을 모은다."""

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

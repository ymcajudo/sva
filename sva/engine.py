"""대상 호스트를 읽고 KISA 점검 항목 전체를 판정한다."""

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

"""웹서버 설정 취약점 진단 실행기.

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
    args = parser.parse_args(argv)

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

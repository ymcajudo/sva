"""KISA UNIX U-01~U-67, 웹서버 WEB-01~WEB-08, Windows W-01~W-82 점검 목록."""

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

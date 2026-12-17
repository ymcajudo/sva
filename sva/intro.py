"""점검 시작 전에 보여주는 설명."""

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

"""웹서버 설정 취약점 진단.

로컬 윈도우 또는 로컬 리눅스:
  python assess.py
  python assess.py -o report.html

리눅스 웹서버에 SSH로 접속:
  python assess.py --ssh user@10.0.0.11 -i C:\\keys\\id_ed25519 -o web.html

원복 기록:
  python assess.py --undo-list
  python assess.py --undo 기록ID

웹 화면:
  python webapp.py
"""

from sva.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())

"""취약·수동 항목 조치.

점검을 한 뒤 항목마다 이유, 수정 방법, 효과, 권고값을 보여주고
적용할지를 묻습니다.

  python remediate.py
  python remediate.py --ssh user@10.0.0.11 -i C:\\keys\\id_ed25519
"""

import sys

from sva.__main__ import main

if __name__ == "__main__":
    argv = sys.argv[1:]
    if not any(flag in argv for flag in ("--fix", "--undo", "--undo-list")):
        argv.append("--fix")
    raise SystemExit(main(argv))

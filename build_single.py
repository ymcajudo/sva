"""sva 패키지를 서버에 복사할 assess_single.py 한 파일로 묶는다.

소스는 압축하지 않고 평문으로 넣는다.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "assess_single.py"

ORDER = [
    "sva",
    "sva.util",
    "sva.trace",
    "sva.catalog",
    "sva.models",
    "sva.host",
    "sva.linux_ctx",
    "sva.windows_ctx",
    "sva.journal",
    "sva.edit",
    "sva.kisa_detail",
    "sva.probes",
    "sva.checks_linux",
    "sva.checks_web",
    "sva.checks_windows",
    "sva.engine",
    "sva.report_html",
    "sva.intro",
    "sva.apply",
    "sva.remediate",
    "sva.__main__",
]


def _path_for(name: str) -> Path:
    if name == "sva":
        return ROOT / "sva" / "__init__.py"
    filename = name.split(".", 1)[1] + ".py"
    return ROOT / "sva" / filename


def _literal(text: str) -> str:
    """원문 소스를 r''' 문자열로 넣는다. ''' 가 있으면 그 부분만 일반 문자열로 잇는다."""
    if not text.endswith("\n"):
        text += "\n"
    pieces: list[str] = []
    for index, chunk in enumerate(text.split("'''")):
        if index:
            pieces.append("\"'''\"")
        pieces.append(_raw_chunk(chunk))
    if len(pieces) == 1:
        return pieces[0]
    return "(" + " + ".join(pieces) + ")"


def _raw_chunk(chunk: str) -> str:
    if chunk == "":
        return "''"
    trail = 0
    body = chunk
    while body.endswith("\\"):
        trail += 1
        body = body[:-1]
    suffix = (" + " + repr("\\" * trail)) if trail else ""
    if body == "":
        return suffix.removeprefix(" + ") if suffix else "''"
    if "'''" not in body and not body.endswith("'"):
        return "r'''" + body + "'''" + suffix
    if '"""' not in body and not body.endswith('"'):
        return 'r"""' + body + '"""' + suffix
    lines = body.split("\n")
    quoted = [repr(line) for line in lines]
    joined = ' + "\\n" + '.join(quoted)
    return "(" + joined + ")" + suffix


def main() -> None:
    blocks: list[str] = []
    for name in ORDER:
        path = _path_for(name)
        text = path.read_text(encoding="utf-8")
        compile(text, str(path), "exec")
        rel = "sva/__init__.py" if name == "sva" else "sva/" + name.split(".", 1)[1] + ".py"
        blocks.append(f"# {rel}\n_SOURCES[{name!r}] = {_literal(text)}")
    body = "\n\n".join(blocks)
    OUT.write_text(_LOADER.replace("__SOURCES__", body), encoding="utf-8", newline="\n")
    compile(OUT.read_text(encoding="utf-8"), str(OUT), "exec")
    print(f"작성: {OUT} ({OUT.stat().st_size} bytes, 모듈 {len(ORDER)}개)")


_LOADER = '''# -*- coding: utf-8 -*-
"""KISA 웹서버 설정 취약점 진단. 이 파일만 복사하면 됩니다.

점검:  python assess_single.py
조치:  python assess_single.py --fix
원복:  python assess_single.py --undo-list
       python assess_single.py --undo 기록ID

Python 3.10 이상이 필요하고, pip 패키지는 필요 없습니다.
관리자 권한(윈도우: 관리자 권한으로 실행, 리눅스: sudo 또는 root)으로 실행합니다.
아래 _SOURCES 는 sva 폴더의 파이썬 소스를 압축 없이 그대로 넣은 것입니다.
"""

from __future__ import annotations

import sys
import types

_ORDER = [
    "sva",
    "sva.util",
    "sva.trace",
    "sva.catalog",
    "sva.models",
    "sva.host",
    "sva.linux_ctx",
    "sva.windows_ctx",
    "sva.journal",
    "sva.edit",
    "sva.kisa_detail",
    "sva.probes",
    "sva.checks_linux",
    "sva.checks_web",
    "sva.checks_windows",
    "sva.engine",
    "sva.report_html",
    "sva.intro",
    "sva.apply",
    "sva.remediate",
    "sva.__main__",
]

_SOURCES: dict[str, str] = {}

__SOURCES__


def _install() -> None:
    package = types.ModuleType("sva")
    package.__path__ = []
    package.__package__ = "sva"
    package.__file__ = __file__
    sys.modules["sva"] = package
    modules = {"sva": package}
    for name in _ORDER:
        if name == "sva":
            continue
        module = types.ModuleType(name)
        module.__package__ = "sva"
        module.__file__ = __file__
        sys.modules[name] = module
        setattr(package, name.split(".", 1)[1], module)
        modules[name] = module
    for name in _ORDER:
        code = compile(_SOURCES[name], f"{__file__}:{name}", "exec")
        exec(code, modules[name].__dict__)


_install()

from sva.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
'''


if __name__ == "__main__":
    main()

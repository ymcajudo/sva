"""가이드 PDF의 '점검 및 조치 사례'를 항목 코드로 찾는다."""

from __future__ import annotations

import json
import re
from pathlib import Path

_CACHE: dict[str, str] | None = None
_HEADER = re.compile(r"(?m)^[ \t]*((?:WEB|W|U)-?\d{1,2})\s*\(([상중하])\)")
_FOREIGN = re.compile(r"^[ \t]*[A-Z]{1,4}-\d{1,2}\s*\([상중하]\)")
_MARKER = re.compile(r"점검\s*및\s*조치\s*사례")
_TITLE = re.compile(r"(?:WEB|W|U)-?\d{1,2}\s*\([상중하]\)\s*.*?>\s*(.+)")
_BOILER = {
    "주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드",
    "주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드".replace("·", "·"),
    "02. 윈도우즈 서버 보안",
    "01. Unix 서버 보안",
    "01. UNIX 서버 보안",
    "Windows 서버",
    "UNIX 서버",
    "윈도우즈 서버",
}
_WEB_HINTS = (
    ("WEB-01", ("디렉토리 리스팅", "디렉터리 리스팅")),
    ("WEB-02", ("웹 프로세스 권한", "프로세스 권한")),
    ("WEB-03", ("상위 디렉",)),
    ("WEB-04", ("불필요 파일", "불필요한 파일", "샘플")),
    ("WEB-05", ("링크 사용", "심볼릭")),
    ("WEB-06", ("업로드", "다운로드 제한")),
    ("WEB-07", ("영역의 분리", "영역 분리")),
    ("WEB-08", ("정보 숨김", "웹 서비스 정보")),
)


_IMAGE_CACHE: dict[str, list[dict]] | None = None


def case_text(code: str) -> str:
    return _load().get(code, "")


def case_images(code: str) -> list[dict]:
    return list(_load_images().get(code, []))


def case_blocks(code: str) -> list[dict]:
    """점검 사례 글 사이에 가이드 PDF의 화면 캡처를 읽기 순서로 끼운다."""
    text = case_text(code)
    shots = case_images(code)
    if not text and not shots:
        return []
    blocks: list[dict] = []
    used: set[str] = set()
    for shot in shots:
        if shot.get("place") == "start":
            blocks.append({"type": "image", "src": shot["src"]})
            used.add(shot["src"])
    buffer: list[str] = []

    def flush() -> None:
        if buffer:
            blocks.append({"type": "text", "text": "\n".join(buffer)})
            buffer.clear()

    for line in text.splitlines():
        buffer.append(line)
        matched = [
            shot for shot in shots
            if shot.get("place") == "after" and shot.get("after") == line and shot["src"] not in used
        ]
        if matched:
            flush()
            for shot in matched:
                blocks.append({"type": "image", "src": shot["src"]})
                used.add(shot["src"])
    flush()
    for shot in shots:
        if shot["src"] not in used:
            blocks.append({"type": "image", "src": shot["src"]})
    return blocks


def _load() -> dict[str, str]:
    global _CACHE
    if _CACHE is None:
        path = Path(__file__).with_name("guide_cases.json")
        if path.is_file():
            _CACHE = json.loads(path.read_text(encoding="utf-8"))
        else:
            _CACHE = {}
    return _CACHE


def _load_images() -> dict[str, list[dict]]:
    global _IMAGE_CACHE
    if _IMAGE_CACHE is None:
        path = Path(__file__).with_name("guide_images.json")
        if path.is_file():
            _IMAGE_CACHE = json.loads(path.read_text(encoding="utf-8"))
        else:
            _IMAGE_CACHE = {}
    return _IMAGE_CACHE


def build_cases(pdf_path: Path, page_limit: int = 500) -> dict[str, str]:
    from pypdf import PdfReader

    reader = PdfReader(str(pdf_path))
    pages: dict[str, list[str]] = {}
    titles: dict[str, str] = {}
    current = ""
    for index, page in enumerate(reader.pages):
        if index >= page_limit:
            break
        raw = _visible(page.extract_text() or "")
        if len({code for code in (_normalize(match.group(1)) for match in _HEADER.finditer(raw)) if code}) >= 6:
            continue
        matches = list(_HEADER.finditer(raw))
        if not matches:
            if current:
                pages.setdefault(current, []).append(raw)
            continue
        if matches[0].start() > 40 and current:
            pages.setdefault(current, []).append(raw[: matches[0].start()])
        for pos, match in enumerate(matches):
            code = _normalize(match.group(1))
            if not code:
                continue
            end = matches[pos + 1].start() if pos + 1 < len(matches) else len(raw)
            pages.setdefault(code, []).append(raw[match.start() : end])
            if code not in titles:
                title = _title_of(raw[match.start() : end])
                if title:
                    titles[code] = title
            current = code
    cases = {code: _case_body("\n".join(chunks)) for code, chunks in pages.items()}
    cases = {code: text for code, text in cases.items() if text}
    for web_code, hints in _WEB_HINTS:
        source = _web_source(titles, hints)
        if source and source in cases:
            cases[web_code] = cases[source]
    return cases


def _normalize(raw: str) -> str | None:
    match = re.fullmatch(r"(WEB|W|U)-?(\d{1,2})", raw.replace(" ", ""))
    if not match:
        return None
    return f"{match.group(1)}-{int(match.group(2)):02d}"


def _title_of(text: str) -> str:
    match = _TITLE.search(text[:900])
    return match.group(1).strip() if match else ""


def _web_source(titles: dict[str, str], hints: tuple[str, ...]) -> str:
    hits = []
    for code, title in titles.items():
        if code.startswith("WEB-"):
            continue
        if any(hint in title for hint in hints):
            hits.append(code)
    unix = [code for code in hits if code.startswith("U-")]
    return unix[0] if unix else (hits[0] if hits else "")


def _case_body(text: str) -> str:
    found = _MARKER.search(text)
    if not found:
        return ""
    lines: list[str] = []
    for raw in text[found.end() :].splitlines():
        _accept_line(lines, raw)
    return "\n".join(lines).strip()


def _accept_line(lines: list[str], raw: str) -> None:
    line = raw.strip()
    if not line or line in _BOILER:
        return
    if _HEADER.match(line):
        return
    if line == "영향" and lines and lines[-1] == "조치 시":
        lines[-1] = "조치 시 영향"
        return
    line = line.replace("/square6", "· ")
    line = re.sub(r"\s{2,}", " ", line)
    if _wrapped(lines, line):
        lines[-1] += line
    else:
        lines.append(line)


def build_snapshots(pdf_path: Path, page_limit: int = 500) -> dict[str, int]:
    """점검 및 조치 사례 구간의 화면 캡처를 static/guide 로 뽑는다.

    실행할 때만 pymupdf 가 필요하다. 웹 화면은 만들어진 PNG 와 guide_images.json 만 읽는다.
    """
    import pymupdf

    cases = _load()
    official = {code: text.splitlines() for code, text in cases.items()}
    out_dir = Path(__file__).resolve().parent.parent / "static" / "guide"
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.png"):
        old.unlink()

    doc = pymupdf.open(pdf_path)
    images: dict[str, list[dict]] = {}
    counts = {"pages": 0, "shots": 0, "anchored": 0}
    current = ""
    in_case = False
    body: list[str] = []
    try:
        for index, page in enumerate(doc):
            if index >= page_limit:
                break
            counts["pages"] += 1
            if counts["pages"] % 50 == 0:
                print(f"페이지 {counts['pages']}, 캡처 {counts['shots']}", flush=True)
            lines = _page_lines(page)
            headers = {
                _normalize(match.group(1))
                for _y, _x, text in lines
                for match in [_HEADER.match(text)]
                if match and _normalize(match.group(1))
            }
            if len(headers) >= 6:
                continue
            clusters = _clusters(page)
            events: list[tuple] = [(y, 0, "line", text) for y, _x, text in lines]
            events.extend((rect.y0, 1, "img", rect) for rect in clusters)
            events.sort(key=lambda item: (item[0], item[1]))
            for _y, _order, kind, payload in events:
                if kind == "line":
                    match = _HEADER.match(payload)
                    if match:
                        code = _normalize(match.group(1))
                        if code and code != current:
                            current = code
                            in_case = False
                            body = []
                        continue
                    if _FOREIGN.match(payload):
                        current = ""
                        in_case = False
                        body = []
                        continue
                    if _MARKER.search(payload):
                        in_case = bool(current)
                        continue
                    if in_case and not _covered(_y, clusters):
                        _accept_line(body, payload)
                    continue
                if not in_case or not current:
                    continue
                counts["shots"] += 1
                number = len(images.get(current, [])) + 1
                name = f"{current}-{number}.png"
                clip = pymupdf.Rect(payload.x0 - 2, payload.y0 - 2, payload.x1 + 2, payload.y1 + 2) & page.rect
                pixmap = page.get_pixmap(matrix=pymupdf.Matrix(2, 2), clip=clip, alpha=False)
                pixmap.save(out_dir / name)
                after = _match_official(body, official.get(current, []))
                place = "after" if after else ("start" if not body else "end")
                if place == "after":
                    counts["anchored"] += 1
                images.setdefault(current, []).append({"src": f"guide/{name}", "after": after, "place": place})
    finally:
        doc.close()

    for web_code, _hints in _WEB_HINTS:
        source = _same_text_source(cases, web_code)
        if source and images.get(source):
            images[web_code] = list(images[source])
    path = Path(__file__).with_name("guide_images.json")
    path.write_text(json.dumps(images, ensure_ascii=False, indent=1), encoding="utf-8")
    global _IMAGE_CACHE
    _IMAGE_CACHE = images
    counts["codes"] = len(images)
    return counts


def _page_lines(page) -> list[tuple[float, float, str]]:
    lines = []
    for block in page.get_text("dict").get("blocks", []):
        if block.get("type") != 0:
            continue
        for line in block.get("lines", []):
            text = "".join(span.get("text", "") for span in line.get("spans", [])).strip()
            if not text:
                continue
            box = line["bbox"]
            lines.append((box[1], box[0], text))
    lines.sort()
    return lines


def _clusters(page):
    import pymupdf

    rects = []
    for info in page.get_image_info():
        rect = pymupdf.Rect(info["bbox"])
        if rect.width < 1 or rect.height < 0.15:
            continue
        rects.append(rect)
    groups: list = []
    for rect in rects:
        if not _absorb(groups, rect):
            groups.append(pymupdf.Rect(rect))
    changed = True
    while changed:
        changed = False
        merged: list = []
        for rect in groups:
            if _absorb(merged, rect):
                changed = True
            else:
                merged.append(pymupdf.Rect(rect))
        groups = merged
    page_box = page.rect
    kept = []
    for group in groups:
        if group.width < 80 or group.height < 24:
            continue
        if group.width > page_box.width * 0.95 and group.height > page_box.height * 0.9:
            continue
        kept.append(group)
    kept.sort(key=lambda item: (item.y0, item.x0))
    return kept


def _absorb(groups, rect) -> bool:
    import pymupdf

    for group in groups:
        near = pymupdf.Rect(group.x0 - 3, group.y0 - 3, group.x1 + 3, group.y1 + 3)
        if near.intersects(rect):
            group.include_rect(rect)
            return True
    return False


def _covered(y: float, clusters) -> bool:
    return any(cluster.y0 - 1 <= y <= cluster.y1 + 1 for cluster in clusters)


def _norm_line(text: str) -> str:
    text = text.replace("“", '"').replace("”", '"').replace("‘", "'").replace("’", "'")
    return re.sub(r"\s+", "", text)


def _match_official(body: list[str], official: list[str]) -> str:
    if not official:
        return ""
    keys = {_norm_line(line): line for line in official if _norm_line(line)}
    for line in reversed(body):
        found = keys.get(_norm_line(line))
        if found:
            return found
    for line in reversed(body):
        key = _norm_line(line)
        if len(key) < 12:
            continue
        for candidate in reversed(official):
            other = _norm_line(candidate)
            if key in other or other in key:
                return candidate
    return ""


def _same_text_source(cases: dict[str, str], web_code: str) -> str:
    text = cases.get(web_code, "")
    if not text:
        return ""
    unix = [code for code, value in cases.items() if value == text and code.startswith("U-")]
    if unix:
        return unix[0]
    others = [code for code, value in cases.items() if value == text and not code.startswith("WEB-")]
    return others[0] if others else ""


def _wrapped(lines: list[str], line: str) -> bool:
    if not lines:
        return False
    prev = lines[-1]
    if len(prev) < 20 or not re.search(r"[가-힣]$", prev):
        return False
    if re.search(r"(?:다|요|함|음|임|[.!)\]>])$", prev):
        return False
    if not re.match(r"[가-힣]", line):
        return False
    return re.match(r"^(?:Step|■|조치|OS별|#|\[|<|※|SOLARIS|LINUX|AIX|HP-UX|Windows|Window)", line) is None


def _visible(text: str) -> str:
    return "".join(ch if ch == "\n" or ch == "\t" or ch >= " " else "" for ch in text)


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "주요정보통신기반시설_기술적_취약점_분석_평가_방법_상세가이드.pdf"
    print(build_snapshots(target))

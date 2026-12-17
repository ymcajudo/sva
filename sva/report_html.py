"""진단 결과를 HTML 보고서로 만든다."""

from __future__ import annotations

import html
from pathlib import Path

from sva.models import WEIGHT

STATUS_ORDER = ("취약", "수동", "양호", "N/A")


def write_html(report, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(report), encoding="utf-8")
    return target


def render_html(report) -> str:
    score = report.score
    counts = score["counts"]
    percent = score["percent"]
    vulnerable = [item for item in report.findings if item.status == "취약"]
    vulnerable.sort(key=lambda item: (-WEIGHT.get(item.severity, 1), item.code))
    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>웹서버 취약점 진단 - {html.escape(report.hostname)}</title>
<style>
:root {{
  --ink: #1c2430;
  --muted: #5c6b7a;
  --line: #d9e0e7;
  --paper: #f4f7f8;
  --card: #ffffff;
  --good: #1f7a4d;
  --good-bg: #e7f6ee;
  --bad: #b42318;
  --bad-bg: #fdeceb;
  --manual: #9a6700;
  --manual-bg: #fff6de;
  --na: #5c6b7a;
  --na-bg: #eef2f5;
  --high: #9b1c1c;
  --mid: #9a6700;
  --low: #2457a6;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  color: var(--ink);
  background: var(--paper);
  font-family: "Malgun Gothic", "Segoe UI", sans-serif;
  line-height: 1.5;
}}
header {{
  background: #16324f;
  color: #fff;
  padding: 28px 7vw 24px;
}}
header p {{ margin: 6px 0 0; color: #d5e2ee; }}
main {{ padding: 24px 7vw 64px; }}
h1 {{ margin: 0; font-size: 28px; font-weight: 700; }}
h2 {{ margin: 28px 0 12px; font-size: 18px; }}
.grid {{ display: grid; grid-template-columns: 220px 1fr; gap: 16px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }}
.card, .panel {{
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px 16px;
}}
.card span, .meta dt {{ display: block; color: var(--muted); font-size: 12px; }}
.card strong {{ font-size: 22px; }}
.card.bad strong {{ color: var(--bad); }}
.card.good strong {{ color: var(--good); }}
.card.manual strong {{ color: var(--manual); }}
.gauge {{
  width: 168px;
  height: 168px;
  border-radius: 50%;
  background: conic-gradient(var(--gauge) calc(var(--p) * 1%), #e6ebf0 0);
  display: grid;
  place-items: center;
  margin: 8px auto;
}}
.gauge b {{
  width: 124px;
  height: 124px;
  border-radius: 50%;
  background: #fff;
  display: grid;
  place-items: center;
  font-size: 32px;
}}
.meta {{ display: grid; grid-template-columns: 140px 1fr; gap: 4px 12px; margin: 0; }}
.meta dd {{ margin: 0; }}
.note {{ color: var(--muted); font-size: 13px; }}
.bars {{ display: grid; gap: 8px; }}
.bar-row {{ display: grid; grid-template-columns: 180px 1fr 64px; gap: 8px; align-items: center; }}
.track {{ height: 10px; background: #e6ebf0; border-radius: 99px; overflow: hidden; }}
.track i {{ display: block; height: 100%; background: #1f6aa5; }}
table {{ width: 100%; border-collapse: collapse; background: #fff; }}
th, td {{ border-bottom: 1px solid var(--line); padding: 8px 10px; text-align: left; vertical-align: top; }}
.detail th:nth-child(1), .detail td:nth-child(1),
.detail th:nth-child(2), .detail td:nth-child(2),
.detail th:nth-child(4), .detail td:nth-child(4),
.detail th:nth-child(5), .detail td:nth-child(5) {{
  white-space: nowrap;
  width: 1%;
}}
th {{ background: #eef3f7; font-size: 13px; }}
tr.hidden {{ display: none; }}
.badge {{
  display: inline-block;
  min-width: 42px;
  padding: 1px 8px;
  border-radius: 99px;
  font-size: 12px;
  font-weight: 700;
  text-align: center;
}}
.st-양호 {{ background: var(--good-bg); color: var(--good); }}
.st-취약 {{ background: var(--bad-bg); color: var(--bad); }}
.st-수동 {{ background: var(--manual-bg); color: var(--manual); }}
.st-NA {{ background: var(--na-bg); color: var(--na); }}
.sev-상 {{ color: var(--high); font-weight: 700; }}
.sev-중 {{ color: var(--mid); font-weight: 700; }}
.sev-하 {{ color: var(--low); font-weight: 700; }}
.tools {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0 12px; }}
button, input {{
  font: inherit;
  border: 1px solid var(--line);
  background: #fff;
  border-radius: 8px;
  padding: 6px 10px;
}}
button.active {{ background: #16324f; color: #fff; border-color: #16324f; }}
details {{ margin-top: 6px; }}
summary {{ cursor: pointer; color: #1f6aa5; }}
pre {{
  white-space: pre-wrap;
  word-break: break-word;
  background: #f7f9fb;
  border-radius: 8px;
  padding: 8px 10px;
  max-height: 280px;
  overflow: auto;
  font-family: Consolas, "Malgun Gothic", monospace;
  font-size: 12px;
}}
pre.cmd {{ background: #f3f7fb; max-height: 180px; }}
.cmd-label {{ margin-top: 8px; color: var(--muted); font-size: 12px; }}
.judge {{ margin-top: 6px; }}
ol.vuln {{ margin: 0; padding-left: 20px; }}
ol.vuln li {{ margin: 4px 0; }}
footer {{ color: var(--muted); font-size: 12px; margin-top: 28px; }}
@media (max-width: 900px) {{
  .grid, .cards, .bar-row, .meta {{ grid-template-columns: 1fr; }}
  header, main {{ padding-left: 16px; padding-right: 16px; }}
}}
@media print {{
  header {{ background: #fff; color: #000; }}
  header p {{ color: #333; }}
  body {{ background: #fff; }}
  pre {{ max-height: none; }}
  .tools {{ display: none; }}
  details > *:not(summary) {{ display: block; }}
}}
</style>
</head>
<body>
<header>
  <h1>웹서버 설정 취약점 진단 결과</h1>
  <p>{html.escape(report.hostname)} · {html.escape(report.os_name)} · {html.escape(report.scanned_at)}</p>
</header>
<main>
  <section class="grid">
    <div class="panel">
      <div class="gauge" style="--p:{percent}; --gauge:{_gauge_color(percent)}"><b>{percent:.1f}</b></div>
      <p style="text-align:center;margin:0">보안지수<br><span class="note">{score["earned"]} / {score["total"]}점</span></p>
    </div>
    <div>
      <div class="cards">
        <div class="card bad"><span>취약</span><strong>{counts.get("취약", 0)}</strong></div>
        <div class="card good"><span>양호</span><strong>{counts.get("양호", 0)}</strong></div>
        <div class="card manual"><span>수동</span><strong>{counts.get("수동", 0)}</strong></div>
        <div class="card"><span>N/A</span><strong>{counts.get("N/A", 0)}</strong></div>
      </div>
      <div class="panel" style="margin-top:10px">
        <dl class="meta">
          <dt>호스트</dt><dd>{html.escape(report.hostname)}</dd>
          <dt>IP</dt><dd>{html.escape(report.address)}</dd>
          <dt>운영체제</dt><dd>{html.escape(report.os_name)} ({html.escape(report.os_family)})</dd>
          <dt>웹서버</dt><dd>{html.escape(", ".join(report.web_servers) or "프로세스에서 확인되지 않음")}</dd>
          <dt>웹 포트</dt><dd>{html.escape(", ".join(str(port) for port in report.web_ports) or "리눅스 수신 포트 미확인 또는 해당 없음")}</dd>
          <dt>점검 항목</dt><dd>{html.escape(report.checklist)} · {len(report.findings)}개</dd>
          <dt>권한</dt><dd>{"관리자" if report.admin else "일반 사용자"}</dd>
          <dt>소요</dt><dd>{report.elapsed_sec}초</dd>
        </dl>
      </div>
    </div>
  </section>
  <p class="note">{html.escape(report.criterion)} 위험도 가중치는 상 3, 중 2, 하 1입니다. 양호는 가중치를 얻고 취약은 0점입니다. N/A와 수동은 보안지수 모수에서 뺍니다.</p>
  {_notes(report)}
  {_admin_note(report)}
  <h2>취약 항목</h2>
  <div class="panel">{_vulnerable_list(vulnerable)}</div>
  <h2>영역별 지수</h2>
  <div class="panel bars">{_categories(score["by_category"])}</div>
  <h2>진단 상세</h2>
  <div class="tools">
    <button type="button" class="active" data-filter="all">전체</button>
    <button type="button" data-filter="취약">취약</button>
    <button type="button" data-filter="수동">수동</button>
    <button type="button" data-filter="양호">양호</button>
    <button type="button" data-filter="N/A">N/A</button>
    <button type="button" id="expand">현황 모두 펼치기</button>
    <input id="query" type="search" placeholder="코드 또는 항목 검색">
  </div>
  <div class="panel" style="padding:0;overflow:auto">
    <table class="detail">
      <thead>
        <tr>
          <th>코드</th><th>영역</th><th>점검 항목</th><th>위험도</th><th>결과</th><th>진단 내용</th>
        </tr>
      </thead>
      <tbody>
        {"".join(_row(item) for item in report.findings)}
      </tbody>
    </table>
  </div>
  <footer>설정 파일을 읽어 판정한 결과입니다. 수동 항목은 자동으로 끝내지 못했으므로 현황을 보고 담당자가 확인합니다. 서비스가 없으면 해당 항목은 N/A입니다.</footer>
</main>
<script>
const buttons = document.querySelectorAll("button[data-filter]");
const rows = document.querySelectorAll("tbody tr");
const query = document.getElementById("query");
let current = "all";
function apply() {{
  const text = query.value.trim().toLowerCase();
  rows.forEach((row) => {{
    const statusOk = current === "all" || row.dataset.status === current;
    const textOk = !text || row.dataset.search.includes(text);
    row.classList.toggle("hidden", !(statusOk && textOk));
  }});
}}
buttons.forEach((button) => {{
  button.addEventListener("click", () => {{
    buttons.forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    current = button.dataset.filter;
    apply();
  }});
}});
query.addEventListener("input", apply);
let opened = false;
document.getElementById("expand").addEventListener("click", () => {{
  opened = !opened;
  document.querySelectorAll("details").forEach((node) => {{ node.open = opened; }});
  document.getElementById("expand").textContent = opened ? "현황 모두 접기" : "현황 모두 펼치기";
}});
window.addEventListener("beforeprint", () => {{
  document.querySelectorAll("details").forEach((node) => {{ node.open = true; }});
}});
</script>
</body>
</html>
"""


def _gauge_color(percent: float) -> str:
    if percent >= 90:
        return "#1f7a4d"
    if percent >= 80:
        return "#1f6aa5"
    if percent >= 70:
        return "#9a6700"
    return "#b42318"


def _notes(report) -> str:
    if not report.notes:
        return ""
    items = "".join(f"<li>{html.escape(note)}</li>" for note in report.notes)
    return f"<div class='panel'><strong>수집 참고</strong><ul>{items}</ul></div>"


def _admin_note(report) -> str:
    if report.admin:
        return ""
    return "<p class='note'>관리자 권한이 아닙니다. 정책, 감사, 일부 파일 권한은 수동으로 남을 수 있습니다. 관리자 권한으로 다시 실행하면 자동 판정 범위가 넓어집니다.</p>"


def _vulnerable_list(findings) -> str:
    if not findings:
        return "<p>취약으로 판정된 항목이 없습니다.</p>"
    rows = []
    for item in findings:
        rows.append(
            "<li><b>{code}</b> [{sev}] {title} — {summary}</li>".format(
                code=html.escape(item.code),
                sev=html.escape(item.severity),
                title=html.escape(item.title),
                summary=html.escape(item.summary),
            )
        )
    return "<ol class='vuln'>" + "".join(rows) + "</ol>"


def _categories(by_category: dict) -> str:
    if not by_category:
        return "<p>영역 점수가 없습니다.</p>"
    rows = []
    for name, bucket in by_category.items():
        percent = bucket["percent"]
        width = 0 if percent is None else percent
        label = "-" if percent is None else f"{percent:.1f}"
        rows.append(
            "<div class='bar-row'><span>{name}</span><div class='track'><i style='width:{width:.1f}%'></i></div><b>{label}</b></div>".format(
                name=html.escape(name),
                width=width,
                label=html.escape(label),
            )
        )
    return "".join(rows)


def _row(item) -> str:
    status_class = "st-NA" if item.status == "N/A" else "st-" + item.status
    search = f"{item.code} {item.title} {item.category} {item.summary}".lower()
    return """
        <tr data-status="{status}" data-search="{search}">
          <td>{code}</td>
          <td>{category}</td>
          <td>{title}</td>
          <td class="sev-{severity}">{severity}</td>
          <td><span class="badge {status_class}">{status}</span></td>
          <td>{summary}<p class="judge">위 점검 명령의 결과로 <b>{status}</b> 판정했습니다.</p><div class="cmd-label">점검 명령</div><pre class="cmd">{commands}</pre><details><summary>명령 출력(현황)</summary><pre>{evidence}</pre></details></td>
        </tr>
    """.format(
        status=html.escape(item.status, quote=True),
        search=html.escape(search, quote=True),
        code=html.escape(item.code),
        category=html.escape(item.category),
        title=html.escape(item.title),
        severity=html.escape(item.severity),
        status_class=status_class,
        summary=html.escape(item.summary),
        commands=html.escape(item.commands or "(점검 명령 기록 없음)"),
        evidence=html.escape(item.evidence or "(현황 없음)"),
    )

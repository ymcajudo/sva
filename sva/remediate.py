"""취약·수동 항목을 하나씩 설명하고, 동의한 것만 수정한다."""

from __future__ import annotations

from sva.apply import apply_guide, preview, questions
from sva.journal import begin
from sva.kisa_detail import GUIDES, Guide


def _guide(code: str) -> Guide:
    found = GUIDES.get(code)
    if found:
        return found
    return Guide(
        reason="자동 판정 근거를 항목 설명에서 확인합니다.",
        change="KISA 양호 기준에 맞게 설정을 바꿉니다. 이 항목은 자동 적용이 없습니다.",
        benefit="판정 사유가 사라집니다.",
    )


def remediate(host, report, ask=input, write=print) -> None:
    targets = [item for item in report.findings if item.status in {"취약", "수동"}]
    write("")
    write(f"조치 대상은 취약·수동 {len(targets)}건입니다. 항목마다 적용 여부를 묻습니다.")
    if not targets:
        return
    for index, finding in enumerate(targets, start=1):
        guide = _guide(finding.code)
        write("")
        write(f"[{index}/{len(targets)}] {finding.code} {finding.title}")
        write(f"현재 결과: {finding.status}")
        write(f"판정 내용: {finding.summary}")
        write(f"이유: {guide.reason}")
        write(f"수정: {guide.change}")
        write(f"효과: {guide.benefit}")
        if guide.kind == "없음":
            write("이 항목은 계정 삭제나 서비스 설계처럼 업무 확인이 필요해 자동으로 바꾸지 않습니다.")
            ask("설명을 확인했으면 Enter: ")
            continue
        answers = {}
        skipped = False
        for key, label, recommend, why in questions(guide):
            write(f"권고값: {recommend}")
            write(f"권고 이유: {why}")
            raw = ask(f"{label} [Enter=권고값, n=이 항목 건너뜀]: ").strip()
            if raw.lower() in {"n", "no", "아니오"}:
                write("이 항목은 수정하지 않습니다.")
                skipped = True
                break
            answers[key] = raw or recommend
        if skipped:
            continue
        command = preview(guide, answers)
        if command:
            write("적용하면 다음을 실행합니다:")
            write(command)
        answer = ask("이 내용으로 수정할까요? [y/N]: ").strip().lower()
        if answer not in {"y", "yes", "예"}:
            write("수정하지 않았습니다.")
            continue
        with begin(
            host,
            code=finding.code,
            title=finding.title,
            kind=guide.kind,
            preview=command or guide.change,
            plan=guide.change,
            answers=answers,
        ) as session:
            ok, message = apply_guide(host, guide, answers)
            saved = session.finish(ok, message)
        write(message if ok else "수정하지 못했습니다. " + message)
        if saved:
            write(f"원복 기록: {saved}")
            write(f"되돌리려면 python assess.py --undo {saved}")
            write("목록은 python assess.py --undo-list 입니다.")

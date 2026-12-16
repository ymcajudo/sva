"""점검 결과 모델과 점수 계산."""

from __future__ import annotations

from dataclasses import dataclass


WEIGHT = {"상": 3, "중": 2, "하": 1}
SCORED = {"양호", "취약"}


@dataclass
class Finding:
    code: str
    title: str
    category: str
    severity: str
    status: str
    summary: str
    evidence: str
    platform: str
    commands: str = ""


def _commands_for(code: str, ctx, extra: str = "") -> str:
    from sva.probes import PROBES

    parts: list[str] = []
    probe = (PROBES.get(code) or "").strip()
    if probe:
        parts.append(probe)
    traced: list[str] = []
    end = getattr(ctx, "end_trace", None)
    if end:
        traced = end()
    fresh = [line for line in traced if line and line not in probe]
    if fresh:
        parts.append("[이번 점검에서 실행]")
        parts.extend(fresh[:40])
    if extra.strip():
        parts.append(extra.strip())
    return "\n".join(parts)[:5000]


def check(code: str, title: str, category: str, severity: str, platform: str):
    """점검 함수를 Finding으로 감싼다. 함수는 (status, summary, evidence)를 반환한다."""

    def deco(fn):
        def wrapper(ctx):
            begin = getattr(ctx, "begin_trace", None)
            if begin:
                begin()
            extra = ""
            try:
                result = fn(ctx)
                if len(result) == 4:
                    status, summary, evidence, extra = result
                else:
                    status, summary, evidence = result
            except Exception as exc:  # 한 항목 실패가 전체 점검을 멈추지 않게 한다.
                status = "수동"
                summary = "점검 중 오류가 발생해 자동 판정을 마치지 못했습니다."
                evidence = f"{type(exc).__name__}: {exc}"
            return Finding(
                code=code,
                title=title,
                category=category,
                severity=severity,
                status=status or "수동",
                summary=(summary or "")[:2000],
                evidence=(evidence or "")[:12000],
                platform=platform,
                commands=_commands_for(code, ctx, extra or ""),
            )

        wrapper.code = code
        wrapper.title = title
        wrapper.category = category
        wrapper.severity = severity
        wrapper.platform = platform
        return wrapper

    return deco


def score_findings(findings: list[Finding]) -> dict:
    """KISA 가중치. 상=3, 중=2, 하=1, 취약=0, N/A·수동은 모수에서 뺀다."""
    earned = 0
    total = 0
    counts = {"양호": 0, "취약": 0, "N/A": 0, "수동": 0}
    by_category: dict[str, dict] = {}
    for finding in findings:
        counts[finding.status] = counts.get(finding.status, 0) + 1
        bucket = by_category.setdefault(
            finding.category, {"earned": 0, "total": 0, "취약": 0, "양호": 0}
        )
        if finding.status == "취약":
            bucket["취약"] += 1
        elif finding.status == "양호":
            bucket["양호"] += 1
        if finding.status not in SCORED:
            continue
        weight = WEIGHT.get(finding.severity, 1)
        total += weight
        bucket["total"] += weight
        if finding.status == "양호":
            earned += weight
            bucket["earned"] += weight
    percent = round(earned / total * 100, 2) if total else 0.0
    for bucket in by_category.values():
        bucket["percent"] = (
            round(bucket["earned"] / bucket["total"] * 100, 2) if bucket["total"] else None
        )
    return {
        "earned": earned,
        "total": total,
        "percent": percent,
        "counts": counts,
        "by_category": by_category,
    }

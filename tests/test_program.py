"""KISA 항목 누락과 HTML 보고서 구성을 확인한다."""

from __future__ import annotations

import html
import unittest
from pathlib import Path

from sva.apply import questions
from sva.catalog import EXCEL_LINUX_ITEMS, WEB_ITEMS, ensure_linux_coverage, excel_title
from sva.checks_linux import linux_checks
from sva.checks_windows import windows_checks
from sva.edit import upsert_key
from sva.engine import linux_server_checks
from sva.kisa_detail import GUIDES, PROBES
from sva.models import Finding, score_findings
from sva.report_html import render_html
from sva.windows_ctx import parse_net_accounts


class _Report:
    def __init__(self, findings):
        self.hostname = "web01"
        self.address = "10.0.0.11"
        self.os_family = "linux"
        self.os_name = "Rocky Linux 8.10"
        self.web_servers = ["Nginx"]
        self.web_ports = [80, 443]
        self.admin = True
        self.scanned_at = "2026-12-16 08:00:00"
        self.elapsed_sec = 1.2
        self.checklist = "U-01 ~ U-67"
        self.criterion = "KISA 항목 전체"
        self.notes = ["수집 메모"]
        self.findings = findings
        self.score = score_findings(findings)


def _finding(code, title, category, severity, status="양호"):
    return Finding(
        code,
        title,
        category,
        severity,
        status,
        f"{code} 요약",
        f"{code} 현황 <script>",
        "linux",
        commands="grep PermitRootLogin /etc/ssh/sshd_config",
    )


class ProgramTests(unittest.TestCase):
    def test_linux_checks_match_excel_catalog(self):
        checks = linux_checks()
        ensure_linux_coverage(checks)
        self.assertEqual([fn.code for fn in checks], [item[0] for item in EXCEL_LINUX_ITEMS])
        server = linux_server_checks()
        self.assertEqual(
            [fn.code for fn in server],
            [item[0] for item in EXCEL_LINUX_ITEMS] + [item[0] for item in WEB_ITEMS],
        )

    def test_excel_file_items_are_all_implemented(self):
        workbook = Path(__file__).resolve().parents[1] / "홈페이지_설정진단_20261210.xlsx"
        try:
            import openpyxl
        except ImportError:
            self.skipTest("openpyxl 없음")
        book = openpyxl.load_workbook(workbook, read_only=True, data_only=True)
        sheet = book["요약"]
        category = ""
        found = []
        for row in sheet.iter_rows(min_row=7, max_row=80, max_col=4, values_only=True):
            area, code, title, severity = (list(row) + [None] * 4)[:4]
            if area:
                category = str(area).strip()
            if not code or not str(code).startswith("U-"):
                continue
            found.append((str(code).strip(), excel_title(str(title)), category, str(severity).strip()))
        book.close()
        self.assertEqual(found, EXCEL_LINUX_ITEMS)
        ensure_linux_coverage(linux_checks())

    def test_windows_checklist_is_complete(self):
        checks = windows_checks()
        codes = [fn.code for fn in checks]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual(len(codes), 82)
        self.assertIn("W-10", codes)
        self.assertIn("W-23", codes)

    def test_score_ignores_na_and_manual(self):
        findings = [
            _finding("U-01", "a", "계정관리", "상", "양호"),
            _finding("U-02", "b", "계정관리", "상", "취약"),
            _finding("U-35", "c", "서비스관리", "상", "N/A"),
            _finding("U-64", "d", "패치관리", "중", "수동"),
        ]
        score = score_findings(findings)
        self.assertEqual(score["earned"], 3)
        self.assertEqual(score["total"], 6)
        self.assertEqual(score["percent"], 50.0)

    def test_net_accounts_fills_password_policy(self):
        english = """
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              0
Length of password history maintained:                None
Lockout threshold:                                    10
Lockout duration (minutes):                           10
"""
        korean = """
최소 암호 사용 기간(일):                       1
최대 암호 사용 기간(일):                       90
최소 암호 길이:                                8
암호 기록 개수 유지:                           없음
잠금 임계값:                                   5
잠금 기간(분):                                 60
"""
        self.assertEqual(
            parse_net_accounts(english),
            {
                "minimumpasswordage": "0",
                "maximumpasswordage": "42",
                "minimumpasswordlength": "0",
                "passwordhistorysize": "0",
                "lockoutbadcount": "10",
                "lockoutduration": "10",
            },
        )
        self.assertEqual(parse_net_accounts(korean)["lockoutbadcount"], "5")
        self.assertEqual(parse_net_accounts(korean)["passwordhistorysize"], "0")
        self.assertEqual(parse_net_accounts(korean)["minimumpasswordlength"], "8")

    def test_every_item_has_command_and_guidance(self):
        codes = [fn.code for fn in linux_server_checks()] + [fn.code for fn in windows_checks()]
        missing_probe = [code for code in codes if not PROBES.get(code, "").strip()]
        missing_guide = [code for code in codes if code not in GUIDES or not GUIDES[code].reason]
        self.assertEqual(missing_probe, [])
        self.assertEqual(missing_guide, [])

    def test_upsert_key_replaces_active_line_and_keeps_comment(self):
        text = "# PermitRootLogin yes\nPermitRootLogin yes\n"
        updated = upsert_key(text, "PermitRootLogin", "no")
        self.assertIn("# PermitRootLogin yes", updated)
        self.assertIn("PermitRootLogin no", updated)
        self.assertNotIn("PermitRootLogin yes\n", updated.replace("# PermitRootLogin yes", ""))
        quality = upsert_key("", "minlen", "8", equals=True)
        self.assertIn("minlen = 8", quality)

    def test_policy_question_shows_recommendation(self):
        asked = questions(GUIDES["U-02"])
        self.assertEqual(asked[0][2], "90")
        self.assertIn("90일", asked[0][3])

    def test_html_contains_every_excel_item_and_escapes_evidence(self):
        findings = [
            _finding(code, title, category, severity, "취약" if code == "U-01" else "양호")
            for code, title, category, severity in EXCEL_LINUX_ITEMS
        ]
        page = render_html(_Report(findings))
        for code, title, _category, _severity in EXCEL_LINUX_ITEMS:
            self.assertIn(code, page)
            self.assertIn(html.escape(title), page)
        self.assertIn("U-01 현황 &lt;script&gt;", page)
        self.assertNotIn("U-01 현황 <script>", page)
        self.assertIn("점검 명령", page)
        self.assertIn("grep PermitRootLogin /etc/ssh/sshd_config", page)
        self.assertIn("위 점검 명령의 결과로", page)
        self.assertIn("보안지수", page)
        self.assertIn("U-67", page)
        self.assertIn("취약 항목", page)


if __name__ == "__main__":
    unittest.main()

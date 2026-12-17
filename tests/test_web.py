"""웹 화면이 점검 결과, 조치 설명, 원복 기록을 보여 주는지 확인한다."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

try:
    import flask  # noqa: F401
except ImportError:
    flask = None

from sva.models import Finding, score_findings


@unittest.skipUnless(flask, "flask 없음")
class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("SVA_JOURNAL_DIR")
        os.environ["SVA_JOURNAL_DIR"] = self.tmp.name
        import webapp

        self.webapp = webapp
        webapp.app.config["TESTING"] = True
        self.client = webapp.app.test_client()
        self.finding = Finding(
            "U-01",
            "root 원격접속",
            "계정관리",
            "상",
            "취약",
            "root SSH 허용",
            "PermitRootLogin yes",
            "linux",
            "grep PermitRootLogin /etc/ssh/sshd_config",
        )

    def tearDown(self):
        if self.old is None:
            os.environ.pop("SVA_JOURNAL_DIR", None)
        else:
            os.environ["SVA_JOURNAL_DIR"] = self.old
        self.tmp.cleanup()

    def _token(self) -> str:
        with self.client.session_transaction() as current:
            return current["csrf"]

    def test_pages_preview_and_scan_result(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        text = home.get_data(as_text=True)
        self.assertIn("점검 시작", text)
        self.assertIn("Local host(PC, 서버)", text)
        self.assertIn("원복 기록", text)
        if os.name == "nt":
            self.assertIn("찾아보기", text)
        token = self._token()
        picked = self.client.post("/pick-identity", json={"initial": ""})
        self.assertEqual(picked.status_code, 400)
        with mock.patch.object(self.webapp, "pick_identity_file", return_value=r"C:\keys\id_ed25519"):
            chosen = self.client.post(
                "/pick-identity",
                json={"initial": r"C:\keys"},
                headers={"X-CSRF": token},
            )
        if os.name == "nt":
            self.assertEqual(chosen.get_json()["path"], r"C:\keys\id_ed25519")
        else:
            self.assertEqual(chosen.status_code, 404)
        denied = self.client.post("/api/preview", json={"code": "U-01", "answers": {"value": "no"}})
        self.assertEqual(denied.status_code, 400)
        preview = self.client.post(
            "/api/preview",
            json={"code": "U-01", "answers": {"value": "no"}},
            headers={"X-CSRF": token},
        )
        self.assertIn("PermitRootLogin", preview.get_json()["preview"])

        report = type("Report", (), {})()
        report.hostname = "web01"
        report.address = "10.0.0.11"
        report.os_name = "Rocky Linux"
        report.os_family = "linux"
        report.checklist = "U-01 ~ U-67"
        report.web_servers = ["Nginx"]
        report.admin = True
        report.findings = [self.finding]
        report.score = score_findings([self.finding])

        def fake_build(_host, force_family=None, on_item=None):
            if on_item:
                on_item(1, 1, self.finding)
            return report

        def fake_write(_report, path):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text("<html>보고서</html>", encoding="utf-8")
            return path

        self.webapp.build_report = fake_build
        self.webapp.write_html = fake_write
        started = self.client.post(
            "/scan",
            data={"csrf": token, "target_mode": "local", "os": "auto"},
        )
        self.assertEqual(started.status_code, 302)
        location = started.headers["Location"]
        status = "running"
        for _ in range(50):
            progress = self.client.get(location + "/progress")
            status = progress.get_json()["status"]
            if status != "running":
                break
            time.sleep(0.05)
        self.assertEqual(status, "done")
        page = self.client.get(location)
        body = page.get_data(as_text=True)
        self.assertIn("web01", body)
        self.assertIn("U-01", body)
        self.assertIn("조치", body)
        fix = self.client.get(location + "/fix/U-01")
        self.assertIn("PermitRootLogin", fix.get_data(as_text=True))
        self.assertIn("수정 전 내용", fix.get_data(as_text=True))
        empty = self.client.get("/rollback")
        self.assertIn("아직 기록이 없습니다", empty.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()

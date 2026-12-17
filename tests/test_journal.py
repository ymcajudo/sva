"""수정 전 기록과 원복이 파일, 서비스, 정책을 되돌리는지 확인한다."""

from __future__ import annotations

import os
import re
import shlex
import tempfile
import unittest
from unittest import mock

from sva.apply import _service
from sva.edit import write_privileged
from sva.host import Completed, FileStat
from sva import journal
from sva.models import Finding
from sva.remediate import remediate


class MemHost:
    os_family = "linux"
    hostname = "mem"

    def __init__(self):
        self.files = {"/etc/issue": "old banner\n", "/etc/login.defs": "ENCRYPT_METHOD MD5\n"}
        self.calls = []
        self.fail_paths = set()
        self.links = set()
        self.net_text = ""
        self.reg_text = ""
        self.services = {}

    def is_admin(self):
        return True

    def invalidate(self, path):
        return None

    def read_file(self, path):
        return self.files.get(path)

    def read_exact(self, path):
        if path in self.links:
            return "link", None
        if path not in self.files:
            return "missing", None
        return "ok", self.files[path]

    def stat(self, path):
        if path not in self.files:
            return None
        return FileStat(path, 0o644, "root", "root", False, True, False)

    def run(self, argv, timeout=30, stdin=None):
        self.calls.append((list(argv), stdin))
        if argv[:2] == ["bash", "-lc"]:
            script = argv[-1]
            if "tee " in script and stdin is not None:
                match = re.search(r"tee (.+) >/dev/null", script)
                path = shlex.split(match.group(1))[0]
                if path in self.fail_paths:
                    return Completed(1, "", "boom")
                self.files[path] = stdin
                return Completed(0, "", "")
            if "chown" in script or "chmod" in script:
                return Completed(0, "", "")
            return Completed(1, "", script)
        if argv[:2] == ["rm", "-f"]:
            self.files.pop(argv[-1], None)
            return Completed(0, "", "")
        if argv[:2] == ["systemctl", "is-active"]:
            active, _enabled = self.services.get(argv[-1], ("active", "enabled"))
            return Completed(0, active + "\n", "")
        if argv[:2] == ["systemctl", "is-enabled"]:
            _active, enabled = self.services.get(argv[-1], ("active", "enabled"))
            return Completed(0, enabled + "\n", "")
        if argv[0] == "systemctl":
            return Completed(0, "ok\n", "")
        if argv[:2] == ["net", "accounts"] and len(argv) == 2:
            return Completed(0, self.net_text, "")
        if argv[:2] == ["net", "accounts"]:
            return Completed(0, "", "")
        if argv[:2] == ["reg", "query"]:
            return Completed(0, self.reg_text, "")
        if argv[:2] in (["reg", "add"], ["reg", "delete"]):
            return Completed(0, "", "")
        return Completed(1, "", "unexpected " + " ".join(argv))


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("SVA_JOURNAL_DIR")
        os.environ["SVA_JOURNAL_DIR"] = self.tmp.name

    def tearDown(self):
        if self.old is None:
            os.environ.pop("SVA_JOURNAL_DIR", None)
        else:
            os.environ["SVA_JOURNAL_DIR"] = self.old
        self.tmp.cleanup()

    def test_file_record_restores_old_text_and_deletes_new_file(self):
        host = MemHost()
        with journal.begin(host, code="U-01", title="배너", kind="banner", preview="배너 저장", plan="경고 문구") as session:
            ok, message = write_privileged(host, "/etc/issue", "new banner\n")
            self.assertTrue(ok, message)
            ok, message = write_privileged(host, "/etc/profile.d/sva-tmout.sh", "TMOUT=600\n")
            self.assertTrue(ok, message)
            saved = session.finish(True, message)
        entry = journal.load(saved)
        self.assertEqual(entry["changes"][0]["before"], "old banner\n")
        self.assertEqual(entry["changes"][0]["after"], "new banner\n")
        self.assertFalse(entry["changes"][1]["existed"])
        self.assertIn("TMOUT=600", entry["changes"][1]["after"])
        ok, message = journal.restore(host, saved)
        self.assertTrue(ok, message)
        self.assertEqual(host.files["/etc/issue"], "old banner\n")
        self.assertNotIn("/etc/profile.d/sva-tmout.sh", host.files)
        self.assertEqual(journal.load(saved)["status"], "restored")

    def test_failed_write_and_unchanged_file_leave_no_record(self):
        host = MemHost()
        host.fail_paths.add("/etc/fail.conf")
        with journal.begin(host, code="U-02", title="실패", kind="banner", preview="실패") as session:
            ok, _message = write_privileged(host, "/etc/fail.conf", "x\n")
            self.assertFalse(ok)
            ok, _message = write_privileged(host, "/etc/issue", "old banner\n")
            self.assertTrue(ok)
            self.assertIsNone(session.finish(False, "실패"))
        self.assertEqual(journal.list_entries(), [])

    def test_symlink_is_not_overwritten(self):
        host = MemHost()
        host.links.add("/etc/motd")
        with journal.begin(host, code="U-03", title="링크", kind="banner", preview="링크") as session:
            ok, message = write_privileged(host, "/etc/motd", "x\n")
            self.assertFalse(ok)
            self.assertIn("심볼릭", message)
            self.assertIsNone(session.finish(False, message))
        self.assertNotIn("/etc/motd", host.files)

    def test_service_restore_returns_previous_state(self):
        host = MemHost()
        host.services["finger"] = ("active", "enabled")
        with journal.begin(host, code="U-34", title="finger", kind="service", preview="disable finger") as session:
            ok, message = _service(host, ["finger"])
            self.assertTrue(ok, message)
            saved = session.finish(True, message)
        change = journal.load(saved)["changes"][0]
        self.assertEqual(change["before_active"], "active")
        self.assertEqual(change["before_enabled"], "enabled")
        self.assertEqual(change["after_enabled"], "disabled")
        ok, message = journal.restore(host, saved)
        self.assertTrue(ok, message)
        commands = [" ".join(argv) for argv, _stdin in host.calls]
        self.assertTrue(any(item == "systemctl enable finger" for item in commands))
        self.assertTrue(any(item == "systemctl start finger" for item in commands))

    def test_net_and_registry_restore_previous_values(self):
        host = MemHost()
        host.net_text = "Maximum password age (days):                          42\n"
        host.reg_text = (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "\n"
            "    DontDisplayLastUserName    REG_DWORD    0x1\n"
        )
        path = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        with journal.begin(host, code="W-50", title="최대 기간", kind="net", preview="maxpwage") as session:
            record, error = journal.probe_net(host, "maxpwage")
            self.assertEqual(error, "")
            self.assertEqual(record["before"], "42")
            journal.remember(record, after="90")
            reg, error = journal.probe_reg(host, path, "DontDisplayLastUserName")
            self.assertEqual(error, "")
            self.assertEqual(reg["before_data"], "1")
            journal.remember(reg, after_type="REG_DWORD", after_data="0")
            saved = session.finish(True, "ok")
        ok, message = journal.restore(host, saved)
        self.assertTrue(ok, message)
        commands = [argv for argv, _stdin in host.calls]
        self.assertIn(["net", "accounts", "/maxpwage:42"], commands)
        self.assertTrue(any(argv[:2] == ["reg", "add"] and "1" in argv for argv in commands))

    def test_later_record_is_mentioned_and_bad_id_is_rejected(self):
        host = MemHost()
        with journal.begin(host, code="U-01", title="하나", kind="banner", preview="하나") as session:
            write_privileged(host, "/etc/issue", "first\n")
            first = session.finish(True, "ok")
        with journal.begin(host, code="U-01", title="둘", kind="banner", preview="둘") as session:
            write_privileged(host, "/etc/issue", "second\n")
            second = session.finish(True, "ok")
        older = journal.load(first)
        newer = journal.load(second)
        older["created_at"] = "2026-01-01 00:00:00"
        newer["created_at"] = "2026-01-01 00:00:02"
        journal._save(older)
        journal._save(newer)
        self.assertIn(second, journal.overlaps(journal.load(first)))
        self.assertIn(second, journal.format_detail(journal.load(first)))
        with self.assertRaises(ValueError):
            journal.load("../secret")
        from sva.__main__ import main

        with mock.patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(main(["--undo-list"]), 0)
            self.assertEqual(main(["--undo", "../secret"]), 2)
            self.assertEqual(main(["--undo", first]), 2)
        self.assertEqual(journal.load(first)["status"], "applied")

    def test_remediate_prints_undo_command(self):
        host = MemHost()
        finding = Finding(
            "U-13",
            "비밀번호 해시",
            "계정관리",
            "중",
            "취약",
            "MD5",
            "ENCRYPT_METHOD MD5",
            "linux",
        )
        lines = []
        remediate(host, type("Report", (), {"findings": [finding]})(), ask=lambda _prompt: "y", write=lines.append)
        self.assertTrue(any(line.startswith("원복 기록:") for line in lines))
        self.assertTrue(any("--undo " in line for line in lines))
        saved = journal.list_entries()[0]
        self.assertIn("SHA512", saved["changes"][0]["after"])
        self.assertIn("MD5", saved["changes"][0]["before"])


if __name__ == "__main__":
    unittest.main()

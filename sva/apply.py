"""확인된 항목만 설정값을 바꾼다."""

from __future__ import annotations

import os
import re
import tempfile

from sva import journal
from sva.edit import first_existing_dir, upsert_key, write_privileged
from sva.host import call_privileged
from sva.kisa_detail import Guide


def questions(guide: Guide) -> list[tuple[str, str, str, str]]:
    """(키, 질문, 권고값, 권고 이유)"""
    if guide.kind == "policy":
        return [
            ("max", "최대 사용 기간(일)", "90", "90일 이하가 KISA 양호 기준입니다."),
            ("min", "최소 사용 기간(일)", "1", "1일 이상이면 바꾼 직후 예전 비밀번호로 되돌리기 어렵습니다."),
            ("length", "최소 길이", "8", "8자 이상이 KISA 양호 기준입니다."),
        ]
    if guide.kind == "sshd":
        return [
            (
                "value",
                "PermitRootLogin",
                guide.recommend or "no",
                "no 는 root SSH를 막습니다. prohibit-password 는 키 로그인만 허용합니다.",
            )
        ]
    if guide.kind == "faillock":
        return [("value", "잠금 횟수", guide.recommend or "5", "5회 이하가 KISA 양호 기준입니다. 더 크면 재점검에서 취약으로 남습니다.")]
    if guide.kind == "tmout":
        return [("value", "세션 종료 초", guide.recommend or "600", "600초(10분) 이하면 자리를 비운 세션이 오래 남지 않습니다.")]
    if guide.kind == "umask":
        return [("value", "umask", guide.recommend or "022", "022 이면 새 파일을 다른 사용자가 수정하지 못합니다.")]
    if guide.kind == "banner":
        return [("value", "경고 문구", guide.recommend, "로그인 화면과 SSH 전에 보일 문장입니다.")]
    if guide.kind == "net":
        return [("value", guide.arg, guide.recommend, "권고값은 KISA 양호 기준입니다. 더 느슨하면 재점검에서 취약으로 남습니다.")]
    if guide.kind == "notice":
        return [
            ("caption", "창 제목", "보안 경고", "로그온 전에 보이는 제목입니다."),
            ("value", "본문", guide.recommend, "허가된 사용자만 사용하고 기록이 남는다는 고지입니다."),
        ]
    return []


def preview(guide: Guide, answers: dict) -> str:
    if guide.kind == "sshd":
        return f"PermitRootLogin {answers.get('value', 'no')} 저장, sshd -t 통과 시 systemctl reload sshd"
    if guide.kind == "policy":
        return (
            f"PASS_MAX_DAYS {answers.get('max')} / PASS_MIN_DAYS {answers.get('min')} / "
            f"PASS_MIN_LEN {answers.get('length')} / pwquality minlen 과 문자종류 -1"
        )
    if guide.kind == "faillock":
        return f"/etc/security/faillock.conf deny = {answers.get('value')}"
    if guide.kind == "tmout":
        return f"/etc/profile.d/sva-tmout.sh TMOUT={answers.get('value')}"
    if guide.kind == "hash":
        return "ENCRYPT_METHOD SHA512 (/etc/login.defs)"
    if guide.kind == "umask":
        return f"umask {answers.get('value', '022')} (/etc/profile)"
    if guide.kind == "banner":
        return "/etc/issue, /etc/motd 에 경고 문구 저장"
    if guide.kind == "perm":
        return f"chown/chmod {guide.arg}"
    if guide.kind == "service":
        return "systemctl disable --now " + guide.arg
    if guide.kind == "webindex":
        return "Options Indexes 제거, autoindex off, 웹서버 reload"
    if guide.kind == "webtoken":
        return "ServerTokens Prod, ServerSignature Off, server_tokens off, 웹서버 reload"
    if guide.kind == "net":
        return f"net accounts /{guide.arg}:{answers.get('value')}"
    if guide.kind == "reg":
        return "reg add " + guide.arg.replace("|", " ")
    if guide.kind == "complexity":
        return "secedit PasswordComplexity = 1"
    if guide.kind == "notice":
        return f"LegalNoticeCaption={answers.get('caption')} / LegalNoticeText 저장"
    if guide.kind == "winsvc":
        return "Stop-Service, Set-Service Disabled " + guide.arg
    return ""


def apply_guide(host, guide: Guide, answers: dict) -> tuple[bool, str]:
    """확인된 값을 적용한다. 호출자가 원복 세션을 열지 않았으면 여기서 연다."""
    if journal.current() is not None:
        return _dispatch(host, guide, answers)
    with journal.begin(
        host,
        code=guide.kind or "item",
        title=guide.change,
        kind=guide.kind,
        preview=preview(guide, answers),
        plan=guide.change,
        answers=answers,
    ) as session:
        ok, message = _dispatch(host, guide, answers)
        session.finish(ok, message)
        return ok, message


def _dispatch(host, guide: Guide, answers: dict) -> tuple[bool, str]:
    kind = guide.kind
    if kind == "sshd":
        return _sshd(host, answers.get("value", "no"))
    if kind == "policy":
        return _policy(host, answers)
    if kind == "faillock":
        return _faillock(host, answers.get("value", "5"))
    if kind == "tmout":
        return _tmout(host, answers.get("value", "600"))
    if kind == "hash":
        return _hash(host)
    if kind == "umask":
        return _umask(host, answers.get("value", "022"))
    if kind == "banner":
        return _banner(host, answers.get("value", guide.recommend))
    if kind == "perm":
        return _perm(host, guide.arg)
    if kind == "service":
        return _service(host, guide.arg.split())
    if kind == "webindex":
        return _web_index(host)
    if kind == "webtoken":
        return _web_token(host)
    if kind == "net":
        return _net(host, guide.arg, answers.get("value", guide.recommend))
    if kind == "reg":
        return _reg(host, guide.arg, answers.get("value"))
    if kind == "complexity":
        return _complexity(host)
    if kind == "notice":
        return _notice(host, answers.get("caption", "보안 경고"), answers.get("value", guide.recommend))
    if kind == "winsvc":
        return _winsvc(host, guide.arg.split())
    return False, "이 항목은 자동으로 바꾸지 않습니다."


def _run_root(host, argv: list[str], timeout: int = 40):
    return call_privileged(host, argv, timeout=timeout)


def _number(value: str, label: str) -> tuple[bool, str]:
    if re.fullmatch(r"\d{1,5}", value or ""):
        return True, value
    return False, f"{label} 은 숫자여야 합니다. 입력값: {value}"


def _sshd(host, value: str) -> tuple[bool, str]:
    allowed = {"no", "prohibit-password", "forced-commands-only"}
    if value not in allowed:
        return False, "PermitRootLogin 은 no, prohibit-password, forced-commands-only 중 하나여야 합니다."
    path = "/etc/ssh/sshd_config"
    updated = upsert_key(host.read_file(path) or "", "PermitRootLogin", value)
    ok, message = write_privileged(host, path, updated)
    if not ok:
        return False, message
    test = _run_root(host, ["sshd", "-t"])
    if test.returncode != 0:
        _run_root(host, ["cp", "-a", path + ".sva-bak", path])
        return False, "sshd -t 가 실패해 백업으로 되돌렸습니다.\n" + (test.stderr or test.stdout)
    reload = _run_root(host, ["systemctl", "reload", "sshd"])
    if reload.returncode != 0:
        reload = _run_root(host, ["systemctl", "reload", "ssh"])
    extra = "" if reload.returncode == 0 else "\nsshd reload 는 실패했습니다. 설정을 수동으로 다시 읽어야 합니다."
    journal.note_reload("sshd", "ssh")
    return True, message + "\nPermitRootLogin " + value + extra


def _policy(host, answers: dict) -> tuple[bool, str]:
    for key, label in (("max", "최대 기간"), ("min", "최소 기간"), ("length", "최소 길이")):
        ok, message = _number(str(answers.get(key, "")), label)
        if not ok:
            return False, message
    text = upsert_key(host.read_file("/etc/login.defs") or "", "PASS_MAX_DAYS", answers["max"])
    text = upsert_key(text, "PASS_MIN_DAYS", answers["min"])
    text = upsert_key(text, "PASS_MIN_LEN", answers["length"])
    ok, message = write_privileged(host, "/etc/login.defs", text)
    if not ok:
        return False, message
    quality = host.read_file("/etc/security/pwquality.conf") or ""
    for key, value in (
        ("minlen", answers["length"]),
        ("dcredit", "-1"),
        ("ucredit", "-1"),
        ("lcredit", "-1"),
        ("ocredit", "-1"),
    ):
        quality = upsert_key(quality, key, value, equals=True)
    ok, extra = write_privileged(host, "/etc/security/pwquality.conf", quality)
    if not ok:
        return False, message + "\n" + extra
    return True, message + "\n" + extra + "\n이미 있는 비밀번호는 다음 변경 때 새 규칙을 탑니다."


def _faillock(host, value: str) -> tuple[bool, str]:
    ok, message = _number(value, "잠금 횟수")
    if not ok:
        return False, message
    text = upsert_key(host.read_file("/etc/security/faillock.conf") or "", "deny", value, equals=True)
    text = upsert_key(text, "unlock_time", "600", equals=True)
    ok, saved = write_privileged(host, "/etc/security/faillock.conf", text)
    if not ok:
        return False, saved
    return True, saved + "\npam에 pam_faillock 줄이 없으면 잠금이 아직 동작하지 않습니다. 로그인 차단을 피하려고 pam 파일은 자동으로 고치지 않았습니다."


def _tmout(host, value: str) -> tuple[bool, str]:
    ok, message = _number(value, "초")
    if not ok:
        return False, message
    content = f"TMOUT={value}\nreadonly TMOUT\nexport TMOUT\n"
    return write_privileged(host, "/etc/profile.d/sva-tmout.sh", content)


def _hash(host) -> tuple[bool, str]:
    text = upsert_key(host.read_file("/etc/login.defs") or "", "ENCRYPT_METHOD", "SHA512")
    ok, message = write_privileged(host, "/etc/login.defs", text)
    if not ok:
        return False, message
    return True, message + "\n이미 저장된 해시는 사용자가 비밀번호를 바꿀 때 SHA-512로 바뀝니다."


def _umask(host, value: str) -> tuple[bool, str]:
    if not re.fullmatch(r"0?[0-7]{3}", value or ""):
        return False, "umask 는 022 같은 3자리 또는 4자리 8진수여야 합니다."
    notes = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"):
        current = host.read_file(path)
        if current is None and path != "/etc/profile":
            continue
        updated = upsert_key(current or "", "umask", value)
        ok, message = write_privileged(host, path, updated)
        notes.append(message if ok else path + " 실패: " + message)
        if not ok and path == "/etc/profile":
            return False, notes[-1]
    return True, "\n".join(notes)


def _banner(host, text: str) -> tuple[bool, str]:
    body = (text or "").strip() + "\n"
    if len(body.strip()) < 4:
        return False, "경고 문구가 너무 짧습니다."
    first = write_privileged(host, "/etc/issue", body)
    second = write_privileged(host, "/etc/motd", body)
    if not first[0]:
        return first
    return second[0], first[1] + "\n" + second[1]


def _perm(host, arg: str) -> tuple[bool, str]:
    path, mode, owner = arg.split()
    record, error = journal.probe_perm(host, path)
    if error:
        return False, error
    journal.remember(record, after_mode=mode, after_owner=owner)
    script = f"chown {owner} {path} && chmod {mode} {path}"
    result = _run_root(host, ["bash", "-lc", script])
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "권한 변경 실패").strip()
    return True, f"{path} 소유자 {owner}, 권한 {mode}"


def _service(host, units: list[str]) -> tuple[bool, str]:
    records = []
    for unit in units:
        record, error = journal.probe_service(host, unit)
        if error:
            return False, error
        records.append(record)
    for record in records:
        journal.remember(record, after_active="inactive", after_enabled="disabled")
    notes = []
    ok_count = 0
    for unit in units:
        result = _run_root(host, ["systemctl", "disable", "--now", unit])
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        notes.append(f"{unit}: {result.returncode} {detail[-1] if detail else ''}")
        if result.returncode == 0:
            ok_count += 1
    if ok_count == 0:
        return False, "끈 유닛이 없습니다. 이름이 다르거나 권한이 없을 수 있습니다.\n" + "\n".join(notes)
    return True, "\n".join(notes)


def _replace_file(host, path: str, editor) -> tuple[bool, str]:
    original = host.read_file(path)
    if original is None:
        return False, f"{path} 을 읽지 못했습니다."
    updated = editor(original)
    if updated == original:
        return True, f"{path} 변경 없음"
    return write_privileged(host, path, updated)


def _web_index(host) -> tuple[bool, str]:
    notes = []
    for pattern in (
        "/etc/httpd/conf/httpd.conf",
        "/etc/httpd/conf.d/*.conf",
        "/etc/apache2/apache2.conf",
        "/etc/apache2/sites-enabled/*",
        "/etc/apache2/conf-enabled/*",
    ):
        paths = host.glob(pattern) if "*" in pattern else ([pattern] if host.exists(pattern) else [])
        for path in paths:
            def edit(text, _path=path):
                lines = []
                for line in text.splitlines():
                    if line.lstrip().startswith("#") or not re.search(r"^\s*Options\b", line, re.I):
                        lines.append(line)
                        continue
                    lines.append(re.sub(r"\s*\+?Indexes\b", "", line))
                body = "\n".join(lines)
                if text.endswith("\n"):
                    body += "\n"
                return body

            ok, message = _replace_file(host, path, edit)
            notes.append(message)
            if not ok:
                return False, message
    nginx_dir = first_existing_dir(host, ["/etc/nginx/conf.d"])
    if nginx_dir:
        ok, message = write_privileged(host, nginx_dir + "/sva-autoindex.conf", "autoindex off;\n")
        notes.append(message)
        if not ok:
            return False, message
    notes.append(_reload_web(host))
    return True, "\n".join(notes)


def _web_token(host) -> tuple[bool, str]:
    notes = []
    apache_dir = first_existing_dir(host, ["/etc/httpd/conf.d", "/etc/apache2/conf-enabled", "/etc/apache2/conf.d"])
    if apache_dir:
        ok, message = write_privileged(
            host,
            apache_dir + "/sva-tokens.conf",
            "ServerTokens Prod\nServerSignature Off\n",
        )
        notes.append(message)
        if not ok:
            return False, message
    nginx_dir = first_existing_dir(host, ["/etc/nginx/conf.d"])
    if nginx_dir:
        ok, message = write_privileged(host, nginx_dir + "/sva-tokens.conf", "server_tokens off;\n")
        notes.append(message)
        if not ok:
            return False, message
    if not notes:
        return False, "Apache 또는 Nginx 설정 디렉터리를 찾지 못했습니다."
    notes.append(_reload_web(host))
    return True, "\n".join(notes)


def _reload_web(host) -> str:
    done = []
    active = []
    for unit in ("httpd", "apache2", "nginx"):
        state = host.run(["systemctl", "is-active", unit], timeout=15)
        if state.stdout.strip() != "active":
            continue
        active.append(unit)
        result = _run_root(host, ["systemctl", "reload", unit])
        done.append(f"{unit} reload {result.returncode}")
    if active:
        journal.note_reload(*active)
    return "\n".join(done) or "동작 중인 웹서버가 없어 reload 하지 않았습니다."


def _net(host, switch: str, value: str) -> tuple[bool, str]:
    ok, message = _number(value, switch)
    if not ok:
        return False, message
    record, error = journal.probe_net(host, switch)
    if error:
        return False, error
    journal.remember(record, after=value)
    result = call_privileged(host, ["net", "accounts", f"/{switch}:{value}"], timeout=30)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "net accounts 실패").strip()
    return True, f"net accounts /{switch}:{value}"


def _reg_matches(host, path: str, name: str, kind: str, data: str) -> bool:
    result = host.run(["reg", "query", path, "/v", name], timeout=20)
    if result.returncode != 0:
        return False
    for line in (result.stdout or "").splitlines():
        match = re.search(rf"{re.escape(name)}\s+(REG_\w+)\s+(.*)$", line.strip())
        if not match or match.group(1) != kind:
            continue
        found = match.group(2).strip()
        if kind == "REG_DWORD" and re.fullmatch(r"0x[0-9a-fA-F]+", found):
            found = str(int(found, 16))
        return found == str(data)
    return False


def _reg(host, arg: str, value: str | None) -> tuple[bool, str]:
    path, name, kind, default = arg.split("|", 3)
    data = value or default
    record, error = journal.probe_reg(host, path, name)
    if error:
        return False, error
    journal.remember(record, after_type=kind, after_data=data)
    result = call_privileged(host, ["reg", "add", path, "/v", name, "/t", kind, "/d", data, "/f"], timeout=30)
    if result.returncode != 0 and not _reg_matches(host, path, name, kind, data):
        detail = (result.stderr or result.stdout or "").strip()
        if not detail:
            detail = f"reg add 종료 코드 {result.returncode}"
        return False, detail
    return True, f"{path} {name}={data}"


def _complexity(host) -> tuple[bool, str]:
    record, error = journal.probe_secedit(host, "PasswordComplexity")
    if error:
        return False, error
    journal.remember(record, after="1")
    content = "[Unicode]\nUnicode=yes\n[System Access]\nPasswordComplexity = 1\n"
    fd, path = tempfile.mkstemp(suffix=".inf")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-16") as handle:
            handle.write(content)
        database = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "security", "local.sdb")
        result = call_privileged(
            host,
            ["secedit", "/configure", "/db", database, "/cfg", path, "/areas", "SECURITYPOLICY"],
            timeout=60,
        )
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "secedit 실패").strip()
    return True, "PasswordComplexity = 1"


def _notice(host, caption: str, text: str) -> tuple[bool, str]:
    base = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    caption_record, error = journal.probe_reg(host, base, "LegalNoticeCaption")
    if error:
        return False, error
    text_record, error = journal.probe_reg(host, base, "LegalNoticeText")
    if error:
        return False, error
    journal.remember(caption_record, after_type="REG_SZ", after_data=caption)
    journal.remember(text_record, after_type="REG_SZ", after_data=text)
    first = call_privileged(host, ["reg", "add", base, "/v", "LegalNoticeCaption", "/t", "REG_SZ", "/d", caption, "/f"])
    second = call_privileged(host, ["reg", "add", base, "/v", "LegalNoticeText", "/t", "REG_SZ", "/d", text, "/f"])
    if first.returncode != 0 or second.returncode != 0:
        return False, (first.stderr or second.stderr or "경고 문구 저장 실패").strip()
    return True, "로그온 경고 제목과 본문을 저장했습니다."


def _winsvc(host, names: list[str]) -> tuple[bool, str]:
    records = []
    for name in names:
        record, error = journal.probe_winsvc(host, name)
        if error:
            return False, error
        records.append(record)
    for record in records:
        journal.remember(record, after_state="Stopped", after_start="Disabled")
    notes = []
    ok_count = 0
    for name in names:
        script = (
            f"Stop-Service -Name {name} -Force -ErrorAction SilentlyContinue; "
            f"Set-Service -Name {name} -StartupType Disabled -ErrorAction Stop"
        )
        result = call_privileged(host, ["powershell", "-NoProfile", "-Command", script], timeout=40)
        notes.append(f"{name}: {result.returncode}")
        if result.returncode == 0:
            ok_count += 1
    if ok_count == 0:
        return False, "중지한 서비스가 없습니다.\n" + "\n".join(notes)
    return True, "\n".join(notes)

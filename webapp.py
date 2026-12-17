"""점검, 조치, 원복을 브라우저에서 실행한다.

  pip install -r requirements.txt
  python webapp.py

기본 주소는 http://127.0.0.1:5000 이고, 이 PC에서만 접속됩니다.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for

from sva import journal
from sva.apply import apply_guide, preview, questions
from sva.engine import build_report
from sva.host import LocalHost, SshHost
from sva.guide_cases import case_blocks
from sva.kisa_detail import Guide
from sva.remediate import _guide
from sva.report_html import write_html

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

_CODE_RE = re.compile(r"^(?:WEB|U|W)-\d{2}$")
_JOB_RE = re.compile(r"^[0-9a-f]{16}$")
jobs: dict[str, dict] = {}
lock = threading.Lock()
_pick_lock = threading.Lock()

app.jinja_env.globals["describe"] = journal.describe
app.jinja_env.globals["status_label"] = journal.status_label
app.jinja_env.globals["file_diff"] = journal.file_diff
app.jinja_env.globals["clip"] = lambda text, limit=200: _clip(text, limit)


def _clip(text: str | None, limit: int = 200) -> str:
    rows = (text or "").splitlines()
    if len(rows) <= limit:
        return text or ""
    return "\n".join(rows[:limit]) + f"\n... {len(rows) - limit}줄 생략"


def _csrf() -> str:
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(16)
        session["csrf"] = token
    return token


@app.before_request
def _guard():
    _csrf()
    if request.method == "POST":
        token = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not token or token != session.get("csrf"):
            abort(400)


@app.context_processor
def _inject():
    return {"csrf": session.get("csrf", ""), "can_browse": os.name == "nt"}


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/pick-identity")
def pick_identity():
    """이 PC의 파일 선택 창에서 SSH 개인키 경로를 받는다."""
    if os.name != "nt" or request.remote_addr not in {"127.0.0.1", "::1"}:
        abort(404)
    initial = ""
    if request.is_json:
        initial = str((request.get_json(silent=True) or {}).get("initial") or "")
    if any(char in initial for char in "\r\n\x00"):
        abort(400)
    if not _pick_lock.acquire(blocking=False):
        return jsonify(error="파일 선택 창이 이미 열려 있습니다."), 409
    try:
        path = pick_identity_file(initial)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return jsonify(error=str(exc) or "파일 선택 창을 열지 못했습니다."), 500
    finally:
        _pick_lock.release()
    return jsonify(path=path)


def pick_identity_file(initial: str = "") -> str:
    """윈도우 파일 선택 창을 열고, 고른 파일의 전체 경로를 돌려준다."""
    start = _existing_dir(initial)
    fd, script_path = tempfile.mkstemp(suffix=".ps1")
    os.close(fd)
    try:
        Path(script_path).write_text(_pick_script(), encoding="utf-8-sig")
        env = os.environ.copy()
        env["SVA_PICK_DIR"] = start
        completed = subprocess.run(
            [
                _powershell(),
                "-NoProfile",
                "-STA",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script_path,
            ],
            capture_output=True,
            timeout=300,
            check=False,
            env=env,
        )
    finally:
        try:
            os.remove(script_path)
        except OSError:
            pass
    if completed.returncode != 0:
        detail = _decode_output(completed.stderr) or _decode_output(completed.stdout) or "파일 선택 창을 열지 못했습니다."
        raise OSError(detail.strip())
    text = _decode_output(completed.stdout).strip()
    return text.splitlines()[-1] if text else ""


def _pick_script() -> str:
    return """
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'SSH 개인키 선택'
$dialog.Filter = '개인키 (id_*, *.pem)|id_*;*.pem|모든 파일 (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.DereferenceLinks = $true
$dir = $env:SVA_PICK_DIR
if ($dir -and (Test-Path -LiteralPath $dir -PathType Container)) {
  $dialog.InitialDirectory = $dir
}
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.ShowInTaskbar = $false
try {
  if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.WriteLine($dialog.FileName)
  }
} finally {
  $owner.Dispose()
}
"""


def _existing_dir(initial: str) -> str:
    if not initial:
        return ""
    try:
        path = Path(initial).expanduser()
    except (OSError, ValueError):
        return ""
    if path.is_dir():
        return str(path)
    if path.parent.is_dir():
        return str(path.parent)
    return ""


def _powershell() -> str:
    import shutil

    return shutil.which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _decode_output(raw: bytes | str) -> str:
    if isinstance(raw, str):
        return raw
    for encoding in ("utf-8-sig", "cp949"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


@app.post("/scan")
def start_scan():
    mode = request.form.get("target_mode") or "local"
    os_name = request.form.get("os") or "auto"
    if mode not in {"local", "ssh"} or os_name not in {"auto", "linux", "windows"}:
        abort(400)
    ssh = (request.form.get("ssh") or "").strip() if mode == "ssh" else ""
    identity = (request.form.get("identity") or "").strip()
    if any(char in ssh + identity for char in "\r\n\x00"):
        abort(400)
    try:
        port = int(request.form.get("port") or "22")
    except ValueError:
        flash("SSH 포트는 숫자여야 합니다.")
        return redirect(url_for("index"))
    if not 1 <= port <= 65535:
        flash("SSH 포트는 1부터 65535까지입니다.")
        return redirect(url_for("index"))
    if mode == "ssh" and "@" not in ssh:
        flash("SSH 대상은 user@host 형식입니다.")
        return redirect(url_for("index"))
    if mode == "ssh" and identity and not Path(identity).is_file():
        flash("SSH 개인키 파일을 찾지 못했습니다.")
        return redirect(url_for("index"))
    spec = {"ssh": ssh, "port": port, "identity": identity if mode == "ssh" else "", "os": os_name}
    job_id = secrets.token_hex(8)
    job = {
        "id": job_id,
        "status": "running",
        "spec": spec,
        "index": 0,
        "total": 0,
        "lines": [],
        "error": "",
        "report": None,
        "report_path": "",
        "undos": [],
    }
    with lock:
        _trim_jobs()
        jobs[job_id] = job
    threading.Thread(target=_run_scan, args=(job_id, spec), daemon=True).start()
    return redirect(url_for("scan", job_id=job_id))


@app.get("/job/<job_id>")
def scan(job_id: str):
    job = _job(job_id)
    return render_template("scan.html", job=job)


@app.get("/job/<job_id>/progress")
def progress(job_id: str):
    job = _job(job_id)
    return jsonify(
        status=job["status"],
        index=job["index"],
        total=job["total"],
        lines=list(job["lines"]),
        error=job["error"],
    )


@app.get("/job/<job_id>/report")
def report_file(job_id: str):
    job = _job(job_id)
    path = Path(job.get("report_path") or "")
    if not path.is_file():
        abort(404)
    return send_file(path, mimetype="text/html", as_attachment=False, download_name=path.name)


@app.get("/job/<job_id>/fix/<code>")
def fix_form(job_id: str, code: str):
    job = _job(job_id)
    finding, guide, fields, shown = _fix_context(job, code)
    return render_template(
        "fix.html",
        job=job,
        finding=finding,
        guide=guide,
        fields=fields,
        preview_text=shown,
        case_blocks=case_blocks(code),
    )


@app.post("/job/<job_id>/fix/<code>")
def fix_apply(job_id: str, code: str):
    job = _job(job_id)
    finding, guide, fields, _shown = _fix_context(job, code)
    if finding.status not in {"취약", "수동"} or guide.kind == "없음":
        flash("이 항목은 자동으로 바꾸지 않습니다.")
        return redirect(url_for("fix_form", job_id=job_id, code=code))
    if request.form.get("confirm") != "yes":
        flash("수정 전에 확인 칸을 선택하세요.")
        return redirect(url_for("fix_form", job_id=job_id, code=code))
    answers = {}
    for field in fields:
        raw = (request.form.get(field["key"]) or "").strip()
        answers[field["key"]] = raw or field["recommend"]
    try:
        host = make_host(job["spec"])
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("fix_form", job_id=job_id, code=code))
    command = preview(guide, answers)
    with journal.begin(
        host,
        code=finding.code,
        title=finding.title,
        kind=guide.kind,
        preview=command or guide.change,
        plan=guide.change,
        answers=answers,
    ) as record:
        ok, message = apply_guide(host, guide, answers)
        saved = record.finish(ok, message)
    flash(message if ok else "수정하지 못했습니다. " + message)
    if saved:
        with lock:
            job["undos"].append(saved)
        flash(f"원복 기록 {saved}")
    return redirect(url_for("fix_form", job_id=job_id, code=code))


@app.post("/api/preview")
def api_preview():
    data = request.get_json(silent=True) or {}
    code = str(data.get("code") or "")
    if not _CODE_RE.fullmatch(code):
        abort(400)
    guide = _guide(code)
    answers = data.get("answers") if isinstance(data.get("answers"), dict) else {}
    clean = {str(key): str(value) for key, value in answers.items()}
    return jsonify(preview=preview(guide, clean), change=guide.change)


@app.get("/rollback")
def rollback_list():
    return render_template("rollback.html", entries=journal.list_entries())


@app.get("/rollback/<entry_id>")
def rollback_detail(entry_id: str):
    try:
        entry = journal.load(entry_id)
    except ValueError as exc:
        return render_template("error.html", message=str(exc)), 404
    return render_template(
        "rollback_detail.html",
        entry=entry,
        later=journal.overlaps(entry),
        can_restore=journal.can_restore(entry),
    )


@app.post("/rollback/<entry_id>/restore")
def rollback_restore(entry_id: str):
    if request.form.get("confirm") != "yes":
        flash("되돌리기 전에 확인 칸을 선택하세요.")
        return redirect(url_for("rollback_detail", entry_id=entry_id))
    try:
        entry = journal.load(entry_id)
        host = journal.connect(entry)
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("rollback_detail", entry_id=entry_id))
    ok, message = journal.restore(host, entry_id)
    flash(message if ok else "되돌리지 못했습니다. " + message)
    return redirect(url_for("rollback_detail", entry_id=entry_id))


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.errorhandler(404)
def _missing(_exc):
    return render_template("error.html", message="페이지가 없습니다."), 404


@app.errorhandler(400)
def _bad(_exc):
    if request.path.startswith("/api/"):
        return jsonify(error="요청을 확인하지 못했습니다."), 400
    return render_template("error.html", message="요청을 확인하지 못했습니다."), 400


def make_host(spec: dict):
    if spec.get("ssh"):
        if spec.get("os") == "windows":
            raise ValueError("SSH 점검은 리눅스 대상만 지원합니다.")
        return SshHost(spec["ssh"], port=int(spec.get("port") or 22), identity=spec.get("identity") or None)
    return LocalHost()


def _run_scan(job_id: str, spec: dict) -> None:
    try:
        host = make_host(spec)
        family = None if spec.get("os") == "auto" else spec.get("os")

        def on_item(index: int, total: int, finding) -> None:
            line = f"{finding.status} {finding.code} {finding.title}"
            with lock:
                job = jobs[job_id]
                job["index"] = index
                job["total"] = total
                job["lines"].append(line)
                job["lines"] = job["lines"][-12:]

        report = build_report(host, force_family=family, on_item=on_item)
        path = _default_path(report.hostname)
        write_html(report, path)
        with lock:
            job = jobs[job_id]
            job["report"] = report
            job["report_path"] = str(path)
            job["status"] = "done"
    except Exception as exc:
        with lock:
            job = jobs.get(job_id)
            if job is not None:
                job["status"] = "error"
                job["error"] = str(exc)


def _fix_context(job: dict, code: str):
    if not _CODE_RE.fullmatch(code):
        abort(404)
    if job["status"] != "done" or job.get("report") is None:
        abort(404)
    finding = next((item for item in job["report"].findings if item.code == code), None)
    if finding is None:
        abort(404)
    guide: Guide = _guide(code)
    fields = []
    for key, label, recommend, why in questions(guide):
        fields.append(
            {
                "key": key,
                "label": label,
                "recommend": recommend,
                "why": why,
                "multiline": "\n" in recommend or len(recommend) > 80,
            }
        )
    defaults = {field["key"]: field["recommend"] for field in fields}
    return finding, guide, fields, preview(guide, defaults)


def _job(job_id: str) -> dict:
    if not _JOB_RE.fullmatch(job_id or ""):
        abort(404)
    with lock:
        job = jobs.get(job_id)
    if job is None:
        abort(404)
    return job


def _trim_jobs() -> None:
    if len(jobs) <= 30:
        return
    finished = [key for key, job in jobs.items() if job["status"] != "running"]
    for key in finished[:-10]:
        jobs.pop(key, None)


def _default_path(hostname: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in hostname) or "host"
    return Path("reports") / f"취약점진단_{safe}_{stamp}.html"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="취약점 진단 웹 화면을 이 PC에서 엽니다.")
    parser.add_argument("--host", default="127.0.0.1", help="기본 127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--allow-remote", action="store_true", help="이 PC 밖에서의 접속을 허용합니다. 로그인 화면은 없습니다.")
    args = parser.parse_args(argv)
    if args.host not in {"127.0.0.1", "localhost", "::1"} and not args.allow_remote:
        print("기본은 이 PC에서만 엽니다. 다른 주소는 --allow-remote 가 필요합니다.", file=sys.stderr)
        return 2
    if args.allow_remote:
        print("로그인 없이 점검과 설정 변경이 가능합니다. 신뢰하는 네트워크에서만 여세요.")
    print(f"웹 화면: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

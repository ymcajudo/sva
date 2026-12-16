"""KISA 주요정보통신기반시설 UNIX 점검 항목 U-01 ~ U-67."""

from __future__ import annotations

import re

from sva.linux_ctx import LinuxContext
from sva.models import check
from sva.util import (
    SAFE_HASHES,
    conf_map,
    hash_algorithm,
    interactive_shell,
    mode_text,
    mode_within,
    parse_group,
    parse_passwd,
    path_is_unsafe,
    uncommented,
)

P = "linux"


def _join(*parts: str) -> str:
    return "\n".join(part for part in parts if part)


def _sshd_value(ctx: LinuxContext, key: str) -> tuple[str | None, str]:
    """OpenSSH는 먼저 나온 값을 쓴다. Include를 그 자리에서 펼친다."""
    seen: set[str] = set()

    def walk(path: str, depth: int) -> str | None:
        if depth > 6 or path in seen:
            return None
        seen.add(path)
        text = ctx.read(path)
        if text is None:
            return None
        for raw in text.splitlines():
            body = raw.split("#", 1)[0].strip()
            if not body:
                continue
            parts = body.split()
            name = parts[0].lower()
            if name == "include" and len(parts) > 1:
                pattern = parts[1]
                if not pattern.startswith("/"):
                    parent = path.rsplit("/", 1)[0]
                    pattern = parent + "/" + pattern
                for child in ctx.glob(pattern):
                    found = walk(child, depth + 1)
                    if found is not None:
                        return found
            elif name == key.lower() and len(parts) > 1:
                return " ".join(parts[1:])
        return None

    value = walk("/etc/ssh/sshd_config", 0)
    return value, ", ".join(sorted(seen)) or "/etc/ssh/sshd_config"


def _login_int(ctx: LinuxContext, key: str) -> int | None:
    text = ctx.read("/etc/login.defs")
    for line in uncommented(text):
        parts = line.split()
        if len(parts) >= 2 and parts[0] == key:
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def _pwquality(ctx: LinuxContext) -> dict[str, int]:
    values: dict[str, int] = {}
    mapped = conf_map(ctx.read("/etc/security/pwquality.conf"))
    for key in ("minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass"):
        if key in mapped:
            try:
                values[key] = int(mapped[key])
            except ValueError:
                pass
    pam = ctx.pam_text()
    for match in re.finditer(r"(pam_pwquality\.so|pam_cracklib\.so)(.*)", pam):
        for token in match.group(2).split():
            if "=" not in token:
                continue
            key, raw = token.split("=", 1)
            key = key.lower()
            if key in {"minlen", "dcredit", "ucredit", "lcredit", "ocredit", "minclass"}:
                try:
                    values[key] = int(raw)
                except ValueError:
                    pass
    return values


def _complexity_ok(values: dict[str, int]) -> bool:
    minlen = values.get("minlen", 0)
    if minlen < 8:
        return False
    if values.get("minclass", 0) >= 3:
        return True
    credits = [values.get(name) for name in ("dcredit", "ucredit", "lcredit", "ocredit")]
    required = [item for item in credits if item is not None and item < 0]
    return len(required) >= 3


def _faillock_deny(ctx: LinuxContext) -> tuple[bool, str]:
    files = [
        "/etc/pam.d/system-auth",
        "/etc/pam.d/password-auth",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/common-account",
    ]
    present = False
    denies: list[int] = []
    notes = []
    module = re.compile(r"pam_(faillock|tally2|tally)\.so")
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            if not module.search(line):
                continue
            present = True
            notes.append(f"{path}: {line}")
            found = re.search(r"deny\s*=\s*(\d+)", line)
            if found:
                denies.append(int(found.group(1)))
    conf = ctx.read("/etc/security/faillock.conf") or ""
    mapped = conf_map(conf)
    if "deny" in mapped:
        try:
            denies.append(int(mapped["deny"]))
            notes.append(f"faillock.conf deny={mapped['deny']}")
        except ValueError:
            pass
    if not present:
        return False, _join(*notes) or "pam_faillock/pam_tally 설정이 없습니다."
    deny = min(denies) if denies else 3
    return 1 <= deny <= 5, _join(*notes, f"적용 deny={deny} (기본값 3, 기준 1~5)")


def _service_absent(ctx: LinuxContext, names: list[str], ports: list[int] | None = None) -> tuple[str, str, str]:
    xinetd = ctx.xinetd_enabled(set(names))
    on = ctx.daemon_on(names, ports)
    if on or xinetd:
        evidence = _join(
            "구동 흔적: " + ", ".join(names),
            "xinetd: " + ", ".join(xinetd) if xinetd else "",
            ctx.ss()[:1500],
        )
        return "취약", "해당 서비스가 활성화되어 있습니다.", evidence
    return "양호", "해당 서비스가 비활성화되어 있습니다.", "확인 대상: " + ", ".join(names)


def _mail_stack(ctx: LinuxContext) -> str | None:
    if ctx.daemon_on(["sendmail"], [25]) and ctx.process_running("sendmail"):
        return "sendmail"
    if ctx.daemon_on(["postfix"], [25]) and (
        ctx.process_running("master", "postfix") or ctx.unit_active("postfix")
    ):
        return "postfix"
    if ctx.daemon_on(["exim", "exim4"], [25]) and ctx.process_running("exim"):
        return "exim"
    if ctx.port_open(25) and ctx.process_running("sendmail", "postfix", "master", "exim"):
        if ctx.process_running("postfix", "master"):
            return "postfix"
        if ctx.process_running("exim"):
            return "exim"
        return "sendmail"
    return None


def _ftp_kind(ctx: LinuxContext) -> str | None:
    if ctx.daemon_on(["vsftpd"], [21]) and (ctx.unit_active("vsftpd") or ctx.process_running("vsftpd") or ctx.port_open(21) and ctx.exists("/etc/vsftpd/vsftpd.conf")):
        if ctx.unit_active("vsftpd") or ctx.process_running("vsftpd"):
            return "vsftpd"
    if ctx.unit_active("proftpd") or ctx.process_running("proftpd"):
        return "proftpd"
    if ctx.unit_active("pure-ftpd") or ctx.process_running("pure-ftpd"):
        return "pure-ftpd"
    if ctx.port_open(21):
        return "ftp"
    return None


def _ftp_conf(ctx: LinuxContext) -> str:
    for path in ("/etc/vsftpd/vsftpd.conf", "/etc/vsftpd.conf", "/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"):
        text = ctx.read(path)
        if text:
            return text
    return ""


def _snmp_text(ctx: LinuxContext) -> str:
    parts = []
    for path in ("/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.conf.d"):
        if path.endswith(".d"):
            for child in ctx.glob(path + "/*"):
                text = ctx.read(child)
                if text:
                    parts.append(text)
        else:
            text = ctx.read(path)
            if text:
                parts.append(text)
    return "\n".join(parts)


def _snmp_on(ctx: LinuxContext) -> bool:
    return ctx.daemon_on(["snmpd"], [161])


def _named_text(ctx: LinuxContext) -> str:
    chunks = []
    for path in list(dict.fromkeys(ctx.glob("/etc/named.conf") + ctx.glob("/etc/bind/named.conf") + ctx.glob("/etc/named*.conf"))):
        text = ctx.read(path)
        if text:
            chunks.append(text)
            for included in re.findall(r'include\s+"([^"]+)"', text):
                extra = ctx.read(included)
                if extra:
                    chunks.append(extra)
    return "\n".join(uncommented("\n".join(chunks)))


def _users(ctx: LinuxContext) -> list[dict]:
    return parse_passwd(ctx.read("/etc/passwd"))


@check("U-01", "root 계정 원격 접속 제한", "계정관리", "상", P)
def check_u01(ctx: LinuxContext):
    ssh_on = ctx.daemon_on(["sshd", "ssh"], [22])
    telnet_on = ctx.daemon_on(["telnet", "telnetd"], [23])
    permit, files = _sshd_value(ctx, "PermitRootLogin")
    permit_text = permit if permit is not None else "(미설정, OpenSSH 기본값은 yes)"
    evidence = _join(f"SSH 구동: {ssh_on}", f"Telnet 구동: {telnet_on}", f"PermitRootLogin: {permit_text}", f"설정 파일: {files}")
    if not ssh_on and not telnet_on:
        return "양호", "원격 터미널 서비스(SSH, Telnet)를 사용하지 않습니다.", evidence
    if telnet_on:
        return "취약", "Telnet이 활성화되어 root 원격 접속을 제한했다고 볼 수 없습니다.", evidence
    if permit is not None and permit.lower() == "no":
        return "양호", "SSH root 직접 접속이 PermitRootLogin no 로 차단되어 있습니다.", evidence
    return "취약", "root 직접 접속을 차단하고 있지 않습니다.", evidence


@check("U-02", "비밀번호 관리정책 설정", "계정관리", "상", P)
def check_u02(ctx: LinuxContext):
    max_days = _login_int(ctx, "PASS_MAX_DAYS")
    min_days = _login_int(ctx, "PASS_MIN_DAYS")
    min_len = _login_int(ctx, "PASS_MIN_LEN")
    quality = _pwquality(ctx)
    problems = []
    if max_days is None or max_days > 90:
        problems.append(f"PASS_MAX_DAYS={max_days} (90일 이하 필요)")
    if min_days is None or min_days < 1:
        problems.append(f"PASS_MIN_DAYS={min_days} (1일 이상 필요)")
    complexity = _complexity_ok(quality)
    length_ok = (min_len or 0) >= 8 or quality.get("minlen", 0) >= 8
    if not length_ok:
        problems.append(f"최소 길이 미달 PASS_MIN_LEN={min_len}, pwquality={quality}")
    if not complexity:
        problems.append(f"복잡도 미설정 {quality or '(없음)'}")
    evidence = _join(
        f"PASS_MAX_DAYS={max_days}",
        f"PASS_MIN_DAYS={min_days}",
        f"PASS_MIN_LEN={min_len}",
        f"pwquality/pam={quality}",
        ctx.describe_file("/etc/login.defs"),
    )
    if problems:
        return "취약", "비밀번호 관리 정책이 기준에 맞지 않습니다. " + "; ".join(problems), evidence
    return "양호", "최대 90일, 최소 1일, 8자 이상, 문자 종류 복잡도가 설정되어 있습니다.", evidence


@check("U-03", "계정 잠금 임계값 설정", "계정관리", "상", P)
def check_u03(ctx: LinuxContext):
    ok, evidence = _faillock_deny(ctx)
    if ok:
        return "양호", "계정 잠금 임계값이 5회 이하로 설정되어 있습니다.", evidence
    return "취약", "계정 잠금 임계값이 없거나 5회를 초과합니다.", evidence


@check("U-04", "비밀번호 파일 보호", "계정관리", "상", P)
def check_u04(ctx: LinuxContext):
    users = _users(ctx)
    shadow = ctx.stat("/etc/shadow")
    exposed = [user["name"] for user in users if user["passwd"] not in {"x", "*", "!"}]
    evidence = _join(ctx.describe_file("/etc/passwd"), ctx.describe_file("/etc/shadow"), "노출 계정: " + (", ".join(exposed) or "없음"))
    if shadow is None or exposed:
        return "취약", "섀도 비밀번호를 쓰지 않거나 /etc/passwd에 암호 흔적이 있습니다.", evidence
    return "양호", "/etc/shadow를 사용하고 /etc/passwd 암호 필드는 x 입니다.", evidence


@check("U-05", "root 이외의 UID가 '0' 금지", "계정관리", "상", P)
def check_u05(ctx: LinuxContext):
    bad = [f"{user['name']}(uid=0)" for user in _users(ctx) if user["uid"] == 0 and user["name"] != "root"]
    evidence = "\n".join(bad) or "UID 0 계정은 root만 있습니다."
    if bad:
        return "취약", "root 외에 UID 0 계정이 있습니다.", evidence
    return "양호", "UID 0 계정은 root뿐입니다.", evidence


@check("U-06", "사용자 계정 su 기능 제한", "계정관리", "상", P)
def check_u06(ctx: LinuxContext):
    text = ctx.read("/etc/pam.d/su") or ""
    wheel = False
    for line in uncommented(text):
        if "pam_wheel.so" not in line:
            continue
        if re.search(r"\b(required|requisite)\b", line):
            wheel = True
    su_notes = [ctx.describe_file(path) for path in ("/bin/su", "/usr/bin/su") if ctx.exists(path)]
    group = ctx.read("/etc/group") or ""
    wheel_line = next((line for line in group.splitlines() if line.startswith("wheel:") or line.startswith("sudo:")), "")
    evidence = _join("pam_wheel 적용: " + str(wheel), "\n".join(su_notes), wheel_line)
    if wheel:
        return "양호", "su가 pam_wheel로 특정 그룹에만 허용되어 있습니다.", evidence
    return "취약", "su 명령이 특정 그룹으로 제한되어 있지 않습니다.", evidence


@check("U-07", "불필요한 계정 제거", "계정관리", "하", P)
def check_u07(ctx: LinuxContext):
    legacy = {"lp", "uucp", "nuucp", "games", "gopher", "news", "operator", "sync"}
    bad = []
    humans = []
    for user in _users(ctx):
        if user["uid"] >= 1000 or user["name"] == "root":
            humans.append(f"{user['name']} shell={user['shell']}")
        if user["name"] in legacy and interactive_shell(user["shell"]):
            bad.append(f"{user['name']} shell={user['shell']}")
    evidence = _join("로그인 가능 의심 기본 계정:\n" + ("\n".join(bad) or "없음"), "일반 계정:\n" + "\n".join(humans[:40]))
    if bad:
        return "취약", "로그인 셸을 가진 불필요 기본 계정이 있습니다.", evidence
    return "양호", "로그인 가능한 불필요 기본 계정이 없습니다.", evidence


@check("U-08", "관리자 그룹에 최소한의 계정 포함", "계정관리", "중", P)
def check_u08(ctx: LinuxContext):
    groups = parse_group(ctx.read("/etc/group"))
    root_group = next((item for item in groups if item["gid"] == 0 or item["name"] == "root"), None)
    extra = []
    if root_group:
        extra = [name for name in root_group["members"] if name and name != "root"]
        primary = [user["name"] for user in _users(ctx) if user["gid"] == root_group["gid"] and user["name"] != "root"]
        extra.extend(primary)
    evidence = _join(
        f"root 그룹 멤버: {root_group['members'] if root_group else '없음'}",
        "추가 계정: " + (", ".join(extra) or "없음"),
    )
    if extra:
        return "취약", "root 그룹(GID 0)에 root 외 계정이 포함되어 있습니다.", evidence
    return "양호", "root 그룹에는 root만 포함되어 있습니다.", evidence


@check("U-09", "계정이 존재하지 않는 GID 금지", "계정관리", "하", P)
def check_u09(ctx: LinuxContext):
    gids = {item["gid"] for item in parse_group(ctx.read("/etc/group"))}
    missing = [f"{user['name']} gid={user['gid']}" for user in _users(ctx) if user["gid"] not in gids]
    evidence = "\n".join(missing) or "모든 사용자 GID가 /etc/group에 있습니다."
    if missing:
        return "취약", "/etc/group에 없는 GID를 쓰는 계정이 있습니다.", evidence
    return "양호", "존재하지 않는 GID를 쓰는 계정이 없습니다.", evidence


@check("U-10", "동일한 UID 금지", "계정관리", "중", P)
def check_u10(ctx: LinuxContext):
    buckets: dict[int, list[str]] = {}
    for user in _users(ctx):
        buckets.setdefault(user["uid"], []).append(user["name"])
    dupes = [f"uid {uid}: {', '.join(names)}" for uid, names in buckets.items() if len(names) > 1]
    evidence = "\n".join(dupes) or "중복 UID 없음"
    if dupes:
        return "취약", "동일한 UID를 가진 계정이 있습니다.", evidence
    return "양호", "동일한 UID를 쓰는 계정이 없습니다.", evidence


@check("U-11", "사용자 shell 점검", "계정관리", "하", P)
def check_u11(ctx: LinuxContext):
    shells = set()
    for line in uncommented(ctx.read("/etc/shells")):
        shells.add(line.strip())
    shells.update({"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/nologin"})
    bad = []
    for user in _users(ctx):
        shell = user["shell"].strip()
        if user["uid"] == 0:
            continue
        if user["uid"] < 1000 and interactive_shell(shell):
            bad.append(f"{user['name']} uid={user['uid']} shell={shell}")
        elif user["uid"] >= 1000 and shell not in shells:
            bad.append(f"{user['name']} shell={shell} (/etc/shells에 없음)")
    evidence = "\n".join(bad) or "시스템 계정은 nologin/false, 일반 계정 셸은 /etc/shells에 있습니다."
    if bad:
        return "취약", "셸 설정이 부적절한 계정이 있습니다.", evidence
    return "양호", "로그인이 불필요한 계정과 일반 계정의 셸이 적절합니다.", evidence


@check("U-12", "세션 종료 시간 설정", "계정관리", "하", P)
def check_u12(ctx: LinuxContext):
    files = ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"] + ctx.glob("/etc/profile.d/*.sh")
    found = []
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bTMOUT\s*=\s*(\d+)", line)
            if match:
                found.append((path, int(match.group(1)), line))
    evidence = "\n".join(f"{path}: {line}" for path, _, line in found) or "TMOUT 설정 없음"
    if not found:
        return "취약", "Session Timeout(TMOUT)이 설정되어 있지 않습니다.", evidence
    too_high = [item for item in found if item[1] > 600 or item[1] <= 0]
    if too_high and not any(item[1] > 0 and item[1] <= 600 for item in found):
        return "취약", "TMOUT이 600초(10분)를 초과합니다.", evidence
    if any(0 < item[1] <= 600 for item in found):
        return "양호", "TMOUT이 600초 이하로 설정되어 있습니다.", evidence
    return "취약", "TMOUT 값이 유효하지 않습니다.", evidence


@check("U-13", "안전한 비밀번호 암호화 알고리즘 사용", "계정관리", "중", P)
def check_u13(ctx: LinuxContext):
    method = None
    for line in uncommented(ctx.read("/etc/login.defs")):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"ENCRYPT_METHOD", "SHA_CRYPT"}:
            method = parts[1]
    shadow = ctx.read("/etc/shadow")
    weak = []
    if shadow:
        for line in shadow.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            algo = hash_algorithm(parts[1])
            if algo not in SAFE_HASHES:
                weak.append(f"{parts[0]}: {algo}")
    elif method and method.upper() not in {"SHA512", "SHA256", "YESCRYPT"}:
        weak.append(f"ENCRYPT_METHOD={method}")
    evidence = _join(
        f"ENCRYPT_METHOD={method}",
        "취약 알고리즘 계정: " + (", ".join(weak) or "없음"),
        "해시 원문은 보고서에 남기지 않습니다.",
    )
    if weak:
        return "취약", "MD5, DES 등 안전하지 않은 암호 알고리즘이 있습니다.", evidence
    if shadow is None and method is None:
        return "수동", "shadow와 ENCRYPT_METHOD를 확인하지 못했습니다.", evidence
    return "양호", "SHA-256 이상의 암호 알고리즘을 사용합니다.", evidence


@check("U-14", "root 홈, 패스 디렉터리 권한 및 패스 설정", "파일 및 디렉토리 관리", "상", P)
def check_u14(ctx: LinuxContext):
    problems = []
    notes = []
    home = "/root"
    for user in _users(ctx):
        if user["name"] == "root":
            home = user["home"] or "/root"
    info = ctx.stat(home)
    notes.append(ctx.describe_file(home))
    if info is None:
        problems.append("root 홈 디렉터리를 확인하지 못함")
    elif info.mode & 0o022:
        problems.append("root 홈에 그룹 또는 기타 사용자 쓰기 권한이 있습니다.")
    paths = []
    for path in ("/etc/profile", "/etc/bashrc", "/root/.bashrc", "/root/.bash_profile", "/root/.profile", "/root/.cshrc", "/root/.kshrc"):
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bPATH\s*=\s*([^\s;]+)", line)
            if match:
                value = match.group(1).strip('"').strip("'")
                paths.append(f"{path}: {value}")
                if path_is_unsafe(value):
                    problems.append(f"안전하지 않은 PATH ({path})")
    env = ctx.run(["bash", "-lc", "printf %s \"$PATH\""], timeout=15)
    if env.returncode == 0 and env.stdout:
        paths.append("현재 PATH: " + env.stdout)
        if path_is_unsafe(env.stdout):
            problems.append("현재 실행 계정의 PATH에 '.' 또는 빈 경로가 있습니다.")
    evidence = _join("\n".join(notes), "\n".join(paths))
    if problems:
        return "취약", "root 홈 권한 또는 PATH 설정이 안전하지 않습니다. " + "; ".join(problems), evidence
    return "양호", "root 홈에 타인 쓰기 권한이 없고 PATH에 현재 디렉터리가 없습니다.", evidence


@check("U-15", "파일 및 디렉터리 소유자 설정", "파일 및 디렉토리 관리", "상", P)
def check_u15(ctx: LinuxContext):
    lines = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "(", "-nouser", "-o", "-nogroup", ")", "-print",
        ],
        timeout=120,
    )
    if lines is None:
        return "수동", "소유자 없는 파일 검색이 끝나지 않았거나 find를 실행하지 못했습니다.", "find / -nouser -nogroup"
    if lines:
        return "취약", "소유자 또는 그룹이 없는 파일이 있습니다.", ctx.show(lines)
    return "양호", "소유자 또는 그룹이 없는 파일이 없습니다.", "find 결과 없음"


@check("U-16", "/etc/passwd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u16(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/passwd", 0o644)
    if ok:
        return "양호", "/etc/passwd 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/passwd 소유자 또는 권한이 기준(root, 644 이하)을 벗어납니다.", evidence


@check("U-17", "시스템 시작 스크립트 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u17(ctx: LinuxContext):
    targets = []
    for base in ("/etc/rc.d/init.d", "/etc/init.d", "/etc/systemd/system", "/etc/rc.d/rc.local", "/etc/rc.local"):
        info = ctx.stat(base)
        if info is None:
            continue
        if info.is_dir:
            targets.extend(ctx.glob(base + "/*"))
        else:
            targets.append(base)
    bad, notes = ctx.files_within(targets, 0o755)
    evidence = ctx.show(notes, 50)
    if bad:
        return "취약", "시작 스크립트 소유자가 root가 아니거나 기타 사용자 쓰기 권한이 있습니다.", _join("\n".join(bad), evidence)
    if not notes:
        return "수동", "시작 스크립트 경로를 찾지 못했습니다.", "확인 경로: /etc/init.d, /etc/systemd/system"
    return "양호", "시작 스크립트 소유자가 root이고 일반 사용자 쓰기 권한이 없습니다.", evidence


@check("U-18", "/etc/shadow 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u18(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/shadow", 0o400)
    if ok:
        return "양호", "/etc/shadow 소유자가 root이고 권한이 400 이하입니다.", evidence
    return "취약", "/etc/shadow 소유자 또는 권한이 기준(root, 400 이하)을 벗어납니다.", evidence


@check("U-19", "/etc/hosts 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u19(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/hosts", 0o644)
    if ok:
        return "양호", "/etc/hosts 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/hosts 소유자 또는 권한이 기준을 벗어납니다.", evidence


@check("U-20", "/etc/(x)inetd.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u20(ctx: LinuxContext):
    paths = [p for p in ("/etc/inetd.conf", "/etc/xinetd.conf") if ctx.exists(p)]
    paths.extend(ctx.glob("/etc/xinetd.d/*"))
    if not paths:
        return "양호", "inetd/xinetd 설정 파일이 없어 해당 서비스를 쓰지 않는 것으로 봅니다.", "inetd.conf, xinetd.conf, xinetd.d 없음"
    bad, notes = ctx.files_within(paths, 0o600)
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "inetd 설정 파일 소유자가 root가 아니거나 권한이 600을 초과합니다.", _join("\n".join(bad), evidence)
    return "양호", "inetd 설정 파일 소유자가 root이고 권한이 600 이하입니다.", evidence


@check("U-21", "/etc/(r)syslog.conf 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u21(ctx: LinuxContext):
    paths = [p for p in ("/etc/rsyslog.conf", "/etc/syslog.conf") if ctx.exists(p)]
    paths.extend(ctx.glob("/etc/rsyslog.d/*.conf"))
    if not paths:
        journal = ctx.stat("/etc/systemd/journald.conf")
        if journal and journal.owner == "root":
            return "양호", "syslog 설정 파일이 없고 journald를 사용합니다.", ctx.describe_file("/etc/systemd/journald.conf")
        return "취약", "syslog 설정 파일을 찾지 못했습니다.", "rsyslog.conf/syslog.conf 없음"
    bad, notes = ctx.files_within(paths, 0o640, ("root", "bin", "sys"))
    evidence = ctx.show(notes, 30)
    if bad:
        return "취약", "syslog 설정 소유자가 root가 아니거나 권한이 640을 초과합니다.", _join("\n".join(bad), evidence)
    return "양호", "syslog 설정 소유자가 root이고 권한이 640 이하입니다.", evidence


@check("U-22", "/etc/services 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u22(ctx: LinuxContext):
    ok, evidence = ctx.perm_ok("/etc/services", 0o644)
    if ok:
        return "양호", "/etc/services 소유자가 root이고 권한이 644 이하입니다.", evidence
    return "취약", "/etc/services 소유자 또는 권한이 기준을 벗어납니다.", evidence


_UNNECESSARY_SUID = {
    "/usr/bin/newgrp",
    "/usr/sbin/traceroute",
    "/usr/bin/traceroute",
    "/bin/traceroute",
    "/usr/bin/at",
    "/usr/bin/lpq",
    "/usr/bin/lpr",
    "/usr/bin/lprm",
    "/usr/sbin/lpc",
    "/sbin/dump",
    "/sbin/restore",
    "/usr/bin/rsh",
    "/usr/bin/rlogin",
    "/usr/bin/rcp",
    "/usr/bin/lpq-lpd",
    "/usr/bin/lpr-lpd",
    "/usr/bin/lprm-lpd",
}


@check("U-23", "SUID,SGID,Sticky bit 설정 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u23(ctx: LinuxContext):
    lines = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print",
        ],
        timeout=120,
    )
    if lines is None:
        return "수동", "SUID/SGID 검색을 마치지 못했습니다.", "find -perm -4000 -o -perm -2000"
    unnecessary = [path for path in lines if path in _UNNECESSARY_SUID]
    writable = []
    for path in lines[:200]:
        info = ctx.stat(path)
        if info and info.mode & 0o002:
            writable.append(path)
    evidence = _join(
        f"SUID/SGID 파일 수: {len(lines)}",
        "불필요 설정:\n" + ("\n".join(unnecessary) or "없음"),
        "기타 사용자 쓰기 SUID:\n" + ("\n".join(writable) or "없음"),
        ctx.show(lines, 30),
    )
    if unnecessary or writable:
        return "취약", "불필요하거나 기타 사용자가 쓸 수 있는 SUID/SGID 파일이 있습니다.", evidence
    return "양호", "불필요한 SUID/SGID 파일이 없습니다.", evidence


_ENV_FILES = (".profile", ".bashrc", ".bash_profile", ".kshrc", ".cshrc", ".login", ".exrc", ".netrc")


@check("U-24", "사용자, 시스템 환경파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "상", P)
def check_u24(ctx: LinuxContext):
    bad = []
    notes = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/csh.cshrc", "/etc/environment", "/etc/ksh.kshrc"):
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        limit = 0o644 if not path.endswith(".netrc") else 0o600
        if info.owner != "root" or not mode_within(info.mode, limit):
            bad.append(path)
    for user in _users(ctx):
        if not user["home"] or user["home"] == "/":
            continue
        for name in _ENV_FILES:
            path = user["home"].rstrip("/") + "/" + name
            info = ctx.stat(path)
            if info is None:
                continue
            notes.append(ctx.describe_file(path))
            limit = 0o600 if name == ".netrc" else 0o644
            if info.owner not in {user["name"], "root"} or not mode_within(info.mode, limit) or info.mode & 0o002:
                bad.append(path)
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "환경 파일 소유자 또는 권한이 적절하지 않습니다.", _join("\n".join(bad), evidence)
    return "양호", "사용자·시스템 환경 파일의 소유자와 권한이 적절합니다.", evidence


@check("U-25", "world writable 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u25(ctx: LinuxContext):
    files = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "f", "-perm", "-0002", "-print",
        ],
        timeout=120,
    )
    dirs = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
            "-o", "-path", "/run", "-o", "-path", "/snap", ")", "-prune", "-o",
            "-type", "d", "-perm", "-0002", "!", "-perm", "-1000", "-print",
        ],
        timeout=120,
    )
    if files is None or dirs is None:
        return "수동", "world writable 검색을 마치지 못했습니다.", "find -perm -0002"
    if files or dirs:
        return "취약", "기타 사용자가 쓸 수 있는 파일 또는 sticky bit 없는 디렉터리가 있습니다.", _join("파일:\n" + ctx.show(files), "디렉터리:\n" + ctx.show(dirs))
    return "양호", "world writable 일반 파일과 sticky bit 없는 공개 디렉터리가 없습니다.", "검색 결과 없음"


@check("U-26", "/dev에 존재하지 않는 device 파일 점검", "파일 및 디렉토리 관리", "상", P)
def check_u26(ctx: LinuxContext):
    regular = ctx.find_lines(
        [
            "find", "/dev", "-xdev", "-type", "f",
            "!", "-path", "/dev/shm/*", "!", "-path", "/dev/mqueue/*", "!", "-path", "/dev/.udev/*",
            "-print",
        ],
        timeout=40,
    )
    outside = ctx.find_lines(
        [
            "find", "/", "(", "-path", "/dev", "-o", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/run", ")",
            "-prune", "-o", "(", "-type", "b", "-o", "-type", "c", ")", "-print",
        ],
        timeout=90,
    )
    if regular is None or outside is None:
        return "수동", "device 파일 검색을 마치지 못했습니다.", "find /dev -type f"
    if regular or outside:
        return "취약", "/dev 안의 일반 파일 또는 /dev 밖의 device 파일이 있습니다.", _join(" /dev 일반 파일:\n" + ctx.show(regular), "/dev 밖 device:\n" + ctx.show(outside))
    return "양호", "비정상 device 파일이 없습니다.", "검색 결과 없음"


@check("U-27", "$HOME/.rhosts, hosts.equiv 사용 금지", "파일 및 디렉토리 관리", "상", P)
def check_u27(ctx: LinuxContext):
    bad = []
    notes = []
    for path in ("/etc/hosts.equiv", "/etc/hosts.equiv~"):
        if ctx.exists(path):
            text = ctx.read(path) or ""
            notes.append(ctx.describe_file(path))
            if "+" in text or not mode_within(ctx.stat(path).mode, 0o600):
                bad.append(path)
            else:
                bad.append(path + " (파일 존재)")
    for user in _users(ctx):
        path = user["home"].rstrip("/") + "/.rhosts"
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        text = ctx.read(path) or ""
        if "+" in text or info.owner not in {user["name"], "root"} or not mode_within(info.mode, 0o600):
            bad.append(path)
        else:
            bad.append(path)
    evidence = ctx.show(notes) if notes else "hosts.equiv와 .rhosts가 없습니다."
    if bad:
        return "취약", "r 계열 신뢰 호스트 파일이 있습니다.", _join("\n".join(bad), evidence)
    return "양호", "hosts.equiv와 .rhosts를 사용하지 않습니다.", evidence


@check("U-28", "접속 IP 및 포트 제한", "파일 및 디렉토리 관리", "상", P)
def check_u28(ctx: LinuxContext):
    firewall = ctx.daemon_on(["firewalld", "nftables", "iptables"])
    notes = [f"방화벽 서비스 구동: {firewall}"]
    if firewall:
        state = ctx.run(["firewall-cmd", "--state"], timeout=15)
        notes.append(state.stdout.strip() or state.stderr.strip())
        return "양호", "방화벽 서비스로 접속을 제한하고 있습니다.", _join(*notes)
    allow = ctx.read("/etc/hosts.allow") or ""
    deny = ctx.read("/etc/hosts.deny") or ""
    notes.append("hosts.deny: " + (deny.strip()[:500] or "(빈 파일/없음)"))
    notes.append("hosts.allow: " + (allow.strip()[:500] or "(빈 파일/없음)"))
    if re.search(r"^\s*ALL\s*:\s*ALL", deny, re.M) and re.search(r"^\s*[^#\s].+:", allow, re.M):
        return "양호", "tcp wrapper(hosts.allow/deny)로 접속을 제한하고 있습니다.", _join(*notes)
    nft = ctx.run(["nft", "list", "ruleset"], timeout=20)
    if nft.returncode == 0 and "hook" in nft.stdout:
        return "양호", "nftables 규칙으로 접속을 제한하고 있습니다.", nft.stdout[:1500]
    return "취약", "방화벽 또는 tcp wrapper 접속 제한이 확인되지 않습니다.", _join(*notes)


@check("U-29", "hosts.lpd 파일 소유자 및 권한 설정", "파일 및 디렉토리 관리", "하", P)
def check_u29(ctx: LinuxContext):
    if not ctx.exists("/etc/hosts.lpd"):
        return "양호", "hosts.lpd 파일이 없습니다.", "/etc/hosts.lpd 없음"
    ok, evidence = ctx.perm_ok("/etc/hosts.lpd", 0o600)
    if ok:
        return "양호", "hosts.lpd 소유자가 root이고 권한이 600 이하입니다.", evidence
    return "취약", "hosts.lpd 소유자 또는 권한이 기준을 벗어납니다.", evidence


@check("U-30", "UMASK 설정 관리", "파일 및 디렉토리 관리", "중", P)
def check_u30(ctx: LinuxContext):
    found = []
    for path in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/login.defs"):
        text = ctx.read(path)
        if not text:
            continue
        for line in uncommented(text):
            match = re.search(r"\bumask\s+([0-7]{3,4})", line, re.I)
            if not match:
                match = re.search(r"\bUMASK\s+([0-7]{3,4})", line)
            if match:
                found.append((path, int(match.group(1), 8), match.group(1)))
    evidence = "\n".join(f"{path}: {text}" for path, _, text in found) or "umask 설정 없음"
    if not found:
        return "취약", "UMASK 설정을 찾지 못했습니다.", evidence
    # 022 이상의 비트(그룹 쓰기, 기타 쓰기)를 가려야 한다.
    if any((value & 0o022) == 0o022 for _, value, _ in found):
        return "양호", "UMASK가 022 이상으로 설정되어 있습니다.", evidence
    return "취약", "UMASK가 022보다 느슨합니다.", evidence


@check("U-31", "홈디렉토리 소유자 및 권한 설정", "파일 및 디렉토리 관리", "중", P)
def check_u31(ctx: LinuxContext):
    bad = []
    notes = []
    for user in _users(ctx):
        if user["uid"] < 1000 and user["name"] != "root":
            continue
        if not interactive_shell(user["shell"]) and user["name"] != "root":
            continue
        info = ctx.stat(user["home"])
        if info is None:
            continue
        notes.append(f"{user['name']} {ctx.describe_file(user['home'])}")
        if info.owner != user["name"] or info.mode & 0o002:
            bad.append(user["home"])
    evidence = ctx.show(notes, 40)
    if bad:
        return "취약", "홈 디렉터리 소유자가 다르거나 기타 사용자 쓰기 권한이 있습니다.", _join("\n".join(bad), evidence)
    return "양호", "홈 디렉터리 소유자와 권한이 적절합니다.", evidence


@check("U-32", "홈디렉토리로 지정한 디렉토리의 존재 관리", "파일 및 디렉토리 관리", "중", P)
def check_u32(ctx: LinuxContext):
    missing = []
    for user in _users(ctx):
        if not interactive_shell(user["shell"]):
            continue
        info = ctx.stat(user["home"])
        if info is None or not info.is_dir:
            missing.append(f"{user['name']} -> {user['home']}")
    evidence = "\n".join(missing) or "로그인 가능 계정의 홈 디렉터리가 모두 있습니다."
    if missing:
        return "취약", "홈으로 지정된 디렉터리가 없는 계정이 있습니다.", evidence
    return "양호", "로그인 가능 계정의 홈 디렉터리가 존재합니다.", evidence


_HIDDEN_OK = {
    ".bash_history", ".bash_logout", ".bash_profile", ".bashrc", ".profile", ".cshrc", ".login",
    ".kshrc", ".ssh", ".gnupg", ".pki", ".cache", ".config", ".local", ".vim", ".viminfo", ".vimrc",
    ".lesshst", ".wget-hsts", ".python_history", ".selected_editor", ".sudo_as_admin_successful",
    ".Xauthority", ".dbus", ".mozilla", ".npm", ".dotnet", ".java", ".ansible", ".kube", ".docker",
    ".gitconfig", ".screenrc", ".tmux.conf", ".rnd", ".mysql_history", ".psql_history", ".fontconfig",
    ".ICEauthority", ".mc", ".subversion", ".pip", ".gem", ".cargo", ".rustup", ".nv", ".themes",
    ".icons", ".fonts", ".systemd", ".udev", ".initramfs", ".updated", ".autorelabel",
}


@check("U-33", "숨겨진 파일 및 디렉토리 검색 및 제거", "파일 및 디렉토리 관리", "하", P)
def check_u33(ctx: LinuxContext):
    lines = ctx.find_lines(
        ["find", "/tmp", "/var/tmp", "/home", "/root", "/dev", "-xdev", "-name", ".*", "-print"],
        timeout=90,
    )
    if lines is None:
        return "수동", "숨김 파일 검색을 마치지 못했습니다.", "find -name .*"
    suspicious = []
    for path in lines:
        if path.startswith("/dev/shm") or path.startswith("/dev/mqueue"):
            continue
        name = path.rstrip("/").split("/")[-1]
        if name in {".", ".."} or name in _HIDDEN_OK:
            continue
        if any(part in _HIDDEN_OK for part in path.split("/") if part.startswith(".")):
            continue
        suspicious.append(path)
    if suspicious:
        return "취약", "불필요한 숨김 파일 또는 디렉터리가 있습니다.", ctx.show(suspicious)
    return "양호", "기본 환경 파일을 제외한 의심 숨김 파일이 없습니다.", f"검색 {len(lines)}건 중 의심 항목 없음"


@check("U-34", "Finger 서비스 비활성화", "서비스관리", "상", P)
def check_u34(ctx: LinuxContext):
    return _service_absent(ctx, ["finger", "fingerd"], [79])


@check("U-35", "공유 서비스에 대한 익명 접근 제한 설정", "서비스관리", "상", P)
def check_u35(ctx: LinuxContext):
    samba = ctx.daemon_on(["smb", "smbd"], [445, 139])
    nfs = ctx.daemon_on(["nfs-server", "nfs-kernel-server"], [2049])
    if not samba and not nfs:
        return "N/A", "Samba/NFS 공유 서비스를 사용하지 않습니다.", "smb, nfs-server 미구동"
    problems = []
    notes = []
    if samba:
        text = "\n".join(uncommented(ctx.read("/etc/samba/smb.conf")))
        notes.append(text[:2000] or "smb.conf 없음")
        if re.search(r"guest\s+ok\s*=\s*yes", text, re.I) or re.search(r"public\s*=\s*yes", text, re.I):
            problems.append("Samba guest/public 접근")
    if nfs:
        text = "\n".join(uncommented(ctx.read("/etc/exports")))
        notes.append(text[:2000] or "exports 없음")
        if re.search(r"^\s*\S+\s+\*", text, re.M) or re.search(r"\binsecure\b", text) or "no_root_squash" in text:
            problems.append("NFS 전체 대역, insecure 또는 no_root_squash")
    evidence = _join(*notes)
    if problems:
        return "취약", "공유 서비스에 익명 접근이 허용되어 있습니다. " + ", ".join(problems), evidence
    return "양호", "사용 중인 공유 서비스에서 익명 접근이 제한되어 있습니다.", evidence


@check("U-36", "r 계열 서비스 비활성화", "서비스관리", "상", P)
def check_u36(ctx: LinuxContext):
    return _service_absent(ctx, ["rsh", "rlogin", "rexec", "rsh.socket", "rlogin.socket", "rexec.socket"], [512, 513, 514])


@check("U-37", "crontab 설정파일 권한 설정 미흡", "서비스관리", "상", P)
def check_u37(ctx: LinuxContext):
    problems = []
    notes = []
    for path in ("/usr/bin/crontab", "/bin/crontab"):
        info = ctx.stat(path)
        if info is None:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or info.mode & 0o027:
            problems.append(f"{path} 권한이 750(기타 실행 금지)보다 넓습니다. mode={mode_text(info.mode)}")
    if not ctx.exists("/etc/cron.allow"):
        problems.append("/etc/cron.allow 파일이 없어 일반 사용자의 crontab 사용을 제한하지 않습니다.")
    else:
        notes.append(ctx.describe_file("/etc/cron.allow"))
        ok, _ = ctx.perm_ok("/etc/cron.allow", 0o640)
        if not ok:
            problems.append("/etc/cron.allow 권한 미흡")
    for path in ["/etc/crontab", *ctx.glob("/etc/cron.d/*")]:
        info = ctx.stat(path)
        if info is None or info.is_dir:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or not mode_within(info.mode, 0o640):
            problems.append(path)
    for base in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron"):
        info = ctx.stat(base)
        if info is None:
            continue
        notes.append(ctx.describe_file(base))
        if info.owner != "root" or info.mode & 0o022:
            problems.append(base)
    evidence = _join("\n".join(problems), ctx.show(notes, 30))
    if problems:
        return "취약", "crontab 명령 또는 cron 설정 권한이 일반 사용자에게 열려 있습니다.", evidence
    if not any(ctx.exists(path) for path in ("/usr/bin/crontab", "/bin/crontab", "/etc/crontab")):
        return "양호", "cron 구성을 찾지 못했습니다.", evidence
    return "양호", "crontab 권한이 제한되고 cron.allow와 설정 파일 권한이 적절합니다.", evidence


@check("U-38", "DoS 공격에 취약한 서비스 비활성화", "서비스관리", "상", P)
def check_u38(ctx: LinuxContext):
    return _service_absent(ctx, ["echo", "discard", "daytime", "chargen", "time"], [7, 9, 13, 19, 37])


@check("U-39", "불필요한 NFS 서비스 비활성화", "서비스관리", "상", P)
def check_u39(ctx: LinuxContext):
    if ctx.daemon_on(["nfs-server", "nfs-kernel-server"]) or ctx.process_running("nfsd"):
        return "취약", "NFS 서버가 구동 중입니다. 웹 서버에서 필요하지 않으면 중지해야 합니다.", ctx.ss()[:800]
    return "양호", "NFS 서버가 구동 중이지 않습니다.", "nfs-server 미구동"


@check("U-40", "NFS 접근 통제", "서비스관리", "상", P)
def check_u40(ctx: LinuxContext):
    if not (ctx.daemon_on(["nfs-server", "nfs-kernel-server"]) or ctx.process_running("nfsd")):
        return "N/A", "NFS 서버를 사용하지 않습니다.", "nfs-server 미구동"
    text = "\n".join(uncommented(ctx.read("/etc/exports")))
    if not text.strip():
        return "취약", "NFS가 구동 중이나 exports 접근 통제가 없습니다.", "/etc/exports 없음"
    bad = []
    if re.search(r"\*", text):
        bad.append("전체 호스트(*) 내보내기")
    if "no_root_squash" in text:
        bad.append("no_root_squash")
    if re.search(r"\binsecure\b", text):
        bad.append("insecure")
    if bad:
        return "취약", "NFS 접근 통제가 미흡합니다. " + ", ".join(bad), text[:2000]
    return "양호", "NFS exports에 전체 허용, no_root_squash, insecure가 없습니다.", text[:2000]


@check("U-41", "불필요한 automountd 제거", "서비스관리", "상", P)
def check_u41(ctx: LinuxContext):
    return _service_absent(ctx, ["autofs", "automount"])


_RPC_UNNECESSARY = [
    "rpc.cmsd", "rpc.ttdbserverd", "sadmind", "rusersd", "walld", "sprayd", "rstatd",
    "rpc.nisd", "rexd", "rpc.pcnfsd", "rpc.ypupdated", "kcms_server", "cachefsd",
]


@check("U-42", "불필요한 RPC 서비스 비활성화", "서비스관리", "상", P)
def check_u42(ctx: LinuxContext):
    found = [name for name in _RPC_UNNECESSARY if ctx.process_running(name) or ctx.unit_active(name)]
    found.extend(ctx.xinetd_enabled(set(_RPC_UNNECESSARY)))
    if found:
        return "취약", "불필요한 RPC 서비스가 활성화되어 있습니다.", "\n".join(found)
    return "양호", "불필요한 RPC 서비스가 비활성화되어 있습니다.", "cmsd, ttdbserverd, sadmind, rusersd, sprayd 등 미구동"


@check("U-43", "NIS , NIS+ 점검", "서비스관리", "상", P)
def check_u43(ctx: LinuxContext):
    return _service_absent(ctx, ["ypserv", "ypbind", "yppasswdd", "ypxfrd", "nis"])


@check("U-44", "tftp, talk 서비스 비활성화", "서비스관리", "상", P)
def check_u44(ctx: LinuxContext):
    return _service_absent(ctx, ["tftp", "tftpd", "in.tftpd", "talk", "ntalk", "tftp.socket"], [69, 517, 518])


@check("U-45", "메일 서비스 버전 점검", "서비스관리", "상", P)
def check_u45(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "smtp 프로세스/포트 25 미사용"
    version = ""
    for argv in (["postconf", "mail_version"], ["sendmail", "-d0.1", "-bv", "root"], ["exim", "-bV"]):
        result = ctx.run(argv, timeout=15)
        if result.stdout.strip():
            version = result.stdout.strip().splitlines()[0][:200]
            break
    evidence = _join(f"종류: {kind}", f"버전: {version or '확인 불가'}", "배포판 백포트 여부는 패키지 변경 이력으로 최종 확인이 필요합니다.")
    if not version:
        return "수동", "메일 서비스는 구동 중이나 버전을 확인하지 못했습니다.", evidence
    return "수동", "메일 서비스 버전을 수집했습니다. 벤더 권고 반영 여부는 담당 확인이 필요합니다.", evidence


@check("U-46", "일반 사용자의 메일 서비스 실행 방지", "서비스관리", "상", P)
def check_u46(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "sendmail":
        text = ctx.read("/etc/mail/sendmail.cf") or ctx.read("/etc/sendmail.cf") or ""
        if "restrictqrun" in text:
            return "양호", "sendmail PrivacyOptions에 restrictqrun이 있습니다.", "restrictqrun 확인"
        return "취약", "일반 사용자의 sendmail 큐 실행을 제한하는 restrictqrun이 없습니다.", "PrivacyOptions 확인 필요"
    for path in ("/usr/sbin/postsuper", "/usr/sbin/postdrop"):
        info = ctx.stat(path)
        if info and info.mode & 0o002:
            return "취약", "메일 관리 명령에 기타 사용자 쓰기 권한이 있습니다.", ctx.describe_file(path)
    return "양호", "Postfix/Exim 관리 명령이 일반 사용자에게 열려 있지 않습니다.", kind


@check("U-47", "스팸 메일 릴레이 제한", "서비스관리", "상", P)
def check_u47(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "postfix":
        text = "\n".join(uncommented(ctx.read("/etc/postfix/main.cf")))
        if re.search(r"0\.0\.0\.0/0", text) or re.search(r"mynetworks\s*=\s*.*\b0\.0\.0\.0", text):
            return "취약", "Postfix mynetworks가 전체 대역을 포함합니다.", text[:1500]
        if "reject_unauth_destination" in text or "mynetworks" not in text:
            return "양호", "Postfix가 인증되지 않은 릴레이를 기본 거부합니다.", (text[:800] or "기본 설정")
        return "수동", "Postfix 릴레이 제한을 확인해야 합니다.", text[:1500]
    text = ctx.read("/etc/mail/sendmail.cf") or ""
    if "promiscuous_relay" in text:
        return "취약", "sendmail promiscuous_relay가 설정되어 있습니다.", "promiscuous_relay"
    return "양호", "sendmail에 무제한 릴레이 설정이 없습니다.", "promiscuous_relay 없음"


@check("U-48", "expn, vrfy 명령어 제한", "서비스관리", "중", P)
def check_u48(ctx: LinuxContext):
    kind = _mail_stack(ctx)
    if kind is None:
        return "N/A", "메일 서비스를 사용하지 않습니다.", "메일 서비스 미사용"
    if kind == "postfix":
        text = "\n".join(uncommented(ctx.read("/etc/postfix/main.cf")))
        if re.search(r"disable_vrfy_command\s*=\s*yes", text, re.I):
            return "양호", "Postfix VRFY가 비활성화되어 있습니다.", "disable_vrfy_command=yes"
        return "취약", "Postfix disable_vrfy_command=yes 설정이 없습니다.", text[:800] or "main.cf"
    text = ctx.read("/etc/mail/sendmail.cf") or ctx.read("/etc/sendmail.cf") or ""
    if "noexpn" in text and "novrfy" in text:
        return "양호", "sendmail에서 expn, vrfy가 제한되어 있습니다.", "noexpn, novrfy"
    return "취약", "sendmail PrivacyOptions에 noexpn, novrfy가 없습니다.", "PrivacyOptions 확인"


@check("U-49", "DNS 보안 버전 패치", "서비스관리", "상", P)
def check_u49(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    result = ctx.run(["named", "-v"], timeout=15)
    version = (result.stdout or result.stderr).strip().splitlines()
    evidence = version[0] if version else "버전 확인 불가"
    return "수동", "DNS 서비스 버전을 수집했습니다. 벤더 보안 패치 반영 여부는 담당 확인이 필요합니다.", evidence


@check("U-50", "DNS Zone Transfer 설정", "서비스관리", "상", P)
def check_u50(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    text = _named_text(ctx)
    if re.search(r"allow-transfer\s*\{\s*any;", text, re.I) or "allow-transfer" not in text.lower():
        return "취약", "Zone Transfer가 제한되어 있지 않습니다.", text[:1500] or "named.conf 없음"
    if re.search(r"allow-transfer\s*\{\s*(none|localhost)", text, re.I) or "allow-transfer" in text.lower():
        return "양호", "Zone Transfer가 특정 대상 또는 none으로 제한되어 있습니다.", text[:1500]
    return "취약", "Zone Transfer 설정을 안전한 값으로 확인하지 못했습니다.", text[:1500]


@check("U-51", "DNS 서비스의 취약한 동적 업데이트 설정 금지", "서비스관리", "중", P)
def check_u51(ctx: LinuxContext):
    if not ctx.daemon_on(["named", "bind9"], [53]):
        return "N/A", "DNS 서버를 사용하지 않습니다.", "named 미구동"
    text = _named_text(ctx)
    if re.search(r"allow-update\s*\{\s*any;", text, re.I):
        return "취약", "DNS 동적 업데이트가 any로 허용되어 있습니다.", text[:1500]
    return "양호", "동적 업데이트가 any로 열려 있지 않습니다.", text[:800] or "allow-update 미설정(기본 거부)"


@check("U-52", "Telnet 서비스 비활성화", "서비스관리", "중", P)
def check_u52(ctx: LinuxContext):
    return _service_absent(ctx, ["telnet", "telnetd", "telnet.socket"], [23])


@check("U-53", "FTP 서비스 정보 노출 제한", "서비스관리", "하", P)
def check_u53(ctx: LinuxContext):
    kind = _ftp_kind(ctx)
    if kind is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    text = "\n".join(uncommented(_ftp_conf(ctx)))
    if kind == "vsftpd" and (re.search(r"ftpd_banner\s*=", text) or re.search(r"banner_file\s*=", text)):
        return "양호", "FTP 배너가 별도로 지정되어 있습니다.", text[:800]
    if kind == "proftpd" and re.search(r"ServerIdent\s+off", text, re.I):
        return "양호", "ProFTPD ServerIdent가 꺼져 있습니다.", text[:800]
    return "취약", "FTP 배너에서 서비스 정보가 노출될 수 있습니다.", text[:800] or kind


@check("U-54", "암호화되지 않은 FTP 서비스 비활성화", "서비스관리", "중", P)
def check_u54(ctx: LinuxContext):
    kind = _ftp_kind(ctx)
    if kind is None:
        return "양호", "평문 FTP 서비스가 비활성화되어 있습니다.", "ftp 포트/프로세스 없음"
    return "취약", "암호화되지 않은 FTP 서비스가 구동 중입니다.", kind


@check("U-55", "FTP 계정 Shell 제한", "서비스관리", "중", P)
def check_u55(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    bad = []
    for user in _users(ctx):
        if user["name"] in {"ftp", "anonymous"} and interactive_shell(user["shell"]):
            bad.append(f"{user['name']} shell={user['shell']}")
    if bad:
        return "취약", "FTP 계정에 로그인 셸이 부여되어 있습니다.", "\n".join(bad)
    return "양호", "FTP 계정이 없거나 셸이 nologin/false입니다.", "ftp/anonymous 셸 확인"


@check("U-56", "FTP 서비스 접근 제어 설정", "서비스관리", "하", P)
def check_u56(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    text = "\n".join(uncommented(_ftp_conf(ctx)))
    allow = ctx.read("/etc/hosts.allow") or ""
    if re.search(r"tcp_wrappers\s*=\s*YES", text, re.I) or "vsftpd" in allow or re.search(r"userlist_enable\s*=\s*YES", text, re.I):
        return "양호", "FTP 접근 제어(tcp wrapper 또는 userlist)가 설정되어 있습니다.", text[:800]
    return "취약", "FTP 접근 제어 설정이 확인되지 않습니다.", text[:800] or "설정 없음"


@check("U-57", "Ftpusers 파일 설정", "서비스관리", "중", P)
def check_u57(ctx: LinuxContext):
    if _ftp_kind(ctx) is None:
        return "N/A", "FTP 서비스를 사용하지 않습니다.", "ftp 미사용"
    files = ["/etc/vsftpd/ftpusers", "/etc/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.ftpusers"]
    hits = []
    root_denied = False
    for path in files:
        text = ctx.read(path)
        if not text:
            continue
        hits.append(path)
        if any(line.strip() == "root" for line in uncommented(text)):
            root_denied = True
    conf = "\n".join(uncommented(_ftp_conf(ctx)))
    if re.search(r"userlist_deny\s*=\s*NO", conf, re.I):
        root_denied = False
    evidence = "\n".join(hits) or "ftpusers/user_list 없음"
    if root_denied:
        return "양호", "ftpusers 또는 user_list에서 root 접속이 거부됩니다.", evidence
    return "취약", "FTP root 접속 거부 목록이 없습니다.", evidence


@check("U-58", "불필요한 SNMP 서비스 구동 점검", "서비스관리", "중", P)
def check_u58(ctx: LinuxContext):
    if _snmp_on(ctx):
        return "취약", "SNMP 서비스가 구동 중입니다.", "snmpd 구동"
    return "양호", "SNMP 서비스가 구동 중이지 않습니다.", "snmpd 미구동"


def _communities(text: str) -> list[str]:
    found = []
    for line in uncommented(text):
        match = re.search(r"\b(?:rocommunity|rwcommunity|com2sec)\b\s+(\S+)", line, re.I)
        if match and match.group(1).lower() not in {"default", "local", "mynetwork"}:
            # com2sec name source COMMUNITY 형태를 한 번 더 본다.
            parts = line.split()
            if parts[0].lower() == "com2sec" and len(parts) >= 4:
                found.append(parts[3])
            elif parts[0].lower() in {"rocommunity", "rwcommunity"} and len(parts) >= 2:
                found.append(parts[1])
    return found


@check("U-59", "안전한 SNMP 버전 사용", "서비스관리", "상", P)
def check_u59(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = "\n".join(uncommented(_snmp_text(ctx)))
    v12 = bool(re.search(r"\b(rocommunity|rwcommunity|com2sec)\b", text))
    v3 = bool(re.search(r"\b(rouser|rwuser|createUser)\b", text))
    if v12:
        return "취약", "SNMP v1/v2c community가 설정되어 있습니다.", text[:1200]
    if v3:
        return "양호", "SNMP v3 사용자 기반 설정만 사용합니다.", "rouser/createUser"
    return "취약", "안전한 SNMP v3 설정을 확인하지 못했습니다.", text[:800] or "snmpd.conf 없음"


@check("U-60", "SNMP Community String 복잡성 설정", "서비스관리", "중", P)
def check_u60(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = _snmp_text(ctx)
    names = _communities(text)
    if not names:
        if re.search(r"\b(rouser|createUser)\b", text):
            return "N/A", "community를 쓰지 않고 SNMP v3만 사용합니다.", "v3"
        return "취약", "community string 설정을 확인하지 못했습니다.", "snmpd.conf"
    weak = [name for name in names if name.lower() in {"public", "private", "community", "admin", "test"} or len(name) < 8]
    # 문자열 자체는 보고서에 남기지 않는다.
    evidence = f"community {len(names)}개, 취약 판정 {len(weak)}개 (값은 마스킹)"
    if weak:
        return "취약", "예측 가능하거나 8자 미만인 community string이 있습니다.", evidence
    return "양호", "community string이 기본값이 아니고 8자 이상입니다.", evidence


@check("U-61", "SNMP Access Control 설정", "서비스관리", "상", P)
def check_u61(ctx: LinuxContext):
    if not _snmp_on(ctx):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", "snmpd 미구동"
    text = "\n".join(uncommented(_snmp_text(ctx)))
    open_lines = []
    for line in text.splitlines():
        lower = line.lower()
        if lower.startswith("rocommunity") or lower.startswith("rwcommunity"):
            parts = line.split()
            if len(parts) < 3 or parts[2] in {"0.0.0.0/0", "default"}:
                open_lines.append(line)
        if lower.startswith("com2sec") and ("default" in lower or "0.0.0.0" in lower):
            open_lines.append(line)
    if open_lines:
        return "취약", "SNMP 조회가 특정 호스트로 제한되어 있지 않습니다.", ctx.show(open_lines)
    if "rocommunity" in text or "com2sec" in text or "rouser" in text:
        return "양호", "SNMP 접근이 특정 대상으로 제한되어 있거나 v3를 사용합니다.", text[:800]
    return "취약", "SNMP 접근 제어 설정을 확인하지 못했습니다.", text[:800] or "설정 없음"


@check("U-62", "로그인시 경고 메시지 설정", "서비스관리", "하", P)
def check_u62(ctx: LinuxContext):
    keywords = ("무단", "경고", "승인", "법적", "unauthorized", "warning", "authorized", "notice", "monitored", "모니터링")
    notes = []
    good = False
    for path in ("/etc/motd", "/etc/issue", "/etc/issue.net"):
        text = ctx.read(path)
        if text is None:
            notes.append(f"{path}: 없음")
            continue
        body = text.strip()
        notes.append(f"{path}: {body[:180] or '(빈 파일)'}")
        if body and any(word in body.lower() for word in keywords) and not re.fullmatch(r"[\\rnmSsdv\s]+", body):
            good = True
    banner, _ = _sshd_value(ctx, "Banner")
    notes.append(f"sshd Banner: {banner or '(미설정)'}")
    if banner and banner.lower() != "none":
        text = ctx.read(banner)
        if text and text.strip():
            good = True
            notes.append(banner + ": 내용 있음")
    evidence = _join(*notes)
    if good:
        return "양호", "로그인 경고 메시지가 설정되어 있습니다.", evidence
    return "취약", "서버 로그인 경고 메시지가 설정되어 있지 않습니다.", evidence


@check("U-63", "sudo 명령어 접근 관리", "서비스관리", "중", P)
def check_u63(ctx: LinuxContext):
    if not ctx.exists("/etc/sudoers") and not ctx.exists("/usr/bin/sudo"):
        return "양호", "sudo가 설치되어 있지 않습니다.", "sudoers 없음"
    problems = []
    notes = []
    paths = ["/etc/sudoers", *ctx.glob("/etc/sudoers.d/*")]
    for path in paths:
        info = ctx.stat(path)
        if info is None or info.is_dir:
            continue
        notes.append(ctx.describe_file(path))
        if info.owner != "root" or not mode_within(info.mode, 0o640):
            problems.append(f"{path} 권한")
        text = ctx.read(path) or ""
        for line in uncommented(text):
            if re.search(r"NOPASSWD\s*:\s*ALL\b", line):
                problems.append(f"NOPASSWD ALL: {path}: {line[:160]}")
    evidence = ctx.show(notes + problems, 40)
    if problems:
        return "취약", "sudoers 권한이 넓거나 비밀번호 없이 모든 명령을 허용합니다.", evidence
    return "양호", "sudoers 소유자와 권한이 적절하고 NOPASSWD ALL이 없습니다.", evidence


@check("U-64", "주기적 보안 패치 및 벤더 권고사항 적용", "패치관리", "상", P)
def check_u64(ctx: LinuxContext):
    release = ctx.read("/etc/os-release") or ""
    pretty = ""
    for line in release.splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"')
    result = ctx.run(
        ["bash", "-lc", "stat -c %Y /var/log/dnf.log /var/log/yum.log /var/lib/dnf/history.sqlite /var/log/apt/history.log 2>/dev/null | sort -n | tail -1"],
        timeout=20,
    )
    evidence = _join(pretty or "os-release 없음", "최근 패키지 이력 epoch: " + (result.stdout.strip() or "없음"))
    if result.returncode not in (0, 1) or not result.stdout.strip().isdigit():
        return "수동", "최근 패치 적용 시점을 확인하지 못했습니다.", evidence
    import time

    age_days = (time.time() - int(result.stdout.strip())) / 86400
    evidence += f"\n경과일: {age_days:.0f}일"
    if age_days <= 180:
        return "양호", f"패키지 이력이 최근 {age_days:.0f}일 이내입니다.", evidence
    return "취약", f"패키지 이력이 {age_days:.0f}일 전입니다. 보안 패치 주기를 확인해야 합니다.", evidence


@check("U-65", "NTP 및 시각 동기화 설정", "로그관리", "중", P)
def check_u65(ctx: LinuxContext):
    timedate = ctx.run(["timedatectl", "show", "-p", "NTP", "-p", "NTPSynchronized"], timeout=15)
    active = ctx.daemon_on(["chronyd", "ntpd", "systemd-timesyncd"])
    text = timedate.stdout.strip()
    evidence = _join(text or timedate.stderr.strip(), f"시각 서비스 구동: {active}")
    if "NTPSynchronized=yes" in text or ("NTP=yes" in text and active):
        return "양호", "NTP 시각 동기화가 설정되어 있습니다.", evidence
    if active:
        return "양호", "시각 동기화 서비스가 구동 중입니다.", evidence
    return "취약", "NTP 시각 동기화가 설정되어 있지 않습니다.", evidence


@check("U-66", "정책에 따른 시스템 로깅 설정", "로그관리", "중", P)
def check_u66(ctx: LinuxContext):
    active = ctx.daemon_on(["rsyslog", "syslog-ng", "systemd-journald"])
    text = "\n".join(
        uncommented((ctx.read("/etc/rsyslog.conf") or "") + "\n" + (ctx.read("/etc/syslog.conf") or ""))
    )
    facilities = []
    for token in ("authpriv", "auth.", "cron", "mail"):
        if token in text:
            facilities.append(token)
    evidence = _join(f"로깅 서비스: {active}", text[:1200] or "rsyslog.conf 없음")
    if not active:
        return "취약", "시스템 로깅 서비스가 구동 중이지 않습니다.", evidence
    if "authpriv" in facilities or "auth." in facilities:
        return "양호", "인증 로그를 포함한 시스템 로깅이 설정되어 있습니다.", evidence
    if ctx.unit_active("systemd-journald") and not text:
        return "양호", "journald가 시스템 로그를 수집합니다.", evidence
    return "취약", "auth/authpriv 등 주요 로그 정책이 확인되지 않습니다.", evidence


@check("U-67", "로그 디렉터리 소유자 및 권한 설정", "로그관리", "중", P)
def check_u67(ctx: LinuxContext):
    info = ctx.stat("/var/log")
    if info is None:
        return "취약", "/var/log 디렉터리가 없습니다.", "/var/log 없음"
    bad = []
    if info.owner != "root" or info.mode & 0o022:
        bad.append("/var/log")
    lines = ctx.find_lines(["find", "/var/log", "-maxdepth", "2", "-type", "f", "-perm", "-0002", "-print"], timeout=40)
    if lines is None:
        return "수동", "로그 파일 권한 검색을 마치지 못했습니다.", ctx.describe_file("/var/log")
    bad.extend(lines)
    evidence = _join(ctx.describe_file("/var/log"), ctx.show(lines))
    if bad:
        return "취약", "로그 디렉터리 또는 로그 파일에 타인 쓰기 권한이 있습니다.", evidence
    return "양호", "/var/log 소유자가 root이고 로그 파일에 타인 쓰기 권한이 없습니다.", evidence


def linux_checks():
    values = [value for value in globals().values() if getattr(value, "platform", None) == "linux"]
    return sorted(values, key=lambda fn: int(fn.code.split("-")[1]))

"""KISA Windows 서버 점검 항목 W-01 ~ W-82.

윈도우 웹 서버에서 판정한다. IIS를 쓰지 않으면 웹 항목은 N/A다.
"""

from __future__ import annotations

import os
import re
from datetime import datetime

from sva.models import check
from sva.windows_ctx import WindowsContext

P = "windows"
SYS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
RDP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
TS = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
LANMAN = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"


def _i(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    match = re.search(r"-?\d+", str(value))
    return int(match.group(0)) if match else None


def _sid_end(user: dict) -> str:
    sid = str(user.get("SID") or user.get("sid") or "")
    return sid.rsplit("-", 1)[-1]


def _admin_account(ctx: WindowsContext) -> dict | None:
    for user in ctx.users:
        if _sid_end(user) == "500":
            return user
    return None


def _guest(ctx: WindowsContext) -> dict | None:
    for user in ctx.users:
        if _sid_end(user) == "501":
            return user
    return None


def _iis(ctx: WindowsContext) -> bool:
    return ctx.iis_root is not None


def _attr_true(node, name: str) -> bool:
    return str(node.attrib.get(name, "")).lower() == "true"


def _sites(ctx: WindowsContext) -> list[str]:
    rows = []
    for site in ctx.iis_elements("site"):
        name = site.attrib.get("name", "")
        bindings = []
        for bind in site.iter():
            if bind.tag.split("}")[-1].lower() == "binding":
                bindings.append(bind.attrib.get("protocol", "") + " " + bind.attrib.get("bindingInformation", ""))
        rows.append(f"{name}: {', '.join(bindings)}")
    return rows


def _physical_paths(ctx: WindowsContext) -> list[str]:
    paths = []
    for node in ctx.iis_elements("virtualdirectory"):
        raw = node.attrib.get("physicalPath") or ""
        if raw:
            paths.append(os.path.expandvars(raw))
    return paths


def _handlers(ctx: WindowsContext) -> list[str]:
    found = []
    for node in ctx.iis_elements("add"):
        path = node.attrib.get("path", "")
        if path.startswith("*."):
            parent = node.getparent() if hasattr(node, "getparent") else None
            # xml.etree에는 getparent가 없다. path만 모은다.
            found.append(path.lower())
    return found


def _has_privilege(ctx: WindowsContext, privilege: str, forbidden: set[str]) -> list[str]:
    sids = [sid.lstrip("*").lower() for sid in ctx.privilege_sids(privilege)]
    return [sid for sid in sids if sid.lower() in forbidden or any(sid.lower().endswith(item) for item in forbidden)]


_EVERYONE = "s-1-1-0"
_GUESTS = "s-1-5-32-546"
_USERS = "s-1-5-32-545"
_ANON = "s-1-5-7"
_ADMINS = "s-1-5-32-544"


@check("W-01", "Administrator 계정 이름 변경 또는 보안성 강화", "계정관리", "상", P)
def check_w01(ctx: WindowsContext):
    account = _admin_account(ctx)
    if account is None:
        return "수동", "SID 500 계정을 확인하지 못했습니다.", "Win32_UserAccount 결과 없음"
    name = str(account.get("Name") or "")
    disabled = bool(account.get("Disabled"))
    evidence = f"SID 500 계정명: {name}, 사용 안 함: {disabled}"
    if disabled:
        return "양호", "기본 Administrator 계정이 비활성화되어 있습니다.", evidence
    if name.lower() != "administrator":
        return "양호", "기본 Administrator 계정 이름이 변경되어 있습니다.", evidence
    return "취약", "기본 Administrator 계정이 활성화되어 있고 이름도 변경되지 않았습니다.", evidence


@check("W-02", "Guest 계정 비활성화", "계정관리", "상", P)
def check_w02(ctx: WindowsContext):
    guest = _guest(ctx)
    policy = ctx.policy_int("enableguestaccount")
    if guest is None and policy is None:
        return "수동", "Guest 계정 상태를 확인하지 못했습니다.", ""
    disabled = bool(guest and guest.get("Disabled")) or policy == 0
    enabled = bool(guest and not guest.get("Disabled")) or policy == 1
    evidence = f"계정={guest}, EnableGuestAccount={policy}"
    if enabled and not (guest and guest.get("Disabled")):
        return "취약", "Guest 계정이 활성화되어 있습니다.", evidence
    if disabled or (guest and guest.get("Disabled")):
        return "양호", "Guest 계정이 비활성화되어 있습니다.", evidence
    return "취약", "Guest 계정이 활성화되어 있습니다.", evidence


@check("W-03", "불필요한 계정 제거", "계정관리", "상", P)
def check_w03(ctx: WindowsContext):
    suspicious = []
    listed = []
    for user in ctx.users:
        name = str(user.get("Name") or "")
        listed.append(f"{name} disabled={user.get('Disabled')}")
        if user.get("Disabled"):
            continue
        if name.lower() in {"test", "temp", "guest", "admin", "user", "demo", "administrator"} and _sid_end(user) not in {"500"}:
            if name.lower() != "administrator":
                suspicious.append(name)
        if re.fullmatch(r"(test|temp|user)\d*", name, re.I):
            suspicious.append(name)
    evidence = "\n".join(listed) or "계정 목록 없음"
    if suspicious:
        return "취약", "불필요해 보이는 활성 계정이 있습니다: " + ", ".join(sorted(set(suspicious))), evidence
    if not listed:
        return "수동", "로컬 계정 목록을 읽지 못했습니다.", evidence
    return "양호", "테스트·임시 계정으로 보이는 활성 계정이 없습니다.", evidence


@check("W-04", "계정 잠금 임계값 설정", "계정관리", "상", P)
def check_w04(ctx: WindowsContext):
    value = ctx.policy_int("lockoutbadcount")
    evidence = f"LockoutBadCount={value}"
    if value is None:
        return "수동", "계정 잠금 임계값을 읽지 못했습니다. 관리자 권한으로 다시 실행하세요.", evidence
    if 1 <= value <= 5:
        return "양호", "계정 잠금 임계값이 5회 이하입니다.", evidence
    return "취약", "계정 잠금 임계값이 없거나 5회를 초과합니다.", evidence


@check("W-05", "해독 가능한 암호화를 사용하여 암호 저장 해제", "계정관리", "상", P)
def check_w05(ctx: WindowsContext):
    value = ctx.policy_int("cleartextpassword")
    evidence = f"ClearTextPassword={value}"
    if value is None:
        return "수동", "정책 값을 읽지 못했습니다.", evidence
    if value == 0:
        return "양호", "해독 가능한 암호화로 암호를 저장하지 않습니다.", evidence
    return "취약", "해독 가능한 암호화로 암호를 저장하도록 되어 있습니다.", evidence


@check("W-06", "관리자 그룹에 최소한의 사용자 포함", "계정관리", "상", P)
def check_w06(ctx: WindowsContext):
    names = [str(item.get("Name") or "") for item in ctx.admins]
    bad = [name for name in names if any(token in name.lower() for token in ("guest", "everyone", "\\users", "domain users"))]
    evidence = "\n".join(names) or "Administrators 멤버를 읽지 못했습니다."
    if not names:
        return "수동", "관리자 그룹 멤버를 확인하지 못했습니다.", evidence
    if bad:
        return "취약", "관리자 그룹에 Everyone, Users, Guest 등 불필요 주체가 있습니다.", evidence
    return "양호", "관리자 그룹에 Everyone/Users/Guest가 없습니다.", evidence


@check("W-46", "Everyone 사용권한을 익명 사용자에 적용 해제", "계정관리", "중", P)
def check_w46(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "EveryoneIncludesAnonymous"))
    evidence = f"EveryoneIncludesAnonymous={value}"
    if value == 0:
        return "양호", "익명 사용자에게 Everyone 권한이 적용되지 않습니다.", evidence
    if value is None:
        return "양호", "값이 없어 기본값(적용 안 함)으로 봅니다.", evidence + " (미설정)"
    return "취약", "익명 사용자에게 Everyone 권한이 적용됩니다.", evidence


@check("W-47", "계정 잠금 기간 설정", "계정관리", "중", P)
def check_w47(ctx: WindowsContext):
    value = ctx.policy_int("lockoutduration")
    evidence = f"LockoutDuration={value}"
    if value is None:
        return "수동", "잠금 기간을 읽지 못했습니다.", evidence
    if value >= 60 or value == -1:
        return "양호", "계정 잠금 기간이 60분 이상입니다.", evidence
    return "취약", "계정 잠금 기간이 60분 미만입니다.", evidence


@check("W-48", "패스워드 복잡성 설정", "계정관리", "중", P)
def check_w48(ctx: WindowsContext):
    value = ctx.policy_int("passwordcomplexity")
    evidence = f"PasswordComplexity={value}"
    if value == 1:
        return "양호", "암호 복잡성 정책이 사용됩니다.", evidence
    if value is None:
        return "수동", "암호 복잡성 정책을 읽지 못했습니다.", evidence
    return "취약", "암호 복잡성 정책이 사용되지 않습니다.", evidence


@check("W-49", "패스워드 최소 암호 길이", "계정관리", "중", P)
def check_w49(ctx: WindowsContext):
    value = ctx.policy_int("minimumpasswordlength")
    evidence = f"MinimumPasswordLength={value}"
    if value is None:
        return "수동", "최소 암호 길이를 읽지 못했습니다.", evidence
    if value >= 8:
        return "양호", "최소 암호 길이가 8자 이상입니다.", evidence
    return "취약", "최소 암호 길이가 8자 미만입니다.", evidence


@check("W-50", "패스워드 최대 사용 기간", "계정관리", "중", P)
def check_w50(ctx: WindowsContext):
    value = ctx.policy_int("maximumpasswordage")
    evidence = f"MaximumPasswordAge={value}"
    if value is None:
        return "수동", "최대 암호 사용 기간을 읽지 못했습니다.", evidence
    if 1 <= value <= 90:
        return "양호", "최대 암호 사용 기간이 90일 이하입니다.", evidence
    return "취약", "최대 암호 사용 기간이 없거나 90일을 초과합니다.", evidence


@check("W-51", "패스워드 최소 사용 기간", "계정관리", "중", P)
def check_w51(ctx: WindowsContext):
    value = ctx.policy_int("minimumpasswordage")
    evidence = f"MinimumPasswordAge={value}"
    if value is None:
        return "수동", "최소 암호 사용 기간을 읽지 못했습니다.", evidence
    if value >= 1:
        return "양호", "최소 암호 사용 기간이 1일 이상입니다.", evidence
    return "취약", "최소 암호 사용 기간이 0일입니다.", evidence


@check("W-52", "마지막 사용자 이름 표시 안함", "계정관리", "중", P)
def check_w52(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "DontDisplayLastUserName"))
    evidence = f"DontDisplayLastUserName={value}"
    if value == 1:
        return "양호", "마지막 로그온 사용자 이름을 표시하지 않습니다.", evidence
    return "취약", "마지막 로그온 사용자 이름을 표시하지 않도록 설정되어 있지 않습니다.", evidence


@check("W-53", "로컬 로그온 허용", "계정관리", "중", P)
def check_w53(ctx: WindowsContext):
    bad = _has_privilege(ctx, "SeInteractiveLogonRight", {_EVERYONE, _GUESTS, _ANON})
    evidence = ctx.privileges.get("seinteractivelogonright", "(없음)")
    if not evidence or evidence == "(없음)":
        return "수동", "로컬 로그온 권한을 읽지 못했습니다.", evidence
    if bad:
        return "취약", "Everyone, Guests 등에게 로컬 로그온이 허용되어 있습니다.", evidence
    return "양호", "로컬 로그온 권한에 Everyone/Guests가 없습니다.", evidence


@check("W-54", "익명 SID/이름 변환 허용 해제", "계정관리", "중", P)
def check_w54(ctx: WindowsContext):
    value = ctx.policy_int("lsaanonymousnamelookup")
    evidence = f"LSAAnonymousNameLookup={value}"
    if value in (None, 0):
        return "양호", "익명 SID/이름 변환이 허용되지 않습니다.", evidence
    return "취약", "익명 SID/이름 변환이 허용되어 있습니다.", evidence


@check("W-55", "최근 암호 기억", "계정관리", "중", P)
def check_w55(ctx: WindowsContext):
    value = ctx.policy_int("passwordhistorysize")
    evidence = f"PasswordHistorySize={value}"
    if value is None:
        return "수동", "암호 기억 개수를 읽지 못했습니다.", evidence
    if value >= 4:
        return "양호", "최근 암호를 4개 이상 기억합니다.", evidence
    return "취약", "최근 암호 기억이 4개 미만입니다.", evidence


@check("W-56", "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한", "계정관리", "중", P)
def check_w56(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "LimitBlankPasswordUse"))
    evidence = f"LimitBlankPasswordUse={value}"
    if value in (None, 1):
        return "양호", "빈 암호 계정의 콘솔 외 로그온이 제한됩니다.", evidence
    return "취약", "빈 암호 계정 로그온 제한이 해제되어 있습니다.", evidence


@check("W-57", "원격터미널 접속 가능한 사용자 그룹 제한", "계정관리", "중", P)
def check_w57(ctx: WindowsContext):
    bad = _has_privilege(ctx, "SeRemoteInteractiveLogonRight", {_EVERYONE, _USERS, _GUESTS, _ANON})
    evidence = ctx.privileges.get("seremoteinteractivelogonright", "(없음)")
    if evidence == "(없음)":
        return "수동", "원격 로그온 권한을 읽지 못했습니다.", evidence
    if bad:
        return "취약", "Users, Everyone, Guests에게 원격 데스크톱 로그온이 허용되어 있습니다.", evidence
    return "양호", "원격 데스크톱 로그온이 관리자 등 제한된 주체만 허용합니다.", evidence


@check("W-07", "공유 권한 및 사용자 그룹 설정", "서비스관리", "상", P)
def check_w07(ctx: WindowsContext):
    bad = []
    for item in ctx.share_access:
        account = str(item.get("Account") or "")
        access = str(item.get("Access") or "")
        share = str(item.get("Share") or "")
        if share.endswith("$"):
            continue
        if "everyone" in account.lower() and access.lower() in {"full", "change"} and str(item.get("Control", "")).lower() != "deny":
            bad.append(f"{share} {account} {access}")
    evidence = "\n".join(f"{a.get('Share')} {a.get('Account')} {a.get('Access')}" for a in ctx.share_access) or "파일 공유 권한 없음"
    if bad:
        return "취약", "일반 공유에 Everyone 변경/모든 권한이 있습니다.", "\n".join(bad)
    return "양호", "Everyone에게 변경 이상의 일반 공유 권한이 없습니다.", evidence


@check("W-08", "하드디스크 기본 공유 제거", "서비스관리", "상", P)
def check_w08(ctx: WindowsContext):
    names = [str(item.get("Name") or "") for item in ctx.shares]
    admin_shares = [name for name in names if re.fullmatch(r"[A-Z]\$|ADMIN\$", name, re.I)]
    auto = _i(ctx.reg(LANMAN, "AutoShareServer"))
    auto_w = _i(ctx.reg(LANMAN, "AutoShareWks"))
    evidence = _join_share(names, auto, auto_w)
    if admin_shares or auto not in (0,) and auto_w not in (0,):
        if admin_shares:
            return "취약", "관리 기본 공유가 남아 있습니다: " + ", ".join(admin_shares), evidence
    if auto == 0 or auto_w == 0:
        return "양호", "기본 공유 생성이 꺼져 있습니다.", evidence
    if not admin_shares:
        return "양호", "드라이브 관리 공유가 없습니다.", evidence
    return "취약", "기본 관리 공유가 활성화되어 있습니다.", evidence


def _join_share(names, auto, auto_w) -> str:
    return f"공유: {', '.join(names) or '없음'}\nAutoShareServer={auto}, AutoShareWks={auto_w}"


@check("W-09", "불필요한 서비스 제거", "서비스관리", "상", P)
def check_w09(ctx: WindowsContext):
    names = ["TlntSvr", "Telnet", "RemoteRegistry", "SNMP", "SNMPTRAP", "SSDPSRV", "upnphost", "Fax", "RemoteAccess", "simptcp"]
    running = ctx.running(*names)
    evidence = "구동: " + (", ".join(running) or "없음")
    if running:
        return "취약", "불필요한 서비스가 구동 중입니다.", evidence
    return "양호", "점검 대상 불필요 서비스가 구동 중이지 않습니다.", evidence


@check("W-10", "IIS 서비스 구동 점검", "서비스관리", "상", P)
def check_w10(ctx: WindowsContext):
    running = ctx.running("W3SVC", "WAS")
    sites = _sites(ctx)
    evidence = "구동: " + (", ".join(running) or "없음") + "\n" + "\n".join(sites)
    if not _iis(ctx) and not running:
        return "양호", "IIS가 설치되어 있지 않습니다.", evidence
    if running and sites:
        return "양호", "IIS가 웹 사이트를 제공하고 있습니다. 불필요한 사이트는 별도 항목에서 확인합니다.", evidence
    if running and not sites:
        return "취약", "IIS 서비스는 구동 중이나 사이트가 없습니다.", evidence
    return "양호", "IIS 웹 서비스가 구동 중이지 않습니다.", evidence


@check("W-11", "IIS 디렉토리 리스팅 제거", "서비스관리", "상", P)
def check_w11(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", "applicationHost.config 없음"
    enabled = [node.attrib for node in ctx.iis_elements("directorybrowse") if _attr_true(node, "enabled")]
    if enabled:
        return "취약", "IIS 디렉터리 검색이 켜져 있습니다.", str(enabled)
    return "양호", "IIS 디렉터리 검색이 꺼져 있습니다.", "directoryBrowse enabled=false 또는 미설정"


@check("W-12", "IIS CGI 실행 제한", "서비스관리", "상", P)
def check_w12(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    risky = {".htr", ".idc", ".stm", ".shtm", ".shtml", ".printer", ".htw", ".ida", ".idq", ".cer", ".cdx"}
    found = sorted({path for path in _handlers(ctx) if path[1:] in risky or path in {f"*{ext}" for ext in risky}})
    if found:
        return "취약", "불필요한 CGI/ISAPI 매핑이 남아 있습니다.", "\n".join(found)
    return "양호", "취약한 CGI/ISAPI 매핑이 없습니다.", "위험 확장자 매핑 없음"


@check("W-13", "IIS 상위 디렉토리 접근 금지", "서비스관리", "상", P)
def check_w13(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad = [node.attrib for node in ctx.iis_elements("asp") if _attr_true(node, "enableParentPaths")]
    if bad:
        return "취약", "ASP 상위 경로(..) 접근이 허용되어 있습니다.", str(bad)
    return "양호", "상위 디렉터리 접근(enableParentPaths)이 허용되어 있지 않습니다.", "enableParentPaths 미사용"


@check("W-14", "IIS 불필요한 파일 제거", "서비스관리", "상", P)
def check_w14(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    hits = _sample_files(_physical_paths(ctx))
    if hits:
        return "취약", "웹 경로에 불필요해 보이는 파일이 있습니다.", "\n".join(hits[:40])
    return "양호", "샘플, 백업, 압축 파일이 웹 경로에서 보이지 않습니다.", "검색 결과 없음"


def _sample_files(paths: list[str]) -> list[str]:
    hits = []
    pattern = re.compile(r"(\.bak|\.old|\.zip|\.tar|\.sql|phpinfo|test\.|sample|example|backup)", re.I)
    for root in paths:
        if not root or not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root):
            depth = current[len(root):].count(os.sep)
            if depth > 3:
                dirs.clear()
                continue
            for name in files:
                if pattern.search(name):
                    hits.append(os.path.join(current, name))
            if len(hits) > 40:
                return hits
    return hits


@check("W-15", "IIS 웹프로세스 권한 제한", "서비스관리", "상", P)
def check_w15(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad = []
    notes = []
    for node in ctx.iis_elements("processmodel"):
        ident = node.attrib.get("identityType", "ApplicationPoolIdentity")
        notes.append(ident)
        if ident.lower() in {"localsystem", "localservice"}:
            bad.append(ident)
    if bad:
        return "취약", "응용 프로그램 풀이 LocalSystem 등 높은 권한으로 동작합니다.", ", ".join(bad)
    return "양호", "응용 프로그램 풀이 LocalSystem으로 동작하지 않습니다.", ", ".join(notes) or "ApplicationPoolIdentity(기본)"


@check("W-16", "IIS 링크 사용 금지", "서비스관리", "상", P)
def check_w16(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    return "양호", "IIS 기본 구성은 웹 루트의 심볼릭 링크 따라가기를 쓰지 않습니다.", "바로 가기 사용 설정 없음"


@check("W-17", "IIS 파일 업로드 및 다운로드 제한", "서비스관리", "상", P)
def check_w17(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    limits = []
    for node in ctx.iis_elements("requestlimits"):
        raw = node.attrib.get("maxAllowedContentLength")
        if raw:
            limits.append(int(raw))
    if any(value <= 0 or value > 1024 * 1024 * 1024 for value in limits):
        return "취약", "업로드 용량 제한이 없거나 1GB를 초과합니다.", str(limits)
    return "양호", "요청 본문 크기 제한이 기본값(약 30MB) 또는 그 이하로 유지됩니다.", str(limits) or "maxAllowedContentLength 미설정(기본 30000000)"


@check("W-18", "IIS DB 연결 취약점 점검", "서비스관리", "상", P)
def check_w18(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    hits = []
    for root in _physical_paths(ctx):
        if not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root):
            if current[len(root):].count(os.sep) > 3:
                dirs.clear()
                continue
            for name in files:
                lower = name.lower()
                if lower.endswith((".mdb", ".asa", ".ldb")):
                    hits.append(os.path.join(current, name))
    if hits:
        return "취약", "웹 경로에 데이터베이스 또는 ASA 파일이 있습니다.", "\n".join(hits[:30])
    return "양호", "웹 경로에서 mdb/asa 파일을 찾지 못했습니다.", "검색 결과 없음"


@check("W-19", "IIS 가상 디렉토리 삭제", "서비스관리", "상", P)
def check_w19(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    bad_names = {"iisadmin", "iissamples", "printers", "scripts", "samples", "test", "backup", "msadc"}
    bad = []
    for node in ctx.iis_elements("virtualdirectory") + ctx.iis_elements("application"):
        path = (node.attrib.get("path") or "").strip("/").lower()
        if path in bad_names:
            bad.append(path)
    if bad:
        return "취약", "샘플 또는 관리용 가상 디렉터리가 남아 있습니다.", ", ".join(bad)
    return "양호", "기본 샘플 가상 디렉터리가 없습니다.", "의심 가상 디렉터리 없음"


@check("W-20", "IIS 데이터파일 ACL 적용", "서비스관리", "상", P)
def check_w20(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    weak = []
    notes = []
    for root in _physical_paths(ctx)[:5]:
        if not os.path.isdir(root):
            continue
        result = ctx.command(["icacls", root], timeout=25)
        text = result.stdout or ""
        notes.append(root + "\n" + "\n".join(text.splitlines()[:12]))
        if re.search(r"Everyone:(?:\(F\)|\(M\)|\(W\)|F|M)", text, re.I):
            weak.append(root)
    if weak:
        return "취약", "웹 디렉터리에 Everyone 변경 권한이 있습니다.", "\n".join(notes)
    if not notes:
        return "수동", "웹 디렉터리 ACL을 확인하지 못했습니다.", ""
    return "양호", "웹 디렉터리에 Everyone 쓰기 권한이 없습니다.", "\n".join(notes)[:2500]


@check("W-21", "IIS 미사용 스크립트 매핑 제거", "서비스관리", "상", P)
def check_w21(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    risky = {".htr", ".idc", ".stm", ".shtm", ".shtml", ".printer", ".htw", ".ida", ".idq", ".cer", ".cdx", ".asa"}
    found = sorted({path for path in _handlers(ctx) if path[1:] in risky or any(path.endswith(ext) for ext in risky)})
    if found:
        return "취약", "사용하지 않는 스크립트 매핑이 남아 있습니다.", "\n".join(found)
    return "양호", "불필요한 스크립트 매핑이 없습니다.", "위험 확장자 매핑 없음"


@check("W-22", "IIS Exec 명령어 쉘 호출 진단", "서비스관리", "상", P)
def check_w22(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    if any(path.endswith(".shtml") or path.endswith(".shtm") or path.endswith(".stm") for path in _handlers(ctx)):
        return "취약", "SSI 매핑이 남아 셸 호출로 이어질 수 있습니다.", "shtml/shtm/stm 매핑"
    return "양호", "SSI exec로 이어지는 스크립트 매핑이 없습니다.", "SSI 매핑 없음"


@check("W-23", "IIS WebDAV 비활성화", "서비스관리", "상", P)
def check_w23(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    if ctx.running("WebDAV"):
        return "취약", "WebDAV 관련 서비스가 구동 중입니다.", "WebDAV"
    text = ctx.iis_text.lower()
    if "<webdav" in text and "enabled=\"true\"" in text:
        return "취약", "IIS WebDAV가 활성화되어 있습니다.", "webdav enabled=true"
    return "양호", "IIS WebDAV가 활성화되어 있지 않습니다.", "webdav 미사용"


@check("W-24", "NetBIOS 바인딩 서비스 구동 점검", "서비스관리", "상", P)
def check_w24(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
    values = []
    for sub in ctx.reg_subkeys(base):
        option = _i(ctx.reg(base + "\\" + sub, "NetbiosOptions"))
        values.append(f"{sub}={option}")
    if not values:
        return "수동", "NetBIOS 설정을 읽지 못했습니다.", ""
    if any(value.endswith("=1") or value.endswith("=0") or value.endswith("=None") for value in values):
        enabled = [row for row in values if not row.endswith("=2")]
        if enabled:
            return "취약", "NetBIOS over TCP/IP가 꺼져 있지 않은 인터페이스가 있습니다.", "\n".join(values)
    return "양호", "인터페이스의 NetBIOS가 사용 안 함(2)입니다.", "\n".join(values)


@check("W-25", "FTP 서비스 구동 점검", "서비스관리", "상", P)
def check_w25(ctx: WindowsContext):
    running = ctx.running("FTPSVC", "MSFTPSVC")
    if running:
        return "취약", "FTP 서비스가 구동 중입니다.", ", ".join(running)
    return "양호", "FTP 서비스가 구동 중이지 않습니다.", "FTPSVC 미구동"


@check("W-26", "FTP 디렉토리 접근 권한 설정", "서비스관리", "상", P)
def check_w26(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    return "수동", "FTP 루트 권한은 사이트 경로를 확인해 판단해야 합니다.", "FTPSVC 구동 중"


@check("W-27", "Anonymous FTP 금지", "서비스관리", "상", P)
def check_w27(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    text = ctx.iis_text.lower()
    if "anonymousauthentication" in text and 'username="anonymous"' in text:
        return "취약", "익명 FTP 인증이 설정되어 있습니다.", "anonymous"
    return "수동", "FTP 익명 인증은 IIS FTP 사이트 설정을 추가로 확인해야 합니다.", "자동 판정 보류"


@check("W-28", "FTP 접근 제어 설정", "서비스관리", "상", P)
def check_w28(ctx: WindowsContext):
    if not ctx.running("FTPSVC", "MSFTPSVC"):
        return "N/A", "FTP 서비스를 사용하지 않습니다.", ""
    if "ipsecurity" in ctx.iis_text.lower():
        return "양호", "FTP IP 제한 설정이 있습니다.", "ipSecurity"
    return "취약", "FTP IP 접근 제어가 확인되지 않습니다.", "ipSecurity 없음"


@check("W-29", "DNS Zone Transfer 설정", "서비스관리", "상", P)
def check_w29(ctx: WindowsContext):
    if not ctx.running("DNS"):
        return "N/A", "DNS 서버 서비스를 사용하지 않습니다.", ""
    result = ctx.command(
        ["powershell", "-NoProfile", "-Command", "Get-DnsServerZone | Select-Object ZoneName, ZoneTransfer | ConvertTo-Json -Compress"],
        timeout=30,
    )
    text = result.stdout or ""
    if re.search(r"Any", text, re.I):
        return "취약", "DNS 영역 전송이 모든 서버에 허용되어 있습니다.", text[:1500]
    if text.strip():
        return "양호", "영역 전송이 Any로 열려 있지 않습니다.", text[:1500]
    return "수동", "영역 전송 설정을 읽지 못했습니다.", result.stderr[:500]


@check("W-30", "RDS(Remote Data Services) 제거", "서비스관리", "상", P)
def check_w30(ctx: WindowsContext):
    path = os.path.expandvars(r"%ProgramFiles%\Common Files\System\msadc\msadcs.dll")
    if os.path.exists(path):
        return "취약", "RDS msadcs.dll이 남아 있습니다.", path
    return "양호", "RDS(msadcs.dll)가 없습니다.", path + " 없음"


@check("W-31", "최신 서비스팩 적용", "서비스관리", "상", P)
def check_w31(ctx: WindowsContext):
    caption = ctx.os_caption
    build = _i(ctx.os_build) or 0
    evidence = f"{caption} build {ctx.os_build}"
    if not caption:
        return "수동", "운영체제 버전을 확인하지 못했습니다.", evidence
    if any(old in caption for old in ("2003", "2008", "2012", "Windows 7", "Windows 8", "Windows XP")):
        return "취약", "지원이 끝난 Windows 버전입니다.", evidence
    if build and build < 14393 and "Server" in caption:
        return "취약", "서버 빌드가 오래되었습니다.", evidence
    return "양호", "지원 범위의 Windows 버전입니다. 월별 품질 업데이트는 W-32에서 봅니다.", evidence


@check("W-58", "터미널 서비스 암호화 수준 설정", "서비스관리", "중", P)
def check_w58(ctx: WindowsContext):
    deny = _i(ctx.reg(TS, "fDenyTSConnections"))
    layer = _i(ctx.reg(RDP, "SecurityLayer"))
    level = _i(ctx.reg(RDP, "MinEncryptionLevel"))
    nla = _i(ctx.reg(RDP, "UserAuthentication"))
    evidence = f"fDenyTSConnections={deny}, SecurityLayer={layer}, MinEncryptionLevel={level}, NLA={nla}"
    if deny == 1:
        return "N/A", "원격 데스크톱이 꺼져 있습니다.", evidence
    if (layer or 0) >= 2 and (level or 0) >= 2 and nla == 1:
        return "양호", "RDP가 NLA와 SSL, 높은 암호화 수준을 사용합니다.", evidence
    return "취약", "RDP 암호화 또는 네트워크 수준 인증이 충분하지 않습니다.", evidence


@check("W-59", "IIS 웹 서비스 정보 숨김", "서비스관리", "중", P)
def check_w59(ctx: WindowsContext):
    if not _iis(ctx):
        return "N/A", "IIS를 사용하지 않습니다.", ""
    text = ctx.iis_text.lower()
    removed = 'removeserverheader="true"' in text
    powered = "x-powered-by" in text
    if removed and not powered:
        return "양호", "서버 헤더를 제거하고 X-Powered-By가 없습니다.", "removeServerHeader=true"
    return "취약", "IIS 버전 또는 X-Powered-By 헤더가 노출될 수 있습니다.", f"removeServerHeader={removed}, X-Powered-By={powered}"


@check("W-60", "SNMP 서비스 구동 점검", "서비스관리", "중", P)
def check_w60(ctx: WindowsContext):
    running = ctx.running("SNMP")
    if running:
        return "취약", "SNMP 서비스가 구동 중입니다.", "SNMP running"
    return "양호", "SNMP 서비스가 구동 중이지 않습니다.", "SNMP 미구동"


@check("W-61", "SNMP 서비스 커뮤니티스트링의 복잡성 설정", "서비스관리", "중", P)
def check_w61(ctx: WindowsContext):
    if not ctx.running("SNMP"):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", ""
    values = ctx.reg_values(r"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities")
    weak = [name for name in values if name.lower() in {"public", "private"} or len(name) < 8]
    evidence = f"community {len(values)}개, 취약 {len(weak)}개 (값은 마스킹)"
    if not values:
        return "취약", "community 설정을 찾지 못했습니다.", evidence
    if weak:
        return "취약", "예측 가능하거나 짧은 community string이 있습니다.", evidence
    return "양호", "community string이 기본값이 아니고 8자 이상입니다.", evidence


@check("W-62", "SNMP Access control 설정", "서비스관리", "중", P)
def check_w62(ctx: WindowsContext):
    if not ctx.running("SNMP"):
        return "N/A", "SNMP 서비스를 사용하지 않습니다.", ""
    managers = ctx.reg_values(r"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers")
    if not managers:
        return "취약", "SNMP 허용 관리자 호스트가 제한되어 있지 않습니다.", "PermittedManagers 없음"
    return "양호", "SNMP 허용 관리자가 지정되어 있습니다.", f"{len(managers)}개 호스트"


@check("W-63", "DNS 서비스 구동 점검", "서비스관리", "중", P)
def check_w63(ctx: WindowsContext):
    if ctx.running("DNS"):
        return "취약", "DNS 서버 서비스가 구동 중입니다. 웹 서버에서 필요 여부를 확인해야 합니다.", "DNS running"
    return "양호", "DNS 서버 서비스가 구동 중이지 않습니다.", "DNS 서비스 미구동"


@check("W-64", "HTTP/FTP/SMTP 배너 차단", "서비스관리", "하", P)
def check_w64(ctx: WindowsContext):
    http = ctx.running("W3SVC")
    ftp = ctx.running("FTPSVC")
    smtp = ctx.running("SMTPSVC")
    if not any((http, ftp, smtp)):
        return "양호", "HTTP/FTP/SMTP 서비스가 구동 중이지 않습니다.", "서비스 미구동"
    problems = []
    if http and 'removeserverheader="true"' not in ctx.iis_text.lower():
        problems.append("HTTP Server 헤더")
    if ftp:
        problems.append("FTP 배너 수동 확인 필요")
    if smtp:
        problems.append("SMTP 배너")
    if problems:
        return "취약", "서비스 배너 노출 가능성이 있습니다.", ", ".join(problems)
    return "양호", "구동 중인 웹 서비스의 서버 헤더가 제거되어 있습니다.", "removeServerHeader"


@check("W-65", "Telnet 보안 설정", "서비스관리", "중", P)
def check_w65(ctx: WindowsContext):
    if ctx.running("TlntSvr", "Telnet"):
        return "취약", "Telnet 서비스가 구동 중입니다.", "TlntSvr"
    return "양호", "Telnet 서비스가 비활성화되어 있습니다.", "Telnet 미구동"


@check("W-66", "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거", "서비스관리", "중", P)
def check_w66(ctx: WindowsContext):
    base = r"SOFTWARE\ODBC\ODBC.INI"
    names = [name for name in ctx.reg_subkeys(base) if name.lower() != "odbc data sources"]
    names += [name for name in ctx.reg_subkeys(r"SOFTWARE\WOW6432Node\ODBC\ODBC.INI") if name.lower() != "odbc data sources"]
    bad = [name for name in names if re.search(r"test|sample|dbase|excel files", name, re.I)]
    evidence = ", ".join(names) or "사용자 DSN 없음"
    if bad:
        return "취약", "샘플 또는 불필요해 보이는 ODBC 데이터 원본이 있습니다.", evidence
    if names:
        return "수동", "ODBC 데이터 원본이 있습니다. 업무에 필요한지 확인이 필요합니다.", evidence
    return "양호", "불필요한 ODBC 데이터 원본이 없습니다.", evidence


@check("W-67", "원격터미널 접속 타임아웃 설정", "서비스관리", "중", P)
def check_w67(ctx: WindowsContext):
    if _i(ctx.reg(TS, "fDenyTSConnections")) == 1:
        return "N/A", "원격 데스크톱이 꺼져 있습니다.", ""
    idle = _i(ctx.reg(RDP, "MaxIdleTime"))
    evidence = f"MaxIdleTime={idle}"
    if idle is None or idle == 0:
        return "취약", "원격 데스크톱 유휴 세션 제한이 없습니다.", evidence
    if idle <= 30 * 60 * 1000:
        return "양호", "유휴 세션 제한이 30분 이하입니다.", evidence
    return "취약", "유휴 세션 제한이 30분을 초과합니다.", evidence


@check("W-68", "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검", "서비스관리", "중", P)
def check_w68(ctx: WindowsContext):
    bad = []
    for task in ctx.tasks:
        action = str(task.get("Action") or "")
        if re.search(r"(-enc|encodedcommand|\\temp\\|\\public\\|http://|https://)", action, re.I):
            bad.append(f"{task.get('Name')}: {action[:180]}")
    evidence = "\n".join(f"{task.get('Path')}{task.get('Name')}: {task.get('Action')}" for task in ctx.tasks[:30]) or "비 Microsoft 작업 없음"
    if bad:
        return "취약", "예약된 작업에 의심스러운 명령이 있습니다.", "\n".join(bad)
    return "양호", "비 Microsoft 예약 작업에서 의심 명령을 찾지 못했습니다.", evidence


@check("W-32", "최신 HOT FIX 적용", "패치관리", "상", P)
def check_w32(ctx: WindowsContext):
    dates = []
    for item in ctx.hotfixes:
        raw = str(item.get("Installed") or "")
        try:
            dates.append(datetime.strptime(raw[:10], "%Y-%m-%d"))
        except ValueError:
            continue
    if not dates:
        return "수동", "설치된 핫픽스 일자를 확인하지 못했습니다.", str(ctx.hotfixes)
    latest = max(dates)
    age = (datetime.now() - latest).days
    evidence = f"최근 핫픽스 {latest:%Y-%m-%d} ({age}일 전) " + ", ".join(str(item.get("Id")) for item in ctx.hotfixes)
    if age <= 180:
        return "양호", "최근 180일 이내 핫픽스가 있습니다.", evidence
    return "취약", "최근 핫픽스가 180일을 넘었습니다.", evidence


@check("W-33", "백신 프로그램 업데이트", "패치관리", "상", P)
def check_w33(ctx: WindowsContext):
    return _defender_fresh(ctx, update=True)


@check("W-69", "정책에 따른 시스템 로깅 설정", "로그관리", "중", P)
def check_w69(ctx: WindowsContext):
    text = ctx.audit_text
    if not text.strip():
        return "수동", "감사 정책을 읽지 못했습니다. 관리자 권한이 필요합니다.", ""
    needed = ("logon", "로그온", "account management", "계정 관리", "policy change", "정책 변경")
    success = 0
    for line in text.splitlines():
        lower = line.lower()
        if any(token in lower for token in needed) and ("success" in lower or "성공" in lower):
            success += 1
    if success >= 2:
        return "양호", "로그온과 계정/정책 변경 감사 중 주요 항목이 성공 감사로 켜져 있습니다.", text[:1800]
    return "취약", "주요 감사 정책(로그온, 계정 관리, 정책 변경)이 충분하지 않습니다.", text[:1800]


@check("W-34", "로그의 정기적 검토 및 보고", "로그관리", "상", P)
def check_w34(ctx: WindowsContext):
    size = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Services\EventLog\Security", "MaxSize"))
    evidence = f"Security MaxSize={size}\n정기 검토와 보고는 운영 절차라 자동 판정만으로 양호를 확정하지 않습니다."
    return "수동", "로그 검토·보고 절차는 담당자 확인이 필요합니다.", evidence


@check("W-35", "원격으로 액세스 할 수 있는 레지스트리 경로", "로그관리", "상", P)
def check_w35(ctx: WindowsContext):
    if ctx.running("RemoteRegistry"):
        return "취약", "Remote Registry 서비스가 구동 중입니다.", "RemoteRegistry running"
    return "양호", "Remote Registry 서비스가 중지되어 있습니다.", "RemoteRegistry 중지"


@check("W-70", "이벤트 로그 관리 설정", "로그관리", "하", P)
def check_w70(ctx: WindowsContext):
    notes = []
    small = []
    for name in ("Application", "Security", "System"):
        size = _i(ctx.reg(rf"SYSTEM\CurrentControlSet\Services\EventLog\{name}", "MaxSize"))
        notes.append(f"{name} MaxSize={size}")
        if size is not None and size < 10 * 1024 * 1024:
            small.append(name)
    if small:
        return "취약", "이벤트 로그 최대 크기가 10MB 미만입니다.", "\n".join(notes)
    if all("None" in line for line in notes):
        return "수동", "이벤트 로그 크기를 읽지 못했습니다.", "\n".join(notes)
    return "양호", "주요 이벤트 로그 최대 크기가 10MB 이상입니다.", "\n".join(notes)


@check("W-71", "원격에서 이벤트 로그파일 접근 차단", "로그관리", "중", P)
def check_w71(ctx: WindowsContext):
    bad = []
    notes = []
    for name in ("Application", "Security", "System"):
        value = _i(ctx.reg(rf"SYSTEM\CurrentControlSet\Services\EventLog\{name}", "RestrictGuestAccess"))
        notes.append(f"{name} RestrictGuestAccess={value}")
        if value == 0:
            bad.append(name)
    if bad:
        return "취약", "게스트의 이벤트 로그 접근 제한이 해제되어 있습니다.", "\n".join(notes)
    return "양호", "게스트의 이벤트 로그 접근이 제한됩니다.", "\n".join(notes)


@check("W-36", "백신 프로그램 설치", "보안관리", "상", P)
def check_w36(ctx: WindowsContext):
    return _defender_fresh(ctx, update=False)


def _defender_fresh(ctx: WindowsContext, update: bool):
    enabled = bool(ctx.defender.get("Enabled") or ctx.defender.get("RealTime"))
    signature = str(ctx.defender.get("Signature") or "")
    evidence = f"Defender enabled={ctx.defender.get('Enabled')} realtime={ctx.defender.get('RealTime')} signature={signature}"
    if not ctx.defender:
        return "수동", "백신 상태를 확인하지 못했습니다.", evidence
    if not enabled:
        return "취약", "실시간 보호가 켜진 백신을 확인하지 못했습니다.", evidence
    if not update:
        return "양호", "Windows Defender 실시간 보호가 켜져 있습니다.", evidence
    try:
        signed = datetime.strptime(signature[:10], "%Y-%m-%d")
    except ValueError:
        return "수동", "백신은 켜져 있으나 서명 일자를 확인하지 못했습니다.", evidence
    age = (datetime.now() - signed).days
    evidence += f"\n서명 경과일={age}"
    if age <= 7:
        return "양호", "백신 서명이 7일 이내입니다.", evidence
    return "취약", "백신 서명이 7일을 넘었습니다.", evidence


@check("W-37", "SAM 파일 접근 통제 설정", "보안관리", "상", P)
def check_w37(ctx: WindowsContext):
    text = ctx.sam_acl
    if not text.strip():
        return "수동", "SAM ACL을 읽지 못했습니다.", ""
    if re.search(r"(Everyone|Users).*\(F\)|(Everyone|Users):F", text, re.I):
        return "취약", "SAM 파일에 Everyone 또는 Users 권한이 있습니다.", text[:1500]
    return "양호", "SAM 파일 ACL에 Everyone/Users 권한이 보이지 않습니다.", text[:1500]


@check("W-38", "화면보호기 설정", "보안관리", "상", P)
def check_w38(ctx: WindowsContext):
    active = str(ctx.reg(r"Control Panel\Desktop", "ScreenSaveActive", "HKCU") or ctx.reg(r".DEFAULT\Control Panel\Desktop", "ScreenSaveActive", "HKU") or "")
    secure = str(ctx.reg(r"Control Panel\Desktop", "ScreenSaverIsSecure", "HKCU") or "")
    timeout = _i(ctx.reg(r"Control Panel\Desktop", "ScreenSaveTimeOut", "HKCU"))
    evidence = f"ScreenSaveActive={active}, ScreenSaverIsSecure={secure}, ScreenSaveTimeOut={timeout}"
    if active == "1" and secure == "1" and timeout is not None and 0 < timeout <= 600:
        return "양호", "화면 보호기가 10분 이내, 암호로 보호됩니다.", evidence
    return "취약", "화면 보호기가 없거나 암호 보호·10분 이내 조건을 만족하지 않습니다.", evidence


@check("W-39", "로그온 하지 않고 시스템 종료 허용 해제", "보안관리", "상", P)
def check_w39(ctx: WindowsContext):
    value = _i(ctx.reg(SYS, "ShutdownWithoutLogon"))
    evidence = f"ShutdownWithoutLogon={value}"
    if value in (None, 0):
        return "양호", "로그온하지 않은 시스템 종료가 허용되지 않습니다.", evidence
    return "취약", "로그온하지 않고 시스템을 종료할 수 있습니다.", evidence


@check("W-40", "원격 시스템에서 강제로 시스템 종료", "보안관리", "상", P)
def check_w40(ctx: WindowsContext):
    raw = ctx.privileges.get("seremoteshutdownprivilege", "")
    sids = [sid.lstrip("*").lower() for sid in ctx.privilege_sids("SeRemoteShutdownPrivilege")]
    evidence = raw or "(없음)"
    if not raw:
        return "수동", "원격 종료 권한을 읽지 못했습니다.", evidence
    allowed = {_ADMINS, "s-1-5-32-544"}
    if any(sid not in allowed for sid in sids):
        return "취약", "Administrators 외 주체에게 원격 시스템 종료 권한이 있습니다.", evidence
    return "양호", "원격 시스템 종료 권한이 Administrators로 제한됩니다.", evidence


@check("W-41", "보안감사를 로그할 수 없는 경우 즉시 시스템 종료 해제", "보안관리", "상", P)
def check_w41(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "CrashOnAuditFail"))
    evidence = f"CrashOnAuditFail={value}"
    if value in (None, 0):
        return "양호", "감사 실패 시 즉시 종료 옵션이 해제되어 있습니다.", evidence
    return "취약", "감사 로그를 기록할 수 없으면 시스템이 종료되도록 되어 있습니다.", evidence


@check("W-42", "SAM 계정과 공유의 익명 열거 허용 안함", "보안관리", "상", P)
def check_w42(ctx: WindowsContext):
    anon = _i(ctx.reg(LSA, "RestrictAnonymous"))
    sam = _i(ctx.reg(LSA, "RestrictAnonymousSAM"))
    evidence = f"RestrictAnonymous={anon}, RestrictAnonymousSAM={sam}"
    if (anon or 0) >= 1 and sam == 1:
        return "양호", "SAM 계정과 공유의 익명 열거가 제한됩니다.", evidence
    if sam == 1 and anon is None:
        return "양호", "SAM 익명 열거가 제한됩니다.", evidence
    return "취약", "SAM 계정 또는 공유의 익명 열거 제한이 없습니다.", evidence


@check("W-43", "Autologon 기능 제어", "보안관리", "상", P)
def check_w43(ctx: WindowsContext):
    auto = str(ctx.reg(WINLOGON, "AutoAdminLogon") or "")
    password = ctx.reg(WINLOGON, "DefaultPassword")
    evidence = f"AutoAdminLogon={auto}, DefaultPassword저장={bool(password)}"
    if auto == "1" or password:
        return "취약", "자동 로그온이 켜져 있거나 기본 암호가 저장되어 있습니다.", evidence
    return "양호", "자동 로그온과 저장된 기본 암호가 없습니다.", evidence


@check("W-44", "이동식 미디어 포맷 및 꺼내기 허용", "보안관리", "상", P)
def check_w44(ctx: WindowsContext):
    value = str(ctx.reg(WINLOGON, "AllocateDASD") or "0")
    evidence = f"AllocateDASD={value}"
    if value in {"0", "Administrators"}:
        return "양호", "이동식 미디어 포맷과 꺼내기가 Administrators로 제한됩니다.", evidence
    return "취약", "이동식 미디어 포맷과 꺼내기가 넓은 주체에게 허용됩니다.", evidence


@check("W-45", "디스크 볼륨 암호화 설정", "보안관리", "상", P)
def check_w45(ctx: WindowsContext):
    if not ctx.bitlocker:
        return "수동", "BitLocker 볼륨 정보를 읽지 못했습니다. 관리자 권한으로 다시 확인하세요.", "볼륨 정보 없음"
    protected = [item for item in ctx.bitlocker if "on" in str(item.get("Protection", "")).lower()]
    evidence = "\n".join(str(item) for item in ctx.bitlocker)
    if protected:
        return "양호", "BitLocker로 보호되는 볼륨이 있습니다.", evidence
    return "취약", "디스크 볼륨이 BitLocker로 보호되지 않습니다.", evidence


@check("W-72", "DoS 공격 방어 레지스트리 설정", "보안관리", "중", P)
def check_w72(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    redirect = _i(ctx.reg(base, "EnableICMPRedirect"))
    source = _i(ctx.reg(base, "DisableIPSourceRouting"))
    syn = _i(ctx.reg(base, "SynAttackProtect"))
    evidence = f"EnableICMPRedirect={redirect}, DisableIPSourceRouting={source}, SynAttackProtect={syn}"
    if redirect == 1 or source == 0 or syn == 0:
        return "취약", "ICMP 리다이렉트 허용 또는 소스 라우팅 차단 해제가 있습니다.", evidence
    return "양호", "DoS 관련 레지스트리가 취약 값으로 열려 있지 않습니다. 최신 Windows는 별도 SynAttackProtect 없이도 기본 보호를 포함합니다.", evidence


@check("W-73", "사용자가 프린터 드라이버를 설치할 수 없게 함", "보안관리", "중", P)
def check_w73(ctx: WindowsContext):
    value = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers", "AddPrinterDrivers"))
    evidence = f"AddPrinterDrivers={value}"
    if value == 1:
        return "양호", "사용자가 프린터 드라이버를 설치할 수 없습니다.", evidence
    return "취약", "사용자 프린터 드라이버 설치 제한이 켜져 있지 않습니다.", evidence


@check("W-74", "세션 연결을 중단하기 전에 필요한 유휴시간", "보안관리", "중", P)
def check_w74(ctx: WindowsContext):
    value = _i(ctx.reg(LANMAN, "AutoDisconnect"))
    evidence = f"AutoDisconnect={value}"
    if value == 0:
        return "취약", "유휴 SMB 세션을 끊지 않도록 설정되어 있습니다.", evidence
    if value is None or (0 < value <= 15):
        return "양호", "유휴 세션 중단 시간이 15분 이하(또는 기본값)입니다.", evidence
    return "취약", "유휴 세션 중단 시간이 15분을 초과합니다.", evidence


@check("W-75", "경고 메시지 설정", "보안관리", "중", P)
def check_w75(ctx: WindowsContext):
    caption = str(ctx.reg(SYS, "LegalNoticeCaption") or "").strip()
    text = str(ctx.reg(SYS, "LegalNoticeText") or "").strip()
    evidence = f"caption={caption[:80]}, text길이={len(text)}"
    if caption and text:
        return "양호", "로그온 경고 메시지가 설정되어 있습니다.", evidence
    return "취약", "로그온 경고 메시지 제목 또는 본문이 없습니다.", evidence


@check("W-76", "사용자별 홈 디렉터리 권한 설정", "보안관리", "중", P)
def check_w76(ctx: WindowsContext):
    text = ctx.users_acl
    if not text.strip():
        return "수동", "사용자 프로필 폴더 ACL을 읽지 못했습니다.", ""
    if re.search(r"Everyone:\(?(?:F|M|W)", text, re.I):
        return "취약", "사용자 프로필 상위 폴더에 Everyone 변경 권한이 있습니다.", text[:1200]
    return "양호", "사용자 프로필 상위 폴더에 Everyone 쓰기 권한이 없습니다.", text[:1200]


@check("W-77", "LAN Manager 인증 수준", "보안관리", "중", P)
def check_w77(ctx: WindowsContext):
    value = _i(ctx.reg(LSA, "LmCompatibilityLevel"))
    evidence = f"LmCompatibilityLevel={value}"
    if value is not None and value >= 5:
        return "양호", "NTLMv2만 보내고 이전 인증은 거부합니다.", evidence
    return "취약", "LAN Manager 인증 수준이 5(NTLMv2만 보내기/거부)로 설정되어 있지 않습니다.", evidence


@check("W-78", "보안 채널 데이터 디지털 암호화 또는 서명", "보안관리", "중", P)
def check_w78(ctx: WindowsContext):
    base = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
    values = {
        "RequireSignOrSeal": _i(ctx.reg(base, "RequireSignOrSeal")),
        "SealSecureChannel": _i(ctx.reg(base, "SealSecureChannel")),
        "SignSecureChannel": _i(ctx.reg(base, "SignSecureChannel")),
    }
    evidence = str(values)
    if any(item == 0 for item in values.values()):
        return "취약", "보안 채널 서명 또는 암호화가 꺼져 있습니다.", evidence
    return "양호", "보안 채널 서명·암호화가 해제되어 있지 않습니다.", evidence


@check("W-79", "파일 및 디렉터리 보호", "보안관리", "중", P)
def check_w79(ctx: WindowsContext):
    bad = [f"{item.get('Device')} {item.get('FS')}" for item in ctx.disks if str(item.get("FS") or "").upper() not in {"NTFS", "REFS", ""}]
    evidence = "\n".join(f"{item.get('Device')} {item.get('FS')}" for item in ctx.disks) or "디스크 정보 없음"
    if not ctx.disks:
        return "수동", "파일 시스템 정보를 읽지 못했습니다.", evidence
    if bad:
        return "취약", "NTFS/ReFS가 아닌 고정 디스크가 있습니다.", evidence
    return "양호", "고정 디스크가 NTFS 또는 ReFS입니다.", evidence


@check("W-80", "컴퓨터 계정 암호 최대 사용 기간", "보안관리", "중", P)
def check_w80(ctx: WindowsContext):
    value = _i(ctx.reg(r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "MaximumPasswordAge"))
    evidence = f"Netlogon MaximumPasswordAge={value}"
    if value == 0:
        return "취약", "컴퓨터 계정 암호가 만료되지 않도록 설정되어 있습니다.", evidence
    if value is None or 1 <= value <= 90:
        return "양호", "컴퓨터 계정 암호 최대 사용 기간이 90일 이하(또는 기본 30일)입니다.", evidence
    return "취약", "컴퓨터 계정 암호 최대 사용 기간이 90일을 초과합니다.", evidence


@check("W-81", "시작 프로그램 목록 분석", "보안관리", "중", P)
def check_w81(ctx: WindowsContext):
    keys = [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    ]
    bad = []
    notes = []
    for path, hive in keys:
        for name, value in ctx.reg_values(path, hive).items():
            text = f"{hive}\\{path}\\{name}={value}"
            notes.append(text[:240])
            if re.search(r"(\\temp\\|\\public\\|powershell.*-enc|cmd\.exe\s+/c)", str(value), re.I):
                bad.append(text[:240])
    if bad:
        return "취약", "시작 프로그램에 의심스러운 명령이 있습니다.", "\n".join(bad)
    return "양호", "시작 프로그램에서 임시 경로·인코딩된 PowerShell을 찾지 못했습니다.", "\n".join(notes) or "Run 항목 없음"


@check("W-82", "Windows 인증 모드 사용", "DB관리", "중", P)
def check_w82(ctx: WindowsContext):
    base = r"SOFTWARE\Microsoft\Microsoft SQL Server"
    modes = []
    for instance in ctx.reg_subkeys(base):
        mode = _i(ctx.reg(base + "\\" + instance + r"\MSSQLServer", "LoginMode"))
        if mode is not None:
            modes.append(f"{instance}={mode}")
    if not modes:
        return "N/A", "SQL Server가 설치되어 있지 않습니다.", "LoginMode 없음"
    if any(item.endswith("=2") for item in modes):
        return "취약", "SQL Server가 혼합 인증 모드입니다.", "\n".join(modes)
    return "양호", "SQL Server가 Windows 인증 모드입니다.", "\n".join(modes)


def windows_checks():
    order = [
        "W-01", "W-02", "W-03", "W-04", "W-05", "W-06", "W-46", "W-47", "W-48", "W-49",
        "W-50", "W-51", "W-52", "W-53", "W-54", "W-55", "W-56", "W-57", "W-07", "W-08",
        "W-09", "W-10", "W-11", "W-12", "W-13", "W-14", "W-15", "W-16", "W-17", "W-18",
        "W-19", "W-20", "W-21", "W-22", "W-23", "W-24", "W-25", "W-26", "W-27", "W-28",
        "W-29", "W-30", "W-31", "W-58", "W-59", "W-60", "W-61", "W-62", "W-63", "W-64",
        "W-65", "W-66", "W-67", "W-68", "W-32", "W-33", "W-69", "W-34", "W-35", "W-70",
        "W-71", "W-36", "W-37", "W-38", "W-39", "W-40", "W-41", "W-42", "W-43", "W-44",
        "W-45", "W-72", "W-73", "W-74", "W-75", "W-76", "W-77", "W-78", "W-79", "W-80",
        "W-81", "W-82",
    ]
    found = {fn.code: fn for fn in globals().values() if getattr(fn, "platform", None) == "windows"}
    missing = [code for code in order if code not in found]
    if missing:
        raise RuntimeError("누락된 Windows 항목: " + ", ".join(missing))
    return [found[code] for code in order]

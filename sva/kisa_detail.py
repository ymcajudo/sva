"""항목별 점검 명령과 조치 설명.

점검 명령은 보고서의 상세에 그대로 보이고,
조치는 remediate.py 가 사용자 확인 뒤에만 실행한다.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Guide:
    reason: str
    change: str
    benefit: str
    kind: str = "없음"
    recommend: str = ""
    arg: str = ""


PROBES: dict[str, str] = {}
GUIDES: dict[str, Guide] = {}


def add(code, probe, reason, change, benefit, kind="없음", recommend="", arg=""):
    PROBES[code] = probe.strip()
    GUIDES[code] = Guide(reason, change, benefit, kind, recommend, arg)


add(
    "U-01",
    "ps -ef | grep -E 'sshd|telnet'\nsystemctl is-active sshd\ngrep -i PermitRootLogin /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf\n기준: PermitRootLogin no 이고 Telnet이 꺼져 있으면 양호",
    "root로 SSH나 Telnet에 바로 들어오면 비밀번호 탈취만으로 서버 전체가 넘어갑니다.",
    "/etc/ssh/sshd_config 의 PermitRootLogin 을 no 로 바꾸고, sshd -t 가 통과하면 sshd를 다시 읽습니다.",
    "root 직접 원격 접속이 막혀 일반 계정으로 들어온 뒤 su나 sudo만 허용됩니다.",
    "sshd",
    "no",
)
add(
    "U-02",
    "grep -E 'PASS_(MAX|MIN)_DAYS|PASS_MIN_LEN' /etc/login.defs\ncat /etc/security/pwquality.conf\n기준: 최대 90일 이하, 최소 1일 이상, 길이 8자 이상, 복잡도 설정이면 양호",
    "짧거나 오래 쓰는 비밀번호는 추측과 재사용에 약합니다.",
    "/etc/login.defs 의 기간·길이와 /etc/security/pwquality.conf 의 minlen, 문자 종류를 권고값으로 맞춥니다.",
    "비밀번호가 90일 안에 바뀌고, 하루 안에 다시 바꾸지 못하며, 8자 이상과 문자 종류를 요구합니다.",
    "policy",
    "90,1,8",
)
add(
    "U-03",
    "grep -R deny /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/security/faillock.conf\n기준: 실패 5회 이하이면 양호",
    "잠금 횟수가 없으면 비밀번호를 계속 찍어 볼 수 있습니다.",
    "/etc/security/faillock.conf 의 deny 를 바꿉니다. pam에 pam_faillock 줄이 없으면 그 사실을 알리고 설정 파일만 저장합니다.",
    "연속 로그인 실패가 기준 횟수에 도달하면 계정이 잠깁니다.",
    "faillock",
    "5",
)
add("U-04", "cat /etc/passwd\nls -l /etc/shadow\n기준: shadow가 있고 passwd 암호 필드가 x 이면 양호", "암호가 passwd에 있으면 일반 사용자도 암호 해시를 읽습니다.", "shadow를 쓰도록 pwconv 가 필요한 경우가 많습니다. 계정 잠금 위험이 있어 자동으로 바꾸지 않습니다.", "암호 해시가 root만 읽는 shadow로 분리됩니다.")
add("U-05", "awk -F: '$3==0 {print}' /etc/passwd\n기준: UID 0 이 root뿐이면 양호", "root와 같은 UID를 가진 계정은 사실상 관리자입니다.", "해당 계정의 UID를 바꾸거나 계정을 제거해야 합니다. 잘못된 삭제는 로그인을 막으므로 자동으로 하지 않습니다.", "root 외 계정이 관리자 UID를 갖지 않습니다.")
add("U-06", "ls -l /usr/bin/su\ngrep pam_wheel /etc/pam.d/su\n기준: pam_wheel 이 wheel 그룹으로 제한되면 양호", "누구나 su를 실행하면 root 비밀번호만 알면 권한이 올라갑니다.", "/etc/pam.d/su 에 pam_wheel 을 넣고 사용자를 wheel 그룹에만 넣어야 합니다. 그룹 구성은 담당자가 정해야 하므로 자동으로 바꾸지 않습니다.", "su는 wheel 등 지정 그룹만 사용할 수 있습니다.")
add("U-07", "awk -F: '($7 !~ /nologin|false/) {print $1}' /etc/passwd\n기준: 테스트·미사용 로그인 계정이 없으면 양호", "쓰지 않는 계정은 방치된 비밀번호로 들어올 경로가 됩니다.", "퇴직·테스트 계정을 잠그거나 삭제합니다. 누구를 지울지는 업무 확인이 필요해 자동으로 하지 않습니다.", "불필요 계정이 로그인할 수 없습니다.")
add("U-08", "grep '^wheel\\|^root:' /etc/group\n기준: 관리자 그룹 멤버가 최소이면 양호", "관리자 그룹이 넓으면 그 계정 탈취가 곧 root입니다.", "wheel/root 그룹에서 불필요 계정을 뺍니다. 누구를 뺄지는 확인이 필요해 자동으로 하지 않습니다.", "관리자 권한 계정이 최소로 남습니다.")
add("U-09", "awk -F: '{print $3}' /etc/group\n기준: 멤버 없는 불필요 그룹이 없으면 양호", "쓰이지 않는 그룹은 권한을 숨기는 자리가 됩니다.", "불필요 GID를 groupdel 로 제거합니다. 시스템 그룹을 지우면 서비스가 깨질 수 있어 자동으로 하지 않습니다.", "계정과 연결되지 않은 불필요 그룹이 없습니다.")
add("U-10", "awk -F: '{print $3}' /etc/passwd | sort | uniq -d\n기준: 같은 UID가 없으면 양호", "UID가 같으면 서로의 파일을 자기 파일처럼 다룹니다.", "한쪽 계정의 UID를 usermod 로 바꿉니다. 파일 소유가 꼬일 수 있어 자동으로 하지 않습니다.", "계정마다 UID가 달라집니다.")
add("U-11", "awk -F: '{print $1,$7}' /etc/passwd\n기준: 시스템 계정 셸이 nologin 또는 false 이면 양호", "로그인이 필요 없는 계정에 셸이 있으면 그 계정으로 명령이 실행됩니다.", "해당 계정의 셸을 usermod -s /sbin/nologin 으로 바꿉니다. 대상 계정 선별이 필요해 자동으로 하지 않습니다.", "시스템 계정으로 대화형 로그인할 수 없습니다.")
add(
    "U-12",
    "grep -R TMOUT /etc/profile /etc/profile.d /etc/bashrc\n기준: TMOUT 이 600초 이하이면 양호",
    "자리를 비운 세션이 그대로 남으면 지나가던 사람이 명령을 실행합니다.",
    "/etc/profile.d/sva-tmout.sh 에 TMOUT 을 넣고 내보내기합니다.",
    "입력이 없는 세션이 지정 시간 뒤 종료됩니다.",
    "tmout",
    "600",
)
add(
    "U-13",
    "grep ENCRYPT_METHOD /etc/login.defs\nawk -F: '{print $2}' /etc/shadow | cut -c1-3\n기준: SHA-256 이상이면 양호",
    "DES나 MD5 해시는 현대 장비로 빠르게 맞출 수 있습니다.",
    "/etc/login.defs 의 ENCRYPT_METHOD 를 SHA512 로 바꿉니다. 이미 저장된 해시는 다음 비밀번호 변경 때 바뀝니다.",
    "새로 바꾸는 비밀번호가 SHA-512로 저장됩니다.",
    "hash",
    "SHA512",
)
add("U-14", "echo \"$PATH\"\nls -ld /root /usr/bin /usr/sbin\n기준: PATH에 . 이나 빈 경로가 없고 root 홈이 안전하면 양호", "PATH 앞에 현재 디렉터리가 있으면 가짜 명령이 먼저 실행됩니다.", "root의 PATH와 홈 권한을 점검해 고칩니다. 계정별 환경파일이 달라 자동으로 일괄 수정하지 않습니다.", "root가 예상한 시스템 명령만 실행합니다.")
add("U-15", "find / -xdev \\( -nouser -o -nogroup \\)\n기준: 소유자 없는 파일이 없으면 양호", "소유자가 없는 파일은 나중에 같은 UID가 생기면 그 사람 것이 됩니다.", "파일을 지우거나 chown 합니다. 어떤 파일인지 보고 정해야 하므로 자동으로 하지 않습니다.", "모든 파일에 유효한 소유자와 그룹이 있습니다.")
add("U-16", "ls -l /etc/passwd\n기준: root 소유, 644 이하이면 양호", "passwd를 일반 사용자가 고치면 계정을 만들 수 있습니다.", "소유자를 root, 권한을 644로 맞춥니다.", "일반 사용자는 계정 목록만 읽습니다.", "perm", "644 root", "/etc/passwd 644 root")
add("U-17", "ls -l /etc/rc.d /etc/init.d /etc/systemd/system\n기준: root 소유이고 일반 사용자 쓰기가 없으면 양호", "시작 스크립트를 고치면 부팅 때 공격자 명령이 실행됩니다.", "소유자와 권한을 조입니다. 경로가 배포판마다 달라 자동 일괄 변경은 하지 않습니다.", "부팅 스크립트를 root만 수정합니다.")
add("U-18", "ls -l /etc/shadow\n기준: root 소유, 400 이하이면 양호", "shadow를 읽을 수 있으면 비밀번호 해시를 가져갑니다.", "소유자를 root, 권한을 400으로 맞춥니다.", "암호 해시는 root만 읽습니다.", "perm", "400 root", "/etc/shadow 400 root")
add("U-19", "ls -l /etc/hosts\n기준: root 소유, 644 이하이면 양호", "hosts를 고치면 서버가 다른 주소로 접속합니다.", "소유자를 root, 권한을 644로 맞춥니다.", "이름 해석 파일을 일반 사용자가 수정하지 못합니다.", "perm", "644 root", "/etc/hosts 644 root")
add("U-20", "ls -l /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d\n기준: root 소유, 600 이하이면 양호. 파일이 없으면 양호", "inetd 설정을 고치면 오래된 서비스가 다시 켜집니다.", "파일이 있으면 root 600으로 맞춥니다. 없는 경우는 수정할 것이 없습니다.", "inetd 설정을 root만 읽습니다.")
add("U-21", "ls -l /etc/rsyslog.conf /etc/rsyslog.d\n기준: root 소유, 640 이하이면 양호", "로그 설정을 고치면 기록할 내용을 지울 수 있습니다.", "rsyslog.conf 소유자를 root, 권한을 640으로 맞춥니다.", "로그 정책을 일반 사용자가 바꾸지 못합니다.", "perm", "640 root", "/etc/rsyslog.conf 640 root")
add("U-22", "ls -l /etc/services\n기준: root 소유, 644 이하이면 양호", "services 파일을 고치면 포트 이름과 실제 서비스가 어긋나 보입니다.", "소유자를 root, 권한을 644로 맞춥니다.", "포트 이름 파일을 root만 수정합니다.", "perm", "644 root", "/etc/services 644 root")
add("U-23", "find / -xdev -perm -4000 -o -perm -2000\n기준: 불필요 SUID가 없으면 양호", "SUID 파일은 실행하는 동안 소유자 권한으로 동작합니다.", "업무에 필요 없는 SUID만 chmod u-s 합니다. 시스템 명령을 빼면 장애가 나므로 자동으로 하지 않습니다.", "불필요하게 권한이 오르는 실행 파일이 없습니다.")
add("U-24", "ls -l /etc/profile /etc/bashrc $HOME/.bashrc\n기준: root 또는 본인 소유이고 타인 쓰기가 없으면 양호", "환경파일을 고치면 로그인할 때마다 공격 명령이 실행됩니다.", "소유자와 권한을 맞춥니다. 사용자마다 파일이 달라 자동 일괄 변경은 하지 않습니다.", "로그인 환경파일을 다른 사람이 수정하지 못합니다.")
add("U-25", "find / -xdev -perm -0002 -type f\n기준: 누구나 쓰는 파일이 없으면 양호", "누구나 쓰는 파일은 내용을 바꿔 치기할 수 있습니다.", "chmod o-w 로 타인 쓰기를 제거합니다. 공유 디렉터리 용도인 파일은 확인이 필요해 자동으로 하지 않습니다.", "일반 사용자가 시스템 파일을 덮어쓰지 못합니다.")
add("U-26", "find /dev -type f\n기준: /dev 에 일반 파일이 없으면 양호", "/dev 의 일반 파일은 장치로 위장한 데이터일 수 있습니다.", "해당 파일을 확인한 뒤 삭제합니다. 실제 장치 파일을 지우면 시스템이 멈추므로 자동으로 하지 않습니다.", "/dev 에는 장치 파일만 남습니다.")
add("U-27", "cat /etc/hosts.equiv\nfind /home -name .rhosts\n기준: rhosts, hosts.equiv 가 없으면 양호", "이 파일이 있으면 비밀번호 없이 원격 명령이 실행됩니다.", "파일을 삭제합니다. 아직 r 명령을 쓰는 업무가 있을 수 있어 자동으로 지우지 않습니다.", "신뢰 호스트 파일로 비밀번호 없는 접속이 되지 않습니다.")
add("U-28", "iptables -S 또는 firewall-cmd --list-all\ncat /etc/hosts.allow /etc/hosts.deny\n기준: 허용 대역이 제한되어 있으면 양호", "모든 주소에서 관리 포트에 접속하면 공격 면이 넓습니다.", "방화벽에서 관리 포트를 운영 대역으로 제한합니다. 잘못된 규칙이 관리 접속을 끊을 수 있어 자동으로 넣지 않습니다.", "필요한 주소만 관리 포트에 접속합니다.")
add("U-29", "ls -l /etc/hosts.lpd\n기준: 없거나 root 소유 600 이하이면 양호", "hosts.lpd 가 느슨하면 프린터 스풀을 다른 호스트가 사용합니다.", "파일이 있으면 root 600으로 맞춥니다. 없으면 수정할 것이 없습니다.", "프린터 신뢰 파일을 root만 읽습니다.")
add(
    "U-30",
    "grep -R umask /etc/profile /etc/bashrc /etc/login.defs\n기준: umask 022 이상이면 양호",
    "umask가 느슨하면 새로 만드는 파일을 다른 사용자가 고칩니다.",
    "/etc/profile 과 배시 설정에 umask 022 를 넣습니다.",
    "새 파일은 소유자만 쓰고 다른 사용자는 읽기만 합니다.",
    "umask",
    "022",
)
add("U-31", "awk -F: '{print $1,$6}' /etc/passwd\nls -ld 홈경로\n기준: 홈 소유자가 본인이고 타인 쓰기가 없으면 양호", "홈 디렉터리를 다른 사람이 쓰면 설정 파일을 바꿉니다.", "chown 과 chmod 750 을 적용합니다. 공유 홈이 있는 서버는 확인이 필요해 자동으로 하지 않습니다.", "각 홈은 그 계정만 수정합니다.")
add("U-32", "awk -F: '{print $6}' /etc/passwd\n기준: 지정한 홈 디렉터리가 실제로 있으면 양호", "없는 홈으로 로그인하면 루트 등 이상한 곳에서 셸이 열립니다.", "디렉터리를 만들거나 계정을 정리합니다. 어디를 홈으로 둘지는 확인이 필요해 자동으로 하지 않습니다.", "계정은 존재하는 자신의 홈에서만 로그인합니다.")
add("U-33", "find /home /root /tmp -name '.*'\n기준: 의심 숨김 파일이 없으면 양호", "숨김 파일에 백도어나 수집 스크립트가 있을 수 있습니다.", "정상 점 파일과 의심 파일을 구분한 뒤 삭제합니다. 일괄 삭제는 설정이 날아가므로 자동으로 하지 않습니다.", "확인되지 않은 숨김 파일이 없습니다.")
add("U-34", "systemctl is-active finger\nps -ef | grep finger\n기준: finger가 꺼져 있으면 양호", "finger는 로그인 사용자 정보를 외부에 알려 줍니다.", "finger 유닛을 끄고 부팅 때 시작하지 않게 합니다.", "사용자 목록이 네트워크로 나가지 않습니다.", "service", "", "finger finger.socket")
add("U-35", "cat /etc/exports\ncat /etc/samba/smb.conf\n기준: 공유가 없거나 익명 접근이 없으면 양호. 서비스가 없으면 N/A", "익명 공유는 인증 없이 파일을 읽거나 씁니다.", "공유에서 guest ok 와 과도한 exports 를 제거합니다. 업무 공유를 막을 수 있어 자동으로 하지 않습니다.", "인증된 사용자만 공유에 접근합니다.")
add("U-36", "systemctl is-active rsh.socket rlogin.socket rexec.socket\n기준: r 계열 서비스가 꺼져 있으면 양호", "rsh, rlogin 은 비밀번호와 통신이 보호되지 않습니다.", "rsh, rlogin, rexec 소켓을 끄고 비활성화합니다.", "평문 원격 명령 서비스가 수신하지 않습니다.", "service", "", "rsh.socket rlogin.socket rexec.socket")
add("U-37", "ls -l /usr/bin/crontab /etc/crontab /etc/cron.d /var/spool/cron\n기준: root 소유이고 일반 사용자 쓰기가 없으면 양호", "cron 설정을 고치면 예약 시간에 공격 명령이 실행됩니다.", "cron 파일 소유자와 권한을 조입니다. 사용자 crontab은 개별 확인이 필요해 자동 일괄 변경은 하지 않습니다.", "예약 작업을 root 또는 해당 사용자만 수정합니다.")
add("U-38", "systemctl is-active echo.socket discard.socket daytime.socket chargen.socket\n기준: echo, discard, daytime, chargen 이 꺼져 있으면 양호", "이 서비스는 작은 요청으로 트래픽을 키우는 데 쓰입니다.", "echo, discard, daytime, chargen 소켓을 끄고 비활성화합니다.", "증폭에 쓰이는 단순 서비스가 응답하지 않습니다.", "service", "", "echo.socket discard.socket daytime.socket chargen.socket")
add("U-39", "systemctl is-active nfs-server\n기준: NFS를 쓰지 않으면 양호 또는 N/A", "쓰지 않는 NFS는 파일 시스템을 네트워크에 엽니다.", "nfs-server 를 끄고 비활성화합니다. 실제로 공유 중이면 중단됩니다.", "불필요한 NFS 데몬이 뜨지 않습니다.", "service", "", "nfs-server")
add("U-40", "cat /etc/exports\n기준: NFS를 쓰지 않으면 N/A. 쓰면 everyone 쓰기가 없어야 양호", "exports 가 모든 호스트에 쓰기를 주면 파일이 변조됩니다.", "호스트와 읽기 전용을 지정합니다. 업무 경로를 모르면 자동으로 고치지 않습니다.", "필요한 서버만 필요한 권한으로 마운트합니다.")
add("U-41", "systemctl is-active autofs\n기준: autofs가 꺼져 있으면 양호", "automount는 사용자가 예상하지 않은 파일 시스템을 붙입니다.", "autofs 를 끄고 비활성화합니다.", "자동 마운트 데몬이 뜨지 않습니다.", "service", "", "autofs")
add("U-42", "systemctl is-active rpcbind\nrpcinfo -p\n기준: 불필요 RPC가 꺼져 있으면 양호", "RPC는 오래된 원격 서비스의 입구입니다.", "rpcbind 를 끄고 비활성화합니다. NFS를 쓰면 함께 멈출 수 있습니다.", "불필요 RPC 포트가 수신하지 않습니다.", "service", "", "rpcbind")
add("U-43", "systemctl is-active ypserv ypbind\n기준: NIS가 꺼져 있으면 양호", "NIS는 계정 정보를 평문에 가깝게 배포합니다.", "ypserv 와 ypbind 를 끄고 비활성화합니다.", "NIS로 계정이 배포되지 않습니다.", "service", "", "ypserv ypbind")
add("U-44", "systemctl is-active tftp.socket talk\n기준: tftp, talk 가 꺼져 있으면 양호", "tftp는 인증 없이 파일을 주고받고 talk는 오래된 대화 서비스입니다.", "tftp 와 talk 유닛을 끄고 비활성화합니다.", "인증 없는 파일 전송과 talk가 수신하지 않습니다.", "service", "", "tftp.socket tftp talk.socket talk ntalk")
add("U-45", "ps -ef | grep -E 'sendmail|postfix|exim'\n기준: 메일 서비스가 없으면 N/A. 있으면 지원 버전이어야 양호", "오래된 메일 서버는 알려진 결함이 남아 있습니다.", "배포판 보안 업데이트를 적용합니다. 버전 판단은 벤더 권고를 봐야 하므로 자동으로 패키지를 올리지 않습니다.", "메일 서버가 보안 패치 수준을 유지합니다.")
add("U-46", "ps -ef | grep sendmail\ngrep PrivacyOptions /etc/mail/sendmail.cf\n기준: 메일 서비스가 없으면 N/A. 일반 사용자 실행이 제한되면 양호", "일반 사용자가 메일 서비스를 띄우면 릴레이에 악용됩니다.", "sendmail 실행 권한과 restrictqrun 을 맞춥니다. 메일 구성이 서버마다 달라 자동으로 하지 않습니다.", "메일 큐와 데몬을 root만 다룹니다.")
add("U-47", "postconf mynetworks smtpd_relay_restrictions\n기준: 메일 서비스가 없으면 N/A. 릴레이가 제한되면 양호", "오픈 릴레이는 스팸 발송 서버가 됩니다.", "허용 망과 릴레이 제한을 설정합니다. 잘못된 값은 정상 메일을 막으므로 자동으로 하지 않습니다.", "인증되지 않은 외부 릴레이가 거부됩니다.")
add("U-48", "postconf disable_vrfy_command\ngrep -i vrfy /etc/mail/sendmail.cf\n기준: 메일 서비스가 없으면 N/A. VRFY/EXPN 이 꺼져 있으면 양호", "VRFY와 EXPN은 계정 존재 여부를 알려 줍니다.", "Postfix는 disable_vrfy_command 를 yes 로 합니다. 메일 프로그램이 다를 수 있어 자동으로 하지 않습니다.", "외부에서 계정 이름을 조회하지 못합니다.")
add("U-49", "named -v\nrpm -q bind\n기준: DNS를 쓰지 않으면 N/A. 쓰면 보안 패치 수준이어야 양호", "오래된 BIND는 영역 데이터와 캐시를 공격받습니다.", "bind 패키지를 배포판 보안 저장소로 업데이트합니다. 자동 업그레이드는 서비스 재시작이 따라오므로 하지 않습니다.", "DNS 서버가 알려진 결함 패치를 포함합니다.")
add("U-50", "grep allow-transfer /etc/named.conf\n기준: DNS를 쓰지 않으면 N/A. 전송 대상이 제한되면 양호", "아무 호스트나 영역 전송을 받으면 내부 호스트 이름이 유출됩니다.", "allow-transfer 에 보조 DNS만 적습니다. IP는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 DNS만 영역을 받아 갑니다.")
add("U-51", "grep allow-update /etc/named.conf\n기준: DNS를 쓰지 않으면 N/A. 동적 업데이트가 제한되면 양호", "아무나 동적 업데이트를 하면 DNS 레코드를 바꿉니다.", "allow-update 를 none 또는 지정 키로 제한합니다. 자동으로 넣지 않습니다.", "허가되지 않은 동적 업데이트가 거부됩니다.")
add("U-52", "systemctl is-active telnet.socket\nss -lnt | grep ':23'\n기준: Telnet이 꺼져 있으면 양호", "Telnet은 계정과 비밀번호가 그대로 네트워크에 흐릅니다.", "telnet 소켓을 끄고 비활성화합니다. 이후에는 SSH만 사용합니다.", "평문 원격 터미널이 수신하지 않습니다.", "service", "", "telnet.socket telnet")
add("U-53", "grep ftpd /etc/vsftpd.conf /etc/proftpd/proftpd.conf\n기준: FTP가 없으면 N/A. 배너에 버전이 없으면 양호", "FTP 배너의 버전은 공격에 쓸 정보를 줍니다.", "배너 문구를 버전 없이 바꿉니다. 서버 종류마다 설정 키가 달라 자동으로 하지 않습니다.", "접속 배너에 소프트웨어 버전이 나오지 않습니다.")
add("U-54", "systemctl is-active vsftpd proftpd\nss -lnt | grep ':21'\n기준: 평문 FTP가 꺼져 있으면 양호", "평문 FTP는 계정과 파일이 그대로 전달됩니다.", "vsftpd, proftpd, pure-ftpd 를 끄고 비활성화합니다. SFTP를 대신 씁니다.", "암호화되지 않은 FTP 포트가 수신하지 않습니다.", "service", "", "vsftpd proftpd pure-ftpd")
add("U-55", "grep '^ftp:' /etc/passwd\n기준: FTP가 없으면 N/A. ftp 계정 셸이 nologin 이면 양호", "ftp 계정에 셸이 있으면 FTP 외 로그인에 쓰입니다.", "ftp 계정 셸을 nologin 으로 바꿉니다. 계정이 있는지 확인한 뒤에만 해야 하므로 자동으로 하지 않습니다.", "ftp 계정으로 셸에 들어가지 못합니다.")
add("U-56", "cat /etc/vsftpd/user_list /etc/ftpusers\n기준: FTP가 없으면 N/A. 접근 제어 파일이 있으면 양호", "접근 제어가 없으면 모든 계정이 FTP에 접속합니다.", "user_list 또는 hosts allow 를 설정합니다. 허용 계정은 업무 확인이 필요해 자동으로 하지 않습니다.", "허용한 계정만 FTP에 접속합니다.")
add("U-57", "grep -x root /etc/ftpusers /etc/vsftpd/ftpusers\n기준: FTP가 없으면 N/A. root가 거부 목록에 있으면 양호", "root FTP는 서버 전체 파일을 주고받습니다.", "ftpusers 에 root를 넣습니다. 파일 위치가 서버마다 달라 자동으로 하지 않습니다.", "root 계정은 FTP로 로그인하지 못합니다.")
add("U-58", "systemctl is-active snmpd\n기준: SNMP를 쓰지 않으면 양호", "기본 community의 SNMP는 장비 정보를 외부에 줍니다.", "snmpd 를 끄고 비활성화합니다. 관제에서 SNMP를 쓰면 중단됩니다.", "불필요한 SNMP가 수신하지 않습니다.", "service", "", "snmpd")
add("U-59", "grep -E 'rocommunity|com2sec|createUser' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. v3만 쓰면 양호", "v1, v2c 는 community 문자열이 곧 비밀번호이고 평문으로 갑니다.", "v3 사용자로 바꾸고 community 줄을 제거합니다. 관제 서버 설정이 함께 바뀌어야 하므로 자동으로 하지 않습니다.", "SNMP 조회가 인증과 암호화된 v3로만 됩니다.")
add("U-60", "grep -E 'rocommunity|rwcommunity' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. public/private 가 아니면 양호", "public 같은 community는 바로 추측됩니다.", "추측하기 어려운 community로 바꿉니다. 관제와 값을 맞춰야 하므로 자동으로 넣지 않습니다.", "community를 알아도 바로 맞추기 어렵습니다.")
add("U-61", "grep -E 'com2sec|rocommunity' /etc/snmp/snmpd.conf\n기준: SNMP가 없으면 N/A. 조회 주소가 제한되면 양호", "community만 맞으면 어디서나 장비 정보를 읽습니다.", "허용 소스 주소를 관제 서버로 제한합니다. IP는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 관리 서버만 SNMP를 조회합니다.")
add(
    "U-62",
    "cat /etc/issue /etc/motd /etc/ssh/sshd_config | grep -i banner\n기준: 로그인 전후 경고 문구가 있으면 양호",
    "경고 문구가 없으면 무단 접속에 대한 고지 근거가 약합니다.",
    "/etc/issue 와 /etc/motd 에 권고 문구를 넣습니다.",
    "로그인하는 사람에게 허가된 사용자만 접속해야 한다는 문구가 보입니다.",
    "banner",
    "인가된 사용자만 접속할 수 있습니다. 모든 접속은 기록됩니다.",
)
add("U-63", "grep -v '^#' /etc/sudoers /etc/sudoers.d/*\n기준: NOPASSWD ALL 이 넓게 열려 있지 않으면 양호", "비밀번호 없이 모든 명령을 sudo 하면 그 계정은 root와 같습니다.", "NOPASSWD와 ALL 권한을 필요한 명령으로 줄입니다. 누가 어떤 명령을 쓸지는 확인이 필요해 자동으로 하지 않습니다.", "sudo 권한이 필요한 명령으로 제한됩니다.")
add("U-64", "yum history 또는 dnf updateinfo\n기준: 최근 보안 패치 적용 흔적이 있으면 양호, 판단이 어려우면 수동", "패치하지 않은 커널과 패키지는 공개된 결함이 남아 있습니다.", "유지보수 창에 배포판 보안 업데이트를 적용합니다. 지금 패키지를 올리면 재부팅과 서비스 영향이 있어 자동으로 하지 않습니다.", "알려진 결함 패치가 반영됩니다.")
add("U-65", "timedatectl status\nchronyc sources 또는 ntpq -p\n기준: NTP/chrony 동기화가 되면 양호", "시각이 어긋나면 로그 시각과 인증서 검증을 믿을 수 없습니다.", "chrony 또는 systemd-timesyncd 를 켜고 사내 NTP를 지정합니다. 서버 주소는 운영 기준이 필요해 자동으로 넣지 않습니다.", "서버 시각이 기준 시각과 맞습니다.")
add("U-66", "systemctl is-active rsyslog\ngrep authpriv /etc/rsyslog.conf\n기준: 인증 로그를 남기면 양호", "인증 로그가 없으면 침입 시도를 사후에 볼 수 없습니다.", "rsyslog에 authpriv 기록을 넣습니다. 로그 서버 주소는 환경마다 달라 자동으로 하지 않습니다.", "로그인 성공과 실패가 로그에 남습니다.")
add("U-67", "ls -ld /var/log\nfind /var/log -perm -0002 -type f\n기준: root 소유이고 타인 쓰기가 없으면 양호", "로그를 아무나 고치면 접속 기록을 지울 수 있습니다.", "로그 파일의 타인 쓰기 권한을 제거합니다. 어떤 파일이 업무 로그인지 확인이 필요해 자동으로 하지 않습니다.", "로그를 root와 로그 그룹만 수정합니다.")

add("WEB-01", "grep -R Indexes /etc/httpd /etc/apache2\ngrep -R autoindex /etc/nginx\n기준: 웹서버가 없으면 N/A. Indexes 와 autoindex on 이 없으면 양호", "디렉터리 목록이 보이면 백업과 설정 파일 이름이 노출됩니다.", "Apache Options 에서 Indexes 를 빼고, Nginx autoindex 를 off 로 한 뒤 설정을 다시 읽습니다.", "브라우저에서 폴더 목록이 나오지 않습니다.", "webindex", "off")
add("WEB-02", "grep -E '^\\s*User' /etc/httpd/conf/httpd.conf /etc/apache2/apache2.conf\ngrep -i '^\\s*user' /etc/nginx/nginx.conf\n기준: 웹 계정이 root가 아니면 양호", "웹 프로세스가 root면 웹 취약점이 곧 서버 관리자 권한입니다.", "User 와 user 지시어를 apache, nginx, www-data 같은 계정으로 바꿉니다. 계정 이름은 패키지마다 달라 자동으로 바꾸지 않습니다.", "웹 요청을 처리하는 프로세스가 root가 아닙니다.")
add("WEB-03", "grep -R Directory /etc/httpd /etc/apache2\ngrep -E 'root|alias' /etc/nginx/conf.d\n기준: 최상위 경로 거부가 있거나 문서 루트가 / 가 아니면 양호", "상위 경로를 보면 웹 루트 밖의 시스템 파일을 요청할 수 있습니다.", "Apache Directory / 에 Require all denied 를 두고, Nginx root 가 / 가 아니게 합니다. 기존 사이트 설정과 겹칠 수 있어 자동으로 하지 않습니다.", "웹에서 시스템 최상위 경로를 열지 못합니다.")
add("WEB-04", "find 문서루트 -iname '*.bak' -o -iname '*sample*' -o -iname manual\n기준: 샘플과 백업 파일이 없으면 양호", "매뉴얼과 백업 파일은 경로와 소스와 비밀번호 힌트를 줍니다.", "해당 파일을 문서 루트 밖으로 옮기거나 삭제합니다. 업무 파일과 이름이 겹칠 수 있어 자동으로 지우지 않습니다.", "웹으로 샘플과 백업 파일이 내려가지 않습니다.")
add("WEB-05", "grep FollowSymLinks /etc/httpd /etc/apache2\ngrep disable_symlinks /etc/nginx\n기준: 링크 따라가기가 제한되면 양호", "심볼릭 링크를 따라가면 웹 루트 밖 파일을 읽을 수 있습니다.", "FollowSymLinks 대신 SymLinksIfOwnerMatch 를 쓰고 Nginx는 disable_symlinks 를 켭니다. 기존 링크 사이트가 깨질 수 있어 자동으로 하지 않습니다.", "다른 사람의 링크로 웹 루트 밖을 읽지 못합니다.")
add("WEB-06", "grep LimitRequestBody /etc/httpd /etc/apache2\ngrep client_max_body_size /etc/nginx\n기준: 본문 제한이 100MB 이하이면 양호", "업로드 제한이 없으면 큰 파일로 디스크를 채웁니다.", "LimitRequestBody 또는 client_max_body_size 를 10MB 전후로 둡니다. 업무 업로드 한도는 확인이 필요해 자동으로 넣지 않습니다.", "허용한 크기보다 큰 업로드가 거부됩니다.")
add("WEB-07", "grep -E 'DocumentRoot|^\\s*root' 웹 설정\n기준: 문서 루트가 /, /etc, /root, /home 이 아니면 양호", "문서 루트가 시스템 디렉터리면 설정 파일이 웹에 노출됩니다.", "문서 루트를 /var/www 같은 전용 경로로 바꿉니다. 경로를 옮기면 서비스가 바로 영향을 받으므로 자동으로 하지 않습니다.", "웹 파일이 시스템 디렉터리와 분리됩니다.")
add(
    "WEB-08",
    "grep -E 'ServerTokens|ServerSignature' /etc/httpd /etc/apache2\ngrep server_tokens /etc/nginx\n기준: ServerTokens Prod, ServerSignature Off, server_tokens off 이면 양호",
    "버전 정보가 보이면 그 버전의 공개 결함을 바로 찾을 수 있습니다.",
    "Apache는 ServerTokens Prod 와 ServerSignature Off, Nginx는 server_tokens off 를 넣고 설정을 다시 읽습니다.",
    "오류 페이지와 응답 헤더에 세부 버전이 나오지 않습니다.",
    "webtoken",
    "Prod",
)

add("W-01", "Get-CimInstance Win32_UserAccount | SID 500\n기준: 이름이 Administrator가 아니거나 계정이 꺼져 있으면 양호", "기본 관리자 이름이 켜져 있으면 비밀번호만 맞추면 됩니다.", "계정 이름을 바꾸거나 계정을 사용 안 함으로 둡니다. 이름 변경은 프로필 경로에 영향이 있어 자동으로 하지 않습니다.", "기본 관리자 이름을 추측하기 어렵거나 계정을 쓸 수 없습니다.")
add("W-02", "Get-LocalUser Guest\nsecedit EnableGuestAccount\n기준: Guest가 꺼져 있으면 양호", "Guest가 켜져 있으면 비밀번호 없이 들어올 수 있습니다.", "Guest를 사용 안 함으로 둡니다. 이미 꺼져 있으면 수정할 것이 없습니다. 자동 변경은 다른 공유 권한과 얽혀 하지 않습니다.", "Guest로 로그온하지 못합니다.")
add("W-03", "Get-CimInstance Win32_UserAccount\n기준: test, temp 같은 활성 계정이 없으면 양호", "테스트 계정은 약한 비밀번호로 남는 경우가 많습니다.", "불필요 계정을 사용 안 함으로 바꿉니다. 누구를 끌지는 확인이 필요해 자동으로 하지 않습니다.", "업무에 없는 계정이 로그온하지 못합니다.")
add("W-04", "secedit /export /cfg policy.inf\nnet accounts\n기준: LockoutBadCount 가 1~5 이면 양호", "잠금 횟수가 없거나 너무 크면 비밀번호를 계속 시도합니다.", "net accounts /lockoutthreshold 를 권고 횟수로 바꿉니다.", "연속 실패가 기준에 도달하면 계정이 잠깁니다.", "net", "5", "lockoutthreshold")
add("W-05", "secedit /export 의 ClearTextPassword\n기준: 0 이면 양호", "해독 가능한 암호 저장은 되돌릴 수 있는 비밀번호를 디스크에 둡니다.", "로컬 보안 정책에서 해독 가능한 암호화를 사용하지 않게 합니다. 일부 구형 인증이 멈출 수 있어 자동으로 하지 않습니다.", "비밀번호를 되돌릴 수 있는 형태로 저장하지 않습니다.")
add("W-06", "Get-LocalGroupMember Administrators\n기준: 관리자 그룹이 최소이면 양호", "관리자 그룹이 넓으면 계정 하나의 탈취가 서버 관리자입니다.", "Administrators 에서 불필요 계정을 제거합니다. 누구를 뺄지는 확인이 필요해 자동으로 하지 않습니다.", "관리자 권한이 필요한 계정만 남습니다.")
add("W-46", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v EveryoneIncludesAnonymous\n기준: 0 이거나 없으면 양호", "이 값이 켜지면 익명 접속이 Everyone 권한을 받습니다.", "EveryoneIncludesAnonymous 를 0으로 둡니다. 익명 공유를 쓰는 업무가 있으면 확인이 필요해 자동으로 하지 않습니다.", "익명 사용자는 Everyone 권한을 받지 않습니다.")
add("W-47", "net accounts\n기준: 잠금 기간 60분 이상이면 양호", "잠금 시간이 짧으면 잠시 뒤 다시 비밀번호를 시도합니다.", "net accounts /lockoutduration 을 분 단위로 바꿉니다.", "잠긴 계정이 권고 시간 동안 풀리지 않습니다.", "net", "60", "lockoutduration")
add("W-48", "secedit /export 의 PasswordComplexity\n기준: 1 이면 양호", "복잡도 정책이 없으면 짧은 문자만으로 비밀번호를 만듭니다.", "로컬 보안 정책 PasswordComplexity 를 1로 설정합니다.", "비밀번호에 문자 종류가 섞여야 변경됩니다.", "complexity", "1")
add("W-49", "net accounts\n기준: 최소 길이 8자 이상이면 양호", "8자보다 짧으면 추측과 대입이 쉽습니다.", "net accounts /minpwlen 을 바꿉니다.", "더 짧은 비밀번호는 거부됩니다.", "net", "8", "minpwlen")
add("W-50", "net accounts\n기준: 최대 사용 기간이 1~90일이면 양호", "만료가 없으면 유출된 비밀번호를 계속 씁니다.", "net accounts /maxpwage 를 일 단위로 바꿉니다.", "비밀번호가 권고 기간 안에 만료됩니다.", "net", "90", "maxpwage")
add("W-51", "net accounts\n기준: 최소 사용 기간이 1일 이상이면 양호", "최소 기간이 0이면 예전 비밀번호로 바로 되돌릴 수 있습니다.", "net accounts /minpwage 를 일 단위로 바꿉니다.", "비밀번호를 바꾼 당일에는 다시 바꾸지 못합니다.", "net", "1", "minpwage")
add(
    "W-52",
    "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v DontDisplayLastUserName\n기준: 1 이면 양호",
    "마지막 사용자 이름이 보이면 계정 이름을 이미 알고 비밀번호만 맞추면 됩니다.",
    "DontDisplayLastUserName 레지스트리를 1로 둡니다.",
    "로그온 화면에 이전 사용자 이름이 나오지 않습니다.",
    "reg",
    "1",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DontDisplayLastUserName|REG_DWORD|1",
)
add("W-53", "secedit 의 SeInteractiveLogonRight\n기준: Guest 등 불필요 주체가 없으면 양호", "로컬 로그온 권한이 넓으면 콘솔에서 불필요 계정이 들어옵니다.", "로컬 로그온 허용에서 불필요 계정을 뺍니다. 관리자 본인 권한을 빼면 콘솔에 못 들어가므로 자동으로 하지 않습니다.", "필요한 계정만 콘솔에 로그온합니다.")
add("W-54", "reg query ... Lsa /v TurnOffAnonymousBlock\n기준: 익명 SID 변환이 꺼져 있으면 양호", "익명이 SID를 이름으로 바꾸면 계정 목록을 얻습니다.", "익명 SID/이름 변환을 허용하지 않습니다. 정책 이름이 버전에 따라 달라 자동으로 하지 않습니다.", "인증 없이 계정 이름을 조회하지 못합니다.")
add("W-55", "net accounts\n기준: 암호 기억 4개 이상이면 양호", "기억을 안 하면 방금 쓴 비밀번호로 바로 돌아갑니다.", "net accounts /uniquepw 를 바꿉니다.", "최근 비밀번호 재사용이 거부됩니다.", "net", "4", "uniquepw")
add(
    "W-56",
    "reg query HKLM\\...\\Policies\\System /v LimitBlankPasswordUse\n기준: 1 이거나 없으면 양호",
    "빈 비밀번호 계정이 네트워크 로그온까지 되면 인증이 없는 것과 같습니다.",
    "LimitBlankPasswordUse 를 1로 둡니다.",
    "빈 비밀번호 계정은 콘솔이 아닌 로그온에 쓰이지 않습니다.",
    "reg",
    "1",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LimitBlankPasswordUse|REG_DWORD|1",
)
add("W-57", "secedit 의 SeRemoteInteractiveLogonRight\n기준: Administrators 와 Remote Desktop Users 로 제한되면 양호", "원격 데스크톱 권한이 넓으면 일반 계정도 원격으로 들어옵니다.", "원격 로그온 권한에서 불필요 계정을 뺍니다. 지금 접속 중인 계정을 빼면 끊기므로 자동으로 하지 않습니다.", "지정한 그룹만 원격 데스크톱에 접속합니다.")
add("W-07", "Get-SmbShareAccess\n기준: Everyone 변경/모든 권한이 없으면 양호", "Everyone 변경 권한은 같은 네트워크의 누구나 파일을 고칩니다.", "해당 공유의 Everyone 권한을 제거합니다. 업무 공유를 막을 수 있어 자동으로 하지 않습니다.", "인증된 필요한 계정만 공유를 수정합니다.")
add("W-08", "Get-SmbShare\nreg query AutoShareServer AutoShareWks\n기준: C$, ADMIN$ 가 없고 자동 공유가 꺼져 있으면 양호", "관리 공유는 관리자 계정만 있으면 디스크 전체에 접근합니다.", "자동 관리 공유를 끄면 재부팅 뒤 사라집니다. 원격 관리가 끊길 수 있어 자동으로 하지 않습니다.", "기본 드라이브 공유가 만들어지지 않습니다.")
add("W-09", "Get-Service TlntSvr,SNMP,RemoteRegistry,SSDPSRV\n기준: 불필요 서비스가 중지되어 있으면 양호", "텔넷, SNMP, 원격 레지스트리는 쓰지 않을 때도 공격 면이 됩니다.", "구동 중인 불필요 서비스를 중지하고 사용 안 함으로 둡니다. 관제 SNMP를 끄면 모니터링이 끊기므로 자동으로 하지 않습니다.", "필요 없는 서비스가 수신하지 않습니다.")
add("W-10", "Get-Service W3SVC\n기준: 웹을 제공하면 양호, 사이트가 없는데 구동 중이면 취약, 미설치면 양호", "쓰이지 않는 IIS도 기본 사이트와 확장 기능을 엽니다.", "웹을 제공하지 않는 서버만 IIS를 중지합니다. 이 서버가 웹서버면 끄지 않습니다. 자동으로 중지하지 않습니다.", "필요한 웹 서비스만 동작합니다.")
add("W-11", "applicationHost.config directoryBrowse\n기준: IIS가 없으면 N/A. enabled=false 이면 양호", "디렉터리 검색이 켜지면 폴더 안의 파일 이름이 보입니다.", "IIS 관리자에서 디렉터리 검색을 사용 안 함으로 둡니다. 사이트별 설정이 달라 자동으로 하지 않습니다.", "폴더 URL에 파일 목록이 나오지 않습니다.")
add("W-12", "applicationHost.config handlers\n기준: IIS가 없으면 N/A. .htr .idq .printer 등이 없으면 양호", "오래된 확장자 매핑은 쉘 실행으로 이어진 결함이 있습니다.", "해당 처리기 매핑을 제거합니다. 아직 쓰는 확장자가 있을 수 있어 자동으로 지우지 않습니다.", "취약 확장자 요청이 실행되지 않습니다.")
add("W-13", "applicationHost.config asp enableParentPaths\n기준: IIS가 없으면 N/A. true 가 없으면 양호", "상위 경로가 허용되면 웹 루트 밖 파일을 ASP가 읽습니다.", "enableParentPaths 를 false 로 둡니다. 기존 응용 프로그램이 .. 경로에 의존하면 멈추므로 자동으로 하지 않습니다.", "상위 폴더 경로 접근이 거부됩니다.")
add("W-14", "웹 경로에서 bak, old, sample, zip 검색\n기준: IIS가 없으면 N/A. 해당 파일이 없으면 양호", "백업과 샘플은 소스와 연결 문자열을 노출합니다.", "파일을 웹 경로 밖으로 옮깁니다. 업무 파일과 이름이 겹칠 수 있어 자동으로 지우지 않습니다.", "웹으로 샘플과 백업이 내려가지 않습니다.")
add("W-15", "applicationHost.config processModel identityType\n기준: IIS가 없으면 N/A. LocalSystem 이 아니면 양호", "응용 프로그램 풀이 LocalSystem이면 웹 취약점이 운영체제 권한이 됩니다.", "identityType 을 ApplicationPoolIdentity 로 바꿉니다. 파일 권한이 풀 계정 기준이라 자동으로 바꾸지 않습니다.", "웹 요청이 낮은 권한 계정으로 처리됩니다.")
add("W-16", "IIS 링크 설정\n기준: IIS가 없으면 N/A. 기본값처럼 링크를 따라가지 않으면 양호", "웹 루트의 링크를 따라가면 다른 디스크 파일을 노출합니다.", "디렉터리 링크 따라가기를 사용하지 않습니다. 자동 변경은 사이트 동작과 겹쳐 하지 않습니다.", "웹 루트 밖 링크가 열리지 않습니다.")
add("W-17", "applicationHost.config maxAllowedContentLength\n기준: IIS가 없으면 N/A. 1GB 이하이면 양호", "요청 크기 제한이 없으면 큰 업로드로 디스크를 채웁니다.", "maxAllowedContentLength 를 업무에 맞는 값으로 낮춥니다. 자동으로 넣지 않습니다.", "너무 큰 업로드가 거부됩니다.")
add("W-18", "웹 경로의 mdb, asa 검색\n기준: IIS가 없으면 N/A. 해당 파일이 없으면 양호", "웹 경로의 데이터베이스 파일은 내려받기만 하면 내용이 열립니다.", "mdb, asa 파일을 웹 경로 밖으로 옮깁니다. 자동으로 옮기지 않습니다.", "데이터베이스 파일이 URL로 내려가지 않습니다.")
add("W-19", "applicationHost.config 가상 디렉터리 이름\n기준: IIS가 없으면 N/A. 샘플 경로가 없으면 양호", "iisadmin, scripts, samples 는 관리와 예제 기능을 엽니다.", "해당 가상 디렉터리를 제거합니다. 이름이 업무와 같을 수 있어 자동으로 지우지 않습니다.", "샘플 사이트가 요청에 응답하지 않습니다.")
add("W-20", "icacls 웹 루트\n기준: IIS가 없으면 N/A. Everyone 변경 권한이 없으면 양호", "Everyone 쓰기 권한은 웹 파일을 다른 내용으로 바꿉니다.", "icacls 로 Everyone 변경 권한을 제거합니다. 적용 범위가 넓어 자동으로 하지 않습니다.", "웹 파일을 아무나 수정하지 못합니다.")
add("W-21", "applicationHost.config 의 스크립트 매핑\n기준: IIS가 없으면 N/A. 미사용 위험 확장자가 없으면 양호", "쓰지 않는 스크립트 매핑은 실행 경로를 남깁니다.", "미사용 매핑을 제거합니다. 자동으로 지우지 않습니다.", "위험 확장자가 서버에서 실행되지 않습니다.")
add("W-22", "shtml, stm 매핑\n기준: IIS가 없으면 N/A. SSI 매핑이 없으면 양호", "SSI exec 는 웹 요청으로 명령을 실행할 수 있습니다.", "SSI 매핑을 제거합니다. 자동으로 지우지 않습니다.", "웹 요청으로 셸이 호출되지 않습니다.")
add("W-23", "Get-Service WebDAV\napplicationHost.config webdav\n기준: IIS가 없으면 N/A. WebDAV가 꺼져 있으면 양호", "WebDAV가 켜지면 웹 폴더에 파일을 올릴 수 있습니다.", "WebDAV를 사용 안 함으로 둡니다. 업무에서 쓰면 중단되므로 자동으로 끄지 않습니다.", "웹 폴더 쓰기가 기본으로 열리지 않습니다.")
add("W-24", "reg query NetBT Interfaces NetbiosOptions\n기준: 2(사용 안 함)이면 양호", "NetBIOS는 이름과 공유 정보를 주변 네트워크에 알립니다.", "각 인터페이스의 NetbiosOptions 를 2로 둡니다. 구형 파일 공유가 끊길 수 있어 자동으로 하지 않습니다.", "NetBIOS over TCP/IP 가 응답하지 않습니다.")
add("W-25", "Get-Service FTPSVC, MSFTPSVC\n기준: FTP가 중지되어 있으면 양호", "쓰지 않는 FTP도 계정과 파일을 평문으로 엽니다.", "FTP 서비스를 중지하고 사용 안 함으로 둡니다. 파일 전송 업무가 있으면 중단됩니다.", "FTP 포트가 수신하지 않습니다.", "winsvc", "", "FTPSVC MSFTPSVC")
add("W-26", "FTP 사이트 경로 ACL\n기준: FTP가 없으면 N/A", "FTP 루트 권한이 느슨하면 올린 파일이 실행되거나 다른 파일을 덮습니다.", "FTP 루트에서 실행 권한과 Everyone 쓰기를 제거합니다. 자동으로 하지 않습니다.", "FTP 폴더는 필요한 계정만 수정합니다.")
add("W-27", "IIS FTP anonymousAuthentication\n기준: FTP가 없으면 N/A. 익명이 꺼져 있으면 양호", "익명 FTP는 인증 없이 파일을 받습니다.", "익명 인증을 사용 안 함으로 둡니다. 공개 배포 서버면 확인이 필요해 자동으로 하지 않습니다.", "FTP는 인증된 계정만 접속합니다.")
add("W-28", "FTP ipSecurity\n기준: FTP가 없으면 N/A. IP 제한이 있으면 양호", "IP 제한이 없으면 인터넷 전체에서 FTP를 시도합니다.", "허용할 원본 IP를 등록합니다. 주소는 운영 설계가 필요해 자동으로 넣지 않습니다.", "지정한 주소만 FTP에 접속합니다.")
add("W-29", "Get-DnsServerZone ZoneTransfer\n기준: DNS 서비스가 없으면 N/A. Any 가 아니면 양호", "모든 서버로 영역 전송이 열리면 내부 이름이 유출됩니다.", "영역 전송을 보조 DNS로 제한합니다. 자동으로 바꾸지 않습니다.", "지정한 DNS만 영역을 받습니다.")
add("W-30", "reg query MSADC RDS\n기준: RDS 등록이 없으면 양호", "오래된 RDS는 원격에서 데이터 소스 명령을 실행할 수 있습니다.", "MSADC 가상 디렉터리와 RDS 등록을 제거합니다. 자동으로 지우지 않습니다.", "RDS 진입점이 없습니다.")
add("W-31", "Win32_OperatingSystem Caption, Build\n기준: 지원 중인 Windows 빌드이면 양호", "지원이 끝난 버전은 보안 업데이트가 없습니다.", "지원 버전으로 업그레이드합니다. 자동으로 업그레이드하지 않습니다.", "보안 업데이트를 계속 받을 수 있습니다.")
add("W-58", "reg query RDP-Tcp MinEncryptionLevel\n기준: 원격 데스크톱이 꺼져 있으면 N/A. 수준이 높으면 양호", "낮은 암호화는 세션 내용을 해석하기 쉽습니다.", "MinEncryptionLevel 을 3 이상으로 둡니다. 오래된 클라이언트가 접속하지 못할 수 있어 자동으로 하지 않습니다.", "원격 데스크톱 세션이 높은 수준으로 암호화됩니다.")
add("W-59", "applicationHost.config removeServerHeader\n기준: IIS가 없으면 N/A. 서버 헤더가 숨겨지면 양호", "Server 헤더는 IIS 버전을 알려 줍니다.", "removeServerHeader 를 사용합니다. 자동으로 넣지 않습니다.", "응답에 IIS 버전 헤더가 나오지 않습니다.")
add("W-60", "Get-Service SNMP\n기준: SNMP가 중지되어 있으면 양호", "기본 SNMP는 community만 알면 시스템 정보를 줍니다.", "SNMP 서비스를 중지하고 사용 안 함으로 둡니다. 관제에서 쓰면 모니터링이 끊깁니다.", "SNMP 포트가 수신하지 않습니다.", "winsvc", "", "SNMP")
add("W-61", "reg query SNMP ValidCommunities\n기준: SNMP가 없으면 N/A. public/private 가 아니면 양호", "public 은 바로 추측되는 community입니다.", "복잡한 community로 바꿉니다. 관제 서버와 값을 맞춰야 하므로 자동으로 넣지 않습니다.", "community를 맞추기 어렵습니다.")
add("W-62", "reg query SNMP PermittedManagers\n기준: SNMP가 없으면 N/A. 허용 관리자가 있으면 양호", "허용 관리자가 없으면 community만으로 어디서나 조회합니다.", "관제 서버 IP만 PermittedManagers 에 넣습니다. 자동으로 넣지 않습니다.", "지정한 관리 서버만 SNMP를 조회합니다.")
add("W-63", "Get-Service DNS\n기준: DNS 서비스가 중지되어 있으면 양호. 업무 DNS면 별도 항목에서 봅니다.", "캐시 DNS가 불필요하게 열려 있으면 재귀 조회에 악용됩니다.", "DNS 역할을 쓰지 않을 때만 서비스를 중지합니다. 자동으로 끄지 않습니다.", "불필요한 DNS가 수신하지 않습니다.")
add("W-64", "IIS 헤더, FTP 배너, SMTP 배너\n기준: 버전 문구가 없으면 양호", "배너의 버전은 취약한 제품 버전을 바로 알려 줍니다.", "각 서비스 배너에서 버전을 제거합니다. 서비스마다 설정이 달라 자동으로 하지 않습니다.", "접속 문구에 제품 버전이 나오지 않습니다.")
add("W-65", "Get-Service TlntSvr\n기준: Telnet이 중지되어 있으면 양호", "Telnet은 계정과 비밀번호가 평문입니다.", "Telnet 서비스를 중지하고 사용 안 함으로 둡니다.", "평문 텔넷 포트가 수신하지 않습니다.", "winsvc", "", "TlntSvr Telnet")
add("W-66", "reg query ODBC Data Sources\n기준: 불필요 DSN이 없으면 양호", "남은 DSN은 데이터베이스 주소와 계정 힌트를 남깁니다.", "쓰지 않는 DSN을 제거합니다. 업무 DSN을 지울 수 있어 자동으로 하지 않습니다.", "불필요 데이터 원본이 레지스트리에 없습니다.")
add("W-67", "reg query RDP-Tcp MaxIdleTime\n기준: 원격 데스크톱이 꺼져 있으면 N/A. 유휴 제한이 있으면 양호", "유휴 세션이 남으면 자리를 비운 원격 화면을 이어서 씁니다.", "MaxIdleTime 을 분 단위로 설정합니다. 자동으로 넣지 않습니다.", "사용하지 않는 원격 세션이 종료됩니다.")
add("W-68", "Get-ScheduledTask\n기준: 임시 경로, 인코딩된 PowerShell 이 없으면 양호", "예약 작업은 재부팅 뒤에도 명령을 실행합니다.", "의심 작업을 사용 안 함으로 두고 내용을 확인합니다. 정상 백업 작업을 끌 수 있어 자동으로 하지 않습니다.", "확인되지 않은 예약 명령이 실행되지 않습니다.")
add("W-32", "Get-HotFix\n기준: 180일 이내 핫픽스가 있으면 양호", "오래 업데이트를 안 하면 공개된 결함이 남습니다.", "Windows Update로 보안 핫픽스를 설치합니다. 지금 설치하면 재부팅이 필요해 자동으로 하지 않습니다.", "최근 보안 업데이트가 적용됩니다.")
add("W-33", "Get-MpComputerStatus AntivirusSignatureLastUpdated\n기준: 서명이 7일 이내이면 양호", "오래된 바이러스 정의는 새 악성코드를 놓칩니다.", "정의 업데이트를 실행합니다. 망 분리 서버는 업데이트 서버가 달라 자동으로 하지 않습니다.", "최신 악성코드 정의를 사용합니다.")
add("W-69", "auditpol /get /category:*\n기준: 로그온, 계정, 정책 변경 감사가 있으면 양호", "감사 정책이 없으면 누가 로그온했는지 기록이 없습니다.", "auditpol 로 로그온과 계정 관리 성공/실패를 감사합니다. 로그 양이 늘어 자동으로 하지 않습니다.", "로그온과 권한 변경이 보안 로그에 남습니다.")
add("W-34", "보안 로그 보관과 검토 절차\n기준: 절차는 담당 확인이라 수동", "로그만 쌓고 보지 않으면 침해를 뒤늦게 압니다.", "주기적으로 보안 로그를 검토하고 보고하는 절차를 둡니다. 절차는 문서로 남기므로 자동으로 만들지 않습니다.", "이상 로그를 정해진 주기로 확인합니다.")
add("W-35", "reg query RemoteRegistry\n기준: Remote Registry 가 중지되어 있으면 양호", "원격 레지스트리가 켜지면 관리자 계정으로 설정을 원격에서 읽습니다.", "RemoteRegistry 서비스를 중지합니다. 원격 관리 도구가 의존하면 확인이 필요해 자동으로 하지 않습니다.", "레지스트리를 원격에서 열지 못합니다.")
add("W-70", "reg query EventLog MaxSize Retention\n기준: 크기가 너무 작지 않으면 양호", "로그가 작으면 오래된 기록을 바로 덮어씁니다.", "응용 프로그램, 보안, 시스템 로그 크기를 늘립니다. 디스크 여유를 보고 정해야 하므로 자동으로 하지 않습니다.", "침해 시점의 로그가 더 오래 남습니다.")
add("W-71", "reg query EventLog RestrictGuestAccess\n기준: 0 이 아니면 양호", "게스트가 이벤트 로그를 읽으면 계정 활동이 노출됩니다.", "RestrictGuestAccess 를 1로 유지합니다. 자동으로 바꾸지 않습니다.", "게스트는 이벤트 로그를 읽지 못합니다.")
add("W-36", "Get-MpComputerStatus\n기준: 실시간 보호가 켜져 있으면 양호", "백신이 없으면 알려진 악성코드가 실행됩니다.", "Windows Defender 실시간 보호를 켭니다. 다른 백신을 쓰는 서버는 중복 설치를 피해야 하므로 자동으로 하지 않습니다.", "실행 파일을 실시간으로 검사합니다.")
add("W-37", "icacls %SystemRoot%\\System32\\config\\SAM\n기준: Everyone, Users 가 없으면 양호", "SAM을 읽으면 로컬 계정 해시를 가져갑니다.", "SAM ACL에서 Everyone과 Users를 제거합니다. 시스템 파일 ACL을 잘못 바꾸면 부팅에 영향이 있어 자동으로 하지 않습니다.", "계정 데이터베이스를 관리자만 읽습니다.")
add("W-38", "reg query HKCU\\Control Panel\\Desktop ScreenSave*\n기준: 10분 이내, 암호 보호가 켜져 있으면 양호", "화면 보호가 없으면 자리를 비운 콘솔을 그대로 씁니다.", "화면 보호기, 암호, 10분 이내 시작을 설정합니다. 사용자별 설정이라 자동으로 하지 않습니다.", "자리를 비우면 화면이 잠깁니다.")
add(
    "W-39",
    "reg query ... Policies\\System /v ShutdownWithoutLogon\n기준: 0 이거나 없으면 양호",
    "로그온하지 않고 끌 수 있으면 콘솔 앞에서 서버를 정지할 수 있습니다.",
    "ShutdownWithoutLogon 을 0으로 둡니다.",
    "로그온 화면에서 시스템 종료 버튼이 사라집니다.",
    "reg",
    "0",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ShutdownWithoutLogon|REG_DWORD|0",
)
add("W-40", "secedit SeRemoteShutdownPrivilege\n기준: Administrators 만 있으면 양호", "원격 종료 권한이 넓으면 일반 계정이 서버를 끕니다.", "원격 시스템 종료 권한을 Administrators 로 제한합니다. 자동으로 정책 파일을 덮어쓰지 않습니다.", "관리자만 원격으로 서버를 종료합니다.")
add("W-41", "reg query Lsa CrashOnAuditFail\n기준: 0 이거나 없으면 양호", "이 옵션이 켜지면 로그를 못 쓸 때 서버가 멈춥니다.", "CrashOnAuditFail 을 0으로 유지합니다. 이미 0이면 수정할 것이 없습니다. 자동으로 바꾸지 않습니다.", "감사 실패만으로 서버가 종료되지 않습니다.")
add("W-42", "reg query Lsa RestrictAnonymous RestrictAnonymousSAM\n기준: SAM 익명 열거가 제한되면 양호", "익명 열거가 되면 인증 없이 계정과 공유 이름을 얻습니다.", "RestrictAnonymous 와 RestrictAnonymousSAM 을 1로 둡니다. 구형 클라이언트가 끊길 수 있어 자동으로 하지 않습니다.", "인증 없이 계정과 공유 목록을 받지 못합니다.")
add("W-43", "reg query Winlogon AutoAdminLogon DefaultPassword\n기준: 자동 로그온과 저장된 암호가 없으면 양호", "자동 로그온 비밀번호는 레지스트리에 평문으로 남습니다.", "AutoAdminLogon 을 0으로 두고 DefaultPassword 를 지웁니다. 무인 부팅 장비가 멈출 수 있어 자동으로 하지 않습니다.", "부팅 때 자동으로 관리자 로그온하지 않습니다.")
add("W-44", "reg query Winlogon AllocateDASD\n기준: Administrators 로 제한되면 양호", "누구나 이동식 디스크를 포맷하면 데이터를 지울 수 있습니다.", "AllocateDASD 를 Administrators 로 둡니다. 자동으로 하지 않습니다.", "이동식 미디어 포맷은 관리자만 합니다.")
add("W-45", "Get-BitLockerVolume\n기준: 보호 중인 볼륨이 있으면 양호. 정보를 못 읽으면 수동", "디스크를 통째로 가져가면 파일 권한이 의미 없습니다.", "BitLocker를 켜고 복구 키를 보관합니다. 암호화는 시간이 걸리고 복구 키가 필요해 자동으로 켜지 않습니다.", "디스크를 분리해도 데이터를 바로 읽지 못합니다.")
add("W-72", "reg query Tcpip Parameters EnableICMPRedirect DisableIPSourceRouting SynAttackProtect\n기준: 리다이렉트 허용과 소스 라우팅이 꺼져 있으면 양호", "ICMP 리다이렉트와 소스 라우팅은 트래픽 경로를 바꿉니다.", "EnableICMPRedirect 0, DisableIPSourceRouting 2 를 권고합니다. 네트워크 경로가 바뀌므로 자동으로 하지 않습니다.", "경로 조작에 쓰이는 옵션이 꺼집니다.")
add("W-73", "reg query Print AddPrinterDrivers\n기준: 1 이면 양호", "사용자가 프린터 드라이버를 설치하면 커널에 가까운 코드가 올라갑니다.", "AddPrinterDrivers 를 1로 둡니다. 현장 프린터 설치가 막히므로 자동으로 하지 않습니다.", "관리자만 프린터 드라이버를 설치합니다.")
add("W-74", "reg query LanmanServer AutoDisconnect\n기준: 15분 이하이면 양호", "유휴 SMB 세션이 남으면 자리를 비운 뒤에도 공유가 열려 있습니다.", "AutoDisconnect 를 15 이하로 둡니다. 자동으로 하지 않습니다.", "쓰지 않는 파일 공유 세션이 끊깁니다.")
add(
    "W-75",
    "reg query Policies\\System LegalNoticeCaption LegalNoticeText\n기준: 제목과 본문이 있으면 양호",
    "로그온 경고가 없으면 허가되지 않은 사용에 대한 고지가 없습니다.",
    "LegalNoticeCaption 과 LegalNoticeText 에 권고 문구를 넣습니다.",
    "로그온 전에 허가된 사용자만 사용하고 접속이 기록된다는 문구가 나옵니다.",
    "notice",
    "인가된 사용자만 사용할 수 있습니다. 모든 행위는 기록됩니다.",
)
add("W-76", "icacls C:\\Users\n기준: Everyone 변경 권한이 없으면 양호", "프로필 상위 폴더를 누구나 고치면 다른 사용자 시작 프로그램을 바꿉니다.", "Everyone 쓰기 권한을 제거합니다. 프로필 ACL을 넓게 건드리면 로그온이 실패할 수 있어 자동으로 하지 않습니다.", "다른 사용자의 프로필을 수정하지 못합니다.")
add(
    "W-77",
    "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel\n기준: 5 이상이면 양호",
    "낮은 LM 호환 수준은 오래된 해시가 네트워크에 나갑니다.",
    "LmCompatibilityLevel 을 5로 둡니다. NTLMv2만 보내고 그 아래는 거부합니다.",
    "오래된 Lan Manager 인증이 거부됩니다.",
    "reg",
    "5",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel|REG_DWORD|5",
)
add("W-78", "reg query Netlogon RequireSignOrSeal SealSecureChannel SignSecureChannel\n기준: 0 이 아니면 양호", "보안 채널에 서명과 암호화가 없으면 도메인 인증을 가로챌 수 있습니다.", "세 값을 1로 유지합니다. 구형 도메인 컨트롤러와 통신이 끊길 수 있어 자동으로 하지 않습니다.", "도메인 보안 채널이 서명되고 암호화됩니다.")
add("W-79", "Win32_LogicalDisk FileSystem\n기준: 고정 디스크가 NTFS 또는 ReFS 이면 양호", "FAT에는 사용자별 파일 권한이 없습니다.", "데이터 디스크를 NTFS로 변환합니다. 변환은 데이터 위험이 있어 자동으로 하지 않습니다.", "파일마다 사용자 권한을 적용할 수 있습니다.")
add("W-80", "reg query Netlogon MaximumPasswordAge\n기준: 1~90일이면 양호", "컴퓨터 계정 암호가 안 바뀌면 오래 유출된 채널 암호를 씁니다.", "MaximumPasswordAge 를 30~90으로 둡니다. 자동으로 하지 않습니다.", "컴퓨터 계정 암호가 주기적으로 바뀝니다.")
add("W-81", "reg query Run, RunOnce\n기준: 임시 경로와 인코딩된 PowerShell 이 없으면 양호", "시작 프로그램은 로그온할 때마다 명령을 실행합니다.", "의심 항목을 지웁니다. 정상 시작 프로그램을 지울 수 있어 자동으로 하지 않습니다.", "확인되지 않은 시작 명령이 실행되지 않습니다.")
add("W-82", "reg query MSSQLServer LoginMode\n기준: SQL Server가 없으면 N/A. 1 이면 양호, 2(혼합)면 취약", "혼합 인증은 SQL 계정 비밀번호를 따로 관리해야 하고 sa가 남습니다.", "LoginMode 를 1(Windows 인증)로 바꿉니다. 응용 프로그램이 SQL 계정을 쓰면 멈추므로 자동으로 하지 않습니다.", "데이터베이스 로그온이 Windows 계정으로만 됩니다.")

#!/bin/sh
# ACIDRIPP Threat Analysis Toolkit: scanner for macOS and Linux.
# https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/
# Source and issues: https://github.com/MariusVava/acidripp-threat-toolkit
#
# What it does: compares this machine with what attackers did to ACIDRIPP's own decoys and servers.
#   1. services listening for connections, against the ports attackers connect to
#   2. SSH settings attackers rely on
#   3. files with the names captured malware creates
#   4. files in temporary folders, against the hashes of captured malware
#   5. connections and start-up entries that mention the servers captured malware takes orders from
#   6. secret files left inside web folders, from the list of files attackers ask websites for
#   7. the machine's own logs, against the addresses that attacked us
#   8. signs the malware families we caught leave on a machine: files, processes, connections, start-up entries,
#      hidden libraries and renamed tools
#   9. settings those attacks rely on: databases, Redis, Docker, screen sharing, WordPress, Asterisk (and plants left there)
#  10. traces of those attacks in the machine's own logs and shell histories: password guessing, exploit requests,
#      AI agent marks, worm commands, database ransom
#  11. passwords in this machine's setting files, against the passwords attackers tried on our decoys
#
# What it does not do: it changes nothing, installs nothing, and sends nothing about this machine anywhere.
# It never signs in to anything and never contacts any machine but cybersecurity.acidripp.com.
# It makes two downloads from cybersecurity.acidripp.com (the indicator list and the address list) and
# writes one report file in the folder you run it from. Run it with sudo to include logs and settings
# only the administrator can read; without sudo it says what it skipped.
# Passwords it finds in setting files are hashed in memory and compared with the list; they are never shown,
# written down or sent. --check-password does the same for passwords you type.
#
# A match is a reason to look, not proof of a break-in. A clean result covers only what we have seen.
# Licence: MIT for this script, CC BY 4.0 for the lists. No warranty.

VERSION="1.7.5"
BASE="${ACIDRIPP_TOOLKIT_BASE:-https://cybersecurity.acidripp.com}"
PAGE="https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/"
UA="acidripp-scan/$VERSION"
OFFLINE=""
WRITE_REPORT=1
CHECKPW=0
set -u
umask 077
LC_ALL=C; export LC_ALL

usage() {
  cat <<EOF
ACIDRIPP Threat Analysis Toolkit scanner $VERSION (macOS and Linux)

Usage: sh acidripp-scan.sh [--offline FOLDER] [--no-report] [--check-password]

  --offline FOLDER  do not download anything; read indicators.tsv and addresses.txt from FOLDER
                    (save them on another machine from
                     $BASE/feed/toolkit/indicators.tsv
                     $BASE/feed/block/standard.plain)
  --no-report       print the result only, write no report file
  --check-password  only test passwords you type against the passwords attackers tried on our decoys.
                    The test runs on this machine; nothing you type is shown, stored or sent.
  --help            this text

More: $PAGE
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) [ $# -ge 2 ] || { usage; exit 2; }; OFFLINE="$2"; shift 2 ;;
    --no-report) WRITE_REPORT=0; shift ;;
    --check-password) CHECKPW=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }
HOME="${HOME:-/nonexistent}"
seen_on() {  # how many attackers we saw on a port, in words
  if [ "${1:-0}" -gt 0 ] 2>/dev/null; then printf '%s' "$1 attacker addresses connected to this port on our decoy in the last 30 days."
  else printf '%s' "Attackers look for this service, though none connected to it on our decoy in the last 30 days."; fi
}
OS="$(uname -s 2>/dev/null || echo unknown)"
ROOT=0; [ "$(id -u 2>/dev/null || echo 1)" = "0" ] && ROOT=1
WORK="$(mktemp -d 2>/dev/null || mktemp -d -t acidripp)" || { echo "Could not create a temporary folder." >&2; exit 1; }
trap 'rm -rf "$WORK"' EXIT INT TERM
STAMP="$(date -u +%Y%m%d-%H%M%S)"
REPORT="$WORK/report.txt"; : > "$REPORT"
: > "$WORK/warn"; : > "$WORK/look"; : > "$WORK/skipped"

out()  { printf '%s\n' "$*"; printf '%s\n' "$*" >> "$REPORT"; }
head1() { out ""; out "== $* =="; }
ok()   { out "  ok    $*"; }
info() { out "  info  $*"; }
look() { out "  LOOK  $*"; echo x >> "$WORK/look"; }
warn() { out "  WARN  $*"; echo x >> "$WORK/warn"; }
skip() { out "  skip  $*"; echo x >> "$WORK/skipped"; }
more() { out "        $*"; }
count() { wc -l < "$1" | tr -d ' '; }
magic() { od -An -tx1 -N4 "$1" 2>/dev/null | tr -d ' \n'; }   # first four bytes in hex: 7f454c46 is a Linux program

fetch() {  # fetch URL FILE
  if have curl; then curl -fsSL --max-time 90 -A "$UA" -o "$2" "$1"
  elif have wget; then wget -q -T 90 -U "$UA" -O "$2" "$1"
  else return 3; fi
}

# ---- the lists ---------------------------------------------------------------------------------------
if [ -n "$OFFLINE" ]; then
  cp "$OFFLINE/indicators.tsv" "$WORK/ind.tsv" 2>/dev/null || { echo "No indicators.tsv in $OFFLINE" >&2; exit 1; }
  cp "$OFFLINE/addresses.txt" "$WORK/addr.raw" 2>/dev/null || : > "$WORK/addr.raw"
else
  fetch "$BASE/feed/toolkit/indicators.tsv" "$WORK/ind.tsv" || { echo "Could not download the indicator list from $BASE (needs curl or wget and a connection). See --offline." >&2; exit 1; }
  if [ "$CHECKPW" = 1 ]; then : > "$WORK/addr.raw"; else fetch "$BASE/feed/block/standard.plain" "$WORK/addr.raw" || : > "$WORK/addr.raw"; fi
fi
TAB="$(printf '\t')"
grep -q "^generated$TAB" "$WORK/ind.tsv" || { echo "The indicator list is not in the expected form; stopping." >&2; exit 1; }
field() { awk -F '\t' -v k="$1" '$1 == k' "$WORK/ind.tsv"; }
field port    > "$WORK/ports";   field path  > "$WORK/paths";   field exploit > "$WORK/exploits"
# (the SHA-256 of an empty file names no malware: a capture that arrived empty must not flag every empty file)
field sha256 | awk -F '\t' '$2 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"' > "$WORK/hashes"
field control > "$WORK/control"; field dropped > "$WORK/dropped"; field user > "$WORK/users"
field pwhash  > "$WORK/pwh"
PWN="$(awk -F '\t' '{print $3}' "$WORK/pwh" | sort -u | wc -l | tr -d ' ')"   # distinct passwords (one can be listed for several services)
# Every WordPress or PHP site has these entry pages; lists built before 6 December 2026 still carry them.
grep -v -E "^path$TAB/(wp-login\.php|index\.php|xmlrpc\.php|wp-cron\.php|\.gitignore)$TAB" "$WORK/paths" > "$WORK/paths.f"; mv "$WORK/paths.f" "$WORK/paths"
PWSALT="$(awk -F '\t' '$1 == "pwsalt" {print $2; exit}' "$WORK/ind.tsv")"
PWDIG="$(awk -F '\t' '$1 == "pwsalt" {print $3; exit}' "$WORK/ind.tsv")"
case "$PWDIG" in [1-9]|[1-5][0-9]|6[0-4]) ;; *) PWDIG=10 ;; esac
grep -v '^#' "$WORK/addr.raw" | awk 'NF {print $1}' | sort -u > "$WORK/addr"
GENERATED="$(awk -F '\t' '$1 == "generated" {print $2}' "$WORK/ind.tsv")"
HASHER=""; have sha256sum && HASHER="sha256sum"; [ -z "$HASHER" ] && have shasum && HASHER="shasum -a 256"
[ -z "$HASHER" ] && have openssl && HASHER="openssl dgst -sha256 -r"

# A password is compared by its hash only: the first PWDIG hex digits of SHA-256 over "<salt>:<password>".
# printf is built into the shell, so the password never appears in the process list.
pwhash() { printf '%s' "$PWSALT:$1" | $HASHER 2>/dev/null | cut -c1-"$PWDIG"; }
pwfind() {  # hash -> "service (n addresses), ..." or nothing
  awk -F '\t' -v h="$1" '$3 == h { s = s (s ? ", " : "") $2 " (" $4 " attacker addresses)" } END { if (s) print s }' "$WORK/pwh"
}

# ---- --check-password: passwords the user types, compared offline ------------------------------------
if [ "$CHECKPW" = 1 ]; then
  if [ ! -s "$WORK/pwh" ] || [ -z "$PWSALT" ]; then echo "The indicator list has no password list yet; try again later." >&2; exit 1; fi
  [ -n "$HASHER" ] || { echo "Neither sha256sum, shasum nor openssl is installed, so passwords cannot be compared." >&2; exit 1; }
  echo "ACIDRIPP Threat Analysis Toolkit $VERSION: password check against $PWN passwords attackers tried on our decoys (list of $GENERATED)."
  echo "Type a password and press Enter. Nothing you type is shown, stored or sent. An empty line ends."
  TTY=0; [ -t 0 ] && TTY=1
  [ $TTY = 1 ] && trap 'stty echo 2>/dev/null; rm -rf "$WORK"; exit 130' INT TERM
  while :; do
    if [ $TTY = 1 ]; then printf 'Password: '; stty -echo 2>/dev/null; IFS= read -r PWIN || PWIN=""; stty echo 2>/dev/null; printf '\n'
    else IFS= read -r PWIN || PWIN=""; fi
    [ -n "$PWIN" ] || break
    HIT="$(pwfind "$(pwhash "$PWIN")")"
    if [ -n "$HIT" ]; then printf '  ON THE LIST  Attackers tried this password on our decoys: %s.\n               Do not use it for anything that can be reached from a network.\n' "$HIT"
    else printf '  not listed   Not among the passwords attackers tried on our decoys. That says nothing about its strength.\n'; fi
  done
  PWIN=""
  exit 0
fi

out "ACIDRIPP Threat Analysis Toolkit scanner $VERSION"
out "Machine: $(uname -srm 2>/dev/null)   Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)   Administrator rights: $([ $ROOT = 1 ] && echo yes || echo no)"
out "Lists generated: $GENERATED   Attacker addresses: $(count "$WORK/addr")   Ports: $(count "$WORK/ports")   Web paths: $(count "$WORK/paths")   Exploits: $(count "$WORK/exploits")"
out "Malware hashes: $(count "$WORK/hashes")   Malware servers: $(count "$WORK/control")   Dropped file names: $(count "$WORK/dropped")   Tried passwords (hashed): $PWN"

# ---- 1. listening services ---------------------------------------------------------------------------
head1 "1. Services listening for connections"
proc_tcp() {  # Linux without ss or netstat: "state local remote" from /proc/net/tcp and tcp6 (state 0A is LISTEN)
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '
    function hex(s,  i, n) { n = 0; s = toupper(s); for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789ABCDEF", substr(s, i, 1)) - 1; return n }
    function ip4(h) { return hex(substr(h, 7, 2)) "." hex(substr(h, 5, 2)) "." hex(substr(h, 3, 2)) "." hex(substr(h, 1, 2)) }
    function addr(h) { if (length(h) == 8) return ip4(h); if (h ~ /^0+$/) return "::"; if (h == "00000000000000000000000001000000") return "::1"
      if (substr(h, 1, 24) == "0000000000000000FFFF0000") return ip4(substr(h, 25, 8)); return "v6-" h }
    $1 ~ /^[0-9]+:$/ { split($2, l, ":"); split($3, r, ":"); s = ($4 == "0A") ? "LISTEN" : ($4 == "01") ? "ESTAB" : ($4 == "02") ? "SYN-SENT" : "S" $4
      print s, addr(l[1]) ":" hex(l[2]), addr(r[1]) ":" hex(r[2]) }'
}
NETREAD=1; have ss || have netstat || [ -r /proc/net/tcp ] || NETREAD=0
listeners() {
  if have ss; then ss -H -lnt 2>/dev/null | awk '{print $4}'
  elif [ "$OS" = "Darwin" ]; then netstat -an -p tcp 2>/dev/null | awk '/LISTEN/ {print $4}'
  elif have netstat; then netstat -lnt 2>/dev/null | awk '/LISTEN/ {print $4}'
  elif [ -r /proc/net/tcp ]; then proc_tcp | awk '$1 == "LISTEN" {print $2}'
  fi
}
listeners | awk '{
    a = $1; n = match(a, /[:.][0-9]+$/); if (!n) next
    port = substr(a, n + 1); addr = substr(a, 1, n - 1); gsub(/[\[\]]/, "", addr); sub(/%.*$/, "", addr)
    scope = (addr ~ /^127\./ || addr == "::1" || addr ~ /^::ffff:127\./ || addr == "localhost") ? "local" : "all"
    if (scope == "all" || !(port in s)) s[port] = scope
  } END { for (p in s) print p "\t" s[p] }' > "$WORK/listen"
open_all() { awk -F '\t' -v p="$1" '$1 == p && $2 == "all" {f = 1} END {exit !f}' "$WORK/listen"; }
if [ ! -s "$WORK/listen" ]; then
  if [ $NETREAD = 1 ]; then ok "Nothing is listening for connections."; else skip "Neither ss nor netstat is installed, so listening services could not be read."; fi
else
  FOUND=0
  while IFS="$TAB" read -r _ port name exposure seen; do
    scope="$(awk -F '\t' -v p="$port" '$1 == p {print $2}' "$WORK/listen")"
    [ "$scope" = "all" ] || continue
    FOUND=1
    if [ "$exposure" = "never" ]; then
      warn "Port $port ($name) accepts connections from other machines. $(seen_on "$seen")"
      more "This service should never be reachable from the internet. Close it, bind it to 127.0.0.1, or allow only your own addresses in the firewall."
    else
      look "Port $port ($name) accepts connections from other machines. $(seen_on "$seen")"
      more "If it must be reachable, keep it updated and limit who can reach it."
    fi
  done < "$WORK/ports"
  # Ports our decoys recorded attacks on that are not in the list's service table (the exploit and playbook records).
  # A port at 49152 or above can also be a program's temporary port, so it is only worth a look.
  cat > "$WORK/extraports" <<'EOF'
2323	Telnet on a second port	never
9527	Telnet on camera and recorder firmware	never
5358	Telnet on a third port	never
3307	MySQL or MariaDB on a second port	never
5005	Java debugger (JDWP)	never
7547	Router remote management (TR-069)	never
7574	Router remote management (TR-064)	never
37215	Huawei router service (CVE-2017-17215)	never
52869	Realtek router UPnP (CVE-2014-8361)	never
8983	Apache Solr	never
61613	ActiveMQ (STOMP)	never
61616	ActiveMQ (OpenWire)	never
7001	Oracle WebLogic	care
10000	Webmin	care
50000	SAP application server	care
4433	VPN web sign-in	care
5902	VNC	never
5903	VNC	never
5904	VNC	never
5905	VNC	never
5906	VNC	never
5907	VNC	never
5908	VNC	never
5909	VNC	never
5910	VNC	never
EOF
  while IFS="$TAB" read -r port name exposure; do
    awk -F '\t' -v p="$port" '$2 == p {f = 1} END {exit !f}' "$WORK/ports" && continue
    open_all "$port" || continue
    FOUND=1
    if [ "$exposure" = "never" ] && [ "$port" -lt 49152 ]; then
      warn "Port $port ($name) accepts connections from other machines. Our decoys recorded attacks on this port."
      more "This service should never be reachable from the internet. Close it, bind it to 127.0.0.1, or allow only your own addresses in the firewall."
    else
      look "Port $port ($name) accepts connections from other machines. Our decoys recorded attacks on this port."
      more "Check which program holds it (ss -ltnp, or lsof -iTCP:$port -sTCP:LISTEN). If it must be reachable, keep it updated and limit who can reach it."
    fi
  done < "$WORK/extraports"
  [ $FOUND = 1 ] || ok "None of the $(( $(count "$WORK/ports") + $(count "$WORK/extraports") )) services attackers look for is listening for other machines."
  info "$(awk -F '\t' '$2 == "all"' "$WORK/listen" | wc -l | tr -d ' ') ports in total accept connections from other machines, $(awk -F '\t' '$2 == "local"' "$WORK/listen" | wc -l | tr -d ' ') from this machine only."
  more "Whether the internet reaches them depends on your firewall or router; this check sees only the machine itself."
  if awk -F '\t' '$1 == 2375 && $2 == "local" {f = 1} END {exit !f}' "$WORK/listen"; then
    look "The Docker API without TLS (port 2375) is open on this machine itself. Through such an API attackers start their own containers; on our decoy they did it from the internet."
    more "Any program on this machine can now control Docker. If you did not turn this on on purpose (Docker Desktop: 'Expose daemon on tcp://localhost:2375 without TLS'), turn it off."
  fi
fi
if [ "$OS" = "Darwin" ] && [ -x /usr/libexec/ApplicationFirewall/socketfilterfw ]; then
  case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" in
    *enabled*) ok "The macOS firewall is on." ;;
    *disabled*) look "The macOS firewall is off (System Settings, Network, Firewall)." ;;
  esac
fi

# ---- 2. SSH ------------------------------------------------------------------------------------------
head1 "2. SSH server settings"
SSH_LISTEN="$(awk -F '\t' '($1 == 22 || $1 == 2222) && $2 == "all"' "$WORK/listen" | wc -l | tr -d ' ')"
sshd_value() {  # the first value wins in sshd; included files usually come first
  key="$1"; v=""
  if [ $ROOT = 1 ] && have sshd; then v="$(sshd -T 2>/dev/null | awk -v k="$key" 'tolower($1) == k {print tolower($2); exit}')"; fi
  if [ -z "$v" ]; then
    for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
      [ -r "$f" ] || continue
      v="$(awk -v k="$key" 'tolower($1) == k {print tolower($2); exit}' "$f" 2>/dev/null)"
      [ -n "$v" ] && break
    done
  fi
  printf '%s' "$v"
}
account_open() {  # the account exists and can sign in with a shell
  if [ "$OS" = "Darwin" ]; then
    dscl . -read "/Users/$1" UserShell 2>/dev/null | grep -qv 'false\|nologin' && dscl . -read "/Users/$1" UserShell >/dev/null 2>&1
  else
    awk -F: -v n="$1" '$1 == n && $7 !~ /(nologin|false)$/ {f = 1} END {exit !f}' /etc/passwd 2>/dev/null
  fi
}
PW="unknown"
if [ "$SSH_LISTEN" = "0" ]; then
  ok "No SSH server accepts connections from other machines."
elif [ ! -r /etc/ssh/sshd_config ]; then
  skip "The SSH server settings cannot be read without administrator rights."
else
  SSH_SEEN="$(awk -F '\t' '$2 == 22 {print $5}' "$WORK/ports")"
  PW="$(sshd_value passwordauthentication)"; [ -n "$PW" ] || PW="yes"
  RL="$(sshd_value permitrootlogin)"; [ -n "$RL" ] || RL="prohibit-password"
  if [ "$PW" = "yes" ]; then
    look "SSH accepts passwords, and guessing them is the commonest attack on our SSH decoy. $(seen_on "${SSH_SEEN:-0}")"
    more "Use keys and set 'PasswordAuthentication no' in /etc/ssh/sshd_config."
    NAMES=""
    while IFS="$TAB" read -r _ name seen; do
      [ "$name" = "root" ] && continue
      account_open "$name" && NAMES="$NAMES $name"
    done < "$WORK/users"
    [ -z "$NAMES" ] || { look "Accounts on this machine with names attackers try first:$NAMES"; more "With password sign-in on, these names are guessed all day. Make sure each has a long, unique password, or remove it."; }
    if account_open pi; then
      look "An account named 'pi' can sign in. The Raspberry Pi worm we caught signs in as pi with the factory password 'raspberry', locks the owner out and spreads from there."
      more "Change the pi password now, or remove the account. sh acidripp-scan.sh --check-password tells you if a password is one attackers try."
    fi
  else
    ok "SSH does not accept passwords."
  fi
  if [ "$RL" = "yes" ] && [ "$PW" = "yes" ]; then
    warn "SSH lets root sign in with a password. 'root' is among the names attackers tried most on our decoy."
    more "Set 'PermitRootLogin prohibit-password' or 'no' in /etc/ssh/sshd_config."
  elif [ "$RL" = "yes" ]; then look "SSH lets root sign in directly (PermitRootLogin yes)."
  else ok "Root cannot sign in over SSH with a password (PermitRootLogin $RL)."; fi
fi

# ---- 3. dropped files --------------------------------------------------------------------------------
head1 "3. File names captured malware creates"
if [ ! -s "$WORK/dropped" ]; then info "The list has no dropped file names at the moment."; else
  FOUND=0
  while IFS="$TAB" read -r _ path seen; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      FOUND=1
      warn "$path exists. $seen attacker addresses created a file with this exact name on our decoy."
      more "$(ls -ld "$path" 2>/dev/null)"
      more "Do not run it. Check when it appeared and what created it; if you did not, treat the machine as broken into."
    fi
  done < "$WORK/dropped"
  [ $FOUND = 1 ] || ok "None of the $(count "$WORK/dropped") file names is present."
fi

# ---- 4. hashes ---------------------------------------------------------------------------------------
head1 "4. Files in temporary folders, against captured malware"
# Besides our own captures (from the list): the 14 builds of the spider bot that the HoneypotFind project
# (https://github.com/ryzetv7505/HoneypotFind, folder 21_ADB_Spider_Botnet) captured through Android debugging on
# 9 December 2026. We did not capture these files ourselves; a match says so.
cat > "$WORK/thirdparty" <<'EOF'
dffaa3b6fc301eee556a645fedc16e37be496abaaae197ebfd0558956c9b12a6	x86_64
e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf	x86
eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691	aarch64
b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568	armv7l
d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118	armv6l
73b6f74f75d46139b495817805b5440f8b5340a6879644ca70e9f2ccceea9319	armv5l
f67ee84f892e04997148415a2195ba374e539e57ff2173fe4bfb355a62245e21	armv4l
aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0	mips
f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f	mipsel
2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865	powerpc
99f2eda79812a4f20f4acaceb24f4b52353fa88aeea464c9d14d7d1c71d7b422	powerpc-440fp
0286c20415c10f4d454421938a52566a5b2489517c11b4b00706726a3fd1c026	sh4
20c703ad7985643f7d2614375f422a033aa5d0998fe4f1a3689ebd2c3d3087ef	m68k
60b2109a67ea40d9b64d524d2f19491ada41dddabc3e2c2ca697f07996626a8b	arc
EOF
# 1.6.0: P2PInfect's ARM build, captured whole on 20 December (the copy of 13 December had arrived cut short).
cat > "$WORK/p2parm" <<'EOF'
37b0ca119174346e118de33441a48be80c6989cf588874fee3f29515a4659967	P2PInfect's ARM build (arm_linux, 2,545,100 bytes), as our decoy captured it whole on 20 December
5b1941a9abb5be6ef6ad4463fd1e5b283410e760818f40243087dae88f8c63e6	P2PInfect's ARM build after unpacking (5,764,240 bytes); the worm itself never writes this form to disk, so somebody unpacked it here
8570a01c3b86525537653d0c410b1a529c3eb90e8c3cdc388187a52205db9d0f	the watchdog inside P2PInfect's ARM build, exactly as the build carries it
EOF
p2parm() { awk -F '\t' -v h="$1" '$1 == h {print $2; exit}' "$WORK/p2parm"; }   # hash -> what it is, or nothing
# 1.6.1: the cozykoala bot's new build (a Mirai variant) and its two download scripts, captured on 22 December.
COZY="$BASE/en/research/mirai-cozykoala-botnet/"
cat > "$WORK/cozybuild" <<'EOF'
b77903876f2576f16e26ea5c4f3d0fc25df203993022688d9b1e37ac55a99df5	the cozykoala bot, December build for ARM v5
dea6ea54f93fc253cf4eae6c18e9b212a1884bfc905ac48e1b1b8d2db11dfefa	the cozykoala bot, December build for ARM v7
5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d	the cozykoala bot, December build for MIPS (big-endian)
4ffd7c1b8f50413394af8bf7a11ea09ce60f57d797253ce738803183bcb27ed2	the cozykoala bot, December build for MIPS (little-endian)
10d8eee3ed7df319fb744b8d09200693a397456e19ebf9582ca5901f560075a5	the cozykoala bot's download script tftp.sh
dec90188c022f8be762d1019613d9c1bf25beba5583e8ad1699aad59f763add2	the cozykoala bot's download script ftpget.sh
EOF
cozybuild() { awk -F '\t' -v h="$1" '$1 == h {print $2; exit}' "$WORK/cozybuild"; }
# 1.7.0: what the script d.sh puts on a video recorder: the cozykoala bot's build for recorders and the KATARU bot (24 December).
KATARU="$BASE/en/research/malware-analysis/kataru-akataru-ddos-bot/"
cat > "$WORK/recbuild" <<'EOF'
7d52f2f68433fedfec87e5e9218f6552208670023cd271fecfb133e28607b46d	the cozykoala bot, build for video recorders, ARM v7
2fbb2b2cf095671550d297df8706bc312060aed28587a8d9bdbad6fb1f893305	the cozykoala bot, build for video recorders, ARM v5
1f61637b3c26d17717bb30997a8cba034185aac4b6749fbb3c68ef3d08e2374c	the KATARU bot (akataru generation), ARM v7
0d7279b2f8dbcba36d6ecb386706db814ee947b9c31350f0c237049f313095f0	the KATARU bot (akataru generation), ARM v5
21458515465fa1203bc6f5ae70ca1c4d5072ff509ba6bcf4426e71886f59b037	the script d.sh that starts the cozykoala and KATARU bots on a video recorder
b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e	the KATARU bot (akataru generation), build of 2 January, ARM v7
935f518427331f6b58889de3fd0e3905371e5908917eaf1c153911c46000d3aa	the KATARU bot (akataru generation), build of 2 January, ARM v5
cad127d5747e20a89d99525fc8a61c5339a713cc64863638c02682d955392183	the KATARU bot's small download program x7, from its network folder
fa812f984360f268481fda9e54d37fe05d4a632df579a03622d48ac858637590	the KATARU bot's small download program x5, from its network folder
b861faa6a86b6d2edd1d1cb9c0b431d3df7728a115ad523098a68d9a81798419	the start script .sysd.boot of the KATARU bot's build of 2 January
EOF
recbuild() { awk -F '\t' -v h="$1" '$1 == h {print $2; exit}' "$WORK/recbuild"; }
# 1.7.5: what the Outlaw botnet (also called mdrfckr, after the comment of its SSH key) left on our decoy on 1 January.
SSHBPAPER="$BASE/en/research/malware-analysis/ssh-honeypot-detector/"
cat > "$WORK/outlaw" <<'EOF'
f0648b96f6116a8a5c958ea598c543a454f79cfb4597020b45dbad37b14a1332	the installer of the Outlaw botnet's IRC client (it writes the service systemd-rsync)
5d9c770945f6d1875397d41fcb16b31b45835ae1f203fe97e9b93166b8a1201e	the Outlaw botnet's IRC client, a Perl program that calls itself rsync
b52d48221dafeef97089e6a5fd4bd00f0c4d911b4b85704116e5a292ebf7d854	the Outlaw botnet's sign-in hook, which puts its SSH key back at every sign-in
3a418850e3a306b90961c2c731c3f756fb024ee07d8b381174eb1808e237999d	the Outlaw botnet's sudo rule, which gives its hidden account root. every right
a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2	the Outlaw botnet's SSH key file (the key with the comment mdrfckr)
EOF
outlaw() { awk -F '\t' -v h="$1" '$1 == h {print $2; exit}' "$WORK/outlaw"; }
if [ -z "$HASHER" ]; then skip "Neither sha256sum, shasum nor openssl is installed, so files could not be compared."
else
  { awk -F '\t' '{print $2}' "$WORK/hashes"; awk -F '\t' '{print $1}' "$WORK/thirdparty" "$WORK/p2parm" "$WORK/cozybuild" "$WORK/recbuild" "$WORK/outlaw"; } > "$WORK/hashlist"
  : > "$WORK/files"
  for d in /tmp /var/tmp /dev/shm /mnt /run/user /data/local/tmp; do
    # "$d/": on macOS /tmp is a link to /private/tmp, and find does not enter a link named on its command line
    [ -d "$d" ] && find "$d/" -xdev -maxdepth 3 -type f -size -20000k 2>/dev/null | head -n 4000 >> "$WORK/files"
  done
  # Where the spider installers save the bot: /dev/.sp, or .s<process number> in the first writable of these folders.
  for d in /dev /usr/bin /usr/sbin /bin /sbin /var/run; do
    for f in "$d/.sp" "$d"/.s[0-9]*; do [ -f "$f" ] && echo "$f" >> "$WORK/files"; done
  done
  for f in /var/fff /var/fff2 /var/fff42 /var/fff44 /var/b/d.sh; do [ -f "$f" ] && echo "$f" >> "$WORK/files"; done   # where d.sh puts its bots
  for d in /etc /usr/sbin /usr/bin /var /data /mnt/mtd; do for n in .sysd .sysd.boot .sysd.run; do [ -f "$d/$n" ] && echo "$d/$n" >> "$WORK/files"; done; done   # 1.7.5: and where KATARU's build of 2 January copies itself
  sort -u "$WORK/files" > "$WORK/files.u"
  : > "$WORK/hashed"
  while IFS= read -r f; do $HASHER "$f" 2>/dev/null | sed 's/ \*/  /' >> "$WORK/hashed"; done < "$WORK/files.u"
  if grep -F -f "$WORK/hashlist" "$WORK/hashed" > "$WORK/hashhits" 2>/dev/null && [ -s "$WORK/hashhits" ]; then
    while read -r h f; do
      arm="$(p2parm "$h")"; cozy="$(cozybuild "$h")"; rec="$(recbuild "$h")"; olw="$(outlaw "$h")"
      if [ -n "$olw" ]; then
        warn "$f is $olw (SHA-256 $h)."
        more "The botnet signs in over SSH with a guessed password. Section 8 looks for the rest of what it leaves. Paper: $SSHBPAPER"
      elif [ -n "$rec" ]; then
        warn "$f is $rec (SHA-256 $h)."
        more "It comes from attacks on video recorders on TCP port 34567. Neither bot survives a restart: close that port to the internet first, then restart the device and delete the file. Papers: $COZY and $KATARU"
      elif [ -n "$cozy" ]; then
        warn "$f is $cozy (SHA-256 $h)."
        more "It got in with a guessed Telnet password and does not survive a restart: turn Telnet off or change the password first, then restart the device. Paper: $COZY"
      elif [ -n "$arm" ]; then
        warn "$f is $arm (SHA-256 $h)."
        more "On ARM the worm brings no hiding library, so a clean /etc/ld.so.preload says nothing there. Section 8 looks for its other signs. Paper: $BASE/en/research/malware-analysis/p2pinfect-ssh-peer-list-decoded/"
      elif awk -F '\t' -v h="$h" '$2 == h {f = 1} END {exit !f}' "$WORK/hashes"; then
        warn "$f is a file our decoys captured from attackers (SHA-256 $h)."
      else
        warn "$f is the $(awk -F '\t' -v h="$h" '$1 == h {print $2}' "$WORK/thirdparty") build of the spider bot (SHA-256 $h), as reported by the HoneypotFind project (github.com/ryzetv7505/HoneypotFind). We did not capture this file ourselves."
      fi
      more "Do not run it. Disconnect the machine from the network and investigate how it arrived."
    done < "$WORK/hashhits"
  else
    ok "$(count "$WORK/hashed") files compared with $(count "$WORK/hashes") captured malware files and $(count "$WORK/thirdparty") reported by another researcher: no match."
    more "P2PInfect writes its port and a new password into each watchdog it drops (our reading for the ARM build), so no hash list can rule that program out."
  fi
  more "Checked: /tmp, /var/tmp, /dev/shm, /mnt and similar folders, three levels deep, files under 20 MB that this account can read, the spider bot's hidden file names, the four files the script d.sh puts in /var, and the names .sysd, .sysd.boot and .sysd.run in the folders a bot for video recorders copies itself to."
fi

# ---- 5. malware servers ------------------------------------------------------------------------------
head1 "5. Servers captured malware takes orders from"
conns() {  # "state remote-address" for every TCP connection that is not a listener
  if have ss; then ss -H -tan 2>/dev/null | awk '$1 != "LISTEN" {print $1, $5}'
  elif have netstat; then netstat -an 2>/dev/null | awk '/^tcp/ && !/LISTEN/ {print $6, $5}'
  elif [ -r /proc/net/tcp ]; then proc_tcp | awk '$1 != "LISTEN" {print $1, $3}'
  fi
}
conns | awk '{ a = $2; n = match(a, /[:.][0-9]+$/); if (!n) next; p = substr(a, n + 1); h = substr(a, 1, n - 1); gsub(/[\[\]]/, "", h); sub(/^::ffff:/, "", h); print $1 "\t" h "\t" p }' > "$WORK/conns"
# 1.6.1: servers this scanner names itself, with what we know of each, besides the ones in the list. The bot puts a new
# random label in front of its two names for every question, so the names are matched whatever stands before them.
cat > "$WORK/named" <<'EOF'
yummycandybar.st	the name the cozykoala bot's December build asks for its control servers, with a new random label in front each time
rudolphrescueshop.st	the name the cozykoala bot's December build asks for the server that collects guessed passwords and hands out the bot
193.160.32.188	a control server of the cozykoala bot (it answered as one on 24 December, on port 8388)
103.149.87.59	a control server of the cozykoala bot (it has given a stand-in of ours orders)
103.146.123.215	a control server of the cozykoala bot (it gave a stand-in of ours orders on 25 December, on port 8443)
195.85.115.115	a control server of the cozykoala bot (its DNS record names it and the bot tried it in our sealed lab; we have not seen it answer)
103.153.68.126	the cozykoala bot's download server (HTTP, TFTP and FTP); it also receives the passwords the bots guess
213.177.179.173	the Hagaseca worm's control server since 23 December (test.hagaseca.com, port 443)
82.147.84.96	the Hagaseca worm's control server until 23 December (test.hagaseca.com, port 443)
test.hagaseca.com	the name of the Hagaseca worm's control server
185.81.115.158	the server whose NFS share a camera attack of 23 December mounts to run a script from it
cottoncandybox.ch	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
woofwoofimapuppy.st	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
catmeowcat.st	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
dogwofwof.st	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
ihatecats.ch	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
ihatekitty.com	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
makka.ax	one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time
162.248.101.86	a control server of the cozykoala bot (it has given a stand-in of ours orders since 25 December, on port 2086)
162.248.101.93	a control server of the cozykoala bot (it has given a stand-in of ours orders, on ports 2083, 2086, 5555, 6969 and 8080)
162.248.101.136	a control server of the cozykoala bot (the DNS record of its build for video recorders names it; we have not seen it answer)
103.163.215.1	a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 December and 1 January, on ports 5060 and 9090)
103.163.215.109	a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 and 31 December, on ports 2052, 7070 and 16385)
162.248.101.77	a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 and 31 December, on ports 6881 and 8008)
162.248.101.134	a control server of the cozykoala bot (it gave a stand-in of ours orders on 31 December, on port 8086)
162.248.100.153	a control server of the cozykoala bot (it has given a stand-in of ours orders since 31 December, on ports 5555 and 8443)
162.248.101.188	a control server of the cozykoala bot (it gave a stand-in of ours orders on 1 January, on port 2086)
162.248.101.211	a control server of the cozykoala bot (it gave a stand-in of ours orders on 2 January, on port 6969)
162.248.100.97	a control server of the cozykoala bot (it gave a stand-in of ours orders on 2 January, on port 16385)
107.150.98.56	a control server of the cozykoala bot (it gave a stand-in of ours orders on 24 December, on ports 4444 and 6969)
drisneycdn.com	the name the KATARU bot (akataru generation) asks for its control server; its updates come from port 7768 of the same name
72.56.52.9	the KATARU bot's fixed server: control on TCP 443, files on TCP 7768 and by TFTP (UDP 69); it gave a stand-in of ours orders at the end of December; it also hands files out over NFS (72.56.52.9:/nfs)
31.57.225.121	an address the KATARU bot's name led to on 24 December (control on TCP 443; we did not contact it)
38.134.148.245	an address the KATARU bot's name led to on 24 December (control on TCP 443; it gave a stand-in of ours orders at the end of December)
82.27.100.199	an address the KATARU bot's name led to on 24 December (control on TCP 443; it gave a stand-in of ours orders at the end of December)
151.244.111.16	a control server of the KATARU bot (control on TCP 443; it gave a stand-in of ours orders on 31 December)
202.155.10.159	a control server of the KATARU bot (control on TCP 443; it gave a stand-in of ours an order on 1 January)
175.119.7.220	the server an attack on PostgreSQL databases of 1 January downloads its next script from (TCP port 81)
EOF
# 1.7.5: addresses that stood in the Outlaw botnet's public control list, one a line: its IRC client reads its server from the
# newest memo of one Solana wallet, and everybody can read the older memos. We have seen none of these addresses attack and
# have contacted none, and an old one can belong to somebody else by now, so they are only worth a look.
cat > "$WORK/memo" <<'EOF'
94.26.106.154
94.26.106.155
94.26.106.157
102.135.110.100
130.12.181.185
176.65.137.45
176.65.138.225
176.65.139.131
179.43.139.82
179.43.139.84
179.43.139.85
179.43.139.86
179.43.180.82
179.43.180.84
179.43.180.85
179.43.180.86
209.99.184.59
209.99.186.23
209.99.187.3
209.99.187.89
EOF
MEMOSAY="an address named in the public control list of the Outlaw botnet (memos of a Solana wallet, 19 November to 2 January)"
MEMOMORE="Worth a look, not proof: we have not seen this address attack and have not contacted it, and an older one can have a new user by now. The botnet's client is a Perl program that calls itself rsync and uses TCP port 443."
namednote() { awk -F '\t' -v k="$1" '$1 == k {print $2; exit}' "$WORK/named"; }   # server -> what it is, or nothing
{ awk -F '\t' '{ v = $3; if ($2 == "ip:port") sub(/:[0-9]+$/, "", v); if ($2 == "url") { sub(/^[a-z]+:\/\//, "", v); sub(/[\/:].*$/, "", v) } print v }' "$WORK/control"
  awk -F '\t' '{print $1}' "$WORK/named"; } | sort -u > "$WORK/needles"
# 1.7.2: the same as patterns that match a whole address only: 103.163.215.1 must not be found in 103.163.215.100.
needle_rx() { sed -E 's/[][\.*^$+?(){}|]/\\&/g; s/^[0-9]+(\\\.[0-9]+){3}$/(^|[^0-9.])&([^0-9]|$)/'; }
grep -v '^$' "$WORK/needles" | needle_rx > "$WORK/needles.rx"
if [ ! -s "$WORK/needles" ]; then info "The list has no malware servers at the moment."; else
  awk -F '\t' '{print $2}' "$WORK/conns" | sort -u > "$WORK/peers"
  if grep -F -x -f "$WORK/needles" "$WORK/peers" > "$WORK/peerhits" 2>/dev/null && [ -s "$WORK/peerhits" ]; then
    while read -r p; do
      warn "This machine has an open connection with $p, a server our captured malware downloads from or takes orders from."
      note="$(namednote "$p")"; [ -z "$note" ] || more "It is $note."
      more "Find the program that holds the connection (ss -tnp or lsof -i) and disconnect the machine from the network."
    done < "$WORK/peerhits"
  else ok "No open connection with any of the $(count "$WORK/needles") malware servers."; fi
  grep -F -x -f "$WORK/memo" "$WORK/peers" 2>/dev/null | grep -v -F -x -f "$WORK/needles" | while read -r p; do
    look "This machine has an open connection with $p, $MEMOSAY."
    more "$MEMOMORE Find the program with ss -tnp or lsof -i."
  done
  FOUND=0
  for f in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /etc/rc.local /etc/systemd/system /etc/init.d \
           /Library/LaunchDaemons /Library/LaunchAgents "$HOME/Library/LaunchAgents" "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc" "$HOME/.bash_profile"; do
    [ -e "$f" ] || continue
    grep -r -I -l -F -f "$WORK/needles" "$f" 2>/dev/null | head -n 200 | while read -r hit; do
      grep -q -E -f "$WORK/needles.rx" "$hit" 2>/dev/null || continue
      echo "$hit" >> "$WORK/starthits"
    done
  done
  if [ -s "${WORK}/starthits" ]; then
    sort -u "$WORK/starthits" | while read -r hit; do
      warn "$hit mentions one of the malware servers. Files in this place run by themselves at start-up or on a timer."
      more "Open the file and read the line; if you did not write it, treat the machine as broken into."
    done
  else ok "No start-up or timer entry mentions a malware server."; fi
  # A hosts line that sends a malware name to 0.0.0.0 or 127.0.0.1 is a block, not a sign of trouble; any other address is.
  if [ -r /etc/hosts ]; then
    awk '!/^[ \t]*#/ && $1 !~ /^(0\.0\.0\.0|127\.|::1$|::$)/' /etc/hosts | grep -E -f "$WORK/needles.rx" > "$WORK/hostshits" 2>/dev/null
    if [ -s "$WORK/hostshits" ]; then
      while IFS= read -r line; do warn "/etc/hosts points a malware server name at an address: $line"; done < "$WORK/hostshits"
      more "Something wrote this line so the name always resolves. If you did not, treat the machine as broken into."
      while IFS="$TAB" read -r v note; do grep -q -E -e "$(printf '%s\n' "$v" | needle_rx)" "$WORK/hostshits" && more "$v is $note."; done < "$WORK/named"
    fi
  fi
  [ $ROOT = 1 ] || more "Without administrator rights some timer folders cannot be read."
fi

# ---- 6. web folders ----------------------------------------------------------------------------------
head1 "6. Secret files inside web folders"
: > "$WORK/webdirs"
for r in /var/www /usr/share/nginx/html /srv/www /srv/http /usr/local/var/www /opt/homebrew/var/www /Library/WebServer/Documents /var/lib/tomcat*/webapps; do
  [ -d "$r" ] || continue
  echo "$r" >> "$WORK/webdirs"
  for d in "$r"/* "$r"/*/public "$r"/*/public_html "$r"/*/htdocs "$r"/*/web "$r"/*/current/public; do [ -d "$d" ] && echo "$d" >> "$WORK/webdirs"; done
done
for d in /home/*/public_html /home/*/www /home/*/htdocs; do [ -d "$d" ] && echo "$d" >> "$WORK/webdirs"; done
sort -u "$WORK/webdirs" | head -n 80 > "$WORK/webdirs.u"
if [ ! -s "$WORK/webdirs.u" ]; then
  ok "No web folder found in the usual places."
  more "If this machine serves a website from another folder, look there for .env, .git and backup files yourself."
elif [ ! -s "$WORK/paths" ]; then info "The list has no web paths at the moment."
else
  FOUND=0
  while IFS= read -r d; do
    while IFS="$TAB" read -r _ path seen; do
      if [ -f "$d$path" ] && [ -s "$d$path" ]; then
        FOUND=1
        warn "$d$path sits inside a web folder. $seen attacker addresses asked our websites for exactly this file."
      fi
    done < "$WORK/paths"
  done < "$WORK/webdirs.u"
  if [ $FOUND = 1 ]; then
    more "If the web server serves these files, anyone can read the secrets in them. Open the address in a browser to check,"
    more "move the file out of the web folder, and change every password or key it holds."
  else ok "$(count "$WORK/webdirs.u") web folders checked for $(count "$WORK/paths") files attackers ask for: none present."; fi
fi

# ---- the logs, read once for sections 7 and 10 -------------------------------------------------------
IPRE='[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F]*:[0-9a-fA-F:]+'
: > "$WORK/auth"
for f in /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/secure.1; do [ -r "$f" ] && tail -n 300000 "$f" >> "$WORK/auth" 2>/dev/null; done
if [ ! -s "$WORK/auth" ] && have journalctl; then journalctl -u ssh -u sshd -u telnet -u inetd --since "-14 days" --no-pager 2>/dev/null | tail -n 300000 > "$WORK/auth"; fi
: > "$WORK/accepted"; : > "$WORK/failed"; : > "$WORK/failcount"
if [ -s "$WORK/auth" ]; then
  grep -E 'Accepted (password|publickey|keyboard-interactive)' "$WORK/auth" | sed -E 's/.*Accepted ([^ ]+) for ([^ ]+) from ([^ ]+) .*/\3 \2 \1/' | sort -u > "$WORK/accepted"
  grep -E 'Failed password|Invalid user|authentication failure|FAILED LOGIN|Connection closed by (authenticating|invalid) user' "$WORK/auth" \
    | grep -oE " from ($IPRE)|rhost=($IPRE)|FROM '($IPRE)'" | sed -E "s/^ from //; s/^rhost=//; s/^FROM '//; s/'\$//" > "$WORK/failall"
  sort -u "$WORK/failall" > "$WORK/failed"
  sort "$WORK/failall" | uniq -c | sort -rn | awk '{print $2 "\t" $1}' > "$WORK/failcount"
fi
: > "$WORK/weblogs"; : > "$WORK/web"
for f in /var/log/nginx/*access*.log /var/log/nginx/*access*.log.1 /var/log/apache2/*access*.log /var/log/apache2/*access*.log.1 /var/log/apache2/access_log \
         /var/log/httpd/*access*log /usr/local/var/log/nginx/*access*.log /opt/homebrew/var/log/nginx/*access*.log /var/log/caddy/*.log; do
  [ -r "$f" ] && echo "$f" >> "$WORK/weblogs"
done
[ -s "$WORK/weblogs" ] && head -n 30 "$WORK/weblogs" | while IFS= read -r f; do tail -n 300000 "$f" >> "$WORK/web" 2>/dev/null; done

# ---- 7. logs -----------------------------------------------------------------------------------------
head1 "7. This machine's logs, against the addresses that attacked us"
if [ ! -s "$WORK/addr" ]; then skip "The address list could not be downloaded."; else
  # sign-ins
  if [ -s "$WORK/auth" ]; then
    awk 'NR == FNR {a[$1] = 1; next} ($1 in a)' "$WORK/addr" "$WORK/accepted" > "$WORK/acchits"
    if [ -s "$WORK/acchits" ]; then
      while read -r ip user _; do
        warn "A sign-in over SSH SUCCEEDED from $ip as '$user'. That address attacked our decoys or servers."
      done < "$WORK/acchits"
      more "Unless that address is yours (a shared or reassigned address can be), treat the account as taken over: change its password and keys and review what it did."
    else ok "No successful SSH sign-in from an address that attacked us ($(awk '{print $1}' "$WORK/accepted" | sort -u | wc -l | tr -d ' ') successful sign-in sources read)."; fi
    N="$(grep -F -x -c -f "$WORK/addr" "$WORK/failed" 2>/dev/null || true)"
    info "${N:-0} of the addresses that attacked us also tried to sign in to this machine and failed ($(count "$WORK/failed") failing sources in the log)."
    [ "${N:-0}" = "0" ] || more "That is normal for an SSH server on the internet. It shows the same attackers reach you; keys instead of passwords keep them out."
  elif [ "$OS" = "Darwin" ]; then info "macOS keeps sign-ins in its own log format, which this check does not read."
  elif [ $ROOT = 1 ]; then info "No sign-in log found in the usual places."
  else skip "Sign-in logs cannot be read without administrator rights."; fi

  # web server logs
  if [ -s "$WORK/weblogs" ]; then
    awk '{print $1}' "$WORK/web" | sort -u > "$WORK/webips"
    N="$(grep -F -x -c -f "$WORK/addr" "$WORK/webips" 2>/dev/null || true)"
    info "${N:-0} of the addresses that attacked us also visited this web server ($(count "$WORK/web") log lines, $(count "$WORK/webips") visitor addresses)."
    # secret files this server answered with success, and to how many addresses. Besides the list, the cloud key and
    # build files the stolen-secrets checkers asked our sites for by name since 10 December (Google Cloud key files,
    # GitHub Actions and GitLab CI files, the Symfony phpinfo page), wherever they sit in the path.
    awk -F '\t' '{print $2}' "$WORK/paths" > "$WORK/pathlist"
    awk 'NR == FNR {p[$1] = 1; next} { u = $7; sub(/\?.*/, "", u)
        if ($9 !~ /^2/) next
        if (!(u in p) && u !~ /(gcpkey|gcp[-_]key|service[-_]account|application_default_credentials)[^\/]*\.json$|\/\.github\/workflows\/[^\/]+\.ya?ml$|\/\.gitlab-ci\.yml$|\/_profiler\/phpinfo/) next
        c[u]++; if (!((u, $1) in s)) { s[u, $1] = 1; a[u]++ } all[$1] = 1 }
      END { for (k in c) print c[k] "\t" a[k] "\t" k; n = 0; for (k in all) n++; if (n) print "0\t" n "\t*" }' "$WORK/pathlist" "$WORK/web" | sort -rn > "$WORK/pathhits"
    if [ -s "$WORK/pathhits" ]; then
      while IFS="$TAB" read -r n na path; do
        [ "$path" = "*" ] && continue
        warn "This web server answered $n requests for $path with success, to $na different addresses. That is one of the files attackers ask websites for."
      done < "$WORK/pathhits"
      more "In all, $(awk -F '\t' '$3 == "*" {print $2}' "$WORK/pathhits") different addresses were served at least one of these files. On our decoys stolen-secrets checkers used such files within seconds."
      more "Open that address yourself. If it returns the real file, move it out of the web folder and change every secret in it."
      more "(Some sites answer every address with a normal page; then this is a false alarm.)"
    else ok "No request for a file attackers look for was answered with success."; fi
    # exploit attempts. Case-insensitive (-i, ASCII under LC_ALL=C), as in the Windows scanner: percent-encoding may be
    # written %7b or %7B, and Log4j reads ${JnDi: like ${jndi:, so a list pattern written in one case misses the other.
    FOUND=0
    while IFS="$TAB" read -r _ cve product pattern seen where; do
      [ "$where" = "product" ] && continue   # also the product's everyday address: not an attempt
      case "$cve" in CVE-2026-63030|CVE-2026-49772|CVE-2020-24186|CVE-2020-10196|CVE-2023-5360|CVE-2021-24284|CVE-2026-93616) continue ;; esac   # the 1.6.0 and 1.7.2 checks further down say more
      total="$(grep -c -i -E -e "$pattern" "$WORK/web" 2>/dev/null || true)"
      [ "${total:-0}" -gt 0 ] 2>/dev/null || continue
      FOUND=1
      good="$(grep -i -E -e "$pattern" "$WORK/web" 2>/dev/null | awk '$9 ~ /^2/' | wc -l | tr -d ' ')"
      if [ "$good" -gt 0 ]; then
        warn "$cve ($product): $total attempts in the log, $good answered with success."
        more "If this machine runs $product, check its version against the fix for $cve now."
      else look "$cve ($product): $total attempts in the log, none answered with success."; fi
    done < "$WORK/exploits"
    [ $FOUND = 1 ] || ok "None of the $(count "$WORK/exploits") exploit patterns we watch for appears in the web log."
  elif [ $ROOT = 1 ]; then info "No web server log found in the usual places."
  else info "No readable web server log found (they often need administrator rights)."; fi
fi

# ---- 8. signs left by the families we caught ----------------------------------------------------------
head1 "8. Signs the malware we caught leaves on a machine"
SIGNS_BEFORE="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
# Files: fixed names from the families in our malware papers, in the folders their installers write to.
# A program or script under such a name is a strong sign; an empty or other file is what their write tests leave.
cat > "$WORK/famfiles" <<'EOF'
.i	Hajime (its bot file)
.s	Hajime (its loader) or the Raspberry Pi worm
.telnetd	Hajime (its copy on routers)
.d	the typed loaders and the HISILICON silent loader
.f	the HISILICON silent loader (the bot it fetches, started as '.f telnet')
.fxcat	the cozykoala typed loader (write test)
.rrfxd	cozykoala (its bot file)
dlr.arm4	cozykoala and other Mirai-type bots (a small download helper)
dlr.arm5	cozykoala and other Mirai-type bots (a small download helper)
dlr.arm7	cozykoala and other Mirai-type bots (a small download helper)
dlr.mips	cozykoala and other Mirai-type bots (a small download helper)
dlr.mpsl	cozykoala and other Mirai-type bots (a small download helper)
.b	the PBOC group (write test)
.k	the PBOC group (its script that kills other programs)
.ptmx	the dvrHelper / jkl bot installer (write test)
dvrHelper	the dvrHelper / jkl bot, the Mirai fork that reads its servers from Ethereum names
tbot	the dvrHelper / jkl bot installer
tftp.sh	the dvrHelper / jkl bot downloader and cozykoala
.none	the Hide and Seek installer (write test)
con	the Hide and Seek peer-to-peer bot
Mozi.m	Mozi
Mozi.a	Mozi
Netlink.m	Mozi
gpon80	Mozi (GPON router exploit)
huawei	Mozi (Huawei router exploit)
.oxy	the Huawei router exploit we recorded on 4 December
.sp	the "spider" bot (its installer saves it as /dev/.sp)
liblx.so	the DNS-steered bot
exp.so	the Redis rogue-server attack
.rdiag	the KATARU bot (why its last update failed, a word a line)
.akataru-dead	the KATARU bot (written when it is told to quit)
dumpcap	cozykoala (it renames itself after a network tool)
XKJDSA	cozykoala (its download script)
PRTQWE	cozykoala (its download script)
AFGHTY	cozykoala (its download script)
NVBXUE	cozykoala (its download script)
WLOPKJ	cozykoala (its download script)
DFGJHS	cozykoala (its download script)
SDVXCV	cozykoala (its download script)
EOF
awk -F '\t' '{print $2}' "$WORK/dropped" > "$WORK/droppedpaths"
famfile() {  # path family: report one file
  grep -q -x -F -e "$1" "$WORK/droppedpaths" 2>/dev/null && return   # already reported in section 3
  case "$(magic "$1")" in
    7f454c46*) warn "$1 is a program, under a name $2 uses."; more "$(ls -ld "$1" 2>/dev/null)"; more "Do not run it. Disconnect the machine from the network and treat it as broken into." ;;
    2321*) warn "$1 is a script, under a name $2 uses."; more "$(ls -ld "$1" 2>/dev/null)"; more "Read it before anything else; if you did not write it, treat the machine as broken into." ;;
    *) # 1.6.1: .d is too common a name to report alone; only a program or script, or one beside cozykoala's other files, counts
       case "$1" in */.d) [ -e "${1%/*}/.fxcat" ] || [ -e "${1%/*}/.rrfxd" ] || return ;; esac
       look "$1 exists. $2 leaves a file with this name."; more "$(ls -ld "$1" 2>/dev/null)"; more "If you do not know what made it, check its date against your sign-in log." ;;
  esac
}
for d in /tmp /var/tmp /dev/shm /dev /mnt /var/run /run /var /data/local/tmp; do
  [ -d "$d" ] || continue
  while IFS="$TAB" read -r n fam; do
    [ -f "$d/$n" ] && famfile "$d/$n" "$fam"
  done < "$WORK/famfiles"
  for f in "$d"/jkl*; do [ -f "$f" ] && famfile "$f" "the dvrHelper / jkl bot (download names jklarm, jklmips and so on)"; done
done
# 1.6.1: cozykoala's installer tests twelve folders; these five are not in the list above, so only its own names count here.
for d in /etc /usr /boot /home /root; do
  for n in .fxcat .rrfxd dlr.arm4 dlr.arm5 dlr.arm7 dlr.mips dlr.mpsl; do
    [ -f "$d/$n" ] && famfile "$d/$n" "cozykoala"
  done
done
# 1.7.0: the script d.sh copies its four programs to /var under these names, starts them and leaves the files on the disk.
for n in fff fff2; do [ -f "/var/$n" ] && famfile "/var/$n" "the cozykoala bot's build for video recorders"; done
for n in fff42 fff44; do [ -f "/var/$n" ] && famfile "/var/$n" "the KATARU bot"; done
[ -f /.akataru-dead ] && famfile /.akataru-dead "the KATARU bot (written when it is told to quit)"
if [ -f /var/fff ] || [ -f /var/fff2 ] || [ -f /var/fff42 ] || [ -f /var/fff44 ]; then
  more "KATARU can lock its file against deletion: chattr -i -a <file> undoes that. Close TCP port 34567 to the internet, restart the device, then delete the files. Papers: $COZY and $KATARU"
fi
# Its download scripts fetch one bot per processor and start each with the word telnet. A script of that name alone says little,
# so both lines must be there.
for d in /tmp /var/tmp /dev/shm /dev /mnt /var/run /var /etc /usr /boot /home /root; do
  for n in wget.sh tftp.sh ftpget.sh curl.sh; do
    f="$d/$n"; [ -f "$f" ] && [ -r "$f" ] || continue
    grep -q -E '^[^#]*(tftp|ftpget|wget|curl) ' "$f" 2>/dev/null && grep -q -E '\./(arm[4-7]?|mips|mipsel|mpsl|arc|aarch64|\.?rrfxd) telnet' "$f" 2>/dev/null || continue
    warn "$f downloads a program for each processor and starts it with the word telnet: a download script of cozykoala or a bot like it."
    more "Do not run it. Turn Telnet off or change its password, then restart the device. Paper: $COZY"
  done
done
# A camera attack of 23 December (TCP 34567) tries to run a command on the device: it mounts the
# NFS share 185.81.115.158:/srv/nfs/share on /var/b and runs b/d.sh from it. The attack needs both, so a folder /var/b alone says nothing.
{ if have mount; then mount 2>/dev/null; elif [ -r /proc/mounts ]; then awk '{print $1 " on " $2 " type " $3}' /proc/mounts; fi; } > "$WORK/mounts"
CAMMOUNT=0
if grep -q -E '^185\.81\.115\.158:' "$WORK/mounts"; then
  CAMMOUNT=1; warn "A folder is mounted from 185.81.115.158: $(grep -E '^185\.81\.115\.158:' "$WORK/mounts" | head -n 1 | cut -c1-120). The camera attack of 23 December mounts its share from this server and runs a script from it."
elif grep -q -E ' on (/private)?/var/b (type nfs|\(nfs)' "$WORK/mounts"; then
  CAMMOUNT=1; warn "/var/b is a folder mounted over the network (NFS). The camera attack of 23 December mounts its share there, under exactly this name, and runs a script from it."
fi
[ $CAMMOUNT = 0 ] || more "If you did not set this up, disconnect the device, close port 34567 to the internet and install the maker's current firmware."
# 1.7.5: KATARU's build of 2 January copies itself to .sysd and has a start script .sysd.boot, meant for the start-up files.
for d in /etc /usr/sbin /usr/bin /var /data /mnt/mtd /var/tmp; do
  if [ -f "$d/.sysd.boot" ]; then
    warn "$d/.sysd.boot exists: the KATARU bot's build of 2 January writes its start script under this name."
    more "Delete it with .sysd beside it and /var/.sysd.run, then restart the device and change its passwords. Paper: $KATARU"
  fi
done
for f in /etc/rc.local /etc/inittab /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/config/run_customized_sdk.sh /var/config/run_customized_sdk.sh; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -q -E '/\.sysd\.boot([^A-Za-z0-9._-]|$)' || continue
  warn "$f starts .sysd.boot, the start script of the KATARU bot."
  more "Remove the line, then the script, and restart the device. Paper: $KATARU"
done
# KATARU's server also offers its files as a network folder.
if grep -q -E '^72\.56\.52\.9:' "$WORK/mounts"; then
  warn "A folder is mounted from 72.56.52.9: $(grep -E '^72\.56\.52\.9:' "$WORK/mounts" | head -n 1 | cut -c1-120). The KATARU bot's server hands its files out this way (72.56.52.9:/nfs)."
  more "If you did not set this up, disconnect the device, restart it and close its services to the internet. Paper: $KATARU"
fi
if [ -f /var/b/d.sh ]; then
  if [ $CAMMOUNT = 1 ]; then more "The script it runs, /var/b/d.sh, is there."; else look "/var/b/d.sh exists. The camera attack of 23 December runs a script with this name from the folder it mounts there."; more "Read it; if you did not write it, disconnect the device."; fi
fi
# The Mirai fork that reads its servers from Ethereum names keeps them in /tmp/.rsv-<8 hex>, 128 bytes, HSCR at byte 16.
for f in /tmp/.rsv-* /var/tmp/.rsv-* /dev/shm/.rsv-*; do
  [ -f "$f" ] || continue
  m="$(od -An -c -j16 -N4 "$f" 2>/dev/null | tr -d ' \n')"
  if [ "$m" = "HSCR" ] || [ "$m" = "RCSH" ]; then
    warn "$f is the server cache of the Mirai fork that reads its servers from Ethereum names (marker $m at byte 16)."
    more "The file holds the real addresses of its servers: keep a copy for whoever investigates, then restart the device and change its passwords."
  else look "$f has the name the Ethereum-name Mirai fork gives its server cache, without its marker."; fi
done
[ -e "/tmp/.  " ] && warn "/tmp/'.  ' (a dot and two spaces) exists: the Ethereum-name Mirai fork renames its own file to this before deleting it."
for f in /dev/shm/.jmhxxkxjqweqweqg /tmp/.shj_*; do
  [ -e "$f" ] && { warn "$f exists: ezo, the Perl IRC back door from the Zimbra attack, keeps its work here."; more "Read the system log lines tagged [kworker/2:51S] before cleaning up: they list every command its operators ran."; }
done
for f in /opt/.r /tmp/public.pem; do [ -e "$f" ] && look "$f exists. The Raspberry Pi worm writes its victim list to /opt/.r and its order key to /tmp/public.pem."; done
for f in /mnt/rwdir/.telnetd /flash/bin/.telnetd /flash/etc/rc.d/run.d/S99telnetd /etc/rc.d/run.d/S99telnetd; do
  [ -e "$f" ] && warn "$f exists: Hajime keeps its copy and its start script here on routers, so it survives a restart."
done
for f in /data/.hg /data/data/com.android.shell/.hg_apk /data/local/tmp/ufo.apk /data/local/tmp/tv.apk /data/local/tmp/bdat; do
  [ -e "$f" ] && warn "$f exists: the Hagaseca worm or the ADB miner, both of which arrived through Android network debugging on our decoys."
done
# Hagaseca's add-on mtsdk (16 December) wraps a traffic-relay kit (MtTun 4.1.12) that keeps one file: a random device
# serial in shared_prefs/mqtt_device_identity.xml inside the data of the app that runs it (THost9 on our stand-in).
# The same file in another app's data means that app carries the same kit. App data needs administrator rights.
for f in /data/data/*/shared_prefs/mqtt_device_identity.xml /data/user/*/*/shared_prefs/mqtt_device_identity.xml; do
  [ -f "$f" ] || continue
  case "$f" in
    */com.hagaseca.*) warn "$f exists: Hagaseca's mtsdk add-on writes this file when it starts. It rents the device out as a proxy: strangers' traffic leaves through this connection."
      more "Uninstall the Hagaseca app (see the package check below), then turn off network debugging." ;;
    *) look "$f exists: another app carries the same relay kit as Hagaseca's mtsdk add-on (MtTun), which keeps its device serial in this file. Such kits pass other people's traffic through the device."
      more "Find the app by the folder name; if you did not install a bandwidth-sharing app on purpose, uninstall it." ;;
  esac
done

# The Docker SOCKS proxy plant (7 December): microsocks saved as .a4m2 in five folders, a pid file .a4m2.<port>.pid.
# It runs inside a container, so its files can also sit in a container layer under /var/lib/docker/overlay2.
for f in /tmp/.a4m2 /var/tmp/.a4m2 /dev/shm/.a4m2 /root/.a4m2 /opt/.a4m2 /tmp/.a4m2.*.pid \
         /var/lib/docker/overlay2/*/diff/tmp/.a4m2 /var/lib/docker/overlay2/*/diff/var/tmp/.a4m2 /var/lib/docker/overlay2/*/diff/root/.a4m2 \
         /var/lib/docker/overlay2/*/diff/opt/.a4m2 /var/lib/docker/overlay2/*/diff/tmp/.a4m2.*.pid; do
  [ -f "$f" ] || continue
  warn "$f exists: the Docker proxy plant we recorded on 7 December saves microsocks, a SOCKS proxy, under this name (or its pid file)."
  more "Strangers can route their traffic through this machine. Remove the container that made it, kill the .a4m2 process and close the Docker API. Paper: $BASE/en/research/malware-analysis/wordpress-admin-hiding-plugin-docker-socks-proxy/"
done

# Panchan, the Go SSH worm and miner (8 to 13 December): it logs in with a guessed root password, uploads itself over
# SFTP as 'sshd' into a hidden folder named with a long number in the login folder, starts it with nohup, and settles
# as /bin/systemd-worker with a service of the same name. A real sshd is everywhere, so the name alone is never enough:
# these checks look at the place, the file type and the hash.
PANCHAN="$BASE/en/research/malware-analysis/panchan-ssh-worm-cut-at-10-mib/"
: > "$WORK/seenfiles"
first_of() {  # true the first time a file is met: /bin and /usr/bin are often the same folder
  while IFS= read -r g; do [ "$1" -ef "$g" ] && return 1; done < "$WORK/seenfiles"
  echo "$1" >> "$WORK/seenfiles"
}
for f in /bin/systemd-worker /usr/bin/systemd-worker /lib/systemd/system/systemd-worker.service /usr/lib/systemd/system/systemd-worker.service \
         /etc/systemd/system/systemd-worker.service /tmp/.jpecggmkwmcssjj; do
  [ -e "$f" ] || continue
  first_of "$f" || continue
  warn "$f exists: Panchan, the SSH worm and miner we caught on 8 and 10 December, settles under this name or works in this folder. No real Linux component is called systemd-worker."
  more "Stop it (systemctl disable --now systemd-worker), kill its processes, delete its files, and treat every SSH key and password on the machine as stolen. Paper: $PANCHAN"
done
for d in /root /var/root /home/* /Users/* "$HOME"; do [ -d "$d" ] && echo "$d"; done | sort -u | while IFS= read -r d; do
  for f in "$d/sshd" "$d"/.[0-9]*/sshd; do
    [ -f "$f" ] || continue
    case "$f" in
      "$d/sshd") where="a login folder" ;;
      *) n="${f%/sshd}"; n="${n##*/.}"
         case "$n" in *[!0-9]*) continue ;; esac
         [ "${#n}" -ge 10 ] || continue
         where="a hidden folder named with a long number" ;;
    esac
    hit=""
    if [ -n "$HASHER" ] && [ -s "$WORK/hashes" ]; then
      h="$($HASHER "$f" 2>/dev/null | awk '{print $1}')"
      [ -n "$h" ] && awk -F '\t' -v h="$h" '$2 == h {f = 1} END {exit !f}' "$WORK/hashes" && hit=" It is a file our decoys captured (SHA-256 $h)."
    fi
    if [ -n "$hit" ] || [ "$(magic "$f")" = 7f454c46 ]; then
      warn "$f is a program named sshd in $where. Panchan uploads itself this way after a guessed root password; the real SSH server is /usr/sbin/sshd.$hit"
      more "Do not run it. Kill any process started from it, delete it, then follow the clean-up in the paper: $PANCHAN"
    else
      look "$f is a file named sshd in $where. Panchan uploads itself under this name; read what it is."
    fi
  done
done
[ -e /etc/systemd/system/multi-user.target.wants/systemd-worker.service ] && warn "/etc/systemd/system/multi-user.target.wants/systemd-worker.service exists: Panchan's service is switched on at every boot."

# P2PInfect, the Rust peer-to-peer worm (13 December): pushed over SSH as root in Linux, Windows and ARM builds under
# fixed names in /tmp; its firewall script renames wget and curl; it hides through /lib/libs.so.1 in /etc/ld.so.preload.
P2P="$BASE/en/research/malware-analysis/p2pinfect-ssh-peer-list-decoded/"
for f in /usr/bin/wgbtx /usr/bin/clbtx /bin/wgbtx /bin/clbtx; do
  [ -e "$f" ] || continue
  first_of "$f" || continue
  warn "$f exists: P2PInfect's firewall script renames wget to wgbtx and curl to clbtx, then flushes the firewall rules."
  more "After removing the worm, put the tools back (mv /usr/bin/wgbtx /usr/bin/wget; mv /usr/bin/clbtx /usr/bin/curl) and restore your firewall rules. Paper: $P2P"
done
for f in /lib/libs.so.1 /usr/lib/libs.so.1 /lib64/libs.so.1 /usr/lib64/libs.so.1 /root/.lib/libs.so.1 /home/*/.lib/libs.so.1; do
  [ -e "$f" ] || continue
  first_of "$f" || continue
  warn "$f exists: P2PInfect's hiding library has this name (it hooks folder listings and hides its ports)."
  more "While it is loaded, the tools on this machine may hide the worm from you. Remove it from a rescue system or with a statically linked busybox first. Paper: $P2P"
done
if [ -s /etc/ld.so.preload ] && grep -q -E -v '^[[:space:]]*(#|$)' /etc/ld.so.preload 2>/dev/null; then
  if grep -q -F 'libs.so.1' /etc/ld.so.preload; then
    warn "/etc/ld.so.preload loads libs.so.1 into every program: P2PInfect's hiding library, set up system-wide."
  else
    look "/etc/ld.so.preload loads $(grep -E -v '^[[:space:]]*(#|$)' /etc/ld.so.preload | head -n 3 | tr '\n' ' ')into every program. On a normal server the file is missing or empty; hiding libraries of malware use it, P2PInfect's among them. Make sure you know what it is."
  fi
fi
for f in /root/.bashrc /home/*/.bashrc /Users/*/.bashrc "$HOME/.bashrc"; do [ -r "$f" ] && echo "$f"; done | sort -u | while IFS= read -r f; do
  grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -q 'LD_PRELOAD' || continue
  if grep -q -F 'libs.so.1' "$f"; then warn "$f preloads libs.so.1 (LD_PRELOAD): P2PInfect's hiding library, loaded for that user."
  else look "$f sets LD_PRELOAD, which loads a library into every program that user starts. Malware hides this way (P2PInfect does it through .bashrc); make sure it is yours."; fi
done
# The four _sign files pushed on 17 December are 1,029 bytes: 1,024 bytes (our reading: a signature), a 4-byte number
# (00 00 00 40 for the worm's builds, 00 00 00 1e for the miners) and the file's number: 1 linux, 2 windows, 3 miner,
# 4 winminer and (read in the ARM build of 20 December) 5 arm_linux. No arm_linux_sign was captured.
p2psign() {  # file -> true when it has that layout
  [ -f "$1" ] && [ "$(wc -c < "$1" 2>/dev/null | tr -d ' ')" = 1029 ] || return 1
  case "$(od -An -tx1 -j1024 -N4 "$1" 2>/dev/null | tr -d ' \n')" in 00000040|0000001e) return 0 ;; esac
  return 1
}
p2psignnum() {  # file -> which build its number stands for, as a sentence; nothing for a number we have not seen
  case "$(od -An -tu1 -j1028 -N1 "$1" 2>/dev/null | tr -d ' \n')" in
    1) echo " Its file number is 1: linux." ;; 2) echo " Its file number is 2: windows." ;; 3) echo " Its file number is 3: miner." ;;
    4) echo " Its file number is 4: winminer." ;; 5) echo " Its file number is 5: arm_linux, the ARM build." ;;
  esac
}
# 1.5.5: the worm reads these files from its own folder, checks them and deletes them (read in its Windows build on 20
# December; our reading: the Linux build, which the SSH spreader copies next to them in /tmp, does the same).
P2PSHORT="The worm deletes them after reading them, so they last only moments; still there, they point to a copy that did not start, or to one set up to keep them (our reading)."
SIGNLAYOUT="1,029 bytes ending in 00 00 00 40 or 00 00 00 1e and a file number, the layout of the four P2PInfect signature files our decoy captured on 17 December"
for n in linux windows arm_linux miner winminer; do
  f="/tmp/$n"
  if [ -e "${f}_sign" ]; then
    warn "${f}_sign exists: P2PInfect keeps each build it serves to other members ($n) next to a signature file with this name."
    p2psign "${f}_sign" && more "Its layout matches: $SIGNLAYOUT.$(p2psignnum "${f}_sign")"
    more "$P2PSHORT"
    more "Paper: $P2P"
  elif [ -f "$f" ]; then
    case "$(magic "$f")" in
      7f454c46*|4d5a*) warn "$f is a program under a name P2PInfect gives the builds it stores for other members (linux, windows, arm_linux, miner, winminer). Paper: $P2P"; more "$P2PSHORT" ;;
      *) look "$f exists. P2PInfect stores its builds in /tmp under this name; this one is not a program, so it is probably harmless." ;;
    esac
  fi
done
for d in /tmp /var/tmp /dev/shm; do
  for f in "$d"/*_sign "$d"/.*_sign; do
    [ -f "$f" ] || continue
    case "$f" in /tmp/linux_sign|/tmp/windows_sign|/tmp/arm_linux_sign|/tmp/miner_sign|/tmp/winminer_sign) continue ;; esac
    p2psign "$f" && { warn "$f has $SIGNLAYOUT.$(p2psignnum "$f")"; more "P2PInfect checks each build against such a file before it uses or serves it. Look for the program next to it. Paper: $P2P"; }
  done
done
# 17 December: P2PInfect's download command now also runs echo 123456 > /tmp/.opass. The SSH spreader decoded from its
# Windows build (20 December) writes the password that worked on the machine into this file, so any content counts.
# The content is a password: it is never shown.
if [ -f /tmp/.opass ]; then
  if [ "$(head -c 64 /tmp/.opass 2>/dev/null | tr -d '\r\n')" = 123456 ]; then
    warn "/tmp/.opass holds 123456: P2PInfect's download command of 17 December writes exactly this file before it starts the worm."
    more "Look for the other P2PInfect signs above (files in /tmp, libs.so.1, wgbtx and clbtx). Paper: $P2P"
  elif [ "$(wc -l < /tmp/.opass 2>/dev/null | tr -d ' ')" -le 1 ] && [ "$(wc -c < /tmp/.opass 2>/dev/null | tr -d ' ')" -le 128 ]; then
    warn "/tmp/.opass exists and holds one short line (not shown). P2PInfect's SSH spreader writes the password that worked on this machine into exactly this file; ours held 123456."
    more "Change that password everywhere it is used, then look for the other P2PInfect signs above. Paper: $P2P"
  else look "/tmp/.opass exists. P2PInfect writes the password that worked into a file with this name; this one holds more than one short line, so it is worth a look."; fi
fi
# 1.5.5: P2PInfect's Linux build binds the abstract UNIX socket @hello_botnet as its lock, so that only one copy runs
# (read in the Linux build on 20 December; the same name as its Windows mutex). The socket is bound but not listening,
# so ss -xl does not show it; /proc/net/unix and ss -xa do. Inode -> process through /proc/<pid>/fd (all with root).
HB=""
if [ -r /proc/net/unix ]; then
  HB="$(awk '$NF == "@hello_botnet" {print $7}' /proc/net/unix 2>/dev/null | head -n 5 | tr '\n' ' ')"
elif have ss; then
  ss -xa 2>/dev/null | grep -q -F '@hello_botnet' && HB="x"
fi
if [ -n "$HB" ]; then
  warn "The abstract UNIX socket @hello_botnet exists: P2PInfect's Linux build takes exactly this name as its lock, so that only one copy runs (its Windows build names its mutex the same)."
  pids=""
  for ino in $HB; do
    [ "$ino" = x ] && continue
    pids="$pids$(ls -l /proc/[0-9]*/fd/ 2>/dev/null | awk -v s="socket:[$ino]" '/^\/proc\/[0-9]+\/fd\/?:$/ {split($0, a, "/"); pid = a[3]; next} index($0, "-> " s) {print pid}' | sort -u | head -n 3 | tr '\n' ' ')"
  done
  if [ -n "$pids" ]; then
    for pid in $pids; do more "Held by process $pid ($(readlink "/proc/$pid/exe" 2>/dev/null || echo 'program not readable'))."; done
  else more "Run the scan with sudo to see which process holds it (or: sudo ss -xap | grep hello_botnet)."; fi
  more "Keep a copy of that program, stop it, then look for the other P2PInfect signs above. On ARM the worm brings no hiding library, so do not expect libs.so.1 or an entry in /etc/ld.so.preload there. Paper: $P2P"
fi
# 1.7.0: KATARU keeps one copy running with an abstract UNIX socket named systemd/notify- and 16 hex digits. systemd's own
# notification socket is a path without such a number; we cannot rule out another program with this name, so it is worth a look.
KN=""
if [ -r /proc/net/unix ]; then KN="$(awk '{print $NF}' /proc/net/unix 2>/dev/null | grep -E '^@systemd/notify-[0-9a-f]{16}$' | sort -u | head -n 1)"
elif have ss; then KN="$(ss -xa 2>/dev/null | grep -oE '@systemd/notify-[0-9a-f]{16}' | head -n 1)"; fi
if [ -n "$KN" ]; then
  look "The abstract UNIX socket $KN exists. The KATARU bot takes a name of exactly this form, made to look like systemd's, so that only one copy runs."
  more "See which program holds it: sudo ss -xap | grep systemd/notify-. A program in /var or a temporary folder is the bot. Paper: $KATARU"
fi
# P2PInfect's Windows miner (captured 17 December) is XMRig 6.19.2 rebuilt by its operator. It holds two configurations.
# The visible one (pool.supportxmr.com:443, wallet P2PWALLET) is never read. 1.5.6: the one it loads is hidden in the file
# (XOR and base64): pool auto.c3pool.org:19999 without TLS, wallet P2PWALLET2, in the background with no log. Cado
# Security published P2PWALLET in 2024 for the Linux miner, so both wallets are signs of the same operator; the pools
# alone are public and used by many.
# (written in two parts, so that this script and its report never hold a whole wallet and never match themselves)
P2PWALLET="4BDcc1fBZ26HAzPpYHKczqe95AKoURDM6Emnw""bPfWBqJHgLEXaZSpQYM8pym2Jt8JJRNT5vjKHAU1B1mmCCJT9vJHaG2QRL"
P2PWALLET2="47942TgZFRHLDtx4YPDrGcQsNHqW2Wju9""gv3zh9ZeLRJKTE7ngjWqvs6ALhXyi1BsgXTwf6PvTskLXsjxJi22gZcVopD1Lp"
# 1.7.5: three texts from the Outlaw botnet's IRC client: its Solana wallet, its user agent and its IRC channel (in two parts
# as well). Another program can use the last two words, so the channel counts only beside IRC commands.
OLWALLET="AJUGXSHTQrYh88tLFarRn1""nyG9QQm8Dk7DE3RnuXmHVL"
OLAGENT="SolanaMemo""Reader/"
OLCHAN="#root""007"
: > "$WORK/walletfiles"
for d in /tmp /var/tmp /dev/shm /etc/cron.d /etc/crontab /var/spool/cron /etc/systemd/system /etc/rc.local /root /home "$HOME"; do
  if [ -f "$d" ]; then grep -q -F -e "$P2PWALLET" -e "$P2PWALLET2" -e "$OLWALLET" -e "$OLAGENT" -e "$OLCHAN" "$d" 2>/dev/null && echo "$d" >> "$WORK/walletfiles"; continue; fi
  [ -d "$d" ] || continue
  find "$d/" -xdev -maxdepth 3 -type f -size -2000k 2>/dev/null | head -n 4000 | while IFS= read -r f; do
    case "$f" in "$WORK"/*|*.html|*.htm|*.md|*.pdf|*.eml|*.csv|*.tsv|*acidripp-scan-report-*) continue ;; esac   # our work files; saved pages and reports that quote it
    printf '%s\n' "$f"
  done | tr '\n' '\0' | xargs -0 grep -l -F -e "$P2PWALLET" -e "$P2PWALLET2" -e "$OLWALLET" -e "$OLAGENT" -e "$OLCHAN" /dev/null 2>/dev/null >> "$WORK/walletfiles"
done
sort -u "$WORK/walletfiles" | while IFS= read -r f; do
  if grep -q -F -e "$OLWALLET" "$f" 2>/dev/null; then
    warn "$f names the Solana wallet (AJUGXSHT...mHVL) whose memos tell the Outlaw botnet's IRC client where its control server is."
    more "Unless it is a note or a block list of yours, treat the machine as broken into. Paper: $SSHBPAPER"
  elif grep -q -F -e "$OLCHAN" "$f" 2>/dev/null && grep -q -E 'PRIVMSG|SolanaMemo''Reader' "$f" 2>/dev/null; then
    warn "$f holds an IRC client that joins the Outlaw botnet's channel."
    more "Do not run it. Treat the machine as broken into. Paper: $SSHBPAPER"
  elif grep -q -F -e "$OLAGENT" "$f" 2>/dev/null; then
    look "$f names the user agent SolanaMemoR..., with which the Outlaw botnet's IRC client reads its control list. Another program can use the name; read the file."
  fi
  grep -q -F -e "$P2PWALLET" -e "$P2PWALLET2" "$f" 2>/dev/null || continue
  if grep -q -F -e "$P2PWALLET" "$f" 2>/dev/null; then
    warn "$f names the Monero wallet of P2PInfect's miner (4BDcc1fB...QRL). Cado Security published it in 2024 for P2PInfect's Linux miner, and it stands in the visible configuration of the Windows miner our decoy captured on 17 December. The miner loads a hidden configuration instead (pool auto.c3pool.org:19999 and another wallet), so this wallet marks the same operator, not where that miner mines."
  fi
  if grep -q -F -e "$P2PWALLET2" "$f" 2>/dev/null; then
    warn "$f names the hidden Monero wallet of P2PInfect's Windows miner (47942TgZ...D1Lp, pool auto.c3pool.org:19999 without TLS): the configuration that miner really loads, hidden in the file we captured on 17 December."
  fi
  more "Find and stop the miner (it uses every processor core; it writes no log and shows no window), then look for the other P2PInfect signs above. Paper: $P2P"
done

# P2PInfect's Redis spreader (read in its Windows build on 20 December): it writes a cron file or an SSH key through
# CONFIG SET dir / dbfilename (the file then starts with Redis's own REDIS00xx header), uses CVE-2022-0543, or makes
# Redis a replica of a peer that hands over exp.so and loads it with MODULE LOAD (the Redis log checks in section 10
# already catch that module and a master on the internet). Settings and files only.
P2PSSHKEY="SHA256:oN0PnU4YY0KT5X6+s8tJWpRHvSeizYg2rsi8pNxIStw"
for f in /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/tabs/* /etc/cron.d/* /etc/crontab; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  grep -a -q -E 'REDIS0[0-9]{3}' "$f" 2>/dev/null || continue
  warn "$f starts with or holds a Redis dump header (REDIS00..): Redis was made to write this cron file, as P2PInfect's Redis spreader does with CONFIG SET dir /var/spool/cron/."
  more "Remove the file, give Redis a password, keep it off the internet and update it. Paper: $P2P"
done
for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2 /var/root/.ssh/authorized_keys /Users/*/.ssh/authorized_keys "$HOME/.ssh/authorized_keys"; do
  [ -r "$f" ] && echo "$f"
done | sort -u | while IFS= read -r f; do
  if grep -a -q -E 'REDIS0[0-9]{3}' "$f" 2>/dev/null; then
    warn "$f holds a Redis dump header (REDIS00..): Redis was made to write this key file, as P2PInfect's Redis spreader does with CONFIG SET dir /root/.ssh/."
    more "Remove the keys you do not know, then close Redis. Paper: $P2P"
  fi
  if have ssh-keygen && ssh-keygen -lf "$f" 2>/dev/null | grep -q -F -e "$P2PSSHKEY"; then
    warn "$f holds the SSH key P2PInfect's Redis spreader writes ($P2PSSHKEY). Whoever has the matching key can sign in."
    more "Remove that line, then look for the other P2PInfect signs. Paper: $P2P"
  fi
done
for f in /etc/redis/redis.conf /etc/redis/*.conf /etc/redis.conf /etc/redis-*.conf /usr/local/etc/redis.conf /opt/homebrew/etc/redis.conf /usr/local/etc/redis/*.conf; do
  [ -f "$f" ] && [ -r "$f" ] && echo "$f"
done | sort -u | while IFS= read -r f; do
  if grep -q -i -E '^[[:space:]]*loadmodule[[:space:]].*exp\.(so|dll)' "$f"; then
    warn "$f loads a module named exp.so or exp.dll: P2PInfect's Redis module has this name."; more "Remove the line, restart Redis and delete the file. Paper: $P2P"
  fi
  if grep -q -i -E '^[[:space:]]*masterauth[[:space:]]+"?windows"?[[:space:]]*$' "$f" || grep -q -i -E '^[[:space:]]*(dir[[:space:]]+"?/var/spool/cron|dbfilename[[:space:]]+"?(root|authorized_keys|exp\.so|exp\.dll)"?[[:space:]]*$)' "$f"; then
    warn "$f has a setting P2PInfect's Redis spreader sets (masterauth windows, dir /var/spool/cron, or dbfilename root, authorized_keys or exp.so), saved into the file."
    more "Put your own settings back, give Redis a password and keep it off the internet. Paper: $P2P"
  fi
  r="$(grep -i -E '^[[:space:]]*(replicaof|slaveof)[[:space:]]+[^[:space:]]+' "$f" | head -n 1 | awk '{print $2 ":" $3}')"
  [ -n "$r" ] && look "$f makes this Redis a replica of $r. P2PInfect's Redis spreader points Redis at a peer that hands over its module; make sure you set this up."
done

# spider (2 to 11 December): on an ASUS router the AiCloud chain writes the installer into /etc/cert.pem.1 and runs it.
if [ -f /etc/cert.pem.1 ] && [ -r /etc/cert.pem.1 ]; then
  case "$(head -c 2 /etc/cert.pem.1 2>/dev/null)" in
    "#!") warn "/etc/cert.pem.1 holds a shell script instead of a certificate: the ASUS AiCloud chain (SETROOTCERTIFICATE, then APPLYAPP) writes its script there and runs it. The spider bot reached our decoys this way."
          more "Read the script, kill any process started from /dev/.sp, delete both, install the current router firmware and turn AiCloud off if you do not use it. Paper: $BASE/en/research/malware-analysis/spider-self-spreading-bot-delivery/" ;;
    "--") ;;   # -----BEGIN CERTIFICATE-----
    *) look "/etc/cert.pem.1 does not start like a certificate. The ASUS AiCloud exploit chain writes a script there; read the file." ;;
  esac
fi
# Third-party report (HoneypotFind, 21_ADB_Spider_Botnet): the bot's spreading module writes its script to /tmp/.fsb and
# runs it, its installer over Android debugging saves the bot as .s<process number>, and the bot carries the miner
# banner spiderminer/2.0-xmr. We did not capture the bot ourselves.
if [ -f /tmp/.fsb ]; then
  warn "/tmp/.fsb exists: the spider bot's spreading module writes its script to this file and runs it (reported by the HoneypotFind project, github.com/ryzetv7505/HoneypotFind)."
  more "Read it, then look for /dev/.sp and a process with SPIDER_NAME in its environment. Paper: $BASE/en/research/malware-analysis/spider-self-spreading-bot-delivery/"
fi
for d in /dev /usr/bin /usr/sbin /bin /sbin /var/run /var/tmp /tmp; do
  for f in "$d/.sp" "$d"/.s[0-9]*; do
    [ -f "$f" ] || continue
    n="${f##*/}"; n="${n#.s}"
    [ "$n" = p ] || case "$n" in *[!0-9]*) continue ;; esac
    if grep -a -q -F 'spiderminer/' "$f" 2>/dev/null; then
      warn "$f carries the text spiderminer/, the miner banner of the spider bot (reported by the HoneypotFind project)."
      more "Kill any process started from it and delete it. Paper: $BASE/en/research/malware-analysis/spider-self-spreading-bot-delivery/"
    elif [ "$n" != p ] && [ "$(magic "$f")" = 7f454c46 ]; then
      warn "$f is a program under a hidden name .s<number>: the spider bot's installer over Android debugging saves the bot this way (reported by the HoneypotFind project); loaders of other families use similar names."
    fi
  done
done

# Processes. Linux: /proc. A real kernel thread has no program file and no command line.
KTHREAD='^(kworker|ksoftirqd|kthreadd|kswapd|ksmd|migration/|rcu_|kblockd|khugepaged|kdevtmpfs|jbd2/|kcompactd|kauditd|khungtaskd|oom_reaper|writeback|kintegrityd|irq/|cpuhp/)'
: > "$WORK/procfind"; : > "$WORK/cozypids"; NOEXE=0; UPDATED=""; DOCKTCP=0
if [ "$OS" != "Darwin" ] && [ -r /proc/self/comm ]; then
  for p in /proc/[0-9]*; do
    [ -r "$p/comm" ] || continue
    pid="${p#/proc/}"
    comm="$(cat "$p/comm" 2>/dev/null)" || continue
    cmd="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"
    ppid="$(sed 's/.*) //' "$p/stat" 2>/dev/null | awk '{print $2}')"
    if [ -z "$cmd" ] && { [ "$pid" = 2 ] || [ "$ppid" = 2 ]; }; then continue; fi   # a kernel thread
    exe="$(readlink "$p/exe" 2>/dev/null || true)"
    [ -n "$exe" ] || NOEXE=$((NOEXE + 1))
    # spider's installer starts the bot as SPIDER_NAME=selfrep /dev/.sp; the setting stays in its environment
    # unless the bot clears it. Other users' environments need administrator rights. Entries are split at the zero
    # bytes only, so a value that merely contains the text (a line inside another setting) does not count.
    if [ -r "$p/environ" ] && tr '\n\0' ' \n' < "$p/environ" 2>/dev/null | grep -q '^SPIDER_NAME='; then
      echo "W	Process $pid ($comm) carries the setting SPIDER_NAME in its environment: the spider bot's installer starts it as SPIDER_NAME=selfrep /dev/.sp.	$exe" >> "$WORK/procfind"; continue
    fi
    case "$comm" in
      "["*) echo "W	Process $pid is named '$comm'. Real kernel threads are never named with brackets; ezo, the Perl IRC back door, hides this way, and so does the process that guards the KATARU bot.	$exe" >> "$WORK/procfind"; continue ;;
    esac
    if [ -z "$(printf '%s' "$comm" | tr -d ' ')" ]; then
      echo "W	Process $pid has a blank name. The Ethereum-name Mirai fork blanks its name this way.	$exe" >> "$WORK/procfind"; continue
    fi
    if printf '%s' "$comm" | grep -qE "$KTHREAD"; then
      echo "W	Process $pid is named '$comm' like a kernel thread, but it is an ordinary program. ezo and ksmd hide this way.	$exe" >> "$WORK/procfind"; continue
    fi
    case "$comm" in dockerd) case "$cmd" in *tcp://*) DOCKTCP=1 ;; esac ;; esac
    case "$comm $cmd" in
      *.a4m*) echo "W	Process $pid ($comm) has the name of the SOCKS proxy the Docker proxy plant starts (.a4m2 -p <port>). Strangers can route their traffic through this machine.	$exe" >> "$WORK/procfind"; continue ;;
      microsocks*|*/microsocks*) echo "L	Process $pid ($comm) is microsocks, a SOCKS proxy. The Docker proxy plant we recorded starts it without a password; make sure you started it yourself.	$exe" >> "$WORK/procfind"; continue ;;
    esac
    case "$cmd" in
      *"$P2PWALLET"*) echo "W	Process $pid ($comm) carries the Monero wallet of P2PInfect's miner (4BDcc1fB...QRL) in its command line: Cado Security published it in 2024 for P2PInfect's Linux miner; it mines for that operator.	$exe" >> "$WORK/procfind"; continue ;;
      *"$P2PWALLET2"*) echo "W	Process $pid ($comm) carries the hidden Monero wallet of P2PInfect's Windows miner (47942TgZ...D1Lp) in its command line: the wallet that miner really mines to, at auto.c3pool.org:19999.	$exe" >> "$WORK/procfind"; continue ;;
      *supportxmr.com*) echo "L	Process $pid ($comm) names pool.supportxmr.com in its command line, a public Monero mining pool. P2PInfect's Windows miner names it only in a configuration it never loads (it mines at auto.c3pool.org:19999); many other miners use this pool. Make sure this miner is yours.	$exe" >> "$WORK/procfind"; continue ;;
      *c3pool.org*) echo "L	Process $pid ($comm) names c3pool.org, a public Monero mining pool, in its command line. P2PInfect's Windows miner mines at auto.c3pool.org:19999, but many other miners use c3pool too: on its own a weak sign, strong with the miner's wallet or another P2PInfect sign. Make sure this miner is yours.	$exe" >> "$WORK/procfind"; continue ;;
    esac
    [ -n "$exe" ] || continue
    path="${exe% (deleted)}"
    case "$path" in
      /tmp/.mount_*|/run/current-system/*|/run/wrappers/*|/run/booted-system/*) continue ;;   # AppImage and NixOS: ordinary
    esac
    # 1.7.0: the script d.sh starts the KATARU bot from here. The bot wipes its own arguments and takes the name of a common service.
    case "$path" in /var/fff42|/var/fff44)
      echo "W	Process $pid ($comm) runs $path, where the script d.sh puts the KATARU bot on a video recorder. The bot calls itself docker, nginx, cron or another common service.	$exe" >> "$WORK/procfind"; continue ;; esac
    # 1.7.5: the Outlaw botnet's IRC client is Perl and gives itself the name rsync. A Perl script that is called rsync starts
    # its command line with perl, so it does not count.
    case "${path##*/}" in perl|perl[0-9]*) case "$cmd" in rsync|"rsync "*)
      echo "W	Process $pid calls itself rsync, but it is a Perl program. The Outlaw botnet's IRC client hides this way; it runs commands for whoever controls it. Paper: $SSHBPAPER	$exe" >> "$WORK/procfind"; continue ;; esac ;; esac
    # 1.6.1: cozykoala starts as "./<file> telnet": exactly one word, which tells its operator how it got in. "man telnet" or
    # "busybox telnet" look the same, so the word counts only with a second sign: the program's folder (next check), its file
    # name, a deleted file outside the system's folders, or the name of a network tool that is not the program's own.
    # 1.7.0: its build for video recorders is started with the word xiongmai instead.
    tel=0; word=telnet
    case "$(printf '%s' "$cmd" | awk '{print NF ":" $2}')" in 2:telnet) tel=1 ;; 2:xiongmai) tel=1; word=xiongmai ;; esac
    if [ $tel = 1 ]; then
      tw=""
      case "${path##*/}" in arm[4-7]|mips|mpsl|mipsel|arc|aarch64|.rrfxd|dlr.arm*|dlr.mips|dlr.mpsl|fff|fff2) tw="its file is named ${path##*/}, as the bot's downloads are" ;; esac
      case "$path" in /bin/*|/sbin/*|/usr/*|/lib*|/nix/*|/snap/*|/opt/*) ;; *) case "$exe" in *" (deleted)") tw="its file is already deleted" ;; esac ;; esac
      case "$comm" in dumpcap|tcpdump|tshark|wireshark|ettercap|ngrep|tcpflow|strace|ltrace) [ "$comm" = "${path##*/}" ] || tw="it calls itself $comm, but its program is ${path##*/}" ;; esac
      case "$path" in /tmp/*|/var/tmp/*|/dev/*|/mnt/*|/run/*|/var/run/*) ;; *) if [ -n "$tw" ]; then
        echo "W	Process $pid ($comm) was started with the single word $word, and $tw: how the cozykoala bot and other Mirai-type bots run.	$exe" >> "$WORK/procfind"; echo "$pid $word" >> "$WORK/cozypids"; continue; fi ;;
      esac
    fi
    # Panchan runs as 'sshd' from the login folder. The system's own SSH server runs from a system folder.
    if [ "$comm" = sshd ]; then
      case "$path" in
        /usr/sbin/sshd|/usr/bin/sshd|/sbin/sshd|/bin/sshd|/usr/local/sbin/sshd|/usr/local/bin/sshd|/usr/lib/*|/usr/libexec/*|/nix/store/*|/opt/homebrew/*) ;;
        /root/*|/home/*|/tmp/*|/var/tmp/*|/dev/shm/*)
          echo "W	Process $pid is named sshd but runs $path, not the system's SSH server. Panchan, the SSH worm and miner we caught, runs under this name from the login folder.	$exe" >> "$WORK/procfind"; continue ;;
        *) echo "L	Process $pid is named sshd but runs $path. The system's SSH server is normally /usr/sbin/sshd, and Panchan names itself sshd; make sure this one is yours.	$exe" >> "$WORK/procfind"; continue ;;
      esac
    fi
    case "$path" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/dev/*|/mnt/*|/run/*|/var/run/*|/data/local/tmp/*)
        why=""
        # P2PInfect starts its main program with one long coded argument (its list of other members), and its
        # watchdog as /tmp/bash, which it deletes.
        printf '%s' "$cmd" | awk '{ for (i = 2; i <= NF; i++) if (length($i) >= 400 && $i ~ /^[A-Za-z0-9+\/=]+$/) f = 1 } END { exit !f }' && \
          why=" It was started with one long coded argument, the way P2PInfect starts itself with its list of other infected servers."
        [ "$path" = /tmp/bash ] && why=" P2PInfect starts its watchdog as /tmp/bash and then deletes the file."
        [ "$exe" = "/tmp/bash (deleted)" ] && why=" It runs from /tmp/bash and that file is already deleted: exactly how P2PInfect runs its watchdog, on x86-64 and on ARM."
        # 1.6.0: a program whose file is gone can still be read through /proc/<pid>/exe (other users' need root).
        if [ -n "$HASHER" ]; then
          h="$($HASHER "$p/exe" 2>/dev/null | awk '{print $1}')"; arm=""; [ -n "$h" ] && arm="$(p2parm "$h")$(cozybuild "$h")$(recbuild "$h")$(outlaw "$h")"
          if [ -n "$arm" ]; then why="$why The running program is $arm (SHA-256 $h)."
          elif [ -n "$h" ] && awk -F '\t' -v h="$h" '$2 == h {f = 1} END {exit !f}' "$WORK/hashes"; then why="$why The running program is a file our decoys captured from attackers (SHA-256 $h)."; fi
        fi
        if [ $tel = 1 ]; then why="$why It was started with the single word $word, as the cozykoala bot and other Mirai-type bots are."; echo "$pid $word" >> "$WORK/cozypids"; fi
        [ "$path" = /dev/.sp ] && why=" /dev/.sp is where the spider bot's installer saves it."
        echo "W	Process $pid ($comm) runs a program from $path, a folder malware writes to. The families we caught all run from such folders.$why	$exe" >> "$WORK/procfind"; continue ;;
      /memfd:*)
        echo "L	Process $pid ($comm) runs a program that exists only in memory. Container tools do this for a moment; malware does it to leave no file.	$exe" >> "$WORK/procfind"; continue ;;
    esac
    case "${path##*/}" in
      .*) echo "W	Process $pid ($comm) runs a program with a hidden name, $path.	$exe" >> "$WORK/procfind"; continue ;;
    esac
    case "$exe" in *" (deleted)") UPDATED="$UPDATED $comm" ;; esac
  done
  # Hagaseca's mtsdk add-on (16 December) runs inside the app process, not as its own program; its relay kit names
  # its threads MtTun... and Tun... (cut to 15 characters by the system). Other processes' threads need root on Android.
  grep -l -E '^(MtTun|TunCoreWorker|TunDiagnostics)' /proc/[0-9]*/task/[0-9]*/comm 2>/dev/null | sed 's|^/proc/\([0-9]*\)/.*|\1|' | sort -u | while read -r pid; do
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"; cmd="${cmd% }"; names="$(cat /proc/"$pid"/task/[0-9]*/comm 2>/dev/null | grep -E '^(MtTun|TunCoreWorker|TunDiagnostics)' | sort -u | head -n 4 | tr '\n' ' ' | sed 's/ $//')"
    case "$cmd" in
      com.hagaseca*) lvl=W ;;
      *) lvl=L ;;
    esac
    echo "$lvl	Process $pid (${cmd:-unknown}) runs threads named like MtTun, the relay kit inside Hagaseca's mtsdk add-on ($names). The kit passes strangers' traffic through this device.	$(readlink "/proc/$pid/exe" 2>/dev/null)" >> "$WORK/procfind"
  done
  if [ -s "$WORK/procfind" ]; then
    while IFS="$TAB" read -r lvl text exe; do
      if [ "$lvl" = W ]; then warn "$text"; else look "$text"; fi
      [ -n "$exe" ] && more "Program file: $exe"
    done < "$WORK/procfind"
    more "See it with: ls -l /proc/<number>/exe; cat /proc/<number>/cmdline. A copy of a running program whose file is gone can be saved from /proc/<number>/exe for analysis."
  else ok "No process hides as a kernel thread, has a blank name or runs from a temporary or hidden file."; fi
  [ -z "$UPDATED" ] || info "Programs still running from a file that was replaced, usually by an update (restart them):$(printf '%s\n' $UPDATED | sort -u | head -n 8 | tr '\n' ' ' | sed 's/^/ /')"
  [ "$NOEXE" -gt 0 ] && [ $ROOT = 0 ] && more "Without administrator rights the program files of $NOEXE processes of other users could not be read."
  # cozykoala tried to hide its process by mounting /proc/1 over its own /proc entry.
  if [ -r /proc/mounts ] && awk '$2 ~ /^\/proc\/[0-9]+$/ {f = 1} END {exit !f}' /proc/mounts; then
    warn "Something is mounted over a process entry in /proc: $(awk '$2 ~ /^\/proc\/[0-9]+$/ {printf "%s ", $2}' /proc/mounts)"
    more "That hides a process from ps and top. cozykoala tried exactly this in our lab. Find what is hidden with: cat /proc/mounts"
  fi
elif [ "$OS" = "Darwin" ]; then
  ps -axo pid=,comm= 2>/dev/null | awk '{p = $1; $1 = ""; sub(/^ +/, ""); print p "\t" $0}' | while IFS="$TAB" read -r pid path; do
    case "${path##*/}" in
      .a4m*) warn "Process $pid runs $path, the name of the SOCKS proxy the Docker proxy plant starts."; continue ;;
      microsocks) look "Process $pid is microsocks, a SOCKS proxy ($path). Make sure you started it yourself."; continue ;;
    esac
    case "$path" in
      /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/Users/Shared/*) look "Process $pid runs a program from a shared temporary folder: $path"; continue ;;
    esac
    case "${path##*/}" in .*) look "Process $pid runs a program with a hidden name: $path" ;; esac
  done
fi
[ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$SIGNS_BEFORE" ] || ok "None of the file names, process tricks or mounts of the families we caught is present."

# Connections: control ports and spreading.
SIGNS_BEFORE="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
if [ -s "$WORK/conns" ]; then
  awk -F '\t' '$3 ~ /^(38242|40053|41409|43659|45909)$/ {print $2 ":" $3}' "$WORK/conns" | sort -u | while read -r c; do
    warn "Connection to $c. The Ethereum-name Mirai fork takes orders on exactly these five ports (38242, 40053, 41409, 43659, 45909)."
    more "Find the program with ss -tnp or lsof -i, keep a copy of it, and disconnect the machine."
  done
  awk -F '\t' '$3 ~ /^(2345|2111|4545|9556|48180)$/ {print $2 ":" $3}' "$WORK/conns" | sort -u | while read -r c; do
    look "Connection to $c. Malware we caught uses this port: 2345 the HISILICON silent loader, 2111 and 4545 the Ethereum-name Mirai fork, 9556 the Redis rogue server, 48180 the spider bot."
  done
  # Hagaseca's mtsdk add-on asks 43.172.101.153 on port 8187 (plain TCP) for the relay kit's MQTT brokers.
  awk -F '\t' '$3 == 8187 {print $2}' "$WORK/conns" | sort -u | while read -r c; do
    if [ "$c" = 43.172.101.153 ]; then
      warn "Connection to $c:8187, the discovery server of the relay kit that Hagaseca's mtsdk add-on loads. The device asks it which servers to take relay orders from."
    else
      look "Connection to $c:8187. Hagaseca's mtsdk add-on reaches its relay kit's discovery server on this port (43.172.101.153:8187); few ordinary programs use it."
    fi
    more "Find the program with ss -tnp or lsof -i. On Android, look for an app named com.hagaseca and for the mtsdk checks above."
  done
  # 1.5.6: P2PInfect's Windows miner mines at auto.c3pool.org:19999 without TLS (its hidden configuration).
  awk -F '\t' '$3 == 19999 {print $2}' "$WORK/conns" | sort -u | while read -r c; do
    look "Connection to $c:19999. P2PInfect's Windows miner mines at auto.c3pool.org on this port, without TLS (the configuration hidden in the file). c3pool is a public pool used by many miners, so on its own this is a weak sign; with the miner's wallet or another P2PInfect sign above it is a strong one."
    more "Find the program with ss -tnp or lsof -i and make sure the miner is yours. That miner writes no log and shows no window."
  done
  awk -F '\t' '$3 == 6667 {print $2}' "$WORK/conns" | sort -u | while read -r c; do
    look "Connection to $c on port 6667 (IRC). The Raspberry Pi worm takes orders over IRC on this port. If you do not use an IRC client, find the program."
  done
  for sp in "23 2323 9527:10:Telnet:Mirai, Hajime and Hide and Seek bots look for new victims this way" "5555:10:Android debugging (ADB):the Hagaseca worm and the ADB miner spread this way" "22:60:SSH:ksmd and the Raspberry Pi worm guess SSH passwords this way"; do
    ports="${sp%%:*}"; rest="${sp#*:}"; min="${rest%%:*}"; rest="${rest#*:}"; svc="${rest%%:*}"; why="${rest#*:}"
    n="$(awk -F '\t' -v ps=" $ports " 'index(ps, " " $3 " ") {print $2}' "$WORK/conns" | sort -u | wc -l | tr -d ' ')"
    if [ "$n" -ge "$min" ]; then
      if [ "$svc" = "SSH" ]; then look "This machine has connections to $n different addresses on the $svc port. $why."
      else warn "This machine has connections to $n different addresses on the $svc port. $why."; fi
      more "If no program of yours does that, find it with ss -tnp or lsof -i and disconnect the machine."
    fi
  done
fi
if awk -F '\t' '$1 == 39148' "$WORK/listen" | grep -q .; then
  warn "Port 39148 is listening. The Ethereum-name Mirai fork listens on this port, on the machine itself only, so a second copy can tell the first to stop."
  more "Find the program with ss -ltnp or lsof -iTCP:39148 -sTCP:LISTEN."
fi
# 1.6.1: cozykoala listens on TCP 34942 so that a second copy cannot start. Linux may give that number to any program for a
# moment, so alone it is worth a look. Its 24 control ports and 15 report ports are ordinary numbers too: they count only for the
# program that holds 34942.
if awk -F '\t' '$1 == 34942' "$WORK/listen" | grep -q .; then
  CZPORTS=" 5060 4569 16384 16385 16386 16387 8086 9090 6881 9308 8388 9999 8443 8080 7070 6969 5555 4444 3000 8008 2052 2082 2083 2086 17453 22891 31677 44902 52118 58374 61935 26708 39046 47521 55389 60124 63487 14296 35872 "
  CZOUT=""
  if have ss; then
    ss -H -tanp 2>/dev/null > "$WORK/sockets"
    CZPID="$(awk '$1 == "LISTEN" && $4 ~ /:34942$/' "$WORK/sockets" | grep -oE 'pid=[0-9]+' | head -n 1)"
    if [ -n "$CZPID" ]; then
      CZOUT="$(grep -E "$CZPID([^0-9]|\$)" "$WORK/sockets" | awk -v ps="$CZPORTS" '$1 != "LISTEN" && $4 !~ /:34942$/ { p = $5; sub(/^.*:/, "", p); if (index(ps, " " p " ")) print $5 }' | sort -u | head -n 5 | tr '\n' ' ' | sed 's/ $//')"
      [ -z "$CZOUT" ] || CZOUT="a connection on a port the bot uses, $CZOUT"
      CZWORD="$(awk -v p="${CZPID#pid=}" '$1 == p {print $2; exit}' "$WORK/cozypids")"
      [ -z "$CZWORD" ] || CZOUT="it was started with the single word $CZWORD${CZOUT:+, and it has $CZOUT}"
    fi
  fi
  if [ -n "$CZOUT" ]; then
    warn "Port 34942 is listening, and the program that holds it (process ${CZPID#pid=}) shows a second sign of the cozykoala bot: $CZOUT."
    more "The bot listens there so that only one copy runs, and takes orders and reports guessed passwords on a fixed set of ports. Turn Telnet off or change its password, close TCP port 34567 to the internet on a video recorder, then restart the device. Paper: $COZY"
  else
    look "Port 34942 is listening. The cozykoala bot listens on this port so that only one copy runs; any other program can get the number by chance."
    more "Find the program with ss -ltnp or lsof -iTCP:34942 -sTCP:LISTEN (as administrator). A program started with the word telnet or xiongmai, or one whose file is gone, is the bot. Paper: $COZY"
  fi
fi
if awk -F '\t' '$1 == 31845' "$WORK/listen" | grep -q .; then
  warn "Port 31845 is listening. The Docker proxy plant we recorded on 7 December starts its SOCKS proxy on this port (the number is in its container name, a4-31845)."
  more "Find the program with ss -ltnp or lsof -iTCP:31845 -sTCP:LISTEN. If it is .a4m2 or microsocks and you did not start it, see section 9 for the container."
fi
if open_all 1919; then
  look "Port 1919 accepts connections from other machines. Akamai and Nozomi report that machines infected with Panchan, the SSH worm we caught, listen on this port for each other."
  more "Find the program with ss -ltnp or lsof -iTCP:1919 -sTCP:LISTEN. If it is not yours, see the Panchan checks above."
fi
[ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$SIGNS_BEFORE" ] || ok "No connection on the control or spreading ports of the families we caught."

# Start-up and timer entries, keys and firewall rules the families write.
SIGNS_BEFORE="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
: > "$WORK/cronfiles"
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/cron.hourly/* /etc/cron.daily/*; do [ -f "$f" ] && [ -r "$f" ] && echo "$f" >> "$WORK/cronfiles"; done
while IFS= read -r f; do
  if grep -q -a 'REDIS0' "$f" 2>/dev/null; then
    warn "$f contains a Redis database dump. That is how the Redis attack on our decoy plants a timer: it saves its database over the timer file."
    more "Read the lines in it that start with a time, remove the file, set a Redis password and bind Redis to 127.0.0.1."
  elif grep -q -E 'cd1 -fsSL|wd1 -q|/dev/tcp/|exec 6<>' "$f" 2>/dev/null; then
    warn "$f holds a timer line of the kind the Redis attacks on our decoy write (a renamed curl or wget, or a raw /dev/tcp download)."
  elif grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -q -E '(curl|wget)[^|#]*\|[[:space:]]*(ba)?sh'; then
    look "$f downloads something and runs it on a timer (curl or wget piped into a shell). Make sure you wrote that line."
  fi
done < "$WORK/cronfiles"
[ $ROOT = 1 ] || [ -r /var/spool/cron/crontabs ] || [ ! -d /var/spool/cron ] || more "Without administrator rights the users' timer files could not be read."
if [ -r /etc/rc.local ]; then
  grep -v '^[[:space:]]*#' /etc/rc.local | grep -o -E '/opt/[A-Za-z]{8}([[:space:]]|$)|(/tmp|/dev/shm|/var/tmp)/[^[:space:];&|]+' | sed 's/[[:space:]]*$//' | sort -u | while IFS= read -r f; do
    if [ -f "$f" ] && grep -q -E 'biret|IRC hi|deutschland-zahlung|public\.pem' "$f" 2>/dev/null; then
      warn "/etc/rc.local starts $f, which is the Raspberry Pi worm (it names its IRC channel or its order key)."
      more "Reinstall the device: the worm also changed the pi password and added its author's SSH key."
    else
      look "/etc/rc.local starts $f. The Raspberry Pi worm starts itself from /opt under an eight-letter random name; other malware from temporary folders. Make sure it is yours."
    fi
  done
fi
for f in /etc/systemd/system/*.service /etc/systemd/system/*/*.service /lib/systemd/system/*.service; do
  [ -f "$f" ] || continue
  grep -q -E '^[[:space:]]*Exec(Start|StartPre)=[-@+!]*(/tmp/|/var/tmp/|/dev/shm/)' "$f" 2>/dev/null && warn "$f starts a program from a temporary folder at every boot."
done
for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2 "$HOME/.ssh/authorized_keys"; do
  [ -r "$f" ] && echo "$f"
done | sort -u | while IFS= read -r f; do
  grep -q -F 'AAAAB3NzaC1yc2EAAAADAQABAAABAQCl0kIN33IJ' "$f" && warn "$f holds the SSH key of the Raspberry Pi worm's author. Whoever has that key can sign in."
done
if [ -r /etc/hosts ] && grep -q -F 'bins.deutschland-zahlung.eu' /etc/hosts; then
  look "/etc/hosts blocks bins.deutschland-zahlung.eu. The Raspberry Pi worm writes this line; a downloaded block list can hold it too."
fi
if [ -r /etc/shadow ] && grep -q -F '$6$vGkGPKUr$heqvOhUzvbQ66Nb0JGCijh' /etc/shadow; then   # compared with the published value only; nothing is read out
  warn "An account's password was set by the Raspberry Pi worm (its known password hash is in /etc/shadow). The owner is locked out of that account."
  more "Reinstall the device; the worm also added its author's key and starts itself at boot."
fi
# 1.7.5: the Outlaw botnet ("mdrfckr"), as it worked on our decoy on 1 January: its key for root and for a hidden account named
# root and a dot, a hook that puts the key back at every sign-in, and a service that carries its IRC client inside itself.
OLB="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
{ awk -F: '$6 ~ /^\// {print $6}' /etc/passwd; for d in /root /var/root /home/* /Users/* "$HOME"; do echo "$d"; done; } 2>/dev/null | sort -u > "$WORK/homes"
while IFS= read -r d; do
  for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    grep -a -q -E '^[^#]*[[:space:]]mdrfckr[[:space:]]*$' "$f" 2>/dev/null || continue
    warn "$f holds an SSH key with the comment mdrfckr, the key of the Outlaw botnet. Whoever has the matching key can sign in."
    more "Look for its sign-in hook first (/etc/ssh/sshrc and .ssh/rc): it puts the key back at every sign-in. Paper: $SSHBPAPER"
  done
done < "$WORK/homes"
{ echo /etc/ssh/sshrc; sed 's|$|/.ssh/rc|' "$WORK/homes"; } | while IFS= read -r f; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  if grep -a -q -F 'X369-SSHRC' "$f" 2>/dev/null; then
    warn "$f holds the Outlaw botnet's sign-in hook (marked X369-SSHRC): it runs at every SSH sign-in and puts the botnet's key back."
    more "Remove the hook before you remove the key. Paper: $SSHBPAPER"
  elif grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -q -F 'authorized_keys'; then
    look "$f runs at every SSH sign-in and names authorized_keys. The Outlaw botnet puts its key back this way; make sure you wrote this file."
  fi
done
if [ -r /etc/passwd ]; then
  if awk -F: '$1 == "root." {f = 1} END {exit !f}' /etc/passwd; then
    warn "There is an account named 'root.' (root and a dot) in /etc/passwd$(awk -F: '$1 == "root." && $3 == "0" {print ", with the rights of root (user number 0)"; exit}' /etc/passwd). The Outlaw botnet adds it as a second way in that is easy to overlook."
    more "See what it owns and when it signed in (last), then remove it: its line in /etc/passwd, /etc/shadow and /etc/group, and its rule in /etc/sudoers.d. Paper: $SSHBPAPER"
  fi
  NAMES="$(awk -F: '!/^#/ && NF > 5 && $1 ~ /\.$/ && $1 != "root." {printf " %s", $1}' /etc/passwd)"
  [ -z "$NAMES" ] || { look "Account names that end with a dot:$NAMES (the ordinary tools refuse such names; the Outlaw botnet hides its own account beside root with one)."; more "If you did not add them, find out who did."; }
  NAMES="$(awk -F: '!/^#/ && NF > 5 && $3 == "0" && $1 != "root" && $1 != "root." {printf " %s", $1}' /etc/passwd)"
  [ -z "$NAMES" ] || { look "Besides root, these accounts have the user number 0 and so every right on this machine:$NAMES."; more "Attackers add such accounts, the Outlaw botnet among them where sudo is missing. If you did not set this up, remove them."; }
fi
if [ -d /etc/sudoers.d ] && [ ! -x /etc/sudoers.d ]; then skip "The sudo rules in /etc/sudoers.d cannot be read without administrator rights."; fi
for f in /etc/sudoers.d/rootdot /etc/sudoers.d/.rootdot.tmp; do
  [ -e "$f" ] || continue
  warn "$f exists: the Outlaw botnet writes its sudo rule under this name, to give its account 'root.' every right without a password."
  more "Remove the file and the account. Paper: $SSHBPAPER"
done
OLSVC="A service named systemd-rsync is not part of systemd or of rsync."
for d in /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/init.d; do
  [ "$d" = /usr/lib/systemd/system ] && [ -L /lib ] && continue   # the same folder
  [ -d "$d" ] || continue
  grep -l -s -a -E '^[[:space:]]*(Environment="?)?C2B[0-9][0-9]=' "$d"/* 2>/dev/null > "$WORK/olsvc"
  while IFS= read -r f; do
    n="${f##*/}"
    warn "$f is a start-up entry that carries a hidden program in lines named C2B00, C2B01 and on: the Outlaw botnet stores its IRC client this way and starts it at every boot."
    more "Keep a copy, then stop and disable it (systemctl disable --now $n, or rc-update del $n), delete it and restart. It waits 30 minutes after a start before it connects. Paper: $SSHBPAPER"
  done < "$WORK/olsvc"
  for n in systemd-rsync systemd-rsync.service systemd-rsync-service.service; do
    [ -f "$d/$n" ] || continue
    grep -q -x -F -e "$d/$n" "$WORK/olsvc" && continue
    look "$d/$n has the name of the Outlaw botnet's service, without the program it carries. $OLSVC Make sure it is yours."
  done
done
d=/run; [ -d /run ] || d=/var/run
for f in "$d/systemd-rsync-supervisor.pid" "$d/systemd-rsync.waited" "$d/systemd-rsync.skip-start"; do
  [ -e "$f" ] || continue
  warn "$f exists: a mark the Outlaw botnet's service systemd-rsync sets when it starts, so the service ran since the last restart."
  more "Look for a process that calls itself rsync and is a Perl program. Paper: $SSHBPAPER"
done
if [ -e /var/log/systemd-rsync.log ]; then
  look "/var/log/systemd-rsync.log exists: the Outlaw botnet's service writes this log on systems without systemd. $OLSVC Make sure it is yours."
fi
# The botnet also empties /etc/hosts.deny. An empty file is ordinary on its own, so it is only mentioned beside another sign.
if [ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$OLB" ] && [ -f /etc/hosts.deny ] && [ "$(wc -c < /etc/hosts.deny 2>/dev/null | tr -d ' ')" -le 1 ] 2>/dev/null; then
  more "/etc/hosts.deny is empty. The Outlaw botnet empties it, so blocks you had there are gone; on many machines it was always empty."
fi
if [ $ROOT = 1 ]; then
  RULES="$( (iptables -S; ip6tables -S; nft list ruleset) 2>/dev/null)"
  if printf '%s\n' "$RULES" | grep -q -E -- '--dport 7547 .*-j DROP|dport 7547 .*drop' && printf '%s\n' "$RULES" | grep -q -E -- '--dport 5358 .*-j DROP|dport 5358 .*drop'; then
    warn "The firewall drops ports 7547 and 5358. Hajime adds exactly these rules (with 23 and 5555) to keep rival bots and the provider out."
    more "Restart the device, then change its Telnet password and turn Telnet off; on MikroTik routers also delete /flash/etc/rc.d/run.d/S99telnetd."
  fi
  # P2PInfect's firewall script lets in only the Redis clients connected at that moment and drops port 6379 for everyone else.
  if printf '%s\n' "$RULES" | grep -q -E -- '-s [0-9.]+(/32)? .*--dport 6379 .*-j ACCEPT' && printf '%s\n' "$RULES" | grep -q -E -- '--dport 6379 .*-j DROP'; then
    look "The firewall accepts Redis (port 6379) from a few single addresses and drops it for everyone else. P2PInfect's firewall script writes exactly such rules, after flushing yours; an administrator may have written them too."
    more "If you did not, look for /usr/bin/wgbtx and /usr/bin/clbtx and an unknown high port accepted in the same rules. Paper: $P2P"
  # 1.6.0: with no Redis client connected at that moment the script writes no single address: it drops 6379 for everyone
  # and accepts its own port in the very next rule, with every chain left open (iptables -P INPUT ACCEPT).
  elif printf '%s\n' "$RULES" | grep -q -x -e '-P INPUT ACCEPT' && printf '%s\n' "$RULES" | awk '
      /^-A INPUT / { if (prev && $0 ~ /^-A INPUT -p tcp (-m tcp )?--dport [0-9]+ -j ACCEPT$/) { n = $0; sub(/.*--dport /, "", n); if (n + 0 >= 1024) f = 1 }
        prev = ($0 ~ /^-A INPUT -p tcp (-m tcp )?--dport 6379 -j DROP$/) } END { exit !f }'; then
    look "The firewall closes Redis (port 6379) to everyone and opens one high port in the very next rule, with everything else left open. P2PInfect's firewall script ends with exactly these two rules, on x86-64 and on ARM; an administrator may have written them too."
    more "If you did not, find the program that listens on that port (ss -ltnp) and look for /usr/bin/wgbtx and /usr/bin/clbtx. Paper: $P2P"
  fi
fi
if have getprop; then   # Android
  for k in service.adb.tcp.port persist.adb.tcp.port; do
    v="$(getprop "$k" 2>/dev/null)"
    case "$v" in ""|0|-1) ;; *) warn "Android debugging over the network is on (port $v). The Hagaseca worm and the ADB miner installed themselves through it on our decoys."; more "Turn off network debugging in the developer options, or run: setprop $k -1 (as root)." ;; esac
  done
  if have pm; then
    pm list packages 2>/dev/null | grep -E 'com\.hagaseca|com\.ufo\.miner' | while read -r p; do warn "Android app ${p#package:} is installed: the Hagaseca worm or the ADB miner we caught."; done
    pm list packages 2>/dev/null | grep -q -x 'package:com.google.home.tv' && look "An app named com.google.home.tv is installed. The ADB miner we caught on 6 December disguises itself under this name."
    # The relay kit inside Hagaseca's mtsdk add-on (16 December) is built from the Java packages com.mt.tun.core and
    # com.suntransfer.mqttdevice; an app published under those names would carry the same kit.
    pm list packages 2>/dev/null | grep -E '^package:(com\.mt\.tun|com\.suntransfer)' | while read -r p; do look "Android app ${p#package:} is installed. Its name matches the relay kit inside Hagaseca's mtsdk add-on (com.mt.tun.core, com.suntransfer.mqttdevice), which passes strangers' traffic through the device."; done
  fi
fi
[ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$SIGNS_BEFORE" ] || ok "No start-up entry, key, firewall rule or Android setting of the families we caught."

# ---- 9. settings attacks rely on ---------------------------------------------------------------------
head1 "9. Settings the attacks we recorded rely on"
SIGNS_BEFORE="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
# Redis: the cron and rogue-server attacks need a Redis that answers without a password.
for f in /etc/redis/*.conf /etc/redis.conf /usr/local/etc/redis.conf /opt/homebrew/etc/redis.conf; do
  [ -r "$f" ] || continue
  grep -q -E '^[[:space:]]*requirepass[[:space:]]+[^[:space:]]' "$f" && continue
  grep -q -E '^[[:space:]]*aclfile[[:space:]]' "$f" && continue
  if open_all 6379; then
    warn "Redis ($f) has no password and accepts connections from other machines. On our decoy attackers used such a Redis to plant timers and load their own module."
    more "Set requirepass, bind Redis to 127.0.0.1, and never let port 6379 face the internet."
  elif grep -q -E '^[[:space:]]*protected-mode[[:space:]]+no' "$f"; then
    look "Redis ($f) has no password and protected mode is off. It is safe only while it listens on 127.0.0.1."
  fi
done
# PostgreSQL: 'trust' lets anyone in without a password.
for f in /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf /var/lib/postgresql/data/pg_hba.conf /usr/local/var/postgres*/pg_hba.conf /opt/homebrew/var/postgres*/pg_hba.conf; do
  [ -r "$f" ] || continue
  TRUST="$(awk '!/^[ \t]*#/ && $1 ~ /^host/ && / trust([ \t]|$)/ && $4 !~ /^(127\.|::1|localhost)/ {print $4}' "$f" | sort -u | tr '\n' ' ')"
  case " $TRUST" in
    "") ;;
    *" all "*|*" 0.0.0.0/0 "*|*" ::/0 "*|*" 0.0.0.0 "*)
      warn "$f lets connections from any address in without a password (method trust). On our decoy attackers browsed every table of a PostgreSQL they could reach."
      more "Use scram-sha-256 for every host line, and keep port 5432 off the internet." ;;
    *) look "$f lets connections from $TRUST in without a password (method trust). Anyone on those networks can sign in as any user." ;;
  esac
done
# MySQL: skip-grant-tables switches every password off.
for f in /etc/mysql/*.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf /etc/my.cnf.d/*.cnf /usr/local/etc/my.cnf /opt/homebrew/etc/my.cnf; do
  [ -r "$f" ] && grep -q -E '^[[:space:]]*skip[-_]grant[-_]tables' "$f" && {
    warn "$f has skip-grant-tables: MySQL lets anyone in as root without a password. The ransom bot on our decoy wiped databases reached that way."
    more "Remove the line and restart MySQL."; }
done
# Docker: an API on TCP without TLS.
if [ "$DOCKTCP" = 1 ] || { [ -r /etc/docker/daemon.json ] && grep -q 'tcp://' /etc/docker/daemon.json && ! grep -q '"tlsverify"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json; }; then
  if open_all 2375; then :   # already a WARN in section 1
  else look "Docker is set to answer on a TCP address. Without TLS anyone who reaches it controls the machine; on our decoy attackers started their own containers this way."; fi
fi
# Docker: the container of the proxy plant (name a4-<port>, a command that fetches :8899/d?p=<port> and prints A4OK).
# Read from Docker's own files when we can; otherwise ask the local Docker for its list (read-only).
: > "$WORK/a4"
if [ -d /var/lib/docker/containers ] && [ -r /var/lib/docker/containers ]; then
  for f in /var/lib/docker/containers/*/config.v2.json; do
    [ -r "$f" ] || continue
    grep -q -E '"Name":"/a4-[0-9]+"|8899/d\?p=[0-9]|A4OK|\.a4m2' "$f" 2>/dev/null && \
      echo "$(sed -n 's/.*"Name":"\/\([^"]*\)".*/\1/p' "$f" | head -n 1) ($(basename "$(dirname "$f")" | cut -c1-12))" >> "$WORK/a4"
  done
elif have docker; then
  T=""; have timeout && T="timeout 15"
  $T docker ps -a --no-trunc --format '{{.Names}}	{{.Command}}' 2>/dev/null | awk -F '\t' '$1 ~ /^a4-[0-9]+$/ || $2 ~ /8899\/d\?p=[0-9]|A4OK|\.a4m2/ {print $1}' >> "$WORK/a4"
fi
while IFS= read -r c; do
  warn "Docker container $c looks like the proxy plant we recorded on 7 December (name a4-<port>, or a command that fetches :8899/d?p= or prints A4OK)."
  more "Read it with docker inspect, then remove it (docker rm -f), and close the Docker API: it was started by someone from outside. Paper: $BASE/en/research/malware-analysis/wordpress-admin-hiding-plugin-docker-socks-proxy/"
done < "$WORK/a4"
# Screen sharing: the classic VNC password is cut at 8 characters and was guessed about a million times in 30 hours on our decoy.
if [ -f /Library/Preferences/com.apple.VNCSettings.txt ]; then
  look "Screen Sharing has a classic VNC password set ('VNC viewers may control screen with password'). That password is cut at 8 characters, and a fleet of 53 servers guessed such passwords about a million times in 30 hours on our decoy."
  more "Turn that option off and use Screen Sharing with your macOS account, through a VPN."
fi
for f in /root/.vnc/passwd /home/*/.vnc/passwd "$HOME/.vnc/passwd"; do
  [ -f "$f" ] || continue
  for p in 5900 5901 5902 5903 5904 5905; do open_all "$p" && { look "$f is a classic VNC password (cut at 8 characters) and a VNC port accepts connections from other machines."; more "Reach VNC only through a VPN or an SSH tunnel; a fleet guessed such passwords about a million times in 30 hours on our decoy."; break; }; done
done
# WordPress: the back-door plugin uploaded on 6 December and the password guessing through xmlrpc.php.
: > "$WORK/wproots"
while IFS= read -r d; do [ -f "$d/wp-config.php" ] && [ -d "$d/wp-content" ] && echo "$d" >> "$WORK/wproots"; done < "$WORK/webdirs.u"
while IFS= read -r r; do
  for sub in plugins mu-plugins themes; do
    [ -d "$r/wp-content/$sub" ] || continue
    find "$r/wp-content/$sub" -type f -name '*.php' -size -400k -exec grep -l -F 'haxcash' {} + 2>/dev/null | head -n 20 | while IFS= read -r f; do
      warn "$f fetches code from haxcash.xyz: the back door in the WordPress plugin uploaded to our decoy on 6 December."
      more "Delete the plugin, change every WordPress password, and look for other files added that day."
    done
    find "$r/wp-content/$sub" -type f \( -name 'elex-discount-rules.php' -o -name 'elex-language-styles.php' \) 2>/dev/null | head -n 10 | while IFS= read -r f; do
      warn "$f is one of the two loader files added to a copy of the ELEX discount plugin uploaded to our decoy. The real plugin has no such file."
    done
    # The mahito kit (uploaded to our decoy on 6 December as the plugin folder Rostol): loaders under name/kamu/.
    find "$r/wp-content/$sub" -type f \( -name 'velora_backup_configuration.php' -o -name 'velora_config_configuration.php' -o -name 'velora_system_configuration.php' -o -path '*/Rostol/kicau.php' \) 2>/dev/null | head -n 10 | while IFS= read -r f; do
      warn "$f is a loader of the mahito WordPress kit. It fetches a web shell from furinaraw.tech each time it is opened, and that shell lets anyone in: its password check is switched off."
      more "Delete the whole plugin folder (even if it shows as inactive), change every WordPress password and the database password, and look for PHP files changed since. Paper: $BASE/en/research/malware-analysis/mahito-wordpress-plugin-kit/"
    done
    find "$r/wp-content/$sub" -type f -name '*.php' -size -400k -exec grep -l -E 'furinaraw\.tech|_secret_salt_2025|bld_691298bf4' {} + 2>/dev/null | head -n 20 | while IFS= read -r f; do
      warn "$f carries a marker of the mahito kit (furinaraw.tech, its salt or its build key). Treat the site as open to anyone."
    done
    # The admin-hiding plugin saved through the file editor on our decoy on 7 December: mu-plugins/hide-bot.php hides user 1.
    { find "$r/wp-content/$sub" -type f -name 'hide-bot.php' 2>/dev/null
      find "$r/wp-content/$sub" -type f -name '*.php' -size -400k -exec grep -l -E 'wp_extra_bot_heartbeat|wp/v2/users/1' {} + 2>/dev/null; } | sort -u | head -n 20 | while IFS= read -r f; do
      if grep -q -F 'wp_extra_bot_heartbeat' "$f" 2>/dev/null || { [ "$sub" = mu-plugins ] && [ "${f##*/}" = hide-bot.php ]; }; then
        warn "$f is the WordPress plugin that hides user 1 (hide-bot.php, cron event wp_extra_bot_heartbeat). On our decoy it was planted right after a break-in that added an administrator and an application password."
      elif grep -q -F 'author__not_in' "$f" 2>/dev/null && grep -q -F 'rest_pre_dispatch' "$f" 2>/dev/null; then
        if [ "$sub" = mu-plugins ]; then warn "$f is a must-use plugin that hides a user from the REST API and from author queries, like the admin-hiding plugin planted on our decoy."
        else look "$f hides a user from the REST API and from author queries, like the admin-hiding plugin planted on our decoy. Some privacy plugins do this too; make sure it is one you installed."; fi
      elif [ "${f##*/}" = hide-bot.php ]; then look "$f has the name of the admin-hiding plugin planted on our decoy. Read it."
      else continue; fi
      more "List users from the database (wp db query \"SELECT ID, user_login, user_email FROM wp_users\"), revoke application passwords you did not create, delete unknown administrators, then delete the file. Paper: $BASE/en/research/malware-analysis/wordpress-admin-hiding-plugin-docker-socks-proxy/"
    done
    find "$r/wp-content/$sub" -type f -name '*.php' -size -400k -exec grep -l -E 'HAXMANZ|inspect_logged_in|persist_v1|create_wp_admin|FINALSHELL819928SHELL|greenNew127483Khdabdahj23232' {} + 2>/dev/null | head -n 20 | while IFS= read -r f; do
      warn "$f holds strings of the HAXMANZ web shell, the second stage of the haxcash plugin: it plants an upload back door in other PHP files and steals WordPress sign-in cookies."
      more "Delete it, then run the next checks: the injected first lines and the .cache_ cookie files survive the shell's removal."
    done
    find "$r/wp-content/$sub" -type f -size -400k \( -name '.inspect_auth' -o -name '.cache_' \) 2>/dev/null | head -n 10 | while IFS= read -r f; do
      look "$f has the name of a file the HAXMANZ shell writes (.inspect_auth: its password; .cache_: stolen sign-in cookies). Read it before deleting it."
    done
    find "$r/wp-content/$sub" -type f -path '*/language*/*.php' -size -4k -exec grep -l -E 'eval[[:space:]]*\(' {} + 2>/dev/null | head -n 20 | while IFS= read -r f; do
      grep -q -E 'curl_exec|file_get_contents[[:space:]]*\([[:space:]]*.https?:' "$f" && look "$f is a small file in a language folder that downloads code and runs it, like the loaders in the back-door plugin we caught. Language folders normally hold translations only."
    done
  done
  # HAXMANZ puts one line in front of PHP files: an upload back door keyed by ?k=, or a cookie thief in core files.
  find "$r" -maxdepth 6 -type f -name '*.php' -size -2M 2>/dev/null | head -n 30000 | while IFS= read -r f; do
    head -c 160 "$f" 2>/dev/null | grep -q -E "^<\?php if\(\(\\\$_GET\['k'\]\?\?''\)==='|^<\?php if\(!empty\(\\\$_COOKIE\)\)\{\\\$f=dirname\(__FILE__\)\.'/\.cache_'" && {
      warn "$f starts with a line the HAXMANZ web shell puts in front of PHP files (an upload back door or a cookie thief). Whoever planted it can sign in as any administrator who visits."
      more "Replace the file with a clean copy (wp core verify-checksums shows changed core files), delete .cache_ files beside it, and sign every user out by changing the salts in wp-config.php."
    }
  done
  [ -f "$HOME/.inspect_secret" ] && look "$HOME/.inspect_secret exists: the HAXMANZ shell keeps the key of its back doors there."
  # CVE-2026-2589 (asked for on our website on 19 December): Greenshift up to 12.8.3 copies its settings, AI, map and
  # Turnstile keys included, to uploads/GreenShift/settings_backup.json, which anyone can download unless the server blocks it.
  find "$r/wp-content/uploads" -maxdepth 2 -type f -ipath '*/greenshift*/settings_backup.json*' 2>/dev/null | head -n 5 | while IFS= read -r f; do
    # key names only: the values are never read into the report
    keys="$(grep -o -E '"(openaiapi|claudeapi|geminiapi|deepseekapi|googleapi|turnstile_secret_key)"[[:space:]]*:[[:space:]]*"[^"]' "$f" 2>/dev/null | cut -d'"' -f2 | sort -u | tr '\n' ' ' | sed 's/ $//')"
    if [ -n "$keys" ]; then
      warn "$f holds keys ($keys): the Greenshift settings backup that CVE-2026-2589 lets anyone download. A bot asked our website for this file on 19 December."
      more "Update Greenshift to 12.8.4 or later, delete this file (newer versions leave the keys out of a new backup, but an old file keeps them) and replace each key at its provider. Our page: $BASE/en/vulnerabilities/cve-2026-2589/"
    else
      look "$f exists: the Greenshift settings backup that CVE-2026-2589 lets anyone download. It holds no AI, map or Turnstile key at the moment; delete it if you do not need it. Our page: $BASE/en/vulnerabilities/cve-2026-2589/"
    fi
  done
  f="$r/wp-content/plugins/greenshift-animation-and-page-builder-blocks/readme.txt"
  if [ -f "$f" ]; then
    v="$(sed -n 's/^Stable tag:[[:space:]]*\([0-9][0-9.]*\).*/\1/p' "$f" 2>/dev/null | head -n 1)"
    if [ -n "$v" ] && awk -v v="$v" 'BEGIN { split(v, a, "."); exit !((a[1] + 0 < 12) || (a[1] + 0 == 12 && (a[2] + 0 < 8 || (a[2] + 0 == 8 && a[3] + 0 <= 3)))) }'; then
      look "Greenshift $v is installed in $r: versions up to 12.8.3 save their AI and map keys in a file anyone can download (CVE-2026-2589). Update to 12.8.4 or later. Our page: $BASE/en/vulnerabilities/cve-2026-2589/"
    fi
  fi
  info "WordPress found in $r. Attackers guessed the admin password through wp-login.php and xmlrpc.php on our decoy (admin/admin, the site name), then published posts or uploaded a plugin."
  more "Use a long unique admin password and two-step sign-in; sh acidripp-scan.sh --check-password tells you if a password is one they try."
done < "$WORK/wproots"
# 1.7.2: back doors other people planted in FreePBX and Asterisk web panels, which a scanner looked for on 30 and 31 December.
for f in /var/www/html/_asterisk/graph.php /var/www/html/assets/graph.php /var/www/html/recordings/graph.php \
         /var/www/html/_asterisk/phpversions.php /var/www/html/assets/phpversions.php /var/www/html/recordings/phpversions.php; do
  [ -f "$f" ] || continue
  look "$f exists. On 30 and 31 December a scanner asked our decoy for back doors under names like this one, which other people had planted on phone servers. We know of no FreePBX file by that name."
  more "Read the file. If you did not put it there and this machine runs FreePBX or Asterisk, treat the machine as broken into and change the manager and all SIP passwords."
done
# 1.7.2: Asterisk's manager (AMI, TCP 5038) open to every address, with accounts no address list limits. Only the names of
# the settings are read: no password is kept, compared or shown. Asterisk joins [name](template) sections, so this does too.
for d in /etc/asterisk /usr/local/etc/asterisk /opt/homebrew/etc/asterisk; do
  [ -e "$d/manager.conf" ] || { [ ! -d "$d" ] || [ -x "$d" ] || skip "Asterisk's settings in $d cannot be read without administrator rights."; continue; }
  [ -r "$d/manager.conf" ] || { skip "$d/manager.conf cannot be read without administrator rights."; continue; }
  set -- "$d/manager.conf"
  for f in "$d/manager_additional.conf" "$d/manager_custom.conf" "$d"/manager.d/*.conf; do [ -f "$f" ] && [ -r "$f" ] && set -- "$@" "$f"; done
  N="$(awk '
    FNR == 1 { cur = "" }
    { sub(/;.*/, ""); gsub(/^[ \t]+|[ \t\r]+$/, "") }
    /^\[/ { cur = $0; sub(/^\[/, "", cur); sub(/\].*/, "", cur); opt = $0; sub(/^[^]]*\]/, "", opt); gsub(/[() \t]/, "", opt)
      names[cur] = 1; m = split(opt, o, ",")
      for (i = 1; i <= m; i++) { if (o[i] == "!") tpl[cur] = 1; else if (o[i] != "+") { if (o[i] in lim) lim[cur] = 1; if (o[i] in sec) sec[cur] = 1 } }
      next }
    !index($0, "=") || cur == "" { next }
    { k = $0; sub(/[ \t]*=.*/, "", k); k = tolower(k) }
    k == "secret" { sec[cur] = 1 }
    k == "permit" || k == "deny" || k == "acl" { lim[cur] = 1 }
    cur == "general" && (k == "enabled" || k == "bindaddr") { v = $0; sub(/^[^=]*=>?[ \t]*/, "", v); gen[k] = tolower(v) }
    END { n = 0; for (c in names) if (c != "general" && (c in sec) && !(c in lim) && !(c in tpl)) n++
      if (gen["enabled"] ~ /^(yes|true|y|t|1|on)$/ && gen["bindaddr"] ~ /^(0\.0\.0\.0|::|\[::\])$/) print n; else print 0 }' "$@" 2>/dev/null)"
  [ "${N:-0}" -gt 0 ] 2>/dev/null || continue
  look "Asterisk's manager (TCP 5038) is set to answer on every address of this machine ($d/manager.conf), and $N of its accounts have no permit or deny line. Whoever guesses one of those passwords controls the phone system."
  more "Set bindaddr = 127.0.0.1, or give every account deny and permit lines, and close TCP port 5038 to the internet. If the port was reachable, change the manager and all SIP passwords. A firewall may already block it; this check read the setting only, and shows no password."
done
[ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$SIGNS_BEFORE" ] || ok "No Redis, PostgreSQL, MySQL, Docker, screen sharing, WordPress or Asterisk setting of the kind these attacks need."

# ---- 10. traces of the attacks in the logs -----------------------------------------------------------
head1 "10. Traces of the attacks we recorded in this machine's logs"
SIGNS_BEFORE="$(( $(count "$WORK/warn") + $(count "$WORK/look") ))"
if [ -s "$WORK/auth" ]; then
  WAVE="$(awk -F '\t' '$2 >= 10' "$WORK/failcount" | wc -l | tr -d ' ')"
  if [ "$WAVE" -gt 0 ]; then
    TOP="$(awk -F '\t' '$2 >= 10' "$WORK/failcount" | head -n 5 | awk -F '\t' '{printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $2}')"
    if [ "$PW" = "no" ]; then info "$WAVE addresses failed to sign in 10 times or more (password guessing). Most: $TOP. Harmless while SSH takes keys only."
    else look "$WAVE addresses failed to sign in 10 times or more: password guessing, as on our decoys. Most: $TOP."; more "Use keys instead of passwords, or a tool such as fail2ban; our firewall feed blocks the known guessers."; fi
  fi
  # A password sign-in that worked from an address that had failed again and again first.
  [ -s "$WORK/failcount" ] && awk 'NR == FNR {f[$1] = $2; next} ($3 ~ /^(password|keyboard-interactive)/) && (f[$1] >= 5) {print $1 "\t" $2 "\t" f[$1]}' FS='\t' "$WORK/failcount" FS=' ' "$WORK/accepted" | sort -u | while IFS="$TAB" read -r ip user n; do
    warn "A password sign-in as '$user' SUCCEEDED from $ip after $n failed tries from the same address. That is what a guessed password looks like."
    more "Unless that was you mistyping, change that account's password, check its authorized_keys and what it ran (last, journalctl), and think about keys only."
  done
fi
# 1.7.5: a group that finds and re-checks SSH passwords (December): the same login comes back from several networks within
# minutes, and no command follows. One account, password sign-ins from three or more public /16 networks within 30 minutes.
# Times become minutes: a syslog line carries no year, so the first half hour of a year also counts as the end of the last one.
PWCHECK="$BASE/en/research/malware-analysis/ssh-password-checkers/"
pubonly() {  # addresses on stdin -> the public ones
  grep -E '^[0-9]+(\.[0-9]+){3}$|^[0-9a-fA-F]*:[0-9a-fA-F:]+$' \
  | grep -v -i -E '^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|^f[cd]|^fe[89ab]|^::1?$'
}
if [ -s "$WORK/auth" ] && grep -a -E 'sshd[^ ]*: Accepted password for .+ from [^ ]+ port ' "$WORK/auth" > "$WORK/pwin" 2>/dev/null; then
  awk '{ for (i = NF; i > 2; i--) if ($i == "port") { a = $(i - 1); sub(/^::ffff:/, "", a); print a; break } }' "$WORK/pwin" | sort -u | pubonly > "$WORK/pwpub"
  awk 'NR == FNR { pub[$1] = 1; next }
    BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); split("0 31 60 91 121 152 182 213 244 274 305 335", off, " "); for (i = 1; i <= 12; i++) mon[mn[i]] = i }
    { for (i = NF; i > 2; i--) if ($i == "port") break
      if (i <= 2) next
      a = $(i - 1); sub(/^::ffff:/, "", a); if (!(a in pub) || a ~ /:/) next
      u = $0; sub(/.*: Accepted password for /, "", u); sub(/ from [^ ]+ port .*/, "", u); gsub(/[ \t]/, "_", u)
      split(a, q, "."); net = q[1] "." q[2]
      if ($1 in mon) { split($3, h, ":"); t = (off[mon[$1]] + $2) * 1440 + h[1] * 60 + h[2]; print u "\t" t "\t" net; if (t < 1440 + 30) print u "\t" t + 366 * 1440 "\t" net }
      else if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) { y = substr($1, 1, 4) - 2000; m = substr($1, 6, 2) + 0
        d = y * 365 + int((y + 3) / 4) + off[m] + substr($1, 9, 2); if (y % 4 && m > 2) d--   # days since 2000
        t = d * 1440 + substr($1, 12, 2) * 60 + substr($1, 15, 2); print u "\t" t "\t" net } }' "$WORK/pwpub" "$WORK/pwin" | sort -t "$TAB" -k1,1 -k2,2n | awk -F '\t' '
    function done() { if (best >= 3) print substr(u, 1, 1) "***\t" best "\t" nets }
    $1 != u { done(); u = $1; split("", c); lo = n + 1; k = best = 0; nets = "" }
    { n++; t[n] = $2; w[n] = $3; if (!c[$3]++) k++
      while (t[lo] < $2 - 30) { if (!--c[w[lo]]) k--; lo++ }
      if (k > best) { best = k; nets = ""; split("", s); for (i = lo; i <= n; i++) if (!(w[i] in s)) { s[w[i]] = 1; nets = (nets == "" ? "" : nets ", ") w[i] ".x.x" } } }
    END { done() }' > "$WORK/pwspread"
  while IFS="$TAB" read -r user n nets; do
    look "The account '$user' signed in over SSH with its password from $n different networks within 30 minutes ($nets)."
    more "A person rarely does that. A group that re-checks SSH passwords it has found does, and then sends no command. If these are not your own machines or VPN exits, change the password and use keys. Names and addresses are shortened here; the sign-in log has them whole. Paper: $PWCHECK"
  done < "$WORK/pwspread"
fi
# ezo writes every order it runs to the system log under a fake kernel-thread name.
EZO='\[kworker/[0-9]+:[0-9]+S\]|\[IRCIN\]|Bot background pornit'
N=0
for f in /var/log/syslog /var/log/syslog.1 /var/log/messages /var/log/messages.1 /var/log/user.log /var/log/zimbra.log; do
  if [ -r "$f" ]; then C="$(grep -c -E "$EZO" "$f" 2>/dev/null || true)"; N=$((N + ${C:-0})); fi
done
if [ "$N" = 0 ] && [ ! -r /var/log/syslog ] && [ ! -r /var/log/messages ] && have journalctl; then N="$(journalctl --since "-14 days" --no-pager 2>/dev/null | grep -c -E "$EZO" || true)"; fi
[ "${N:-0}" -gt 0 ] 2>/dev/null && { warn "$N system log lines carry the tags of ezo, the Perl IRC back door ([kworker/..S], [IRCIN], 'Bot background pornit')."; more "Read them before cleaning up: they list every command its operators ran on this machine. Then treat the machine as broken into."; }
HARV="$BASE/en/research/malware-analysis/cloud-secret-harvester/"   # used by the web, database and Redis checks below
# Web requests: the exploit and probe paths our decoys recorded that the server's exploit list does not carry.
# NemesIIS (CVE-2026-142748, 16 Dec): nginx and Apache write bytes over 127 as \xHH, so U+2028 and curly quotes
# are matched percent-encoded or escaped; the WinSxS aspnet_webadmin path alone also counts.
# Columns: id, what, pattern, then optionally lines to leave out (a Log4Shell ${jndi: is not the Confluence flaw)
# and look2xx: only answers with success count, and they are worth a look rather than a warning.
if [ -s "$WORK/web" ]; then
  cat > "$WORK/webfam" <<'EOF'
CVE-2017-17215	Huawei HG532 router	/ctrlt/DeviceUpgrade_1
CVE-2016-20016	MVPower video recorder	(^| )/shell\?[^ ]*(wget|tftp|curl|busybox)
CVE-2018-10561	GPON router	/GponForm/diag_Form
EDB-25978	Netgear DGN1000 router	/setup\.cgi\?next_file=
D-Link-UPnP	D-Link router UPnP	/soap\.cgi\?service=WANIPConn1
CVE-2016-10372	Eir D1000 router (TR-064)	/UD/act\?1
DVR-language	CCTV recorder 'language' injection	/language/[A-Za-z]+(\$|%24)(\{|%7[Bb])IFS
Mozi	Mozi bot download	Mozi\.[am7]
Boa-formSysCmd	Realtek Boa router panel (dvrHelper / jkl bot)	/boaform/admin/form
spider-webapi	router API injection of the spider bot	/cgi-bin/webapi
CVE-2019-17558	Apache Solr Velocity template injection	/solr/[^ ]*/(config|select\?[^ ]*v\.template)
ASUS-AiCloud	ASUS AiCloud chain that public reporting ties to CVE-2025-2492 and CVE-2024-12912, used to install the spider bot	"(SETROOTCERTIFICATE|APPLYAPP) |/favicon\.ico/( |\?)
CVE-2024-29895	Cacti cmd_realtime.php command injection	/cmd_realtime\.php
CVE-2022-26134	Confluence OGNL injection (an expression at the start of the path)	"[A-Za-z]+ /(\$\{|%24%7[Bb])	(\$\{|%24%7[Bb])[^ ]*[Jj][Nn][Dd][Ii]
CVE-2023-22515	Confluence setup page used to create an administrator	/setup/setupadministrator\.action	-	look2xx
CVE-2026-142748	NemesIIS, .NET Framework code injection on IIS (cookieless token, U+2028, WinSxS aspnet_webadmin)	/\(X\([^)/ ]*\)\)/[^ ]*(%E2%80%A[89]|%E2%80%9[CD]|\\xe2\\x80\\x(a[89]|9[cd]))|/WinSxS/[^ ]*aspnet_webadmin_
CVE-2020-14882	Oracle WebLogic console	console\.portal|%252e%252e%252fconsole
CVE-2019-15107	Webmin	/password_change\.cgi
OpenWebUI-signup	Open WebUI first-account takeover	/api/v1/auths/signup
CVE-2026-78003	Mailgun for WordPress	admin-ajax\.php\?action=add_list
CVE-2026-2589	Greenshift WordPress plugin settings backup with API keys	/wp-content/uploads/greenshift[^/ ]*/settings_backup\.json
CVE-2021-36260	Hikvision camera	/SDK/webLanguage
CVE-2025-31324	SAP Visual Composer upload	/developmentserver/metadatauploader
CVE-2022-22947	Spring Cloud Gateway	/actuator/gateway/routes
Docker-API	Docker Engine API	/v1\.[0-9]+/containers/[^ ]*/(exec|archive|start)
traversal	path traversal to system files	(\.\./|\.\.%2[Ff]|%2[Ee]%2[Ee]%2[Ff])[^ ]*(etc/passwd|win\.ini)
web-shells	web shells left by other intruders	/(alfa|0x|7|chosen|bless241|this_is_a_new_hello_world)\.php
CVE-2026-63030	WordPress 6.9.0 to 6.9.4 and 7.0.0 to 7.0.1, REST batch route	"POST [^ ]*(/wp-json/|rest_route=(/|%2F))batch(/|%2F)v1[/?& ].*" [0-9]+ [^ ]+ "-"	-	look
CVE-2026-49772	The Events Calendar 6.15.12 to 6.16.2, SQL injection in the sort order	tec(/|%2F)v1(/|%2F)events(/|%2F)?[?&][^ ]*order(by)?=[^& ]*(\(|%28)
CVE-2026-49772	The Events Calendar 6.15.12 to 6.16.2, version check	/wp-content/plugins/the-events-calendar/readme\.txt	-	check
CVE-2026-8206	Kirki 6.0.0 to 6.0.6, version check	/wp-content/plugins/kirki/readme\.txt	-	check
CVE-2020-24186	wpDiscuz 7.0 to 7.0.4, file upload	admin-ajax\.php\?([^ ]*&)?action=wmuUploadFiles([& ]|$)
CVE-2020-10196	Popup Builder before 3.64.1, script planted in a popup	admin-ajax\.php\?([^ ]*&)?action=sgpb_autosave([& ]|$)
CVE-2023-5360	Royal Elementor Addons before 1.3.79, file upload	admin-ajax\.php\?([^ ]*&)?action=wpr_addons_upload_file([& ]|$)|/wp-content/uploads/wpr-addons/[^ ?]*\.php([/? ]|$)
CVE-2021-24284	Kaswara up to 3.0.1, file upload	admin-ajax\.php\?([^ ]*&)?action=uploadFontIcon([& ]|$)|/wp-content/uploads/kaswara/[^ ?]*\.php([/? ]|$)
CVE-2026-14229	Ele Custom Skin (ECS) before 4.3.8, drafts and private pages	admin-ajax\.php\?([^ ]*&)?action=ecsload([& ]|$)	-	look
SAP-web-shell	a web shell left on SAP NetWeaver, as after CVE-2025-31324	/irj/[^/? ]+\.jsp\?([^ ]*&)?(c|cmd)=
EOF
  # 1.6.0: what to say about the shapes added after 20 December. A web log holds the address of a request, not its body.
  famnote() {
    P="$BASE/en/vulnerabilities/"
    case "$1" in
      CVE-2026-63030) echo "The log does not show what was in the request, and WordPress answers such a request the same way when it is up to date, so this is worth a look, not proof. The block editor uses the same address but names your admin page as the referring page; those requests are left out. Update WordPress to 6.9.5, 7.0.2 or later. Our page: ${P}cve-2026-63030/" ;;
      CVE-2026-49772) echo "The request form is the one of the public exploit; on our website a visitor asked only for the plugin's version file (20 December). Update The Events Calendar to 6.16.3 or later. Our page: ${P}cve-2026-49772/" ;;
      CVE-2026-8206) echo "Two addresses asked our website for this file on 20 December. Update Kirki to 6.0.7 or later. Our page: ${P}cve-2026-8206/" ;;
      CVE-2020-24186) echo "A visitor of our website called this upload action on 20 December. An upload usually names the action inside the request, which a log does not show. Update wpDiscuz to 7.0.5 or later and look for PHP files in wp-content/uploads. Our page: ${P}cve-2020-24186/" ;;
      CVE-2020-10196) echo "A visitor of our website called this action on 20 December. Update Popup Builder and read the scripts in your popups. Our page: ${P}cve-2020-10196/" ;;
      CVE-2023-5360) echo "A visitor of our website looked for a PHP file of its own in this plugin's upload folder on 20 December; the action's name is from the public exploit. No PHP file belongs in that folder. Our page: ${P}cve-2023-5360/" ;;
      CVE-2021-24284) echo "A visitor of our website looked for a PHP file of its own in this plugin's upload folder on 20 December; the action's name is from the public exploit. Remove the plugin and every PHP file in that folder. Our page: ${P}cve-2021-24284/" ;;
      CVE-2026-14229) echo "A visitor of our website called this action on 20 December. That it is the one the CVE means is our reading, and the plugin itself can use it, so this is worth a look, not proof. Update to 4.3.8 or later. Our page: ${P}cve-2026-14229/" ;;
      SAP-web-shell) echo "One request asked such a page to repeat a word, which tests whether a shell is there (20 December). If this machine is an SAP server and one was answered with success, treat it as broken into. Our page: ${P}cve-2025-31324/" ;;
    esac
  }
  # These six stay with this scanner when the server's list names them too: its pattern for CVE-2026-63030 needs the
  # content of a request, which no web log holds, and the notes below say what each request means.
  awk -F '\t' '{print $2}' "$WORK/exploits" | sort -u | grep -v -x -E 'CVE-2026-63030|CVE-2026-49772|CVE-2020-24186|CVE-2020-10196|CVE-2023-5360|CVE-2021-24284' > "$WORK/srvcves" || true
  while IFS="$TAB" read -r id what pattern not mode; do
    [ "${mode:-}" = check ] || ! grep -q -x -F -e "$id" "$WORK/srvcves" || continue   # the server's list already covers it (section 7)
    grep -i -E -e "$pattern" "$WORK/web" 2>/dev/null > "$WORK/famhit"   # case-insensitive like section 7 and the Windows scanner
    if [ -n "${not:-}" ] && [ "$not" != "-" ]; then grep -v -i -E -e "$not" "$WORK/famhit" > "$WORK/famkeep"; mv "$WORK/famkeep" "$WORK/famhit"; fi
    total="$(count "$WORK/famhit")"
    [ "${total:-0}" -gt 0 ] 2>/dev/null || continue
    good="$(awk '$9 ~ /^2/' "$WORK/famhit" | wc -l | tr -d ' ')"
    if [ "${mode:-}" = "look2xx" ]; then
      [ "$good" -gt 0 ] || continue
      look "$id ($what): $good of $total requests in the log were answered with success. Atlassian lists requests to /setup/*.action in access logs as a possible sign of compromise; these pages are not needed for typical use of a Confluence that is already set up."
      more "If this machine runs Confluence 8.0.0 to 8.5.1, look for unexpected members of confluence-administrators, new user accounts and unknown plugins, and update. If it does not, the answer is your site's normal page and this is a false alarm. Our page: $BASE/en/vulnerabilities/cve-2023-22515/"
      continue
    fi
    note="$(famnote "$id")"
    if [ "${mode:-}" = check ]; then
      [ "$good" -gt 0 ] || continue   # the plugin is not here: nothing to do
      look "$id ($what): $good of $total requests for the plugin's version file in the log were answered with success. Scanners read it to pick sites to attack; on its own it is only a check."
      more "$note"; continue
    fi
    if [ "${mode:-}" = look ]; then
      look "$id ($what): $total requests in the log, $good answered with success."
      more "$note"; continue
    fi
    if [ "$good" -gt 0 ]; then
      warn "$id ($what): $total requests in the log, $good answered with success."
      more "If this machine runs it, check the version against the fix now. If it does not, the answer is your site's normal page and this is a false alarm."
    elif [ -n "$note" ]; then look "$id ($what): $total requests in the log, none answered with success."
    else look "$id ($what): $total requests in the log, none answered with success. Our decoys recorded the same requests."; fi
    [ -z "$note" ] || more "$note"
    [ "$id" = "CVE-2022-26134" ] && more "Our page: $BASE/en/vulnerabilities/cve-2022-26134/"
    [ "$id" = "CVE-2026-2589" ] && more "A success means the file was served: replace every AI, map and Turnstile key it held (section 9 reads the file if this machine has it) and update Greenshift to 12.8.4 or later. Our page: $BASE/en/vulnerabilities/cve-2026-2589/"
    if [ "$id" = "CVE-2026-142748" ]; then
      more "A success does not prove the code ran: the public check only adds a header named X-Marker, and servers answer 200 or 500 either way. On an IIS server install the December 2026 .NET Framework update and look for w3wp.exe starting cmd.exe. Our page: $BASE/en/vulnerabilities/cve-2026-142748/"
    fi
  done < "$WORK/webfam"
  # The NemesIIS kit (17 December): user agent nemesiis-kit, and code in the path that writes NEMESIIS-R, CE: and the
  # machine name into the answer and sets a header X-NemesIIS (the CVE-2026-142748 row above counts its path too).
  awk -F '"' 'tolower($6) ~ /nemesiis-kit/ || tolower($2) ~ /nemesiis/' "$WORK/web" > "$WORK/nkit"
  if [ -s "$WORK/nkit" ]; then
    good="$(awk '$9 ~ /^2/' "$WORK/nkit" | wc -l | tr -d ' ')"
    msg="$(count "$WORK/nkit") requests in the log carry marks of the NemesIIS kit (CVE-2026-142748): the user agent nemesiis-kit, or NEMESIIS-R and X-NemesIIS in the code sent in the path, as a kit sent them to our decoy on 17 December"
    if [ "$good" -gt 0 ]; then
      warn "$msg; $good answered with success."
      more "The code asks the server to write NEMESIIS-RCE: and its machine name into the answer and to set a header X-NemesIIS. On an IIS server a success means it may have run: install the December 2026 .NET Framework update, look for w3wp.exe starting cmd.exe and treat the server as broken into. On any other server the answer is its normal page. Our page: $BASE/en/vulnerabilities/cve-2026-142748/"
    else look "$msg; none answered with success."; more "The kit tries one .NET build folder after another (x86, then amd64). Our page: $BASE/en/vulnerabilities/cve-2026-142748/"; fi
  fi
  # 1.6.0: the cloud secret harvester (19 to 22 December): it reads .env and .git files and signs in with the secrets
  # hours later, from other addresses. Its names (W10Audit and Kestrel/2.0 since 1.7.1); Kestrel counts only after a Chrome string, as it sends it (a web
  # server and at least one company's crawler are called Kestrel too).
  awk -F '"' '{ n = "" } $6 ~ /compatible; PostureV3\/1\.0/ { n = "PostureV3/1.0" } $6 ~ /ArchiveResearch\/1\.0/ { n = "ArchiveResearch/1.0" }
    $6 ~ /W10Audit\/1\.0/ { n = "W10Audit/1.0" }
    $6 ~ /Chrome\/[0-9.]+ Safari\/[0-9.]+ Kestrel\/[12]\.0$/ { n = substr($6, length($6) - 10) }
    n != "" { split($1, a, " "); split($3, b, " "); c[n]++; if (!((n, a[1]) in s)) { s[n, a[1]] = 1; d[n]++ } if (b[1] ~ /^2/) g[n]++ }
    END { for (k in c) print k "\t" c[k] "\t" d[k] "\t" g[k] + 0 }' "$WORK/web" | sort > "$WORK/hvnames"
  while IFS="$TAB" read -r name n na good; do
    look "$n requests in the log carry the name $name, from $na addresses, $good answered with success. A tool on Google Cloud that collects exposed secrets sends this name."
    more "Anyone can write a name, so this is worth a look, not proof. If a .env, .git or settings file was among the answers, replace every secret in it now: the tool signs in with them from other addresses, 19 minutes to almost 6 days later. Paper: $HARV"
  done < "$WORK/hvnames"
  # Its git step: info/refs, HEAD, info/refs, HEAD for one repository within seconds, and nothing else. A server that
  # speaks only git's plain file protocol is asked this way; requests refused with 401 come first and are left out.
  N="$(awk '
    function sec(t,  a) { split(t, a, ":"); return a[2] * 3600 + a[3] * 60 + a[4] }
    $6 != "\"GET" || $9 == 401 || $0 !~ /"git\/[0-9]/ { next }
    { u = $7; sub(/\?.*/, "", u); ip = $1; day = substr($4, 1, 12); t = sec($4) }
    u ~ /\/info\/refs$/ { r = substr(u, 1, length(u) - 10)
      if (st[ip] == 2 && repo[ip] == r && d[ip] == day && t - t0[ip] <= 10) st[ip] = 3; else { st[ip] = 1; repo[ip] = r; d[ip] = day; t0[ip] = t }
      next }
    u ~ /\/HEAD$/ { r = substr(u, 1, length(u) - 5)
      if (repo[ip] == r && d[ip] == day && t - t0[ip] <= 10 && st[ip] == 1) { st[ip] = 2; next }
      if (repo[ip] == r && d[ip] == day && t - t0[ip] <= 10 && st[ip] == 3 && !(ip in hit)) { hit[ip] = 1; n++ }
      st[ip] = 0; next }
    { st[ip] = 0 } END { print n + 0 }' "$WORK/web")"
  [ "$N" -gt 0 ] && { look "$N addresses asked this git server for info/refs and HEAD of one repository, twice within 10 seconds, and took nothing else: the way the tool that collects exposed secrets tries a stolen git token."; more "Worth a look, not proof: a script of yours can do the same. If you do not know the address, withdraw the token it used. Paper: $HARV"; }
  # Its registry step: the list of all images first, then /v2/. Docker and other clients ask for /v2/ first.
  N="$(awk '
    function sec(t,  a) { split(t, a, ":"); return a[2] * 3600 + a[3] * 60 + a[4] }
    $7 !~ /^\/v2\// { next }
    { u = $7; sub(/\?.*/, "", u); ip = $1; day = substr($4, 1, 12); t = sec($4); near = (d[ip] == day && t - last[ip] <= 60) }
    u == "/v2/_catalog" && !near { c[ip] = 1; tc[ip] = t; last[ip] = t; d[ip] = day; next }
    u == "/v2/" && c[ip] && d[ip] == day && t - tc[ip] <= 10 && !(ip in hit) { hit[ip] = 1; n++ }
    { c[ip] = 0; last[ip] = t; d[ip] = day } END { print n + 0 }' "$WORK/web")"
  [ "$N" -gt 0 ] && { look "$N addresses asked this container registry for the list of all images (/v2/_catalog) and only then for /v2/: the order in which the tool that collects exposed secrets tries a stolen registry login. Docker asks for /v2/ first."; more "Worth a look, not proof. If you do not know the address, change the registry password and check which images hold secrets. Paper: $HARV"; }
  # 1.7.2: back doors other people planted in FreePBX and Asterisk web panels (30 and 31 December). Other names the same
  # scanner asked for, such as /admin/views/config.php, exist in ordinary installs and are not told.
  awk '{ u = $7; sub(/^https?:\/\/[^\/]*/, "", u); sub(/\?.*/, "", u) }
    u ~ /^\/(_asterisk|assets|recordings)\/graph\.php$|^\/(_asterisk|assets)\/phpversions\.php$/ { n++; if ($9 ~ /^2/) g++ }
    END { print n + 0, g + 0 }' "$WORK/web" > "$WORK/pbx"
  read -r N good < "$WORK/pbx"
  if [ "$good" -gt 0 ]; then
    warn "$good of $N requests for graph.php or phpversions.php in the folders _asterisk, assets or recordings were answered with success. We know of no FreePBX file by that name: on 30 and 31 December a scanner asked our decoy for these, back doors other people had planted on phone servers."
    more "If this machine runs FreePBX or Asterisk and the file is not yours, treat the machine as broken into and change the manager and all SIP passwords. If your site has a page of its own by this name, or answers every address with a normal page, this is a false alarm."
  elif [ "$N" -gt 0 ]; then
    info "$N requests in the log ask for graph.php or phpversions.php in the folders _asterisk, assets or recordings, none answered with success: a scanner looks for back doors other people planted on phone servers. We know of no FreePBX file by that name."
  fi
  # A njRAT client hello (fields split by |'|'|) sent to a web port: on our decoy on 19 December it came from a scanner
  # replaying a known sample's hello to find njRAT control panels, not from an infected machine.
  N="$(grep -c -F "ll|'|'|" "$WORK/web" 2>/dev/null || true)"
  [ "${N:-0}" -gt 0 ] 2>/dev/null && { info "$N lines in the log hold a njRAT client hello (fields split by |'|'|). A scanner sent the same hello to our decoy on 19 December to find njRAT control panels."; more "This web server is not one, so it answered with an error. If the addresses are inside your own network, the machine behind them may be infected with njRAT."; }
  # WordPress: many failed sign-ins (200) then one that worked (302) from the same address; plugin uploads; XML-RPC guessing.
  awk '$6 == "\"POST" && $7 ~ /^\/wp-login\.php/ { if ($9 == 200) f[$1]++; else if ($9 == 302 && f[$1] >= 10) print $1 "\t" f[$1] }' "$WORK/web" | sort -u > "$WORK/wpwin"
  while IFS="$TAB" read -r ip n; do
    warn "A WordPress sign-in SUCCEEDED from $ip after $n failed tries from the same address."
    more "Change the WordPress passwords, look at Users and Plugins for anything new, and turn on two-step sign-in."
  done < "$WORK/wpwin"
  N="$(awk '$6 == "\"POST" && $7 ~ /action=upload-plugin/ && $9 ~ /^[23]/' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && { look "$N plugin uploads through the WordPress admin page are in the log. On our decoy an attacker signed in with admin/admin and uploaded a plugin with a back door 19 seconds later."; more "Make sure every upload was yours; section 9 looks for that back door."; }
  # The dvrHelper / jkl bot (the Mirai fork that reads its servers from Ethereum names) asks its download server for its
  # target list with exactly GET /b2 HTTP/1.0 and no Host line (answered for the first time on 17 December).
  N="$(awk '$6 == "\"GET" && $7 == "/b2" && $8 == "HTTP/1.0\""' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && { look "$N requests for /b2 over HTTP/1.0 are in the log: exactly what the dvrHelper / jkl bot sends to its download server on port 80 to fetch its target list (a plain list of address blocks to scan)."; more "If this server never served such a list, the requests come from infected devices that take it for that server, or from a scan; the addresses in the log are the devices. Paper: $BASE/en/research/malware-analysis/mirai-fork-ethereum-names/"; }
  # The client that planted the admin-hiding plugin on our decoy names itself WP-Extra/<version>.
  N="$(grep -c -F '"WP-Extra/' "$WORK/web" 2>/dev/null || true)"
  [ "${N:-0}" -gt 0 ] 2>/dev/null && { look "$N requests in the log come from the user agent WP-Extra/, the client that planted the admin-hiding plugin on our decoy on 7 December."; more "Section 9 looks for the plugin; also list your users from the database and revoke application passwords you did not create."; }
  # The spider bot's flood module sends the user agent Spider-UA (reported by the HoneypotFind project).
  N="$(awk -F '"' '$6 == "Spider-UA"' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && look "$N requests in the log come from the user agent Spider-UA, which the spider bot's flood module sends (reported by the HoneypotFind project, github.com/ryzetv7505/HoneypotFind). Block the addresses or ask your host for flood protection."
  # ARTEX, the autonomous AI attack platform (paper of 9 December): user agents its code sends (artex-enrich/,
  # Mozilla/5.0 (spa-api-recon)) or a model picked during a run (ARTEX-recon/1.0), and made-up files named artex_probe_.
  awk -F '"' 'tolower($6) ~ /artex|spa-api-recon/ || $2 ~ /artex_probe/' "$WORK/web" > "$WORK/artex"
  if [ -s "$WORK/artex" ]; then
    look "$(count "$WORK/artex") requests from $(awk '{print $1}' "$WORK/artex" | sort -u | wc -l | tr -d ' ') addresses carry marks of ARTEX, the autonomous AI attack platform (a user agent naming artex or spa-api-recon, or a probe file artex_probe_). Anyone can type the name: our reading is an AI agent run, most likely ARTEX."
    more "On our decoy such a run took a .git folder, used the secrets in it and looked around after logging in. Check what those addresses were served (section 7) and change any secret they could read. Paper: $BASE/en/research/malware-analysis/artex-autonomous-ai-attack-platform/"
  fi
  N="$(awk '$6 == "\"POST" && $7 ~ /^\/wp-json\/wp\/v2\/users\/[0-9]+\/application-passwords/ && $9 ~ /^2/' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && look "$N application passwords were created through the REST API (POST /wp-json/wp/v2/users/<id>/application-passwords). The intruder on our decoy made one called auto-bootstrap; make sure each was yours."
  # The mahito kit's loaders and the HAXMANZ upload back door, used from outside.
  N="$(awk '$7 ~ /^\/wp-content\/plugins\/Rostol\// && $9 ~ /^2/' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && { warn "$N requests to wp-content/plugins/Rostol/ were answered with success: someone used the mahito kit's file manager on this site."; more "Their addresses are in the log next to those requests; the paper lists what each action does: $BASE/en/research/malware-analysis/mahito-wordpress-plugin-kit/"; }
  # (sixteen [0-9a-f] written out: mawk, the default awk on Debian and Ubuntu, has no {16})
  N="$(awk '$7 ~ /\.php\?k=[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f](&|$)/ && $9 ~ /^2/' "$WORK/web" | wc -l | tr -d ' ')"
  [ "$N" -gt 0 ] && look "$N successful requests call a PHP file with ?k= and a 16-digit key: how the HAXMANZ upload back door is used. Section 9 looks for the planted line."
  N="$(awk '$6 == "\"POST" && $7 ~ /^\/xmlrpc\.php/ {c[$1]++} END {for (k in c) if (c[k] >= 20) n++; print n + 0}' "$WORK/web")"
  [ "$N" -gt 0 ] && look "$N addresses sent 20 or more requests to xmlrpc.php: password guessing through XML-RPC, as on our decoy (27 addresses published posts there after guessing the password)."
  # A secret file served, then a sign-in from the same address: how stolen keys were used on our decoys within seconds.
  if [ -s "$WORK/accepted" ] && [ -s "$WORK/paths" ]; then
    awk -F '\t' '{print $2}' "$WORK/paths" > "$WORK/pathlist"
    awk 'NR == FNR {p[$1] = 1; next} { u = $7; sub(/\?.*/, "", u); if ((u in p) && $9 ~ /^2/) print $1 }' "$WORK/pathlist" "$WORK/web" | sort -u > "$WORK/secretips"
    awk 'NR == FNR {s[$1] = 1; next} ($1 in s) {print $1 " " $2}' "$WORK/secretips" "$WORK/accepted" | sort -u | while read -r ip user; do
      warn "$ip was served a secret file by this web server and also signed in over SSH as '$user'. On our decoys stolen keys were used within seconds this way."
      more "Change every password and key in the files that address read, and review what the account did."
    done
  fi
fi
# Databases and Redis: the ransom note, guessing, the rogue-server module.
: > "$WORK/dblogs"
for f in /var/log/mysql/*.log /var/log/mysql/*.err /var/log/mysqld.log /var/log/mariadb/*.log /var/lib/mysql/*.err /usr/local/var/mysql/*.err /opt/homebrew/var/mysql/*.err \
         /var/log/postgresql/*.log /var/lib/pgsql/data/log/*.log /var/lib/pgsql/*/data/log/*.log \
         /var/lib/mysql/*.log /var/lib/postgresql/data/log/*.log /var/lib/postgresql/*/main/log/*.log; do [ -r "$f" ] && echo "$f" >> "$WORK/dblogs"; done
# 1.6.0: the cloud secret harvester's statements on PostgreSQL and MySQL (20 to 22 December): a list of all tables with
# LIMIT 400 (second form LIMIT 150), then rows of tables named api_keys and payments. Only a log that holds statements
# shows them (log_statement in PostgreSQL, the general log in MySQL). No statement or table name is copied into the report.
HVLIST="select table_schema, table_name from information_schema\.tables where (table_type ?= ?'base table' and )?table_schema not in \([^)]*\) limit (400|150)([^0-9]|\$)"
# 1.7.1, its form of 25 December: LIMIT 100, then LIMIT 30 on tables named users, payments, api_keys and sessions. Many
# programs send LIMIT 100, so only the list followed by at least two of those tables counts.
HVLIST2="select table_schema, table_name from information_schema\.tables where table_schema not in \([^)]*\) limit 100([^0-9]|\$)"
HVROWS="select \* from [^ ]*(api_keys|payments)[^ ]* limit (25|15)([^0-9]|\$)"
while IFS= read -r f; do
  grep -q -F 'RECOVER_YOUR_DATA' "$f" 2>/dev/null && warn "$f mentions RECOVER_YOUR_DATA, the database the MySQL ransom bot creates for its note before it drops your tables."
  N="$(grep -c -E "Access denied for user|password authentication failed for user" "$f" 2>/dev/null || true)"
  [ "${N:-0}" -ge 20 ] 2>/dev/null && look "$f has $N failed database sign-ins. The ransom bot on our decoy guessed the root password first (empty or weak)."
  N="$(grep -c -i -E -e "$HVLIST" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    R="$(grep -c -i -E -e "$HVROWS" "$f" 2>/dev/null || true)"
    if [ "${R:-0}" -gt 0 ] 2>/dev/null; then
      warn "$f holds $N statements that list all tables with LIMIT 400 or LIMIT 150, and $R that read rows of tables named api_keys or payments: the statements of the tool that collects exposed secrets, after it signed in with a password from a file."
      more "Unless a program of yours sends exactly these, change every database password and every key in those tables, and close the database to the internet. Paper: $HARV"
    else
      look "$f holds $N statements that list all tables with LIMIT 400 or LIMIT 150, worded as the tool that collects exposed secrets sends them after signing in with a password from a file."
      more "Worth a look, not proof: a program of yours can send the same. Check which address signed in just before. Paper: $HARV"
    fi
  fi
  if grep -q -i -E -e "$HVLIST2" "$f" 2>/dev/null; then
    N="$(awk '{ l = tolower($0) }
      l ~ /select table_schema, table_name from information_schema\.tables where table_schema not in \([^)]*\) limit 100([^0-9]|$)/ { at = NR; split("", s); k = 0; next }
      l ~ /from information_schema\.tables/ { at = 0 }   # another list of tables: another program
      at && NR - at <= 200 && match(l, /select \* from ([^ ]*\.)?["`]?(users|payments|api_keys|sessions)["`]? limit 30([^0-9]|$)/) {
        t = substr(l, RSTART, RLENGTH); sub(/["`]? limit 30.*/, "", t); sub(/.*[ ."`]/, "", t)
        if (!(t in s)) { s[t] = 1; if (++k == 2) { c++; at = 0 } } }
      END { print c + 0 }' "$f" 2>/dev/null)"
    [ "${N:-0}" -gt 0 ] 2>/dev/null && { warn "$f shows $N times a list of all tables with LIMIT 100, followed by LIMIT 30 on two or more tables named users, payments, api_keys or sessions: the statements the tool that collects exposed secrets has sent since 25 December, after it signed in with a password from a file."; more "Unless a program of yours sends exactly these, change every database password and every key in those tables, and close the database to the internet. Paper: $HARV"; }
  fi
  # 1.7.2: whole tables copied out of PostgreSQL after a guessed or stolen sign-in (31 December). The names are compared here
  # to count the tables and are not copied into the report.
  if grep -q -i -F 'limit 50001)' "$f" 2>/dev/null; then
    awk '{ l = tolower($0); gsub(/""/, "\"", l) }
      match(l, /copy \(select \* from .* limit 50001\) to stdout with csv header/) {
        t = substr(l, RSTART + 20, RLENGTH - 20); n++
        if (match(t, /^("[^"]*"|[^ ."]+)(\.("[^"]*"|[^ ."]+))*/)) t = substr(t, 1, RLENGTH)
        gsub(/"/, "", t); if (!(t in s)) { s[t] = 1; k++ } }
      END { print n + 0, k + 0 }' "$f" > "$WORK/copyout" 2>/dev/null
    read -r N R < "$WORK/copyout"
    if [ "${R:-0}" -ge 2 ]; then
      warn "$f holds $N statements that copy $R different tables out with exactly LIMIT 50001 (COPY (SELECT * ...) TO STDOUT WITH CSV HEADER): what a visitor sent to our decoy on 31 December, after signing in with a guessed or stolen password."
      more "Unless a program of yours sends exactly these, treat what was in those tables as copied. Change every database password and every secret kept in them, check which address signed in just before, and close the database to the internet."
    elif [ "${N:-0}" -gt 0 ]; then
      look "$f holds $N statements that copy a table out with exactly LIMIT 50001 (COPY (SELECT * ...) TO STDOUT WITH CSV HEADER): what a visitor sent to our decoy on 31 December, after signing in with a guessed or stolen password."
      more "Worth a look, not proof: a program of yours can send the same. Check which address signed in just before; if you do not know it, treat the table as copied, change the database passwords and close the database to the internet."
    fi
  fi
  # 1.7.5: a command run through COPY ... FROM PROGRAM (1 January). It came in base64, so the address and the folder of its
  # download server are looked for plain and in the three forms base64 can give them. No command is copied into the report.
  if grep -a -i -E 'copy .* from program' "$f" > "$WORK/copyprog" 2>/dev/null; then
    N="$(grep -c -E '175\.119\.7\.220([^0-9]|$)|:81/js/(curl\.txt|wget\.txt|pg22\.sh)|MTc1LjExOS43LjIyMDo4MS9qcy|E3NS4xMTkuNy4yMjA6ODEvanMv|xNzUuMTE5LjcuMjIwOjgxL2pzL' "$WORK/copyprog" || true)"
    if [ "${N:-0}" -gt 0 ]; then
      warn "$f holds $N statements that run a command through COPY ... FROM PROGRAM and download from 175.119.7.220 on port 81 (/js/curl.txt, /js/wget.txt or /js/pg22.sh): an attack on PostgreSQL of 1 January, sent after signing in with a guessed password."
    else
      N="$(grep -c -i -E 'from program .*base64 +(-d|-D|--decode) *[|] *(/bin/|/usr/bin/)?(ba|da)?sh' "$WORK/copyprog" || true)"
      [ "${N:-0}" -gt 0 ] && warn "$f holds $N statements that hand a command hidden in base64 to a shell through COPY ... FROM PROGRAM, as an attack on PostgreSQL of 1 January does."
    fi
    [ "${N:-0}" -gt 0 ] && more "If the statement was carried out, its command ran as the database's user: look at that user's processes and timer entries. The script first stops the programs of the Kinsing miner (kinsing, kdevtmpfsi), then fetches its own. Change the database passwords, close the database to the internet, and take superuser rights from accounts that do not need them."
  fi
done < "$WORK/dblogs"
for d in /var/lib/mysql /var/lib/mariadb /usr/local/var/mysql /opt/homebrew/var/mysql; do
  [ -d "$d" ] || continue
  if [ -r "$d" ] && [ -x "$d" ]; then
    find "$d" -maxdepth 1 -iname 'recover_your_data*' 2>/dev/null | head -n 3 | while IFS= read -r f; do
      warn "$f exists: the MySQL ransom bot creates this database for its note, then drops your tables and databases. Nobody receives a copy of the data."
      more "Do not pay. Restore from a backup, set a strong root password and bind MySQL to 127.0.0.1."
    done
  else skip "The MySQL data folder $d cannot be read without administrator rights."; fi
done
for f in /var/log/redis/*.log /usr/local/var/log/redis.log /opt/homebrew/var/log/redis.log; do
  [ -r "$f" ] || continue
  grep -q -E "Module '[^']*' loaded from (/tmp|/var/tmp|/dev/shm)" "$f" && warn "$f shows Redis loading a module from a temporary folder: the rogue-server attack we recorded on 5 December (exp.so)."
  grep -oE '(MASTER|master|REPLICAOF|SLAVE OF|replica of)[^0-9]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' "$f" 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' | sort -u \
    | grep -v -E '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | head -n 5 | while read -r m; do
      warn "$f shows Redis following a server on the internet, $m. Attackers on our decoy made Redis do this to load their module (SLAVEOF, then system.exec)."
    done
  # 1.6.0: the cloud secret harvester's nine searches, in this order. Redis writes no commands to its own log, so this
  # shows only where the output of MONITOR or a proxy's log is kept here.
  N="$(awk 'BEGIN { m = split("secret token key pass env aws stripe oauth config", w, " "); i = 0 }
    { l = tolower($0); gsub(/"/, "", l); if (l !~ /scan 0 match \*[a-z]+\* count 200/) next
      sub(/.*scan 0 match \*/, "", l); sub(/\*.*/, "", l)
      if (l == w[i + 1]) { i++; if (i == m) { c++; i = 0 } } else i = (l == w[1]) ? 1 : 0 }
    END { print c + 0 }' "$f" 2>/dev/null)"
  [ "${N:-0}" -gt 0 ] 2>/dev/null && { look "$f shows nine SCAN searches in a fixed order (secret, token, key, pass, env, aws, stripe, oauth, config), $N times: how the tool that collects exposed secrets looks through a Redis it signed in to."; more "If that was not yours, change the Redis password and every secret stored in it, and close Redis to the internet. Paper: $HARV"; }
  # 1.7.1, its form of 25 December: databases 0 to 3, each searched with SCAN 0 COUNT 100, then INFO keyspace, from one
  # client. What it reads in between is passed over.
  N="$(awk '{ l = tolower($0); gsub(/"/, "", l); sub(/[ \r]+$/, "", l) }
    l !~ /(select [0-9]+|scan 0 count 100|info keyspace)$/ { next }
    { k = ""; if (match(l, /\[[0-9]+ [^]]*\]/)) { k = substr(l, RSTART, RLENGTH); sub(/^\[[0-9]+ /, "", k) } }
    l ~ /info keyspace$/ { if (st[k] == 8) c++; st[k] = 0; next }
    l ~ /scan 0 count 100$/ { st[k] = (st[k] % 2 == 1) ? st[k] + 1 : 0; next }
    { sub(/.*select /, "", l); st[k] = (l == "0") ? 1 : (st[k] > 0 && st[k] == 2 * l && l <= 3) ? st[k] + 1 : 0 }
    END { print c + 0 }' "$f" 2>/dev/null)"
  [ "${N:-0}" -gt 0 ] 2>/dev/null && { look "$f shows one client going through Redis databases 0, 1, 2 and 3 with SCAN 0 COUNT 100 and then asking INFO keyspace, $N times: how the tool that collects exposed secrets has read a Redis since 25 December."; more "If that was not yours, change the Redis password and every secret stored in it, and close Redis to the internet. Paper: $HARV"; }
done
: > "$WORK/vnclogs"
for f in /root/.vnc/*.log /home/*/.vnc/*.log "$HOME/.vnc/"*.log /var/log/x11vnc*.log /var/log/vncserver*.log; do [ -r "$f" ] && echo "$f" >> "$WORK/vnclogs"; done
while IFS= read -r f; do
  N="$(grep -c -i -E 'authentication fail|auth(entication)? failed|too many security failures' "$f" 2>/dev/null || true)"
  [ "${N:-0}" -ge 20 ] 2>/dev/null && look "$f has $N failed VNC sign-ins. A fleet guessed VNC passwords about a million times in 30 hours on our decoy."
done < "$WORK/vnclogs"
# ActiveMQ: CVE-2023-46604 makes the broker build ClassPathXmlApplicationContext from a web address. On our decoys the
# spider bot's exploit named poc.xml on port 48180.
for f in /opt/activemq/data/activemq.log /opt/apache-activemq*/data/activemq.log /opt/activemq*/data/activemq.log /var/log/activemq/*.log \
         /var/lib/activemq/*/data/activemq.log /usr/share/activemq/data/activemq.log /usr/local/var/log/activemq.log /opt/homebrew/var/log/activemq.log; do
  [ -r "$f" ] || continue
  grep -q -F 'ClassPathXmlApplicationContext' "$f" 2>/dev/null || continue
  if grep -F 'ClassPathXmlApplicationContext' "$f" 2>/dev/null | grep -q -E 'https?://'; then
    warn "$f shows the broker asked to load ClassPathXmlApplicationContext from a web address: the ActiveMQ exploit CVE-2023-46604."
    grep -q -E ':48180/|/poc\.xml' "$f" && more "The log names port 48180 or poc.xml, as the spider bot's ActiveMQ exploit did on our decoys."
    more "Update ActiveMQ to 5.15.16, 5.16.7, 5.17.6, 5.18.3 or later for your line, keep ports 61616 and 61613 off the internet, and treat the machine as broken into until you know what the file did."
  else
    look "$f mentions ClassPathXmlApplicationContext. The ActiveMQ exploit CVE-2023-46604 shows up this way; read the lines around it."
  fi
done
# The Go SSH brute forcer of 19 December (12,381 root sign-in tries on our decoy from one address): client SSH-2.0-Go, client
# fingerprint (HASSH) 01ca35584ad5a1b66cf6a9846b5b2821. sshd logs neither; Suricata (hassh on) and Zeek (with HASSH) do.
GOHASSH=01ca35584ad5a1b66cf6a9846b5b2821
# 1.6.1: the password guesser of 23 and 24 December: one program, 20 addresses, four root passwords a session, a different
# OpenSSH version claimed each time. A real OpenSSH changes its fingerprint between old and new versions; this one does not.
# 1.7.2: from 26 to 28 December, from four addresses, a program with the same fingerprint ran numbered checks after signing in.
ROTHASSH=f02b0c4629050efa53687c1acd216b58
: > "$WORK/netlogs"; : > "$WORK/syslogs"
for d in /opt/zeek/logs/current /usr/local/zeek/logs/current /var/log/zeek/current /nsm/zeek/logs/current; do
  for f in "$d/ssh.log" "$d/dns.log" "$d/http.log" "$d/conn.log"; do [ -r "$f" ] && echo "$f" >> "$WORK/netlogs"; done
done
for f in /var/log/suricata/eve.json /var/log/suricata/eve.json.1 /home/cowrie/cowrie/var/log/cowrie/cowrie.json /opt/cowrie/var/log/cowrie/cowrie.json; do
  [ -r "$f" ] && echo "$f" >> "$WORK/netlogs"
done
for f in /var/log/syslog /var/log/syslog.1 /var/log/messages /var/log/messages.1 /var/log/daemon.log /var/log/kern.log /var/log/ufw.log /var/log/pihole.log /var/log/pihole/pihole.log \
         /var/log/dnsmasq.log /var/log/named/*.log /var/log/bind/*.log /var/log/unbound/*.log /var/log/snort/alert /var/log/snort/*.txt /var/log/suricata/fast.log; do
  [ -f "$f" ] && [ -r "$f" ] && echo "$f" >> "$WORK/syslogs"
done
while IFS= read -r f; do
  N="$(grep -c -F "$GOHASSH" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    look "$f has $N SSH connections with the client fingerprint (HASSH) $GOHASSH: the Go brute forcer (client SSH-2.0-Go) that tried to sign in as root 12,381 times on our decoy on 19 December."
    more "Other programs built on the same Go SSH library can share this fingerprint, so it is worth a look, not proof. Check whether those addresses signed in (above) and use keys instead of passwords for root."
  fi
  N="$(grep -c -F "$ROTHASSH" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    # the versions the client claimed: Suricata keeps them in "client", Zeek in the column client (or "client":"..." in JSON)
    V="$(awk -v h="$ROTHASSH" -F '\t' '
      $1 == "#fields" { for (i = 2; i <= NF; i++) if ($i == "client") c = i - 1; next }
      index($0, h) { v = ""
        if (c && NF > 3) v = $c
        else if ((i = index($0, "\"client\":"))) { v = substr($0, i); if ((j = index(v, "\"server\":"))) v = substr(v, 1, j - 1) }
        if (match(v, /OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?/)) print substr(v, RSTART, RLENGTH) }' "$f" 2>/dev/null | sort -u | wc -l | tr -d ' ')"
    look "$f has $N SSH connections with the client fingerprint (HASSH) $ROTHASSH. Two visitors of our decoy had it in December: a password guesser, and a program that signs in and runs 29 numbered checks to tell a real server from a decoy. Many other programs have it too."
    [ "${V:-0}" -lt 2 ] || more "Here the same fingerprint claims to be $V different versions of OpenSSH, as those two do. A real OpenSSH does not."
    more "The second one belongs to the Outlaw botnet (mdrfckr). The fingerprint names an SSH library and its settings, not one tool: do not block on it alone. Check whether those addresses signed in (above) and use keys instead of passwords for root. Paper: $BASE/en/research/malware-analysis/ssh-honeypot-detector/"
  fi
done < "$WORK/netlogs"
# 1.7.5: the client of that password group: SSH-2.0-OpenSSH_7.4 with the fingerprint below. It is also the ordinary client of
# CentOS 7, so it counts only together with a password sign-in that worked: in the same Cowrie session, or, because neither
# Zeek nor Suricata says how somebody signed in, from the same public address in this machine's own sign-in log.
PWHASSH=acaa53e0a7d7ac7d1255103f37901306
PWHSAY="Many other programs have this fingerprint too: it is the normal client of CentOS 7 and Red Hat 7, so do not block on it. A group that finds and re-checks SSH passwords uses it as well, signs in and sends no command. If you do not know the sign-in, change that password and use keys. Paper: $PWCHECK"
awk '$3 == "password" {a = $1; sub(/^::ffff:/, "", a); print a}' "$WORK/accepted" | sort -u | pubonly > "$WORK/pwok"
while IFS= read -r f; do
  grep -a -F "$PWHASSH" "$f" > "$WORK/pwlines" 2>/dev/null || continue
  case "$f" in
    */cowrie.json)
      grep -a -E "$PWHASSH|\"cowrie\.login\.success\"" "$f" 2>/dev/null | awk -v h="$PWHASSH" '
        function val(k) { return match($0, "\"" k "\": ?\"[^\"]*\"") ? substr($0, RSTART, RLENGTH) : "" }
        { s = val("session"); if (s == "") next }
        index($0, "\"cowrie.login.success\"") { if ($0 ~ /"password": ?"/) { a = val("src_ip"); sub(/"$/, "", a); sub(/.*"/, "", a); ok[s] = a }; next }
        { seen[s] = 1 }
        END { for (s in ok) if (s in seen) print ok[s] }' | sort -u | pubonly > "$WORK/pwhits"
      [ -s "$WORK/pwhits" ] || continue
      look "$f shows password sign-ins that worked from $(count "$WORK/pwhits") public addresses with the SSH client fingerprint (HASSH) $PWHASSH."
      more "$PWHSAY This log belongs to a honeypot, so nobody signed in to this machine itself." ;;
    *)
      awk -F '\t' '
        $1 == "#fields" { for (i = 2; i <= NF; i++) if ($i == "id.orig_h") c = i - 1; next }
        /^[ \t]*[{]/ { if (match($0, /"(src_ip|id\.orig_h)": ?"[^"]*"/)) { a = substr($0, RSTART, RLENGTH); sub(/"$/, "", a); sub(/.*"/, "", a); print a }; next }
        NF > 5 { print $(c ? c : 3) }' "$WORK/pwlines" | sort -u | grep -F -x -f "$WORK/pwok" > "$WORK/pwhits" 2>/dev/null
      [ -s "$WORK/pwhits" ] || continue
      look "$f shows the SSH client fingerprint (HASSH) $PWHASSH from $(count "$WORK/pwhits") public addresses that also signed in to this machine with a password ($(head -n 5 "$WORK/pwhits" | awk -F. '{printf "%s%s", (NR > 1 ? ", " : ""), (NF == 4 ? $1 "." $2 ".x.x" : "an IPv6 address")}'))."
      more "$PWHSAY" ;;
  esac
done < "$WORK/netlogs"
# 1.7.2: the check for CVE-2026-93616 on Check Point management servers (29 December, TCP 19009), in web server, proxy and
# sensor logs. Requests from inside the network are left out: Check Point's own machines may use the same address.
for f in /var/log/squid/access.log /var/log/squid/access.log.1 /var/log/squid3/access.log /var/log/haproxy.log /var/log/haproxy.log.1; do [ -f "$f" ] && [ -r "$f" ] && echo "$f"; done > "$WORK/proxylogs"
cat "$WORK/weblogs" "$WORK/proxylogs" "$WORK/netlogs" | sort -u | while IFS= read -r f; do
  grep -q -a -i 'cpmws.*upgradesvcremote' "$f" 2>/dev/null || continue
  grep -a -i -E '^#fields|cpmws.*upgradesvcremote' "$f" 2>/dev/null | awk '
    function pub(a,  p) {   # an address outside the private, shared (100.64 to 100.127) and local ranges
      sub(/^::[fF][fF][fF][fF]:/, "", a)
      if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { split(a, p, "."); return !(p[1] == 10 || p[1] == 127 || p[1] == 0 || (p[1] == 169 && p[2] == 254) || (p[1] == 192 && p[2] == 168) || (p[1] == 172 && p[2] >= 16 && p[2] <= 31) || (p[1] == 100 && p[2] >= 64 && p[2] <= 127)) }
      return a ~ /:.*:/ && tolower(a) !~ /^(f[cd]|fe[89ab]|::1$|::$)/ }
    function val(k,  v) {   # the value of a JSON key
      if (!match($0, "\"" k "\": ?\\[?\"?")) return ""
      v = substr($0, RSTART + RLENGTH); if (substr($0, RSTART + RLENGTH - 1, 1) == "\"") sub(/".*/, "", v); else sub(/[],}].*/, "", v); return v }
    /^#fields/ { m = split($0, c, "\t"); for (i = 2; i <= m; i++) col[c[i]] = i - 1; zeek = 1; next }
    { ip = ""; u = ""; a = ""; st = "" }
    /^[ \t]*[{]/ {
      gsub(/\\\//, "/"); if ($0 ~ /"event_type": ?"/ && $0 !~ /"event_type": ?"http"/) next
      ip = val("src_ip"); if (ip == "") ip = val("id\\.orig_h"); if (ip == "") ip = val("client_ip"); if (ip == "") ip = val("remote_ip")
      u = val("url"); if (u == "") u = val("uri")
      a = val("http_user_agent"); if (a == "") a = val("user_agent"); if (a == "") a = val("User-Agent")
      st = val("status"); if (st == "") st = val("status_code") }
    u == "" && zeek { split($0, t, "\t"); ip = t[col["id.orig_h"]]; u = t[col["uri"]]; a = t[col["user_agent"]]; st = t[col["status_code"]] }
    u == "" && $4 ~ /^[A-Z_]+\/[0-9][0-9][0-9]$/ { ip = $3; u = $7; st = $4; sub(/.*\//, "", st) }   # Squid
    u == "" && match($0, /"[A-Z]+ [^ "]+/) {
      u = substr($0, RSTART, RLENGTH); sub(/^[^ ]* /, "", u); rest = substr($0, RSTART + RLENGTH); split($0, q, "\""); a = q[6]
      if (match(rest, /^[^"]*" [0-9][0-9][0-9] /)) st = substr(rest, RLENGTH - 3, 3)
      else if (match($0, / [0-9+-]+(\/[0-9+-]+)+ [1-5][0-9][0-9] /)) st = substr($0, RSTART + RLENGTH - 4, 3)   # HAProxy
      if ($1 ~ /^[0-9a-fA-F:]*:[0-9a-fA-F:.]*$/) ip = $1
      for (i = 1; i <= 8 && ip == ""; i++) { v = $i; sub(/:[0-9]+$/, "", v); if (v ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) ip = v } }
    { u = tolower(u); sub(/^https?:\/\/[^\/]*/, "", u) }
    u !~ /^\/cpmws\/upgradesvcremote([\/?]|$)/ || !pub(ip) { next }
    { n++; if (!(ip in s)) { s[ip] = 1; d++ }; ok = (st ~ /^2/); g += ok }
    (" " tolower(a) " ") ~ /[^a-z0-9.](scanp\/1\.0|hv-cpm-chain)[^a-z0-9.]/ { k++; gk += ok }
    END { print n + 0, d + 0, g + 0, k + 0, gk + 0 }' > "$WORK/cpm" 2>/dev/null
  read -r N na good marks gm < "$WORK/cpm"
  [ "${N:-0}" -gt 0 ] 2>/dev/null || continue
  msg="$f shows $N requests for /cpmws/UpgradeSvcRemote from $na public addresses, $good answered with success: a check for CVE-2026-93616 on Check Point management servers."
  [ "$marks" = 0 ] || msg="$msg $marks of them carry the name scanp/1.0 or hv-cpm-chain, as the check that reached our decoy on 29 December did."
  if [ "$gm" -gt 0 ]; then warn "$msg"; else look "$msg"; fi
  more "The request only tests whether the server is patched; it does not show a break-in. If this is, or protects, a Check Point management server, read the vendor's advisory sk1000171 and install a fixed version: R81.10 Take 192, R81.20 Take 170, R82 Take 127, R82.10 Take 45 (R80 and R81 get no fix). The flaw has been exploited since July 2026: close TCP port 19009 to the internet. On any other server there is nothing to update. Our page: $BASE/en/vulnerabilities/cve-2026-93616/"
done
# 1.7.2: sign-ins to Asterisk's manager (AMI) from public addresses. On 29 December a visitor who had guessed a manager login
# on our decoy asked for sip.conf, the file with every phone's password. One sign-in can stand in all three logs.
: > "$WORK/astlogs"
for d in /var/log/asterisk /usr/local/var/log/asterisk /opt/homebrew/var/log/asterisk; do
  [ -d "$d" ] || continue
  { [ -r "$d" ] && [ -x "$d" ]; } || { skip "Asterisk's logs in $d cannot be read without administrator rights."; continue; }
  for f in "$d"/messages* "$d"/full* "$d"/security*; do
    case "$f" in *.gz|*.bz2|*.xz|*.zst) continue ;; esac
    [ -f "$f" ] && [ -r "$f" ] && echo "$f" >> "$WORK/astlogs"
  done
done
while IFS= read -r f; do
  awk 'match($0, /Manager \047[^\047]*\047 logged on from [^ ]+/) { a = substr($0, RSTART, RLENGTH); sub(/.* /, "", a); print a; next }
    /SecurityEvent="SuccessfulAuth"/ && /Service="AMI"/ && match($0, /RemoteAddress="[^"]*"/) { split(substr($0, RSTART, RLENGTH), p, "/"); print p[3] }' "$f" 2>/dev/null
done < "$WORK/astlogs" | tr -d '[]' | sed 's/^::ffff://' | grep -E '^[0-9]+(\.[0-9]+){3}$|^[0-9a-fA-F]*:[0-9a-fA-F:]+$' \
  | grep -v -i -E '^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|^f[cd]|^fe[89ab]|^::1?$' | sort -u > "$WORK/astips"
if [ -s "$WORK/astips" ]; then
  N="$(count "$WORK/astips")"
  look "Asterisk's logs show manager sign-ins (TCP 5038) from $N public addresses: $(head -n 5 "$WORK/astips" | awk '{printf "%s%s", (NR > 1 ? ", " : ""), $1}')$([ "$N" -le 5 ] || echo ' and others')."
  more "On 29 December a visitor who had guessed a manager login on our decoy asked for /etc/asterisk/sip.conf, the file with every phone's password. If you do not know these addresses, change the manager password and all SIP passwords, look for calls you did not make, and close TCP port 5038 to the internet."
fi
# 1.6.1: what a network sensor, a firewall or a DNS server on this machine recorded about the bot, for any device behind it.
CAMRX='mount +-[^"]{0,80}185\.81\.115\.158:|umount +-f +b *;.{0,40}mount +-'
CZNAME='(yummycandybar|rudolphrescueshop|cozykoala)(\.|\(2\))st([^a-z0-9]|$)'
# 1.7.0: the seven names of the build for video recorders, and KATARU's one name, which it asks without a label in front.
CZREC='(cottoncandybox(\.|\(2\))ch|woofwoofimapuppy(\.|\(2\))st|catmeowcat(\.|\(2\))st|dogwofwof(\.|\(2\))st|ihatecats(\.|\(2\))ch|ihatekitty(\.|\(3\))com|makka(\.|\(2\))ax)([^a-z0-9-]|$)'
KTNAME='(^|[^a-z0-9-])drisneycdn(\.|\(3\))com([^a-z0-9-]|$)'
cat "$WORK/netlogs" "$WORK/syslogs" | sort -u > "$WORK/alllogs"
flows() {  # address -> connections to it that started here or on the network behind, in the lines kept from the log
  grep -F -e "$1" "$f" 2>/dev/null | awk -F '\t' -v ip="$1" -v e="$(printf '%s' "$1" | sed 's/\./[.]/g')" '
    /"event_type": ?"/ { if ($0 ~ /"event_type": ?"(flow|http|tls|ssh|ftp|tftp|nfs)"/ && $0 ~ ("\"dest_ip\": ?\"" e "\"")) n++; next }
    $0 ~ ("\"id\\.resp_h\": ?\"" e "\"") { n++; next }
    NF > 5 && $5 == ip { n++; next }
    $0 ~ ("(^| )DST=" e "( |$)") { n++ }
    END { print n + 0 }'
}
while IFS= read -r log; do
  # one pass over the log, which can be large; everything below reads only the lines it left
  # (1.7.5: with the addresses of the Outlaw botnet's public control list and KATARU's download paths)
  f="$WORK/netlines"
  grep -a -i -E 'yummycandybar|rudolphrescueshop|cozykoala|cottoncandybox|woofwoofimapuppy|catmeowcat|dogwofwof|ihatecats|ihatekitty|makka[.(]|drisneycdn|/dlr\.|/arm[57]|umount +-f +b|'"$(awk -F '\t' '$1 !~ /[a-z]/ {gsub(/\./, "[.]", $1); printf "%s%s", s, $1; s = "|"}' "$WORK/named" "$WORK/memo")" "$log" > "$f" 2>/dev/null || continue
  grep -i -E -e "$CZNAME" "$f" 2>/dev/null > "$WORK/czhits"
  if [ -s "$WORK/czhits" ]; then
    N="$(grep -c -i -E -e "[a-z0-9-](\.|\([0-9]+\))$CZNAME" "$WORK/czhits" || true)"
    if [ "${N:-0}" -gt 0 ]; then
      warn "$log has $N lines in which a device asks for a name under yummycandybar.st, rudolphrescueshop.st or cozykoala.st: the cozykoala bot finds its servers this way, with a new random label in front each time."
      more "The device that asked (its address is on the same lines) is probably infected. Block the whole domains, not single names; turn Telnet off on the device and restart it. Paper: $COZY"
    else
      look "$log names yummycandybar.st, rudolphrescueshop.st or cozykoala.st in $(count "$WORK/czhits") lines, without a label in front. The cozykoala bot always puts one there, so this can be a person or a block list."
    fi
  fi
  grep -i -E -e "(^|[^a-z0-9-])$CZREC" "$f" 2>/dev/null > "$WORK/czhits"
  if [ -s "$WORK/czhits" ]; then
    N="$(grep -c -i -E -e "[a-z0-9-](\.|\([0-9]+\))$CZREC" "$WORK/czhits" || true)"
    if [ "${N:-0}" -gt 0 ]; then
      warn "$log has $N lines in which a device asks for one of the seven names of the cozykoala build for video recorders (cottoncandybox.ch, woofwoofimapuppy.st, catmeowcat.st, dogwofwof.st, ihatecats.ch, ihatekitty.com, makka.ax), with a random label in front."
      more "The device that asked (its address is on the same lines) is probably an infected video recorder. Block the whole domains, close TCP port 34567 to the internet and restart the device. Paper: $COZY"
    else
      look "$log names one of the seven names of the cozykoala build for video recorders in $(count "$WORK/czhits") lines, without a label in front. The bot always puts one there, so this can be a person or a block list."
    fi
  fi
  N="$(grep -c -i -E -e "$KTNAME" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    warn "$log has $N lines in which a device asks for drisneycdn.com, the name the KATARU bot finds its control server by."
    more "Blocking the name in your DNS server is not enough: the bot then asks public DNS servers, also over encrypted DNS, and at last calls 72.56.52.9. Block the addresses too. Paper: $KATARU"
  fi
  # A connection that started here or on the network behind: Suricata's flow records, Zeek's connection log, a firewall's DST=.
  while IFS="$TAB" read -r v note; do
    case "$v" in *[a-z]*) continue ;; esac
    N="$(flows "$v")"
    [ "${N:-0}" -gt 0 ] 2>/dev/null || continue
    warn "$log shows $N connections to $v, $note."
    more "Find the device by the source address on the same lines and disconnect it from the network."
  done < "$WORK/named"
  while IFS= read -r v; do
    N="$(flows "$v")"
    [ "${N:-0}" -gt 0 ] 2>/dev/null || continue
    look "$log shows $N connections to $v, $MEMOSAY."
    more "$MEMOMORE Find the device by the source address on the same lines."
  done < "$WORK/memo"
  N="$(grep -c -E "/arm[57]\?t=[a-zA-Z0-9]+|\"dest_port\": ?7768.*\"(url|uri)\": ?\"\\\\?/arm[57]\"|${TAB}7768${TAB}.*${TAB}/arm[57]${TAB}" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    look "$log shows $N web requests for /arm5 or /arm7 on port 7768 or with ?t= behind them (/arm7?t=telnet): how a device taken over by the KATARU bot fetches it. The word after t= says how the bot got in."
    more "If the asking address is a device of yours, disconnect it, restart it and change its password. Paper: $KATARU"
  fi
  N="$(grep -c -E 'mount [^"]{0,80}72\.56\.52\.9:/' "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    look "$log shows $N messages that tell a device to mount a network folder from 72.56.52.9, the KATARU bot's server."
    more "This shows the request, not whether a device obeyed. Look for a device that connects to 72.56.52.9. Paper: $KATARU"
  fi
  N="$(grep -E '"(url|uri)": ?"/dlr\.(arm[4-7]?|mips|mpsl)"|	/dlr\.(arm[4-7]?|mips|mpsl)	' "$f" 2>/dev/null | wc -l | tr -d ' ')"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    look "$log shows $N web requests for /dlr.<processor> (dlr.arm7, dlr.mips and so on): the download helpers of cozykoala and other Mirai-type bots."
    more "If the asking address is a device of yours, it is probably infected; if the server that answered is yours, somebody stored the bot there. Paper: $COZY"
  fi
  # The camera attack's command, as a sensor records it: the mount from that server, or its unmount and mount of a folder b.
  N="$(grep -c -E "$CAMRX" "$f" 2>/dev/null || true)"
  if [ "${N:-0}" -gt 0 ] 2>/dev/null; then
    look "$log shows $N messages with the command of a camera attack. On 23 December it reached our decoy on TCP port 34567: it tells a camera or recorder to mount a network folder and run a script from it."
    grep -E "$CAMRX" "$f" 2>/dev/null | grep -q -E '185\.81\.115\.158|/var;.*mount .* b;|b/d\.sh' && more "It is the same command: it mounts 185.81.115.158:/srv/nfs/share as b under /var and runs b/d.sh."
    more "This shows the request, not whether a device obeyed. Close port 34567 to the internet, and look for a device that connects to 185.81.115.158."
  fi
done < "$WORK/alllogs"
# Shell histories and the sign-in log: commands the worms and agents we recorded type after an SSH login. Commands sent
# without an interactive shell are often not written to a history, so a clean result here proves little.
for f in /root/.bash_history /root/.zsh_history /root/.ash_history /root/.sh_history /var/root/.bash_history /var/root/.zsh_history \
         /home/*/.bash_history /home/*/.zsh_history /home/*/.ash_history /Users/*/.bash_history /Users/*/.zsh_history "$HOME/.bash_history" "$HOME/.zsh_history"; do
  [ -f "$f" ] && [ -r "$f" ] && echo "$f"
done | sort -u > "$WORK/histfiles"
[ -s "$WORK/auth" ] && echo "$WORK/auth" >> "$WORK/histfiles"
histcheck() {  # level pattern text: name the histories (and the sign-in log) that hold the pattern
  hits=""
  while IFS= read -r f; do
    grep -q -E -e "$2" "$f" 2>/dev/null || continue
    if [ "$f" = "$WORK/auth" ]; then hits="$hits the sign-in log"; else hits="$hits $f"; fi
  done < "$WORK/histfiles"
  [ -n "$hits" ] || return 0
  if [ "$1" = W ]; then warn "$3"; else look "$3"; fi
  more "Found in:$hits"
}
histcheck W "exec [0-9]+<>/dev/tcp/[^ ]+.*GET /linux|head -c 3716336 > /tmp/" "P2PInfect's commands were run here: GET /linux over a raw /dev/tcp connection, or the push of its 3,716,336-byte Linux build with head -c. Paper: $P2P"
histcheck W "echo 123456 > /tmp/\.opass|head -c (1029|3059200|1829888|2545100) > /tmp/" "P2PInfect's commands of 17 December were run here: echo 123456 > /tmp/.opass, or a push with head -c of its signature files (1,029 bytes), its Windows miner (3,059,200 bytes) or its Windows and ARM builds. Paper: $P2P"
histcheck W "\./\.[0-9]{10,}/sshd" "sshd was started here from a hidden folder named with a long number (./.<number>/sshd), as Panchan started itself on our decoy on 10 December. Paper: $PANCHAN"
histcheck W "SPIDER_NAME=selfrep" "SPIDER_NAME=selfrep was typed or run here: the spider bot's installer starts the bot as SPIDER_NAME=selfrep /dev/.sp. Paper: $BASE/en/research/malware-analysis/spider-self-spreading-bot-delivery/"
histcheck W "echo -e [\"']?\\\\x6[Ff]\\\\x6[Bb]" "echo -e \"\\x6F\\x6B\" (it prints ok) was run here: the only command the Go SSH brute forcer ran after each root password that worked on our decoy on 19 December. Unless you typed it, someone has that password: change it and use keys."
histcheck W "/bin/busybox UNSTABLE" "/bin/busybox UNSTABLE was run here: the marker a Telnet password checker typed after enable, system, shell, sh and linuxshell on our decoy (16 and 18 December), to see whether it reached a busybox shell. Unless you typed it, someone has a working password for this device: change it and close Telnet."
histcheck W "\./\.rrfxd telnet|rm -rf \.rrfxd \.d|(wget|curl|tftp|ftpget) .*103\.153\.68\.126" "The cozykoala bot's commands were run here: its download from 103.153.68.126, or its file .rrfxd started with the word telnet. Paper: $COZY"
histcheck W "mount .*185\.81\.115\.158:/" "A folder was mounted here from 185.81.115.158, the server whose share the camera attack of 23 December mounts to run a script from it."
histcheck W "mount .*72\.56\.52\.9:/" "A folder was mounted here from 72.56.52.9, the server that hands out the KATARU bot (72.56.52.9:/nfs). Paper: $KATARU"
histcheck W "tftp .*72\.56\.52\.9|(drisneycdn\.com|72\.56\.52\.9):7768/" "KATARU's download command was run here: a script or program from 72.56.52.9 or drisneycdn.com, the way this bot takes over routers. Paper: $KATARU"
# 1.7.2: the numbered checks (26 December to 1 January). A digit or a variable must follow, so a search for the marker does not count.
# 1.7.4: on 1 January the same program also wrote a file and read it back over a second sign-in: /tmp/.x369_persist_ and ten
# letters or digits. The whole name must be there, so a search for its first part does not count.
# The audit log writes a command that holds blanks in hex: 5F5F535348425F is __SSHB_, 2F746D702F2E783336395F706572736973745F is /tmp/.x369_persist_.
SSHB='__SSHB_([0-9]|[$%{])'
X369='/tmp/\.x369_persist_[A-Za-z0-9]{10}'
# 1.7.5: on 1 January the session that sent these checks went on to install the Outlaw botnet's key, account and IRC client.
SSHBMORE="The program belongs to the Outlaw botnet (also called mdrfckr): on 1 January the same session went on to install that botnet's SSH key, a hidden account and its IRC client, which section 8 looks for. Unless you ran it, someone has a working login for this machine: change that password, use keys, and check who signed in at that time. Paper: $SSHBPAPER"
histcheck W "$SSHB" "Commands of a program that ran numbered checks, each between the markers __SSHB_<number>__ and __SSHE_<number>_<exit code>__, were run here. It did the same on our decoy from 26 December to 1 January, right after signing in over SSH. $SSHBMORE"
histcheck W "$X369" "A file /tmp/.x369_persist_<10 characters> was written or read here: the same program's test, after its numbered checks, whether a file stays from one sign-in to the next. $SSHBMORE"
for f in /var/log/audit/audit.log /var/log/audit/audit.log.1; do
  [ -r "$f" ] || continue
  if grep -q -a -E "$SSHB|5F5F535348425F(3[0-9]|24|25|7B)" "$f" 2>/dev/null; then
    warn "$f shows a program that ran numbered checks between the markers __SSHB_<number>__ and __SSHE_<number>_<exit code>__, as one did on our decoy from 26 December to 1 January, right after signing in over SSH."
    more "$SSHBMORE"
  fi
  if grep -q -a -E "$X369|2F746D702F2E783336395F706572736973745F(3[0-9]|[46][1-9A-F]|[57][0-9A]){10}" "$f" 2>/dev/null; then
    warn "$f shows a command on a file /tmp/.x369_persist_<10 characters>: the test, after the numbered checks, whether a file stays from one sign-in to the next."
    more "$SSHBMORE"
  fi
done
# The program removes the file over its second sign-in; one that is still there means that step did not come.
for f in /tmp/.x369_persist_*; do
  [ -f "$f" ] || continue
  warn "$f exists: a program that signs in over SSH with a guessed password writes it to see whether a file stays from one sign-in to the next."
  more "$SSHBMORE"
done
for f in /home/cowrie/cowrie/var/log/cowrie/cowrie.json /opt/cowrie/var/log/cowrie/cowrie.json; do
  [ -r "$f" ] || continue
  N="$(grep -a -E "$SSHB" "$f" 2>/dev/null | grep -o -E '"src_ip": ?"[^"]*"' | sort -u | wc -l | tr -d ' ')"
  if [ "${N:-0}" -gt 0 ]; then
    look "$f shows numbered checks between the markers __SSHB_<number>__ from $N addresses: the program that signed in to our decoy over SSH from 26 December to 1 January."
    more "The program belongs to the Outlaw botnet (mdrfckr). This log belongs to a honeypot, so the commands did not run on this machine itself. Block those addresses and check that none of them signed in anywhere else."
  fi
  N="$(grep -a -E "$X369" "$f" 2>/dev/null | grep -o -E '"src_ip": ?"[^"]*"' | sort -u | wc -l | tr -d ' ')"
  [ "${N:-0}" -gt 0 ] || continue
  look "$f shows files named /tmp/.x369_persist_<10 characters> from $N addresses: that program's test whether a file stays from one sign-in to the next."
  more "This log belongs to a honeypot, so the commands did not run on this machine itself. Block those addresses and check that none of them signed in anywhere else."
done
histcheck L "echo ___DONE_[0-9]+___" "Commands ending in echo ___DONE_<number>___ were run here. The AI agent that named itself ARTEX marked the end of each command's output this way after logging in to our decoy; other tools print such markers too, so this is a possible AI agent, not proof."
if [ "$(( $(count "$WORK/warn") + $(count "$WORK/look") ))" -gt "$SIGNS_BEFORE" ]; then :
elif [ -s "$WORK/auth" ] || [ -s "$WORK/web" ] || [ -s "$WORK/dblogs" ] || [ -s "$WORK/astlogs" ]; then ok "No guessing wave, guessed sign-in, exploit request or ransom trace of the kinds we recorded in the logs read."
else info "No sign-in, web, database, Redis or Asterisk log was readable$([ $ROOT = 1 ] || echo '; run with sudo to include them')."; fi

# ---- 11. passwords in setting files -------------------------------------------------------------------
head1 "11. Passwords in setting files, against the passwords attackers tried"
pw_extract() {  # file -> "setting<TAB>value" lines on stdout; the caller hashes the value and never shows it
  case "$1" in
    */.pgpass) awk -F: '!/^[ \t]*#/ && NF >= 5 {print "password for " $4 "@" $1 "\t" $5}' "$1" 2>/dev/null; return ;;
  esac
  awk '
    function unq(v) { sub(/^[ \t]+/, "", v); sub(/[ \t\r]+$/, "", v); sub(/;$/, "", v)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) return substr(v, 2, length(v) - 2)
      sub(/[ \t]+#.*$/, "", v); return v }
    function quoted(rest,  q, e) { q = substr(rest, 1, 1); rest = substr(rest, 2); e = index(rest, q); return e ? substr(rest, 1, e - 1) : "" }
    /^[ \t]*[#;]/ { next }
    match($0, /define\([ \t]*[\047"]DB_PASSWORD[\047"][ \t]*,[ \t]*/) { r = substr($0, RSTART + RLENGTH); print "DB_PASSWORD\t" quoted(r); next }
    match($0, /public[ \t]+\$password[ \t]*=[ \t]*/) { r = substr($0, RSTART + RLENGTH); print "$password\t" quoted(r); next }
    match($0, /^[ \t]*(requirepass|masterauth)[ \t]+/) { k = $1; print k "\t" unq(substr($0, RSTART + RLENGTH)); next }
    match($0, /^[ \t]*password[ \t]*=/) { print "password\t" unq(substr($0, RSTART + RLENGTH)); next }
    match($0, /^[ \t]*(-[ \t]+)?(export[ \t]+)?[A-Za-z0-9_.]*(PASS|PASSWORD|PASSWD|PWD)[A-Za-z0-9_]*[ \t]*[=:]/) {
      k = substr($0, RSTART, RLENGTH); gsub(/^[ \t]*(-[ \t]+)?(export[ \t]+)?|[ \t]*[=:]$/, "", k)
      n = split(toupper(k), part, /[_.]/); for (i = 1; i <= n; i++) if (part[i] ~ /^(TIMEOUT|EXPIRE|EXPIRES|LENGTH|RESET|POLICY|HASH|HASHER|HASHING|MIN|MAX|ROUNDS?|RULES?|FILE|PATH|URL|HOST|PORT|USER|USERNAME|ALGO|ALGORITHM|CONFIRM|COST|PROMPT|COMPLEXITY|ENABLED?|REQUIRED|BYPASS|COMPASS|PASSPORT|PASSTHROUGH|PASSTHRU)$/) next
      print k "\t" unq(substr($0, RSTART + RLENGTH)) }
  ' "$1" 2>/dev/null
}
if [ ! -s "$WORK/pwh" ] || [ -z "$PWSALT" ]; then info "The list has no hashed passwords at the moment (it needs a newer indicator list)."
elif [ -z "$HASHER" ]; then skip "Neither sha256sum, shasum nor openssl is installed, so passwords could not be compared."
else
  : > "$WORK/pwfiles"
  while IFS= read -r d; do
    for f in "$d"/.env "$d"/.env.* "$d"/wp-config.php "$d"/configuration.php "${d%/*}"/.env "${d%/*}"/.env.*; do [ -f "$f" ] && echo "$f" >> "$WORK/pwfiles"; done
  done < "$WORK/webdirs.u"
  for f in /etc/mysql/*.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf /etc/my.cnf.d/*.cnf /usr/local/etc/my.cnf /opt/homebrew/etc/my.cnf \
           "$HOME/.my.cnf" /root/.my.cnf /home/*/.my.cnf "$HOME/.pgpass" /root/.pgpass /home/*/.pgpass \
           /etc/redis/*.conf /etc/redis.conf /usr/local/etc/redis.conf /opt/homebrew/etc/redis.conf \
           /opt/*/.env /srv/*/.env "$HOME"/*/.env /opt/*/docker-compose.y*ml /opt/*/compose.y*ml /srv/*/docker-compose.y*ml /srv/*/compose.y*ml "$HOME"/*/docker-compose.y*ml "$HOME"/*/compose.y*ml; do
    [ -f "$f" ] && [ -r "$f" ] && echo "$f" >> "$WORK/pwfiles"
  done
  sort -u "$WORK/pwfiles" | grep -v -E '\.(example|sample|dist|template|tpl)$' | head -n 200 > "$WORK/pwfiles.u"
  : > "$WORK/pwhits"; NPW=0
  while IFS= read -r f; do
    pw_extract "$f" | while IFS="$TAB" read -r key val; do
      [ -n "$val" ] || continue
      [ "${#val}" -le 64 ] || continue
      case "$val" in *'${'*|*'getenv('*|*'env('*|*'%('*) continue ;; esac
      echo x >> "$WORK/pwcount"
      hit="$(pwfind "$(pwhash "$val")")"
      [ -n "$hit" ] && printf '%s\t%s\t%s\n' "$f" "$key" "$hit" >> "$WORK/pwhits"
    done
    val=""
  done < "$WORK/pwfiles.u"
  NPW="$( [ -f "$WORK/pwcount" ] && count "$WORK/pwcount" || echo 0)"
  if [ -s "$WORK/pwhits" ]; then
    while IFS="$TAB" read -r f key hit; do
      warn "The password in $f (setting $key) is one attackers tried on our decoys: $hit."
      more "Bots try it first. Change it to a long random password, in the service and in this file."
    done < "$WORK/pwhits"
    more "The passwords were compared by a salted hash on this machine; none was shown, written down or sent."
  elif [ "$NPW" -gt 0 ]; then ok "$NPW passwords in $(count "$WORK/pwfiles.u") setting files compared with $PWN passwords attackers tried: none is on the list."
  else info "No password found in the setting files this check reads ($(count "$WORK/pwfiles.u") files$([ $ROOT = 1 ] || echo '; some need sudo'))."; fi
  more "Account passwords cannot be checked this way. Test any password yourself, offline: sh acidripp-scan.sh --check-password"
fi

# ---- summary -----------------------------------------------------------------------------------------
W="$(count "$WORK/warn")"; L="$(count "$WORK/look")"; S="$(count "$WORK/skipped")"
head1 "Summary"
out "  $W to act on (WARN), $L worth a look (LOOK), $S checks skipped."
[ "$S" = "0" ] || [ $ROOT = 1 ] || out "  Run it again with sudo to include the skipped checks."
out "  This compares your machine only with what ACIDRIPP has recorded so far. A clean result is not a clean bill of health."
out "  Nothing about this machine was sent anywhere. What the checks mean: $PAGE"
out ""
out "  Block the addresses behind these attacks before they reach you: our free firewall feed loads into"
out "  most firewalls by itself and updates every few minutes. https://cybersecurity.acidripp.com/en/threat-feed/"
if [ $WRITE_REPORT = 1 ]; then
  FILE="acidripp-scan-report-$STAMP.txt"
  if cp "$REPORT" "./$FILE" 2>/dev/null; then printf '\nReport saved: %s\n' "$(pwd)/$FILE"; else printf '\nThe report could not be saved in this folder.\n'; fi
fi
exit 0

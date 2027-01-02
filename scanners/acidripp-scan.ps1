# ACIDRIPP Threat Analysis Toolkit: scanner for Windows (Windows PowerShell 5.1 or PowerShell 7).
# https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/
# Source and issues: https://github.com/MariusVava/acidripp-threat-toolkit
#
# What it does: compares this machine with what attackers did to ACIDRIPP's own decoys and servers.
#   1. services listening for connections, against the ports attackers connect to
#   2. Remote Desktop, SSH, Defender and account settings attackers rely on
#   3. files in temporary folders, against the hashes of captured malware
#   4. connections, name lookups and start-up entries that mention the servers captured malware takes orders from
#   5. secret files left inside web folders, from the list of files attackers ask websites for
#   6. the machine's own logs, against the addresses that attacked us
#   7. signs and settings of the attacks we recorded: databases, WinRM, WordPress, Docker (and plants left there)
#   8. traces of those attacks in the machine's own logs: password guessing, exploit requests, AI agent marks,
#      database ransom
#   9. passwords in this machine's setting files, against the passwords attackers tried on our decoys
#
# What it does not do: it changes nothing, installs nothing, and sends nothing about this machine anywhere.
# It never signs in to anything and never contacts any machine but cybersecurity.acidripp.com.
# It makes two downloads from cybersecurity.acidripp.com (the indicator list and the address list) and
# writes one report file in the folder you run it from. Run it in a PowerShell window opened with
# "Run as administrator" to include the sign-in log; without that it says what it skipped.
# Passwords it finds in setting files are hashed in memory and compared with the list; they are never shown,
# written down or sent. -CheckPassword does the same for passwords you type.
#
# A match is a reason to look, not proof of a break-in. A clean result covers only what we have seen.
# Licence: MIT for this script, CC BY 4.0 for the lists. No warranty.

[CmdletBinding()]
param(
  [string]$Offline = "",      # a folder holding indicators.tsv and addresses.txt: nothing is downloaded
  [switch]$NoReport,          # print the result only, write no report file
  [switch]$CheckPassword      # only test passwords you type against the passwords attackers tried; nothing is stored or sent
)

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"
$Version = "1.7.5"
$Base = "https://cybersecurity.acidripp.com"
$Page = "https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/"
$Report = New-Object System.Collections.Generic.List[string]
$Count = @{ warn = 0; look = 0; skip = 0 }

function Out([string]$Text, [string]$Color = "") {
  if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
  $Report.Add($Text)
}
function Head([string]$t) { Out ""; Out "== $t ==" }
function Ok([string]$t)   { Out "  ok    $t" "Green" }
function Info([string]$t) { Out "  info  $t" }
function Look([string]$t) { Out "  LOOK  $t" "Yellow"; $Count.look++ }
function Warn([string]$t) { Out "  WARN  $t" "Red"; $Count.warn++ }
function Skip([string]$t) { Out "  skip  $t" "DarkGray"; $Count.skip++ }
function More([string]$t) { Out "        $t" }
function Flagged { $Count.warn + $Count.look }
function SeenOn($n) {
  if ([int]$n -gt 0) { "$n attacker addresses connected to this port on our decoy in the last 30 days." }
  else { "Attackers look for this service, though none connected to it on our decoy in the last 30 days." }
}
# Windows writes script blocks it finds suspicious to the PowerShell log, this scanner included. The words searched
# for in that log are therefore never written out whole in this file, so the scanner cannot find itself.
$Collin = "coll" + "in.txt"; $XpCmd = "xp_" + "cmdshell"
$Quotes = [char[]]@([char]34, [char]39)
function IsPrivate([string]$ip) { $ip -match "^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)" }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---- the lists -----------------------------------------------------------------------------------------
function Fetch([string]$Url) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $c = New-Object Net.WebClient
  $c.Headers.Add("User-Agent", "acidripp-scan/$Version")
  $c.Encoding = [Text.Encoding]::UTF8
  return $c.DownloadString($Url)
}
$IndText = $null; $AddrText = ""
if ($Offline) {
  $IndText = Get-Content -Raw -LiteralPath (Join-Path $Offline "indicators.tsv")
  $AddrText = Get-Content -Raw -LiteralPath (Join-Path $Offline "addresses.txt")
} else {
  try { $IndText = Fetch "$Base/feed/toolkit/indicators.tsv" } catch { $IndText = $null }
  if (-not $CheckPassword) { try { $AddrText = Fetch "$Base/feed/block/standard.plain" } catch { $AddrText = "" } }
}
if (-not $IndText -or $IndText -notmatch "(?m)^generated`t") {
  Write-Host "Could not read the indicator list from $Base. Check the connection, or see -Offline." -ForegroundColor Red
  return
}
$Rows = @($IndText -split "`r?`n" | Where-Object { $_ -and -not $_.StartsWith("#") } | ForEach-Object { , ($_ -split "`t") })
function Kind([string]$k) { , @($Rows | Where-Object { $_[0] -eq $k }) }
# These stay with this scanner when the server's list names them too: its pattern for CVE-2026-63030 needs the content of
# a request, which no web log holds, and the scanner's notes say what each request means.
$LocalCves = "CVE-2026-63030", "CVE-2026-49772", "CVE-2020-24186", "CVE-2020-10196", "CVE-2023-5360", "CVE-2021-24284", "CVE-2026-93616"
$Ports = Kind "port"; $Paths = Kind "path"; $Exploits = Kind "exploit"; $Hashes = Kind "sha256"; $Control = Kind "control"; $Dropped = Kind "dropped"; $Users = Kind "user"
# Every WordPress or PHP site has these entry pages; lists built before 6 December 2026 still carry them.
$Paths = @($Paths | Where-Object { $_[1] -notmatch "^/(wp-login\.php|index\.php|xmlrpc\.php|wp-cron\.php|\.gitignore)$" })
# The SHA-256 of an empty file names no malware: a capture that arrived empty must not flag every empty file.
$Hashes = @($Hashes | Where-Object { $_.Count -gt 1 -and $_[1].ToLower() -ne "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" })
$Addr = New-Object System.Collections.Generic.HashSet[string]
foreach ($l in ("$AddrText" -split "`r?`n")) { $v = $l.Trim(); if ($v -and -not $v.StartsWith("#")) { [void]$Addr.Add(($v -split "\s+")[0]) } }
$Generated = ($Rows | Where-Object { $_[0] -eq "generated" } | Select-Object -First 1)[1]

# Passwords attackers tried, as the first PwDig hex digits of SHA-256 over "<salt>:<password>". A password is compared
# by that hash only, in memory.
$PwRow = $Rows | Where-Object { $_[0] -eq "pwsalt" } | Select-Object -First 1
$PwSalt = if ($PwRow) { $PwRow[1] } else { "" }
$PwDig = 10; if ($PwRow -and $PwRow.Count -gt 2 -and [int]$PwRow[2] -ge 1 -and [int]$PwRow[2] -le 64) { $PwDig = [int]$PwRow[2] }
$PwIndex = @{}
foreach ($r in (Kind "pwhash")) { if ($r.Count -ge 4) { $k = $r[2].ToLower(); if ($PwIndex.ContainsKey($k)) { $PwIndex[$k] += ", " } else { $PwIndex[$k] = "" }; $PwIndex[$k] += "$($r[1]) ($($r[3]) attacker addresses)" } }
$Sha = [Security.Cryptography.SHA256]::Create()
function PwHash([string]$v) {
  $b = $Sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("${PwSalt}:$v"))
  ((($b | ForEach-Object { $_.ToString("x2") }) -join "")).Substring(0, $PwDig)
}

# ---- -CheckPassword: passwords the user types, compared offline ------------------------------------------
if ($CheckPassword) {
  if ($PwIndex.Count -eq 0 -or -not $PwSalt) { Write-Host "The indicator list has no password list yet; try again later." -ForegroundColor Red; return }
  Write-Host "ACIDRIPP Threat Analysis Toolkit ${Version}: password check against $($PwIndex.Count) passwords attackers tried on our decoys (list of $Generated)."
  Write-Host "Type a password and press Enter. Nothing you type is shown, stored or sent. An empty line ends."
  while ($true) {
    $sec = Read-Host -AsSecureString "Password"
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if (-not $plain) { break }
    $hit = $PwIndex[(PwHash $plain)]
    $plain = $null
    if ($hit) { Write-Host "  ON THE LIST  Attackers tried this password on our decoys: $hit." -ForegroundColor Red; Write-Host "               Do not use it for anything that can be reached from a network." }
    else { Write-Host "  not listed   Not among the passwords attackers tried on our decoys. That says nothing about its strength." }
  }
  return
}

Out "ACIDRIPP Threat Analysis Toolkit scanner $Version"
Out ("Machine: Windows {0}   Started: {1}   Administrator rights: {2}" -f [Environment]::OSVersion.Version, (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"), $(if ($IsAdmin) { "yes" } else { "no" }))
Out "Lists generated: $Generated   Attacker addresses: $($Addr.Count)   Ports: $($Ports.Count)   Web paths: $($Paths.Count)   Exploits: $($Exploits.Count)"
Out "Malware hashes: $($Hashes.Count)   Malware servers: $($Control.Count)   Tried passwords (hashed): $($PwIndex.Count)"

# ---- 1. listening services -----------------------------------------------------------------------------
Head "1. Services listening for connections"
$Listen = @(Get-NetTCPConnection -State Listen)
$Open = @{}; $LocalOnly = @{}
foreach ($l in $Listen) {
  $local = ($l.LocalAddress -like "127.*") -or ($l.LocalAddress -eq "::1")
  if (-not $local) { $Open[[int]$l.LocalPort] = $true } else { $LocalOnly[[int]$l.LocalPort] = $true }
}
$FirewallOff = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
$WindowsDefault = @(135, 139, 445, 5985)   # Windows listens here out of the box; the firewall decides who gets in
if ($Listen.Count -eq 0) {
  Skip "Listening services could not be read on this version of Windows."
} else {
  $found = $false
  foreach ($p in $Ports) {
    $port = [int]$p[1]; $name = $p[2]; $exposure = $p[3]; $seen = $p[4]
    if (-not $Open.ContainsKey($port)) { continue }
    $found = $true
    if ($WindowsDefault -contains $port -and $FirewallOff.Count -eq 0) {
      Look "Port $port ($name) is open on this machine, as on most Windows machines. $(SeenOn $seen)"
      More "The Windows firewall decides who reaches it. Never forward this port from your router to the internet."
    } elseif ($exposure -eq "never") {
      Warn "Port $port ($name) accepts connections from other machines. $(SeenOn $seen)"
      More "This service should never be reachable from the internet. Turn it off, or allow only your own addresses in the firewall."
    } else {
      Look "Port $port ($name) accepts connections from other machines. $(SeenOn $seen)"
      More "If it must be reachable, keep it updated and limit who can reach it."
    }
  }
  # Ports our decoys recorded attacks on that are not in the list's service table. 5358 is left out: Windows uses it
  # for device discovery. A port at 49152 or above can be a program's temporary port, so it is only worth a look.
  $Extra = @(@(2323, "Telnet on a second port", "never"), @(9527, "Telnet on camera and recorder firmware", "never"), @(3307, "MySQL or MariaDB on a second port", "never"),
    @(5005, "Java debugger (JDWP)", "never"), @(7547, "Router remote management (TR-069)", "never"), @(8983, "Apache Solr", "never"), @(61613, "ActiveMQ (STOMP)", "never"),
    @(61616, "ActiveMQ (OpenWire)", "never"), @(7001, "Oracle WebLogic", "care"), @(10000, "Webmin", "care"), @(50000, "SAP application server", "care"), @(4433, "VPN web sign-in", "care"))
  foreach ($vp in 5902..5910) { $Extra += , @($vp, "VNC", "never") }
  $listed = @($Ports | ForEach-Object { [int]$_[1] })
  foreach ($x in $Extra) {
    $port = [int]$x[0]
    if ($listed -contains $port -or -not $Open.ContainsKey($port)) { continue }
    $found = $true
    if ($x[2] -eq "never" -and $port -lt 49152) { Warn "Port $port ($($x[1])) accepts connections from other machines. Our decoys recorded attacks on this port."; More "This service should never be reachable from the internet. Turn it off, or allow only your own addresses in the firewall." }
    else { Look "Port $port ($($x[1])) accepts connections from other machines. Our decoys recorded attacks on this port."; More "Find the program: Get-NetTCPConnection -LocalPort $port -State Listen | Select OwningProcess, then Get-Process -Id <number>." }
  }
  if (-not $found) { Ok "None of the $($Ports.Count + $Extra.Count) services attackers look for is listening for other machines." }
  Info "$($Open.Count) ports in total accept connections from other machines."
  More "Whether the internet reaches them depends on your firewall or router; this check sees only the machine itself."
  if ($Open.ContainsKey(31845) -or $LocalOnly.ContainsKey(31845)) {
    Warn "Port 31845 is listening. The Docker proxy plant we recorded on 7 December starts its SOCKS proxy on this port (the number is in its container name, a4-31845)."
    More "Find the program: Get-NetTCPConnection -LocalPort 31845 -State Listen | Select OwningProcess, then Get-Process -Id <number>. Section 7 looks for the container."
  }
  if ($LocalOnly.ContainsKey(2375) -and -not $Open.ContainsKey(2375)) {
    Look "The Docker API without TLS (port 2375) is open on this machine itself. Through such an API attackers start their own containers; on our decoy they did it from the internet."
    More "Any program on this machine can now control Docker. If you did not turn this on on purpose (Docker Desktop: 'Expose daemon on tcp://localhost:2375 without TLS'), turn it off."
  }
}
if ($FirewallOff.Count -gt 0) {
  Warn ("The Windows firewall is off for: " + (($FirewallOff | ForEach-Object { $_.Name }) -join ", ") + ".")
  More "Turn it on in Windows Security, Firewall and network protection."
} elseif (@(Get-NetFirewallProfile).Count -gt 0) { Ok "The Windows firewall is on for every network type." }

# ---- 2. remote access and accounts ---------------------------------------------------------------------
Head "2. Remote access, Defender and accounts"
$ts = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$rdpSeen = ($Ports | Where-Object { $_[1] -eq "3389" } | Select-Object -First 1)
$rdpSeen = if ($rdpSeen) { $rdpSeen[4] } else { 0 }
if ($ts -and $ts.fDenyTSConnections -eq 0) {
  $nla = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").UserAuthentication
  if ($nla -eq 0) {
    Warn "Remote Desktop is on and does not require sign-in before the session starts (Network Level Authentication is off). $(SeenOn $rdpSeen)"
    More "Turn on Network Level Authentication in System, Remote Desktop, and never forward port 3389 from the internet."
  } else { Info "Remote Desktop is on and requires sign-in before the session starts (Network Level Authentication). Reach it through a VPN; never forward port 3389 from the internet." }
} else { Ok "Remote Desktop is off." }
$guest = Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -like "*-501" }
if ($guest) { Warn "The built-in Guest account is enabled. 'guest' is among the names attackers tried on our decoys."; More "Turn it off: Disable-LocalUser -Name '$($guest.Name)'" }
$tried = @($Users | ForEach-Object { $_[1].ToLower() })
$named = @(Get-LocalUser | Where-Object { $_.Enabled -and ($tried -contains $_.Name.ToLower()) -and $_.SID.Value -notlike "*-501" })
if ($named.Count -gt 0) {
  Look ("Enabled accounts with names attackers try first: " + (($named | ForEach-Object { $_.Name }) -join ", "))
  More "If any remote sign-in is open, these names are guessed all day. Give each a long, unique password, or rename or disable it."
  More "Test a password offline: powershell -ExecutionPolicy Bypass -File .\acidripp-scan.ps1 -CheckPassword"
} elseif (Get-Command Get-LocalUser) { Ok "No enabled account carries one of the $($tried.Count) names attackers try first." }
$sshd = Join-Path $env:ProgramData "ssh\sshd_config"
if ($Open.ContainsKey(22) -and (Test-Path -LiteralPath $sshd)) {
  $pw = (Get-Content -LiteralPath $sshd | Where-Object { $_ -match "^\s*PasswordAuthentication\s+(\S+)" } | Select-Object -First 1)
  if (-not $pw -or $pw -match "yes") { Look "The Windows SSH server accepts passwords, and guessing them is the commonest attack on our SSH decoy."; More "Use keys and set 'PasswordAuthentication no' in $sshd." }
  else { Ok "The Windows SSH server does not accept passwords." }
}
# The WinRM attacker on our decoy first switched off Defender's real-time protection, then moved the WinRM listener to another port.
$mp = Get-MpPreference
if ($mp -and $mp.DisableRealtimeMonitoring -eq $true) {
  Warn "Microsoft Defender real-time protection is switched off by a setting (DisableRealtimeMonitoring). The attacker who signed in over WinRM on our decoy ran exactly this first."
  More "Unless you or your security software turned it off on purpose, turn it back on (Windows Security, Virus and threat protection) and find out who changed it."
}
if ($IsAdmin -and (Get-Service WinRM).Status -eq "Running") {
  $wl = @(& winrm.cmd enumerate winrm/config/listener 2>$null | Where-Object { $_ -match "^\s*Port\s*=\s*(\d+)" } | ForEach-Object { [int]($_ -replace "[^0-9]", "") })
  $odd = @($wl | Where-Object { @(5985, 5986, 80, 443) -notcontains $_ })
  if ($odd.Count -gt 0) { Look ("A WinRM listener uses an unusual port: " + ($odd -join ", ") + ". The attacker on our decoy moved the WinRM listener to another port after signing in."); More "If you did not set that port, list the listeners with: winrm enumerate winrm/config/listener" }
}

# ---- 3. hashes -----------------------------------------------------------------------------------------
Head "3. Files in temporary folders, against captured malware"
$winDropped = @($Dropped | Where-Object { $_[1] -match "^[A-Za-z]:\\" })
foreach ($d in $winDropped) {
  if (Test-Path -LiteralPath $d[1]) { Warn "$($d[1]) exists. $($d[2]) attacker addresses created a file with this exact name on our decoy."; More "Do not run it. Check when it appeared and what created it." }
}
# Besides our own captures (from the list): the 14 builds of the spider bot that the HoneypotFind project
# (https://github.com/ryzetv7505/HoneypotFind, folder 21_ADB_Spider_Botnet) captured through Android debugging on
# 9 December 2026. We did not capture these files ourselves; a match says so.
$ThirdParty = @{}
foreach ($l in @(
  "dffaa3b6fc301eee556a645fedc16e37be496abaaae197ebfd0558956c9b12a6 x86_64",
  "e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf x86",
  "eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691 aarch64",
  "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568 armv7l",
  "d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118 armv6l",
  "73b6f74f75d46139b495817805b5440f8b5340a6879644ca70e9f2ccceea9319 armv5l",
  "f67ee84f892e04997148415a2195ba374e539e57ff2173fe4bfb355a62245e21 armv4l",
  "aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0 mips",
  "f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f mipsel",
  "2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865 powerpc",
  "99f2eda79812a4f20f4acaceb24f4b52353fa88aeea464c9d14d7d1c71d7b422 powerpc-440fp",
  "0286c20415c10f4d454421938a52566a5b2489517c11b4b00706726a3fd1c026 sh4",
  "20c703ad7985643f7d2614375f422a033aa5d0998fe4f1a3689ebd2c3d3087ef m68k",
  "60b2109a67ea40d9b64d524d2f19491ada41dddabc3e2c2ca697f07996626a8b arc")) { $t = $l -split " "; $ThirdParty[$t[0]] = $t[1] }
# 1.6.0: P2PInfect's ARM build, captured whole on 20 December. An infected Windows machine holds it too, to hand it on.
$P2PArm = @{
  "37b0ca119174346e118de33441a48be80c6989cf588874fee3f29515a4659967" = "P2PInfect's ARM build (arm_linux, 2,545,100 bytes), as our decoy captured it whole on 20 December"
  "5b1941a9abb5be6ef6ad4463fd1e5b283410e760818f40243087dae88f8c63e6" = "P2PInfect's ARM build after unpacking (5,764,240 bytes); the worm itself never writes this form to disk, so somebody unpacked it here"
  "8570a01c3b86525537653d0c410b1a529c3eb90e8c3cdc388187a52205db9d0f" = "the watchdog inside P2PInfect's ARM build, exactly as the build carries it"
}
# 1.6.1: the cozykoala bot's new build (a Mirai variant) and its two download scripts, captured on 22 December.
$Cozy = "$Base/en/research/mirai-cozykoala-botnet/"
$CozyBuild = @{
  "b77903876f2576f16e26ea5c4f3d0fc25df203993022688d9b1e37ac55a99df5" = "the cozykoala bot, December build for ARM v5"
  "dea6ea54f93fc253cf4eae6c18e9b212a1884bfc905ac48e1b1b8d2db11dfefa" = "the cozykoala bot, December build for ARM v7"
  "5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d" = "the cozykoala bot, December build for MIPS (big-endian)"
  "4ffd7c1b8f50413394af8bf7a11ea09ce60f57d797253ce738803183bcb27ed2" = "the cozykoala bot, December build for MIPS (little-endian)"
  "10d8eee3ed7df319fb744b8d09200693a397456e19ebf9582ca5901f560075a5" = "the cozykoala bot's download script tftp.sh"
  "dec90188c022f8be762d1019613d9c1bf25beba5583e8ad1699aad59f763add2" = "the cozykoala bot's download script ftpget.sh"
}
# 1.7.0: what the script d.sh puts on a video recorder: the cozykoala bot's build for recorders and the KATARU bot (24 December).
$Kataru = "$Base/en/research/malware-analysis/kataru-akataru-ddos-bot/"
$RecBuild = @{
  "7d52f2f68433fedfec87e5e9218f6552208670023cd271fecfb133e28607b46d" = "the cozykoala bot, build for video recorders, ARM v7"
  "2fbb2b2cf095671550d297df8706bc312060aed28587a8d9bdbad6fb1f893305" = "the cozykoala bot, build for video recorders, ARM v5"
  "1f61637b3c26d17717bb30997a8cba034185aac4b6749fbb3c68ef3d08e2374c" = "the KATARU bot (akataru generation), ARM v7"
  "0d7279b2f8dbcba36d6ecb386706db814ee947b9c31350f0c237049f313095f0" = "the KATARU bot (akataru generation), ARM v5"
  "21458515465fa1203bc6f5ae70ca1c4d5072ff509ba6bcf4426e71886f59b037" = "the script d.sh that starts the cozykoala and KATARU bots on a video recorder"
}
if ($Hashes.Count -eq 0) { Info "The list has no malware hashes of our own at the moment." }
if ($ThirdParty.Count -gt 0) {
  $bad = New-Object System.Collections.Generic.HashSet[string]
  foreach ($h in $Hashes) { [void]$bad.Add($h[1].ToLower()) }
  foreach ($k in $ThirdParty.Keys) { [void]$bad.Add($k) }
  foreach ($k in $P2PArm.Keys) { [void]$bad.Add($k) }
  foreach ($k in $CozyBuild.Keys) { [void]$bad.Add($k) }
  foreach ($k in $RecBuild.Keys) { [void]$bad.Add($k) }
  $dirs = @($env:TEMP, (Join-Path $env:windir "Temp"), $env:PUBLIC, (Join-Path $env:USERPROFILE "Downloads")) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
  $files = @(foreach ($d in $dirs) { Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force | Where-Object { $_.Length -lt 20MB } | Select-Object -First 1000 })
  $hits = 0; $done = 0
  foreach ($f in $files) {
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    if (-not $h) { continue }
    $done++
    if ($bad.Contains($h.ToLower())) {
      $hits++
      $own = @($Hashes | Where-Object { $_[1].ToLower() -eq $h.ToLower() }).Count -gt 0
      if ($P2PArm.ContainsKey($h.ToLower())) {
        Warn "$($f.FullName) is $($P2PArm[$h.ToLower()]) (SHA-256 $($h.ToLower()))."
        More "It runs on ARM Linux, not on Windows; P2PInfect's Windows build stores it to hand it to other machines. Section 7 looks for its other signs. Paper: $Base/en/research/malware-analysis/p2pinfect-ssh-peer-list-decoded/"
      }
      elseif ($RecBuild.ContainsKey($h.ToLower())) {
        Warn "$($f.FullName) is $($RecBuild[$h.ToLower()]) (SHA-256 $($h.ToLower()))."
        More "It runs on video recorders and other Linux devices, not on Windows: somebody or something stored it here. Papers: $Cozy and $Kataru"
      }
      elseif ($CozyBuild.ContainsKey($h.ToLower())) {
        Warn "$($f.FullName) is $($CozyBuild[$h.ToLower()]) (SHA-256 $($h.ToLower()))."
        More "It runs on Linux devices such as routers and cameras, not on Windows: somebody or something stored it here. Paper: $Cozy"
      }
      elseif ($own -or -not $ThirdParty.ContainsKey($h.ToLower())) { Warn "$($f.FullName) is a file our decoys captured from attackers (SHA-256 $($h.ToLower()))." }
      else { Warn "$($f.FullName) is the $($ThirdParty[$h.ToLower()]) build of the spider bot (SHA-256 $($h.ToLower())), as reported by the HoneypotFind project (github.com/ryzetv7505/HoneypotFind). We did not capture this file ourselves." }
      More "Do not run it. Disconnect the machine from the network and investigate how it arrived."
    }
  }
  if ($hits -eq 0) { Ok "$done files compared with $($Hashes.Count) captured malware files and $($ThirdParty.Count) reported by another researcher: no match." }
  More "Checked: your temporary folder, the Windows temporary folder, the Public folder and Downloads, three levels deep, files under 20 MB."
  More "Most files our decoys have captured were built for Linux devices and Android. The Windows ones so far are P2PInfect's Windows build and its Windows miner (13 and 17 December)."
}

# ---- 4. malware servers --------------------------------------------------------------------------------
Head "4. Servers captured malware takes orders from"
# 1.6.1: servers this scanner names itself, with what we know of each, besides the ones in the list. The bot puts a new
# random label in front of its two names for every question, so the names are matched whatever stands before them.
$Named = @{
  "yummycandybar.st" = "the name the cozykoala bot's December build asks for its control servers, with a new random label in front each time"
  "rudolphrescueshop.st" = "the name the cozykoala bot's December build asks for the server that collects guessed passwords and hands out the bot"
  "193.160.32.188" = "a control server of the cozykoala bot (it answered as one on 24 December, on port 8388)"
  "103.149.87.59" = "a control server of the cozykoala bot (it has given a stand-in of ours orders)"
  "103.146.123.215" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 25 December, on port 8443)"
  "195.85.115.115" = "a control server of the cozykoala bot (its DNS record names it and the bot tried it in our sealed lab; we have not seen it answer)"
  "103.153.68.126" = "the cozykoala bot's download server (HTTP, TFTP and FTP); it also receives the passwords the bots guess"
  "213.177.179.173" = "the Hagaseca worm's control server since 23 December (test.hagaseca.com, port 443)"
  "82.147.84.96" = "the Hagaseca worm's control server until 23 December (test.hagaseca.com, port 443)"
  "test.hagaseca.com" = "the name of the Hagaseca worm's control server"
  "185.81.115.158" = "the server whose NFS share a camera attack of 23 December mounts to run a script from it"
  "cottoncandybox.ch" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "woofwoofimapuppy.st" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "catmeowcat.st" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "dogwofwof.st" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "ihatecats.ch" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "ihatekitty.com" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "makka.ax" = "one of the seven names the cozykoala bot's build for video recorders asks for its control servers, with a new random label in front each time"
  "162.248.101.86" = "a control server of the cozykoala bot (it has given a stand-in of ours orders since 25 December, on port 2086)"
  "162.248.101.93" = "a control server of the cozykoala bot (it has given a stand-in of ours orders, on ports 2083, 2086, 5555, 6969 and 8080)"
  "162.248.101.136" = "a control server of the cozykoala bot (the DNS record of its build for video recorders names it; we have not seen it answer)"
  "103.163.215.1" = "a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 December and 1 January, on ports 5060 and 9090)"
  "103.163.215.109" = "a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 and 31 December, on ports 2052, 7070 and 16385)"
  "162.248.101.77" = "a control server of the cozykoala bot (it gave a stand-in of ours orders between 26 and 31 December, on ports 6881 and 8008)"
  "162.248.101.134" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 31 December, on port 8086)"
  "162.248.100.153" = "a control server of the cozykoala bot (it has given a stand-in of ours orders since 31 December, on ports 5555 and 8443)"
  "162.248.101.188" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 1 January, on port 2086)"
  "162.248.101.211" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 2 January, on port 6969)"
  "162.248.100.97" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 2 January, on port 16385)"
  "107.150.98.56" = "a control server of the cozykoala bot (it gave a stand-in of ours orders on 24 December, on ports 4444 and 6969)"
  "drisneycdn.com" = "the name the KATARU bot (akataru generation) asks for its control server; its updates come from port 7768 of the same name"
  "72.56.52.9" = "the KATARU bot's fixed server: control on TCP 443, files on TCP 7768 and by TFTP (UDP 69); it gave a stand-in of ours orders at the end of December; it also hands files out over NFS (72.56.52.9:/nfs)"
  "31.57.225.121" = "an address the KATARU bot's name led to on 24 December (control on TCP 443; we did not contact it)"
  "38.134.148.245" = "an address the KATARU bot's name led to on 24 December (control on TCP 443; it gave a stand-in of ours orders at the end of December)"
  "82.27.100.199" = "an address the KATARU bot's name led to on 24 December (control on TCP 443; it gave a stand-in of ours orders at the end of December)"
  "151.244.111.16" = "a control server of the KATARU bot (control on TCP 443; it gave a stand-in of ours orders on 31 December)"
  "202.155.10.159" = "a control server of the KATARU bot (control on TCP 443; it gave a stand-in of ours an order on 1 January)"
  "175.119.7.220" = "the server an attack on PostgreSQL databases of 1 January downloads its next script from (TCP port 81)"
}
# 1.7.5: addresses that stood in the Outlaw botnet's public control list: its IRC client reads its server from the newest memo
# of one Solana wallet, and everybody can read the older memos. We have seen none of these addresses attack and have contacted
# none, and an old one can belong to somebody else by now, so they are only worth a look.
$Memo = @(
  "94.26.106.154", "94.26.106.155", "94.26.106.157", "102.135.110.100", "130.12.181.185",
  "176.65.137.45", "176.65.138.225", "176.65.139.131", "179.43.139.82", "179.43.139.84",
  "179.43.139.85", "179.43.139.86", "179.43.180.82", "179.43.180.84", "179.43.180.85",
  "179.43.180.86", "209.99.184.59", "209.99.186.23", "209.99.187.3", "209.99.187.89"
)
$MemoSay = "an address named in the public control list of the Outlaw botnet (memos of a Solana wallet, 19 November to 2 January)"
$MemoMore = "Worth a look, not proof: we have not seen this address attack and have not contacted it, and an older one can have a new user by now. The botnet's client runs on Linux, as a Perl program that calls itself rsync, and uses TCP port 443."
# 1.7.2: does a text name this server? An address must stand whole: 103.163.215.1 is not in 103.163.215.100.
function Mentions([string]$text, [string]$server) {
  if ($text.IndexOf($server, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
  if ($server -notmatch "^[0-9.]+$") { return $true }
  return $text -match "(^|[^0-9.])$([Regex]::Escape($server))([^0-9]|$)"
}
if ($Control.Count + $Named.Count -eq 0) { Info "The list has no malware servers at the moment." }
else {
  $needles = @(@($Control | ForEach-Object {
    $v = $_[2]
    if ($_[1] -eq "ip:port") { $v -replace ":\d+$", "" }
    elseif ($_[1] -eq "url") { ($v -replace "^[a-z]+://", "") -replace "[/:].*$", "" }
    else { $v }
  }) + @($Named.Keys) | Sort-Object -Unique)
  $peers = @(Get-NetTCPConnection | Where-Object { $_.State -ne "Listen" } | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)
  $peerHits = @($peers | Where-Object { $needles -contains $_ })
  if ($peerHits.Count -gt 0) {
    foreach ($p in $peerHits) { Warn "This machine has an open connection with $p, a server our captured malware downloads from or takes orders from."; if ($Named.ContainsKey("$p")) { More "It is $($Named["$p"])." } }
    More "Find the program: Get-NetTCPConnection -RemoteAddress <address> | Select OwningProcess, then Get-Process -Id <number>. Disconnect the machine from the network."
  } else { Ok "No open connection with any of the $($needles.Count) malware servers." }
  foreach ($p in @($peers | Where-Object { $Memo -contains $_ -and $needles -notcontains $_ })) { Look "This machine has an open connection with $p, $MemoSay."; More "$MemoMore Find the program with Get-NetTCPConnection -RemoteAddress $p." }
  $names = @($needles | Where-Object { $_ -match "[A-Za-z]" })
  # Windows shows every name in the hosts file as a recent lookup. Those are judged by their hosts line below, not here.
  $hosts = Join-Path $env:windir "System32\drivers\etc\hosts"
  $hostLines = @(if (Test-Path -LiteralPath $hosts) { Get-Content -LiteralPath $hosts | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") } })
  $hostNames = @($hostLines | ForEach-Object { ($_.Trim() -split "\s+") | Select-Object -Skip 1 } | ForEach-Object { $_.ToLower() })
  $dns = @(Get-DnsClientCache | ForEach-Object { $_.Entry } | Where-Object { $hostNames -notcontains "$_".ToLower() } | Sort-Object -Unique | Where-Object { $e = $_; @($names | Where-Object { $e -eq $_ -or $e.EndsWith(".$_") }).Count -gt 0 })
  if ($dns.Count -gt 0) { foreach ($d in $dns) { Warn "This machine recently looked up $d, a name our captured malware uses to find its server."; foreach ($k in $Named.Keys) { if ("$d" -eq $k -or "$d".EndsWith(".$k")) { More "$k is $($Named[$k])." } } }; More "Some program on this machine asked for that name. Find out which before anything else." }
  elseif (Get-Command Get-DnsClientCache) { Ok "None of the malware server names is in the recent name lookups." }
  $start = New-Object System.Collections.Generic.List[string]
  foreach ($t in @(Get-ScheduledTask)) { foreach ($a in @($t.Actions)) { $start.Add(("Scheduled task '{0}{1}': {2} {3}" -f $t.TaskPath, $t.TaskName, $a.Execute, $a.Arguments)) } }
  foreach ($k in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce")) {
    $item = if (Test-Path -Path $k) { Get-ItemProperty -Path $k } else { $null }
    if ($item) { foreach ($p in $item.PSObject.Properties) { if ($p.Name -notlike "PS*") { $start.Add("Start-up entry '$($p.Name)' in ${k}: $($p.Value)") } } }
  }
  # A hosts line that sends a malware name to 0.0.0.0 or 127.0.0.1 is a block, not a sign of trouble; any other address is.
  foreach ($l in $hostLines) { if ($l.Trim() -notmatch "^(0\.0\.0\.0|127\.|::1?\s)") { $start.Add("hosts file: $l") } }
  $startHits = @($start | Where-Object { $s = $_; @($needles | Where-Object { Mentions $s $_ }).Count -gt 0 })
  if ($startHits.Count -gt 0) { foreach ($s in $startHits) { Warn "$s"; foreach ($k in $Named.Keys) { if (Mentions $s $k) { More "$k is $($Named[$k])." } } }; More "These run by themselves and mention a malware server. If you did not create them, treat the machine as broken into." }
  else { Ok "No scheduled task, start-up entry or hosts line mentions a malware server ($($start.Count) entries read)." }
}

# ---- 5. web folders ------------------------------------------------------------------------------------
Head "5. Secret files inside web folders"
$roots = @("C:\inetpub\wwwroot", "C:\xampp\htdocs", "C:\wamp64\www", "C:\wamp\www", "C:\nginx\html", "C:\laragon\www") | Where-Object { Test-Path -LiteralPath $_ }
$webDirs = New-Object System.Collections.Generic.List[string]
foreach ($r in $roots) {
  $webDirs.Add($r)
  foreach ($d in @(Get-ChildItem -LiteralPath $r -Directory -Force | Select-Object -First 40)) {
    $webDirs.Add($d.FullName)
    foreach ($sub in @("public", "public_html", "htdocs", "web")) { $p = Join-Path $d.FullName $sub; if (Test-Path -LiteralPath $p) { $webDirs.Add($p) } }
  }
}
if ($webDirs.Count -eq 0) {
  Ok "No web folder found in the usual places."
  More "If this machine serves a website from another folder, look there for .env, .git and backup files yourself."
} else {
  $found = $false
  foreach ($d in $webDirs) {
    foreach ($p in $Paths) {
      $f = Join-Path $d ($p[1].TrimStart("/") -replace "/", "\")
      if (Test-Path -LiteralPath $f -PathType Leaf) {
        if ((Get-Item -LiteralPath $f -Force).Length -gt 0) { $found = $true; Warn "$f sits inside a web folder. $($p[2]) attacker addresses asked our websites for exactly this file." }
      }
    }
  }
  if ($found) {
    More "If the web server serves these files, anyone can read the secrets in them. Open the address in a browser to check,"
    More "move the file out of the web folder, and change every password or key it holds."
  } else { Ok "$($webDirs.Count) web folders checked for $($Paths.Count) files attackers ask for: none present." }
}

# ---- the logs, read once for sections 6 and 8 ----------------------------------------------------------
$events = @()
$FailBy = @{}                                                       # address -> failed sign-ins (Windows and OpenSSH)
$SshPw = New-Object System.Collections.Generic.List[object]          # successful SSH password sign-ins: address, user, time
$Accepted = New-Object System.Collections.Generic.List[object]       # successful network sign-ins: address, user, how
if ($IsAdmin) {
  $events = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624, 4625; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 60000)
  foreach ($e in $events) {
    if ($e.Id -eq 4624) {
      $ip = [string]$e.Properties[18].Value; $type = [string]$e.Properties[8].Value; $user = [string]$e.Properties[5].Value
      if (($type -eq "3" -or $type -eq "10") -and $ip -and $ip -ne "-" -and $ip -ne "127.0.0.1" -and $ip -ne "::1") { $Accepted.Add(@($ip, $user, "Windows sign-in (type $type)")) }
    } else {
      $ip = [string]$e.Properties[19].Value
      if ($ip -and $ip -ne "-" -and $ip -ne "127.0.0.1" -and $ip -ne "::1") { $FailBy[$ip] = 1 + [int]$FailBy[$ip] }
    }
  }
  foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = "OpenSSH/Operational"; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 30000)) {
    $m = [string]$e.Message
    if ($m -match "Failed password for (invalid user )?\S+ from (\S+)") { $FailBy[$matches[2]] = 1 + [int]$FailBy[$matches[2]] }
    elseif ($m -match "Accepted (password|keyboard-interactive\S*) for (\S+) from (\S+)") { $Accepted.Add(@($matches[3], $matches[2], "SSH password")); if ($matches[1] -eq "password") { $SshPw.Add(@(($matches[3] -replace "^::ffff:", ""), $matches[2], $e.TimeCreated)) } }
  }
}
$iis = @(Get-ChildItem -Path "C:\inetpub\logs\LogFiles\*\*.log" | Sort-Object LastWriteTime -Descending | Select-Object -First 6)
$WebLines = New-Object System.Collections.Generic.List[object]       # ip, method, url, status, path, user agent, protocol version, date and time, referring page, log file
foreach ($log in $iis) {
  $iIp = -1; $iStem = -1; $iQuery = -1; $iStatus = -1; $iMethod = -1; $iUa = -1; $iVer = -1; $iDate = -1; $iTime = -1; $iRef = -1
  foreach ($line in @(Get-Content -LiteralPath $log.FullName -Tail 200000)) {
    if ($line.StartsWith("#Fields:")) {
      $f = $line.Substring(8).Trim() -split " "
      $iIp = [Array]::IndexOf($f, "c-ip"); $iStem = [Array]::IndexOf($f, "cs-uri-stem"); $iQuery = [Array]::IndexOf($f, "cs-uri-query"); $iStatus = [Array]::IndexOf($f, "sc-status"); $iMethod = [Array]::IndexOf($f, "cs-method"); $iUa = [Array]::IndexOf($f, "cs(User-Agent)"); $iVer = [Array]::IndexOf($f, "cs-version")
      $iDate = [Array]::IndexOf($f, "date"); $iTime = [Array]::IndexOf($f, "time"); $iRef = [Array]::IndexOf($f, "cs(Referer)")
      continue
    }
    if ($line.StartsWith("#") -or $iStem -lt 0) { continue }
    $c = $line -split " "
    $stem = $c[$iStem]; $status = if ($iStatus -ge 0 -and $iStatus -lt $c.Count) { $c[$iStatus] } else { "" }
    $url = if ($iQuery -ge 0 -and $iQuery -lt $c.Count -and $c[$iQuery] -ne "-") { "$stem`?$($c[$iQuery])" } else { $stem }
    $ip = if ($iIp -ge 0 -and $iIp -lt $c.Count) { $c[$iIp] } else { "" }
    $method = if ($iMethod -ge 0 -and $iMethod -lt $c.Count) { $c[$iMethod] } else { "" }
    $ua = if ($iUa -ge 0 -and $iUa -lt $c.Count) { $c[$iUa] } else { "" }
    $ver = if ($iVer -ge 0 -and $iVer -lt $c.Count) { $c[$iVer] } else { "" }
    $when = if ($iDate -ge 0 -and $iTime -ge 0 -and $iTime -lt $c.Count -and $iDate -lt $c.Count) { "$($c[$iDate]) $($c[$iTime])" } else { "" }
    $ref = if ($iRef -ge 0 -and $iRef -lt $c.Count) { $c[$iRef] } else { "" }
    $WebLines.Add(@($ip, $method, $url, $status, $stem, $ua, $ver, $when, $ref, $log.FullName))
  }
}

# ---- 6. logs -------------------------------------------------------------------------------------------
Head "6. This machine's logs, against the addresses that attacked us"
if ($Addr.Count -eq 0) { Skip "The address list could not be downloaded." }
else {
  if (-not $IsAdmin) { Skip "The Windows sign-in log cannot be read without administrator rights." }
  else {
    $okHits = @{}
    foreach ($a in $Accepted) { if ($Addr.Contains($a[0])) { $okHits["$($a[0]) as '$($a[1])' ($($a[2]))"] = $true } }
    $failed = @($FailBy.Keys | Where-Object { $Addr.Contains($_) })
    if ($okHits.Count -gt 0) {
      foreach ($k in $okHits.Keys) { Warn "A sign-in from the network SUCCEEDED from $k. That address attacked our decoys or servers." }
      More "Unless that address is yours (a shared or reassigned address can be), treat the account as taken over: change its password and review what it did."
    } else { Ok "No successful network sign-in from an address that attacked us ($($events.Count) sign-in records of the last 14 days read)." }
    Info "$($failed.Count) of the addresses that attacked us also tried to sign in to this machine and failed ($($FailBy.Count) failing sources in the log)."
    if ($failed.Count -gt 0) { More "That means a sign-in service on this machine is reachable from the internet. Find out which, and close it or put it behind a VPN." }
  }
  if ($iis.Count -eq 0) { Info "No IIS web server log found." }
  else {
    $pathSet = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Paths) { [void]$pathSet.Add($p[1]) }
    # Case-insensitive, as -match is: percent-encoding may be written %7b or %7B, and Log4j reads ${JnDi: like ${jndi:.
    # CultureInvariant: under a Turkish culture a plain IgnoreCase folds I to a dotless i and misses JNDI.
    $RxOpt = [Text.RegularExpressions.RegexOptions]"IgnoreCase, CultureInvariant"
    # The CVEs in $LocalCves are left to the 1.6.0 and 1.7.2 checks further down, which say more.
    $rx = @(foreach ($x in $Exploits) { if (($x.Count -lt 6 -or $x[5] -ne "product") -and $LocalCves -notcontains $x[1]) { try { [pscustomobject]@{ Cve = $x[1]; Product = $x[2]; Rx = New-Object Regex ($x[3], $RxOpt); Total = 0; Good = 0 } } catch { } } })
    # Besides the list, the cloud key and build files the stolen-secrets checkers asked our sites for by name since
    # 10 December (Google Cloud key files, GitHub Actions and GitLab CI files, the Symfony phpinfo page).
    $secretRx = New-Object Regex ('(gcpkey|gcp[-_]key|service[-_]account|application_default_credentials)[^/]*\.json$|/\.github/workflows/[^/]+\.ya?ml$|/\.gitlab-ci\.yml$|/_profiler/phpinfo', $RxOpt)
    $visitors = New-Object System.Collections.Generic.HashSet[string]; $pathHits = @{}; $pathAddr = @{}
    $servedTo = New-Object System.Collections.Generic.HashSet[string]
    foreach ($w in $WebLines) {
      if ($w[0]) { [void]$visitors.Add($w[0]) }
      if ($w[3].StartsWith("2") -and ($pathSet.Contains($w[4]) -or $secretRx.IsMatch($w[4]))) {
        $pathHits[$w[4]] = 1 + [int]$pathHits[$w[4]]
        if (-not $pathAddr.ContainsKey($w[4])) { $pathAddr[$w[4]] = New-Object System.Collections.Generic.HashSet[string] }
        [void]$pathAddr[$w[4]].Add($w[0]); [void]$servedTo.Add($w[0])
      }
      foreach ($r in $rx) { if ($r.Rx.IsMatch($w[2])) { $r.Total++; if ($w[3].StartsWith("2")) { $r.Good++ } } }
    }
    $n = @($visitors | Where-Object { $Addr.Contains($_) }).Count
    Info "$n of the addresses that attacked us also visited this web server ($($WebLines.Count) log lines, $($visitors.Count) visitor addresses)."
    if ($pathHits.Count -gt 0) {
      foreach ($k in $pathHits.Keys) { Warn "This web server answered $($pathHits[$k]) requests for $k with success, to $($pathAddr[$k].Count) different addresses. That is one of the files attackers ask websites for." }
      More "In all, $($servedTo.Count) different addresses were served at least one of these files. On our decoys stolen-secrets checkers used such files within seconds."
      More "Open that address yourself. If it returns the real file, move it out of the web folder and change every secret in it."
    } else { Ok "No request for a file attackers look for was answered with success." }
    $seenAny = $false
    foreach ($r in $rx) {
      if ($r.Total -eq 0) { continue }
      $seenAny = $true
      if ($r.Good -gt 0) { Warn "$($r.Cve) ($($r.Product)): $($r.Total) attempts in the log, $($r.Good) answered with success."; More "If this machine runs $($r.Product), check its version against the fix for $($r.Cve) now." }
      else { Look "$($r.Cve) ($($r.Product)): $($r.Total) attempts in the log, none answered with success." }
    }
    if (-not $seenAny) { Ok "None of the exploit patterns we watch for appears in the web log." }
  }
}

# ---- 7. signs and settings -----------------------------------------------------------------------------
Head "7. Signs and settings of the attacks we recorded"
$before = Flagged
# MySQL ransom bot: its note database, and setting files that switch passwords off.
$myDirs = @(Get-Item -Path "C:\ProgramData\MySQL\*\Data", "C:\xampp\mysql\data", "C:\wamp64\bin\mysql\*\data", "C:\laragon\data\mysql*" | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName })
foreach ($d in $myDirs) {
  foreach ($r in @(Get-ChildItem -LiteralPath $d -Directory -Filter "recover_your_data*")) {
    Warn "$($r.FullName) exists: the MySQL ransom bot creates this database for its note, then drops your tables and databases. Nobody receives a copy of the data."
    More "Do not pay. Restore from a backup, set a strong root password and keep port 3306 off the internet."
  }
  foreach ($e in @(Get-ChildItem -LiteralPath $d -File -Filter "*.err")) { if (Select-String -LiteralPath $e.FullName -SimpleMatch "RECOVER_YOUR_DATA" -Quiet) { Warn "$($e.FullName) mentions RECOVER_YOUR_DATA, the database the MySQL ransom bot creates for its note." } }
}
$myIni = @(Get-Item -Path "C:\ProgramData\MySQL\*\my.ini", "C:\xampp\mysql\bin\my.ini", "C:\wamp64\bin\mysql\*\my.ini", "C:\laragon\bin\mysql\*\my.ini", "C:\Program Files\MySQL\*\my.ini" | Where-Object { -not $_.PSIsContainer } | ForEach-Object { $_.FullName })
foreach ($f in $myIni) { if (Select-String -LiteralPath $f -Pattern "^\s*skip[-_]grant[-_]tables" -Quiet) { Warn "$f has skip-grant-tables: MySQL lets anyone in as root without a password. The ransom bot on our decoy wiped databases reached that way." } }
# SQL Server: the command shell option switched on (the attacker on our decoy did this after guessing the password), and guessing waves.
foreach ($f in @(Get-ChildItem -Path "C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Log\ERRORLOG*" -File)) {
  if (Select-String -LiteralPath $f.FullName -SimpleMatch "Configuration option '$XpCmd' changed from 0 to 1" -Quiet) {
    Warn "$($f.FullName) shows $XpCmd being switched on. On our decoy an attacker guessed the sa password, switched it on and ran commands through it."
    More "Unless you did that, change every SQL Server password, switch $XpCmd off and keep port 1433 off the internet."
  }
  $n = @(Select-String -LiteralPath $f.FullName -Pattern "Login failed for user").Count
  if ($n -ge 20) { Look "$($f.FullName) has $n failed SQL Server sign-ins. Attackers guessed 266 password pairs against SQL Server on our decoys." }
}
# Redis on Windows.
$redisConf = @(Get-Item -Path "C:\Program Files\Redis\*.conf", "C:\Redis\*.conf" | Where-Object { -not $_.PSIsContainer } | ForEach-Object { $_.FullName })
foreach ($f in $redisConf) {
  if (-not (Select-String -LiteralPath $f -Pattern "^\s*requirepass\s+\S" -Quiet) -and $Open.ContainsKey(6379)) {
    Warn "Redis ($f) has no password and accepts connections from other machines. On our decoy attackers used such a Redis to plant timers and load their own module."
  }
}
# Docker: an API on TCP without TLS.
foreach ($f in @((Join-Path $env:ProgramData "docker\config\daemon.json"), (Join-Path $env:USERPROFILE ".docker\daemon.json"))) {
  if ((Test-Path -LiteralPath $f) -and (Select-String -LiteralPath $f -SimpleMatch "tcp://" -Quiet) -and -not (Select-String -LiteralPath $f -Pattern '"tlsverify"\s*:\s*true' -Quiet)) {
    Look "$f makes Docker answer on a TCP address without TLS. Anyone who reaches it controls the machine; on our decoy attackers started their own containers this way."
  }
}
# Docker Desktop or Docker Engine: the container of the proxy plant (name a4-<port>, a command that fetches :8899/d?p= or prints A4OK).
if (Get-Command docker -ErrorAction SilentlyContinue) {
  $dps = @()
  try { $dps = @(& docker ps -a --no-trunc --format "{{.Names}}`t{{.Command}}" 2>$null) } catch { $dps = @() }
  foreach ($line in $dps) {
    $parts = ([string]$line) -split "`t", 2
    if ($parts[0] -match "^a4-[0-9]+$" -or ($parts.Count -gt 1 -and $parts[1] -match "8899/d\?p=[0-9]|A4OK|\.a4m2")) {
      Warn "Docker container $($parts[0]) looks like the proxy plant we recorded on 7 December (name a4-<port>, or a command that fetches :8899/d?p= or prints A4OK)."
      More "Read it with docker inspect, then remove it (docker rm -f), and close the Docker API: it was started by someone from outside. Paper: $Base/en/research/malware-analysis/wordpress-admin-hiding-plugin-docker-socks-proxy/"
    }
  }
}
# P2PInfect's Windows build sets four firewall rules named redisb, redisa, outall and selfa, all shown as "Microsoft Sync"
# (read in the build on 20 December; Unit 42's 2023 report names the display name).
$P2P = "$Base/en/research/malware-analysis/p2pinfect-ssh-peer-list-decoded/"
$p2pBefore = Flagged   # 1.5.5: a .exe.bak counts only next to another P2PInfect finding (end of this block)
# 1.5.5: the worm reads files named linux, windows, miner, winminer and arm_linux (and their _sign twins) from its own
# folder, checks them and deletes them (read in its Windows build on 20 December).
$P2PShort = "The worm deletes such files after reading them, so they last only moments; still there, they point to a copy that did not start, or to one set up to keep them (our reading)."
$p2pRuleNames = @("redisb", "redisa", "outall", "selfa")
$p2pRules = @(@(Get-NetFirewallRule -DisplayName "Microsoft Sync" -ErrorAction SilentlyContinue) + @(Get-NetFirewallRule -Name $p2pRuleNames -ErrorAction SilentlyContinue) | Where-Object { $_ } | Sort-Object Name -Unique)
foreach ($rule in $p2pRules) {
  $prog = [string](($rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program)
  $port = [string](($rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue).LocalPort)
  if ($p2pRuleNames -contains [string]$rule.Name) {
    Warn "A firewall rule has the name $($rule.Name) (shown as ""$($rule.DisplayName)"", direction $($rule.Direction), port $port). P2PInfect's Windows build sets four rules named redisb, redisa, outall and selfa, all shown as ""Microsoft Sync"": Redis port 6379 closed to all but its current clients, all outbound traffic allowed, its own port opened."
  } else {
    $msg = "A firewall rule is named ""Microsoft Sync"" (direction $($rule.Direction), program $prog, port $port). P2PInfect's Windows build names its firewall rules exactly so."
    if ($prog -match "\\(Temp|AppData|Users\\Public|ProgramData)\\") { Warn "$msg The program sits in a folder malware writes to." } else { Look $msg }
  }
  More "If you did not create it, look for the other P2PInfect signs below (a task and a start-up value named Microsoft Sync, svchost.exe in a temporary folder). Paper: $P2P"
}
# P2PInfect's Windows miner (17 December): XMRig 6.19.2 rebuilt by its operator, pushed as winminer next to a 1,029-byte
# winminer_sign (1,024 bytes, then 00 00 00 40 or 00 00 00 1e and a file number). It holds two configurations. The visible
# one (pool.supportxmr.com:443, $P2PWallet) is never read. 1.5.6: the one it loads is hidden in the file (XOR by position
# modulo 255, then base64): pool auto.c3pool.org:19999 without TLS, $P2PWallet2, in the background, with every log line
# removed. Cado Security published $P2PWallet in 2024 for the Linux miner; both wallets mark the same operator.
# The wallets are written in two parts, so that this script and its report never hold one whole and never match themselves.
$P2PWallet = "4BDcc1fBZ26HAzPpYHKczqe95AKoURDM6Emnw" + "bPfWBqJHgLEXaZSpQYM8pym2Jt8JJRNT5vjKHAU1B1mmCCJT9vJHaG2QRL"
$P2PWallet2 = "47942TgZFRHLDtx4YPDrGcQsNHqW2Wju9" + "gv3zh9ZeLRJKTE7ngjWqvs6ALhXyi1BsgXTwf6PvTskLXsjxJi22gZcVopD1Lp"
$P2PMinerNote = "The miner writes no log and shows no window (it runs in the background), so look for it by its folder, its name and its connection, not by log lines."
foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
  $cl = [string]$p.CommandLine; $pn = [string]$p.Name
  if ($cl.Contains($P2PWallet)) { Warn "Process $($p.ProcessId) ($pn) carries the Monero wallet of P2PInfect's miner (4BDcc1fB...QRL) in its command line: Cado Security published it in 2024 for P2PInfect's Linux miner; it mines for that operator."; More "Program file: $($p.ExecutablePath). Stop it, delete the file and look for how it started (scheduled tasks, start-up entries). Paper: $P2P" }
  elseif ($cl.Contains($P2PWallet2)) { Warn "Process $($p.ProcessId) ($pn) carries the hidden Monero wallet of P2PInfect's Windows miner (47942TgZ...D1Lp) in its command line: the wallet that miner really mines to, at auto.c3pool.org:19999."; More "Program file: $($p.ExecutablePath). Stop it, delete the file and look for how it started (scheduled tasks, start-up entries). Paper: $P2P" }
  elseif ($cl -match "supportxmr\.com") { Look "Process $($p.ProcessId) ($pn) names pool.supportxmr.com in its command line, a public Monero mining pool. P2PInfect's Windows miner names it only in a configuration it never loads (it mines at auto.c3pool.org:19999); many other miners use this pool. Make sure this miner is yours." }
  elseif ($cl -match "c3pool\.org") { Look "Process $($p.ProcessId) ($pn) names c3pool.org, a public Monero mining pool, in its command line. P2PInfect's Windows miner mines at auto.c3pool.org:19999, but many other miners use c3pool too: on its own a weak sign, strong with the miner's wallet or another P2PInfect sign. Make sure this miner is yours." }
  elseif ($pn -match "^winminer(\.exe)?$") { Warn "Process $($p.ProcessId) is named $pn, the name P2PInfect gives its Windows miner (XMRig). Program file: $($p.ExecutablePath)"; More "Paper: $P2P" }
}
$minerDirs = @($env:TEMP, (Join-Path $env:windir "Temp"), $env:PUBLIC, (Join-Path $env:USERPROFILE "Downloads"), $env:ProgramData, $env:APPDATA, $env:LOCALAPPDATA) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
foreach ($d in $minerDirs) {
  foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 2MB } | Select-Object -First 4000)) {
    if ($f.Name -like "*_sign") {
      $signedName = $f.Name.Substring(0, $f.Name.Length - 5)
      $pair = (@("linux", "windows", "miner", "winminer", "arm_linux") -contains $signedName) -and (Test-Path -LiteralPath (Join-Path $f.DirectoryName $signedName) -PathType Leaf)
      $lay = $false
      if ($f.Length -eq 1029) {
        $b = New-Object byte[] 1029
        $fs = $null
        try { $fs = [IO.File]::OpenRead($f.FullName); [void]$fs.Read($b, 0, 1029) } catch { } finally { if ($fs) { $fs.Close() } }
        $lay = ($b[1024] -eq 0 -and $b[1025] -eq 0 -and $b[1026] -eq 0 -and ($b[1027] -eq 0x40 -or $b[1027] -eq 0x1e))
      }
      # 1.6.0: the last byte is the file's number; 5 was read in the ARM build of 20 December (no arm_linux_sign was captured)
      $num = ""
      if ($lay) { switch ([int]$b[1028]) { 1 { $num = " Its file number is 1: linux." } 2 { $num = " Its file number is 2: windows." } 3 { $num = " Its file number is 3: miner." } 4 { $num = " Its file number is 4: winminer." } 5 { $num = " Its file number is 5: arm_linux, the ARM build." } } }
      if ($pair) {
        Warn "$($f.FullName) sits next to a file named $signedName. P2PInfect keeps each build it holds (linux, windows, miner, winminer, arm_linux) next to a signature file named so."
        if ($lay) { More "Its layout matches: 1,029 bytes ending in 00 00 00 40 or 00 00 00 1e and a file number, as in the four signature files our decoy captured on 17 December.$num" }
        More $P2PShort; More "Paper: $P2P"
      } elseif ($lay) {
        Warn "$($f.FullName) has 1,029 bytes ending in 00 00 00 40 or 00 00 00 1e and a file number, the layout of the four P2PInfect signature files our decoy captured on 17 December.$num"
        More "P2PInfect checks each build against such a file before it uses or serves it. Look for the program next to it. $P2PShort Paper: $P2P"
      }
    } elseif ($f.Name -match "^winminer(\.exe)?$") {
      $mz = $false
      try { $fs = [IO.File]::OpenRead($f.FullName); $mz = ($fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A); $fs.Close() } catch { }
      if ($mz) { Warn "$($f.FullName) is a program named winminer, the name P2PInfect gives its Windows miner (XMRig)."; More "Do not run it. Paper: $P2P" }
      else { Look "$($f.FullName) has the name P2PInfect gives its Windows miner, but it is not a program." }
    } elseif ($f.Extension -match "^\.(json|cmd|bat|ps1|vbs|conf|cfg|ini)$" -and $f.Length -lt 1MB -and $f.FullName -notlike "*acidripp-scan*") {
      $w1 = [bool](Select-String -LiteralPath $f.FullName -SimpleMatch $P2PWallet -Quiet -ErrorAction SilentlyContinue)
      $w2 = [bool](Select-String -LiteralPath $f.FullName -SimpleMatch $P2PWallet2 -Quiet -ErrorAction SilentlyContinue)
      if ($w1) { Warn "$($f.FullName) names the Monero wallet of P2PInfect's miner (4BDcc1fB...QRL). Cado Security published it in 2024 for P2PInfect's Linux miner, and it stands in the visible configuration of the Windows miner our decoy captured on 17 December. The miner loads a hidden configuration instead (pool auto.c3pool.org:19999 and another wallet), so this wallet marks the same operator, not where that miner mines." }
      if ($w2) { Warn "$($f.FullName) names the hidden Monero wallet of P2PInfect's Windows miner (47942TgZ...D1Lp, pool auto.c3pool.org:19999 without TLS): the configuration that miner really loads, hidden in the file we captured on 17 December." }
      if ($w1 -or $w2) { More "Find and stop the miner (it uses every processor core). $P2PMinerNote Paper: $P2P" }
    }
  }
}
if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
  # A hosts line that sends the pool to 0.0.0.0 or 127.0.0.1 blocks it; that is not a finding.
  # 1.5.6: c3pool too (the miner's hidden configuration), judged the same way.
  $pool = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { "$($_.Entry)".ToLower() -match "(^|\.)(supportxmr\.com|c3pool\.org)$" -and "$($_.Data)" -notmatch "^(0\.0\.0\.0|127\.|::1?$)" } | ForEach-Object { $_.Entry } | Sort-Object -Unique)
  foreach ($e in $pool) {
    if ("$e".ToLower().EndsWith("c3pool.org")) {
      Look "This machine recently looked up $e, a public Monero mining pool. P2PInfect's Windows miner mines at auto.c3pool.org on port 19999 without TLS (the configuration hidden in the file). Many other miners use c3pool too, so on its own this is a weak sign; with the miner's wallet or another P2PInfect sign above it is a strong one."
      More "Find the program: Get-NetTCPConnection -RemotePort 19999 | Select RemoteAddress, OwningProcess, then Get-Process -Id <number>. Paper: $P2P"
    } else {
      Look "This machine recently looked up $e, a public Monero mining pool. P2PInfect's Windows miner names it only in a configuration it never loads (it mines at auto.c3pool.org:19999); many other miners use this pool. Make sure a miner on this machine is yours."
      More "Find the program: Get-NetTCPConnection -RemotePort 443 | Select RemoteAddress, OwningProcess, then Get-Process -Id <number>. Paper: $P2P"
    }
  }
}
# 1.5.6: a process connected to remote port 19999, the port of the miner's hidden pool. The pool is public, so this is
# worth a look; a warning when the program has a name of 10 letters or digits outside the Windows folder or sits next
# to .cache.db, as the miner the worm writes into its own folder does.
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
  foreach ($c in @(Get-NetTCPConnection -RemotePort 19999 -State Established -ErrorAction SilentlyContinue | Sort-Object OwningProcess, RemoteAddress -Unique)) {
    $cp = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$c.OwningProcess)" -ErrorAction SilentlyContinue
    $cep = [string]$cp.ExecutablePath; $cpn = if ($cp) { [string]$cp.Name } else { "program not readable" }
    $why = @()
    if ($cep -and [IO.Path]::GetFileName($cep) -cmatch '^[A-Za-z0-9]{10}\.(exe|EXE)$' -and $cep -notmatch '^[A-Za-z]:\\Windows\\') { $why += "has a program name of 10 letters or digits" }
    if ($cep -and (Test-Path -LiteralPath (Join-Path ([IO.Path]::GetDirectoryName($cep)) ".cache.db"))) { $why += "sits next to .cache.db" }
    $msg = "Process $($c.OwningProcess) ($cpn) is connected to $($c.RemoteAddress) on port 19999. P2PInfect's Windows miner mines at auto.c3pool.org on this port without TLS (the configuration hidden in the file)."
    if ($why.Count) { Warn "$msg This one $($why -join ' and '), like the miner the worm writes into its own folder."; More "Program file: $cep. $P2PMinerNote Paper: $P2P" }
    else { Look "$msg c3pool is a public pool used by many miners and other programs may use this port, so on its own this is a weak sign; with the miner's wallet or another P2PInfect sign it is a strong one."; More "Program file: $cep. Make sure the miner is yours." }
  }
}
# P2PInfect's Windows build, decompiled on 20 December (read in the code, not run): it takes the mutex hello_botnet,
# deletes every scheduled task, writes a monitor to %TMP%\svchost.exe that sets the value MicrosoftSync under Run and
# RunOnce (HKCU and HKLM) and a task "Microsoft Sync", keeps its peers in .cache.db next to itself, and its Redis payload
# adds Defender exclusions for the temporary folder and the Redis folder. Its Windows miner stores www.baidu.com:3333
# when given -o and fuckxmruser when given -u, both in the pool's user field (its real pool and wallet are the hidden
# configuration above). Read-only checks; nothing is changed.
$hb = $null
try {
  if ([System.Threading.Mutex]::TryOpenExisting("hello_botnet", [ref]$hb)) { Warn "A program on this machine holds the mutex hello_botnet: P2PInfect's Windows build takes exactly this one so that only one copy runs."; More "Find it with the checks below (svchost.exe in a temporary folder, a task named Microsoft Sync). Paper: $P2P" }
} catch [System.UnauthorizedAccessException] { Warn "The mutex hello_botnet exists (owned by another account): P2PInfect's Windows build takes exactly this one."; More "Paper: $P2P" } catch { } finally { if ($hb) { $hb.Dispose() } }
foreach ($k in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")) {
  $v = $null
  try { $v = (Get-ItemProperty -LiteralPath $k -Name "MicrosoftSync" -ErrorAction Stop).MicrosoftSync } catch { }
  if ($null -eq $v) { continue }
  $sv = [string]$v
  $show = if ($sv.Length -gt 90) { $sv.Substring(0, 90) + "..." } else { $sv }
  Warn "$k has a value MicrosoftSync ($show). P2PInfect's Windows monitor starts itself or the worm with a value of exactly this name."
  # 1.5.5: the monitor writes powershell -EncodedCommand <base64 of UTF-16LE text>: its downloader. Decoded here as text
  # only; the decoded script is never run.
  if ($sv -match '^\s*"?powershell(?:\.exe)?"?\s+-EncodedCommand\s+(\S+)') {
    $dec = ""
    try { $dec = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { }
    if ($dec.Contains("GET /windows") -and $dec.Contains("Add-MpPreference -ExclusionPath")) {
      $peer = ""; if ($dec -match 'Connect\(\s*"([^"]+)"\s*,\s*(\d+)\s*\)') { $peer = " It asks $($Matches[1]) on port $($Matches[2]) for the worm." }
      More "High confidence: its data is powershell -EncodedCommand, and decoded here without running it, it is P2PInfect's downloader. It adds Defender exclusions (Add-MpPreference -ExclusionPath), sends GET /windows to another infected machine, saves the worm in the temporary folder and starts it.$peer"
    } else { More "Its data is powershell -EncodedCommand (a hidden PowerShell script), the form P2PInfect's monitor writes, but the decoded text is not its downloader. Read what it runs before you delete it." }
  }
  More "Note the program it starts, stop it, delete the value and the program. Paper: $P2P"
}
$st = @()
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { $st = @(Get-ScheduledTask -TaskName "Microsoft Sync" -ErrorAction SilentlyContinue) }
else { $null = & schtasks.exe /Query /TN "Microsoft Sync" 2>$null; if ($LASTEXITCODE -eq 0) { $st = @("Microsoft Sync") } }
foreach ($t in $st) {
  $act = ""; $rep = @(); $outside = $false
  try { $act = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join "; " } catch { }
  if ($act.Length -gt 160) { $act = $act.Substring(0, 160) + "..." }
  # 1.5.5: the monitor's task repeats every 1 minute (user idle) or every 30 minutes (user active) and runs
  # "<worm path>" <one long coded argument>, a program outside the Windows folder.
  try { $rep = @(@($t.Triggers) | ForEach-Object { [string]$_.Repetition.Interval } | Where-Object { $_ } | ForEach-Object { [int][Xml.XmlConvert]::ToTimeSpan($_).TotalMinutes } | Sort-Object -Unique) } catch { }
  try { $outside = @(@($t.Actions) | Where-Object { $_.Execute -and ([Environment]::ExpandEnvironmentVariables([string]$_.Execute).Trim().Trim('"') -notmatch '^([A-Za-z]:\\Windows\\|[^\\]+$)') }).Count -gt 0 } catch { }
  Warn "A scheduled task is named ""Microsoft Sync"" (runs: $act). P2PInfect's Windows monitor creates a task of exactly this name that runs every 1 or 30 minutes."
  $detail = @()
  if ($rep.Count) { $detail += "it repeats every " + (($rep | ForEach-Object { if ($_ -eq 1) { "1 minute" } else { "$_ minutes" } }) -join " or ") }
  if ($outside) { $detail += "its program is outside the Windows folder" }
  if ($detail.Count -eq 2 -and @($rep | Where-Object { $_ -eq 1 -or $_ -eq 30 }).Count) { More "This one matches the monitor's task: $($detail -join ', '). The program it runs is probably the worm." }
  elseif ($detail.Count) { More "This one: $($detail -join ', ')." }
  More "If you did not create it, delete it and the program it runs. The same worm deletes every other scheduled task first, so check that yours are still there. Paper: $P2P"
}
$tmpDirs = @($env:TEMP, $env:TMP, (Join-Path $env:windir "Temp"), $env:PUBLIC, $env:ProgramData, $env:APPDATA, $env:LOCALAPPDATA) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
foreach ($d in $tmpDirs) {
  foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Force -Filter "svchost.exe" -ErrorAction SilentlyContinue)) {
    $sz = if ($f.Length -eq 170496) { " That is exactly the size of P2PInfect's monitor (170,496 bytes)." } else { "" }
    Warn "$($f.FullName) is a program named svchost.exe outside System32 ($($f.Length) bytes). P2PInfect's Windows build writes its monitor to %TMP%\svchost.exe; the real svchost.exe lives only in System32.$sz"
    More "Each copy the worm writes has its own hash (it writes its port and a new password into the file), so no hash list can match it; the name, the folder and the size are the signs. Do not run it. Stop the process started from it first, then the worm. Paper: $P2P"
  }
  foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -Filter ".cache.db" -ErrorAction SilentlyContinue | Select-Object -First 50)) {
    $exe = @(Get-ChildItem -LiteralPath $f.DirectoryName -File -Force -Filter "*.exe" -ErrorAction SilentlyContinue)
    if (-not $exe.Count) { continue }
    $txt = ""
    try { $fs = [IO.File]::OpenRead($f.FullName); $b = New-Object byte[] ([Math]::Min(65536, $f.Length)); [void]$fs.Read($b, 0, $b.Length); $fs.Close(); $txt = [Text.Encoding]::ASCII.GetString($b) } catch { }
    if ($txt.StartsWith("SQLite format 3") -and $txt -match "CREATE TABLE[^(]*\bnodes\s*\(" -and $txt -match "CREATE TABLE[^(]*\bvulns\s*\(") {
      Warn "$($f.FullName) is an SQLite file with the tables nodes and vulns next to a program ($($exe[0].Name)): P2PInfect's Windows build keeps its peers and found targets in .cache.db beside itself."
      # 1.5.5: the worm writes its miner into its own folder as <10 letters or digits>.exe and starts it with no arguments.
      $ten = @($exe | Where-Object { $_.Name -cmatch '^[A-Za-z0-9]{10}\.(exe|EXE)$' } | ForEach-Object { $_.Name })
      if ($ten.Count) { More "Programs here with names of 10 letters or digits: $($ten -join ', '). P2PInfect writes its miner into its own folder under such a name and starts it with no arguments; its spreaders save the worm under such names too." }
      foreach ($rp in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ([IO.Path]::GetDirectoryName([string]$_.ExecutablePath) -eq $f.DirectoryName) })) {
        $cl = ([string]$rp.CommandLine).Trim(); $ep2 = [string]$rp.ExecutablePath
        $how = if ($cl -eq $ep2 -or $cl -eq ('"' + $ep2 + '"')) { "started with no arguments, as the worm starts its miner" } else { "started with arguments" }
        More "Running from here: process $($rp.ProcessId) ($($rp.Name)), $how."
      }
      More "The program next to it is probably the worm. Paper: $P2P"
    } else { Look "$($f.FullName) sits next to a program ($($exe[0].Name)). P2PInfect keeps its peer list in a file of this name beside itself; this one does not hold its tables, so it is worth a look only." }
  }
}
foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" -ErrorAction SilentlyContinue)) {
  $ep = [string]$p.ExecutablePath
  if ($ep -and $ep -notmatch "^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\") {
    $sz = ""; try { if ((Get-Item -LiteralPath $ep -Force -ErrorAction Stop).Length -eq 170496) { $sz = " Its program file has exactly the size of P2PInfect's monitor (170,496 bytes)." } } catch { }
    Warn "Process $($p.ProcessId) is named svchost.exe but runs from $ep. The real one runs only from System32; P2PInfect's monitor runs as %TMP%\svchost.exe.$sz"; More "Paper: $P2P"
  }
}
if ($IsAdmin -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
  $ex = @()
  try { $ex = @((Get-MpPreference -ErrorAction Stop).ExclusionPath) | Where-Object { $_ } } catch { }
  $tmpNorm = @($env:TEMP, $env:TMP, (Join-Path $env:windir "Temp"), [IO.Path]::GetTempPath()) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd("\").ToLowerInvariant() } | Select-Object -Unique
  foreach ($e in $ex) {
    $n = ([Environment]::ExpandEnvironmentVariables([string]$e)).TrimEnd("\").ToLowerInvariant()
    if ($tmpNorm -contains $n) { Warn "Microsoft Defender does not scan $e, a temporary folder. P2PInfect's Redis payload adds exactly this exclusion before it saves the worm there; other malware does the same."; More "Remove it unless you added it on purpose (Remove-MpPreference -ExclusionPath ""$e""), then run a full scan. Paper: $P2P" }
    elseif ($n -match "redis") { Look "Microsoft Defender does not scan $e, a Redis folder. P2PInfect's Redis payload excludes Redis's working folder; make sure you added this yourself." }
  }
} elseif (-not $IsAdmin) { Skip "Microsoft Defender's exclusions cannot be read without administrator rights." }
# The texts P2PInfect's Windows miner stores for -o and -u: visible in an unpacked copy or in a command line (the packed file hides
# them; the list's hash check covers the captured file). Written in two parts, so that this script never matches itself.
$forced = @(("fuckxmr" + "user"), ("www.baidu" + ".com:3333"))
foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
  $cl = [string]$p.CommandLine
  foreach ($s in $forced) { if ($cl.Contains($s)) { Warn "Process $($p.ProcessId) ($($p.Name)) has $s in its command line: a text unique to P2PInfect's Windows miner, which stores www.baidu.com:3333 when given -o and fuckxmruser when given -u, both in the pool's user field. Its real pool and wallet are hidden in the file (auto.c3pool.org:19999)."; More "Paper: $P2P"; break } }
}
foreach ($d in $tmpDirs) {
  foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -Filter "*.exe" -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 12MB } | Select-Object -First 300)) {
    $txt = ""
    try { $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($f.FullName)) } catch { continue }
    if ($txt.Contains($forced[0]) -and $txt.Contains($forced[1])) { Warn "$($f.FullName) holds $($forced[0]) and $($forced[1]): texts unique to P2PInfect's Windows miner (XMRig 6.19.2, rebuilt by its operator), which stores them in the pool's user field when given -u and -o. Its real pool and wallet are hidden in the file: auto.c3pool.org:19999 without TLS and a wallet starting 47942TgZ."; More "The worm writes this miner into its own folder under 10 random letters or digits plus .exe and starts it with no arguments, so the worm is probably in the same folder. $P2PMinerNote Do not run it. Paper: $P2P" }
    elseif ($txt.Contains($forced[0])) { Look "$($f.FullName) holds the text $($forced[0]), which P2PInfect's Windows miner stores as the pool's user when given -u. Worth a look." }
  }
}
# 1.5.5: P2PInfect's Windows build kills processes that use 50 % of the processor or more or that connect to ports 22,
# 23, 2222 or 6379, and renames their program file to <name>.exe.bak (cmd.exe, python.exe, python3.exe, java.exe and
# javaw.exe are killed but not renamed). Installers leave .exe.bak files too, so one counts only next to another
# P2PInfect finding above; otherwise it is an info line. Bounded: a few folders, three levels deep, 20 files at most.
$p2pHits = (Flagged) - $p2pBefore
$bakDirs = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:USERPROFILE, $env:PUBLIC, $env:TEMP, $env:APPDATA, $env:LOCALAPPDATA) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
$bak = @(foreach ($d in $bakDirs) { Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -Filter "*.exe.bak" -ErrorAction SilentlyContinue | Select-Object -First 20 }) | Sort-Object FullName -Unique | Select-Object -First 20
if ($bak.Count) {
  $names = ($bak | Select-Object -First 5 | ForEach-Object { $_.FullName }) -join ", "
  if ($p2pHits -gt 0) {
    Look "$($bak.Count) program files renamed to .exe.bak, for example $names. P2PInfect's Windows build kills rival programs (heavy processor use, or connections to ports 22, 23, 2222 or 6379) and renames their program files so. Together with the P2PInfect signs above, check whether you renamed these yourself."
    More "A renamed program no longer starts. Once the worm is gone, rename the ones you need back. Paper: $P2P"
  } else { Info "$($bak.Count) program files end in .exe.bak, for example $names. P2PInfect renames the programs it kills this way, but installers and updates do too; with no other P2PInfect sign here, this is information only." }
}
# PowerShell's own log keeps suspicious script blocks even without extra logging. The WinRM attacker on our decoy ran these.
if ($IsAdmin) {
  $ps = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 5000)
  $c1 = @($ps | Where-Object { $_.Message -match [Regex]::Escape($Collin) }).Count
  $c2 = @($ps | Where-Object { $_.Message -match "DownloadString\(\s*['""]https?://\d+\.\d+\.\d+\.\d+" }).Count
  $c3 = @($ps | Where-Object { $_.Message -match "$XpCmd|DisableRealtimeMonitoring\s+\`$true|wsman:\\localhost\\listener\\listener\*\\port" }).Count
  if ($c1 -gt 0) { Warn "$c1 PowerShell log entries mention $Collin, the script the WinRM attacker on our decoy downloaded and ran."; More "Read them (Event Viewer, Applications and Services Logs, Microsoft, Windows, PowerShell, Operational, event 4104) and treat the machine as broken into." }
  if ($c2 -gt 0) { Look "$c2 PowerShell log entries download a script from a bare address and run it (DownloadString), as the WinRM attacker on our decoy did. Make sure they were yours." }
  if ($c3 -gt 0) { Look "$c3 PowerShell log entries switch on $XpCmd, switch off Defender or move the WinRM port: steps the attackers on our decoys took." }
} else { Skip "The PowerShell log cannot be read without administrator rights." }
# WordPress: the back-door plugin uploaded on 6 December.
$wpRoots = @($webDirs | Where-Object { (Test-Path -LiteralPath (Join-Path $_ "wp-config.php")) -and (Test-Path -LiteralPath (Join-Path $_ "wp-content")) } | Select-Object -Unique)
foreach ($r in $wpRoots) {
  foreach ($sub in @("plugins", "mu-plugins", "themes")) {
    $dir = Join-Path $r "wp-content\$sub"
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    $php = @(Get-ChildItem -LiteralPath $dir -File -Recurse -Filter "*.php" -Force | Where-Object { $_.Length -lt 400KB } | Select-Object -First 20000)
    foreach ($f in $php) {
      # The admin-hiding plugin saved through the file editor on our decoy on 7 December: mu-plugins/hide-bot.php hides user 1.
      $hb = $false
      if (Select-String -LiteralPath $f.FullName -SimpleMatch "wp_extra_bot_heartbeat" -Quiet) { $hb = $true }
      elseif ($sub -eq "mu-plugins" -and $f.Name -eq "hide-bot.php") { $hb = $true }
      if ($hb) {
        Warn "$($f.FullName) is the WordPress plugin that hides user 1 (hide-bot.php, cron event wp_extra_bot_heartbeat). On our decoy it was planted right after a break-in that added an administrator and an application password."
      } elseif ((Select-String -LiteralPath $f.FullName -SimpleMatch "wp/v2/users/1" -Quiet) -and (Select-String -LiteralPath $f.FullName -SimpleMatch "author__not_in" -Quiet) -and (Select-String -LiteralPath $f.FullName -SimpleMatch "rest_pre_dispatch" -Quiet)) {
        if ($sub -eq "mu-plugins") { Warn "$($f.FullName) is a must-use plugin that hides a user from the REST API and from author queries, like the admin-hiding plugin planted on our decoy." }
        else { Look "$($f.FullName) hides a user from the REST API and from author queries, like the admin-hiding plugin planted on our decoy. Some privacy plugins do this too; make sure it is one you installed." }
        $hb = $true
      } elseif ($f.Name -eq "hide-bot.php") { Look "$($f.FullName) has the name of the admin-hiding plugin planted on our decoy. Read it."; $hb = $true }
      if ($hb) { More "List users from the database (wp db query ""SELECT ID, user_login, user_email FROM wp_users""), revoke application passwords you did not create, delete unknown administrators, then delete the file. Paper: $Base/en/research/malware-analysis/wordpress-admin-hiding-plugin-docker-socks-proxy/" }
      if ($f.Name -eq "elex-discount-rules.php" -or $f.Name -eq "elex-language-styles.php") { Warn "$($f.FullName) is one of the two loader files added to a copy of the ELEX discount plugin uploaded to our decoy. The real plugin has no such file." }
      if (@("velora_backup_configuration.php", "velora_config_configuration.php", "velora_system_configuration.php") -contains $f.Name -or ($f.Name -eq "kicau.php" -and $f.DirectoryName -match "\\Rostol$")) {
        Warn "$($f.FullName) is a loader of the mahito WordPress kit. It fetches a web shell from furinaraw.tech each time it is opened, and that shell lets anyone in: its password check is switched off."
        More "Delete the whole plugin folder (even if it shows as inactive), change every WordPress password and the database password, and look for PHP files changed since. Paper: $Base/en/research/malware-analysis/mahito-wordpress-plugin-kit/"
      }
      if (Select-String -LiteralPath $f.FullName -Pattern "furinaraw\.tech|_secret_salt_2025|bld_691298bf4" -Quiet) { Warn "$($f.FullName) carries a marker of the mahito kit (furinaraw.tech, its salt or its build key). Treat the site as open to anyone." }
      if (Select-String -LiteralPath $f.FullName -Pattern "HAXMANZ|inspect_logged_in|persist_v1|create_wp_admin|FINALSHELL819928SHELL|greenNew127483Khdabdahj23232" -Quiet) {
        Warn "$($f.FullName) holds strings of the HAXMANZ web shell, the second stage of the haxcash plugin: it plants an upload back door in other PHP files and steals WordPress sign-in cookies."
        More "Delete it, then look at the injected first lines and .cache_ cookie files below: they survive the shell's removal."
      }
      if (Select-String -LiteralPath $f.FullName -SimpleMatch "haxcash" -Quiet) { Warn "$($f.FullName) fetches code from haxcash.xyz: the back door in the WordPress plugin uploaded to our decoy on 6 December."; More "Delete the plugin, change every WordPress password, and look for other files added that day." }
      elseif ($f.Length -lt 4KB -and $f.DirectoryName -match "\\language[^\\]*$" -and (Select-String -LiteralPath $f.FullName -Pattern "eval\s*\(" -Quiet) -and (Select-String -LiteralPath $f.FullName -Pattern "curl_exec|file_get_contents\s*\(\s*.https?:" -Quiet)) {
        Look "$($f.FullName) is a small file in a language folder that downloads code and runs it, like the loaders in the back-door plugin we caught."
      }
    }
  }
  foreach ($h in @(Get-ChildItem -LiteralPath (Join-Path $r "wp-content") -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq ".inspect_auth" -or $_.Name -eq ".cache_" } | Select-Object -First 10)) {
    Look "$($h.FullName) has the name of a file the HAXMANZ shell writes (.inspect_auth: its password; .cache_: stolen sign-in cookies). Read it before deleting it."
  }
  # HAXMANZ puts one line in front of PHP files: an upload back door keyed by ?k=, or a cookie thief in core files.
  foreach ($f in @(Get-ChildItem -LiteralPath $r -File -Recurse -Filter "*.php" -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 2MB } | Select-Object -First 30000)) {
    $first = ""; try { $fs = [IO.File]::OpenRead($f.FullName); $buf = New-Object byte[] 160; $n = $fs.Read($buf, 0, 160); $fs.Close(); $first = [Text.Encoding]::UTF8.GetString($buf, 0, $n) } catch { continue }
    if ($first -match "^<\?php if\(\(\`$_GET\['k'\]\?\?''\)==='" -or $first -match "^<\?php if\(!empty\(\`$_COOKIE\)\)\{\`$f=dirname\(__FILE__\)\.'/\.cache_'") {
      Warn "$($f.FullName) starts with a line the HAXMANZ web shell puts in front of PHP files (an upload back door or a cookie thief). Whoever planted it can sign in as any administrator who visits."
      More "Replace the file with a clean copy (wp core verify-checksums shows changed core files), delete .cache_ files beside it, and sign every user out by changing the salts in wp-config.php."
    }
  }
  # CVE-2026-2589 (asked for on our website on 19 December): Greenshift up to 12.8.3 copies its settings, AI, map and
  # Turnstile keys included, to uploads\GreenShift\settings_backup.json, which anyone can download unless the server blocks it.
  $gsUp = Join-Path $r "wp-content\uploads"
  $gsFiles = @(Get-ChildItem -LiteralPath $gsUp -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "greenshift*" } |
    ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "settings_backup.json*" } } | Select-Object -First 5)
  foreach ($f in $gsFiles) {
    # key names only: the values are never read into the report
    $keys = @(Select-String -LiteralPath $f.FullName -Pattern '"(openaiapi|claudeapi|geminiapi|deepseekapi|googleapi|turnstile_secret_key)"\s*:\s*"[^"]' -AllMatches -ErrorAction SilentlyContinue |
      ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    if ($keys.Count) {
      Warn "$($f.FullName) holds keys ($($keys -join ' ')): the Greenshift settings backup that CVE-2026-2589 lets anyone download. A bot asked our website for this file on 19 December."
      More "Update Greenshift to 12.8.4 or later, delete this file (newer versions leave the keys out of a new backup, but an old file keeps them) and replace each key at its provider. Our page: $Base/en/vulnerabilities/cve-2026-2589/"
    } else {
      Look "$($f.FullName) exists: the Greenshift settings backup that CVE-2026-2589 lets anyone download. It holds no AI, map or Turnstile key at the moment; delete it if you do not need it. Our page: $Base/en/vulnerabilities/cve-2026-2589/"
    }
  }
  $gsReadme = Join-Path $r "wp-content\plugins\greenshift-animation-and-page-builder-blocks\readme.txt"
  if (Test-Path -LiteralPath $gsReadme) {
    $gsTag = Select-String -LiteralPath $gsReadme -Pattern "^Stable tag:\s*([0-9]+)\.([0-9]+)(?:\.([0-9]+))?" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($gsTag) {
      $g = $gsTag.Matches[0].Groups; $gA = [int]$g[1].Value; $gB = [int]$g[2].Value; $gC = if ($g[3].Success) { [int]$g[3].Value } else { 0 }
      if ($gA -lt 12 -or ($gA -eq 12 -and ($gB -lt 8 -or ($gB -eq 8 -and $gC -le 3)))) {
        Look "Greenshift $gA.$gB.$gC is installed in ${r}: versions up to 12.8.3 save their AI and map keys in a file anyone can download (CVE-2026-2589). Update to 12.8.4 or later. Our page: $Base/en/vulnerabilities/cve-2026-2589/"
      }
    }
  }
  Info "WordPress found in $r. Attackers guessed the admin password through wp-login.php and xmlrpc.php on our decoy (admin/admin, the site name), then published posts or uploaded a plugin."
}
if ((Flagged) -eq $before) { Ok "No MySQL, SQL Server, Redis, Docker, firewall rule, PowerShell or WordPress sign of the attacks we recorded." }

# ---- 8. traces in the logs -----------------------------------------------------------------------------
Head "8. Traces of the attacks we recorded in this machine's logs"
$before = Flagged
if ($IsAdmin) {
  $wave = @($FailBy.Keys | Where-Object { $FailBy[$_] -ge 10 } | Sort-Object { - $FailBy[$_] })
  if ($wave.Count -gt 0) {
    Look ("$($wave.Count) addresses failed to sign in 10 times or more: password guessing, as on our decoys. Most: " + (($wave | Select-Object -First 5 | ForEach-Object { "$_ ($($FailBy[$_]))" }) -join ", ") + ".")
    More "Close the service to the internet or put it behind a VPN; our firewall feed blocks the known guessers."
  }
  $seenWin = @{}
  foreach ($a in $Accepted) {
    $n = [int]$FailBy[$a[0]]
    if ($n -lt 10 -or $seenWin.ContainsKey("$($a[0])|$($a[1])")) { continue }
    $seenWin["$($a[0])|$($a[1])"] = $true
    $msg = "A sign-in as '$($a[1])' SUCCEEDED from $($a[0]) ($($a[2])) after $n failed tries from the same address. That is what a guessed password looks like."
    if (IsPrivate $a[0]) { Look $msg } else { Warn $msg }
    More "Unless that was you mistyping, change that account's password and review what it did."
  }
}
$Harv = "$Base/en/research/malware-analysis/cloud-secret-harvester/"
# 1.7.2: the check for CVE-2026-93616 on Check Point management servers (29 December, TCP 19009), in IIS and Suricata logs.
# Requests from inside the network are left out: Check Point's own machines may use the same address.
$CpmRx = "^(https?://[^/]*)?/cpmws/UpgradeSvcRemote([/?]|$)"
function CpmReport([string]$where, $hits) {   # hits: address, status, user agent
  $hits = @($hits | Where-Object { $_[0] -and -not (IsPrivate $_[0]) -and $_[0] -notmatch "^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\." })
  if ($hits.Count -eq 0) { return }
  $good = @($hits | Where-Object { "$($_[1])".StartsWith("2") }).Count
  $marked = @($hits | Where-Object { $_[2] -match "(^|[^a-z0-9.])(scanp/1\.0|hv-cpm-chain)([^a-z0-9.]|$)" })
  $msg = "$where shows $($hits.Count) requests for /cpmws/UpgradeSvcRemote from $(@($hits | ForEach-Object { $_[0] } | Sort-Object -Unique).Count) public addresses, $good answered with success: a check for CVE-2026-93616 on Check Point management servers."
  if ($marked.Count -gt 0) { $msg += " $($marked.Count) of them carry the name scanp/1.0 or hv-cpm-chain, as the check that reached our decoy on 29 December did." }
  if (@($marked | Where-Object { "$($_[1])".StartsWith("2") }).Count -gt 0) { Warn $msg } else { Look $msg }
  More "The request only tests whether the server is patched; it does not show a break-in. If this is, or protects, a Check Point management server, read the vendor's advisory sk1000171 and install a fixed version: R81.10 Take 192, R81.20 Take 170, R82 Take 127, R82.10 Take 45 (R80 and R81 get no fix). The flaw has been exploited since July 2026: close TCP port 19009 to the internet. On any other server there is nothing to update. Our page: $Base/en/vulnerabilities/cve-2026-93616/"
}
if ($WebLines.Count -gt 0) {
  $fam = @(
    @("CVE-2017-17215", "Huawei HG532 router", "/ctrlt/DeviceUpgrade_1"), @("CVE-2016-20016", "MVPower video recorder", "(^| )/shell\?[^ ]*(wget|tftp|curl|busybox)"), @("CVE-2018-10561", "GPON router", "/GponForm/diag_Form"),
    @("EDB-25978", "Netgear DGN1000 router", "/setup\.cgi\?next_file="), @("D-Link-UPnP", "D-Link router UPnP", "/soap\.cgi\?service=WANIPConn1"),
    @("CVE-2016-10372", "Eir D1000 router (TR-064)", "/UD/act\?1"), @("DVR-language", "CCTV recorder 'language' injection", "/language/[A-Za-z]+(\$|%24)(\{|%7[Bb])IFS"),
    @("Mozi", "Mozi bot download", "Mozi\.[am7]"), @("Boa-formSysCmd", "Realtek Boa router panel (dvrHelper / jkl bot)", "/boaform/admin/form"),
    @("spider-webapi", "router API injection of the spider bot", "/cgi-bin/webapi"), @("CVE-2019-17558", "Apache Solr Velocity template injection", "/solr/[^ ]*/(config|select\?[^ ]*v\.template)"),
    @("CVE-2024-29895", "Cacti cmd_realtime.php command injection", "/cmd_realtime\.php"),
    # Optional: lines to leave out (a Log4Shell ${jndi: is not the Confluence flaw), and look2xx: only answers with success count, as worth a look.
    @("CVE-2022-26134", "Confluence OGNL injection (an expression at the start of the path)", "^/(\$\{|%24%7B)", "(\$\{|%24%7B)[^ ]*jndi"),
    @("CVE-2023-22515", "Confluence setup page used to create an administrator", "/setup/setupadministrator\.action", "", "look2xx"),
    # NemesIIS (16 Dec): IIS logs the path decoded and as UTF-8; Windows PowerShell 5.1 reads a log without a BOM as ANSI,
    # so U+2028 and the curly quotes arrive as themselves, percent-encoded, or as their ANSI misreading (U+00E2 U+20AC and one more character).
    @("CVE-2026-142748", "NemesIIS, .NET Framework code injection on IIS (cookieless token, U+2028, WinSxS aspnet_webadmin)", "/\(X\([^)/ ]*\)\)/.*(%E2%80%A[89]|%E2%80%9[CD]|[\u2028\u2029\u201C\u201D]|\u00E2\u20AC[\u00A8\u00A9\u0153\u009D])|/WinSxS/[^ ]*aspnet_webadmin_"),
    @("CVE-2020-14882", "Oracle WebLogic console", "console\.portal|%252e%252e%252fconsole"), @("CVE-2019-15107", "Webmin", "/password_change\.cgi"),
    @("OpenWebUI-signup", "Open WebUI first-account takeover", "/api/v1/auths/signup"), @("CVE-2026-78003", "Mailgun for WordPress", "admin-ajax\.php\?action=add_list"),
    @("CVE-2026-2589", "Greenshift WordPress plugin settings backup with API keys", "/wp-content/uploads/greenshift[^/ ]*/settings_backup\.json"),
    @("CVE-2021-36260", "Hikvision camera", "/SDK/webLanguage"), @("CVE-2025-31324", "SAP Visual Composer upload", "/developmentserver/metadatauploader"),
    @("CVE-2022-22947", "Spring Cloud Gateway", "/actuator/gateway/routes"), @("Docker-API", "Docker Engine API", "/v1\.[0-9]+/containers/[^ ]*/(exec|archive|start)"),
    @("traversal", "path traversal to system files", "(\.\./|\.\.%2[Ff]|%2[Ee]%2[Ee]%2[Ff])[^ ]*(etc/passwd|win\.ini)"), @("web-shells", "web shells left by other intruders", "/(alfa|0x|7|chosen|bless241|this_is_a_new_hello_world)\.php"),
    # 1.6.0: look: always worth a look; check: a version check, reported only when answered with success; postnoref: as look,
    # and only a POST that names no referring page (the block editor uses the same address, but from your admin page).
    @("CVE-2026-63030", "WordPress 6.9.0 to 6.9.4 and 7.0.0 to 7.0.1, REST batch route", "(/wp-json/|rest_route=(/|%2F))batch(/|%2F)v1([/?&]|$)", "", "postnoref"),
    @("CVE-2026-49772", "The Events Calendar 6.15.12 to 6.16.2, SQL injection in the sort order", "tec(/|%2F)v1(/|%2F)events(/|%2F)?[?&][^ ]*order(by)?=[^& ]*(\(|%28)"),
    @("CVE-2026-49772", "The Events Calendar 6.15.12 to 6.16.2, version check", "/wp-content/plugins/the-events-calendar/readme\.txt", "", "check"),
    @("CVE-2026-8206", "Kirki 6.0.0 to 6.0.6, version check", "/wp-content/plugins/kirki/readme\.txt", "", "check"),
    @("CVE-2020-24186", "wpDiscuz 7.0 to 7.0.4, file upload", "admin-ajax\.php\?([^ ]*&)?action=wmuUploadFiles([& ]|$)"),
    @("CVE-2020-10196", "Popup Builder before 3.64.1, script planted in a popup", "admin-ajax\.php\?([^ ]*&)?action=sgpb_autosave([& ]|$)"),
    @("CVE-2023-5360", "Royal Elementor Addons before 1.3.79, file upload", "admin-ajax\.php\?([^ ]*&)?action=wpr_addons_upload_file([& ]|$)|/wp-content/uploads/wpr-addons/[^ ?]*\.php([/? ]|$)"),
    @("CVE-2021-24284", "Kaswara up to 3.0.1, file upload", "admin-ajax\.php\?([^ ]*&)?action=uploadFontIcon([& ]|$)|/wp-content/uploads/kaswara/[^ ?]*\.php([/? ]|$)"),
    @("CVE-2026-14229", "Ele Custom Skin (ECS) before 4.3.8, drafts and private pages", "admin-ajax\.php\?([^ ]*&)?action=ecsload([& ]|$)", "", "look"),
    @("SAP-web-shell", "a web shell left on SAP NetWeaver, as after CVE-2025-31324", "/irj/[^/? ]+\.jsp\?([^ ]*&)?(c|cmd)="))
  # What to say about the shapes added after 20 December. A web log holds the address of a request, not its body.
  $VulnP = "$Base/en/vulnerabilities/"
  $famNote = @{
    "CVE-2026-63030" = "The log does not show what was in the request, and WordPress answers such a request the same way when it is up to date, so this is worth a look, not proof. The block editor uses the same address but names your admin page as the referring page; those requests are left out. Update WordPress to 6.9.5, 7.0.2 or later. Our page: ${VulnP}cve-2026-63030/"
    "CVE-2026-49772" = "The request form is the one of the public exploit; on our website a visitor asked only for the plugin's version file (20 December). Update The Events Calendar to 6.16.3 or later. Our page: ${VulnP}cve-2026-49772/"
    "CVE-2026-8206" = "Two addresses asked our website for this file on 20 December. Update Kirki to 6.0.7 or later. Our page: ${VulnP}cve-2026-8206/"
    "CVE-2020-24186" = "A visitor of our website called this upload action on 20 December. An upload usually names the action inside the request, which a log does not show. Update wpDiscuz to 7.0.5 or later and look for PHP files in wp-content/uploads. Our page: ${VulnP}cve-2020-24186/"
    "CVE-2020-10196" = "A visitor of our website called this action on 20 December. Update Popup Builder and read the scripts in your popups. Our page: ${VulnP}cve-2020-10196/"
    "CVE-2023-5360" = "A visitor of our website looked for a PHP file of its own in this plugin's upload folder on 20 December; the action's name is from the public exploit. No PHP file belongs in that folder. Our page: ${VulnP}cve-2023-5360/"
    "CVE-2021-24284" = "A visitor of our website looked for a PHP file of its own in this plugin's upload folder on 20 December; the action's name is from the public exploit. Remove the plugin and every PHP file in that folder. Our page: ${VulnP}cve-2021-24284/"
    "CVE-2026-14229" = "A visitor of our website called this action on 20 December. That it is the one the CVE means is our reading, and the plugin itself can use it, so this is worth a look, not proof. Update to 4.3.8 or later. Our page: ${VulnP}cve-2026-14229/"
    "SAP-web-shell" = "One request asked such a page to repeat a word, which tests whether a shell is there (20 December). If this machine is an SAP server and one was answered with success, treat it as broken into. Our page: ${VulnP}cve-2025-31324/"
  }
  $RxFam = [Text.RegularExpressions.RegexOptions]"IgnoreCase, CultureInvariant"   # see section 6
  $srvCves = @($Exploits | ForEach-Object { $_[1] } | Where-Object { $LocalCves -notcontains $_ })
  foreach ($x in $fam) {
    $mode = if ($x.Count -gt 4) { $x[4] } else { "" }
    if ($mode -ne "check" -and $srvCves -contains $x[0]) { continue }   # the server's list already covers it (section 6)
    $re = New-Object Regex ($x[2], $RxFam); $total = 0; $good = 0
    $not = if ($x.Count -gt 3 -and $x[3]) { New-Object Regex ($x[3], $RxFam) } else { $null }
    foreach ($w in $WebLines) { if ($mode -eq "postnoref" -and ($w[1] -ne "POST" -or $w[8] -ne "-")) { continue }; if ($re.IsMatch($w[2]) -and -not ($not -and $not.IsMatch($w[2]))) { $total++; if ($w[3].StartsWith("2")) { $good++ } } }
    if ($total -eq 0) { continue }
    if ($x.Count -gt 4 -and $x[4] -eq "look2xx") {
      if ($good -eq 0) { continue }
      Look "$($x[0]) ($($x[1])): $good of $total requests in the log were answered with success. Atlassian lists requests to /setup/*.action in access logs as a possible sign of compromise; these pages are not needed for typical use of a Confluence that is already set up."
      More "If this machine runs Confluence 8.0.0 to 8.5.1, look for unexpected members of confluence-administrators, new user accounts and unknown plugins, and update. If it does not, the answer is your site's normal page and this is a false alarm. Our page: $Base/en/vulnerabilities/cve-2023-22515/"
      continue
    }
    if ($mode -eq "check") {
      if ($good -eq 0) { continue }   # the plugin is not here: nothing to do
      Look "$($x[0]) ($($x[1])): $good of $total requests for the plugin's version file in the log were answered with success. Scanners read it to pick sites to attack; on its own it is only a check."; More $famNote[$x[0]]
      continue
    }
    if ($mode -eq "look" -or $mode -eq "postnoref") { Look "$($x[0]) ($($x[1])): $total requests in the log, $good answered with success."; More $famNote[$x[0]]; continue }
    if ($good -gt 0) { Warn "$($x[0]) ($($x[1])): $total requests in the log, $good answered with success."; More "If this machine runs it, check the version against the fix now. If it does not, the answer is your site's normal page and this is a false alarm." }
    elseif ($famNote.ContainsKey($x[0])) { Look "$($x[0]) ($($x[1])): $total requests in the log, none answered with success." }
    else { Look "$($x[0]) ($($x[1])): $total requests in the log, none answered with success. Our decoys recorded the same requests." }
    if ($famNote.ContainsKey($x[0])) { More $famNote[$x[0]] }
    if ($x[0] -eq "CVE-2022-26134") { More "Our page: $Base/en/vulnerabilities/cve-2022-26134/" }
    if ($x[0] -eq "CVE-2026-2589") { More "A success means the file was served: replace every AI, map and Turnstile key it held (section 7 reads the file if this machine has it) and update Greenshift to 12.8.4 or later. Our page: $Base/en/vulnerabilities/cve-2026-2589/" }
    if ($x[0] -eq "CVE-2026-142748") { More "A success does not prove the code ran: the public check only adds a header named X-Marker, and servers answer 200 or 500 either way. Install the December 2026 .NET Framework update and look for w3wp.exe starting cmd.exe. Our page: $Base/en/vulnerabilities/cve-2026-142748/" }
  }
  # The NemesIIS kit (17 December): user agent nemesiis-kit, and code in the path that writes NEMESIIS-R, CE: and the
  # machine name into the answer and sets a header X-NemesIIS (the CVE-2026-142748 row above counts its path too).
  $nk = @($WebLines | Where-Object { ($_.Count -gt 5 -and $_[5] -match "nemesiis-kit") -or $_[2] -match "nemesiis" })
  if ($nk.Count -gt 0) {
    $nkGood = @($nk | Where-Object { $_[3].StartsWith("2") }).Count
    $nkText = "$($nk.Count) requests in the log carry marks of the NemesIIS kit (CVE-2026-142748): the user agent nemesiis-kit, or NEMESIIS-R and X-NemesIIS in the code sent in the path, as a kit sent them to our decoy on 17 December"
    if ($nkGood -gt 0) {
      Warn "$nkText; $nkGood answered with success."
      More "The code asks the server to write NEMESIIS-RCE: and its machine name into the answer and to set a header X-NemesIIS. On IIS a success means it may have run: install the December 2026 .NET Framework update, look for w3wp.exe starting cmd.exe and treat the server as broken into. Our page: $Base/en/vulnerabilities/cve-2026-142748/"
    } else { Look "$nkText; none answered with success."; More "The kit tries one .NET build folder after another (x86, then amd64). Our page: $Base/en/vulnerabilities/cve-2026-142748/" }
  }
  # 1.6.0: the cloud secret harvester (19 to 22 December): it reads .env and .git files and signs in with the secrets
  # hours later, from other addresses. Its names (IIS writes a blank as +; W10Audit and Kestrel/2.0 since 1.7.1); Kestrel counts only after a Chrome
  # string, as it sends it (a web server and at least one company's crawler are called Kestrel too). Its git step:
  # info/refs, HEAD, info/refs, HEAD for one repository within 10 seconds and nothing else (401 answers left out). Its
  # registry step: /v2/_catalog, then /v2/; Docker and other clients ask for /v2/ first.
  $hvName = @{}; $hvGit = @{}; $hvReg = @{}; $gs = @{}; $rs = @{}
  foreach ($w in $WebLines) {
    $name = ""
    if ($w[5].Contains("PostureV3/1.0")) { if ($w[5] -match "compatible;[+ ]PostureV3/1\.0") { $name = "PostureV3/1.0" } }
    elseif ($w[5].Contains("ArchiveResearch/1.0")) { $name = "ArchiveResearch/1.0" }
    elseif ($w[5].Contains("W10Audit/1.0")) { $name = "W10Audit/1.0" }
    elseif ($w[5].EndsWith("Kestrel/1.0") -or $w[5].EndsWith("Kestrel/2.0")) { if ($w[5] -match "Chrome/[0-9.]+[+ ]Safari/[0-9.]+[+ ](Kestrel/[12]\.0)$") { $name = $Matches[1] } }
    if ($name) {
      if (-not $hvName.ContainsKey($name)) { $hvName[$name] = @{ n = 0; good = 0; ips = @{} } }
      $hvName[$name].n++; $hvName[$name].ips[$w[0]] = $true; if ($w[3].StartsWith("2")) { $hvName[$name].good++ }
    }
    $isGit = $w[1] -eq "GET" -and $w[3] -ne "401" -and $w[5].StartsWith("git/"); $isReg = $w[4].StartsWith("/v2/")
    if (-not $isGit -and -not $isReg) { continue }
    $t = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($w[7], "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t)) { continue }
    if ($isGit) {
      $g = $gs[$w[0]]; $kind = ""; $repo = ""
      if ($w[4].EndsWith("/info/refs")) { $kind = "r"; $repo = $w[4].Substring(0, $w[4].Length - 10) } elseif ($w[4].EndsWith("/HEAD")) { $kind = "h"; $repo = $w[4].Substring(0, $w[4].Length - 5) }
      $same = $g -and $g.repo -ceq $repo -and [Math]::Abs(($t - $g.t).TotalSeconds) -le 10
      if ($kind -eq "r") { if ($same -and $g.st -eq 2) { $g.st = 3 } else { $gs[$w[0]] = @{ st = 1; repo = $repo; t = $t } } }
      elseif ($kind -eq "h" -and $same -and $g.st -eq 1) { $g.st = 2 }
      else { if ($kind -eq "h" -and $same -and $g.st -eq 3) { $hvGit[$w[0]] = $true }; $gs.Remove($w[0]) }
    }
    if ($isReg) {
      $r = $rs[$w[0]]
      if ($w[4] -eq "/v2/_catalog" -and -not ($r -and [Math]::Abs(($t - $r.last).TotalSeconds) -le 60)) { $rs[$w[0]] = @{ cat = $true; t = $t; last = $t } }
      else {
        if ($w[4] -eq "/v2/" -and $r -and $r.cat -and [Math]::Abs(($t - $r.t).TotalSeconds) -le 10) { $hvReg[$w[0]] = $true }
        $rs[$w[0]] = @{ cat = $false; t = $t; last = $t }
      }
    }
  }
  foreach ($k in @($hvName.Keys | Sort-Object)) {
    Look "$($hvName[$k].n) requests in the log carry the name $k, from $($hvName[$k].ips.Count) addresses, $($hvName[$k].good) answered with success. A tool on Google Cloud that collects exposed secrets sends this name."
    More "Anyone can write a name, so this is worth a look, not proof. If a .env, .git or settings file was among the answers, replace every secret in it now: the tool signs in with them from other addresses, 19 minutes to almost 6 days later. Paper: $Harv"
  }
  if ($hvGit.Count -gt 0) { Look "$($hvGit.Count) addresses asked this git server for info/refs and HEAD of one repository, twice within 10 seconds, and took nothing else: the way the tool that collects exposed secrets tries a stolen git token."; More "Worth a look, not proof: a script of yours can do the same. If you do not know the address, withdraw the token it used. Paper: $Harv" }
  if ($hvReg.Count -gt 0) { Look "$($hvReg.Count) addresses asked this container registry for the list of all images (/v2/_catalog) and only then for /v2/: the order in which the tool that collects exposed secrets tries a stolen registry login. Docker asks for /v2/ first."; More "Worth a look, not proof. If you do not know the address, change the registry password and check which images hold secrets. Paper: $Harv" }
  foreach ($log in $iis) {
    $cpm = @($WebLines | Where-Object { $_[9] -eq $log.FullName -and $_[2] -match $CpmRx } | ForEach-Object { , @($_[0], $_[3], $_[5]) })
    if ($cpm.Count -gt 0) { CpmReport $log.FullName $cpm }
  }
  # 1.7.2: back doors other people planted in FreePBX and Asterisk web panels (30 and 31 December). Other names the same
  # scanner asked for, such as /admin/views/config.php, exist in ordinary installs and are not told.
  $pbx = @($WebLines | Where-Object { $_[4] -cmatch "^/(_asterisk|assets|recordings)/graph\.php$|^/(_asterisk|assets)/phpversions\.php$" })
  $pbxGood = @($pbx | Where-Object { $_[3].StartsWith("2") }).Count
  if ($pbxGood -gt 0) {
    Warn "$pbxGood of $($pbx.Count) requests for graph.php or phpversions.php in the folders _asterisk, assets or recordings were answered with success. We know of no FreePBX file by that name: on 30 and 31 December a scanner asked our decoy for these, back doors other people had planted on phone servers."
    More "If this machine passes requests on to a FreePBX or Asterisk server and the file is not yours, treat that server as broken into and change the manager and all SIP passwords. If your site has a page of its own by this name, or answers every address with a normal page, this is a false alarm."
  } elseif ($pbx.Count -gt 0) { Info "$($pbx.Count) requests in the log ask for graph.php or phpversions.php in the folders _asterisk, assets or recordings, none answered with success: a scanner looks for back doors other people planted on phone servers. We know of no FreePBX file by that name." }
  # The ASUS AiCloud chain uses made-up request methods (SETROOTCERTIFICATE, then APPLYAPP) on the path /favicon.ico/.
  $asus = @($WebLines | Where-Object { $_[1] -eq "SETROOTCERTIFICATE" -or $_[1] -eq "APPLYAPP" -or $_[4] -eq "/favicon.ico/" })
  if ($asus.Count -gt 0) {
    $asusGood = @($asus | Where-Object { $_[3].StartsWith("2") }).Count
    $asusText = "ASUS-AiCloud (ASUS AiCloud chain that public reporting ties to CVE-2025-2492 and CVE-2024-12912, used to install the spider bot): $($asus.Count) requests in the log"
    if ($asusGood -gt 0) { Warn "$asusText, $asusGood answered with success."; More "This web server is not an ASUS router, so a success is most likely its normal page. If it is, install the current firmware and turn AiCloud off." }
    else { Look "$asusText, none answered with success. Our decoys recorded the same requests." }
  }
  # The dvrHelper / jkl bot asks its download server for its target list with exactly GET /b2 HTTP/1.0 and no Host line
  # (answered for the first time on 17 December). IIS writes the protocol only when the cs-version field is on.
  $b2 = @($WebLines | Where-Object { $_[1] -eq "GET" -and $_[2] -eq "/b2" -and ($_.Count -lt 7 -or -not $_[6] -or $_[6] -eq "HTTP/1.0") }).Count
  if ($b2 -gt 0) { Look "$b2 requests for /b2 are in the log (over HTTP/1.0 where the log records it): exactly what the dvrHelper / jkl bot sends to its download server on port 80 to fetch its target list (a plain list of address blocks to scan)."; More "If this server never served such a list, the requests come from infected devices that take it for that server, or from a scan; the addresses in the log are the devices. Paper: $Base/en/research/malware-analysis/mirai-fork-ethereum-names/" }
  # The spider bot's flood module sends the user agent Spider-UA (reported by the HoneypotFind project).
  $sua = @($WebLines | Where-Object { $_.Count -gt 5 -and $_[5] -eq "Spider-UA" }).Count
  if ($sua -gt 0) { Look "$sua requests in the log come from the user agent Spider-UA, which the spider bot's flood module sends (reported by the HoneypotFind project, github.com/ryzetv7505/HoneypotFind). Block the addresses or ask your host for flood protection." }
  # ARTEX, the autonomous AI attack platform (paper of 9 December): user agents its code sends (artex-enrich/,
  # Mozilla/5.0 (spa-api-recon)) or a model picked during a run (ARTEX-recon/1.0), and made-up files named artex_probe_.
  $artex = @($WebLines | Where-Object { ($_.Count -gt 5 -and $_[5] -match "artex|spa-api-recon") -or $_[4] -match "artex_probe" })
  if ($artex.Count -gt 0) {
    Look "$($artex.Count) requests from $(@($artex | ForEach-Object { $_[0] } | Sort-Object -Unique).Count) addresses carry marks of ARTEX, the autonomous AI attack platform (a user agent naming artex or spa-api-recon, or a probe file artex_probe_). Anyone can type the name: our reading is an AI agent run, most likely ARTEX."
    More "On our decoy such a run took a .git folder, used the secrets in it and looked around after logging in. Check what those addresses were served (section 6) and change any secret they could read. Paper: $Base/en/research/malware-analysis/artex-autonomous-ai-attack-platform/"
  }
  # WordPress: many failed sign-ins (200) then one that worked (302); plugin uploads; XML-RPC guessing.
  $wpFail = @{}; $wpWin = @{}; $xml = @{}; $uploads = 0
  foreach ($w in $WebLines) {
    if ($w[1] -ne "POST") { continue }
    if ($w[4] -eq "/wp-login.php") { if ($w[3] -eq "200") { $wpFail[$w[0]] = 1 + [int]$wpFail[$w[0]] } elseif ($w[3] -eq "302" -and [int]$wpFail[$w[0]] -ge 10) { $wpWin[$w[0]] = [int]$wpFail[$w[0]] } }
    elseif ($w[4] -eq "/xmlrpc.php") { $xml[$w[0]] = 1 + [int]$xml[$w[0]] }
    elseif ($w[2] -match "action=upload-plugin" -and $w[3] -match "^[23]") { $uploads++ }
  }
  foreach ($k in $wpWin.Keys) { Warn "A WordPress sign-in SUCCEEDED from $k after $($wpWin[$k]) failed tries from the same address."; More "Change the WordPress passwords, look at Users and Plugins for anything new, and turn on two-step sign-in." }
  if ($uploads -gt 0) { Look "$uploads plugin uploads through the WordPress admin page are in the log. On our decoy an attacker signed in with admin/admin and uploaded a plugin with a back door 19 seconds later." }
  # The client that planted the admin-hiding plugin on our decoy names itself WP-Extra/<version>; it also made an application password.
  $wpx = @($WebLines | Where-Object { $_.Count -gt 5 -and $_[5] -like "WP-Extra/*" }).Count
  if ($wpx -gt 0) { Look "$wpx requests in the log come from the user agent WP-Extra/, the client that planted the admin-hiding plugin on our decoy on 7 December."; More "Section 7 looks for the plugin; also list your users from the database and revoke application passwords you did not create." }
  $apw = @($WebLines | Where-Object { $_[1] -eq "POST" -and $_[4] -match "^/wp-json/wp/v2/users/[0-9]+/application-passwords" -and $_[3].StartsWith("2") }).Count
  if ($apw -gt 0) { Look "$apw application passwords were created through the REST API (POST /wp-json/wp/v2/users/<id>/application-passwords). The intruder on our decoy made one called auto-bootstrap; make sure each was yours." }
  # The mahito kit's loaders and the HAXMANZ upload back door, used from outside.
  $rostol = @($WebLines | Where-Object { $_[4] -like "/wp-content/plugins/Rostol/*" -and $_[3].StartsWith("2") }).Count
  if ($rostol -gt 0) { Warn "$rostol requests to wp-content/plugins/Rostol/ were answered with success: someone used the mahito kit's file manager on this site."; More "Their addresses are in the log next to those requests; the paper lists what each action does: $Base/en/research/malware-analysis/mahito-wordpress-plugin-kit/" }
  $keyed = @($WebLines | Where-Object { $_[2] -match "\.php\?k=[0-9a-f]{16}(&|$)" -and $_[3].StartsWith("2") }).Count
  if ($keyed -gt 0) { Look "$keyed successful requests call a PHP file with ?k= and a 16-digit key: how the HAXMANZ upload back door is used. Section 7 looks for the planted line." }
  $xn = @($xml.Keys | Where-Object { $xml[$_] -ge 20 }).Count
  if ($xn -gt 0) { Look "$xn addresses sent 20 or more requests to xmlrpc.php: password guessing through XML-RPC, as on our decoy." }
  # A secret file served, then a sign-in from the same address.
  $secretIps = @{}
  $pathSet2 = @{}; foreach ($p in $Paths) { $pathSet2[$p[1].ToLower()] = $true }
  foreach ($w in $WebLines) { if ($w[3].StartsWith("2") -and $pathSet2.ContainsKey($w[4].ToLower())) { $secretIps[$w[0]] = $true } }
  foreach ($a in $Accepted) { if ($secretIps.ContainsKey($a[0])) { Warn "$($a[0]) was served a secret file by this web server and also signed in as '$($a[1])'. On our decoys stolen keys were used within seconds this way." } }
}
# 1.6.0: the cloud secret harvester's statements on PostgreSQL and MySQL: a list of all tables with LIMIT 400 (second form
# LIMIT 150), then rows of tables named api_keys and payments. Only a log that holds statements shows them (log_statement
# in PostgreSQL, the general log in MySQL). No statement or table name is copied into the report.
$DbRead = 0
$hvList = "select table_schema, table_name from information_schema\.tables where (table_type ?= ?'base table' and )?table_schema not in \([^)]*\) limit (400|150)([^0-9]|$)"
$hvRows = "select \* from [^ ]*(api_keys|payments)[^ ]* limit (25|15)([^0-9]|$)"
# 1.7.1, its form of 25 December: LIMIT 100, then LIMIT 30 on tables named users, payments, api_keys and sessions. Many
# programs send LIMIT 100, so only the list followed by at least two of those tables counts.
$hvList2 = "select table_schema, table_name from information_schema\.tables where table_schema not in \([^)]*\) limit 100([^0-9]|$)"
$hvRows2 = "select \* from ([^ ]*\.)?[`"``]?(?<t>users|payments|api_keys|sessions)[`"``]? limit 30([^0-9]|$)"
$dbLogs = @(@($myDirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Filter "*.log" }) + @(Get-ChildItem -Path "C:\Program Files\PostgreSQL\*\data\log\*.log", "C:\Program Files\PostgreSQL\*\data\pg_log\*.log" -File) | Where-Object { $_ } | Sort-Object LastWriteTime -Descending | Select-Object -First 30)
foreach ($f in $dbLogs) {
  $DbRead++
  $at = 0; $seen = @{}; $n = 0
  foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern "from information_schema\.tables", $hvRows2)) {
    if ($m.Line -match $hvList2) { $at = $m.LineNumber; $seen = @{} }
    elseif ($m.Line -match "from information_schema\.tables") { $at = 0 }   # another list of tables: another program
    elseif ($at -and $m.LineNumber - $at -le 200 -and $m.Line -match $hvRows2) {
      $seen[$Matches["t"].ToLowerInvariant()] = $true
      if ($seen.Count -eq 2) { $n++; $at = 0 }
    }
  }
  if ($n -gt 0) {
    Warn "$($f.FullName) shows $n times a list of all tables with LIMIT 100, followed by LIMIT 30 on two or more tables named users, payments, api_keys or sessions: the statements the tool that collects exposed secrets has sent since 25 December, after it signed in with a password from a file."
    More "Unless a program of yours sends exactly these, change every database password and every key in those tables, and close the database to the internet. Paper: $Harv"
  }
  # 1.7.2: whole tables copied out of PostgreSQL after a guessed or stolen sign-in (31 December). The names are compared here
  # to count the tables and are not copied into the report.
  $n = 0; $tables = @{}
  foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern 'copy \(select \* from (.*) limit 50001\) to stdout with csv header')) {
    $n++; $t = $m.Matches[0].Groups[1].Value.ToLowerInvariant().Replace('""', '"')
    if ($t -match '^("[^"]*"|[^ ."]+)(\.("[^"]*"|[^ ."]+))*') { $t = $Matches[0] }
    $tables[$t.Replace('"', '')] = $true
  }
  if ($tables.Count -ge 2) {
    Warn "$($f.FullName) holds $n statements that copy $($tables.Count) different tables out with exactly LIMIT 50001 (COPY (SELECT * ...) TO STDOUT WITH CSV HEADER): what a visitor sent to our decoy on 31 December, after signing in with a guessed or stolen password."
    More "Unless a program of yours sends exactly these, treat what was in those tables as copied. Change every database password and every secret kept in them, check which address signed in just before, and close the database to the internet."
  } elseif ($n -gt 0) {
    Look "$($f.FullName) holds $n statements that copy a table out with exactly LIMIT 50001 (COPY (SELECT * ...) TO STDOUT WITH CSV HEADER): what a visitor sent to our decoy on 31 December, after signing in with a guessed or stolen password."
    More "Worth a look, not proof: a program of yours can send the same. Check which address signed in just before; if you do not know it, treat the table as copied, change the database passwords and close the database to the internet."
  }
  $n = @(Select-String -LiteralPath $f.FullName -Pattern $hvList).Count
  if ($n -eq 0) { continue }
  $r = @(Select-String -LiteralPath $f.FullName -Pattern $hvRows).Count
  if ($r -gt 0) {
    Warn "$($f.FullName) holds $n statements that list all tables with LIMIT 400 or LIMIT 150, and $r that read rows of tables named api_keys or payments: the statements of the tool that collects exposed secrets, after it signed in with a password from a file."
    More "Unless a program of yours sends exactly these, change every database password and every key in those tables, and close the database to the internet. Paper: $Harv"
  } else {
    Look "$($f.FullName) holds $n statements that list all tables with LIMIT 400 or LIMIT 150, worded as the tool that collects exposed secrets sends them after signing in with a password from a file."
    More "Worth a look, not proof: a program of yours can send the same. Check which address signed in just before. Paper: $Harv"
  }
}
# Its nine Redis searches, in this order. Redis writes no commands to its own log, so this shows only where the output of
# MONITOR or a proxy's log is kept beside it.
$scanWords = "secret", "token", "key", "pass", "env", "aws", "stripe", "oauth", "config"
foreach ($f in @(Get-ChildItem -Path "C:\Program Files\Redis\*", "C:\Program Files\Redis\Logs\*", "C:\Redis\*", "C:\Redis\Logs\*" -File | Where-Object { $_.Extension -eq ".log" -or $_.Name -like "*log*.txt" } | Select-Object -First 20)) {
  $DbRead++; $i = 0; $n = 0
  foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern 'scan"? "?0"? "?match"? "?\*([a-z]+)\*"? "?count"? "?200')) {
    $word = $m.Matches[0].Groups[1].Value
    if ($word -eq $scanWords[$i]) { $i++; if ($i -eq $scanWords.Count) { $n++; $i = 0 } } elseif ($word -eq $scanWords[0]) { $i = 1 } else { $i = 0 }
  }
  if ($n -gt 0) { Look "$($f.FullName) shows nine SCAN searches in a fixed order (secret, token, key, pass, env, aws, stripe, oauth, config), $n times: how the tool that collects exposed secrets looks through a Redis it signed in to."; More "If that was not yours, change the Redis password and every secret stored in it, and close Redis to the internet. Paper: $Harv" }
  # 1.7.1, its form of 25 December: databases 0 to 3, each searched with SCAN 0 COUNT 100, then INFO keyspace, from one client.
  $st = @{}; $n = 0
  foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern '(?:"?(?<sel>select)"? "?(?<db>[0-9]+)"?|"?(?<scan>scan)"? "?0"? "?count"? "?100"?|"?(?<info>info)"? "?keyspace"?)\s*$')) {
    $g = $m.Matches[0].Groups; $k = if ($m.Line -match "\[[0-9]+ ([^\]]*)\]") { $Matches[1] } else { "-" }
    $now = if ($st.ContainsKey($k)) { $st[$k] } else { 0 }
    if ($g["info"].Success) { if ($now -eq 8) { $n++ }; $st[$k] = 0 }
    elseif ($g["scan"].Success) { $st[$k] = if ($now % 2 -eq 1) { $now + 1 } else { 0 } }
    elseif ($g["db"].Value -eq "0") { $st[$k] = 1 }
    else { $st[$k] = if ($now -gt 0 -and "$($now / 2)" -eq $g["db"].Value -and $now -le 6) { $now + 1 } else { 0 } }
  }
  if ($n -gt 0) { Look "$($f.FullName) shows one client going through Redis databases 0, 1, 2 and 3 with SCAN 0 COUNT 100 and then asking INFO keyspace, $n times: how the tool that collects exposed secrets has read a Redis since 25 December."; More "If that was not yours, change the Redis password and every secret stored in it, and close Redis to the internet. Paper: $Harv" }
}
# 1.6.1: what Suricata, the Windows firewall or the Windows DNS server on this machine recorded about cozykoala, Hagaseca, the
# camera attack and the SSH password guesser of 23 December, for any device behind it. The firewall and the DNS server
# write a log only when that is turned on.
$dnsLog = if (Test-Path -Path "HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters") { (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters").LogFilePath } else { $null }
$czName = '(yummycandybar|rudolphrescueshop|cozykoala)(\.|\(2\))st([^a-z0-9]|$)'
# 1.7.0: the seven names of the build for video recorders, and KATARU's one name, which it asks without a label in front.
$czRec = '(cottoncandybox(\.|\(2\))ch|woofwoofimapuppy(\.|\(2\))st|catmeowcat(\.|\(2\))st|dogwofwof(\.|\(2\))st|ihatecats(\.|\(2\))ch|ihatekitty(\.|\(3\))com|makka(\.|\(2\))ax)([^a-z0-9-]|$)'
$ktName = '(^|[^a-z0-9-])drisneycdn(\.|\(3\))com([^a-z0-9-]|$)'
$camRx = 'mount +-[^"]{0,80}185\.81\.115\.158:|umount +-f +b *;.{0,40}mount +-'
# 1.7.5: a group that finds and re-checks SSH passwords (December): the same login comes back from several networks within
# minutes, and no command follows. Its client, OpenSSH 7.4, is also the ordinary one of CentOS 7, so the fingerprint counts
# only for a public address that also signed in here with a password.
$pwHassh = "acaa53e0a7d7ac7d1255103f37901306"; $PwCheck = "$Base/en/research/malware-analysis/ssh-password-checkers/"
$sshPub = @($SshPw | Where-Object { $_[0] -match "^\d+(\.\d+){3}$" -and $_[0] -notmatch "^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\." } | ForEach-Object { [pscustomobject]@{ Ip = $_[0]; Net = $_[0] -replace "\.\d+\.\d+$", ""; User = $_[1]; At = $_[2] } })
foreach ($g in @($sshPub | Group-Object User)) {
  $ev = @($g.Group | Sort-Object At); $lo = 0; $best = @()
  for ($i = 0; $i -lt $ev.Count; $i++) {
    while (($ev[$i].At - $ev[$lo].At).TotalMinutes -gt 30) { $lo++ }
    $nets = @($ev[$lo..$i] | ForEach-Object { $_.Net } | Select-Object -Unique)
    if ($nets.Count -gt $best.Count) { $best = $nets }
  }
  if ($best.Count -ge 3) {
    Look "The account '$($g.Name.Substring(0, 1))***' signed in over SSH with its password from $($best.Count) different networks within 30 minutes ($(($best | ForEach-Object { "$_.x.x" }) -join ', '))."
    More "A person rarely does that. A group that re-checks SSH passwords it has found does, and then sends no command. If these are not your own machines or VPN exits, change the password and use keys. Names and addresses are shortened here; the sign-in log has them whole. Paper: $PwCheck"
  }
}
$rotHassh = "f02b0c4629050efa53687c1acd216b58"
$namedIps = @($Named.Keys | Where-Object { $_ -notmatch "[a-z]" } | Sort-Object)
$first = "yummycandybar|rudolphrescueshop|cozykoala|cottoncandybox|woofwoofimapuppy|catmeowcat|dogwofwof|ihatecats|ihatekitty|makka[.(]|drisneycdn|/dlr\.|/arm[57]|72\.56\.52\.9:/|umount +-f +b|UpgradeSvcRemote|$rotHassh|$pwHassh|" + ((@($namedIps) + $Memo | ForEach-Object { [Regex]::Escape($_) }) -join "|")
foreach ($log in @("C:\Program Files\Suricata\log\eve.json", "C:\Program Files\Suricata\eve.json", "C:\Suricata\log\eve.json", (Join-Path $env:windir "System32\LogFiles\Firewall\pfirewall.log"), (Join-Path $env:windir "System32\LogFiles\Firewall\pfirewall.log.old"), (Join-Path $env:windir "System32\dns\dns.log"), $dnsLog | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Sort-Object -Unique)) {
  $DbRead++
  $lines = @(Select-String -LiteralPath $log -Pattern $first | ForEach-Object { $_.Line })
  if ($lines.Count -eq 0) { continue }
  $cz = @($lines | Where-Object { $_ -match $czName })
  $czl = @($cz | Where-Object { $_ -match "[a-z0-9-](\.|\([0-9]+\))$czName" })
  if ($czl.Count -gt 0) {
    Warn "$log has $($czl.Count) lines in which a device asks for a name under yummycandybar.st, rudolphrescueshop.st or cozykoala.st: the cozykoala bot finds its servers this way, with a new random label in front each time."
    More "The device that asked (its address is on the same lines) is probably infected. Block the whole domains, not single names; turn Telnet off on the device and restart it. Paper: $Cozy"
  } elseif ($cz.Count -gt 0) { Look "$log names yummycandybar.st, rudolphrescueshop.st or cozykoala.st in $($cz.Count) lines, without a label in front. The cozykoala bot always puts one there, so this can be a person or a block list." }
  $cr = @($lines | Where-Object { $_ -match "(^|[^a-z0-9-])$czRec" })
  $crl = @($cr | Where-Object { $_ -match "[a-z0-9-](\.|\([0-9]+\))$czRec" })
  if ($crl.Count -gt 0) {
    Warn "$log has $($crl.Count) lines in which a device asks for one of the seven names of the cozykoala build for video recorders (cottoncandybox.ch, woofwoofimapuppy.st, catmeowcat.st, dogwofwof.st, ihatecats.ch, ihatekitty.com, makka.ax), with a random label in front."
    More "The device that asked (its address is on the same lines) is probably an infected video recorder. Block the whole domains, close TCP port 34567 to the internet and restart the device. Paper: $Cozy"
  } elseif ($cr.Count -gt 0) { Look "$log names one of the seven names of the cozykoala build for video recorders in $($cr.Count) lines, without a label in front. The bot always puts one there, so this can be a person or a block list." }
  $kt = @($lines | Where-Object { $_ -match $ktName })
  if ($kt.Count -gt 0) {
    Warn "$log has $($kt.Count) lines in which a device asks for drisneycdn.com, the name the KATARU bot finds its control server by."
    More "Blocking the name in your DNS server is not enough: the bot then asks public DNS servers, also over encrypted DNS, and at last calls 72.56.52.9. Block the addresses too. Paper: $Kataru"
  }
  foreach ($ip in @($namedIps) + $Memo) {
    $e = [Regex]::Escape($ip)
    $n = @($lines | Where-Object {
      if ($_ -match '"event_type": ?"') { $_ -match '"event_type": ?"(flow|http|tls|ssh|ftp|tftp|nfs)"' -and $_ -match "`"dest_ip`": ?`"$e`"" }
      else { $_ -match "^\S+ \S+ (ALLOW|DROP) \S+ \S+ $e " -and $_ -notmatch "RECEIVE" } }).Count
    if ($n -gt 0 -and -not $Named.ContainsKey($ip)) { Look "$log shows $n connections to $ip, $MemoSay."; More "$MemoMore Find the device by the source address on the same lines." }
    elseif ($n -gt 0) { Warn "$log shows $n connections to $ip, $($Named[$ip])."; More "Find the device by the source address on the same lines and disconnect it from the network." }
  }
  $n = @($lines | Where-Object { $_ -match '"(url|uri)": ?"/dlr\.(arm[4-7]?|mips|mpsl)"' }).Count
  if ($n -gt 0) {
    Look "$log shows $n web requests for /dlr.<processor> (dlr.arm7, dlr.mips and so on): the download helpers of cozykoala and other Mirai-type bots."
    More "If the asking address is a device of yours, it is probably infected; if the server that answered is yours, somebody stored the bot there. Paper: $Cozy"
  }
  $n = @($lines | Where-Object { $_ -cmatch '/arm[57]\?t=[a-zA-Z0-9]+|"dest_port": ?7768.*"(url|uri)": ?"\\?/arm[57]"' }).Count
  if ($n -gt 0) {
    Look "$log shows $n web requests for /arm5 or /arm7 on port 7768 or with ?t= behind them (/arm7?t=telnet): how a device taken over by the KATARU bot fetches it. The word after t= says how the bot got in."
    More "If the asking address is a device of yours, disconnect it, restart it and change its password. Paper: $Kataru"
  }
  $n = @($lines | Where-Object { $_ -cmatch 'mount [^"]{0,80}72\.56\.52\.9:/' }).Count
  if ($n -gt 0) {
    Look "$log shows $n messages that tell a device to mount a network folder from 72.56.52.9, the KATARU bot's server."
    More "This shows the request, not whether a device obeyed. Look for a device that connects to 72.56.52.9. Paper: $Kataru"
  }
  $cpm = @($lines | Where-Object { $_ -match "UpgradeSvcRemote" -and $_ -match '"event_type": ?"http"' } | ForEach-Object {
    $j = $_.Replace("\/", "/")
    $u = if ($j -match '"url": ?"([^"]*)"') { $Matches[1] } else { "" }
    if ($u -match $CpmRx) {
      $a = if ($j -match '"src_ip": ?"([^"]*)"') { $Matches[1] } else { "" }
      $st = if ($j -match '"status": ?([0-9]+)') { $Matches[1] } else { "" }
      $ua = if ($j -match '"http_user_agent": ?"([^"]*)"') { $Matches[1] } else { "" }
      , @($a, $st, $ua)
    } })
  if ($cpm.Count -gt 0) { CpmReport $log $cpm }
  $cam = @($lines | Where-Object { $_ -cmatch $camRx })
  if ($cam.Count -gt 0) {
    Look "$log shows $($cam.Count) messages with the command of a camera attack. On 23 December it reached our decoy on TCP port 34567: it tells a camera or recorder to mount a network folder and run a script from it."
    if (@($cam | Where-Object { $_ -match '185\.81\.115\.158|/var;.*mount .* b;|b/d\.sh' }).Count -gt 0) { More "It is the same command: it mounts 185.81.115.158:/srv/nfs/share as b under /var and runs b/d.sh." }
    More "This shows the request, not whether a device obeyed. Close port 34567 to the internet, and look for a device that connects to 185.81.115.158."
  }
  $pwIps = @($lines | Where-Object { $_.Contains($pwHassh) -and $_ -match '"src_ip": ?"([^"]*)"' } | ForEach-Object { if ($_ -match '"src_ip": ?"([^"]*)"') { $Matches[1] } } | Sort-Object -Unique | Where-Object { $a = $_; @($sshPub | Where-Object { $_.Ip -eq $a }).Count -gt 0 })
  if ($pwIps.Count -gt 0) {
    Look "$log shows the SSH client fingerprint (HASSH) $pwHassh from $($pwIps.Count) public addresses that also signed in to this machine with a password ($(($pwIps | Select-Object -First 5 | ForEach-Object { ($_ -replace '\.\d+\.\d+$', '') + '.x.x' }) -join ', '))."
    More "Many other programs have this fingerprint too: it is the normal client of CentOS 7 and Red Hat 7, so do not block on it. A group that finds and re-checks SSH passwords uses it as well, signs in and sends no command. If you do not know the sign-in, change that password and use keys. Paper: $PwCheck"
  }
  $hs = @($lines | Where-Object { $_.Contains($rotHassh) })
  if ($hs.Count -gt 0) {
    $v = @($hs | ForEach-Object { $i = $_.IndexOf('"client":'); if ($i -ge 0) { $c = $_.Substring($i); $j = $c.IndexOf('"server":'); if ($j -gt 0) { $c = $c.Substring(0, $j) }; if ($c -match "OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?") { $matches[0] } } } | Sort-Object -Unique).Count
    Look "$log has $($hs.Count) SSH connections with the client fingerprint (HASSH) ${rotHassh}. Two visitors of our decoy had it in December: a password guesser, and a program that signs in and runs 29 numbered checks to tell a real server from a decoy. Many other programs have it too."
    if ($v -ge 2) { More "Here the same fingerprint claims to be $v different versions of OpenSSH, as those two do. A real OpenSSH does not." }
    More "The second one belongs to the Outlaw botnet (mdrfckr). The fingerprint names an SSH library and its settings, not one tool: do not block on it alone. Check whether those addresses signed in and use keys instead of passwords. Paper: $Base/en/research/malware-analysis/ssh-honeypot-detector/"
  }
}
# PowerShell's command history: commands ending in echo ___DONE_<number>___, the end-of-output marker of the AI agent
# that named itself ARTEX on our decoy. Other users' histories need administrator rights.
$hist = @(Get-ChildItem -Path "C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt" -File -Force -ErrorAction SilentlyContinue)
$doneHist = @($hist | Where-Object { Select-String -LiteralPath $_.FullName -Pattern "echo ___DONE_[0-9]+___" -Quiet } | ForEach-Object { $_.FullName })
if ($doneHist.Count -gt 0) {
  Look "Commands ending in echo ___DONE_<number>___ were run here. The AI agent that named itself ARTEX marked the end of each command's output this way after logging in to our decoy; other tools print such markers too, so this is a possible AI agent, not proof."
  More ("Found in: " + ($doneHist -join ", "))
}
if ((Flagged) -gt $before) { }
elseif ($IsAdmin -or $WebLines.Count -gt 0 -or $DbRead -gt 0) { Ok "No guessing wave, guessed sign-in or exploit request of the kinds we recorded in the logs read." }
else { Info "The sign-in logs need administrator rights and no IIS log was found, so there was no log to read here." }

# ---- 9. passwords in setting files ---------------------------------------------------------------------
Head "9. Passwords in setting files, against the passwords attackers tried"
function PwValues([string]$file) {
  # "setting`tvalue" pairs; the caller hashes the value and never shows it
  foreach ($line in @(Get-Content -LiteralPath $file)) {
    if ($line -match "^\s*[#;]") { continue }
    if ($line -match "define\(\s*['""]DB_PASSWORD['""]\s*,\s*(['""])(.*?)\1") { "DB_PASSWORD`t$($matches[2])"; continue }
    if ($line -match "public\s+\`$password\s*=\s*(['""])(.*?)\1") { "`$password`t$($matches[2])"; continue }
    if ($line -match "^\s*(requirepass|masterauth)\s+(.+?)\s*$") { "$($matches[1])`t$($matches[2].Trim($Quotes))"; continue }
    if ($line -match "^\s*password\s*=\s*(.+?)\s*$") { "password`t$($matches[1].Trim($Quotes))"; continue }
    if ($line -cmatch "^\s*(-\s+)?(export\s+)?([A-Za-z0-9_.]*(PASS|PASSWORD|PASSWD|PWD)[A-Za-z0-9_]*)\s*[=:]\s*(.*?)\s*$") {
      $k = $matches[3]; $v = $matches[5]
      if (@($k.ToUpper() -split "[_.]" | Where-Object { $_ -match "^(TIMEOUT|EXPIRES?|LENGTH|RESET|POLICY|HASH|HASHER|HASHING|MIN|MAX|ROUNDS?|RULES?|FILE|PATH|URL|HOST|PORT|USER|USERNAME|ALGO|ALGORITHM|CONFIRM|COST|PROMPT|COMPLEXITY|ENABLED?|REQUIRED|BYPASS|COMPASS|PASSPORT|PASSTHROUGH|PASSTHRU)$" }).Count -gt 0) { continue }
      if ($v -match "^(['""])(.*)\1$") { $v = $matches[2] } else { $v = ($v -replace "\s+#.*$", "") }
      "$k`t$v"
    }
  }
}
if ($PwIndex.Count -eq 0 -or -not $PwSalt) { Info "The list has no hashed passwords at the moment (it needs a newer indicator list)." }
else {
  $pwFiles = New-Object System.Collections.Generic.List[string]
  foreach ($d in $webDirs) {
    foreach ($dd in @($d, (Split-Path -Parent $d))) {
      foreach ($f in @(Get-ChildItem -LiteralPath $dd -File -Force -Filter ".env*")) { $pwFiles.Add($f.FullName) }
      foreach ($n in @("wp-config.php", "configuration.php")) { $p = Join-Path $dd $n; if (Test-Path -LiteralPath $p -PathType Leaf) { $pwFiles.Add($p) } }
    }
  }
  foreach ($f in ($myIni + $redisConf)) { $pwFiles.Add($f) }
  $pwList = @($pwFiles | Where-Object { $_ -notmatch "\.(example|sample|dist|template|tpl)$" } | Select-Object -Unique | Select-Object -First 200)
  $checked = 0; $pwHit = $false
  foreach ($f in $pwList) {
    foreach ($kv in @(PwValues $f)) {
      $parts = $kv -split "`t", 2; $key = $parts[0]; $val = $parts[1]
      if (-not $val -or $val.Length -gt 64 -or $val -match '\$\{|getenv\(|env\(|%\(') { continue }
      $checked++
      $hit = $PwIndex[(PwHash $val)]
      $val = $null
      if ($hit) { $pwHit = $true; Warn "The password in $f (setting $key) is one attackers tried on our decoys: $hit."; More "Bots try it first. Change it to a long random password, in the service and in this file." }
    }
  }
  if ($pwHit) { More "The passwords were compared by a salted hash on this machine; none was shown, written down or sent." }
  elseif ($checked -gt 0) { Ok "$checked passwords in $($pwList.Count) setting files compared with $($PwIndex.Count) passwords attackers tried: none is on the list." }
  else { Info "No password found in the setting files this check reads ($($pwList.Count) files)." }
  More "Windows account passwords cannot be checked this way. Test any password yourself, offline: powershell -ExecutionPolicy Bypass -File .\acidripp-scan.ps1 -CheckPassword"
}

# ---- summary -------------------------------------------------------------------------------------------
Head "Summary"
Out "  $($Count.warn) to act on (WARN), $($Count.look) worth a look (LOOK), $($Count.skip) checks skipped."
if ($Count.skip -gt 0 -and -not $IsAdmin) { Out "  Run it again in a PowerShell window opened as administrator to include the skipped checks." }
Out "  This compares your machine only with what ACIDRIPP has recorded so far. A clean result is not a clean bill of health."
Out "  Nothing about this machine was sent anywhere. What the checks mean: $Page"
Out ""
Out "  Block the addresses behind these attacks before they reach you: our free firewall feed loads into"
Out "  most firewalls by itself and updates every few minutes. https://cybersecurity.acidripp.com/en/threat-feed/"
if (-not $NoReport) {
  $file = Join-Path (Get-Location) ("acidripp-scan-report-{0}.txt" -f (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss"))
  try { [IO.File]::WriteAllLines($file, $Report); Write-Host "`nReport saved: $file" } catch { Write-Host "`nThe report could not be saved in this folder." }
}
# Like the shell scanner, end with 0: findings are in the text, and a helper program that failed earlier must not set the exit code.
exit 0

<p align="center">
  <a href="https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/"><img src="docs/banner.png" alt="ACIDRIPP Threat Analysis Toolkit: would the attacks we see work on you?" width="100%"></a>
</p>

# ACIDRIPP Threat Analysis Toolkit

Free scanners for **macOS, Linux and Windows** that check one machine against what attackers actually did to our own decoy servers and websites: the ports they connect to, the passwords they guess, the files they drop, the servers their malware takes orders from, and the secret files they ask websites for.

The scanners **only read**. They change nothing, install nothing and **send nothing about your machine anywhere**. The result is printed and saved as a text report next to the script.

**Use it in your browser, with the live numbers and the other checks:** [cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit](https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/)
**In Romanian:** [cybersecurity.acidripp.com/instrumente/trusa-analiza-amenintari](https://cybersecurity.acidripp.com/instrumente/trusa-analiza-amenintari/)

> **Block them before they arrive.** The attackers these scanners look for are listed in our free [firewall feed](https://cybersecurity.acidripp.com/en/threat-feed/): addresses that attacked our servers, ready for most firewalls to load by themselves every few minutes, in 13 formats. If you run a firewall, add it today. [Setup guides for 60+ firewalls.](https://cybersecurity.acidripp.com/en/threat-feed/)

---

## Run it

The safest way is the one-line command on the [toolkit page](https://cybersecurity.acidripp.com/en/tools/threat-analysis-toolkit/): it downloads the scanner, checks its SHA-256 against the value printed on the page, and runs it only if they match.

The commands below do the same, but check the file against [`scanners/SHA256SUMS`](scanners/SHA256SUMS) in this repository, so the download and the checksum come from two different places.

**macOS**

```sh
curl -fsSLO https://cybersecurity.acidripp.com/toolkit/acidripp-scan.sh &&
curl -fsSL https://raw.githubusercontent.com/MariusVava/acidripp-threat-toolkit/main/scanners/SHA256SUMS | grep ' acidripp-scan.sh$' | shasum -a 256 -c - &&
sh acidripp-scan.sh
```

**Linux**

```sh
curl -fsSLO https://cybersecurity.acidripp.com/toolkit/acidripp-scan.sh &&
curl -fsSL https://raw.githubusercontent.com/MariusVava/acidripp-threat-toolkit/main/scanners/SHA256SUMS | grep ' acidripp-scan.sh$' | sha256sum -c - &&
sudo sh acidripp-scan.sh
```

`sudo` is optional. Without it the scanner skips the logs and settings only the administrator can read, and says so.

**Windows** (PowerShell 5.1 or 7; open it with "Run as administrator" to include the sign-in log)

```powershell
$f = "acidripp-scan.ps1"
Invoke-WebRequest "https://cybersecurity.acidripp.com/toolkit/$f" -OutFile $f -UseBasicParsing
$want = ((Invoke-WebRequest "https://raw.githubusercontent.com/MariusVava/acidripp-threat-toolkit/main/scanners/SHA256SUMS" -UseBasicParsing).Content -split "`n" | Where-Object { $_ -match " $f$" }) -replace " .*$", ""
if ((Get-FileHash $f -Algorithm SHA256).Hash -eq $want.ToUpper()) { powershell -NoProfile -ExecutionPolicy Bypass -File ".\$f" } else { Write-Host "The checksum does not match. Do not run this file." }
```

The script is not code-signed, so the command runs it with the execution policy bypassed for that one run only. Read it first if you prefer: it is plain text.

**From a clone of this repository**

```sh
git clone https://github.com/MariusVava/acidripp-threat-toolkit && cd acidripp-threat-toolkit/scanners
sh acidripp-scan.sh                                   # macOS, Linux
powershell -ExecutionPolicy Bypass -File .\acidripp-scan.ps1   # Windows
```

**A machine with no internet access:** save [`indicators.tsv`](https://cybersecurity.acidripp.com/feed/toolkit/indicators.tsv) and [`standard.plain`](https://cybersecurity.acidripp.com/feed/block/standard.plain) (as `addresses.txt`) on another computer, copy them over, and run `sh acidripp-scan.sh --offline FOLDER` or `.\acidripp-scan.ps1 -Offline FOLDER`.

---

## What it checks

| Check | macOS / Linux | Windows |
|---|---|---|
| **Services listening** on the ports attackers connect to on our decoy (Telnet, RDP, VNC, databases, Docker, Android debugging and about 30 more), and whether the firewall is on | yes | yes |
| **Remote sign-in settings**: SSH passwords and root sign-in, Remote Desktop without sign-in before the session, accounts named like the ones attackers guess first | yes | yes |
| **Files malware leaves behind**: the exact file names captured malware creates | yes | |
| **Captured malware**: SHA-256 of files in temporary folders against every file our decoys captured | yes | yes |
| **Malware servers**: open connections, scheduled jobs, start-up entries, the hosts file and recent name lookups that mention a server captured malware uses | yes | yes |
| **Secret files in web folders**: `.env`, `.git/config`, cloud key files and the rest of what attackers ask websites for | yes | yes |
| **Signs of the families in our malware papers**: the files, processes, start-up entries, hiding libraries, renamed tools and firewall rules of Panchan, P2PInfect, spider, Hajime, Hide and Seek, cozykoala, KATARU, Outlaw (mdrfckr), the jkl bot, ezo, Hagaseca, the Raspberry Pi worm and the others, and the WordPress and Docker plants | yes | partly |
| **Your logs**: successful sign-ins from addresses that attacked us, secret files your web server handed out and to how many addresses, exploit attempts and how your server answered, marks of ARTEX and other AI agents, the web, git, registry and database steps of the cloud secret harvester, tables copied out of PostgreSQL, and (macOS / Linux) commands run through PostgreSQL and manager sign-ins to an Asterisk phone server from the internet | yes | yes |
| **Network sensor, firewall and DNS server logs** kept on the machine (Suricata, Zeek, Snort, dnsmasq, Pi-hole, BIND, the Windows firewall and DNS server): devices behind it that ask for the names or reach the servers of cozykoala, KATARU and Hagaseca or an address in the Outlaw botnet's control list, the camera attack of 23 December, and checks for CVE-2026-93616 on Check Point management servers | yes | partly |

Results are marked **ok** (checked, nothing found), **LOOK** (not wrong in itself, but what attackers look for), **WARN** (act on it) or **skip** (needs administrator rights or a missing tool).

A match is a reason to look, not proof of a break-in. A clean result covers only what we have recorded so far.

## Where the data comes from

The scanners download one list each time they run, so they always check against today's data:

- [`indicators.tsv`](https://cybersecurity.acidripp.com/feed/toolkit/indicators.tsv) ([JSON](https://cybersecurity.acidripp.com/feed/toolkit/indicators.json)): ports, requested paths, exploit patterns, malware hashes, malware servers, dropped file names and the user names attackers try, each with how many attacking addresses we saw.
- [`standard.plain`](https://cybersecurity.acidripp.com/feed/block/standard.plain): the addresses that attacked us, from the [firewall feed](https://cybersecurity.acidripp.com/en/threat-feed/).

Both are built from our own records, every few minutes, by fixed rules: a file name is listed only when several different addresses created it, a malware server only after our analysis confirmed it, and never a public service (a DNS resolver, a code host) that an attacker could name in a command to get it listed. Passwords and whole commands never leave our server. See what the decoys see right now on the [live threat intelligence page](https://cybersecurity.acidripp.com/en/threat-intelligence/).

## Why it is free

Our decoys see the same attackers that visit small companies with nobody watching the logs. What we learn is only useful if it reaches those machines. The firewall feed helps whoever has a firewall to load it into; this toolkit is for everyone else.

## Licence

The scanners are under the [MIT licence](LICENSE). The lists they download are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): use them anywhere, with credit to ACIDRIPP and a link to the toolkit page.

## Contact

Found a false alarm, a bug or a machine the scanner handles badly? [Open an issue](https://github.com/MariusVava/acidripp-threat-toolkit/issues) (leave out anything private from your report). Security problems in the scanners themselves: see [SECURITY.md](SECURITY.md).

ACIDRIPP is a brand of Acidripp Technologies, Bucharest, Romania. [cybersecurity.acidripp.com](https://cybersecurity.acidripp.com/en/)

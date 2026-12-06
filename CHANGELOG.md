# Changes

## 1.1.0 - 6 December 2026
- New checks for every attack kind our decoys recorded: signs the malware families leave (files, hidden or blank-named processes, control ports, start-up entries, firewall rules), settings they rely on (Redis without a password, PostgreSQL trust, MySQL skip-grant-tables, Docker on TCP, VNC passwords, the WordPress back-door plugin) and traces in logs (password-guessing waves, a sign-in that succeeded after many failures, recorded exploit requests, the MySQL ransom note).
- Passwords in setting files are compared offline with the passwords attackers tried, as truncated salted hashes. A match names the file and the setting, never the value.
- `--check-password` (Windows: `-CheckPassword`) tests passwords you type, offline, with input hidden.
- Fixed: WordPress sites no longer get a warning for wp-login.php.
- Systems with neither `ss` nor `netstat` are read through /proc/net/tcp.

## 1.0.1 - 1 December 2026
- The report ends with a pointer to the free firewall feed.
- Both scanners name this repository as their source.

## 1.0.0 - 1 December 2026
- First release: scanners for macOS, Linux and Windows.
- Checks: listening services, remote sign-in settings, dropped file names, captured malware hashes, malware servers, secret files in web folders, logs against the addresses that attacked us.

# Changes

## 1.3.0 - 8 December 2026
- WordPress: finds the plugin that hides user 1, planted on our decoy on 7 December: `hide-bot.php` in `mu-plugins`, or any plugin or theme file naming its cron event `wp_extra_bot_heartbeat` (a warning). A file that hides a user from the REST API (`wp/v2/users/1`, `rest_pre_dispatch`) and from author queries (`author__not_in`) is a warning in `mu-plugins` and worth a look elsewhere, because some privacy plugins do the same.
- Docker: finds the SOCKS proxy plant recorded the same day: the files `.a4m2` in /tmp, /var/tmp, /dev/shm, /root and /opt and the pid file `/tmp/.a4m2.<port>.pid`, on the host and in container layers; a process named `.a4m*` (a warning) or `microsocks` (worth a look); a listener on port 31845; a container named `a4-<port>` or whose command fetches `:8899/d?p=` or prints `A4OK`. Windows: the port and the container. The existing check for a Docker API on TCP without TLS is unchanged.
- Logs: requests from the user agent `WP-Extra/` and application passwords created through the REST API (worth a look).
## 1.2.0 - 6 December 2026
- WordPress: finds the mahito kit (the plugin folder `Rostol` with its `velora_*_configuration.php` loaders and `kicau.php`, or any plugin file naming furinaraw.tech, its salt or its build key). Its web shell lets anyone in, so a hit is a warning.
- WordPress: finds the HAXMANZ second stage of the haxcash plugin by its strings, the line it puts in front of PHP files (an upload back door keyed by `?k=` and a sign-in cookie thief in core files), its `.inspect_auth` and `.cache_` files and `~/.inspect_secret`.
- Logs: successful requests to `wp-content/plugins/Rostol/` and to PHP files called with `?k=` and a 16-digit key.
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

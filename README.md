# vuln-watcher

Runs once a day and sends **one** Telegram message about new, relevant vulnerabilities on this
host. If there is nothing new (and no feed errors), it sends nothing.

## What it checks

1. **CISA KEV.** Downloads the [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   catalog and matches `vendorProject` / `product` to installed software (`match_kev()` in
   `vuln_watcher.py`), using normalized case-insensitive comparison plus `aliases.json`.
   Installed software is:
   - `dpkg-query -W` (all Debian packages)
   - running Docker images, read from a file written by a root cron job (see below). The
     `forge` user has no Docker access, on purpose.
2. **Pending Ubuntu security updates.** `apt list --upgradable`, keeping only packages offered
   by a `-security` pocket (e.g. `noble-security`). It never runs `apt update` or anything as
   root, so it reads the existing cache. The cache age is shown in every message.
3. **EPSS.** For every CVE about to be shown, fetches the [FIRST EPSS](https://www.first.org/epss/)
   score (batches of 50) and sorts items by KEV-linked first, then EPSS descending.

Message sections:

- **Actively exploited (KEV)**: CVE, product, matched package + installed version, EPSS,
  KEV due date, ransomware flag, `⬆ update pending` if the package has a new security update.
- **Security updates pending**: package, installed → candidate version, and any KEV CVEs that
  matched that package with their EPSS score.

If the message exceeds Telegram's 4096-character limit, the longest section is trimmed and ends
with "…and N more".

## Setup

```sh
cp .env.example .env
chmod 600 .env          # the tool refuses to run if .env is group/world readable
$EDITOR .env            # TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
python3 -m unittest discover -s tests
python3 vuln_watcher.py --dry-run
python3 vuln_watcher.py --baseline   # optional: mark current KEV matches as already seen
```

Only dependency outside the standard library: `requests` (already installed system-wide).

| Flag | Fetches | Sends / forwards | Writes `state.json` |
|---|---|---|---|
| (none) | KEV, apt, EPSS | yes | after Telegram accepts the message |
| `--dry-run` | KEV, apt, EPSS | no (prints message; reports whether the webhook URL would be allowed) | no |
| `--baseline` | KEV | no | yes: all current KEV (CVE, package) pairs |

`--baseline` only covers KEV matches. Pending security updates are not baselined because they
need action, so the first real run still reports them.

## Dedupe

`state.json` stores what has been reported:

- KEV: `CVE|package`. A CVE that was already reported comes back if it later matches another
  package. For glob aliases the key is the pattern (`CVE-2024-1086|linux-image-*`), so installing
  a new kernel does not re-report all ~31 kernel CVEs.
- Security updates: `package|candidate version`. A newer security update for the same package is
  reported again.

To start over, delete `state.json`.

## Docker images (root cron job, not installed)

`forge` is not in the `docker` group, on purpose: Docker group membership is root-equivalent.
Instead, root writes the running image names to `/var/lib/vuln-watcher/docker-images.txt`
(override with `DOCKER_IMAGES_FILE` in `.env`). The entry is in `systemd/docker-images.cron`:

```sh
sudo install -d -o root -g root -m 755 /var/lib/vuln-watcher
sudo crontab -e   # add:
5 * * * * /usr/bin/docker ps --format '{{.Image}}' > /var/lib/vuln-watcher/docker-images.txt.tmp && chmod 644 /var/lib/vuln-watcher/docker-images.txt.tmp && mv -f /var/lib/vuln-watcher/docker-images.txt.tmp /var/lib/vuln-watcher/docker-images.txt
```

Root writes into a root-owned directory, **not** into this project folder. If root wrote into
`/home/forge/...`, `forge` could replace the target with a symlink to e.g. `/etc/shadow` and the
root job would overwrite it. The tmp + `mv` makes the update atomic.

If the file is missing the tool skips containers silently. If it is older than 2 days the
message says so. Lines that don't look like image references are ignored.

## Forwarding hook (off by default)

If `FORWARD_WEBHOOK_URL` is set in `.env`, new KEV matches (only KEV matches, nothing else) are
POSTed as JSON before the Telegram message is sent:

```json
{"source": "vuln-watcher", "host": "srv1692705", "date": "2026-10-23",
 "kev_matches": [{"cve": "CVE-…", "vendor": "…", "product": "…", "vulnerability_name": "…",
   "date_added": "…", "due_date": "…", "known_ransomware": "…", "epss": 0.94,
   "packages": [{"name": "sudo", "version": "…", "source": "dpkg"}],
   "match_type": "possible (name-based)"}]}
```

The URL must be `http://127.0.0.1[:port]/…` or `http://10.0.0.N[:port]/…` with N 1–254.
Hostnames, credentials (`user@`), other IP spellings (`0x7f000001`, `2130706433`), IPv6, and
https are refused. Redirects are not followed, because a redirect could send the data off the
allowlist. A refused URL or a failed POST is reported as a warning in the Telegram message.
If Telegram then fails, nothing is marked seen, so the next run forwards the same items again.

## Limits: read these

- **KEV matches are "possible matches", not confirmed vulnerabilities.** KEV has no package
  names or affected-version data that maps to Ubuntu builds. A match means "you have software
  with this name", not "your version is vulnerable". Ubuntu backports fixes without changing the
  upstream version. For example, Heartbleed (CVE-2014-0160) matches OpenSSL 3.0.13, which was
  never affected. Check the [Ubuntu CVE tracker](https://ubuntu.com/security/cves).
- **Security updates have no CVE IDs.** `apt list` does not say which CVEs an update fixes, so
  an update only gets a CVE and EPSS score if a KEV entry matched the same package. Updates with
  no KEV link are listed by name and sorted alphabetically after the KEV-linked ones.
- **Cache freshness.** Pending updates are only as current as the last `apt update` (by root or
  `unattended-upgrades`). The age is read from `/var/lib/apt/periodic/update-success-stamp` and
  flagged as stale after 2 days. On this host `unattended-upgrades` installs security updates
  automatically, so the section is often empty.
- **False negatives.** Software not installed through dpkg or a running container (pip, npm,
  manual binaries, stopped containers) is invisible. If an alias is missing, a real match is missed.
- **False positives.** Name collisions (two different products with the same name) and broad
  globs (`linux-image-*` matches every installed kernel, not only the running one). The message
  shows the running kernel's image first.
- **EPSS is a probability of exploitation in the next 30 days**, not a severity score. It is
  "n/a" if FIRST has no score or the API is down (the message says which).

## Running daily (systemd user timer, not installed)

Unit files are in `systemd/`. The timer fires at 08:15 America/Los_Angeles (DST handled) with
`Persistent=true`, so a missed run (host down) happens at next boot.

```sh
mkdir -p ~/.config/systemd/user
cp systemd/vuln-watcher.service systemd/vuln-watcher.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now vuln-watcher.timer
systemctl --user list-timers vuln-watcher.timer
journalctl --user -u vuln-watcher.service      # logs (the token is never printed)
```

User timers only run while the user has a systemd manager. On a server with nobody logged in
that needs lingering, which requires root: `sudo loginctl enable-linger forge`. Without it the
timer will not fire.

## Security notes

- All feed text (KEV, EPSS, Docker file, apt output) is treated as untrusted: control characters
  are stripped, lengths are capped, everything is HTML-escaped for Telegram, CVE IDs are
  regex-validated before going into the EPSS URL, and none of it is passed to a shell. The only
  subprocesses are fixed argv lists (`dpkg-query`, `apt list`) with a minimal environment.
- The bot token is only used in the Telegram request URL. Send errors are reduced to the
  exception type or HTTP status, so the URL (and the token) never reaches the logs.
- `state.json` is written atomically with mode 600.
- No listening ports, no sudo, no writes outside this folder.

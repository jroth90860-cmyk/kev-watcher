# vuln-watcher

Runs once a day and sends **one** Telegram message about new, relevant vulnerabilities on this
host. If there is nothing new (and no feed errors), it sends nothing.

## What it checks

1. **CISA KEV.** Downloads the [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   catalog and matches `vendorProject` / `product` to installed software (`match_kev()` in
   `vuln_watcher.py`), using normalized case-insensitive comparison plus `aliases.json`.
   Installed software is:
   - `dpkg-query -W`, installed packages only (removed packages with leftover config, `rc`,
     are skipped)
   - running Docker images, read from a file written by a root cron job (see below). The
     `forge` user has no Docker access, on purpose.
2. **Ubuntu OVAL check of every KEV match.** A name match only means "software with this name
   is installed". Each match is then checked against Canonical's CVE OVAL for this release
   (`https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2`,
   codename from `/etc/os-release`). See [Ubuntu OVAL check](#ubuntu-oval-check).
3. **Pending Ubuntu security updates.** `apt list --upgradable`, keeping only packages offered
   by a `-security` pocket (e.g. `noble-security`). It never runs `apt update` or anything as
   root, so it reads the existing cache. The cache age is shown in every message.
4. **EPSS.** For every CVE about to be shown, fetches the [FIRST EPSS](https://www.first.org/epss/)
   score (batches of 50) and sorts items by KEV-linked first, then EPSS descending.

Message sections:

- **Actively exploited (KEV)**: CVE, product, affected package + installed version, EPSS,
  Ubuntu status (`fixed in <version>`, `no Ubuntu fix yet`, or `unverified: <reason>`), KEV due
  date, ransomware flag, `⬆ update pending` if the package has a new security update.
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

Dependencies outside the standard library: `requests` and `defusedxml`, both from Ubuntu's
archive (`python3-requests`, `python3-defusedxml`). The service runs `/usr/bin/python3`.

## Ubuntu OVAL check

Canonical's CVE OVAL lists, per Ubuntu release, every CVE that affects or affected a package,
with the binary package names and the fixed version. The tool evaluates Ubuntu's own rules for
each KEV-matched CVE against this host:

| Ubuntu says | Result |
|---|---|
| fixed in version X, installed version < X | **alert**, "fixed in X" |
| fixed in version X, installed version ≥ X | dropped |
| "might be affected and may need fixing" (no fix yet) and package installed | **alert**, "no Ubuntu fix yet" |
| kernel rule (`'linux' kernel … fixed in X`) | evaluated against the **running** kernel (`uname -r`, `uname -m`), as OVAL defines it. Installed but not booted kernels are ignored. |
| CVE not in the file | dropped: Canonical omits CVEs that never affected the release (e.g. Heartbleed on noble), **unless** KEV added the CVE after the OVAL file was generated, then **alert** as "unverified: not in Ubuntu data yet" |
| a rule construct the tool doesn't implement | **alert** as "unverified: Ubuntu rule not understood" (never silently dropped) |
| Docker image matches | **alert** as "unverified: container image" (Ubuntu data doesn't cover them) |

If the OVAL file can't be fetched or parsed, the message carries a warning, **no** KEV items are
sent that day, and none are marked seen, so the next run checks them properly.

Version comparison is a pure-Python port of dpkg's algorithm (`compare_versions()`), so no
downloaded string is ever passed to a command. Tests check it against `dpkg --compare-versions`.

The file is ~11 MB compressed, ~240 MB of XML. It is stream-decompressed and stream-parsed
(never written to disk); a run takes about 15 s and ~80 MB of RAM. Decompressed size is capped
at 1 GB.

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
   "packages": [{"name": "sudo", "version": "…", "source": "dpkg",
                 "ubuntu_status": "affected", "fixed_version": "…"}],
   "match_type": "ubuntu-oval"}]}
```

`match_type` is `"unverified (name-based)"` if any package in the item could not be confirmed.

The URL must be `http://127.0.0.1[:port]/…` or `http://10.0.0.N[:port]/…` with N 1–254.
Hostnames, credentials (`user@`), other IP spellings (`0x7f000001`, `2130706433`), IPv6, and
https are refused. Redirects are not followed, because a redirect could send the data off the
allowlist. A refused URL or a failed POST is reported as a warning in the Telegram message.
If Telegram then fails, nothing is marked seen, so the next run forwards the same items again.

## Limits: read these

- **Name matching is still the first step.** KEV has no Ubuntu package names, so a CVE is only
  checked against OVAL if its product name matched an installed package (or `aliases.json`). A
  KEV CVE that affects an installed package under a different name is missed.
- **OVAL is only as fresh as Canonical's last build** (shown in the logs). A KEV CVE newer than
  the file is sent as "unverified", once.
- **"No Ubuntu fix yet" includes needs-triage.** Canonical's OVAL folds needed, needs-triage,
  deferred and similar statuses into one "might be affected" state, so some of those alerts will
  turn out not to apply. Check the [Ubuntu CVE tracker](https://ubuntu.com/security/cves).
- **Security updates have no CVE IDs.** `apt list` does not say which CVEs an update fixes, so
  an update only gets a CVE and EPSS score if a KEV entry matched the same package. Updates with
  no KEV link are listed by name and sorted alphabetically after the KEV-linked ones.
- **Cache freshness.** Pending updates are only as current as the last `apt update` (by root or
  `unattended-upgrades`). The age is read from `/var/lib/apt/periodic/update-success-stamp` and
  flagged as stale after 2 days. On this host `unattended-upgrades` installs security updates
  automatically, so the section is often empty.
- **False negatives.** Software not installed through dpkg or a running container (pip, npm,
  manual binaries, stopped containers) is invisible. If an alias is missing, a real match is missed.
- **False positives** from name collisions or broad globs (`linux-image-*`) are removed by the
  OVAL check, except for Docker images, which are sent as unverified.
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

- All downloads (KEV, EPSS, OVAL) are `https://` only, with certificate verification on and
  redirects refused, so a redirect can't downgrade to plain http. Telegram is the same.
- OVAL XML is parsed with `defusedxml` (DTDs, entity expansion and external references are
  refused), version strings from it must match a strict Debian version pattern, and the
  decompressed size is capped.
- All feed text (KEV, EPSS, OVAL, Docker file, apt output) is treated as untrusted: control
  characters are stripped, lengths are capped, everything is HTML-escaped for Telegram, and CVE
  IDs are regex-validated before going into the EPSS URL.
- The script never runs commands or installs anything based on downloaded data. The only
  subprocesses are two fixed argv lists (`dpkg-query`, `apt list --upgradable`) with no shell and
  a minimal environment; a test enforces this. Downloaded data is only parsed and compared.
- The bot token is only used in the Telegram request URL. Send errors are reduced to the
  exception type or HTTP status, so the URL (and the token) never reaches the logs.
- `state.json` is written atomically with mode 600.
- No listening ports, no sudo, no writes outside this folder.

# vuln-watcher

Runs once a day and sends **one** Telegram message about new, relevant vulnerabilities on this
host. If there is nothing new (and no feed errors), it sends nothing.

## What it checks (Stage 1)

1. Downloads the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.
2. Inventories installed software:
   - `dpkg-query -W` (all Debian packages)
   - `docker ps --format '{{.Image}}'` (running container images; skipped silently if the
     `forge` user cannot reach the Docker socket, which is the case today)
3. Matches KEV `vendorProject` / `product` to package and image names (`match_kev()` in
   `vuln_watcher.py`), using normalized case-insensitive comparison plus `aliases.json`.
4. Remembers reported CVE IDs in `state.json` and only reports new ones.

## Setup

```sh
cp .env.example .env
chmod 600 .env          # the tool refuses to run if .env is group/world readable
$EDITOR .env            # TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
python3 -m unittest discover -s tests
python3 vuln_watcher.py --dry-run
```

Only dependency outside the standard library: `requests` (already installed system-wide).

`--dry-run` prints the message to stdout, does not send it, and does not update `state.json`.
State is only written after Telegram accepts the message, so a failed send is retried the next day.

## Editing aliases

KEV names products, not packages, so `aliases.json` maps a KEV product (or vendor + product) to
package names. Keys are normalized, so `"Linux Kernel"` matches vendor `Linux`, product `Kernel`.
Values are package names or shell globs (`linux-image-*`). Products whose name already equals a
package name (`Sudo` → `sudo`, `Git` → `git`) need no entry.

Prefer vendor + product keys. KEV also has vendor `Android`, product `Kernel`, so a bare
`"Kernel"` key would match Android bugs to your Linux kernel.

## Limits: read these

- **KEV matches are "possible matches", not confirmed vulnerabilities.** KEV has no package
  names or affected-version data that maps to Ubuntu builds. A match means "you have software
  with this name", not "your version is vulnerable". Ubuntu backports fixes without changing the
  upstream version number, so you have to check the Ubuntu CVE tracker (or Stage 2's pending
  security updates) to know whether a match matters.
- **The first run is noisy.** Every historical KEV entry for software you have installed counts
  as new. On this host that is about 42 entries, mostly Linux kernel CVEs that are long fixed. Later
  runs only show entries CISA adds after that.
- **False negatives.** Software not installed through dpkg or a running container (pip, npm,
  manually installed binaries, stopped containers, Docker when the socket is not readable) is
  invisible. If an alias is missing, a real match is missed.
- **False positives.** Name collisions (two different products with the same name) and globs
  that are broad by design (`linux-image-*` matches every installed kernel, not only the running one).
- **Dedupe is by CVE ID.** If a CVE was reported once and you later install another affected
  package, it is not reported again.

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

- All feed text is treated as untrusted: control characters are stripped, lengths are capped,
  and everything is HTML-escaped before it goes into the Telegram message. Feed data is never
  passed to a shell. The only subprocesses are fixed argv lists (`dpkg-query`, `docker`).
- The bot token is only used in the Telegram request URL. Send errors are reduced to the
  exception type or HTTP status so the URL (and the token) never reach the logs.
- No listening ports, no sudo, no writes outside this folder.

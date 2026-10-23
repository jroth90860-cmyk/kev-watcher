#!/usr/bin/env python3
"""vuln-watcher: daily summary of new, relevant vulnerabilities sent to Telegram.

Sources: CISA KEV catalog (name-matched to installed packages and Docker images),
pending Ubuntu security updates from the local apt cache, and FIRST EPSS scores.
"""
import argparse
import fnmatch
import html
import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
ALIASES_FILE = BASE_DIR / "aliases.json"
STATE_FILE = BASE_DIR / "state.json"
DEFAULT_DOCKER_IMAGES_FILE = Path("/var/lib/vuln-watcher/docker-images.txt")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
TELEGRAM_API = "https://api.telegram.org"
HTTP_TIMEOUT = (10, 30)  # connect, read seconds
MAX_FEED_BYTES = 50 * 1024 * 1024
TELEGRAM_LIMIT = 4096
EPSS_BATCH = 50
STALE_SECONDS = 2 * 86400
APT_STAMPS = [Path("/var/lib/apt/periodic/update-success-stamp"), Path("/var/lib/apt/lists/partial")]

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
APT_RE = re.compile(r"^(?P<name>[^/\s]+)/(?P<sources>\S+)\s+(?P<candidate>\S+)\s+\S+"
                    r"\s+\[upgradable from: (?P<installed>[^\]\s]+)\]")
WEBHOOK_RE = re.compile(r"^(?:127\.0\.0\.1|10\.0\.0\.(?P<last>25[0-4]|2[0-4]\d|1\d\d|[1-9]\d|[1-9]))"
                        r"(?::(?P<port>\d{1,5}))?$")
USER_AGENT = "vuln-watcher/1.0"


# ---------- config ----------

def load_env(path=ENV_FILE):
    """Parse a simple KEY=VALUE .env file. Missing file -> empty dict."""
    values = {}
    if not path.exists():
        return values
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def env_permissions_ok(path=ENV_FILE):
    """True if .env is absent or not readable by group/others."""
    if not path.exists():
        return True
    return stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


# ---------- untrusted text ----------

def clean(text, limit=200):
    """Feed data is untrusted: coerce to str, drop control chars, cap length."""
    text = "" if text is None else str(text)
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:limit]


def esc(text, limit=200):
    """Clean and escape for Telegram HTML parse mode."""
    return html.escape(clean(text, limit), quote=False)


# ---------- feeds ----------

class FeedError(Exception):
    pass


def fetch_json(url, session=None):
    """GET a URL and return parsed JSON, raising FeedError with a short reason."""
    get = (session or requests).get
    try:
        resp = get(url, timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}, stream=True)
        resp.raise_for_status()
        body = resp.raw.read(MAX_FEED_BYTES + 1, decode_content=True)
    except requests.Timeout:
        raise FeedError("timed out")
    except requests.HTTPError as e:
        raise FeedError(f"HTTP {e.response.status_code}")
    except requests.RequestException as e:
        raise FeedError(f"network error ({type(e).__name__})")
    if len(body) > MAX_FEED_BYTES:
        raise FeedError("response too large")
    try:
        return json.loads(body)
    except ValueError:
        raise FeedError("invalid JSON")


def parse_kev(data):
    """Validate KEV JSON and return a list of normalized entry dicts."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("unexpected KEV format")
    entries = []
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict):
            continue
        cve = clean(v.get("cveID"), 30)
        if not CVE_RE.match(cve):
            continue
        entries.append({
            "cve": cve,
            "vendor": clean(v.get("vendorProject")),
            "product": clean(v.get("product")),
            "name": clean(v.get("vulnerabilityName"), 300),
            "date_added": clean(v.get("dateAdded"), 10),
            "due": clean(v.get("dueDate"), 10),
            "ransomware": clean(v.get("knownRansomwareCampaignUse"), 20),
        })
    return entries


def parse_epss(data):
    """FIRST EPSS response -> {cve: score 0..1}. Invalid rows are dropped."""
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise FeedError("unexpected EPSS format")
    scores = {}
    for row in data["data"]:
        if not isinstance(row, dict):
            continue
        cve = clean(row.get("cve"), 30)
        try:
            score = float(row.get("epss"))
        except (TypeError, ValueError):
            continue
        if CVE_RE.match(cve) and 0.0 <= score <= 1.0:
            scores[cve] = score
    return scores


def fetch_epss(cves, fetch=fetch_json):
    """Fetch EPSS scores in batches. CVE IDs are regex-validated, so they are URL-safe."""
    cves = sorted({c for c in cves if CVE_RE.match(c)})
    scores = {}
    for i in range(0, len(cves), EPSS_BATCH):
        batch = cves[i:i + EPSS_BATCH]
        scores.update(parse_epss(fetch(f"{EPSS_URL}?cve={','.join(batch)}")))
    return scores


# ---------- inventory ----------

def run_cmd(args):
    """Run a fixed argv (never a shell). Returns stdout or None on any failure."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=120, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def parse_dpkg(output):
    pkgs = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            pkgs.append({"name": parts[0].split(":")[0], "version": parts[1], "source": "dpkg"})
    return pkgs


def parse_docker_image(ref):
    """'ghcr.io/org/app:1.2@sha256:..' -> ('app', '1.2')."""
    ref = ref.strip().split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    name, _, tag = last.partition(":")
    return name, tag or "latest"


def parse_docker(output):
    """Image refs, one per line. Lines that don't look like image refs are skipped."""
    seen, items = set(), []
    for line in output.splitlines()[:1000]:
        line = line.strip()
        if not IMAGE_RE.match(line):
            continue
        name, tag = parse_docker_image(line)
        if (name, tag) not in seen:
            seen.add((name, tag))
            items.append({"name": name, "version": tag, "source": "docker"})
    return items


def read_docker_images(path):
    """Read the root-written image list. Returns (items, age_seconds) or ([], None) if absent."""
    try:
        text = path.read_text(errors="replace")
        age = time.time() - path.stat().st_mtime
    except OSError:
        return [], None
    return parse_docker(text), age


def parse_apt_upgradable(output):
    pkgs = []
    for line in output.splitlines():
        m = APT_RE.match(line.strip())
        if m:
            pkgs.append({"name": m["name"], "installed": m["installed"],
                         "candidate": m["candidate"], "sources": m["sources"].split(",")})
    return pkgs


def security_only(pkgs):
    """Keep upgrades offered by a '-security' pocket (e.g. noble-security)."""
    return [p for p in pkgs if any(s.endswith("-security") for s in p["sources"])]


def apt_cache_age(stamps=APT_STAMPS):
    """Seconds since the last successful apt update, or None if unknown."""
    for p in stamps:
        try:
            return time.time() - p.stat().st_mtime
        except OSError:
            continue
    return None


def format_age(seconds):
    if seconds is None:
        return "unknown"
    hours = seconds / 3600
    return f"{hours:.0f}h" if hours < 48 else f"{hours / 24:.0f}d"


# ---------- matching ----------

def normalize(text):
    """Lowercase and drop everything that isn't a letter or digit."""
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def load_aliases(path=ALIASES_FILE):
    """aliases.json: {"KEV product or vendor+product": ["pkg", "glob-*"]}. Keys starting with _ ignored."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_text())
    return {normalize(k): [p.lower() for p in v] for k, v in raw.items()
            if not k.startswith("_") and isinstance(v, list)}


def match_kev(entries, inventory, aliases):
    """Match KEV entries to installed packages. This is the only matching logic.

    A KEV entry matches an installed item when either:
      - normalize(product) or normalize(vendor + product) equals normalize(package name), or
      - one of those keys is in the alias map and the package name matches an alias
        pattern (case-insensitive, shell-style globs allowed).
    Each matched package gets a dedupe "key": the glob pattern for glob matches (so a new
    linux-image-6.8.0-NNN does not re-report every kernel CVE), else the package name.
    Returns one dict per matched CVE with the list of matched packages.
    """
    by_norm = {}
    for item in inventory:
        by_norm.setdefault(normalize(item["name"]), []).append(item)

    matches = []
    for e in entries:
        keys = {normalize(e["product"]), normalize(e["vendor"] + e["product"])} - {""}
        hits = {}
        for k in keys:
            for i in by_norm.get(k, []):
                hits.setdefault((i["name"], i["version"], i["source"]), {**i, "key": i["name"]})
            for pattern in aliases.get(k, []):
                is_glob = any(c in pattern for c in "*?[")
                for i in inventory:
                    if fnmatch.fnmatchcase(i["name"].lower(), pattern):
                        hits.setdefault((i["name"], i["version"], i["source"]),
                                        {**i, "key": pattern if is_glob else i["name"]})
        if hits:
            matches.append({**e, "packages": sorted(hits.values(), key=lambda i: i["name"])})
    return matches


# ---------- state / dedupe ----------

def load_state(path=STATE_FILE):
    state = {}
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict):
            state = data
    except (OSError, ValueError):
        pass
    for k in ("seen_kev", "seen_updates"):
        if not isinstance(state.get(k), dict):
            state[k] = {}
    return state


def save_state(state, path=STATE_FILE):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def kev_key(match, pkg):
    return f"{match['cve']}|{pkg['key']}"


def update_key(pkg):
    return f"{pkg['name']}|{pkg['candidate']}"


def filter_new(matches, state):
    """Keep matches with at least one unseen (CVE, package) pair; drop the seen packages."""
    seen = state["seen_kev"]
    out = []
    for m in matches:
        pkgs = [p for p in m["packages"] if kev_key(m, p) not in seen]
        if pkgs:
            out.append({**m, "packages": pkgs})
    return out


def mark_seen(matches, state, today):
    for m in matches:
        for p in m["packages"]:
            state["seen_kev"].setdefault(kev_key(m, p), today)


def filter_new_updates(updates, state):
    return [u for u in updates if update_key(u) not in state["seen_updates"]]


def mark_updates_seen(updates, state, today):
    for u in updates:
        state["seen_updates"].setdefault(update_key(u), today)


# ---------- enrichment / sorting ----------

def link_updates(updates, all_matches):
    """Attach KEV CVEs whose matched packages include the update's package."""
    by_pkg = {}
    for m in all_matches:
        for p in m["packages"]:
            if p["source"] == "dpkg":
                by_pkg.setdefault(p["name"], set()).add(m["cve"])
    return [{**u, "kev_cves": sorted(by_pkg.get(u["name"], ()))} for u in updates]


def item_epss(item, epss):
    cves = [item["cve"]] if "cve" in item else item.get("kev_cves", [])
    scores = [epss[c] for c in cves if c in epss]
    return max(scores) if scores else None


def sort_items(items, epss):
    """KEV-linked items first, then highest EPSS, then name. Works for KEV items and updates."""
    def key(item):
        is_kev = "cve" in item or bool(item.get("kev_cves"))
        score = item_epss(item, epss)
        return (not is_kev, -(score if score is not None else -1.0), item.get("cve", item.get("name")))
    return sorted(items, key=key)


# ---------- message ----------

def display_product(vendor, product):
    """'Sudo'/'Sudo' -> 'Sudo'; 'GNU'/'GNU Bash' -> 'GNU Bash'; 'Linux'/'Kernel' -> 'Linux Kernel'."""
    if normalize(product).startswith(normalize(vendor)):
        return product
    return f"{vendor} {product}"


def primary_package(pkgs, kernel_release=None):
    """Prefer the running kernel's image so the line shows what is actually booted."""
    if kernel_release:
        for p in pkgs:
            if p["name"].endswith(kernel_release):
                return p
    return pkgs[0]


def format_epss(score):
    if score is None:
        return "EPSS n/a"
    pct = score * 100
    return "EPSS <0.1%" if pct < 0.1 else f"EPSS {pct:.1f}%"


def format_kev_item(m, epss, pending, kernel_release=None):
    pkgs = m["packages"]
    first = primary_package(pkgs, kernel_release)
    pkg_txt = f"{esc(first['name'])} {esc(first['version'], 60)}"
    if first["source"] == "docker":
        pkg_txt += " (docker)"
    if len(pkgs) > 1:
        pkg_txt += f" +{len(pkgs) - 1} more"
    details = [format_epss(epss.get(m["cve"]))]
    if m["due"]:
        details.append(f"due {esc(m['due'])}")
    if m["ransomware"].lower() == "known":
        details.append("ransomware")
    if any(p["name"] in pending for p in pkgs):
        details.append("⬆ update pending")
    return (f"• <b>{esc(m['cve'])}</b> {esc(display_product(m['vendor'], m['product']), 120)}\n"
            f"  {pkg_txt}\n  {' · '.join(details)}")


def format_update_item(u, epss):
    line = f"• <b>{esc(u['name'])}</b> {esc(u['installed'], 60)} → {esc(u['candidate'], 60)}"
    if u["kev_cves"]:
        cves = ", ".join(esc(c) for c in u["kev_cves"][:3])
        more = f" +{len(u['kev_cves']) - 3}" if len(u["kev_cves"]) > 3 else ""
        line += f"\n  KEV {cves}{more} · {format_epss(item_epss(u, epss))}"
    return line


def fit(render, sections, limit=TELEGRAM_LIMIT):
    """Drop items from the longest section until render(sections) fits Telegram's limit."""
    shown = [len(s) for s in sections]
    while True:
        text = render(shown)
        if len(text) <= limit or not any(shown):
            return text[:limit]
        i = max(range(len(shown)), key=lambda j: shown[j])
        shown[i] -= 1


def build_message(new_kev, new_updates, total_updates, errors, notes, today, epss,
                  kernel_release=None):
    """Return the message text, or None if there is nothing new and no errors."""
    if not new_kev and not new_updates and not errors:
        return None
    pending = {u["name"] for u in new_updates}
    kev_lines = [format_kev_item(m, epss, pending, kernel_release) for m in new_kev]
    upd_lines = [format_update_item(u, epss) for u in new_updates]

    def render(shown):
        out = [f"<b>vuln-watcher {esc(today)}</b>"]
        out += [f"⚠️ {esc(e)}" for e in errors]
        out += [esc(n) for n in notes]
        for title, lines, n in (
                (f"Actively exploited (KEV) — {len(kev_lines)} new possible", kev_lines, shown[0]),
                (f"Security updates pending — {len(upd_lines)} new, {total_updates} total",
                 upd_lines, shown[1])):
            if lines:
                out.append(f"\n<b>{title}</b>")
                out += lines[:n]
                if len(lines) > n:
                    out.append(f"…and {len(lines) - n} more")
        if kev_lines:
            out.append("\n<i>KEV matches are by name: verify the version is affected.</i>")
        return "\n".join(out)

    return fit(render, [kev_lines, upd_lines])


# ---------- forwarding ----------

def webhook_url_allowed(url):
    """Only plain http to 127.0.0.1 or 10.0.0.1-254, optional port, no credentials."""
    if not isinstance(url, str) or not url.startswith("http://"):
        return False
    rest = url[len("http://"):]
    hostport, sep, _path = rest.partition("/")
    if any(c in hostport for c in "@?#\\[] ") or any(not c.isprintable() for c in url):
        return False
    m = WEBHOOK_RE.match(hostport)
    if not m:
        return False
    return m["port"] is None or 1 <= int(m["port"]) <= 65535


def forward_payload(new_kev, epss, today):
    return {
        "source": "vuln-watcher",
        "host": clean(os.uname().nodename, 64),
        "date": today,
        "kev_matches": [{
            "cve": m["cve"], "vendor": m["vendor"], "product": m["product"],
            "vulnerability_name": m["name"], "date_added": m["date_added"],
            "due_date": m["due"], "known_ransomware": m["ransomware"],
            "epss": epss.get(m["cve"]),
            "packages": [{"name": p["name"], "version": p["version"], "source": p["source"]}
                         for p in m["packages"]],
            "match_type": "possible (name-based)",
        } for m in new_kev],
    }


def forward(url, payload):
    """POST JSON to the webhook. Redirects are not followed (they could leave the allowlist)."""
    if not webhook_url_allowed(url):
        raise RuntimeError("FORWARD_WEBHOOK_URL refused: only http://10.0.0.x or http://127.0.0.1")
    try:
        resp = requests.post(url, json=payload, timeout=HTTP_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        raise RuntimeError(f"forward failed: {type(e).__name__}") from None
    if not 200 <= resp.status_code < 300:
        raise RuntimeError(f"forward failed: HTTP {resp.status_code}")


# ---------- telegram ----------

def send_telegram(token, chat_id, text):
    """Send a message. Errors are reported without the URL (it contains the token)."""
    url = f"{TELEGRAM_API}/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
               "disable_web_page_preview": True}
    try:
        resp = requests.post(url, json=payload, timeout=HTTP_TIMEOUT)
    except requests.RequestException as e:
        raise RuntimeError(f"Telegram send failed: {type(e).__name__}") from None
    if resp.status_code != 200:
        desc = ""
        try:
            desc = clean(resp.json().get("description"), 200)
        except ValueError:
            pass
        raise RuntimeError(f"Telegram send failed: HTTP {resp.status_code} {desc}".strip())


# ---------- main ----------

def log(msg):
    print(msg, file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daily vulnerability summary to Telegram.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="print the message instead of sending; no forwarding, no state update")
    mode.add_argument("--baseline", action="store_true",
                      help="record current KEV matches as seen without sending anything")
    args = parser.parse_args(argv)

    if not env_permissions_ok():
        msg = ".env is readable by group/others; run: chmod 600 .env"
        if not args.dry_run:
            log(f"error: {msg}")
            return 2
        log(f"warning: {msg}")

    env = load_env()
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = env.get("TELEGRAM_CHAT_ID", "")
    webhook = env.get("FORWARD_WEBHOOK_URL", "")
    if not (args.dry_run or args.baseline) and not (token and chat_id):
        log("error: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set in .env")
        return 2

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    errors, notes = [], []

    # Inventory
    dpkg_out = run_cmd(["dpkg-query", "-W", "-f=${Package} ${Version}\n"])
    inventory = parse_dpkg(dpkg_out) if dpkg_out else []
    if dpkg_out is None:
        errors.append("dpkg-query failed; package inventory empty")
    docker_file = Path(env.get("DOCKER_IMAGES_FILE") or DEFAULT_DOCKER_IMAGES_FILE)
    images, docker_age = read_docker_images(docker_file)
    inventory += images
    if docker_age is None:
        log(f"note: {docker_file} not readable, skipping container images")
    elif docker_age > STALE_SECONDS:
        notes.append(f"Docker image list is {format_age(docker_age)} old")

    # KEV
    try:
        entries = parse_kev(fetch_json(KEV_URL))
    except FeedError as e:
        entries = []
        errors.append(f"CISA KEV feed unavailable: {e}")
    matches = match_kev(entries, inventory, load_aliases())
    state = load_state()

    if args.baseline:
        if not entries:
            log(f"error: baseline needs the KEV feed: {'; '.join(errors)}")
            return 1
        before = len(state["seen_kev"])
        mark_seen(matches, state, today)
        save_state(state)
        log(f"baseline: {len(matches)} KEV matches, "
            f"{len(state['seen_kev']) - before} (CVE, package) pairs recorded; nothing sent")
        return 0

    # Security updates
    apt_out = run_cmd(["apt", "list", "--upgradable"])
    if apt_out is None:
        errors.append("apt list --upgradable failed")
    updates = link_updates(security_only(parse_apt_upgradable(apt_out or "")), matches)
    cache_age = apt_cache_age()
    stale = " (stale: run apt update)" if cache_age is None or cache_age > STALE_SECONDS else ""
    notes.append(f"apt cache age: {format_age(cache_age)}{stale}")

    new_kev = filter_new(matches, state)
    new_updates = filter_new_updates(updates, state)

    # EPSS for every CVE we will show
    cves = {m["cve"] for m in new_kev} | {c for u in new_updates for c in u["kev_cves"]}
    epss = {}
    if cves:
        try:
            epss = fetch_epss(cves)
        except FeedError as e:
            errors.append(f"EPSS unavailable: {e}")
    new_kev = sort_items(new_kev, epss)
    new_updates = sort_items(new_updates, epss)

    log(f"note: {len(inventory)} installed items ({len(images)} docker), {len(entries)} KEV entries, "
        f"{len(matches)} KEV matches ({len(new_kev)} new), "
        f"{len(updates)} security updates ({len(new_updates)} new)")

    # Forwarding (KEV matches only)
    if webhook and new_kev:
        if args.dry_run:
            verdict = "allowed" if webhook_url_allowed(webhook) else "REFUSED"
            log(f"dry-run: would forward {len(new_kev)} KEV matches (webhook URL {verdict})")
        else:
            try:
                forward(webhook, forward_payload(new_kev, epss, today))
            except RuntimeError as e:
                errors.append(str(e))

    text = build_message(new_kev, new_updates, len(updates), errors, notes, today, epss,
                         os.uname().release)
    if text is None:
        log("nothing new; no message sent")
        return 0

    if args.dry_run:
        print(text)
        return 0

    try:
        send_telegram(token, chat_id, text)
    except RuntimeError as e:
        log(f"error: {e}")
        return 1
    mark_seen(new_kev, state, today)
    mark_updates_seen(new_updates, state, today)
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
